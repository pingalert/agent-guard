#!/usr/bin/env bash
# disconnected install and upgrade of the air-gap bundle into kind.
#
# Usage (every step is offline except `create`, which needs only the local node image):
#   kind_offline_install.sh create     --name NAME --kubeconfig FILE
#   kind_offline_install.sh cut-egress --name NAME
#   kind_offline_install.sh verify     --bundle DIR VERIFY_ARGS
#   kind_offline_install.sh load       --name NAME --bundle DIR VERIFY_ARGS
#   kind_offline_install.sh install    --name NAME --kubeconfig FILE --bundle DIR --namespace NS VERIFY_ARGS
#   kind_offline_install.sh upgrade    --name NAME --kubeconfig FILE --bundle DIR --namespace NS VERIFY_ARGS
#   kind_offline_install.sh delete     --name NAME --kubeconfig FILE
# VERIFY_ARGS: --license FILE --license-sig FILE --bundle-key PUB --license-key PUB --pack-key PUB
#
# NAME must match p6-airgap-[a-z0-9-]+: this script only ever touches clusters it is told to by
# exact name, and deletes only that name. It never touches another kube context: every kubectl
# and helm call passes --kubeconfig FILE and --context kind-NAME.
#
# create    kind 0.33.0 cluster from the deploy/images.lock node pin, which must already be in
#           the local Docker store (the node image is carried to the site like any other image).
# cut-egress  the "CI network policy" inside the node: the AIRGAP-EGRESS chain (OUTPUT and
#           FORWARD) admits only established traffic, loopback, the pod and service CIDRs and the
#           node itself and REJECTs everything else (registries included). DNS is cut too: Docker
#           DNATs the node resolver to its embedded resolver on 127.0.0.11 (nat OUTPUT for node
#           processes, nat PREROUTING for pods and CoreDNS), which forwards off the host. Both
#           paths are REJECTed (127.0.0.11 in AIRGAP-EGRESS ahead of the loopback allowance, and
#           in INPUT), so CoreDNS still answers cluster names but nothing resolves off-site.
#           IPv6 gets the same chain under ip6tables (established, loopback and the node's own
#           address only), so a Docker network with IPv6 enabled is not a way around the cut.
# verify    on private copies of bundle-manifest.json and its signature: cosign verify-blob
#           (Cosign 3.1.3, key mode, no transparency log) of the manifest and license.json, then
#           the same type rules as internal/shared/airgap.VerifyBundleDir: canonical JSON, version
#           an integer 1..1000000000, whole-second UTC "Z" timestamps compared as instants, the
#           license (SKU airgap, issuer and digest form, window, digest of exactly this manifest),
#           every path a regular file with no symlinked component, every sha256, every image
#           against the bundled images.lock and its archive index, and at least one P5 policy
#           pack (cosign verify-blob of the manifest-listed pack manifest, freshness, archive
#           digest).
# load, install, upgrade  always re-run verify first, then use only the verified manifest copy and
#           sha256-checked copies of the archives and chart: nothing unverified reaches a node,
#           helm or the shell. Versions are compared with `[ -gt ]` after a ^[1-9][0-9]{0,8}$
#           check, never in shell arithmetic.
# install   helm install of the bundle chart with its values-airgap.yaml; records the installed
#           version and manifest in ConfigMap airgap-installed-bundle.
# upgrade   requires a strictly newer version than the recorded one, then helm upgrade
#           (rollback is `helm rollback`; replaced images stay loaded on the node). The record's
#           integrity rests on namespace RBAC: whoever can edit or delete that ConfigMap can
#           re-enable an older install (docs/operator/airgap-upgrade.md).
#
# Exit codes: 0 ok, 1 verification/step failure, 2 usage error, 3 BLOCKED (tool missing).
set -euo pipefail

KIND_NODE="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
COSIGN_VERSION=3.1.3
die() { local code=$1; shift; echo "kind_offline_install: $*" >&2; exit "$code"; }

work=$(mktemp -d)
trap 'rc=$?; rm -rf "$work"; exit $rc' EXIT

[ $# -ge 1 ] || die 2 "missing subcommand"
cmd=$1; shift
name='' kubeconfig='' bundle='' license='' license_sig='' bundle_key='' license_key='' pack_key='' namespace=''
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die 2 "option $1 needs a value"
  case "$1" in
    --name) name=$2;; --kubeconfig) kubeconfig=$2;; --bundle) bundle=$2;; --license) license=$2;;
    --license-sig) license_sig=$2;; --bundle-key) bundle_key=$2;; --license-key) license_key=$2;;
    --pack-key) pack_key=$2;; --namespace) namespace=$2;;
    *) die 2 "unknown option $1";;
  esac
  shift 2
done
need() {
  local v
  for v in "$@"; do
    [ -n "${!v}" ] || die 2 "--$(echo "$v" | tr _ -) is required for $cmd"
  done
}
tools() {
  local t
  for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die 3 "BLOCKED: $t is not installed"; done
}
check_name() {
  need name
  [[ $name =~ ^p6-airgap-[a-z0-9-]{1,40}$ ]] || die 2 "--name must match p6-airgap-[a-z0-9-]+"
}
node() { echo "$name-control-plane"; }
kc() { kubectl --kubeconfig "$kubeconfig" --context "kind-$name" "$@"; }
is_version() { [[ $1 =~ ^[1-9][0-9]{0,8}$ ]] || [ "$1" = 1000000000 ]; }

cosign_verify() { # key sig blob
  local out
  out=$(cosign verify-blob --key "$1" --signature "$2" --insecure-ignore-tlog=true "$3" 2>&1) || return 1
  printf '%s\n' "$out" | grep -qx "Verified OK"
}

# sha_copy SRC EXPECTED DEST: copy, then require the copy's sha256 (only the copy is used).
sha_copy() {
  cp "$1" "$3"
  python3 - "$3" "$2" <<'PY' || die 1 "$1 does not match the verified manifest"
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for c in iter(lambda: f.read(1 << 20), b""):
        h.update(c)
sys.exit(0 if "sha256:" + h.hexdigest() == sys.argv[2] else 1)
PY
}

# manifest_field EXPR: EXPR is a fixed expression written in this script (never bundle data),
# evaluated against the verified manifest copy only.
manifest_field() {
  python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {}, {"m": m}))' "$work/manifest.json" "$1"
}

verify_bundle() {
  need bundle license license_sig bundle_key license_key pack_key
  tools cosign python3
  local version_out
  version_out=$(cosign version 2>/dev/null) || die 3 "BLOCKED: cosign v${COSIGN_VERSION} is required"
  printf '%s\n' "$version_out" | grep -qxF "GitVersion:    v${COSIGN_VERSION}" || die 3 "BLOCKED: cosign v${COSIGN_VERSION} is required"
  [ -f "$bundle/bundle-manifest.json" ] && [ ! -L "$bundle/bundle-manifest.json" ] &&
    [ -f "$bundle/bundle-manifest.json.sig" ] || die 1 "bundle manifest or signature missing"
  cp "$bundle/bundle-manifest.json" "$work/manifest.json"
  cp "$bundle/bundle-manifest.json.sig" "$work/manifest.json.sig"
  cp "$license" "$work/license.json"
  cp "$license_sig" "$work/license.json.sig"
  cosign_verify "$bundle_key" "$work/manifest.json.sig" "$work/manifest.json" || die 1 "bundle-manifest.json signature does not verify"
  cosign_verify "$license_key" "$work/license.json.sig" "$work/license.json" || die 1 "license.json signature does not verify"
  python3 - "$bundle" "$work/manifest.json" "$work/license.json" <<'PY' || die 1 "bundle verification failed"
import hashlib, json, os, re, stat, sys, tarfile
from datetime import datetime, timezone
from pathlib import Path
bundle, manifest_path, license_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
SHA = re.compile(r"^sha256:[0-9a-f]{64}$")
ISSUER = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,126}[a-z0-9])?$")
PATH = re.compile(r"^(images|sboms|packs|chart|contract|licenses)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
REF = re.compile(r"^([a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+(/[a-z0-9._-]+)*:([A-Za-z0-9._-]{1,128})@(sha256:[0-9a-f]{64})$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .()+-]{0,63}$")
def fail(msg):
    print(f"verify: {msg}", file=sys.stderr); sys.exit(1)
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return "sha256:" + h.hexdigest()
def canonical(o): return json.dumps(o, separators=(",", ":"), ensure_ascii=True).encode()
def strict(raw, what):
    def hook(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)): fail(f"{what}: duplicate key")
        return dict(pairs)
    try:
        obj = json.loads(raw, object_pairs_hook=hook)
    except ValueError:
        fail(f"{what}: not JSON")
    if not isinstance(obj, dict) or canonical(obj) != raw: fail(f"{what}: not canonical JSON")
    return obj
def instant(value, what):
    if not isinstance(value, str) or not TS.match(value): fail(f"{what} must be a whole-second UTC Z timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        fail(f"{what} is not a valid timestamp")
def regular(rel):
    """bundle/rel with no symlinked or non-directory component and a regular-file leaf."""
    path, parts = bundle, rel.split("/")
    for i, part in enumerate(parts):
        path = path / part
        try:
            st = os.lstat(path)
        except OSError:
            fail(f"{rel} is missing")
        if stat.S_ISLNK(st.st_mode): fail(f"{rel}: symlink in bundle path")
        if (i < len(parts) - 1 and not stat.S_ISDIR(st.st_mode)) or (i == len(parts) - 1 and not stat.S_ISREG(st.st_mode)):
            fail(f"{rel} is not a regular file")
    return path
now = datetime.now(timezone.utc)
raw_manifest = manifest_path.read_bytes()
m = strict(raw_manifest, "manifest")
lic = strict(license_path.read_bytes(), "license")
if list(lic) != ["issuer", "not_before", "expires_at", "sku", "digest"]: fail("license fields")
if not isinstance(lic["issuer"], str) or not ISSUER.match(lic["issuer"]): fail("license issuer")
if lic["sku"] != "airgap": fail("license SKU is not airgap")
if not isinstance(lic["digest"], str) or not SHA.match(lic["digest"]): fail("license digest form")
nb, ex = instant(lic["not_before"], "license not_before"), instant(lic["expires_at"], "license expires_at")
if not ex > nb: fail("license expires_at must be after not_before")
if not (nb <= now < ex): fail("license outside its validity window")
if lic["digest"] != "sha256:" + hashlib.sha256(raw_manifest).hexdigest(): fail("license does not cover this bundle")
if list(m) != ["schema", "version", "created_at", "images", "packs", "chart", "images_lock", "version_contract", "licenses", "tools"]:
    fail("manifest fields")
if m["schema"] != "airgap-bundle/v1" or m["tools"] != {"cosign": "3.1.3", "syft": "1.52.0"}: fail("schema or tools")
v = m["version"]
if type(v) is not int or not 1 <= v <= 1_000_000_000: fail("manifest version must be an integer 1..1000000000")
instant(m["created_at"], "manifest created_at")
if not isinstance(m["images"], list) or not 1 <= len(m["images"]) <= 256: fail("manifest images must be 1..256")
if not isinstance(m["packs"], list) or not 1 <= len(m["packs"]) <= 64:
    fail("an air-gap bundle must carry at least one signed policy pack (1..64)")
def fileref(r, prefix):
    if not isinstance(r, dict) or list(r) != ["path", "sha256"] or not all(isinstance(x, str) for x in r.values()):
        fail("file reference form")
    if not PATH.match(r["path"]) or not r["path"].startswith(prefix + "/") or not SHA.match(r["sha256"]): fail(f"file reference {r['path']}")
    return r
refs = [fileref(m["chart"], "chart"), fileref(m["images_lock"], "contract"), fileref(m["version_contract"], "contract"),
        fileref(m["licenses"], "licenses")]
for i in m["images"]:
    if not isinstance(i, dict) or list(i) != ["name", "ref", "archive", "sbom"]: fail("image entry form")
    if not isinstance(i["name"], str) or not NAME.match(i["name"]) or not isinstance(i["ref"], str) or not REF.match(i["ref"]) \
            or "/" not in i["ref"] or "minio" in i["ref"].lower():
        fail(f"image entry {i.get('name')!r}")
    refs += [fileref(i["archive"], "images"), fileref(i["sbom"], "sboms")]
for p in m["packs"]:
    if not isinstance(p, dict) or list(p) != ["manifest", "signature", "archive"]: fail("pack entry form")
    refs += [fileref(p[k], "packs") for k in ("manifest", "signature", "archive")]
if m["images_lock"]["path"] != "contract/images.lock" or m["version_contract"]["path"] != "contract/toolchain.toml":
    fail("contract paths")
paths = [r["path"] for r in refs]
if len(paths) != len(set(paths)): fail("duplicate file path")
for r in refs:
    if sha(regular(r["path"])) != r["sha256"]: fail(f"{r['path']} does not match the signed manifest")
lock = {}
for line in regular("contract/images.lock").read_text().splitlines():
    if line.strip() and not line.startswith("#"):
        n, _, ref = line.rpartition(" "); lock[ref] = n
for i in m["images"]:
    if lock.get(i["ref"]) != i["name"]: fail(f"{i['ref']} not pinned in the bundled images.lock")
    dig = i["ref"].rpartition("@")[2]
    with tarfile.open(regular(i["archive"]["path"])) as t:
        idx = json.load(t.extractfile("index.json"))
    if len(idx["manifests"]) != 2 or any(d["digest"] != dig for d in idx["manifests"]): fail(f"{i['ref']}: archive index")
for p in m["packs"]:
    pm = json.loads(regular(p["manifest"]["path"]).read_bytes())
    pnb, pex = instant(pm.get("not_before"), "pack not_before"), instant(pm.get("expires_at"), "pack expires_at")
    if not (pnb <= now < pex): fail(f"{p['manifest']['path']}: stale or not yet valid policy pack")
    if pm.get("digest") != p["archive"]["sha256"]: fail(f"{p['manifest']['path']}: archive digest")
print(f"verified bundle version {v}: {len(m['images'])} images, {len(m['packs'])} packs, license until {lic['expires_at']}")
PY
  # Each pack signature is checked against the pack manifest the verified bundle manifest lists
  # for it (as internal/shared/airgap.VerifyBundleDir does), never against a file inferred from
  # the signature's name, and only on sha256-checked private copies of both.
  local pm pm_sha ps ps_sha
  while IFS=' ' read -r pm pm_sha ps ps_sha; do
    sha_copy "$bundle/$pm" "$pm_sha" "$work/pack.json"
    sha_copy "$bundle/$ps" "$ps_sha" "$work/pack.json.sig"
    cosign_verify "$pack_key" "$work/pack.json.sig" "$work/pack.json" || die 1 "policy pack $pm signature does not verify"
    rm -f "$work/pack.json" "$work/pack.json.sig"
  done < <(manifest_field '"\n".join(" ".join((p["manifest"]["path"], p["manifest"]["sha256"], p["signature"]["path"], p["signature"]["sha256"])) for p in m["packs"])')
  version=$(manifest_field 'm["version"]')
  is_version "$version" || die 1 "verified manifest version is not an integer 1..1000000000"
}

case "$cmd" in
  create)
    check_name; need kubeconfig; tools docker kind
    docker image inspect "$KIND_NODE" >/dev/null 2>&1 || die 3 "BLOCKED: node image $KIND_NODE is not in the local Docker store"
    kind create cluster --name "$name" --image "$KIND_NODE" --kubeconfig "$kubeconfig" --wait 180s || die 1 "kind create failed"
    ;;
  cut-egress)
    check_name; tools docker
    ip=$(docker inspect "$(node)" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
    [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 1 "could not read the node address"
    ip6=$(docker inspect "$(node)" --format '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}')
    [ -z "$ip6" ] || [[ $ip6 =~ ^[0-9a-fA-F:]{2,39}$ ]] || die 1 "could not read the node IPv6 address"
    docker exec "$(node)" sh -ec "
      iptables -N AIRGAP-EGRESS
      iptables -A AIRGAP-EGRESS -d 127.0.0.11/32 -j REJECT
      iptables -A AIRGAP-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      iptables -A AIRGAP-EGRESS -o lo -j RETURN
      for d in 127.0.0.0/8 10.244.0.0/16 10.96.0.0/12 $ip/32; do iptables -A AIRGAP-EGRESS -d \$d -j RETURN; done
      iptables -A AIRGAP-EGRESS -j REJECT
      iptables -I OUTPUT 1 -j AIRGAP-EGRESS
      iptables -I FORWARD 1 -j AIRGAP-EGRESS
      iptables -I INPUT 1 -d 127.0.0.11/32 -j REJECT" || die 1 "could not install the egress rules"
    # IPv6: the same chain for ip6tables. A kind cluster created here is single-stack IPv4, so
    # IPv6 admits only established traffic, loopback and the node itself; everything else
    # (including a Docker network with IPv6 enabled) is REJECTed. A node with no IPv6 stack has
    # no IPv6 egress to cut; any other ip6tables failure is a failure of this step.
    docker exec "$(node)" sh -ec "
      if [ ! -e /proc/net/if_inet6 ]; then echo 'no IPv6 stack on the node: nothing to cut'; exit 0; fi
      ip6tables -N AIRGAP-EGRESS
      ip6tables -A AIRGAP-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      ip6tables -A AIRGAP-EGRESS -o lo -j RETURN
      for d in ::1/128 ${ip6:+$ip6/128}; do ip6tables -A AIRGAP-EGRESS -d \$d -j RETURN; done
      ip6tables -A AIRGAP-EGRESS -j REJECT
      ip6tables -I OUTPUT 1 -j AIRGAP-EGRESS
      ip6tables -I FORWARD 1 -j AIRGAP-EGRESS
      ip6tables -S AIRGAP-EGRESS" || die 1 "could not install the IPv6 egress rules"
    docker exec "$(node)" iptables -S AIRGAP-EGRESS
    docker exec "$(node)" iptables -S INPUT 1
    ;;
  verify)
    verify_bundle
    ;;
  load)
    check_name; need bundle; tools docker python3
    verify_bundle
    arch=$(docker exec "$(node)" uname -m)
    case "$arch" in x86_64) platform=linux/amd64;; aarch64) platform=linux/arm64;; *) die 1 "unsupported node arch $arch";; esac
    while IFS=' ' read -r archive digest; do
      sha_copy "$bundle/$archive" "$digest" "$work/import.tar"
      docker cp "$work/import.tar" "$(node):/airgap-import.tar" || die 1 "docker cp failed"
      docker exec "$(node)" ctr -n k8s.io images import --platform "$platform" /airgap-import.tar || die 1 "ctr import of $archive failed"
      docker exec "$(node)" rm -f /airgap-import.tar
      rm -f "$work/import.tar"
    done < <(manifest_field '"\n".join(i["archive"]["path"] + " " + i["archive"]["sha256"] for i in m["images"])')
    ;;
  install|upgrade)
    check_name; need kubeconfig bundle namespace; tools kubectl helm tar python3
    [[ $namespace =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die 2 "--namespace is not a DNS label"
    verify_bundle
    sha_copy "$bundle/$(manifest_field 'm["chart"]["path"]')" "$(manifest_field 'm["chart"]["sha256"]')" "$work/chart.tgz"
    tar -xzf "$work/chart.tgz" -C "$work" platform/values-airgap.yaml || die 1 "chart has no values-airgap.yaml"
    installed=$(kc -n "$namespace" get configmap airgap-installed-bundle -o 'jsonpath={.data.version}' 2>/dev/null) || installed=''
    if [ "$cmd" = install ]; then
      [ -z "$installed" ] || die 1 "a bundle (version $installed) is already installed; use upgrade"
      helm install platform "$work/chart.tgz" --kubeconfig "$kubeconfig" --kube-context "kind-$name" \
        --namespace "$namespace" --create-namespace -f "$work/platform/values-airgap.yaml" --wait --timeout 180s ||
        die 1 "helm install failed"
    else
      is_version "$installed" || die 1 "no valid installed bundle version recorded; install first"
      [ "$version" -gt "$installed" ] || die 1 "bundle version $version is not newer than installed $installed (rollback is helm rollback)"
      helm upgrade platform "$work/chart.tgz" --kubeconfig "$kubeconfig" --kube-context "kind-$name" \
        --namespace "$namespace" -f "$work/platform/values-airgap.yaml" --wait --timeout 180s ||
        die 1 "helm upgrade failed"
    fi
    kc -n "$namespace" create configmap airgap-installed-bundle --from-literal=version="$version" \
      --from-file=bundle-manifest.json="$work/manifest.json" --dry-run=client -o yaml > "$work/record.yaml" ||
      die 1 "could not render the installed-bundle record"
    kc -n "$namespace" apply -f "$work/record.yaml" || die 1 "could not record the installed bundle"
    ;;
  delete)
    check_name; need kubeconfig; tools kind
    kind delete cluster --name "$name" --kubeconfig "$kubeconfig" || die 1 "kind delete failed"
    ;;
  *) die 2 "unknown subcommand $cmd";;
esac
