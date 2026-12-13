#!/usr/bin/env bash
# Staging image-admission test harness (Kyverno 1.19.1).
#
# Usage:
#   scripts/security/test_image_admission.sh --environment staging \
#     --signed-fixture deploy/policies/image-admission/tests/signed-pod.yaml \
#     --unsigned-fixture deploy/policies/image-admission/tests/unsigned-pod.yaml \
#     [--evidence .local/image-admission/admission.json] \
#     [--case static|unit|integration ...]
#
# Cases (all run when no --case is given):
#   static       policy/values/release.yml contract checks (no network, no Docker)
#   unit         kyverno test on the unmodified production policy
#   integration  local registry:3 on 127.0.0.1, fixture images signed and attested
#                with an ephemeral Cosign key; a policy derived from policy.yaml that
#                swaps ONLY the attestor and registry prefix must admit the signed
#                digest and deny unsigned, tag-only, critical-CVE, sign-only,
#                wrong-key and foreign-registry fixtures.
#
# Nothing is pushed anywhere except the throwaway registry this script starts
# on loopback; the registry container, the exact fixture image references it recorded and the keys are removed on exit
# (nothing is removed for --case static or unit, and no repository prefix is swept).
# The keyless release.yml identity is never exercised here: no hosted CI exists.
#
# Only --environment staging is enforced. --environment local exits 2: local
# developer mode has no admission controller (see values.yaml localDeveloperMode).
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
environment=""
signed_fixture=""
unsigned_fixture=""
evidence=""
cases=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --environment) environment="${2:-}"; shift 2 ;;
    --signed-fixture) signed_fixture="${2:-}"; shift 2 ;;
    --unsigned-fixture) unsigned_fixture="${2:-}"; shift 2 ;;
    --evidence) evidence="${2:-}"; shift 2 ;;
    --case) cases+=("${2:-}"); shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

case "$environment" in
  staging) ;;
  local)
    printf '%s\n' 'local developer mode has no image admission; it is documented in deploy/policies/image-admission/values.yaml (localDeveloperMode) and never applies to staging' >&2
    exit 2
    ;;
  *) printf 'unsupported --environment %q (only staging is enforced)\n' "$environment" >&2; exit 2 ;;
esac
[[ -n "$signed_fixture" && -n "$unsigned_fixture" ]] || { printf '%s\n' '--signed-fixture and --unsigned-fixture are required' >&2; exit 2; }
if [[ ${#cases[@]} -eq 0 ]]; then
  cases=(static unit integration)
fi
for c in "${cases[@]}"; do
  case "$c" in static|unit|integration) ;; *) printf 'unknown case: %s\n' "$c" >&2; exit 2 ;; esac
done

work="$(mktemp -d "${TMPDIR:-/tmp}/image-admission.XXXXXX")"
registry_name="eh-image-admission-$$"
owned_images="$work/owned-images"
integration_selected=false
for c in "${cases[@]}"; do [[ "$c" == integration ]] && integration_selected=true; done
# Docker is touched only when the integration case was selected, and only for objects this run owns:
# the registry container named for this process, and the exact image references the integration case
# recorded in $owned_images (one per line) before it pushed them. No repository prefix is ever swept.
cleanup() {
  if [[ "$integration_selected" == true ]]; then
    docker rm -f "$registry_name" >/dev/null 2>&1 || true
    if [[ -s "$owned_images" ]]; then
      while IFS= read -r ref; do
        [[ -n "$ref" ]] && { docker rmi -f "$ref" >/dev/null 2>&1 || true; }
      done < "$owned_images"
    fi
  fi
  rm -rf "$work"
}
trap cleanup EXIT

python3 - "$root" "$work" "$registry_name" "$signed_fixture" "$unsigned_fixture" "$evidence" "${cases[@]}" <<'PY'
import copy
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

root = Path(sys.argv[1])
work = Path(sys.argv[2])
registry_name = sys.argv[3]
signed_fixture = Path(sys.argv[4])
unsigned_fixture = Path(sys.argv[5])
evidence_arg = sys.argv[6]
cases = sys.argv[7:]

POLICY = "deploy/policies/image-admission/policy.yaml"
VALUES = "deploy/policies/image-admission/values.yaml"
TESTS = "deploy/policies/image-admission/tests"
TEST_FILE = "image-admission-test.yaml"
RULE_DIGEST = "require-image-digest"
RULE_REGISTRY = "require-release-registry"
RULE_VERIFY = "verify-release-signature-sbom-and-scan"
SPDX_TYPE = "https://spdx.dev/Document"
VULN_TYPE = "https://cosign.sigstore.dev/attestation/vuln/v1"
REGISTRY_IMAGE = "docker.io/library/registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
PINS = {"kyverno": "1.19.1", "cosign": "3.1.3", "syft": "1.52.0", "trivy": "0.74.0"}
WORKFLOW = ".github/workflows/release.yml"
BOUNDARY = [
    POLICY, VALUES, TESTS + "/" + TEST_FILE, TESTS + "/signed-pod.yaml", TESTS + "/unsigned-pod.yaml",
    TESTS + "/tag-only-pod.yaml", TESTS + "/critical-cve-pod.yaml", "deploy/helm/platform/values-staging.yaml",
    WORKFLOW, "scripts/security/test_image_admission.sh",
]
CONSUMED = ["ci/supply-chain/policy.yaml", "deploy/toolchain.toml"]

commands = []
failures = []


def run(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("cwd", root)
    return subprocess.run(cmd, **kw)


def fail(msg):
    failures.append(msg)
    print("FAIL " + msg, file=sys.stderr)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def record(cmd, status, note=""):
    item = {"command": cmd, "exit_status": status}
    if note:
        item["note"] = note
    commands.append(item)


def load_all(path):
    return [d for d in yaml.safe_load_all(Path(path).read_text()) if d]


def table_problems(stdout):
    """kyverno test counts a skipped/invalid rule as a passing test; reject that."""
    rows, bad, ok = 0, [], set()
    seen = set()
    for line in stdout.splitlines():
        cells = [c.strip() for c in line.split("\u2502")]
        if len(cells) > 6 and cells[1].isdigit():
            rows += 1
            key = (cells[3], cells[4])
            seen.add(key)
            if cells[5] == "Pass" and cells[6] == "Ok":
                ok.add(key)
            elif not (cells[5] == "Pass" and cells[6] == "Excluded"):
                bad.append(" | ".join(cells[1:8])[:300])
    bad.extend("no evaluated (Ok) result for %s %s" % k for k in sorted(seen - ok))
    if rows == 0:
        bad.append("no result rows parsed")
    return bad


def tool_version(cmd, pattern):
    out = run(cmd)
    m = re.search(pattern, out.stdout + out.stderr)
    return m.group(1) if m else ""


values = yaml.safe_load((root / VALUES).read_text())
policy_doc = load_all(root / POLICY)
release = values["release"]
prefix = release["registryPrefix"]


def rules_by_name(doc):
    return {r["name"]: r for r in doc["spec"]["rules"]}


# ---------------------------------------------------------------- static
def supply_chain_policy():
    out = {}
    for raw in (root / "ci/supply-chain/policy.yaml").read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def release_regex_escape(repo):
    # Same escaping as release.yml: sed 's/[.[\*^$()+?{|]/\\&/g'
    return re.sub(r"([.\[\\*^$()+?{|])", r"\\\1", repo)


def attestor_entries(rule):
    out = []
    for vi in rule.get("verifyImages", []):
        for a in vi.get("attestors", []):
            out.extend(a.get("entries", []))
        for att in vi.get("attestations", []):
            for a in att.get("attestors", []):
                out.extend(a.get("entries", []))
    return out


def static_checks():
    before = len(failures)
    sc = supply_chain_policy()
    if len(policy_doc) != 1:
        fail("static: policy.yaml must hold exactly one document")
        return
    pol = policy_doc[0]
    spec = pol.get("spec", {})
    if pol.get("kind") != "ClusterPolicy" or pol.get("metadata", {}).get("name") != values["policy"]["name"]:
        fail("static: policy.yaml must be ClusterPolicy " + values["policy"]["name"])
    ann = pol.get("metadata", {}).get("annotations", {})
    if ann.get("agentguard.pingalert.io/policy-revision") != values["policy"]["revision"]:
        fail("static: policy revision annotation must equal values.policy.revision")
    if spec.get("failurePolicy") != "Fail" or values["policy"]["failurePolicy"] != "Fail":
        fail("static: staging admission must fail closed (failurePolicy: Fail)")
    if spec.get("background") is not False:
        fail("static: background must be false")
    if not isinstance(spec.get("webhookTimeoutSeconds"), int) or spec["webhookTimeoutSeconds"] > 30:
        fail("static: webhookTimeoutSeconds must be an int <= 30")
    rules = rules_by_name(pol)
    if list(rules) != [RULE_DIGEST, RULE_REGISTRY, RULE_VERIFY]:
        fail("static: rules must be exactly %s, found %s" % ([RULE_DIGEST, RULE_REGISTRY, RULE_VERIFY], list(rules)))
        return
    excluded = values["policy"]["excludedNamespaces"]
    for name, rule in rules.items():
        kinds = rule["match"]["any"][0]["resources"]["kinds"]
        if kinds != ["Pod"]:
            fail("static: %s must match Pod (autogen covers controllers)" % name)
        ex = rule.get("exclude", {}).get("any", [{}])[0].get("resources", {}).get("namespaces")
        if ex != excluded:
            fail("static: %s excluded namespaces %r != values %r" % (name, ex, excluded))
        if "validate" in rule and rule["validate"].get("failureAction") != "Enforce":
            fail("static: %s validate.failureAction must be Enforce" % name)
    reg_rule = json.dumps(rules[RULE_REGISTRY])
    if json.dumps("^" + release_regex_escape(prefix))[1:-1] not in reg_rule:
        fail("static: require-release-registry must anchor to the escaped release prefix")
    vis = rules[RULE_VERIFY].get("verifyImages", [])
    if len(vis) != 1:
        fail("static: exactly one verifyImages entry required")
        return
    vi = vis[0]
    for key, want in (("type", "SigstoreBundle"), ("required", True), ("verifyDigest", True),
                      ("mutateDigest", False), ("failureAction", "Enforce"), ("imageReferences", [prefix + "*"])):
        if vi.get(key) != want:
            fail("static: verifyImages.%s must be %r, found %r" % (key, want, vi.get(key)))
    repo = release["repository"]
    expected_re = sc["signature_identity_regexp"].replace("{repository}", release_regex_escape(repo))
    if release["signatureIdentityRegExp"] != expected_re:
        fail("static: values signatureIdentityRegExp does not equal ci/supply-chain template for %s" % repo)
    if release["signatureIssuer"] != sc["signature_issuer"]:
        fail("static: values signatureIssuer differs from ci/supply-chain/policy.yaml")
    if prefix != "ghcr.io/%s/" % repo.lower():
        fail("static: registryPrefix must be ghcr.io/<lowercased repository>/")
    entries = attestor_entries(rules[RULE_VERIFY])
    if len(entries) != 3:
        fail("static: signature + two attestations must each have one attestor entry, found %d" % len(entries))
    for e in entries:
        k = e.get("keyless")
        if set(e) != {"keyless"} or not k:
            fail("static: every production attestor entry must be keyless only")
            continue
        if k.get("subjectRegExp") != expected_re or k.get("issuer") != sc["signature_issuer"]:
            fail("static: keyless attestor identity/issuer must equal the release.yml identity")
        if k.get("rekor", {}).get("url") != "https://rekor.sigstore.dev" or k.get("rekor", {}).get("ignoreTlog") or k.get("ctlog", {}).get("ignoreSCT"):
            fail("static: production keyless attestor must require Rekor and SCT")
    types = [a.get("type") for a in vi.get("attestations", [])]
    if types != release["requiredAttestations"] or types != [SPDX_TYPE, VULN_TYPE]:
        fail("static: attestations must be %r, found %r" % ([SPDX_TYPE, VULN_TYPE], types))
    vuln = json.dumps(vi.get("attestations", [{}, {}])[-1].get("conditions", []))
    for needle in ("Severity=='CRITICAL'", release["vulnerabilityScanner"], release["maxScanAge"], "scanFinishedOn", "SchemaVersion"):
        if needle not in vuln:
            fail("static: vulnerability attestation conditions missing %r" % needle)
    if "admission_requires" in sc and "signature" not in sc["admission_requires"]:
        fail("static: ci/supply-chain/policy.yaml no longer requires a signature")
    pins = tomllib.loads((root / "deploy/toolchain.toml").read_text())
    if (values["kyverno"]["image"] != pins["images"]["Kyverno controller"]
            or values["kyverno"]["version"] != PINS["kyverno"]
            or PINS["kyverno"] != pins["versions"]["Kyverno controller and CLI"]):
        fail("static: values.kyverno image/version must equal deploy/toolchain.toml")
    if values.get("environment") != "staging" or values.get("localDeveloperMode", {}).get("admission") != "none":
        fail("static: values must target staging and document localDeveloperMode.admission: none")
    staging = (root / "deploy/helm/platform/values-staging.yaml").read_text()
    for needle in (POLICY, "image admission", "fail closed"):
        if needle not in staging:
            fail("static: values-staging.yaml must document %r" % needle)
    # The release workflow is checked whenever the tree has it; a tree without it (the public export) skips only
    # these checks and says so.
    has_workflow = (root / WORKFLOW).is_file()
    if not has_workflow:
        print("NOTICE static: %s is not in this tree; its release-workflow checks are skipped" % WORKFLOW)
    else:
        wf = (root / WORKFLOW).read_text()
        wf_re = '--certificate-identity-regexp "' + sc["signature_identity_regexp"].replace("{repository}", "${repo_re}") + '"'
        for needle in ("--format cosign-vuln", "cosign attest --yes --type vuln", "cosign verify-attestation --type vuln"):
            if needle not in wf:
                fail("static: release.yml must contain %r" % needle)
        if len(re.findall(r'--certificate-identity-regexp "[^"]*"', wf)) < 3 or any(x != wf_re for x in re.findall(r'--certificate-identity-regexp "[^"]*"', wf)):
            fail("static: release.yml identity regexps must all equal the anchored template")
        order = [wf.find(x) for x in ("trivy image", "--format cosign-vuln", "cosign attest --yes --type spdxjson", "cosign attest --yes --type vuln", "cosign verify-attestation --type vuln", "cosign sign --yes")]
        if -1 in order or order != sorted(order):
            fail("static: release.yml must scan, convert, attest SBOM and vuln, verify, then sign: %r" % order)
    fixtures = {"signed": signed_fixture, "unsigned": unsigned_fixture}
    for label, path in fixtures.items():
        if path.as_posix() != "%s/%s-pod.yaml" % (TESTS, label):
            fail("static: --%s-fixture must be %s/%s-pod.yaml" % (label, TESTS, label))
    for name in ("signed", "unsigned", "tag-only", "critical-cve"):
        pod = load_all(root / TESTS / ("%s-pod.yaml" % name))[0]
        image = pod["spec"]["containers"][0]["image"]
        if not image.startswith(prefix):
            fail("static: %s fixture must use the release prefix" % name)
        pinned = bool(re.search(r"@sha256:[a-f0-9]{64}$", image))
        if pinned == (name == "tag-only"):
            fail("static: %s fixture digest pinning is wrong" % name)
    if len(failures) == before:
        print("PASS static: fail-closed Enforce policy, SigstoreBundle keyless identity == ci/supply-chain template, SPDX + vuln attestations, pinned Kyverno, "
              + ("release.yml attests vuln before sign" if has_workflow else "release.yml checks skipped (not in this tree)"))
    record("static contract checks (test_image_admission.sh --case static)", 0 if len(failures) == before else 1,
           "" if has_workflow else WORKFLOW + " is not in this tree; its checks were skipped")


# ---------------------------------------------------------------- unit
def unit():
    literal = run(["kyverno", "test", TESTS + "/" + TEST_FILE])
    note = (literal.stdout + literal.stderr).strip().splitlines()
    record("kyverno test %s/%s" % (TESTS, TEST_FILE), literal.returncode,
           "single-file form; Kyverno 1.19.1 takes a directory: " + (note[-1] if note else ""))
    res = run(["kyverno", "test", TESTS, "-f", TEST_FILE, "--remove-color", "--detailed-results"])
    summary = [l for l in res.stdout.splitlines() if "Test Summary" in l]
    record("kyverno test %s -f %s" % (TESTS, TEST_FILE), res.returncode, summary[-1].strip() if summary else "")
    bad = table_problems(res.stdout)
    if res.returncode != 0 or bad:
        print(res.stdout[-6000:] + res.stderr[-2000:], file=sys.stderr)
        fail("unit: kyverno test of the production policy failed: %r" % bad)
    else:
        print("PASS unit: " + (summary[-1].strip() if summary else ""))
    return res.returncode


# ---------------------------------------------------------------- integration
def keys_entry(pub):
    return {"keys": {"publicKeys": pub, "rekor": {"ignoreTlog": True}, "ctlog": {"ignoreSCT": True}}}


def derive(doc, local_prefix, pub):
    """Return a fixture policy that differs from doc ONLY in attestor entries and registry prefix."""
    text = json.dumps(doc)
    text = text.replace(json.dumps(prefix)[1:-1], json.dumps(local_prefix)[1:-1])
    text = text.replace(json.dumps(release_regex_escape(prefix))[1:-1], json.dumps(release_regex_escape(local_prefix))[1:-1])
    out = json.loads(text)
    rule = rules_by_name(out)[RULE_VERIFY]
    for vi in rule["verifyImages"]:
        groups = list(vi.get("attestors", []))
        for att in vi.get("attestations", []):
            groups.extend(att.get("attestors", []))
        for g in groups:
            g["entries"] = [keys_entry(pub) for _ in g["entries"]]
    return out


def normalized(doc, pfx):
    d = json.loads(json.dumps(doc).replace(json.dumps(release_regex_escape(pfx))[1:-1], "<PREFIX_RE>").replace(json.dumps(pfx)[1:-1], "<PREFIX>"))
    rule = rules_by_name(d)[RULE_VERIFY]
    for vi in rule["verifyImages"]:
        groups = list(vi.get("attestors", []))
        for att in vi.get("attestations", []):
            groups.extend(att.get("attestors", []))
        for g in groups:
            g["entries"] = ["<ATTESTOR>" for _ in g["entries"]]
    return d


def integration():
    env = dict(os.environ, COSIGN_PASSWORD="", SYFT_REGISTRY_INSECURE_USE_HTTP="true")
    out = {"decisions": [], "fixture_images": {}}
    start = run(["docker", "run", "-d", "--name", registry_name, "-p", "127.0.0.1::5000", REGISTRY_IMAGE])
    record("docker run -d -p 127.0.0.1::5000 " + REGISTRY_IMAGE, start.returncode, "throwaway loopback registry; removed on exit")
    if start.returncode != 0:
        fail("integration: cannot start local registry: " + start.stderr.strip()[-400:])
        return out
    port = run(["docker", "port", registry_name, "5000"]).stdout.strip().splitlines()[0].rsplit(":", 1)[1]
    registry = "127.0.0.1:%s" % port
    # Record the exact image references this run will push so the EXIT trap removes only those.
    (work / "owned-images").write_text("".join("%s/agent-guard-admission/control-api:%s\n" % (registry, n)
                                              for n in ("signed", "unsigned", "critical-cve", "sign-only", "wrong-key")))
    # Docker Desktop/Rancher forward the published port asynchronously; wait until
    # the host (where cosign, syft, trivy and kyverno run) can reach the registry.
    import time
    import urllib.request
    for _ in range(60):
        try:
            with urllib.request.urlopen("http://%s/v2/" % registry, timeout=2) as resp:
                if resp.status == 200:
                    break
        except OSError:
            pass
        time.sleep(0.5)
    else:
        fail("integration: loopback registry %s never became reachable from the host" % registry)
        return out
    local_prefix = "%s/agent-guard-admission/" % registry
    repo = local_prefix + "control-api"
    keys = work / "keys"
    keys.mkdir()
    for p in ("fixture", "other"):
        if run(["cosign", "generate-key-pair", "--output-key-prefix", str(keys / p)], env=env).returncode != 0:
            fail("integration: cosign generate-key-pair")
            return out
    signing_config = keys / "offline-signing-config.json"
    if run(["cosign", "signing-config", "create", "--out", str(signing_config)]).returncode != 0:
        fail("integration: cosign signing-config create")
        return out
    pub = (keys / "fixture.pub").read_text().strip()

    def build(name, files):
        ctx = work / ("ctx-" + name)
        ctx.mkdir()
        lines = ["FROM scratch"]
        for rel, content in files.items():
            (ctx / rel).parent.mkdir(parents=True, exist_ok=True)
            (ctx / rel).write_text(content)
            lines.append("COPY %s /%s" % (rel, rel))
        (ctx / "Dockerfile").write_text("\n".join(lines) + "\n")
        meta = ctx / "meta.json"
        r = run(["docker", "buildx", "build", "--provenance=false", "--sbom=false", "--metadata-file", str(meta),
                 "--output", "type=image,name=%s:%s,push=true" % (repo, name), str(ctx)])
        if r.returncode != 0:
            fail("integration: build/push %s: %s" % (name, r.stderr[-800:]))
            return ""
        digest = json.loads(meta.read_text())["containerimage.digest"]
        out["fixture_images"][name] = digest
        return digest

    marker = "agent-guard image-admission fixture %s\n"
    digests = {
        "signed": build("signed", {"marker": marker % "signed"}),
        "unsigned": build("unsigned", {"marker": marker % "unsigned"}),
        "critical-cve": build("critical-cve", {"marker": marker % "critical-cve",
                              "usr/lib/node_modules/lodash/package.json": '{"name":"lodash","version":"4.17.4","license":"MIT"}\n'}),
        "sign-only": build("sign-only", {"marker": marker % "sign-only"}),
        "wrong-key": build("wrong-key", {"marker": marker % "wrong-key"}),
    }
    if not all(digests.values()):
        return out
    material = {}

    def publish(name, key, attest=True):
        ref = "%s@%s" % (repo, digests[name])
        m = {"sbom_digest": "", "vulnerability_report_digest": "", "critical": None}
        if attest:
            sbom = work / (name + ".spdx.json")
            report = work / (name + ".trivy.json")
            vuln = work / (name + ".cosign-vuln.json")
            steps = [
                ["syft", "scan", "registry:" + ref, "-q", "-o", "spdx-json=" + str(sbom)],
                ["trivy", "image", "--image-src", "remote", "--insecure", "--skip-db-update", "--offline-scan", "--quiet",
                 "--severity", "CRITICAL", "--format", "json", "--output", str(report), ref],
                ["trivy", "convert", "--quiet", "--format", "cosign-vuln", "--output", str(vuln), str(report)],
                ["cosign", "attest", "--yes", "--key", str(keys / (key + ".key")), "--signing-config", str(signing_config),
                 "--type", "spdxjson", "--predicate", str(sbom), ref],
                ["cosign", "attest", "--yes", "--key", str(keys / (key + ".key")), "--signing-config", str(signing_config),
                 "--type", "vuln", "--predicate", str(vuln), ref],
            ]
            for cmd in steps:
                r = run(cmd, env=env)
                if r.returncode != 0:
                    fail("integration: %s for %s: %s" % (cmd[0] + " " + cmd[1], name, r.stderr[-600:]))
                    return
            rep = json.loads(report.read_text())
            m["critical"] = sum(1 for res in rep.get("Results") or [] for v in res.get("Vulnerabilities") or [] if v.get("Severity") == "CRITICAL")
            m["critical_ids"] = sorted({v["VulnerabilityID"] for res in rep.get("Results") or [] for v in res.get("Vulnerabilities") or [] if v.get("Severity") == "CRITICAL"})
            m["sbom_digest"] = "sha256:" + sha(sbom)
            m["vulnerability_report_digest"] = "sha256:" + sha(vuln)
        r = run(["cosign", "sign", "--yes", "--key", str(keys / (key + ".key")), "--signing-config", str(signing_config), ref], env=env)
        if r.returncode != 0:
            fail("integration: cosign sign %s: %s" % (name, r.stderr[-600:]))
            return
        m["signature_identity"] = "local ephemeral cosign key %s.pub sha256:%s (Sigstore bundle, no Rekor/Fulcio)" % (key, sha(keys / (key + ".pub")))
        material[name] = m

    publish("signed", "fixture")
    publish("critical-cve", "fixture")
    publish("sign-only", "fixture", attest=False)
    publish("wrong-key", "other")
    if failures:
        return out
    if material["signed"]["critical"] != 0 or material["critical-cve"]["critical"] < 1:
        fail("integration: Trivy did not produce 0 critical for signed and >=1 for critical-cve: %r" % material)
        return out
    record("local fixture publish: build+push loopback registry, syft SPDX, trivy 0.74.0 (--severity CRITICAL, offline DB) -> trivy convert cosign-vuln, cosign attest spdxjson+vuln, cosign sign (ephemeral key, offline signing config)", 0,
           "critical-cve fixture findings: %s" % ",".join(material["critical-cve"]["critical_ids"]))

    # Derived fixture policy: only attestor entries and registry prefix may differ.
    prod = policy_doc[0]
    fixture_policy = derive(prod, local_prefix, pub)
    if normalized(fixture_policy, local_prefix) != normalized(prod, prefix):
        fail("integration: derived fixture policy differs from policy.yaml beyond attestor/prefix")
        return out
    gen = work / "kyverno"
    gen.mkdir()
    (gen / "policy.yaml").write_text(yaml.safe_dump(fixture_policy, sort_keys=False))
    out["derived_policy_sha256"] = sha(gen / "policy.yaml")

    def pod_from(src, name, image):
        pod = load_all(root / src)[0] if src else load_all(root / signed_fixture)[0]
        pod = copy.deepcopy(pod)
        pod["metadata"]["name"] = name
        pod["metadata"]["labels"]["agentguard.pingalert.io/admission-fixture"] = name.replace("-release", "")
        pod["spec"]["containers"][0]["image"] = image
        return pod

    resources = {
        "signed-release": pod_from(signed_fixture, "signed-release", "%s@%s" % (repo, digests["signed"])),
        "unsigned-release": pod_from(unsigned_fixture, "unsigned-release", "%s@%s" % (repo, digests["unsigned"])),
        "tag-only-release": pod_from(TESTS + "/tag-only-pod.yaml", "tag-only-release", "%s:signed" % repo),
        "critical-cve-release": pod_from(TESTS + "/critical-cve-pod.yaml", "critical-cve-release", "%s@%s" % (repo, digests["critical-cve"])),
        "sign-only-release": pod_from(None, "sign-only-release", "%s@%s" % (repo, digests["sign-only"])),
        "wrong-key-release": pod_from(None, "wrong-key-release", "%s@%s" % (repo, digests["wrong-key"])),
        "foreign-registry": pod_from(None, "foreign-registry", REGISTRY_IMAGE),
    }
    for name, pod in resources.items():
        (gen / (name + ".yaml")).write_text(yaml.safe_dump(pod, sort_keys=False))
    # tag-only-release references the SIGNED image by tag. Kyverno resolves the tag and
    # reports both an attestation pass and a "missing digest" fail on the verify rule,
    # so that rule is not asserted for it here; require-image-digest must fail and
    # the kyverno apply decision below must be deny.
    denied = ["unsigned-release", "critical-cve-release", "sign-only-release", "wrong-key-release"]
    test = {
        "apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "image-admission-local-fixture"},
        "policies": ["policy.yaml"], "resources": [n + ".yaml" for n in resources],
        "results": [
            {"policy": "image-admission", "rule": RULE_DIGEST, "kind": "Pod", "resources": [n for n in resources if n != "tag-only-release"], "result": "pass"},
            {"policy": "image-admission", "rule": RULE_DIGEST, "kind": "Pod", "resources": ["tag-only-release"], "result": "fail"},
            {"policy": "image-admission", "rule": RULE_REGISTRY, "kind": "Pod", "resources": [n for n in resources if n != "foreign-registry"], "result": "pass"},
            {"policy": "image-admission", "rule": RULE_REGISTRY, "kind": "Pod", "resources": ["foreign-registry"], "result": "fail"},
            {"policy": "image-admission", "rule": RULE_VERIFY, "kind": "Pod", "resources": ["signed-release"], "result": "pass"},
            {"policy": "image-admission", "rule": RULE_VERIFY, "kind": "Pod", "resources": denied, "result": "fail"},
        ],
    }
    (gen / TEST_FILE).write_text(yaml.safe_dump(test, sort_keys=False))
    res = run(["kyverno", "test", str(gen), "-f", TEST_FILE, "--remove-color", "--detailed-results"])
    summary = [l for l in res.stdout.splitlines() if "Test Summary" in l]
    record("kyverno test <derived fixture dir> -f %s (signed allow; unsigned, tag-only, critical-CVE, sign-only, wrong-key, foreign-registry deny)" % TEST_FILE,
           res.returncode, summary[-1].strip() if summary else "")
    bad = table_problems(res.stdout)
    if res.returncode != 0 or bad:
        print(res.stdout[-8000:] + res.stderr[-2000:], file=sys.stderr)
        fail("integration: derived fixture kyverno test failed: %r" % bad)
        return out
    print("PASS integration kyverno test: " + (summary[-1].strip() if summary else ""))

    # Per-resource decision and retained reasons (the rejection evidence).
    expect_reason = {
        "unsigned-release": r"attestors\[0\].*no matching signatures",
        "tag-only-release": r"image-admission/tag-only",
        "critical-cve-release": r"attestations\[1\].*predicate https://cosign\.sigstore\.dev/attestation/vuln/v1",
        "sign-only-release": r"image attestations verification failed",
        "wrong-key-release": r"attestors\[0\].*no matching signatures",
        "foreign-registry": r"image-admission/unapproved-source",
    }
    for name in resources:
        rep = run(["kyverno", "apply", str(gen / "policy.yaml"), "--resource", str(gen / (name + ".yaml")),
                   "--policy-report", "--output-format", "json", "--remove-color"])
        text = rep.stdout
        start_i = text.find("{")
        results = []
        try:
            report = json.loads(text[start_i:]) if start_i >= 0 else {}
            results = report.get("results", [])
        except json.JSONDecodeError:
            # the report may be followed by trailing text; decode the first object only
            report, _ = json.JSONDecoder().raw_decode(text[start_i:])
            results = report.get("results", [])
        failed = [r for r in results if r.get("result") in ("fail", "error")]
        decision = "deny" if failed else "allow"
        reasons = ["%s: %s" % (r.get("rule"), (r.get("message") or "").strip()) for r in failed]
        want = "allow" if name == "signed-release" else "deny"
        if decision != want:
            fail("integration: %s decision %s, want %s (%r)" % (name, decision, want, results))
        if want == "deny" and not re.search(expect_reason[name], " ".join(reasons), re.I):
            fail("integration: %s denied for an unexpected reason: %r" % (name, reasons))
        if want == "allow" and any(r.get("result") != "pass" for r in results if r.get("rule") in (RULE_DIGEST, RULE_REGISTRY, RULE_VERIFY)):
            fail("integration: signed-release did not pass every rule: %r" % results)
        key = name.replace("-release", "")
        m = material.get(key, {})
        image = resources[name]["spec"]["containers"][0]["image"]
        out["decisions"].append({
            "fixture": name,
            "image_digest": image.split("@", 1)[1] if "@" in image else "",
            "image_reference": image,
            "signature_identity": m.get("signature_identity", "none"),
            "sbom_digest": m.get("sbom_digest", ""),
            "vulnerability_report_digest": m.get("vulnerability_report_digest", ""),
            "critical_vulnerabilities": m.get("critical_ids", []),
            "decision": decision,
            "reasons": reasons,
            "rule_results": {r.get("rule"): r.get("result") for r in results},
        })
    record("kyverno apply <derived policy> --resource <each fixture> --policy-report --output-format json", 0 if not failures else 1,
           "per-fixture decision and retained rejection reasons")
    if not failures:
        print("PASS integration decisions: signed-release allow; " + ", ".join("%s deny" % d["fixture"] for d in out["decisions"] if d["decision"] == "deny"))
    out["registry"] = {"image": REGISTRY_IMAGE, "bind": "127.0.0.1 random port", "removed_on_exit": True}
    out["fixture_key"] = {"algorithm": "cosign ECDSA P-256 ephemeral", "public_key_sha256": sha(keys / "fixture.pub"), "private_key": "discarded with temp dir"}
    return out


# ---------------------------------------------------------------- main
integration_out = {}
if "static" in cases:
    static_checks()
if "unit" in cases:
    unit()
if "integration" in cases and not failures:
    integration_out = integration()

if evidence_arg:
    boundary_commit = run(["git", "log", "-1", "--format=%H", "--", *BOUNDARY]).stdout.strip()
    head = run(["git", "rev-parse", "HEAD"]).stdout.strip()
    dirty = run(["git", "status", "--porcelain", "--", *BOUNDARY, *CONSUMED]).stdout.strip()
    kyverno_bin = shutil.which("kyverno") or ""
    toolchain = {
        "kyverno": {"version": tool_version(["kyverno", "version"], r"Version:\s*v?(\S+)"),
                    "git_commit": tool_version(["kyverno", "version"], r"Git commit ID:\s*(\S+)"),
                    "binary_sha256": sha(kyverno_bin) if kyverno_bin else ""},
        "cosign": tool_version(["cosign", "version"], r"GitVersion:\s*v?(\S+)"),
        "syft": tool_version(["syft", "version"], r"Version:\s*(\S+)"),
        "trivy": tool_version(["trivy", "version"], r"Version:\s*(\S+)"),
        "docker": tool_version(["docker", "version", "--format", "{{.Server.Version}}"], r"(\S+)"),
        "python_yaml": yaml.__version__,
    }
    archive = os.environ.get("KYVERNO_ARCHIVE", "")
    checksums = os.environ.get("KYVERNO_CHECKSUMS", "")
    if archive and checksums:
        name = Path(archive).name
        published = [l.split()[0] for l in Path(checksums).read_text().splitlines() if l.strip().endswith("  " + name)]
        toolchain["kyverno"].update({
            "archive": name, "archive_sha256": sha(archive),
            "published_checksum_sha256": published[0] if published else "",
            "checksum_match": bool(published) and published[0] == sha(archive),
            "checksums_txt_sha256": sha(checksums),
            "source": "https://github.com/kyverno/kyverno/releases/download/v1.19.1/" + name,
        })
        bundle = os.environ.get("KYVERNO_CHECKSUMS_BUNDLE", "")
        if bundle:
            ident = "https://github.com/kyverno/kyverno/.github/workflows/release.yaml@refs/tags/v1.19.1"
            v = run(["cosign", "verify-blob", "--bundle", bundle, "--certificate-identity", ident,
                     "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", checksums])
            toolchain["kyverno"]["checksums_sigstore_bundle"] = {"sha256": sha(bundle), "certificate_identity": ident, "verified": v.returncode == 0}
    for tool, pin in PINS.items():
        got = toolchain[tool]["version"] if tool == "kyverno" else toolchain[tool]
        if got != pin:
            fail("evidence: %s version %r != pinned %s" % (tool, got, pin))
    pol_sha = sha(root / POLICY)
    evidence = {
        "schema_version": 1,
        "source_binding": "commit_bound" if not dirty and boundary_commit else "dirty",
        "implementation_commit": boundary_commit,
        "head_commit": head,
        "hosted_ci": "not_run",
        "staging_cluster": "not_available",
        "environment": "staging policy evaluated locally: %s/%s, Kyverno CLI, loopback registry fixture; no staging cluster" % (platform.system().lower(), platform.machine()),
        "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": toolchain,
        "policy": {
            "path": POLICY, "sha256": pol_sha, "name": values["policy"]["name"], "revision": values["policy"]["revision"],
            "mode": "Enforce", "failure_policy": "Fail", "verify_type": "SigstoreBundle",
            "signature_issuer": release["signatureIssuer"],
            "signature_identity_regexp": release["signatureIdentityRegExp"],
            "repository": release["repository"], "repository_bound": release["repositoryBound"],
            "required_attestations": release["requiredAttestations"],
            "vulnerability_scanner": release["vulnerabilityScanner"], "max_scan_age": release["maxScanAge"],
            "kyverno_controller_image": values["kyverno"]["image"],
            "derived_fixture_policy_sha256": integration_out.get("derived_policy_sha256", ""),
            "derived_fixture_policy_changes": ["attestor entries: keyless release.yml identity -> ephemeral fixture public key (ignoreTlog, ignoreSCT)",
                                               "registry prefix: %s -> 127.0.0.1:<port>/agent-guard-admission/" % prefix],
        },
        "decisions": integration_out.get("decisions", []),
        "fixture_images": integration_out.get("fixture_images", {}),
        "fixture_registry": integration_out.get("registry", {}),
        "fixture_key": integration_out.get("fixture_key", {}),
        "commands": commands,
        "result": "pass" if not failures else "fail",
        "failures": failures,
        "blocked_by": [
            "hosted CI has not run: no keyless release.yml-signed digest exists, so admission of 'the signed digest produced by CI' under the production keyless attestor is untested; the allow path is proven only with an ephemeral-key fixture and a policy derived from policy.yaml that swaps only the attestor and registry prefix",
            "no staging cluster: the policy has not been installed or enforced by a Kyverno 1.19.1 admission controller; webhook fail-closed behavior is configured (failurePolicy: Fail) but not exercised",
            "release repository is unbound (no git remote): policy.yaml uses the fail-closed placeholder repository-unset.invalid/agent-guard, which no GitHub identity can match; staging GitOps must bind the real GITHUB_REPOSITORY",
            "repository branch/tag protection for refs/heads/main and refs/tags/v* is not configured or verified",
        ],
        "limitations": [
            "the single-file form (kyverno test <file>) exits non-zero on Kyverno 1.19.1, which requires a directory; the equivalent 'kyverno test deploy/policies/image-admission/tests -f image-admission-test.yaml' is run and must pass",
            "the committed unit test asserts the production verify rule only for denials (unsigned, tag-only, critical-CVE fail closed because no release signature exists); critical-CVE denial by the vulnerability condition itself is proven only in the integration run",
            "the fixture vulnerability attestation is Trivy 0.74.0 --severity CRITICAL output converted with 'trivy convert --format cosign-vuln'; its scanFinishedOn is the conversion time",
            "deploy/helm/platform/values-staging.yaml documents admission in comments only: values.schema.json forbids new top-level keys; staging chart images remain registry.example.invalid placeholders that this policy denies",
            "ci/supply-chain/policy.yaml still says staging_admission: excluded and admission_requires: signature,spdxjson_attestation; it understates the enforced vuln attestation requirement",
            "kind smoke not run (would pull kindest/node and the Kyverno controller images)",
            "ClusterPolicy (kyverno.io/v1) is deprecated in Kyverno 1.19 in favour of ImageValidatingPolicy; it is still served and enforced by 1.19.1",
        ],
        "source_sha256": {p: sha(root / p) for p in BOUNDARY + CONSUMED if p != WORKFLOW or (root / p).is_file()},
    }
    path = root / evidence_arg if not os.path.isabs(evidence_arg) else Path(evidence_arg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(evidence, indent=2) + "\n")
    print("evidence: %s (%s, result=%s)" % (evidence_arg, evidence["source_binding"], evidence["result"]))

if failures:
    raise SystemExit(1)
print("PASS test_image_admission: " + ",".join(cases))
PY
