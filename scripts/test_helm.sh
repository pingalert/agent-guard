#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 6 || $1 != --chart || $3 != --values || $5 != --kubernetes || $6 != 1.35,1.36,1.37 ]]; then
  printf 'usage: %s --chart CHART --values comma-separated-files --kubernetes 1.35,1.36,1.37\n' "$0" >&2
  exit 2
fi
chart=$2
IFS=, read -ra files <<< "$4"
[[ ${#files[@]} == 8 ]] || { printf 'exactly eight canonical values required\n' >&2; exit 2; }
[[ $(helm version --short) == v4.3.0+* ]] || { printf 'Helm 4.3.0 required\n' >&2; exit 1; }
[[ $(kubeconform -v 2>&1) == v0.8.0 ]] || { printf 'kubeconform 0.8.0 required\n' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Kubernetes JSON schemas are pinned to an immutable commit of yannh/kubernetes-json-schema and
# verified by SHA-256 on every run (cached or freshly downloaded). Every built-in kind the chart
# renders has a schema; kubeconform runs without -ignore-missing-schemas, so any other kind or a
# removed API version (no schema exists for it) fails conformance.
schema_commit=a6f9a32d2ccb64b6e4f5b41419b9c2e8ee0cce18
schemas=${KUBECONFORM_SCHEMA_CACHE:-${TMPDIR:-/tmp}/kubeconform-schemas-$schema_commit}
if command -v sha256sum >/dev/null; then sha256() { sha256sum "$1" | cut -d' ' -f1; }; else sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
while read -r sum path; do
  [[ -n $sum ]] || continue
  file=$schemas/$path
  if [[ ! -s $file || $(sha256 "$file") != "$sum" ]]; then
    mkdir -p "$(dirname "$file")"
    curl -fsS --retry 3 --max-time 30 -o "$file" \
      "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$schema_commit/$path"
  fi
  [[ $(sha256 "$file") == "$sum" ]] || { printf 'FAIL: schema checksum mismatch: %s\n' "$path" >&2; exit 1; }
done <<'SUMS'
e0eaddebd677c08aa092b2da2264d86ac4fc34eed112b9fac2945b3f00c1e9b1 v1.35.0-standalone-strict/configmap-v1.json
de761ccb06bd1d2c641fb57397f61b68e7ff53a384f0817ce40e5ded8cee86f3 v1.35.0-standalone-strict/secret-v1.json
8bf019854daed511e7c174896a898173fa65d88ec5937c687a37303d4cc9351b v1.35.0-standalone-strict/service-v1.json
46dc7cc4bec2c9a62400491e2b8057635afbfa6838999c518f7bea5c621a989b v1.35.0-standalone-strict/deployment-apps-v1.json
da78ed86dce07983c3e54c565def2c2e478fd458155ac7cd56cf671e88e16ee2 v1.35.0-standalone-strict/statefulset-apps-v1.json
514d04ed5540a4d6354bff1ace0bd5155c98c58bcd33a030d1500427387fa97f v1.35.0-standalone-strict/job-batch-v1.json
f6324cc464f62228b0418f438d167208e4f86c7e3677ba30f608e79a8b26ba79 v1.35.0-standalone-strict/networkpolicy-networking-v1.json
4e0f63ad84c2bf22565e489d1f4b885ddaa9f6bf7cff1ddd562553760afe4d79 v1.35.0-standalone-strict/ingress-networking-v1.json
8193d6c3561475c6d3d5c44e1faedb1df53905373d904bc17015694326d659cf v1.35.0-standalone-strict/serviceaccount-v1.json
e0eaddebd677c08aa092b2da2264d86ac4fc34eed112b9fac2945b3f00c1e9b1 v1.36.0-standalone-strict/configmap-v1.json
de761ccb06bd1d2c641fb57397f61b68e7ff53a384f0817ce40e5ded8cee86f3 v1.36.0-standalone-strict/secret-v1.json
8bf019854daed511e7c174896a898173fa65d88ec5937c687a37303d4cc9351b v1.36.0-standalone-strict/service-v1.json
3725782fb01e3f27d8be2da565e2d653d7b78bf6debe5440804cea993c87b8f9 v1.36.0-standalone-strict/deployment-apps-v1.json
cfa6579916fc2a1be0deb6372a3c67c3747a212131d0cb7b342d645f65639987 v1.36.0-standalone-strict/statefulset-apps-v1.json
f49fee30367890a492146d63c3c433a7853e9088ebfe9e25cc792ec4b1400f18 v1.36.0-standalone-strict/job-batch-v1.json
f6324cc464f62228b0418f438d167208e4f86c7e3677ba30f608e79a8b26ba79 v1.36.0-standalone-strict/networkpolicy-networking-v1.json
4e0f63ad84c2bf22565e489d1f4b885ddaa9f6bf7cff1ddd562553760afe4d79 v1.36.0-standalone-strict/ingress-networking-v1.json
8193d6c3561475c6d3d5c44e1faedb1df53905373d904bc17015694326d659cf v1.36.0-standalone-strict/serviceaccount-v1.json
fed751af12c2873a7db2b4cd1294c2959497fda8520f1fc8e5d21adf967ad72e v1.37.0-standalone-strict/configmap-v1.json
de761ccb06bd1d2c641fb57397f61b68e7ff53a384f0817ce40e5ded8cee86f3 v1.37.0-standalone-strict/secret-v1.json
8bf019854daed511e7c174896a898173fa65d88ec5937c687a37303d4cc9351b v1.37.0-standalone-strict/service-v1.json
0b64451c0b8c36ea06dfebf952718810ae24a07779fb0ed2a6b03f1cc8735a54 v1.37.0-standalone-strict/deployment-apps-v1.json
05cb2c0c4cb956b1e76ca1b3ecbfc90275b47f210fe5654e084d3c5d4f17eb10 v1.37.0-standalone-strict/statefulset-apps-v1.json
1dbe7c98d227ab2614d85d4e70c2d04872239bb91c4ed30abc2cfadccef40e4b v1.37.0-standalone-strict/job-batch-v1.json
f6324cc464f62228b0418f438d167208e4f86c7e3677ba30f608e79a8b26ba79 v1.37.0-standalone-strict/networkpolicy-networking-v1.json
4e0f63ad84c2bf22565e489d1f4b885ddaa9f6bf7cff1ddd562553760afe4d79 v1.37.0-standalone-strict/ingress-networking-v1.json
8193d6c3561475c6d3d5c44e1faedb1df53905373d904bc17015694326d659cf v1.37.0-standalone-strict/serviceaccount-v1.json
0777f91c4fa08bd3989b6db8c59dad0429a63dec8f59e883ff55c947a14d0d5f v1.35.0-standalone-strict/clusterrole-rbac-v1.json
e2d0471b444cf7ea4fd69d7eba1b16e06215503bfbc650450c2b6ad9b40f863c v1.35.0-standalone-strict/clusterrolebinding-rbac-v1.json
d6adf88a0790ee7c51f240b01712aaafc897fd2212633aa76331c2a38c216789 v1.35.0-standalone-strict/daemonset-apps-v1.json
dfe8fb03b1642f985b57b12edd1727b6867c13ed4b6761ef81bdd51b1d236711 v1.35.0-standalone-strict/role-rbac-v1.json
87ab620d0adddcd2803b92357fce2854af752326df8c5408a7588aae98b3031d v1.35.0-standalone-strict/rolebinding-rbac-v1.json
cc85149054a94bfee52315f4abbe4846023ae878b25a2cb79aa9b80dc2383479 v1.35.0-standalone-strict/validatingwebhookconfiguration-admissionregistration-v1.json
0777f91c4fa08bd3989b6db8c59dad0429a63dec8f59e883ff55c947a14d0d5f v1.36.0-standalone-strict/clusterrole-rbac-v1.json
e44498f0ead69333bf1d066dec35470f8bf54898ec2647c9e60f8396aa26f04a v1.36.0-standalone-strict/clusterrolebinding-rbac-v1.json
1cee9fe50cbcbb91df4fa0eadbef134916c865037a0eba7675d4ae4c8e45a1b9 v1.36.0-standalone-strict/daemonset-apps-v1.json
dfe8fb03b1642f985b57b12edd1727b6867c13ed4b6761ef81bdd51b1d236711 v1.36.0-standalone-strict/role-rbac-v1.json
b12ea4163fc37df2e02192b4291b1b7c28836e3e7665d989dd538bfcffa10076 v1.36.0-standalone-strict/rolebinding-rbac-v1.json
e3119eb8530edcd3b114b653d2291f9c56bd62ba62349db23d6e4c8fc1eb8bda v1.36.0-standalone-strict/validatingwebhookconfiguration-admissionregistration-v1.json
3fd79fbc322d89090be016a046630b6a399941547e7fbf7501645ee379e4fccb v1.37.0-standalone-strict/clusterrole-rbac-v1.json
3f83a2198fe9c178bf742849df9a3fb719fe2f3bb8ef425fee855931dad554cf v1.37.0-standalone-strict/clusterrolebinding-rbac-v1.json
410871aa51ca678b861fddf530925f1fc6c9f38766975cbae3bb113c339fcecc v1.37.0-standalone-strict/daemonset-apps-v1.json
09e6af32ea82c8ed3ca322261d67de0a776ec79da15635a599e43e63afbec4af v1.37.0-standalone-strict/role-rbac-v1.json
005bd663d1ffdf7434209ea0808f9101a537f3d1bbba86c7dc97e062927b7fcf v1.37.0-standalone-strict/rolebinding-rbac-v1.json
e3119eb8530edcd3b114b653d2291f9c56bd62ba62349db23d6e4c8fc1eb8bda v1.37.0-standalone-strict/validatingwebhookconfiguration-admissionregistration-v1.json
9546ed313e622ea84a0ab1ec7ef7e683f05acfbfe97beb746f0b5be6407691df v1.35.0-standalone-strict/resourcequota-v1.json
9546ed313e622ea84a0ab1ec7ef7e683f05acfbfe97beb746f0b5be6407691df v1.36.0-standalone-strict/resourcequota-v1.json
9546ed313e622ea84a0ab1ec7ef7e683f05acfbfe97beb746f0b5be6407691df v1.37.0-standalone-strict/resourcequota-v1.json
SUMS
digest=registry.example.invalid/structural-only@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
app_version=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$chart/Chart.yaml")

# conform validates a rendered stream against all three Kubernetes versions; missing schemas fail.
# PodDisruptionBudget and HorizontalPodAutoscaler have no pinned schema yet (adding one needs a download
# and a SHA-256 line above), so they are the only kinds skipped; deploy/helm/tests/test_control_api_ha.py checks their
# fields. Any other kind without a schema still fails, and the unknown-kind fixture below still proves it.
conform() {
  for version in 1.35 1.36 1.37; do
    kubeconform -strict -summary -skip PodDisruptionBudget,HorizontalPodAutoscaler -kubernetes-version "$version.0" -schema-location "$schemas" <"$1"
  done
}

# to_json converts a rendered multi-document stream to a JSON array using Helm's own YAML parser,
# so structural assertions do not depend on a system YAML library.
mkdir -p "$tmp/tojson/templates"
printf 'apiVersion: v2\nname: render-json\nversion: 0.0.0\n' >"$tmp/tojson/Chart.yaml"
cat >"$tmp/tojson/templates/out.yaml" <<'TPL'
{{- $out := list }}
{{- range regexSplit "(?m)^---[ \t]*$" (.Files.Get "render.yaml") -1 }}
{{- $doc := fromYaml . }}
{{- if hasKey $doc "Error" }}{{ fail (printf "unparseable manifest: %s" $doc.Error) }}{{ end }}
{{- if $doc }}{{ $out = append $out $doc }}{{ end }}
{{- end }}
# {{ toJson $out }}
TPL
to_json() {
  cp "$1" "$tmp/tojson/render.yaml"
  helm template render-json "$tmp/tojson" | sed -n 's/^# \[/[/p' >"$2"
  [[ -s $2 ]] || { printf 'FAIL: could not convert %s to JSON\n' "$1" >&2; exit 1; }
}

# check_render asserts labels, NetworkPolicies, local credentials, airgap disablement and Service
# ports on one rendered topology. Arguments: json topology app_version [ingress].
check_render() {
  python3 - "$@" <<'PY'
import json, sys

path, topology, app_version = sys.argv[1:4]
extra = set(sys.argv[4:])
docs = json.load(open(path))
fail = lambda msg: sys.exit(f"FAIL [{topology}]: {msg}")
by_kind = {}
for d in docs:
    by_kind.setdefault(d["kind"], {})[d["metadata"]["name"]] = d
workloads = {**by_kind.get("Deployment", {}), **by_kind.get("StatefulSet", {}), **by_kind.get("Job", {})}
policies = by_kind.get("NetworkPolicy", {})
# Workloads whose templates are outside this change's scope; they still need NetworkPolicies.
LABEL_EXEMPT = {"outbox-publisher", "platform-migrate"}

def pod_labels(name, w):
    labels = dict((w["spec"]["template"].get("metadata") or {}).get("labels") or {})
    if w["kind"] == "Job":
        labels["batch.kubernetes.io/job-name"] = name  # added to Job pods by the Job controller
    return labels

# Service ports are unique per protocol.
for name, svc in by_kind.get("Service", {}).items():
    seen = [(p["port"], p.get("protocol", "TCP")) for p in svc["spec"]["ports"]]
    if len(seen) != len(set(seen)):
        fail(f"duplicate Service port/protocol on {name}")

# M3: airgap renders no workloads, Services, routes or policies, except the
# namespace-wide no-egress policy (DNS and same-namespace egress only).
AIRGAP_EGRESS = {"podSelector": {}, "policyTypes": ["Egress"], "egress": [
    {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
             "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
     "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
    {"to": [{"podSelector": {}}]}]}
if topology == "airgap":
    for kind in ("Deployment", "StatefulSet", "Job", "Service", "Ingress", "NetworkPolicy", "HorizontalPodAutoscaler", "PodDisruptionBudget"):
        objs = dict(by_kind.get(kind, {}))
        if kind == "NetworkPolicy":
            policy = objs.pop("airgap-default-deny-egress", None)
            if policy is None or policy["spec"] != AIRGAP_EGRESS:
                fail(f"airgap topology must render exactly the airgap-default-deny-egress policy, got {policy and policy['spec']}")
        if objs:
            fail(f"disabled airgap topology rendered {kind} {sorted(objs)}")
    sys.exit(0)

# M4: app version and topology labels on every workload, its pods and every Service; never tenant IDs.
for name, obj in list(workloads.items()) + list(by_kind.get("Service", {}).items()):
    if name in LABEL_EXEMPT:
        continue
    sets = [obj["metadata"].get("labels") or {}]
    if obj["kind"] != "Service":
        sets.append((obj["spec"]["template"].get("metadata") or {}).get("labels") or {})
    for labels in sets:
        if labels.get("app.kubernetes.io/version") != app_version or labels.get("platform.agentguard.pingalert.io/topology") != topology:
            fail(f"{obj['kind']} {name} lacks app.kubernetes.io/version={app_version} / platform.agentguard.pingalert.io/topology={topology}: {labels}")
        if any("tenant" in k.lower() for k in labels):
            fail(f"{obj['kind']} {name} carries a tenant label")

# I3: namespace default-deny plus least-privilege allow policies for every rendered workload.
deny = policies.get("platform-default-deny")
if not deny:
    fail("platform-default-deny NetworkPolicy missing")
if deny["spec"].get("podSelector") != {} or sorted(deny["spec"].get("policyTypes", [])) != ["Egress", "Ingress"] or deny["spec"].get("ingress") or deny["spec"].get("egress"):
    fail("platform-default-deny must select all pods, deny Ingress and Egress, and allow nothing")

def selects(policy, labels):
    sel = policy["spec"].get("podSelector") or {}
    return sel.get("matchLabels") and all(labels.get(k) == v for k, v in sel["matchLabels"].items())

for pname, p in policies.items():
    if pname == "platform-default-deny":
        continue
    spec = p["spec"]
    if not (spec.get("podSelector") or {}).get("matchLabels"):
        fail(f"NetworkPolicy {pname} must select pods by label")
    if sorted(spec.get("policyTypes", [])) != ["Egress", "Ingress"]:
        fail(f"NetworkPolicy {pname} must declare both Ingress and Egress")
    for direction, key in (("ingress", "from"), ("egress", "to")):
        for rule in spec.get(direction) or []:
            if not rule.get("ports") or not rule.get(key):
                fail(f"NetworkPolicy {pname} {direction} rule without explicit peers and ports: {rule}")
            for peer in rule[key]:
                if peer.get("podSelector") == {} and "namespaceSelector" not in peer:
                    fail(f"NetworkPolicy {pname} {direction} peer allows every pod in the namespace")

allowed = {}
for name, w in workloads.items():
    labels = pod_labels(name, w)
    matched = [pn for pn, p in policies.items() if pn != "platform-default-deny" and selects(p, labels)]
    if len(matched) != 1:
        fail(f"workload {name} must be selected by exactly one allow NetworkPolicy, got {matched}")
    allowed[name] = policies[matched[0]]["spec"]

def ingress_sources(spec, port):
    out = set()
    for rule in spec.get("ingress") or []:
        if any(p.get("port") == port for p in rule["ports"]):
            for peer in rule["from"]:
                if "podSelector" in peer and "namespaceSelector" not in peer:
                    labels = peer["podSelector"].get("matchLabels") or {}
                    out.add(labels.get("app") or labels.get("batch.kubernetes.io/job-name"))
                else:
                    out.add("namespace:" + json.dumps(peer.get("namespaceSelector"), sort_keys=True))
    return out

def only(spec, direction):
    return spec.get(direction) or []

# platform-local-app-login is the local tenancy_app login hook (templates/local-app-login.yaml).
for store, port, clients in (("postgres", 5432, {"control-api", "outbox-publisher", "platform-migrate", "platform-local-app-login"}), ("valkey", 6379, {"control-api"})):
    if store not in workloads:
        continue
    spec = allowed[store]
    src = ingress_sources(spec, port)
    if not src or not src <= clients:
        fail(f"{store} ingress sources {src} not a subset of {clients}")
    if any(p.get("port") != port for r in only(spec, "ingress") for p in r["ports"]):
        fail(f"{store} accepts ports other than {port}")
    if only(spec, "egress"):
        fail(f"{store} must have no egress")
# when the login hook renders, postgres admits it on 5432 (it is not just allowed, it is required).
if "postgres" in workloads and "platform-local-app-login" in workloads and "platform-local-app-login" not in ingress_sources(allowed["postgres"], 5432):
    fail("postgres does not admit platform-local-app-login on 5432")
ui_src = ingress_sources(allowed["ui"], 3000)
api_src = ingress_sources(allowed["control-api"], 8080)
# The ingress root is the console's, or the demo UI's when no console renders; the other never admits the controller.
root = "console" if "console" in workloads else "ui"
root_src = ingress_sources(allowed[root], 3000)
other_src = ui_src if root == "console" else set()
# The console admits the ingress controller's namespace and nothing else, on 3000 only.
if root == "console":
    controller = "namespace:" + json.dumps({"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}}, sort_keys=True)
    if root_src - {controller}:
        fail(f"the console admits more than the ingress controller namespace: {sorted(root_src)}")
    console_ports = {p.get("port") for rule in only(allowed["console"], "ingress") for p in rule["ports"]}
    if console_ports - {3000}:
        fail(f"the console admits ports other than 3000: {sorted(console_ports)}")
# the worker no longer reaches control-api, so control-api never admits it.
if "control-api" in workloads and api_src - {"ui", "console", "platform-otel-collector"} - {s for s in api_src if s.startswith("namespace:")}:
    fail(f"control-api ingress sources too broad: {api_src}")
# control-api reads the ObjectStore bucket and credentials from the objectStore Secret.
# the key files and their volume render only for an https:// endpoint (control-api
# refuses a plain-HTTP object store, s3.go), and must be absent otherwise.
if "control-api" in workloads:
    api_pod = workloads["control-api"]["spec"]["template"]["spec"]
    api_env = {e["name"]: e for e in api_pod["containers"][0].get("env", [])}
    bucket_ref = api_env.get("OBJECT_STORE_BUCKET", {}).get("valueFrom", {}).get("secretKeyRef", {})
    store_secret = api_env.get("OBJECT_STORE_SECRET_NAME", {}).get("value")
    if not store_secret or bucket_ref != {"name": store_secret, "key": "bucket"}:
        fail(f"control-api OBJECT_STORE_BUCKET must be secretKeyRef {{name: objectStore.secretName, key: bucket}}, got {bucket_ref}")
    https_store = str(api_env.get("OBJECT_STORE_ENDPOINT", {}).get("value", "")).startswith("https://")
    objects_vol = [v for v in api_pod.get("volumes", []) if v.get("name") == "control-api-objects"]
    key_paths = (("OBJECT_STORE_ACCESS_KEY_FILE", "/var/run/secrets/control-api-objects/access-key"), ("OBJECT_STORE_SECRET_KEY_FILE", "/var/run/secrets/control-api-objects/secret-key"))
    if https_store:
        if len(objects_vol) != 1 or objects_vol[0].get("secret", {}).get("secretName") != store_secret or \
                sorted(i["key"] for i in objects_vol[0]["secret"].get("items", [])) != ["access-key", "secret-key"]:
            fail("control-api object-store credentials must be the objectStore Secret's access-key and secret-key")
        for name, path in key_paths:
            if api_env.get(name, {}).get("value") != path:
                fail(f"control-api {name} must be {path}")
    else:
        if objects_vol or any(name in api_env for name, _ in key_paths):
            fail("control-api renders object-store key files for a plain-HTTP endpoint (boot refusal)")
# the Temporal frontend admits exactly the worker, its bootstrap Job, control-api and
# its own cluster members on 7233.
if "temporal" in workloads:
    temporal_src = ingress_sources(allowed["temporal"], 7233)
    if temporal_src != {"worker-temporal", "temporal-bootstrap", "control-api", "temporal"}:
        fail(f"temporal 7233 ingress sources {sorted(temporal_src)} != control-api, temporal, temporal-bootstrap, worker-temporal")
if any(s.startswith("namespace:") for s in other_src):
    fail("the demo UI admits the ingress controller namespace while the console serves the ingress root")
if "ingress" in extra:
    if not any(s.startswith("namespace:") for s in root_src) or not any(s.startswith("namespace:") for s in api_src):
        fail(f"ingress enabled but {root}/control-api do not admit the ingress controller namespace")
elif any(s.startswith("namespace:") for s in root_src | api_src):
    fail(f"ingress disabled but {root}/control-api admit an ingress controller namespace")
for name, spec in allowed.items():
    if name in ("postgres", "valkey"):
        continue
    dns = [r for r in only(spec, "egress") if any(p.get("port") == 53 for p in r["ports"])]
    if not dns:
        fail(f"{name} lacks DNS egress")

# I1: local/ci provide generated local-only store credentials; no other topology renders them.
secrets = by_kind.get("Secret", {})
generated = {n for n, s in secrets.items() if (s["metadata"].get("annotations") or {}).get("platform.agentguard.pingalert.io/generated") == "local-only"}
if topology in ("local", "ci"):
    # the migrate Job's superuser DSN, and (with OIDC rendered) the local OIDC client Secret.
    want = {"postgres-credentials", "valkey-credentials", "control-api-credentials", "platform-migrate-credentials"}
    if topology == "local":
        want.add("oidc-client-secret")
    if generated != want:
        fail(f"local-only generated credentials {sorted(generated)} != {sorted(want)}")
    for n in want:
        if not secrets[n].get("data"):
            fail(f"generated Secret {n} has no data")
elif generated:
    fail(f"non-local topology rendered generated credentials {sorted(generated)}")
PY
}

# absent fails when the pattern matches (a bare `! grep` never trips `set -e`).
absent() {
  if grep -Eq "$1" "$2"; then
    printf 'FAIL: unexpected match for %s in %s\n' "$1" "$2" >&2; exit 1
  fi
}

reject() {
  local name=$1
  shift
  if helm template platform "$chart" -f "${files[0]}" "$@" >"$tmp/rejected" 2>&1; then
    printf 'FAIL: %s unexpectedly rendered\n' "$name" >&2
    exit 1
  fi
  printf 'PASS reject %s\n' "$name"
}

expect_monitor() {
  helm template platform "$chart" -f "${files[0]}" --api-versions monitoring.coreos.com/v1/ServiceMonitor --set telemetry.enabled=true --set telemetry.egressEndpoint=https://collector.example.org/v1/traces --set telemetry.allowedEgressHosts={collector.example.org} >"$tmp/monitor"
  grep -q 'kind: ServiceMonitor' "$tmp/monitor"
}

publisher_flags=(--set outboxPublisher.enabled=true --set-string outboxPublisher.image="$digest" --set-string outboxPublisher.secretName=outbox-credentials --set-string outboxPublisher.sinkURL=https://sink.example.org --set-string outboxPublisher.sinkAllowedHost=sink.example.org)

# Stages run in parallel (HELM_TEST_JOBS at a time, default 8). Each stage runs in its own subshell
# with a private scratch directory; its stdout and stderr go to files and are replayed in stage
# order, so the output is deterministic. The first failing stage (in order) fails the script with
# its exit status; later stages' output is not printed.
canonical() {
  local file=$1
  topology=$(sed -n 's/^topology: *//p' "$file")
  helm lint "$chart" -f "$file" >"$tmp/lint"
  helm template platform "$chart" -f "$file" >"$tmp/render"
  to_json "$tmp/render" "$tmp/render.json"
  check_render "$tmp/render.json" "$topology" "$app_version"
  conform "$tmp/render"
  if grep -Eq '^  name: (outbox-publisher|platform-migrate)$' "$tmp/render"; then
    printf 'disabled publisher or migration rendered: %s\n' "$file" >&2; exit 1
  fi
  absent 'name: (quality|governance)|path: /(quality|governance)' "$tmp/render"
  if [[ $topology == airgap ]]; then
    # Disconnected installation is excluded: enabling any workload on the airgap stub fails render.
    if helm template platform "$chart" -f "$file" "${publisher_flags[@]}" >"$tmp/enabled" 2>&1; then
      printf 'FAIL: airgap stub rendered an enabled publisher\n' >&2; exit 1
    fi
    printf 'PASS canonical %s (disabled stub; publisher enablement rejected)\n' "$file"
    return 0
  fi
  helm template platform "$chart" -f "$file" "${publisher_flags[@]}" >"$tmp/enabled"
  grep -q "image: \"$digest\"" "$tmp/enabled"
  grep -q 'name: OUTBOX_TENANT_ID' "$tmp/enabled"
  grep -q 'name: "outbox-credentials"' "$tmp/enabled"
  absent 'name: outbox-publisher.*route' "$tmp/enabled"
  to_json "$tmp/enabled" "$tmp/enabled.json"
  # control-api may autoscale in prod-saas; the publisher stays a singleton, so no HPA may target it.
  [[ $(jq '[.[] | select(.kind == "HorizontalPodAutoscaler" and .spec.scaleTargetRef.name == "outbox-publisher")] | length' "$tmp/enabled.json") == 0 ]] || { printf 'publisher autoscaled: %s\n' "$file" >&2; exit 1; }
  [[ $(jq '[.[] | select(.kind == "Deployment" and .metadata.name == "outbox-publisher")] | length' "$tmp/enabled.json") == 1 ]] || { printf 'publisher count incorrect: %s\n' "$file" >&2; exit 1; }
  [[ $(jq '[.[] | select(.kind == "NetworkPolicy" and .metadata.name == "outbox-publisher")] | length' "$tmp/enabled.json") == 1 ]] || { printf 'publisher NetworkPolicy missing: %s\n' "$file" >&2; exit 1; }
  check_render "$tmp/enabled.json" "$topology" "$app_version"
  conform "$tmp/enabled"
  printf 'PASS canonical %s (publisher off/on)\n' "$file"
}

stage_ingress() {
staging=${files[2]}
helm template platform "$chart" -f "$staging" --set ingress.enabled=true >"$tmp/ingress"
grep -q '^kind: Ingress$' "$tmp/ingress"
to_json "$tmp/ingress" "$tmp/ingress.json"
check_render "$tmp/ingress.json" staging "$app_version" ingress
conform "$tmp/ingress"
printf 'PASS ingress-enabled render %s\n' "$staging"
}

stage_console_off() {
# The console disabled (the rollback): no console object and the demo UI at the root, in every rendered topology
# and with the ingress on.
local file topology staging=
for file in "${files[@]}"; do
  topology=$(sed -n 's/^topology: *//p' "$file")
  [[ $topology == staging ]] && staging=$file
  [[ $topology == airgap ]] && continue
  helm template platform "$chart" -f "$file" --set console.enabled=false >"$tmp/console-off"
  absent '^  name: console$' "$tmp/console-off"
  to_json "$tmp/console-off" "$tmp/console-off.json"
  check_render "$tmp/console-off.json" "$topology" "$app_version"
  conform "$tmp/console-off"
done
[[ -n $staging ]] || { printf 'FAIL: no values file with topology staging\n' >&2; exit 1; }
helm template platform "$chart" -f "$staging" --set console.enabled=false --set ingress.enabled=true >"$tmp/console-off-ingress"
absent '^  name: console$' "$tmp/console-off-ingress"
to_json "$tmp/console-off-ingress" "$tmp/console-off-ingress.json"
check_render "$tmp/console-off-ingress.json" staging "$app_version" ingress
conform "$tmp/console-off-ingress"
printf 'PASS console-disabled renders\n'
}

stage_negative() {
# Negative conformance fixtures: removed API versions and unknown kinds have no schema and fail.
conform_rejects() {
  local name=$1
  cat >"$tmp/negative"
  if conform "$tmp/negative" >"$tmp/negative.out" 2>&1; then
    printf 'FAIL: kubeconform accepted %s\n' "$name" >&2; cat "$tmp/negative.out" >&2; exit 1
  fi
  printf 'PASS conformance rejects %s\n' "$name"
}
conform_rejects removed-apps-v1beta1-deployment <<'YAML'
apiVersion: apps/v1beta1
kind: Deployment
metadata:
  name: removed
spec:
  template:
    spec:
      containers:
        - name: c
          image: registry.example.invalid/c@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
YAML
conform_rejects removed-extensions-v1beta1-ingress <<'YAML'
apiVersion: extensions/v1beta1
kind: Ingress
metadata:
  name: removed
spec:
  backend:
    serviceName: ui
    servicePort: 3000
YAML
conform_rejects unknown-kind <<'YAML'
apiVersion: example.invalid/v1
kind: Widget
metadata:
  name: unknown
YAML
}

stage_rejects() {
reject unknown-value --set unknownChartSetting=true
reject unknown-idp-key --set idp.bogus=1
reject unknown-idp-mock-key --set idp.mock.bogus=1
reject unknown-session-key --set session.bogus=1
reject unknown-session-cookie-key --set session.cookie.bogus=1
reject unknown-scim-key --set scim.bogus=1
reject unknown-scim-ingress-key --set scim.ingress.bogus=1
reject unknown-secret-provider-key --set secretProvider.bogus=1
reject pack-without-dependency --set modules.quality.enabled=true
reject invalid-topology --set topology=invalid
reject tag-only --set controlApi.image=example.org/api:latest
reject missing-secret --set controlApi.secretName=
reject unsupported-api --set kubeVersion=1.34
reject telemetry-host --set telemetry.enabled=true --set telemetry.egressEndpoint=https://other.example.org --set telemetry.allowedEgressHosts={wrong.example.org}
reject migration-tag --set migrations.enabled=true --set migrations.image=example.org/migrate:latest --set migrations.secretName=ddl
reject migration-secret --set migrations.enabled=true --set-string migrations.image="$digest" --set migrations.secretName=
reject local-credentials-outside-local --set topology=staging --set postgres.enabled=false --set valkey.enabled=false
}

stage_airgap() {
airgap=${files[7]}
# Each fixture is otherwise valid, so the only failure is the airgap disabled-stub rule.
airgap_reject() {
  local name=$1 key=$2
  shift 2
  if helm template platform "$chart" -f "$airgap" "$@" >"$tmp/rejected" 2>&1; then
    printf 'FAIL: airgap stub accepted %s\n' "$name" >&2; exit 1
  fi
  grep -q "at '/$key/enabled': value must be false" "$tmp/rejected" || { printf 'FAIL: airgap %s rejected for another reason\n' "$name" >&2; cat "$tmp/rejected" >&2; exit 1; }
  printf 'PASS reject airgap %s\n' "$name"
}
airgap_reject ingress ingress --set ingress.enabled=true
airgap_reject migrations migrations --set migrations.enabled=true --set-string migrations.image="$digest" --set migrations.secretName=ddl
airgap_reject telemetry telemetry --set telemetry.enabled=true --set telemetry.egressEndpoint=https://collector.example.org/v1/traces --set telemetry.allowedEgressHosts={collector.example.org}
airgap_reject publisher outboxPublisher "${publisher_flags[@]}"
# the airgap no-egress policy is mandatory and exact. Each mutation of the
# real airgap render -- a changed spec, a missing policy, any other NetworkPolicy -- must fail M3.
helm template platform "$chart" -f "$airgap" >"$tmp/airgap"
to_json "$tmp/airgap" "$tmp/airgap.json"
check_render "$tmp/airgap.json" airgap "$app_version"
airgap_policy_reject() {
  local name=$1 expect=$2
  python3 - "$tmp/airgap.json" "$tmp/airgap-$name.json" "$name" <<'PY'
import copy, json, sys
src, dst, edit = sys.argv[1:4]
docs = json.load(open(src))
pol = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "airgap-default-deny-egress")
spec = pol["spec"]
if edit == "egress-anywhere":
    spec["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
elif edit == "ingress-type":
    spec["policyTypes"] = ["Ingress", "Egress"]
elif edit == "narrowed-selector":
    spec["podSelector"] = {"matchLabels": {"app": "control-api"}}
elif edit == "dns-port":
    spec["egress"][0]["ports"][0]["port"] = 5353
elif edit == "missing":
    docs.remove(pol)
elif edit == "extra-policy":
    extra = copy.deepcopy(pol)
    extra["metadata"]["name"] = "allow-site"
    extra["spec"]["egress"] = [{}]
    docs.append(extra)
else:
    sys.exit(f"unknown mutation {edit}")
json.dump(docs, open(dst, "w"))
PY
  if check_render "$tmp/airgap-$name.json" airgap "$app_version" 2>"$tmp/airgap-$name.err"; then
    printf 'FAIL: airgap accepted mutated policy %s\n' "$name" >&2; exit 1
  fi
  grep -qF "$expect" "$tmp/airgap-$name.err" || { printf 'FAIL: airgap %s rejected for another reason\n' "$name" >&2; cat "$tmp/airgap-$name.err" >&2; exit 1; }
  printf 'PASS reject airgap policy %s\n' "$name"
}
for mutation in egress-anywhere ingress-type narrowed-selector dns-port missing; do
  airgap_policy_reject "$mutation" "must render exactly the airgap-default-deny-egress policy"
done
airgap_policy_reject extra-policy "disabled airgap topology rendered NetworkPolicy ['allow-site']"
}

stage_no_dataplane() {
# no data-plane setting or object renders from the platform or dataplane chart.
python3 -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/helm/no_dataplane_render_test.py" >"$tmp/no-dataplane.log" 2>&1 \
  || { cat "$tmp/no-dataplane.log" >&2; printf 'FAIL: no-dataplane renders\n' >&2; exit 1; }
printf 'PASS no-dataplane renders\n'
}

stage_ops_jobs() {
# the ops-jobs render tests (the audit-archive CronJobs and the logical backup CronJob).
python3 -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/helm/ops_jobs_render_test.py" >"$tmp/ops-jobs.log" 2>&1 \
  || { cat "$tmp/ops-jobs.log" >&2; printf 'FAIL: ops-jobs renders\n' >&2; exit 1; }
printf 'PASS ops-jobs renders\n'
}

stage_shadow_sync() {
# the scheduled shadow-agent discovery CronJob's and control-api's shadow settings' render tests.
python3 -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/helm/shadow_sync_render_test.py" >"$tmp/shadow-sync.log" 2>&1 \
  || { cat "$tmp/shadow-sync.log" >&2; printf 'FAIL: shadow-sync renders\n' >&2; exit 1; }
printf 'PASS shadow-sync renders\n'
}

stage_event_subscriptions() {
# Tenant event subscriptions (control-api's allow-list, the publisher's webhook delivery) and tool-gw's trusted issuers.
python3 -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/helm/event_subscriptions_render_test.py" >"$tmp/event-subscriptions.log" 2>&1 \
  || { cat "$tmp/event-subscriptions.log" >&2; printf 'FAIL: event-subscriptions renders\n' >&2; exit 1; }
printf 'PASS event-subscriptions renders\n'
}

stage_migration() {
helm template platform "$chart" -f "${files[0]}" --set migrations.enabled=true --set-string migrations.image="$digest" --set migrations.secretName=ddl >"$tmp/migration"
grep -q 'name: platform-migrate' "$tmp/migration"
grep -q 'name: ddl-credential' "$tmp/migration"
grep -q "image: \"$digest\"" "$tmp/migration"
to_json "$tmp/migration" "$tmp/migration.json"
check_render "$tmp/migration.json" local "$app_version"
conform "$tmp/migration"
}

stage_telemetry() {
helm template platform "$chart" -f "${files[0]}" --set telemetry.enabled=true --set telemetry.egressEndpoint=https://collector.example.org/v1/traces --set telemetry.allowedEgressHosts={collector.example.org} >"$tmp/telemetry"
grep -q 'name: platform-otel-collector' "$tmp/telemetry"
grep -q 'kind: NetworkPolicy' "$tmp/telemetry"
absent 'kind: ServiceMonitor' "$tmp/telemetry"
to_json "$tmp/telemetry" "$tmp/telemetry.json"
check_render "$tmp/telemetry.json" local "$app_version"
conform "$tmp/telemetry"
expect_monitor
}

stage_temporal() {
helm template platform "$chart" -f "${files[0]}" --set temporal.enabled=true --set temporal.server.enabled=true --set-string temporal.worker.image="$digest" >"$tmp/temporal"
grep -q 'name: temporal' "$tmp/temporal"
grep -q 'app: control-api' "$tmp/temporal"
to_json "$tmp/temporal" "$tmp/temporal.json"
check_render "$tmp/temporal.json" local "$app_version"
conform "$tmp/temporal"
}

jobs_max=${HELM_TEST_JOBS:-8}
[[ $jobs_max =~ ^[1-9][0-9]*$ ]] || { printf 'HELM_TEST_JOBS must be a positive integer\n' >&2; exit 2; }
names=() pids=()
start_stage() {
  local n=${#names[@]}
  names+=("$1")
  shift
  while (( $(jobs -rp | wc -l) >= jobs_max )); do sleep 0.2; done
  (
    trap - EXIT
    set -e
    shared=$tmp
    tmp=$shared/stage$n
    mkdir -p "$tmp/tojson"
    cp -R "$shared/tojson/." "$tmp/tojson"
    "$@"
  ) >"$tmp/stage$n.out" 2>"$tmp/stage$n.err" &
  pids+=($!)
}
for file in "${files[@]}"; do start_stage "canonical $file" canonical "$file"; done
start_stage ingress stage_ingress
start_stage console-off stage_console_off
start_stage no-dataplane stage_no_dataplane
start_stage ops-jobs stage_ops_jobs
start_stage shadow-sync stage_shadow_sync
start_stage event-subscriptions stage_event_subscriptions
start_stage negative stage_negative
start_stage rejects stage_rejects
start_stage airgap stage_airgap
start_stage migration stage_migration
start_stage telemetry stage_telemetry
start_stage temporal stage_temporal
for i in "${!pids[@]}"; do
  rc=0
  wait "${pids[$i]}" || rc=$?
  cat "$tmp/stage$i.out"
  cat "$tmp/stage$i.err" >&2
  if (( rc != 0 )); then
    printf 'FAIL: stage %s exited %s\n' "${names[$i]}" "$rc" >&2
    kill "${pids[@]:$((i + 1))}" 2>/dev/null || true
    wait 2>/dev/null || true
    exit "$rc"
  fi
done
printf 'PASS migrations and telemetry fixtures\n'
