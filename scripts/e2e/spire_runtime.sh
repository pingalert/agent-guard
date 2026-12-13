#!/usr/bin/env bash
# prove SPIRE 1.15.3 workload identity on one topology.
#
# Usage (repository root):
#   scripts/e2e/spire_runtime.sh --topology <staging|dedicated|hybrid-control|hybrid-dp|local> \
#     --image-server <ref> --image-agent <ref> \
#     --assert-svid-rotation --assert-current-svid-accepted \
#     --assert-expired-svid-rejected-before-execute \
#     --evidence <path> [--kube-context <name>] [--namespace <ns>]
#
# Checks, in order (fail closed):
#   1. arguments: all three --assert-* flags are required;
#   2. pin policy: both images must equal the deploy/images.lock pins exactly (no invented
#      digest, no floating tag) -> exit 2 otherwise;
#   3. evidence path: a hosted topology writes only .local/workload-identity/<topology>.json;
#      local may not write any hosted path -> exit 2 otherwise;
#   4. cluster: the kube context comes only from --kube-context or
#      SPIRE_KUBE_CONTEXT_<TOPOLOGY> (e.g. SPIRE_KUBE_CONTEXT_HYBRID_DP). The current
#      kubectl context is never used. With none configured the run is reported
#      {"status": "blocked"} on stdout, exit 3, and NO evidence is written: a hosted run is
#      never faked;
#   5. in the cluster (namespace --namespace or SPIRE_NAMESPACE, default agent-guard): the
#      spire-server StatefulSet and spire-agent DaemonSet run exactly the pinned images and
#      are ready; the server is healthy; a probe workload (unique name) with a 60s
#      X.509-SVID entry fetches SVID #1, waits for the agent to rotate it (SVID #2, new
#      serial), waits for SVID #1 to expire, then the Tool Gateway verifier and pipeline
#      (go test -tags=integration ... TestSpireTopologyMaterial) must accept SVID #2 and
#      reject expired SVID #1 with 401 before execute. The probe pod, service account and
#      registration entries are deleted by exact name/ID.
#   6. evidence (only when every assertion passed) records topology, images, context name,
#      assertions, source commit and the verification output; accepted=true.
# Exit: 0 pass, 1 an assertion failed, 2 usage/pin/path error, 3 blocked (no cluster).
set -euo pipefail

cd "$(dirname "$0")/../.."
readonly LOCK=deploy/images.lock
readonly EVIDENCE_DIR=.local/workload-identity
readonly HOSTED=(staging dedicated hybrid-control hybrid-dp)

usage() { echo "error: $*" >&2; exit 2; }

topology="" image_server="" image_agent="" evidence="" context="" namespace="${SPIRE_NAMESPACE:-agent-guard}"
a_rotation=0 a_current=0 a_expired=0
while [ $# -gt 0 ]; do
  case "$1" in
    --topology) topology="${2:-}"; shift 2 ;;
    --image-server) image_server="${2:-}"; shift 2 ;;
    --image-agent) image_agent="${2:-}"; shift 2 ;;
    --evidence) evidence="${2:-}"; shift 2 ;;
    --kube-context) context="${2:-}"; shift 2 ;;
    --namespace) namespace="${2:-}"; shift 2 ;;
    --assert-svid-rotation) a_rotation=1; shift ;;
    --assert-current-svid-accepted) a_current=1; shift ;;
    --assert-expired-svid-rejected-before-execute) a_expired=1; shift ;;
    *) usage "unknown argument $1" ;;
  esac
done
[ "$a_rotation$a_current$a_expired" = "111" ] || usage "all of --assert-svid-rotation --assert-current-svid-accepted --assert-expired-svid-rejected-before-execute are required"
case "$topology" in
  staging|dedicated|hybrid-control|hybrid-dp|local) ;;
  *) usage "--topology must be one of staging, dedicated, hybrid-control, hybrid-dp, local" ;;
esac

lock_ref() { sed -n "s/^$1 //p" "$LOCK" | head -n 1; }
pinned_server=$(lock_ref "SPIRE server")
pinned_agent=$(lock_ref "SPIRE agent")
[[ "$pinned_server" =~ ^ghcr\.io/spiffe/spire-server:1\.15\.3@sha256:[0-9a-f]{64}$ ]] || usage "pin policy: $LOCK has no SPIRE 1.15.3 server digest pin"
[[ "$pinned_agent" =~ ^ghcr\.io/spiffe/spire-agent:1\.15\.3@sha256:[0-9a-f]{64}$ ]] || usage "pin policy: $LOCK has no SPIRE 1.15.3 agent digest pin"
[ "$image_server" = "$pinned_server" ] || usage "pin policy: --image-server is not the $LOCK pin ($pinned_server)"
[ "$image_agent" = "$pinned_agent" ] || usage "pin policy: --image-agent is not the $LOCK pin ($pinned_agent)"

[ -n "$evidence" ] || usage "--evidence is required"
hosted=0
for t in "${HOSTED[@]}"; do [ "$t" = "$topology" ] && hosted=1; done
if [ $hosted -eq 1 ]; then
  [ "$evidence" = "$EVIDENCE_DIR/$topology.json" ] || usage "evidence path for $topology must be $EVIDENCE_DIR/$topology.json"
else
  for t in "${HOSTED[@]}"; do
    [ "$evidence" != "$EVIDENCE_DIR/$t.json" ] || usage "evidence: a local run may not write the hosted artifact $EVIDENCE_DIR/$t.json"
  done
fi

var="SPIRE_KUBE_CONTEXT_$(echo "$topology" | tr 'a-z-' 'A-Z_')"
[ -n "$context" ] || context="${!var:-}"
if [ -z "$context" ]; then
  printf '{\n  "status": "blocked",\n  "topology": "%s",\n  "reason": "no cluster configured for %s (--kube-context or %s); hosted SPIRE runs are never faked and no evidence was written"\n}\n' "$topology" "$topology" "$var"
  exit 3
fi

command -v kubectl >/dev/null || { echo "error: kubectl not found" >&2; exit 1; }
command -v go >/dev/null || { echo "error: go not found" >&2; exit 1; }
k() { kubectl --context "$context" -n "$namespace" "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
log() { echo "spire_runtime[$topology]: $*" >&2; }

# 5a. pinned images, readiness, health.
server_image=$(k get statefulset spire-server -o jsonpath='{.spec.template.spec.containers[0].image}')
agent_image=$(k get daemonset spire-agent -o jsonpath='{.spec.template.spec.containers[0].image}')
[ "$server_image" = "$pinned_server" ] || fail "spire-server runs $server_image, not the pin"
[ "$agent_image" = "$pinned_agent" ] || fail "spire-agent runs $agent_image, not the pin"
k rollout status statefulset/spire-server --timeout=240s >&2
k rollout status daemonset/spire-agent --timeout=240s >&2
ss() { k exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@" -socketPath /tmp/spire-server/private/api.sock; }
ss healthcheck >&2 || fail "spire-server healthcheck"

# 5b. probe workload with a short-lived SVID entry (unique names; exact-name cleanup).
suffix=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
probe="spire-probe-$suffix"
tenant="01999999-0000-7000-8000-000000000001"
agent="01999999-0000-7000-8000-0000000000e7"
spiffe="spiffe://platform.local/tenant/$tenant/agent/$agent"
alias_id="spiffe://platform.local/ns/$namespace/probe-nodes-$suffix"
work=$(mktemp -d)
entries=()
cleanup() {
  k delete pod "$probe" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  k delete serviceaccount "$probe" --ignore-not-found >/dev/null 2>&1 || true
  for e in "${entries[@]:-}"; do [ -n "$e" ] && ss entry delete -entryID "$e" >/dev/null 2>&1 || true; done
  rm -rf "$work"
}
trap cleanup EXIT
entry_id() { sed -n 's/^Entry ID *: *//p' | head -n 1; }
cluster="platform-$topology"
[ "$topology" = local ] && cluster="${SPIRE_CLUSTER_NAME:-platform-local}"
entries+=("$(ss entry create -node -spiffeID "$alias_id" -selector "k8s_psat:cluster:$cluster" | entry_id)")
entries+=("$(ss entry create -parentID "$alias_id" -spiffeID "$spiffe" -selector "k8s:ns:$namespace" -selector "k8s:sa:$probe" -x509SVIDTTL 60 -jwtSVIDTTL 60 | entry_id)")
[ -n "${entries[0]}" ] && [ -n "${entries[1]}" ] || fail "registration entries not created"
k create serviceaccount "$probe" >&2
k apply -f - >&2 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $probe
  labels: {app.kubernetes.io/name: spire-probe}
spec:
  serviceAccountName: $probe
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: "$pinned_agent"
      command: ["/opt/spire/bin/spire-agent", "api", "watch", "-socketPath", "/run/spire/agent-sockets/spire-agent.sock"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
      volumeMounts: [{name: sockets, mountPath: /run/spire/agent-sockets, readOnly: true}]
  volumes: [{name: sockets, hostPath: {path: /run/spire/agent-sockets, type: Directory}}]
EOF
k wait --for=condition=Ready "pod/$probe" --timeout=180s >&2
fetch() { k exec "$probe" -- /opt/spire/bin/spire-agent api fetch "$1" "${@:2}" -socketPath /run/spire/agent-sockets/spire-agent.sock -output json; }
serial_of() { python3 -c 'import json,sys,base64,hashlib; d=json.load(open(sys.argv[1])); print(hashlib.sha256(base64.b64decode(d["svids"][0]["x509_svid"])).hexdigest())' "$1"; }
for _ in $(seq 1 60); do fetch x509 >"$work/x509-1.json" 2>/dev/null && break; sleep 2; done
[ -s "$work/x509-1.json" ] || fail "probe never received an X.509-SVID"
first=$(serial_of "$work/x509-1.json")
log "SVID #1 received; waiting for rotation"
rotated=0
for _ in $(seq 1 60); do
  sleep 2
  fetch x509 >"$work/x509-2.json" 2>/dev/null || continue
  if [ "$(serial_of "$work/x509-2.json")" != "$first" ]; then rotated=1; break; fi
done
[ $rotated -eq 1 ] || fail "SVID was not rotated within 120s"
fetch jwt -audience tool-gw >"$work/jwt-2.json"
ss bundle show -format spiffe >"$work/bundle.json"
not_after=$(python3 -c 'import json,sys,base64,subprocess; d=json.load(open(sys.argv[1])); der=base64.b64decode(d["svids"][0]["x509_svid"]); print(subprocess.run(["openssl","x509","-inform","DER","-noout","-enddate"],input=der,capture_output=True,check=True).stdout.decode().split("=",1)[1].strip())' "$work/x509-1.json")
log "rotated; waiting for SVID #1 to expire ($not_after)"
expired=0
for _ in $(seq 1 90); do
  if python3 -c 'import sys,datetime as d; t=d.datetime.strptime(sys.argv[1],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=d.timezone.utc); sys.exit(0 if d.datetime.now(d.timezone.utc)>t else 1)' "$not_after"; then expired=1; break; fi
  sleep 2
done
[ $expired -eq 1 ] || fail "SVID #1 did not expire within 180s"

# 5c. gateway verification (current accepted, expired rejected before execute).
set +e
verify_out=$(SPIRE_TOPOLOGY_MATERIAL="$work" SPIRE_TOPOLOGY="$topology" go test -tags=integration ./internal/exec/toolgw -run '^TestSpireTopologyMaterial$' -count=1 -v 2>&1)
verify_rc=$?
set -e
echo "$verify_out" | grep -E '^(=== RUN|--- |ok|FAIL|PASS)' >&2 || true
[ $verify_rc -eq 0 ] && echo "$verify_out" | grep -q -- '--- PASS: TestSpireTopologyMaterial' || fail "gateway verification failed"

# 6. evidence.
mkdir -p "$(dirname "$evidence")"
python3 - "$evidence" "$topology" "$context" "$namespace" "$pinned_server" "$pinned_agent" "$(git rev-parse HEAD)" <<'PY'
import datetime, json, sys
path, topology, context, namespace, server, agent, commit = sys.argv[1:8]
doc = {
    "environment": topology,
    "spire_version": "1.15.3",
    "server_image": server,
    "agent_image": agent,
    "kube_context": context,
    "namespace": namespace,
    "source_commit": commit,
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "assertions": {
        "svid_rotation": "pass",
        "current_svid_accepted": "pass",
        "expired_svid_rejected_before_execute": "pass",
    },
    "verification": "go test -tags=integration ./internal/exec/toolgw -run ^TestSpireTopologyMaterial$",
    "accepted": True,
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
log "PASS; evidence written to $evidence"
