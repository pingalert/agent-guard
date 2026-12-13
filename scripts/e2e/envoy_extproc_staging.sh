#!/usr/bin/env bash
# prove Envoy 1.39.1 + real ext_proc parity and deny-before-upstream in staging.
#
# Usage:
#   scripts/e2e/envoy_extproc_staging.sh --namespace model-gw \
#     --values deploy/helm/platform/values-staging.yaml --image <images.lock Envoy pin> \
#     --assert-real-ext-proc --assert-deny-before-upstream \
#     --evidence .local/envoy-ai-gw/staging.json
#
# Staging is never faked. The script refuses to run (exit 3, BLOCKED, no evidence written)
# unless the staging operator supplies STAGING_KUBECONFIG plus the endpoints and synthetic
# tokens TestStagingEnvoyRealExtProcParityAndDenyBeforeUpstream needs (STAGING_ENVOY_URL,
# STAGING_GO_PROXY_URL, STAGING_BEARER_TOKEN, STAGING_LOW_BUDGET_TOKEN), and unless the
# committed fragment enables exec.models.envoy for the staging render. It never runs the Helm
# values or OpenAPI composers. Exit codes: 0 pass, 1 failure or dirty tree, 2 usage/pin error,
# 3 BLOCKED.
set -euo pipefail

namespace=""
values=""
image=""
assert_real=0
assert_deny=0
evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --namespace) namespace="${2:-}"; shift 2 ;;
    --values) values="${2:-}"; shift 2 ;;
    --image) image="${2:-}"; shift 2 ;;
    --assert-real-ext-proc) assert_real=1; shift ;;
    --assert-deny-before-upstream) assert_deny=1; shift ;;
    --evidence) evidence="${2:-}"; shift 2 ;;
    *) echo "envoy_extproc_staging: unknown argument $1" >&2; exit 2 ;;
  esac
done

root="$(git rev-parse --show-toplevel)"
cd "$root"

pin="$(awk '$1 == "Envoy" { print $2 }' deploy/images.lock)"
if [ -z "$pin" ] || [ "$image" != "$pin" ]; then
  echo "envoy_extproc_staging: --image must be the exact deploy/images.lock Envoy pin ($pin); got '$image'" >&2
  exit 2
fi
if [ "$assert_real" != 1 ] || [ "$assert_deny" != 1 ]; then
  echo "envoy_extproc_staging: --assert-real-ext-proc and --assert-deny-before-upstream are both required" >&2
  exit 2
fi
if [ "$values" != "deploy/helm/platform/values-staging.yaml" ] || [ -z "$namespace" ] || [ -z "$evidence" ]; then
  echo "envoy_extproc_staging: --namespace, --evidence and --values deploy/helm/platform/values-staging.yaml are required" >&2
  exit 2
fi

missing=()
for var in STAGING_KUBECONFIG STAGING_ENVOY_URL STAGING_GO_PROXY_URL STAGING_BEARER_TOKEN STAGING_LOW_BUDGET_TOKEN; do
  if [ -z "${!var:-}" ]; then
    missing+=("$var")
  fi
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "BLOCKED: envoy_extproc_staging: no staging target (${missing[*]} unset). Staging also needs control-api with the ext_proc gRPC listener mounted. No evidence written." >&2
  exit 3
fi
if ! grep -qE '^      enabled: true$' deploy/helm/platform/values-fragments/envoy-ai-gw.yaml; then
  echo "BLOCKED: envoy_extproc_staging: exec.models.envoy.enabled is false in the committed fragment; a reviewed change must enable it for the staging rollout. No evidence written." >&2
  exit 3
fi
for tool in kubectl helm go python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "BLOCKED: envoy_extproc_staging: $tool is not installed. No evidence written." >&2
    exit 3
  fi
done

dirty="$(git status --porcelain --untracked-files=all | awk -v ev="$evidence" '{ path = substr($0, 4) } path != ev { print }')"
if [ -n "$dirty" ]; then
  echo "envoy_extproc_staging: working tree is dirty; commit first:" >&2
  echo "$dirty" >&2
  exit 1
fi

# The running staging Envoy must be the pinned image.
running="$(kubectl --kubeconfig "$STAGING_KUBECONFIG" -n "$namespace" get pods -l app=envoy-ai-gw \
  -o jsonpath='{.items[0].status.containerStatuses[0].imageID}')"
case "$running" in
  *"${pin#*@}") ;;
  *) echo "envoy_extproc_staging: staging Envoy runs '$running', not $pin" >&2; exit 1 ;;
esac
version="$(kubectl --kubeconfig "$STAGING_KUBECONFIG" -n "$namespace" exec deployment/envoy-ai-gw -c envoy -- /usr/local/bin/envoy --version)"
case "$version" in
  */1.39.1/*) ;;
  *) echo "envoy_extproc_staging: staging Envoy is not 1.39.1: $version" >&2; exit 1 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
log="$work/go-test.log"
test_cmd=(go test -tags=staging ./internal/exec/modelgw/extproc -run '^TestStagingEnvoyRealExtProcParityAndDenyBeforeUpstream$' -count=1 -v)
set +e
"${test_cmd[@]}" >"$log" 2>&1
rc=$?
set -e
tail -n 40 "$log"
if [ "$rc" != 0 ]; then
  echo "envoy_extproc_staging: staging test failed (exit $rc); no evidence written" >&2
  exit 1
fi

mkdir -p "$(dirname "$evidence")"
EVIDENCE="$evidence" LOG="$log" PIN="$pin" VERSION="$version" RUNNING="$running" NAMESPACE="$namespace" TEST_CMD="${test_cmd[*]}" python3 - <<'PY'
import datetime, hashlib, json, os, subprocess

def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

evidence = {
    "environment": "staging",
    "namespace": os.environ["NAMESPACE"],
    "source_binding": "commit_bound",
    "implementation_commit": subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip(),
    "source_tree_dirty": False,
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "envoy_image": os.environ["PIN"],
    "envoy_image_running": os.environ["RUNNING"],
    "envoy_version": os.environ["VERSION"],
    "go_test_command": os.environ["TEST_CMD"],
    "go_test_exit": 0,
    "go_test_log_sha256": sha(os.environ["LOG"]),
}
with open(os.environ["EVIDENCE"], "w") as fh:
    json.dump(evidence, fh, indent=2)
    fh.write("\n")
PY
