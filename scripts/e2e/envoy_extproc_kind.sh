#!/usr/bin/env bash
# start the pinned Envoy 1.39.1 in kind in front of model-gw, route requests
# through the real ext_proc gRPC connection, and write commit-bound evidence.
#
# Usage:
#   scripts/e2e/envoy_extproc_kind.sh --image <images.lock Envoy pin> --assert-real-ext-proc \
#     --evidence .local/envoy-ai-gw/kind.json
#
# The work is done by TestKindStartsEnvoy1391AndExtProcParity (build tag kind): it creates a
# uniquely named kind cluster from the pinned node image (deleted by exact name afterwards, or
# reuses ENVOY_KIND_CLUSTER), deploys the chart-rendered Envoy workload, and proves parity,
# deny-before-upstream, fail-closed timeout/outage and the flag-off rollback. This script only
# validates the pin, requires a clean tree, runs that test once, and writes the evidence. It
# never runs the Helm values or OpenAPI composers. Exit codes: 0 pass, 1 test failure or dirty
# tree, 2 usage/pin error, 3 missing tool (BLOCKED).
set -euo pipefail

image=""
assert_real=0
evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image="${2:-}"; shift 2 ;;
    --assert-real-ext-proc) assert_real=1; shift ;;
    --evidence) evidence="${2:-}"; shift 2 ;;
    *) echo "envoy_extproc_kind: unknown argument $1" >&2; exit 2 ;;
  esac
done

root="$(git rev-parse --show-toplevel)"
cd "$root"

pin="$(awk '$1 == "Envoy" { print $2 }' deploy/images.lock)"
if [ -z "$pin" ] || [ "$image" != "$pin" ]; then
  echo "envoy_extproc_kind: --image must be the exact deploy/images.lock Envoy pin ($pin); got '$image'" >&2
  exit 2
fi
if [ "$assert_real" != 1 ]; then
  echo "envoy_extproc_kind: --assert-real-ext-proc is required (a fake ext_proc client is not evidence)" >&2
  exit 2
fi
if [ -z "$evidence" ] || [ "${evidence#/}" != "$evidence" ] || [ "${evidence#*..}" != "$evidence" ]; then
  echo "envoy_extproc_kind: --evidence must be a repository-relative path" >&2
  exit 2
fi
for tool in docker kind kubectl helm go python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "BLOCKED: envoy_extproc_kind: $tool is not installed; Envoy cannot be started in kind" >&2
    exit 3
  fi
done

# Evidence is commit-bound: refuse a dirty tree (only the exact evidence path may differ).
dirty="$(git status --porcelain --untracked-files=all | awk -v ev="$evidence" '{ path = substr($0, 4) } path != ev { print }')"
if [ -n "$dirty" ]; then
  echo "envoy_extproc_kind: working tree is dirty; commit first:" >&2
  echo "$dirty" >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
report="$work/report.json"
log="$work/go-test.log"
test_cmd=(go test -tags=kind ./internal/exec/modelgw/extproc -run '^TestKindStartsEnvoy1391AndExtProcParity$' -count=1 -v -timeout 30m)

set +e
ENVOY_EXTPROC_REPORT="$report" "${test_cmd[@]}" >"$log" 2>&1
rc=$?
set -e
tail -n 60 "$log"
if [ "$rc" != 0 ]; then
  echo "envoy_extproc_kind: TestKindStartsEnvoy1391AndExtProcParity failed (exit $rc); no evidence written" >&2
  exit 1
fi
if [ ! -s "$report" ]; then
  echo "envoy_extproc_kind: test passed but produced no observation report; no evidence written" >&2
  exit 1
fi

mkdir -p "$(dirname "$evidence")"
EVIDENCE="$evidence" REPORT="$report" LOG="$log" PIN="$pin" TEST_CMD="${test_cmd[*]}" python3 - <<'PY'
import datetime, hashlib, json, os, platform, subprocess

def out(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

observed = json.load(open(os.environ["REPORT"]))
pin = os.environ["PIN"]
checks = {
    "envoy_1_39_1_running": "/1.39.1/" in observed["envoy_version"],
    "pinned_digest_running": observed["image_digest_observed"] == pin.split("@", 1)[1],
    "real_ext_proc_streams": observed["ext_proc_streams"] > 0,
    "allow_parity_direct_complete": observed["parity_direct_complete"],
    "allow_parity_go_proxy": observed["parity_go_proxy"],
    "deny_before_upstream": observed["upstream_sentinel_hits"] == 0 and observed["provider_calls_on_deny"] == 0,
    "deny_statuses": observed["deny_statuses"] == {"budget_exceeded": 429, "unauthenticated": 401, "unknown_route": 404},
    "timeout_fails_closed": observed["ext_proc_timeout_status"] >= 500,
    "ext_proc_outage_fails_closed": observed["ext_proc_down_status"] >= 500,
    "rollback_flag_off": observed["rollback_flag_off_renders_no_envoy"] and observed["rollback_flag_off_go_proxy_parity"],
}
if not all(checks.values()):
    raise SystemExit("observation report fails an assertion: %s" % [k for k, v in checks.items() if not v])

files = [
    "internal/exec/modelgw/extproc/server.go",
    "internal/exec/modelgw/extproc/codec.go",
    "internal/exec/modelgw/extproc/register.go",
    "internal/exec/modelgw/extproc/server_test.go",
    "internal/exec/modelgw/extproc/contract_test.go",
    "internal/exec/modelgw/extproc/register_test.go",
    "internal/exec/modelgw/extproc/parity_integration_test.go",
    "internal/exec/modelgw/extproc/kind_envoy_test.go",
    "internal/exec/modelgw/extproc/testdata/extproc-check-request.json",
    "internal/exec/modelgw/extproc/testdata/parity-model-request.json",
    "internal/exec/modelgw/proxy.go",
    "internal/exec/modelgw/handler.go",
    "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml",
    "deploy/helm/platform/templates/envoy-ai-gw.yaml",
    "scripts/e2e/envoy_extproc_kind.sh",
    "scripts/e2e/envoy_extproc_staging.sh",
    "deploy/images.lock",
    "go.mod",
    "go.sum",
]
evidence = {
    "environment": "kind",
    "source_binding": "commit_bound",
    "implementation_commit": out("git", "rev-parse", "HEAD"),
    "source_tree_dirty": False,
    "hosted_ci": "not_run",
    "staging": "blocked (no staging target; see scripts/e2e/envoy_extproc_staging.sh)",
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "host": "%s/%s" % (platform.system().lower(), platform.machine()),
    "toolchain": {
        "go": out("go", "env", "GOVERSION"),
        "kind": out("kind", "version"),
        "kind_node_image": "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5",
        "kubectl_client": json.loads(out("kubectl", "version", "--client", "-o", "json"))["clientVersion"]["gitVersion"],
        "helm": out("helm", "version", "--short"),
        "docker_server": out("docker", "version", "--format", "{{.Server.Version}} {{.Server.Arch}}"),
        "envoy_image": pin,
    },
    "command": "scripts/e2e/envoy_extproc_kind.sh --image %s --assert-real-ext-proc --evidence %s" % (pin, os.environ["EVIDENCE"]),
    "go_test_command": os.environ["TEST_CMD"],
    "go_test_exit": 0,
    "go_test_log_sha256": sha(os.environ["LOG"]),
    "observed": observed,
    "assertions": checks,
    "limitations": [
        "the ext_proc server in kind is this package's test binary in helper mode wired to the recorded fake provider and in-memory budget/prompt stores; cmd/control-api does not yet mount the ext_proc gRPC listener",
        "the Envoy image is pulled by the kind node from docker.io by digest",
        "hosted CI has not run; staging is blocked",
    ],
    "source_sha256": {f: sha(f) for f in files},
}
with open(os.environ["EVIDENCE"], "w") as fh:
    json.dump(evidence, fh, indent=2, sort_keys=False)
    fh.write("\n")
print("envoy_extproc_kind: evidence written to %s" % os.environ["EVIDENCE"])
PY
