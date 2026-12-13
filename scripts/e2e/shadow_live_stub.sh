#!/usr/bin/env bash
# Live inventory path: an authenticated HTTPS inventory server (TLS 1.3,
# bearer credential) serves the recorded feeds; the observe-only connector pulls them over
# verified HTTPS and creates tenant-scoped origin=discovered rows, QUALIFY is refused, and
# the stub records zero execute calls.
#
#   scripts/e2e/shadow_live_stub.sh --authenticated-https --assert-origin discovered \
#     --assert-qualify-denied --assert-zero-execute \
#     --evidence .local/shadow/results.json
#
# The stub (internal/modules/governance/shadow/live_stub.go) listens on 127.0.0.1 only.
# Its CA and server key are generated in memory per run; the bearer credential is a test
# constant resolved through the SecretProvider; nothing secret is committed or written.
# The driver is the Go integration test
# TestAuthenticatedLiveStubCreatesDiscoveredRowNoQualifyOrExecute (Postgres 18.6 through
# Testcontainers, container p6-shadow-pg-<random>, removed by handle). No vendor system is
# contacted. The script merges its "live_stub_run" block into the evidence file and never
# touches any other key.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
want_https=0 origin="" want_qualify=0 want_zero=0 evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --authenticated-https) want_https=1 ;;
    --assert-origin) shift; origin=${1:-} ;;
    --assert-qualify-denied) want_qualify=1 ;;
    --assert-zero-execute) want_zero=1 ;;
    --evidence) shift; evidence=${1:-} ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
  shift
done
[ "$want_https" = 1 ] || { echo "--authenticated-https is required: a JSON-only run is not live-feed evidence" >&2; exit 64; }
[ -n "$evidence" ] || { echo "--evidence PATH is required" >&2; exit 64; }
case "$evidence" in
  /*) echo "--evidence must be a relative <dir>/<name>.json path" >&2; exit 64 ;;
  */*.json) ;;
  *) echo "--evidence must be a relative <dir>/<name>.json path" >&2; exit 64 ;;
esac
case "$evidence" in *..*) echo "--evidence must not traverse" >&2; exit 64 ;; esac
[ -z "$origin" ] || [ "$origin" = discovered ] || { echo "--assert-origin only accepts discovered" >&2; exit 64; }
for tool in go python3 docker; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 69; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/shadow-live.XXXXXX")
chmod 700 "$work"
trap 'rm -rf "$work"' EXIT

cd "$repo_root"
set +e
SHADOW_LIVE_REPORT="$work/report.json" go test -tags=integration ./internal/modules/governance/shadow \
  -run '^TestAuthenticatedLiveStubCreatesDiscoveredRowNoQualifyOrExecute$' -count=1 -v >"$work/go-test.log" 2>&1
driver_exit=$?
set -e
grep -E '^(=== RUN|--- (PASS|FAIL)|PASS|FAIL|ok)' "$work/go-test.log" || true

python3 - "$work/report.json" "$evidence" "$driver_exit" "$origin" "$want_qualify" "$want_zero" "$work/go-test.log" <<'PY'
import datetime, hashlib, json, os, subprocess, sys
report_path, evidence, driver_exit, origin, want_qualify, want_zero, log_path = sys.argv[1:]
driver_exit = int(driver_exit)
try:
    report = json.load(open(report_path, encoding="utf-8"))
except (OSError, ValueError):
    report = None
checks = []
def check(name, ok, detail):
    checks.append({"name": name, "passed": bool(ok), "detail": detail})
check("driver_test_passed", driver_exit == 0, f"go test exit {driver_exit}")
check("report_written", report is not None, "live driver report present")
r = report or {}
check("authenticated_https", r.get("endpoint_scheme") == "https" and r.get("tls_version") == "TLS1.3"
      and r.get("unauthenticated_probe_status") == 401 and r.get("bad_certificate_sync_status") == 412
      and r.get("bad_token_sync_status") == 412 and len(r.get("peer_certificate_sha256", "")) == 64,
      {k: r.get(k) for k in ("endpoint_scheme", "tls_version", "unauthenticated_probe_status", "bad_certificate_sync_status", "bad_token_sync_status")})
rows = r.get("rows", [])
check("rows_created_tenant_scoped", len(rows) > 0 and r.get("rows_total") == len(rows) and r.get("other_tenant_rows") == 0
      and all(row.get("tenant_scoped") for row in rows), {"rows_total": r.get("rows_total"), "other_tenant_rows": r.get("other_tenant_rows")})
check("coverage_zero_not_eligible", rows and all(row.get("coverage_percent") == 0 and row.get("qualify_eligible") is False for row in rows), "every row")
check("feeds_live", r.get("feeds") and all(f.get("transport") == "https" and f.get("created", 0) > 0 for f in r.get("feeds", [])), r.get("feeds"))
if origin:
    check("assert_origin_" + origin, rows and all(row.get("origin") == origin and row.get("attachment_mode") == origin for row in rows), "every row")
if want_qualify == "1":
    q = r.get("qualify_attempt", {})
    check("assert_qualify_denied", q.get("http_status") == 412 and q.get("code") == "ERROR_CODE_V1_FAILED_PRECONDITION"
          and q.get("qualification_writes") == 0 and r.get("registry_qualify_eligible_update", {}).get("status") == 412, q)
    ra = r.get("registry_reattach_hosted", {})
    after = ra.get("row_after", {})
    check("assert_reattach_to_hosted_refused", ra.get("refused") is True and ra.get("status") not in (None, 200)
          and after.get("origin") == "discovered" and after.get("attachment_mode") == "discovered" and after.get("qualify_eligible") is False, ra)
if want_zero == "1":
    stub = r.get("stub", {})
    check("assert_zero_execute", r.get("execute_calls") == 0 and stub.get("execute_calls") == 0 and stub.get("non_get") == 0
          and r.get("agent_runs") == 0, {"stub": stub, "agent_runs": r.get("agent_runs")})
passed = all(c["passed"] for c in checks)
def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""
log = open(log_path, "rb").read()
block = {
    "command": "./scripts/e2e/shadow_live_stub.sh --authenticated-https --assert-origin discovered --assert-qualify-denied --assert-zero-execute --evidence " + evidence,
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "head": git("rev-parse", "HEAD"),
    "tree_dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
    "driver": "go test -tags=integration ./internal/modules/governance/shadow -run '^TestAuthenticatedLiveStubCreatesDiscoveredRowNoQualifyOrExecute$'",
    "driver_log_sha256": hashlib.sha256(log).hexdigest(),
    "go_version": subprocess.run(["go", "version"], capture_output=True, text=True).stdout.strip(),
    "report": report,
    "checks": checks,
    "passed": passed,
}
existing = {}
if os.path.exists(evidence):
    try:
        existing = json.load(open(evidence, encoding="utf-8"))
    except ValueError:
        existing = {}
existing["live_stub_run"] = block
os.makedirs(os.path.dirname(evidence), exist_ok=True)
with open(evidence, "w", encoding="utf-8") as fh:
    json.dump(existing, fh, indent=2, sort_keys=False)
    fh.write("\n")
for c in checks:
    print(("PASS " if c["passed"] else "FAIL ") + c["name"])
print("live stub evidence:", "PASSED" if passed else "FAILED", "->", evidence)
sys.exit(0 if passed else 1)
PY
