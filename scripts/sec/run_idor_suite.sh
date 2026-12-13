#!/usr/bin/env bash
# Automated IDOR suite, run as an additional isolation check next to (never
# instead of) scripts/test_isolation.sh.
#
# usage: scripts/sec/run_idor_suite.sh --fixture internal/shared/security/idor/testdata/cross-tenant-get.json \
#          --report .local/idor/results.json
#
# Runs TestCrossTenantGetReturns404 (Postgres RLS via Testcontainers) against the
# given fixture and writes a commit-bound JSON report. Exit status is the test's.
#
# --tree-state --report <path> prints only the tree-state JSON (no test run):
# source_tree_dirty is true when `git status --porcelain --untracked-files=all`
# lists any path other than exactly <path> (tracked changes and untracked files
# both count; git failure counts as dirty). Evidence composers reuse this mode.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

fixture=""
report=""
tree_state_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --fixture)
      fixture="${2:?--fixture requires a path}"
      shift 2
      ;;
    --report)
      report="${2:?--report requires a path}"
      shift 2
      ;;
    --tree-state)
      tree_state_only=1
      shift
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done
if [[ "$tree_state_only" == 1 && -z "$fixture" ]]; then
  fixture="internal/shared/security/idor/testdata/cross-tenant-get.json"
fi
if [[ -z "$fixture" || -z "$report" ]]; then
  printf '%s\n' 'usage: scripts/sec/run_idor_suite.sh --fixture internal/shared/security/idor/testdata/cross-tenant-get.json --report .local/idor/results.json' >&2
  exit 2
fi

# Both paths must be repo-relative and stay inside the repo (no traversal,
# no absolute paths); the report must be a .json file other than the fixture.
for p in "$fixture" "$report"; do
  if [[ "$p" == /* || "$p" == *..* || "$p" == *'\'* ]]; then
    printf 'path must be repo-relative without ..: %s\n' "$p" >&2
    exit 2
  fi
done
if [[ "$report" != *.json ]]; then
  printf 'report must be a .json path: %s\n' "$report" >&2
  exit 2
fi
if [[ -e "$report" && "$report" -ef "$fixture" ]]; then
  printf 'report must not be the fixture: %s\n' "$report" >&2
  exit 2
fi

# tree_state <report>: JSON {"source_tree_dirty", "dirty_path_count"}. Only the
# exact normalized report path is excluded; everything else counts.
tree_state() {
  python3 - "$root" "$1" <<'PY'
import json
import os
import subprocess
import sys

root, report = sys.argv[1:]
report = os.path.normpath(report)
proc = subprocess.run(["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"], cwd=root, capture_output=True, check=False)
if proc.returncode != 0:
    print(json.dumps({"source_tree_dirty": True, "dirty_path_count": -1}))
    sys.exit(0)
fields = proc.stdout.decode("utf-8", "surrogateescape").split("\0")
paths = []
i = 0
while i < len(fields):
    entry = fields[i]
    i += 1
    if not entry:
        continue
    xy, path = entry[:2], entry[3:]
    paths.append(path)
    if "R" in xy or "C" in xy:
        # rename/copy: the next field is the source path, which also counts
        if i < len(fields) and fields[i]:
            paths.append(fields[i])
        i += 1
dirty = [p for p in paths if os.path.normpath(p) != report]
print(json.dumps({"source_tree_dirty": bool(dirty), "dirty_path_count": len(dirty)}))
PY
}

if [[ "$tree_state_only" == 1 ]]; then
  tree_state "$report"
  exit 0
fi

if [[ ! -f "$fixture" ]]; then
  printf 'fixture not found: %s\n' "$fixture" >&2
  exit 2
fi

run='^TestCrossTenantGetReturns404$'
pkg='./internal/shared/security/idor'
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
export TESTCONTAINERS_RYUK_DISABLED="${TESTCONTAINERS_RYUK_DISABLED:-true}"

tree_before="$(tree_state "$report")"
set +e
IDOR_FIXTURE="$root/$fixture" IDOR_CASE_LOG="$workdir/cases.json" \
  go test -tags=integration "$pkg" -run "$run" -count=1 -v >"$workdir/test.log" 2>&1
status=$?
set -e
cat "$workdir/test.log"
tree_after="$(tree_state "$report")"

mkdir -p "$(dirname "$report")"
python3 - "$root" "$fixture" "$report" "$status" "$workdir/cases.json" "$run" "$pkg" "$tree_before" "$tree_after" <<'PY'
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

root, fixture, report, status, case_log, run, pkg, tree_before, tree_after = sys.argv[1:]
root = Path(root)
status = int(status)
sources = [
    fixture,
    "internal/shared/security/idor/idor_test.go",
    "internal/shared/security/idor/idor_integration_test.go",
    "internal/shared/tenancy/http.go",
    "internal/shared/tenancy/postgres.go",
    "migrations/0001_tenancy.up.sql",
    "scripts/sec/run_idor_suite.sh",
]
hashes = {}
dirty = False
for rel in sources:
    raw = (root / rel).read_bytes()
    hashes[rel] = hashlib.sha256(raw).hexdigest()
    committed = subprocess.run(["git", "show", "HEAD:" + rel], cwd=root, capture_output=True, check=False)
    if committed.returncode != 0 or hashlib.sha256(committed.stdout).hexdigest() != hashes[rel]:
        dirty = True
tree_dirty = json.loads(tree_before)["source_tree_dirty"] or json.loads(tree_after)["source_tree_dirty"]
cases = []
try:
    cases = json.loads(Path(case_log).read_text())
except (OSError, ValueError):
    cases = []
out = {
    "suite": "idor",
    "command": "go test -tags=integration " + pkg + " -run '" + run + "' -count=1 -v",
    "fixture": fixture,
    "exit_code": status,
    "result": "pass" if status == 0 and cases and all(c.get("result") == "pass" for c in cases) else "fail",
    "cases": cases,
    "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
    "source_tree_dirty": dirty or tree_dirty,
    "go_version": subprocess.check_output(["go", "version"], text=True).strip(),
    "produced_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "source_sha256": hashes,
}
Path(root / report).write_text(json.dumps(out, indent=2) + "\n")
PY
exit "$status"
