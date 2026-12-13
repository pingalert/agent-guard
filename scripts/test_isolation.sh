#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

run=""
evidence=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run)
      run="${2:?--run requires a test name}"
      shift 2
      ;;
    --evidence)
      evidence="${2:?--evidence requires a path}"
      shift 2
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done
if [[ -z "$run" || -z "$evidence" ]]; then
  printf '%s\n' 'usage: scripts/test_isolation.sh --run TestName --evidence .local/isolation/results.json' >&2
  exit 2
fi

suite='Test(RLSRoleCannotSelectOtherTenant|TenantStoreRequiresContext|CrossTenantGETReturns404|CrossTenantTimingEnvelope|AppRoleOwnWritesAndForeignWrites|AppRoleForeignInsertsFailRLS|RLSDisabledMutationIsDetected)$'
if [[ "$run" != "$suite" ]]; then
  printf '%s\n' 'isolation evidence requires the complete named suite' >&2
  exit 2
fi

export TESTCONTAINERS_RYUK_DISABLED="${TESTCONTAINERS_RYUK_DISABLED:-true}"
go test ./internal/shared/tenancy -run "$run" -count=1

mkdir -p "$(dirname "$evidence")"
python3 - "$evidence" "$run" "$root" <<'PY'
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

evidence, run, root = sys.argv[1:]
root = Path(root)
files = [
    "Makefile",
    "migrations/0001_tenancy.up.sql",
    "migrations/0001_tenancy.down.sql",
    "internal/shared/tenancy/context.go",
    "internal/shared/tenancy/store.go",
    "internal/shared/tenancy/postgres.go",
    "internal/shared/tenancy/http.go",
    "internal/shared/tenancy/tenancy_test.go",
    "internal/shared/tenancy/tenancy_integration_test.go",
    "scripts/test_isolation.sh",
    ".github/workflows/ci.yml",
]
hashes = {}
source_dirty = False
for path in files:
    source = root / path
    if not source.is_file():
        raise SystemExit("required isolation source missing: " + path)
    raw = source.read_bytes()
    hashes[path] = hashlib.sha256(raw).hexdigest()
    committed = subprocess.run(["git", "show", "HEAD:" + path], cwd=root, capture_output=True, check=False)
    if committed.returncode != 0 or hashlib.sha256(committed.stdout).hexdigest() != hashes[path]:
        source_dirty = True
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
go_version = subprocess.check_output(["go", "version"], text=True).strip()
report = {
    "schema_version": 1,
    "acceptance_decision": "pending_qa_review",
    "accepted_by_role": "",
    "g_p0": "blocked",
    "hosted_ci": "not_run",
    "commit": commit,
    "commit_relation": "source files differ from HEAD; hashes are provisional" if source_dirty else "hashes match HEAD",
    "recorded_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "environment": "local",
    "platform": platform.system().lower() + "/" + platform.machine(),
    "command": "./scripts/test_isolation.sh --run " + run + " --evidence " + evidence,
    "result": "pass",
    "tool_versions": {
        "go": go_version,
        "postgresql_image": "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280",
        "testcontainers_go": "v0.44.0",
        "lib_pq": "v1.10.9",
        "ryuk": os.environ.get("TESTCONTAINERS_RYUK_DISABLED", ""),
    },
    "sha256": hashes,
    "security": {
        "app_role": "tenancy_app",
        "role_nosuperuser": True,
        "role_nobypassrls": True,
        "cross_tenant_select": "zero rows, not an error",
        "own_app_role_insert": "organization and tenant for each of two scopes, then SELECT own rows",
        "foreign_insert": "SQLSTATE 42501 row-level security policy (valid foreign organization and tenant keys)",
        "foreign_update": "zero affected rows",
        "missing_context_write": "INSERT denied and UPDATE zero affected rows",
        "rls_disabled_mutation": "fresh ephemeral container: same foreign organization INSERT denied before disabling RLS and succeeds after; container terminated",
        "cross_tenant_get": "404 ERROR_CODE_V1_NOT_FOUND, never 403",
        "tenant_ids_recorded": False,
    },
}
path = root / evidence
path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY
