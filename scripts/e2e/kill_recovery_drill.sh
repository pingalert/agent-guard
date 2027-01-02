#!/usr/bin/env bash
# Operator kill console + recovery drill.
#
#   kill_recovery_drill.sh --ttl 2s --evidence PATH
#
# Runs the recovery state-machine unit tests, the UI unit and Playwright suites, the P3
# OpenAPI compose check, and the Postgres/Valkey-backed integration test
# (internal/shared/kill/recovery_integration_test.go
# TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow, which extends the real fabric
# harness of internal/shared/kill/integration_test.go: kill one agent, the gateway denies it
# under the given TTL with no AGP worker anywhere in the process, an unrelated bystander
# kill keeps denying throughout, and only an authorized, scope-confirmed recovery restores
# the named agent) -- and writes commit-bound evidence to PATH only when every command
# exits zero. It never fabricates a result: if a command fails, this script exits nonzero
# and writes nothing (same rule as scripts/e2e/control_starter_deny_demo.sh).
#
# --ttl must be "2s": the drill's TTL is fixed by the shared fixture
# internal/shared/kill/testdata/mid-run-kill.json, which both the mid-run drill and the
# recovery drill test read their TTL from. The flag exists for interface parity with
# that shared fixture and is
# validated against it, not threaded through as a free-form runtime parameter.
#
# This is a LOCAL-only drill: POST /v1/kill and its recovery routes are not mounted in
# any running cmd/control-api instance yet, and no staging environment is provisioned for
# this program (see docs/runbooks/kill-recovery.md ## Preconditions). It always runs against
# this machine's own disposable Postgres/Valkey containers (via Testcontainers, unique
# names) and a local Next.js/control-api pair for Playwright; it never targets a staging
# host, and staging is recorded under this evidence's blocked_by/limitations, never run or
# faked.
#
# This script also removes ui/AGENTS.md and ui/CLAUDE.md -- by
# exact path, and only if this run's own Playwright/`next dev` step created them (they did
# not exist beforehand) -- so a clean tree stays clean after a passing run.
set -euo pipefail

usage() {
  printf 'usage: %s --ttl DURATION --evidence PATH\n' "$0" >&2
  exit 2
}

ttl=""
evidence=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ttl)
      [[ $# -ge 2 ]] || usage
      ttl=$2
      shift 2
      ;;
    --evidence)
      [[ $# -ge 2 ]] || usage
      evidence=$2
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done
[[ -n "$ttl" && -n "$evidence" ]] || usage

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

fixture_ttl="2s"
if [[ "$ttl" != "$fixture_ttl" ]]; then
  printf 'FAIL: --ttl %s requested, but the shared drill fixture (internal/shared/kill/testdata/mid-run-kill.json) fixes ttl_seconds=2; pass --ttl 2s\n' "$ttl" >&2
  exit 2
fi

go_bin=${GO_BIN:-go}
node_bin=${NODE_BIN:-node}
pnpm_bin=${PNPM_BIN:-pnpm}

command -v "$go_bin" >/dev/null || { printf 'FAIL: %s not found\n' "$go_bin" >&2; exit 2; }
command -v "$node_bin" >/dev/null || { printf 'FAIL: %s not found\n' "$node_bin" >&2; exit 2; }
command -v "$pnpm_bin" >/dev/null || { printf 'FAIL: %s not found\n' "$pnpm_bin" >&2; exit 2; }

go_version=$("$go_bin" version | awk '{print $3}')
node_version=$("$node_bin" --version)
pnpm_version=$("$pnpm_bin" --version)
[[ "$go_version" == "go1.27.5" ]] || { printf 'FAIL: Go 1.27.5 required (got %s)\n' "$go_version" >&2; exit 1; }
[[ "$node_version" == "v24.21.0" ]] || { printf 'FAIL: Node 24.21.0 required (got %s)\n' "$node_version" >&2; exit 1; }
[[ "$pnpm_version" == "12.29.0" ]] || { printf 'FAIL: pnpm 12.29.0 required (got %s)\n' "$pnpm_version" >&2; exit 1; }

commit=$(git rev-parse HEAD)
# The evidence file itself is necessarily untracked (or modified) at the moment this
# status is captured, since writing it is this script's own last step; exclude only that
# exact path (path equality, never a suffix/glob match) before judging cleanliness.
dirty=clean
dirty_lines=$(git status --porcelain --untracked-files=all | awk -v p="$evidence" '{ path = substr($0, 4); if (path != p) print }')
if [[ -n "$dirty_lines" ]]; then
  dirty=dirty
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

unit_out="$tmp/go_unit.out"
int_out="$tmp/go_integration.out"
vitest_out="$tmp/vitest.out"
playwright_out="$tmp/playwright.out"
openapi_out="$tmp/openapi.out"

unit_status=0
"$go_bin" test ./internal/shared/kill -run 'Test(ScopeValidation|Expiry|Acknowledgement|RecoveryStateTransitions)$' -count=1 -v >"$unit_out" 2>&1 || unit_status=$?

int_status=0
"$go_bin" test -tags=integration ./internal/shared/kill -run '^TestKillRecovery' -count=1 -v >"$int_out" 2>&1 || int_status=$?

vitest_status=0
"$pnpm_bin" --dir ui exec vitest run tests/operator/kill-console.test.tsx >"$vitest_out" 2>&1 || vitest_status=$?

# The Playwright webServer boots `next dev`, which regenerates
# ui/AGENTS.md and ui/CLAUDE.md on every run (see their own header: "written and re-added
# by next dev"; node_modules/next/dist/server/lib/generate-agent-files.js). Record whether
# these exact two paths existed before this run; only if a path did NOT exist before and
# does exist after is it this run's own artifact, and only then is it removed -- by exact
# path, never a glob, and never touching ui/.gitignore or any other file. (Plain booleans,
# not an associative array: this script targets bash 3.2, macOS's default /bin/bash, which
# has no `declare -A`.)
agents_md_preexisted=0
[[ -e ui/AGENTS.md ]] && agents_md_preexisted=1
claude_md_preexisted=0
[[ -e ui/CLAUDE.md ]] && claude_md_preexisted=1

playwright_status=0
"$pnpm_bin" --dir ui exec playwright test e2e/kill-recovery.spec.ts --project=chromium >"$playwright_out" 2>&1 || playwright_status=$?

if [[ "$agents_md_preexisted" -eq 0 && -e ui/AGENTS.md ]]; then rm -f ui/AGENTS.md; fi
if [[ "$claude_md_preexisted" -eq 0 && -e ui/CLAUDE.md ]]; then rm -f ui/CLAUDE.md; fi

openapi_status=0
python3 scripts/openapi/compose_p3_platform_v1.py --source api/openapi/platform-v1.yaml --fragments api/openapi/fragments/p3-invoke.yaml --fragments api/openapi/fragments/p3-tool-registry.yaml --fragments api/openapi/fragments/p3-tool-gateway.yaml --fragments api/openapi/fragments/p3-kill.yaml --fragments api/openapi/fragments/p3-kill-recovery.yaml --check-only >"$openapi_out" 2>&1 || openapi_status=$?

overall_status=0
[[ $unit_status -eq 0 && $int_status -eq 0 && $vitest_status -eq 0 && $playwright_status -eq 0 && $openapi_status -eq 0 ]] || overall_status=1

if [[ $overall_status -ne 0 ]]; then
  printf 'FAIL: kill recovery drill failed (unit=%s, integration=%s, vitest=%s, playwright=%s, openapi=%s); no evidence written\n' \
    "$unit_status" "$int_status" "$vitest_status" "$playwright_status" "$openapi_status" >&2
  for pair in "go unit test:$unit_out" "go integration test:$int_out" "vitest:$vitest_out" "playwright:$playwright_out" "openapi compose check:$openapi_out"; do
    name=${pair%%:*}; file=${pair#*:}
    printf -- '--- %s output ---\n' "$name" >&2
    cat "$file" >&2
  done
  exit 1
fi

mkdir -p "$(dirname "$evidence")"

python3 - "$evidence" <<PYEOF
import json, sys, datetime, hashlib

evidence_path = sys.argv[1]

source_files = [
    "internal/shared/kill/recovery.go",
    "internal/shared/kill/recovery_test.go",
    "internal/shared/kill/recovery_integration_test.go",
    "internal/shared/kill/record.go",
    "migrations/0010_kill_recovery.up.sql",
    "migrations/0010_kill_recovery.down.sql",
    "internal/shared/migrate/sql/0010_kill_recovery.up.sql",
    "internal/shared/migrate/sql/0010_kill_recovery.down.sql",
    "migrations/shared/manifest.yaml",
    "internal/shared/migrate/manifests/shared.yaml",
    "api/openapi/fragments/p3-kill-recovery.yaml",
    "ui/app/operator/kill/page.tsx",
    "ui/app/operator/kill/loading.tsx",
    "ui/components/operator/KillConsole.tsx",
    "ui/components/operator/RecoveryWizard.tsx",
    "ui/lib/api/kill.ts",
    "ui/tests/operator/kill-console.test.tsx",
    "ui/e2e/kill-recovery.spec.ts",
    "ui/e2e/fixtures/kill-one-agent.json",
    "docs/runbooks/kill-recovery.md",
    "scripts/e2e/kill_recovery_drill.sh",
]

source_sha256 = {}
for path in source_files:
    with open(path, "rb") as fh:
        source_sha256[path] = hashlib.sha256(fh.read()).hexdigest()

def tail_lines(path, n=80):
    with open(path) as fh:
        return fh.read().splitlines()[-n:]

failure_mode_coverage = [
    {"item": "Unit: scope validation (malformed/mismatched re-enable confirmation fails closed)", "test": "TestScopeValidation"},
    {"item": "Unit: expiry (re-enable overrides natural expiry; MTTK = ack_at - engaged_at)", "test": "TestExpiry"},
    {"item": "Unit: acknowledgement (first-write-wins, idempotent, never 409)", "test": "TestAcknowledgement"},
    {"item": "Unit: state transitions (engaged -> acknowledged -> reenabled|expired; replay vs conflict)", "test": "TestRecoveryStateTransitions"},
    {"item": "Named: re-enable of a different scope fails closed", "test": "TestScopeValidation (different_scope/different_scope_id/right_id_shape_wrong_scope); TestRecoveryStateTransitions/acknowledged_different_scope_fails_closed; integration wrong-scope-400 step"},
    {"item": "Named: unacknowledged re-enable is 400", "test": "TestRecoveryStateTransitions/engaged_unacknowledged_reenable_is_invalid; integration unacknowledged-reenable-400 step"},
    {"item": "Named: drill that requires AGP workers fails DoD (this drill never starts one)", "test": "TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (no AGP worker in the process; heartbeat is the only background goroutine)"},
    {"item": "Named: missing MTTK in evidence fails gate aggregation (mttk_ms is present and asserted non-nil)", "test": "TestExpiry/mttk_ms_is_ack_minus_engaged; TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (acked.MTTKMs asserted non-nil)"},
    {"item": "Idempotent replay (same confirmation) is 200; differing confirmation after re-enable is 409", "test": "TestRecoveryStateTransitions/reenabled_same_confirmation_replays, reenabled_different_confirmation_conflicts; TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow replay/conflict steps"},
    {"item": "Re-enable restores only the confirmed scope (bystander kill unaffected)", "test": "TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow"},
    {"item": "Audit + outbox commit atomically with the recovery UPDATE; payload redacted", "test": "TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (kill_records/audit_events/outbox_events row counts; leak check)"},
    {"item": "Cross-tenant / unknown id is a byte-identical 404 (GET/ack/reenable)", "test": "TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (tenant B against tenant A's kill; real RLS, byte-compared to an unknown id)"},
    {"item": "401/403/400/503 ordering on the HTTP surface (authn/authz/body-shape before storage)", "test": "TestAcknowledgement; TestRecoveryStateTransitions (http_400_*, 401, 403, 503 cases)"},
    {"item": "UI: RecoveryWizard renders solely from fail-closed RecoveryViewRow state, never CSS-hidden", "test": "ui/tests/operator/kill-console.test.tsx (RecoveryWizard describe block); ui/e2e/kill-recovery.spec.ts"},
    {"item": "UI: canReenable blocks a wrong scope confirmation, an unacknowledged row, an already-reenabled row, and an expired row", "test": "ui/tests/operator/kill-console.test.tsx (canReenable describe block); ui/e2e/kill-recovery.spec.ts (the drill scenario test, expired tests)"},
    {"item": "UI: KillConsole requires scope_id and reason before the engage submit is enabled", "test": "ui/tests/operator/kill-console.test.tsx (KillConsole describe block)"},
    {"item": "OpenAPI: p3-kill-recovery.yaml composes into platform-v1.yaml without redefining a path/component", "test": "openapi compose check (this script); go test ./internal/shared/contracts/...  (run separately)"},
    {"item": "The loser of a concurrent re-enable with a DIFFERENT confirmation gets 409, never a false 200 (never trusts a stale decision)", "test": "TestKillRecoveryReenableRaceDifferentConfirmation; TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow wrong-scope step"},
    {"item": "Deterministic (sleep-free) race coverage proves the SQL CAS guards on both the ack and re-enable UPDATEs -- exactly one write, one audit row, one outbox event; verified to fail with either guard removed (mutants M6/M7)", "test": "TestKillRecoveryAckRace; TestKillRecoveryReenableRaceSameConfirmation; TestKillRecoveryReenableRaceDifferentConfirmation"},
    {"item": "Expired is a terminal status (engaged -> acknowledged -> reenabled|expired); acknowledge and re-enable both refuse it (412), whether or not it was ever acknowledged; the view/UI report status=expired distinctly with no mutating control", "test": "TestExpiry (status_* subtests); TestAcknowledgement; TestRecoveryStateTransitions (expired_* subtests); TestKillRecoveryExpiredIsTerminal; ui/tests/operator/kill-console.test.tsx (expired describe blocks); ui/e2e/kill-recovery.spec.ts (expired tests)"},
    {"item": "audit_event_id is the real, persisted audit_events row id (never a synthesized string), overwritten to the most recent recovery action and readable on GET/replay", "test": "TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (audit_event_id existence + GET round-trip checks)"},
    {"item": "OpenAPI documents 503 on every recovery route, 409 and 412 on ack, and 412 on reenable", "test": "api/openapi/fragments/p3-kill-recovery.yaml (inspected); openapi compose check (this script)"},
    {"item": "The drill removes exactly the ui/AGENTS.md / ui/CLAUDE.md files it caused Playwright's next dev to (re)generate, and only if they did not exist before this run", "test": "this script's own pre/post existence check, below"},
]

doc = {
    "source_binding": "commit_bound",
    "source_tree_dirty": "$dirty" == "dirty",
    "implementation_commit": "$commit",
    "hosted_ci": "not_run",
    "staging": "not_run (no staging environment available for this program; POST /v1/kill and its recovery routes are not mounted in any running cmd/control-api instance yet -- see docs/runbooks/kill-recovery.md Preconditions; behavioral verification is local only)",
    "environment": "local darwin/arm64; Rancher Docker via ${DOCKER_HOST:-the default Docker socket}; TESTCONTAINERS_RYUK_DISABLED=true; unique container names p3-kill-valkey-<random>, p3-kill-pg-<random>",
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "toolchain": {
        "go": "$go_version",
        "node": "$node_version",
        "pnpm": "$pnpm_version",
    },
    "ttl": "$ttl",
    "commands": [
        {"id": "unit", "command": "go test ./internal/shared/kill -run 'Test(ScopeValidation|Expiry|Acknowledgement|RecoveryStateTransitions)\$' -count=1", "exit_status": $unit_status, "output_tail": tail_lines("$unit_out")},
        {"id": "integration_drill", "command": "go test -tags=integration ./internal/shared/kill -run '^TestKillRecovery' -count=1", "exit_status": $int_status, "output_tail": tail_lines("$int_out")},
        {"id": "vitest", "command": "pnpm --dir ui exec vitest run tests/operator/kill-console.test.tsx", "exit_status": $vitest_status, "output_tail": tail_lines("$vitest_out")},
        {"id": "playwright", "command": "pnpm --dir ui exec playwright test e2e/kill-recovery.spec.ts --project=chromium", "exit_status": $playwright_status, "output_tail": tail_lines("$playwright_out")},
        {"id": "openapi_compose_check", "command": "python3 scripts/openapi/compose_p3_platform_v1.py --source api/openapi/platform-v1.yaml --fragments <every present p3-*.yaml in EXPECTED_FRAGMENTS order> --check-only", "exit_status": $openapi_status, "output_tail": tail_lines("$openapi_out")},
    ],
    "drill_story": "internal/shared/kill/recovery_integration_test.go, ^TestKillRecovery (five tests, real Postgres + Valkey, no AGP worker in the process): TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow engages one agent-scope kill; the gateway poller denies it within the fixture's 2s TTL; a second, unrelated tool-scope kill keeps denying its own subject throughout; an unacknowledged or wrong-scope re-enable is rejected (400) and touches nothing; acknowledge, then a correctly confirmed re-enable, restores allow for exactly the named agent while the bystander kill is still denying; a replay is idempotent (200), a differing one is 409; the recovery UPDATE/audit/outbox commit atomically with no leaked identifiers; cross-tenant GET/ack/reenable are a byte-identical 404 under real RLS; audit_event_id names a real, readable audit_events row. TestKillRecoveryAckRace / ReenableRaceSameConfirmation / ReenableRaceDifferentConfirmation genuinely race two concurrent callers (a sleep-free clock barrier) to prove the SQL CAS guards: exactly one write, one audit row, one outbox event; a concurrent different-body re-enable gets 409, never a false 200. TestKillRecoveryExpiredIsTerminal proves expired is terminal: acknowledge and re-enable both refuse it (412), whether or not it was ever acknowledged first.",
    "failure_mode_coverage": failure_mode_coverage,
    "limitations": [
        "hosted CI has not run",
        "staging is not run: no staging environment exists for this program, and POST /v1/kill / its recovery routes are not mounted in any running cmd/control-api instance yet (see blocked_by)",
        "the Recovery Wizard's client-side interactivity (React state/fetch on click) is not exercised by a live-browser Playwright interaction test; recorded/static-render assertions cover the structural per-state gating that matters for the fail-closed rule",
        "nav visibility for /operator/kill (nav hidden when the operator pack list omits the route) is not wired into the app shell (ui/lib/packs.ts)",
    ],
    "blocked_by": [
        "Host POST /v1/kill and its recovery routes in a running process (cmd/control-api mount); until it runs, /operator/kill's live fetches resolve 'not_entitled' against any real control-api instance",
        "Staging environment provisioning for this program (no staging host exists to run the behavioral drill against)",
        "App-shell nav entry for /operator/kill (ui/lib/packs.ts)",
    ],
    "source_sha256": source_sha256,
}

with open(evidence_path, "w") as fh:
    json.dump(doc, fh, indent=2, sort_keys=False)
    fh.write("\n")
PYEOF

printf 'PASS: kill recovery drill (local) — evidence written to %s\n' "$evidence"
