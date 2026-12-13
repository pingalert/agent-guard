#!/usr/bin/env bash
# Control Starter deny fixture demonstration.
#
#   control_starter_deny_demo.sh --evidence PATH
#
# Runs three test commands (opa test on
# policies/governance/control_starter.rego, the plain Go selector proving
# MissingDelegation/WrongEnvironment/AbsentEvidence, and the Docker-backed
# integration test proving deny/audit/trace/no-side-effect) and writes
# commit-bound evidence to PATH only when every command exits zero. It
# never fabricates a result: if a command fails, this script exits nonzero
# and writes nothing.
#
# This is a LOCAL-only demo: it always runs against this machine's Postgres
# container (via Testcontainers) and never targets a staging host. No
# staging environment exists for this program yet, so staging is recorded
# under this evidence's blocked_by/limitations rather than run or
# fabricated.
set -euo pipefail

usage() {
  printf 'usage: %s --evidence PATH\n' "$0" >&2
  exit 2
}

evidence=""
while [[ $# -gt 0 ]]; do
  case "$1" in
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
[[ -n "$evidence" ]] || usage

environment=local

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

policy_dir=policies/governance
policy_rego="$policy_dir/control_starter.rego"
policy_test="$policy_dir/control_starter_test.rego"
fixture_dir=fixtures/control-starter/v1
denydemo_pkg=./internal/modules/governance/denydemo

opa_bin=${OPA_BIN:-opa}
go_bin=${GO_BIN:-go}

command -v "$opa_bin" >/dev/null || { printf 'FAIL: %s not found\n' "$opa_bin" >&2; exit 2; }
command -v "$go_bin" >/dev/null || { printf 'FAIL: %s not found\n' "$go_bin" >&2; exit 2; }

opa_version=$("$opa_bin" version | sed -n 's/^Version: //p')
go_version=$("$go_bin" version | awk '{print $3}')
[[ "$opa_version" == "1.20.2" ]] || { printf 'FAIL: OPA 1.20.2 required (got %s)\n' "$opa_version" >&2; exit 1; }
[[ "$go_version" == "go1.27.5" ]] || { printf 'FAIL: Go 1.27.5 required (got %s)\n' "$go_version" >&2; exit 1; }

commit=$(git rev-parse HEAD)
# The evidence file itself (and its not-yet-created parent directory) is
# necessarily untracked/absent at the moment this status is captured, since
# writing it is this script's own last step; excluding that one path is not
# a loophole, it is a self-reference to be checked before committing it.
dirty=clean
if [[ -n "$(git status --porcelain -- . ":(exclude)$evidence")" ]]; then
  dirty=dirty
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

opa_out="$tmp/opa_test.out"
go_unit_out="$tmp/go_unit_test.out"
go_int_out="$tmp/go_integration_test.out"

opa_status=0
"$opa_bin" test "$policy_rego" "$policy_test" -v >"$opa_out" 2>&1 || opa_status=$?

go_unit_status=0
"$go_bin" test "$denydemo_pkg" -run 'Test(MissingDelegationDenied|WrongEnvironmentDenied|AbsentEvidenceDenied)$' -count=1 -v >"$go_unit_out" 2>&1 || go_unit_status=$?

go_int_status=0
"$go_bin" test -tags=integration "$denydemo_pkg" -run TestDryRunDenyAuditTraceNoSideEffect -count=1 -v >"$go_int_out" 2>&1 || go_int_status=$?

overall_status=0
[[ $opa_status -eq 0 && $go_unit_status -eq 0 && $go_int_status -eq 0 ]] || overall_status=1

if [[ $overall_status -ne 0 ]]; then
  printf 'FAIL: control-starter deny fixture failed (opa=%s, go_unit=%s, go_integration=%s); no evidence written\n' "$opa_status" "$go_unit_status" "$go_int_status" >&2
  printf -- '--- opa test output ---\n' >&2
  cat "$opa_out" >&2
  printf -- '--- go unit test output ---\n' >&2
  cat "$go_unit_out" >&2
  printf -- '--- go integration test output ---\n' >&2
  cat "$go_int_out" >&2
  exit 1
fi

mkdir -p "$(dirname "$evidence")"

python3 - "$evidence" <<PYEOF
import json, sys, datetime, hashlib

evidence_path = sys.argv[1]

source_files = [
    "$policy_rego",
    "$policy_test",
    "$fixture_dir/dummy-privileged.json",
    "$fixture_dir/manifest.yaml",
    "internal/modules/governance/denydemo/demo.go",
    "internal/modules/governance/denydemo/demo_test.go",
    "internal/modules/governance/denydemo/integration_test.go",
    "scripts/e2e/control_starter_deny_demo.sh",
    "deploy/helm/platform/values-fragments/deny-fixture.yaml",
]

source_sha256 = {}
for path in source_files:
    with open(path, "rb") as fh:
        source_sha256[path] = hashlib.sha256(fh.read()).hexdigest()

with open("$opa_out") as fh:
    opa_output = fh.read()
with open("$go_unit_out") as fh:
    go_unit_output = fh.read()
with open("$go_int_out") as fh:
    go_int_output = fh.read()

def tail_lines(text, n=60):
    return text.splitlines()[-n:]

failure_mode_coverage = [
    {"failure_mode": "MissingDelegation (unit test / named denial)", "test": "policies/governance/control_starter_test.rego::test_deny_missing_delegation, test_deny_missing_delegation_blank_id_entry, test_deny_empty_input_reports_missing_delegation_first; Go TestMissingDelegationDenied"},
    {"failure_mode": "WrongEnvironment (unit test / named denial)", "test": "policies/governance/control_starter_test.rego::test_deny_wrong_environment, test_deny_wrong_environment_empty; Go TestWrongEnvironmentDenied"},
    {"failure_mode": "AbsentEvidence (unit test / named denial)", "test": "policies/governance/control_starter_test.rego::test_deny_absent_evidence; Go TestAbsentEvidenceDenied"},
    {"failure_mode": "Allow on missing delegation fails Rego unit (named failure case)", "test": "policies/governance/control_starter_test.rego::test_never_allows_or_requires_approval, test_deny_well_formed_input_has_no_production_webhook (decision never defines allow/require_approval)"},
    {"failure_mode": "Demo that executes webhook/inproc fails (named failure case)", "test": "internal/modules/governance/denydemo.TestDryRunDenyAuditTraceNoSideEffect (loopback-only side-effect listener asserted at 0 hits; result.Executed asserted false)"},
    {"failure_mode": "Missing audit or trace fails (named failure case)", "test": "internal/modules/governance/denydemo.TestDryRunDenyAuditTraceNoSideEffect (result.AuditID and result.TraceID asserted non-empty; exported span count and trace id cross-checked; audit_events row count asserted == 1)"},
    {"failure_mode": "Integration requirement: local demo produces deny, audit, trace, and user-facing reason without executing a side effect", "test": "internal/modules/governance/denydemo.TestDryRunDenyAuditTraceNoSideEffect"},
    {"failure_mode": "Integration requirement: staging demo produces deny, audit, trace, and user-facing reason without executing a side effect", "test": "deferred: no staging environment is provisioned for this program yet (blocked_by: staging environment provisioning); never fabricated as passing"},
    {"failure_mode": "DoD: Control Starter has a repeatable evidence-backed deny demonstration before production integration", "test": "scripts/e2e/control_starter_deny_demo.sh, this evidence file"},
    {"failure_mode": "Outbox must stay empty for a denied dry-run action (invariant: outbox precedes Kafka only for real state changes)", "test": "internal/modules/governance/denydemo.TestDryRunDenyAuditTraceNoSideEffect (outbox_events row count asserted == 0)"},
]

doc = {
    "source_binding": "commit_bound",
    "implementation_commit": "$commit",
    "source_tree": "$dirty",
    "hosted_ci": "not_run",
    "environment": "$environment darwin/arm64; Rancher Docker $(docker --version 2>/dev/null | awk '{print $3}' | tr -d ',')",
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "toolchain": {
        "opa": "$opa_version",
        "go": "$go_version",
    },
    "commands": [
        {
            "command": "opa test policies/governance/control_starter.rego policies/governance/control_starter_test.rego -v",
            "exit_status": $opa_status,
            "output_tail": tail_lines(opa_output),
        },
        {
            "command": "go test ./internal/modules/governance/denydemo -run 'Test(MissingDelegationDenied|WrongEnvironmentDenied|AbsentEvidenceDenied)\$' -count=1",
            "exit_status": $go_unit_status,
            "output_tail": tail_lines(go_unit_output),
        },
        {
            "command": "go test -tags=integration ./internal/modules/governance/denydemo -run TestDryRunDenyAuditTraceNoSideEffect -count=1",
            "exit_status": $go_int_status,
            "output_tail": tail_lines(go_int_output),
        },
    ],
    "no_side_effect_proof": "internal/modules/governance/denydemo/integration_test.go asserts a loopback-only HTTP listener (standing in for the not-yet-connected customer webhook and any Tool Gateway execute endpoint or object store) receives zero requests, result.Executed is false, audit_events for the fixture tenant equals exactly one row, and outbox_events for the fixture tenant is zero",
    "failure_mode_coverage": failure_mode_coverage,
    "limitations": [
        "hosted CI has not run",
        "staging is not run: no staging environment exists yet for this program (blocked_by: staging environment provisioning); this script is local-only and never fabricates a staging result",
        "no production customer webhook, Tool Gateway execute wiring, or agp.controlStarter entitlement enforcement exists; this fixture always returns executed=false and never defines an allow outcome",
        "deploy/helm/platform/values-fragments/deny-fixture.yaml is not merged into any values-*.yaml: values.schema.json (closed) rejects the top-level agp key (blocked_by: values.schema.json schema change)",
        "delegation is reduced to envelope.delegation_chain presence only; delegated identity verification is out of this fixture's scope",
    ],
    "source_sha256": source_sha256,
}

with open(evidence_path, "w") as fh:
    json.dump(doc, fh, indent=2, sort_keys=False)
    fh.write("\n")
PYEOF

printf 'PASS: control-starter deny fixture (%s) — evidence written to %s\n' "$environment" "$evidence"
