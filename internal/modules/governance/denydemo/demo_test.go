package denydemo

import (
	"context"
	"os"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// Relative to this package: internal/modules/governance/denydemo -> repo root.
const (
	regoPolicy   = "../../../../policies/governance/control_starter.rego"
	regoTest     = "../../../../policies/governance/control_starter_test.rego"
	fixtureFile  = "../../../../fixtures/control-starter/v1/dummy-privileged.json"
	fabricPolicy = "../../../../policies/platform/authz.rego"
)

// mustPassRegoTest runs the named Rego unit test from
// policies/governance/control_starter.rego / control_starter_test.rego
// through internal/shared/policy.RunRegoTests (the same OPA tester Go
// entrypoint the early-deny precedent uses) and fails unless
// it is present and passing. No Docker, network, or database is touched.
func mustPassRegoTest(t *testing.T, name string) {
	t.Helper()
	results, err := policy.RunRegoTests(context.Background(), regoPolicy, regoTest)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		if result.Name == name {
			if !result.Pass {
				t.Fatalf("rego test %s failed", name)
			}
			return
		}
	}
	t.Fatalf("rego test %s not found among %d results", name, len(results))
}

// TestMissingDelegationDenied asserts the named failure case "allow on
// missing delegation fails Rego unit": policies/governance/control_starter.rego
// denies MissingDelegation, never allows it.
func TestMissingDelegationDenied(t *testing.T) {
	mustPassRegoTest(t, "test_deny_missing_delegation")
	mustPassRegoTest(t, "test_deny_missing_delegation_blank_id_entry")
}

// TestWrongEnvironmentDenied asserts policies/governance/control_starter.rego
// denies WrongEnvironment.
func TestWrongEnvironmentDenied(t *testing.T) {
	mustPassRegoTest(t, "test_deny_wrong_environment")
	mustPassRegoTest(t, "test_deny_wrong_environment_empty")
}

// TestAbsentEvidenceDenied asserts policies/governance/control_starter.rego
// denies AbsentEvidence.
func TestAbsentEvidenceDenied(t *testing.T) {
	mustPassRegoTest(t, "test_deny_absent_evidence")
}

// TestNeverAllowsOrRequiresApproval is additional coverage (not a named plan
// selector) proving the fixture never defines an allow/require_approval
// outcome even for a fully well-formed envelope.
func TestNeverAllowsOrRequiresApproval(t *testing.T) {
	mustPassRegoTest(t, "test_never_allows_or_requires_approval")
	mustPassRegoTest(t, "test_deny_well_formed_input_has_no_production_webhook")
	mustPassRegoTest(t, "test_deny_empty_input_reports_missing_delegation_first")
}

// TestDummyPrivilegedFixtureParses is a fast sanity check (no Docker) that
// the seeded envelope fixture this demo's integration test and e2e script
// consume is itself a valid, presence-checked ActionEnvelopeV1 for the
// seeded Capability.
func TestDummyPrivilegedFixtureParses(t *testing.T) {
	data, err := os.ReadFile(fixtureFile)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := contracts.ParseActionEnvelopeJSON(data)
	if err != nil {
		t.Fatalf("fixture envelope should parse cleanly: %v", err)
	}
	if envelope.GetCapability() != Capability {
		t.Fatalf("fixture capability=%s, want %s", envelope.GetCapability(), Capability)
	}
	if envelope.GetLabels()[EvidenceLabel] == "" {
		t.Fatalf("fixture missing labels[%q]", EvidenceLabel)
	}
	if len(envelope.GetDelegationChain()) == 0 {
		t.Fatal("fixture missing delegation_chain")
	}
}
