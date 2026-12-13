package governance.attestation_test

import rego.v1

import data.governance.attestation

current(env, state, coverage) := {"environment": env, "verification": "current", "state": state, "coverage_mode": coverage}

test_current_full_qualified_allowed_everywhere if {
	every env in {"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"} {
		attestation.decision == {"outcome": "allow", "reason": "current"} with input as current(env, "QUALIFIED", "full")
	}
}

test_partial_coverage_allowed_only_in_local_and_ci if {
	attestation.decision.outcome == "allow" with input as current("local", "QUALIFIED", "partial")
	attestation.decision.outcome == "allow" with input as current("ci", "QUALIFIED", "partial")
	every env in {"staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"} {
		attestation.decision == {"outcome": "failed_precondition", "reason": "scope_mismatch"} with input as current(env, "QUALIFIED", "partial")
	}
}

test_blocked_evidence_failed_precondition if {
	attestation.decision == {"outcome": "failed_precondition", "reason": "state_not_qualified"} with input as current("staging", "BLOCKED", "full")
}

test_every_non_current_outcome_failed_precondition if {
	every outcome in {"missing", "stale", "expired", "revoked", "unverifiable", "fingerprint_mismatch", "scope_mismatch"} {
		attestation.decision == {"outcome": "failed_precondition", "reason": outcome} with input as {
			"environment": "staging", "verification": outcome, "state": "QUALIFIED", "coverage_mode": "full",
		}
	}
}

test_unavailable_is_retryable_not_allowed if {
	attestation.decision == {"outcome": "unavailable", "reason": "unavailable"} with input as {
		"environment": "staging", "verification": "unavailable", "state": "QUALIFIED", "coverage_mode": "full",
	}
}

test_unknown_environment_accepts_nothing if {
	attestation.decision.outcome == "failed_precondition" with input as current("prod", "QUALIFIED", "full")
}

test_unclassifiable_input_fails_closed if {
	attestation.decision == {"outcome": "failed_precondition", "reason": "unverifiable"} with input as {}
	attestation.decision.outcome == "failed_precondition" with input as {"environment": "staging", "verification": "ok", "state": "QUALIFIED", "coverage_mode": "full"}
	attestation.decision.outcome == "failed_precondition" with input as current("staging", "QUALIFIED", "none")
}
