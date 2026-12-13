package governance.risk_map_test

import rego.v1

import data.governance.risk_map

# score -> allow (0-39), step_up (40-69), approve (70-89), deny (>=90).
# Band edges, the golden refund score, and fail-closed deny for a missing, non-integer,
# non-numeric or out-of-range score.

test_allow_band if {
	every score in [0, 1, 20, 35, 39] {
		risk_map.decision == "allow" with input as {"score": score}
	}
}

test_step_up_band if {
	every score in [40, 55, 69] {
		risk_map.decision == "step_up" with input as {"score": score}
	}
}

test_approve_band if {
	every score in [70, 85, 89] {
		risk_map.decision == "approve" with input as {"score": score}
	}
}

test_deny_band if {
	every score in [90, 99, 100] {
		risk_map.decision == "deny" with input as {"score": score}
	}
}

test_golden_refund_prod_saas_is_deny if {
	risk_map.decision == "deny" with input as {"score": 100}
}

test_golden_refund_staging_requires_approval if {
	risk_map.decision == "approve" with input as {"score": 85}
}

test_missing_score_is_deny if {
	risk_map.decision == "deny" with input as {}
}

test_null_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": null}
}

test_string_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": "10"}
}

test_boolean_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": false}
}

test_fractional_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": 10.5}
}

test_negative_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": -1}
}

test_over_max_score_is_deny if {
	risk_map.decision == "deny" with input as {"score": 101}
}

test_non_object_input_is_deny if {
	risk_map.decision == "deny" with input as [10]
}

test_exactly_one_decision if {
	every score in numbers.range(0, 100) {
		count({d | some d in {"allow", "step_up", "approve", "deny"}; risk_map.decision == d with input as {"score": score}}) == 1
	}
}
