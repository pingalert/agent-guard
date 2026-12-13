package governance.a2a_depth_test

import rego.v1

import data.governance.a2a_depth

test_depth_two_allowed if {
	a2a_depth.decision == {"outcome": "allow", "reasons": []} with input as {"chain_depth": 2}
}

test_depth_three_allowed if {
	a2a_depth.decision.outcome == "allow" with input as {"chain_depth": 3}
}

test_depth_four_failed_precondition if {
	a2a_depth.decision == {"outcome": "failed_precondition", "reasons": ["a2a_depth_exceeded"]} with input as {"chain_depth": 4}
}

test_depth_far_over_cap_failed_precondition if {
	a2a_depth.decision.outcome == "failed_precondition" with input as {"chain_depth": 1000000}
}

test_depth_one_invalid if {
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": 1}
}

test_depth_zero_and_negative_invalid if {
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": 0}
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": -4}
}

test_missing_depth_invalid if {
	a2a_depth.decision == {"outcome": "invalid", "reasons": ["a2a_depth_invalid"]} with input as {}
}

test_non_integer_depth_invalid if {
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": "3"}
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": 2.5}
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": null}
	a2a_depth.decision.outcome == "invalid" with input as {"chain_depth": true}
}

test_cap_matches_p4_delegation if {
	a2a_depth.max_chain_depth == 3
}
