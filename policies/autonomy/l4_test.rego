package autonomy.l4_test

import rego.v1

import data.autonomy.l4

base := {
	"risk_decision": "allow",
	"risk_score": 5,
	"hitl_decision": "not_requested",
	"high_consequence": false,
	"enforcement_point": "tool_gateway",
	"l4_max_score": 20,
}

eval(patch) := d if {
	d := l4.decision with input as object.union(base, patch)
}

test_bounded_l4_allow if {
	d := eval({})
	d.autonomy_label == "L4"
	d.outcome == "allow"
	d.rule == "bounded_l4_allow"
	d.autonomy_pack == "l4-autonomy-v1"
	d.maker_checker_required == false
}

test_allow_at_threshold_is_l3_hitl_required if {
	d := eval({"risk_score": 20})
	d.autonomy_label == "L3"
	d.outcome == "hitl_required"
}

test_allow_band_top_is_l3 if {
	d := eval({"risk_score": 39})
	d.autonomy_label == "L3"
	d.outcome == "hitl_required"
}

test_step_up_is_l3 if {
	d := eval({"risk_decision": "step_up", "risk_score": 50})
	d.autonomy_label == "L3"
	d.outcome == "hitl_required"
}

test_approve_pending_is_l3_hitl_required if {
	d := eval({"risk_decision": "approve", "risk_score": 75, "hitl_decision": "pending"})
	d.autonomy_label == "L3"
	d.outcome == "hitl_required"
	d.rule == "l3_hitl_required"
}

test_approve_approved_is_l3_allow if {
	d := eval({"risk_decision": "approve", "risk_score": 75, "hitl_decision": "approved"})
	d.autonomy_label == "L3"
	d.outcome == "allow"
	d.rule == "l3_hitl_approved"
}

test_hitl_denied_or_expired_is_deny if {
	every h in ["denied", "expired"] {
		d := eval({"risk_decision": "approve", "risk_score": 80, "hitl_decision": h})
		d.autonomy_label == "L3"
		d.outcome == "deny"
		d.rule == "l3_hitl_refused"
	}
}

test_l4_band_with_hitl_activity_stays_l3 if {
	d := eval({"hitl_decision": "approved"})
	d.autonomy_label == "L3"
}

test_risk_deny_has_no_label if {
	d := eval({"risk_decision": "deny", "risk_score": 95, "hitl_decision": "approved"})
	d.autonomy_label == null
	d.outcome == "deny"
	d.rule == "risk_deny"
}

test_threshold_bounds_l4 if {
	eval({"risk_score": 0, "l4_max_score": 1}).autonomy_label == "L4"
	eval({"risk_score": 1, "l4_max_score": 1}).autonomy_label == "L3"
	eval({"risk_score": 39, "l4_max_score": 40}).autonomy_label == "L4"
}

test_maker_checker_follows_high_consequence_only if {
	eval({"high_consequence": true}).maker_checker_required == true
	eval({"high_consequence": true}).autonomy_label == "L4"
	d := eval({"risk_decision": "approve", "risk_score": 80, "hitl_decision": "approved", "high_consequence": true})
	d.maker_checker_required == true
	d.outcome == "allow"
	eval({"risk_decision": "deny", "risk_score": 99, "high_consequence": false}).maker_checker_required == false
}

test_maker_checker_bypass_rejected if {
	every key in ["maker_checker_approved", "skip_maker_checker", "Maker_Checker_Waived", "checker", "change_request"] {
		d := eval({key: true})
		d.rule == "maker_checker_bypass"
		d.outcome == "deny"
		d.autonomy_label == null
		d.maker_checker_required == true
	}
}

invalid_patch_cases := [
	{"risk_decision": "escalate"},
	{"risk_decision": "ALLOW"},
	{"risk_decision": null},
	{"risk_score": 5.5},
	{"risk_score": 5.0},
	{"risk_score": 5e0},
	{"risk_score": 5E0},
	{"l4_max_score": 20.0},
	{"l4_max_score": 2e1},
	{"risk_score": -1},
	{"risk_score": "5"},
	{"risk_score": 85},
	{"hitl_decision": "waived"},
	{"hitl_decision": null},
	{"high_consequence": "false"},
	{"high_consequence": null},
	{"enforcement_point": "external_assistant"},
	{"enforcement_point": null},
	{"l4_max_score": 0},
	{"l4_max_score": 41},
	{"l4_max_score": 20.5},
	{"autonomy_label": "L4"},
	{"extra": 1},
]

test_unknown_or_malformed_input_fails_closed if {
	every patch in invalid_patch_cases {
		d := eval(patch)
		d.rule == "invalid_input"
		d.outcome == "deny"
		d.autonomy_label == null
		d.maker_checker_required == true
	}
}

test_missing_field_fails_closed if {
	every key in ["risk_decision", "risk_score", "hitl_decision", "high_consequence", "enforcement_point", "l4_max_score"] {
		d := l4.decision with input as object.remove(base, [key])
		d.rule == "invalid_input"
		d.outcome == "deny"
	}
}

test_non_object_input_fails_closed if {
	every doc in [[], "allow", 5, null] {
		d := l4.decision with input as doc
		d.rule == "invalid_input"
		d.outcome == "deny"
	}
}
