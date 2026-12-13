package platform.autonomy_test

import rego.v1

import data.platform.autonomy

base := {
	"capability": "refunds.issue",
	"principal": {"id": "01900000-0000-7000-8000-00000000a001", "type": "PRINCIPAL_TYPE_V1_AGENT"},
	"autonomy": {
		"enabled": true, "label": "L4", "pack": "l4-autonomy-v1", "high_consequence": false,
		"maker_checker_required": false, "maker_checker_decision": "absent",
	},
}

with_autonomy(patch) := object.union(base, {"autonomy": object.union(base.autonomy, patch)})

test_autonomy_l4_allow if {
	autonomy.decision == {"outcome": "allow", "reasons": ["autonomy_l4"], "obligations": []} with input as base
}

test_autonomy_l3_allow if {
	autonomy.decision.outcome == "allow" with input as with_autonomy({"label": "L3"})
}

test_autonomy_requires_maker_checker if {
	hc := {"high_consequence": true, "maker_checker_required": true}
	autonomy.decision == {"outcome": "deny", "reasons": ["maker_checker_required"], "obligations": []}
		with input as with_autonomy(hc)
	autonomy.decision.outcome == "allow" with input as with_autonomy(object.union(hc, {"label": "L3", "maker_checker_decision": "approved"}))
}

test_autonomy_label_required if {
	every label in ["", "L5", "l4", "L2"] {
		autonomy.decision.reasons == ["autonomy_label_required"] with input as with_autonomy({"label": label})
	}
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as object.remove(base, ["autonomy"])
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as with_autonomy({"label": null})
}

test_autonomy_input_fail_closed if {
	autonomy.decision.reasons == ["autonomy_disabled"] with input as with_autonomy({"enabled": false})
	autonomy.decision.reasons == ["autonomy_pack_unknown"] with input as with_autonomy({"pack": "other"})
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as with_autonomy({"maker_checker_required": true})
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as with_autonomy({"maker_checker_decision": "trust_me"})
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as with_autonomy({"extra": true})
	autonomy.decision.reasons == ["autonomy_input_invalid"] with input as with_autonomy({"high_consequence": "false"})
}

# A maker-checker claim anywhere else in the input (labels, top level) is not the trusted
# decision: only input.autonomy.maker_checker_decision is read, and only tool-gw sets it.
test_autonomy_decision_not_from_labels if {
	inp := object.union(with_autonomy({"high_consequence": true, "maker_checker_required": true}), {
		"labels": {"maker_checker_decision": "approved"},
		"maker_checker_decision": "approved",
	})
	autonomy.decision.reasons == ["maker_checker_required"] with input as inp
}
