package governance.taint_ifc_test

import rego.v1

import data.governance.taint_ifc

public_model := {"kind": "model", "visibility": "public"}

private_model := {"kind": "model", "visibility": "private"}

# Integration requirement: a SECRET label cannot go to a public model provider.
test_secret_to_public_model_denied if {
	taint_ifc.decision == {"allow": false, "reason": "secret_to_public"} with input as {
		"destination": public_model, "classification": ["secret"], "taint": ["retrieved"],
	}
}

test_secret_uppercase_to_public_model_denied if {
	taint_ifc.decision.reason == "secret_to_public" with input as {"destination": public_model, "classification": ["SECRET"], "taint": []}
}

# The run level is the join: one secret level anywhere dominates public.
test_secret_dominates_public_in_join if {
	taint_ifc.decision.reason == "secret_to_public" with input as {
		"destination": public_model, "classification": ["public", "internal", "secret"], "taint": [],
	}
}

test_secret_to_public_tool_denied if {
	taint_ifc.decision.reason == "secret_to_public" with input as {
		"destination": {"kind": "tool", "visibility": "public"}, "classification": ["secret"], "taint": [],
	}
}

test_pii_to_public_denied if {
	taint_ifc.decision == {"allow": false, "reason": "pii_to_public"} with input as {
		"destination": public_model, "classification": ["internal"], "taint": ["PII", "retrieved"],
	}
}

test_confidential_to_public_allowed if {
	taint_ifc.decision == {"allow": true, "reason": ""} with input as {
		"destination": public_model, "classification": ["confidential"], "taint": ["retrieved"],
	}
}

test_public_to_public_allowed if {
	taint_ifc.decision.allow with input as {"destination": public_model, "classification": ["public"], "taint": []}
}

test_secret_pii_to_private_allowed if {
	taint_ifc.decision == {"allow": true, "reason": ""} with input as {
		"destination": private_model, "classification": ["secret"], "taint": ["pii"],
	}
}

test_missing_taint_is_empty_set if {
	taint_ifc.decision.allow with input as {"destination": private_model, "classification": ["internal"]}
}

test_unregistered_destination_denied if {
	taint_ifc.decision.reason == "destination_unknown" with input as {
		"destination": {"kind": "model"}, "classification": ["public"], "taint": [],
	}
	taint_ifc.decision.reason == "destination_unknown" with input as {
		"destination": {"kind": "model", "visibility": ""}, "classification": ["public"], "taint": [],
	}
}

test_unknown_visibility_denied if {
	taint_ifc.decision.reason == "visibility_unknown" with input as {
		"destination": {"kind": "model", "visibility": "partner"}, "classification": ["public"], "taint": [],
	}
	taint_ifc.decision.reason == "visibility_unknown" with input as {
		"destination": {"kind": "model", "visibility": "PUBLIC"}, "classification": ["public"], "taint": [],
	}
	taint_ifc.decision.reason == "visibility_unknown" with input as {
		"destination": {"kind": "model", "visibility": 1}, "classification": ["public"], "taint": [],
	}
}

test_unknown_destination_kind_denied if {
	taint_ifc.decision.reason == "destination_invalid" with input as {
		"destination": {"kind": "agent", "visibility": "private"}, "classification": ["public"], "taint": [],
	}
	taint_ifc.decision.reason == "destination_invalid" with input as {"classification": ["public"], "taint": []}
}

test_unknown_classification_denied if {
	taint_ifc.decision.reason == "classification_unknown" with input as {
		"destination": private_model, "classification": ["restricted"], "taint": [],
	}
	taint_ifc.decision.reason == "classification_unknown" with input as {"destination": private_model, "classification": [], "taint": []}
	taint_ifc.decision.reason == "classification_unknown" with input as {"destination": private_model, "taint": []}
	taint_ifc.decision.reason == "classification_unknown" with input as {"destination": private_model, "classification": "secret"}
	taint_ifc.decision.reason == "classification_unknown" with input as {"destination": private_model, "classification": [3]}
}

test_invalid_label_denied if {
	taint_ifc.decision.reason == "taint_invalid" with input as {
		"destination": private_model, "classification": ["public"], "taint": ["Bad Label"],
	}
	taint_ifc.decision.reason == "taint_invalid" with input as {
		"destination": private_model, "classification": ["public"], "taint": ["api-key"],
	}
	taint_ifc.decision.reason == "taint_invalid" with input as {"destination": private_model, "classification": ["public"], "taint": "pii"}
	taint_ifc.decision.reason == "taint_invalid" with input as {"destination": private_model, "classification": ["public"], "taint": [7]}
}

test_default_is_never_allow_for_empty_input if {
	not taint_ifc.decision.allow with input as {}
}
