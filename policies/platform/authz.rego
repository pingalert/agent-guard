package platform.authz

import rego.v1

decision := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "tenant_id", "") != ""
} else := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "action_id", "") != ""
} else := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "idempotency_key", "") != ""
} else := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "occurred_at", "") != ""
} else := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "trace", {}) != {}
} else := {"outcome": "deny", "reasons": ["input_not_authorization_subset"], "obligations": []} if {
	object.get(input, "policy", {}) != {}
} else := {"outcome": "deny", "reasons": ["secret_in_input"], "obligations": []} if {
	some value in object.get(input, "labels", {})
	contains(lower(sprintf("%v", [value])), "token")
} else := {"outcome": "deny", "reasons": ["risk_high"], "obligations": []} if {
	object.get(object.get(input, "risk", {}), "level", "") == "RISK_LEVEL_V1_HIGH"
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	input.capability == "dataset.read"
	object.get(object.get(input, "risk", {}), "level", "") == "RISK_LEVEL_V1_LOW"
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_USER"
} else := {"outcome": "require_approval", "reasons": ["risk_medium"], "obligations": ["human_approval"]} if {
	input.capability == "dataset.write"
	object.get(object.get(input, "risk", {}), "level", "") == "RISK_LEVEL_V1_MEDIUM"
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_USER"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
