# Policy template "tool-access" (D16 Policy Studio, ruling R276 D1): the Tool Gateway's first
# authorization gate, written once by the platform and configured per tenant by data.
#
# A tenant never edits this file. A tenant edits an overlay (overlay.schema.json), which the
# evaluator supplies as the base document data.overlay:
#
#   capabilities             one rule per capability: the principal types that may call it, the
#                            highest risk level it is allowed at, and (optionally) the environments
#   deny_capabilities        capabilities denied for every caller, whatever the rules say
#   deny_agent_capabilities  one capability denied for one agent principal
#   pre_approvals            capped pre-approvals {agent_id, capability, max_per_day}. This policy
#                            ignores them: they are read by the gateway's risk gate, never here
#
# Everything not listed is denied as "unmatched", and so is every call when there is no overlay.
#
# The first three checks are the platform policy's (policies/platform/authz.rego), verbatim: the
# input must be the authorization subset of the envelope, no label may carry a token, and risk
# level HIGH is denied. The decision shape and the reasons are exactly those the Go evaluator
# accepts (internal/shared/policy/evaluator.go): outcome allow or deny, one reason from its
# allowlist, no obligation. There is no require_approval outcome here (the gateway answers it
# 403): the human-approval hold belongs to the risk gate.
#
# This file is its own package because `opa test ./policies` compiles the whole tree together:
# a second module of package platform.authz would conflict with the platform policy. The
# directory name ("tool-access") is deliberately not the package path ("tool_access"): the JSON
# files beside this one are loaded as the base document data.templates["tool-access"] by that
# run and must not collide with this package's rules.
#
# Built-ins: object.get, contains, lower, sprintf only. The evaluator refuses the network,
# runtime, time and randomness built-ins at compile time (policy.SandboxUnsafeBuiltins).
package templates.tool_access

import rego.v1

# The overlay names principal types and risk levels in short form.
principal_types := {
	"agent": "PRINCIPAL_TYPE_V1_AGENT",
	"user": "PRINCIPAL_TYPE_V1_USER",
	"service": "PRINCIPAL_TYPE_V1_SERVICE",
}

# max_risk is the highest level a rule allows. HIGH is not a choice: it is denied above.
risk_levels := {
	"low": {"RISK_LEVEL_V1_LOW"},
	"medium": {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"},
}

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
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []} if {
	capability_denied
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []} if {
	agent_capability_denied
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	capability_allowed
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}

# An explicit deny wins over every rule.
capability_denied if {
	input.capability in data.overlay.deny_capabilities
}

agent_capability_denied if {
	some entry in data.overlay.deny_agent_capabilities
	entry.capability == input.capability
	entry.agent_id == object.get(object.get(input, "principal", {}), "id", "")
}

capability_allowed if {
	some rule in data.overlay.capabilities
	rule.capability == input.capability
	some kind in rule.principal_types
	principal_types[kind] == object.get(object.get(input, "principal", {}), "type", "")
	object.get(object.get(input, "risk", {}), "level", "") in risk_levels[rule.max_risk]
	environment_allowed(rule)
}

# A rule without environments applies in every environment.
environment_allowed(rule) if {
	not rule.environments
}

environment_allowed(rule) if {
	input.environment in rule.environments
}
