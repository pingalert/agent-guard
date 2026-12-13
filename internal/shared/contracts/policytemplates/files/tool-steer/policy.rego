# Policy template "tool-steer" (S2, steer verdict): the "tool-access" template with one more
# answer. Instead of only allowing or denying, a tenant may steer a call of one capability to an
# approved alternative tool, with a reason and optional replacement arguments.
#
# A tenant never edits this file. Its overlay (overlay.schema.json) is the tool-access overlay
# plus one list:
#
#   steers   one entry per capability: {capability, tool, reason, args?}. A call of that
#            capability is answered "steer" with the alternative instead of allowed or denied.
#
# Order: the platform checks (authorization subset, no token in a label, risk level HIGH) and the
# explicit denies come first and win; then a steer; then the allow rules; everything else is
# denied "unmatched". The Go evaluator (internal/shared/policy/steer.go) keeps a steer only when
# the alternative is a tool the calling agent is entitled to in the call's environment, and turns
# any other steer into deny steer_target_not_allowed; the Tool Gateway answers a kept steer 412
# with the alternative and never invokes the original tool. A steer is advice, not permission:
# the alternative is decided afresh when it is called.
#
# Every rule but steer is tool-access's, verbatim. Steering is a template of its own rather than a
# change to tool-access because published versions pin a template's digest
# (internal/exec/toolgw/policy_version.go): changing tool-access would refuse them all.
# Built-ins: object.get, contains, lower, sprintf only (policy.SandboxUnsafeBuiltins).
package templates.tool_steer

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
} else := {"outcome": "steer", "reasons": ["steer"], "obligations": [], "steer": steer} if {
	steer
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	capability_allowed
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}

# The steer of this call's capability: the alternative tool, the reason and the replacement
# arguments (null when the entry has none). The overlay keys steers by capability, so at most one
# entry matches.
steer := {"tool": entry.tool, "reason": object.get(entry, "reason", ""), "args": object.get(entry, "args", null)} if {
	some entry in object.get(data.overlay, "steers", [])
	entry.capability == input.capability
}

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
