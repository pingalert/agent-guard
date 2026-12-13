# Policy template "tool-history" (S8, trajectory history as a policy input): the "tool-access"
# template with two rules over the calling agent's history. The Tool Gateway puts the agent's
# last actions into input.history, read from its own decision log, never from the request
# (internal/shared/policy/history.go); this template reads it through the shared library
# (policies/lib/history.rego, "libraries": ["history"] in template.json).
#
# A tenant never edits this file. Its overlay (overlay.schema.json) is the tool-access overlay
# plus two lists and a switch:
#
#   sensitive_read_tools          tools that read sensitive material, e.g. vault.read_secret
#   egress_tools                  tools that send data out, e.g. http.post
#   deny_egress_without_history   true unless set to false (see the second rule)
#
# The rules:
#
#   egress_after_sensitive_read  a call of an egress tool is denied when the agent's history
#     holds a call of a sensitive-read tool, whatever that call's outcome (an attempt that was
#     denied counts: the intent is in the history).
#   egress_without_history  an agent's call of an egress tool is denied when its input has no
#     history: the gateway proved no agent identity it could read a history for, so the first
#     rule cannot be applied (fail closed). An agent with no earlier action has an empty
#     history, not none. A user or service caller has no history and is decided as in
#     tool-access. Setting deny_egress_without_history to false turns this rule off.
#
# What the history is, and what it is not:
#
#   - It is keyed by the agent's proven identity (the authenticated agent principal) across
#     its runs. The agent_run_id label is caller-asserted: each entry carries it as run_id, a
#     label only, and leaving it out or changing it does not reset the history.
#   - It is a bounded window: the agent's last 32 actions by default (at most 128) within the
#     last 24 hours by default (TOOLGW_POLICY_HISTORY_LIMIT, TOOLGW_POLICY_HISTORY_WINDOW). A
#     read older than the window is no longer seen.
#   - The window is filled by the agent's own calls, a denied attempt included, so an agent can
#     push a sensitive read out of it by making more calls (each one costs the tenant's gateway
#     rate limit, which runs before any call is recorded). The rule slows an exfiltration; it
#     does not guarantee to stop it.
#
# Order: the platform checks and the explicit denies come first, unchanged; then the history
# rules; then the allow rules; everything else is denied "unmatched". Every rule but the history
# rules is tool-access's, verbatim. This is a template of its own rather than a change to
# tool-access because published versions pin a template's digest
# (internal/exec/toolgw/policy_version.go): changing tool-access would refuse them all.
# Built-ins: object.get, contains, lower, sprintf, and the library's sum only
# (policy.SandboxUnsafeBuiltins).
package templates.tool_history

import rego.v1

import data.lib.history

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
} else := {"outcome": "deny", "reasons": ["egress_without_history"], "obligations": []} if {
	egress_without_history
} else := {"outcome": "deny", "reasons": ["egress_after_sensitive_read"], "obligations": []} if {
	egress_after_sensitive_read
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	capability_allowed
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}

# An agent's egress tool without a history (no proven agent identity): on unless the overlay
# sets deny_egress_without_history to false.
egress_without_history if {
	object.get(data.overlay, "deny_egress_without_history", true) != false
	input.capability in object.get(data.overlay, "egress_tools", [])
	object.get(object.get(input, "principal", {}), "type", "") == principal_types.agent
	object.get(input, "history", null) == null
}

# An egress tool, once the agent's history holds a sensitive read.
egress_after_sensitive_read if {
	input.capability in object.get(data.overlay, "egress_tools", [])
	some tool in object.get(data.overlay, "sensitive_read_tools", [])
	history.has_tool(tool)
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
