# LOCAL DEMO ONLY (unified enforcement demo). This file is never shipped by the
# chart: the chart's policy is deploy/helm/platform/files/authz.rego, a byte copy of
# policies/platform/authz.rego, which this file does not change. deploy/local/docker-compose.yml
# mounts this file into the tool-gw service (profile demo) as TOOLGW_POLICY_FILE, in place of the
# platform policy, because the platform policy allows nothing an agent principal can call.
#
# It is the same package and decision shape (data.platform.authz.decision) as the platform policy,
# so the gateway loads it unchanged. For the same reason it does not live under policies/: two
# files of package platform.authz in one `opa test ./policies` run give conflicting decisions.
#
# The first three checks are the platform policy's, verbatim: the input must be the
# authorization subset of the envelope, no label may carry a token, and risk level HIGH is denied.
# Then: an agent (or user) principal may call the three demo capabilities the mock tools server
# answers and the two coding-agent capabilities agent-guard-hook asks about (coding.exec, coding.shell: dry runs, nothing
# is executed by the gateway); crm.export and everything else is denied as unmatched. There is no require_approval
# outcome here (the gateway answers it 403): the human-approval hold is the risk gate's
# (policies/governance/risk_map.rego). Reasons are from the Go evaluator's allowlist only
# (internal/shared/policy/evaluator.go); any other reason would be recorded as "sanitized".
package platform.authz

import rego.v1

demo_capabilities := {"kb.search", "repo.read_file", "billing.lookup", "coding.exec", "coding.shell"}

# Allow only on these exact levels: a missing risk or level, another spelling, UNSPECIFIED, a number
# or an unknown value is denied as unmatched (HIGH is denied as risk_high above).
demo_risk_levels := {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"}

demo_principal_types := {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER"}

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
	input.capability == "crm.export"
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	input.capability in demo_capabilities
	object.get(object.get(input, "principal", {}), "type", "") in demo_principal_types
	object.get(object.get(input, "risk", {}), "level", "") in demo_risk_levels
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
