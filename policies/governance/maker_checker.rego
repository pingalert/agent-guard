package governance.maker_checker

import rego.v1

# maker-checker separation of duties (gap). The same role-pair matrix
# and break-glass renewal cap as internal/modules/governance/sod (matrix.go); the sod service
# evaluates this policy as a second, independent check after its Go matrix and both must allow
# (TestMatrixRegoParity, TestBreakGlassCapParity pin the readers). change-approver is the
# checker of every kind and an auditor never checks; security-lead checks
# only break_glass beyond the renewal cap. tool_classification is made by admin and operator
# only (the agent-owner no longer holds tool.classify).
# trusted_issuer is made by admin only and checked by change-approver only.
# tool_attributes is made by admin and operator and checked by change-approver only.
# sod_matrix is made by admin only and checked by change-approver only. This table is the
# platform floor: a tenant's own matrix (sod/tenant_matrix.go) may only narrow it, and this policy
# still decides every request by the floor. role_mapping is made by admin only and checked by
# change-approver only.
#
# decision input: {kind, maker: {id, role}, checker: {id, role}, reject (bool),
#   chain: {grants: [{start, end, reset}], now, requested_end}}   (chain: break_glass only)
# data.maker_checker.break_glass: {max_renewals, max_total_days, chain_gap_days}, rendered from
# values-fragments/maker-checker.yaml agp.makerChecker.breakGlass. A missing, non-integer,
# negative or zero value fails closed: every grant on an active chain needs security-lead.
#
# HITL is not maker-checker: no input field can carry a HITL approval or token, and an
# unknown input key denies (input_not_maker_checker).

allowed_keys := {"kind", "maker", "checker", "reject", "chain"}

matrix := {
	"policy_change": {"makers": {"admin", "operator"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"break_glass": {"makers": {"operator"}, "checkers": {"change-approver"}, "beyond_cap_checkers": {"security-lead"}},
	"entitlement_prod": {"makers": {"admin"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"kill_recovery": {"makers": {"operator"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"audit_admin": {"makers": {"admin"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"tool_classification": {"makers": {"admin", "operator"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"trusted_issuer": {"makers": {"admin"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"tool_attributes": {"makers": {"admin", "operator"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"sod_matrix": {"makers": {"admin"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
	"role_mapping": {"makers": {"admin"}, "checkers": {"change-approver"}, "beyond_cap_checkers": set()},
}

day_ns := 86400000000000

default_gap_days := 7

# ---- break-glass renewal cap ----------------------------------------------------------------

default config := {}

config := data.maker_checker.break_glass

positive_int(x) if {
	is_number(x)
	regex.match(`^(0|[1-9][0-9]*)$`, json.marshal(x))
	x >= 1
	x <= 3650
}

config_valid if {
	is_object(config)
	{k | some k, _ in config} == {"max_renewals", "max_total_days", "chain_gap_days"}
	positive_int(config.max_renewals)
	positive_int(config.max_total_days)
	positive_int(config.chain_gap_days)
}

gap_days := config.chain_gap_days if {
	is_object(config)
	positive_int(object.get(config, "chain_gap_days", null))
} else := default_gap_days

grants := object.get(object.get(input, "chain", {}), "grants", [])

starts := [ns | some g in grants; ns := time.parse_rfc3339_ns(g.start)]

ends := [ns | some g in grants; ns := time.parse_rfc3339_ns(g.end)]

n := count(grants)

# Grants must be sorted by start (the Go reader sorts them before it asks).
sorted_grants if n < 2

sorted_grants if {
	n >= 2
	every i in numbers.range(1, n - 1) {
		starts[i - 1] <= starts[i]
	}
}

# A chain starts at the first grant, at a security-lead reset, or after a gap of at least
# chain_gap_days since the current chain's maximum expiry. A reset discards the old frontier.
resets contains 0 if n > 0

resets contains i if {
	n >= 2
	some i in numbers.range(1, n - 1)
	grants[i].reset == true
}

# Earlier naturally disconnected grants expire before the next valid grant starts, so
# this prefix maximum since the last explicit reset is also the connected frontier.
prior_frontier(i) := max([ends[j] |
	segment := max({r | some r in resets; r < i})
	some j in numbers.range(segment, i - 1)
])

breaks contains 0 if n > 0

breaks contains i if {
	n >= 2
	some i in numbers.range(1, n - 1)
	grants[i].reset == true
}

breaks contains i if {
	n >= 2
	some i in numbers.range(1, n - 1)
	starts[i] >= prior_frontier(i) + (gap_days * day_ns)
}

chain_start_index := max(breaks) if n > 0

now_ns := time.parse_rfc3339_ns(input.chain.now)

requested_end_ns := time.parse_rfc3339_ns(input.chain.requested_end)

active_chain if {
	n > 0
	now_ns < max([ends[j] | some j in numbers.range(chain_start_index, n - 1)]) + (gap_days * day_ns)
}

renewal := n - chain_start_index if {
	active_chain
} else := 0

within_cap if {
	config_valid
	renewal <= config.max_renewals
	requested_end_ns <= starts[chain_start_index] + (config.max_total_days * day_ns)
}

requires_security_lead if {
	active_chain
	not within_cap
}

renewal_state := {
	"active_chain": active_chain_bool,
	"renewal": renewal,
	"requires_security_lead": requires_security_lead_bool,
}

active_chain_bool if {
	active_chain
} else := false

requires_security_lead_bool if {
	requires_security_lead
} else := false

beyond_cap if {
	input.kind == "break_glass"
	not input.reject
	requires_security_lead
}

# A break-glass rejection by a security lead is evaluated as beyond the cap (it may refuse
# any grant); a change-approver may always refuse.
beyond_cap if {
	input.kind == "break_glass"
	input.reject == true
	input.checker.role == "security-lead"
}

# ---- role-pair decision ---------------------------------------------------------------------

valid_party(p) if {
	is_object(p)
	is_string(p.id)
	regex.match(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`, p.id)
	is_string(p.role)
	p.role != ""
}

valid_input if {
	is_object(input)
	every k, _ in input {
		k in allowed_keys
	}
	valid_party(input.maker)
	valid_party(input.checker)
	is_string(input.kind)
	chain_ok
}

chain_ok if input.kind != "break_glass"

chain_ok if {
	input.kind == "break_glass"
	is_boolean(input.reject)
	sorted_grants
	is_number(now_ns)
	is_number(requested_end_ns)
	count(starts) == n
	count(ends) == n
}

self_approval if lower(input.maker.id) == lower(input.checker.id)

# An unknown kind has no allowlist: conflicting_roles, as in the Go matrix.
maker_ok if input.maker.role in matrix[input.kind].makers

checker_ok if {
	input.kind != "break_glass"
	input.checker.role in matrix[input.kind].checkers
}

checker_ok if {
	input.kind == "break_glass"
	not beyond_cap
	input.checker.role in matrix.break_glass.checkers
}

checker_ok if {
	input.kind == "break_glass"
	beyond_cap
	input.checker.role in matrix.break_glass.beyond_cap_checkers
}

cap_denied if {
	input.kind == "break_glass"
	beyond_cap
	input.checker.role in matrix.break_glass.checkers
}

default decision := {"allow": false, "reason": "conflicting_roles"}

decision := {"allow": false, "reason": "input_not_maker_checker"} if not valid_input

else := {"allow": false, "reason": "self_approval"} if self_approval

else := {"allow": false, "reason": "conflicting_roles"} if not maker_ok

else := {"allow": false, "reason": "break_glass_renewal_cap"} if cap_denied

else := {"allow": true, "reason": ""} if checker_ok
