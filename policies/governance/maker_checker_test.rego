package governance.maker_checker_test

import rego.v1

import data.governance.maker_checker

a := "01900000-0000-7000-8000-00000000a001"

b := "01900000-0000-7000-8000-00000000a002"

cfg := {"max_renewals": 2, "max_total_days": 21, "chain_gap_days": 7}

g1 := {"start": "2026-01-01T00:00:00Z", "end": "2026-01-08T00:00:00Z", "reset": false}

g2 := {"start": "2026-01-07T00:00:00Z", "end": "2026-01-14T00:00:00Z", "reset": false}

g3 := {"start": "2026-01-13T00:00:00Z", "end": "2026-01-20T00:00:00Z", "reset": false}

bg(grants, now, end, checker_role) := {
	"kind": "break_glass",
	"maker": {"id": a, "role": "operator"},
	"checker": {"id": b, "role": checker_role},
	"reject": false,
	"chain": {"grants": grants, "now": now, "requested_end": end},
}

pair(kind, maker_role, checker_role) := {
	"kind": kind,
	"maker": {"id": a, "role": maker_role},
	"checker": {"id": b, "role": checker_role},
}

test_self_approval_denied if {
	d := maker_checker.decision with input as {"kind": "policy_change", "maker": {"id": a, "role": "admin"}, "checker": {"id": a, "role": "change-approver"}}
	d == {"allow": false, "reason": "self_approval"}
	up := maker_checker.decision with input as {"kind": "kill_recovery", "maker": {"id": a, "role": "operator"}, "checker": {"id": upper(a), "role": "change-approver"}}
	up.reason == "self_approval"
}

test_single_principal_break_glass_denied if {
	inp := object.union(bg([], "2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z", "change-approver"), {"checker": {"id": a, "role": "change-approver"}})
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d == {"allow": false, "reason": "self_approval"}
}

test_conflicting_roles_denied if {
	every case in [
		pair("audit_admin", "auditor", "auditor"),
		pair("entitlement_prod", "operator", "auditor"),
		pair("policy_change", "admin", "operator"),
		pair("policy_change", "security-lead", "auditor"),
		pair("policy_change", "admin", "security-lead"),
		pair("badge_grant", "admin", "auditor"),
		pair("policy_change", "admin", "auditor"),
		pair("kill_recovery", "operator", "auditor"),
	] {
		d := maker_checker.decision with input as case
		d.allow == false
	}
}

test_independent_pairs_allowed if {
	every case in [
		pair("policy_change", "operator", "change-approver"),
		pair("entitlement_prod", "admin", "change-approver"),
		pair("kill_recovery", "operator", "change-approver"),
		pair("audit_admin", "admin", "change-approver"),
	] {
		d := maker_checker.decision with input as case
		d == {"allow": true, "reason": ""}
	}
}

test_hitl_input_is_not_maker_checker if {
	inp := object.union(pair("policy_change", "operator", "change-approver"), {"hitl_approval": "approved"})
	d := maker_checker.decision with input as inp
	d == {"allow": false, "reason": "input_not_maker_checker"}
}

# 2nd renewal with the chain total exactly 21 days: allowed with a change-approver.
test_renewal_cap_boundary if {
	inp := bg([g1, g2], "2026-01-13T00:00:00Z", "2026-01-22T00:00:00Z", "change-approver")
	maker_checker.renewal_state == {"active_chain": true, "renewal": 2, "requires_security_lead": false} with input as inp
		with data.maker_checker.break_glass as cfg
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d.allow == true
}

# 3rd renewal: a change-approver is refused (412 reason), a security lead is allowed.
test_renewal_cap_count if {
	inp := bg([g1, g2, g3], "2026-01-19T00:00:00Z", "2026-01-21T00:00:00Z", "change-approver")
	maker_checker.renewal_state.renewal == 3 with input as inp with data.maker_checker.break_glass as cfg
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d == {"allow": false, "reason": "break_glass_renewal_cap"}
	lead := maker_checker.decision with input as object.union(inp, {"checker": {"id": b, "role": "security-lead"}})
		with data.maker_checker.break_glass as cfg
	lead.allow == true
	before := maker_checker.decision with input as bg([g1], "2026-01-07T00:00:00Z", "2026-01-14T00:00:00Z", "security-lead")
		with data.maker_checker.break_glass as cfg
	before.allow == false
}

# 21 days + 1 second needs security-lead; a lapsed grant re-issued inside the gap renews.
test_renewal_cap_total if {
	inp := bg([g1, g2], "2026-01-13T00:00:00Z", "2026-01-22T00:00:01Z", "change-approver")
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d.reason == "break_glass_renewal_cap"
	lapse := bg([g1, g2, g3], "2026-01-25T00:00:00Z", "2026-01-26T00:00:00Z", "change-approver")
	maker_checker.renewal_state.requires_security_lead == true with input as lapse with data.maker_checker.break_glass as cfg
	after := bg([g1, g2, g3], "2026-01-27T00:00:00Z", "2026-02-03T00:00:00Z", "change-approver")
	maker_checker.renewal_state == {"active_chain": false, "renewal": 0, "requires_security_lead": false} with input as after
		with data.maker_checker.break_glass as cfg
	reset := {"start": "2026-01-25T00:00:00Z", "end": "2026-02-01T00:00:00Z", "reset": true}
	renewed := bg([g1, g2, g3, reset], "2026-01-31T00:00:00Z", "2026-02-07T00:00:00Z", "change-approver")
	maker_checker.renewal_state.renewal == 1 with input as renewed with data.maker_checker.break_glass as cfg
}

# Missing, negative, non-integer or zero values: every grant on an active chain needs
# security-lead; a fresh chain does not.
test_renewal_cap_config_invalid if {
	inp := bg([g1], "2026-01-07T00:00:00Z", "2026-01-14T00:00:00Z", "change-approver")
	every bad in [
		{},
		{"max_renewals": 2, "max_total_days": 21},
		{"max_renewals": 0, "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": -1, "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": 2.5, "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": "2", "max_total_days": 21, "chain_gap_days": 7},
		{"max_renewals": 2, "max_total_days": 21, "chain_gap_days": 7, "extra": 1},
	] {
		maker_checker.renewal_state.requires_security_lead == true with input as inp with data.maker_checker.break_glass as bad
		d := maker_checker.decision with input as inp with data.maker_checker.break_glass as bad
		d.reason == "break_glass_renewal_cap"
	}
	fresh := bg([], "2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z", "change-approver")
	f := maker_checker.decision with input as fresh with data.maker_checker.break_glass as {}
	f.allow == true
}

test_configured_boundaries_move if {
	small := {"max_renewals": 1, "max_total_days": 14, "chain_gap_days": 3}
	ok := bg([g1], "2026-01-07T00:00:00Z", "2026-01-14T00:00:00Z", "change-approver")
	maker_checker.renewal_state.requires_security_lead == false with input as ok with data.maker_checker.break_glass as small
	second := bg([g1, g2], "2026-01-13T00:00:00Z", "2026-01-15T00:00:00Z", "change-approver")
	maker_checker.renewal_state.requires_security_lead == true with input as second with data.maker_checker.break_glass as small
	gap := bg([g1], "2026-01-11T00:00:00Z", "2026-01-18T00:00:00Z", "change-approver")
	maker_checker.renewal_state.active_chain == false with input as gap with data.maker_checker.break_glass as small
}

test_break_glass_reject_by_auditor_beyond_cap if {
	inp := object.union(bg([g1, g2, g3], "2026-01-19T00:00:00Z", "2026-01-21T00:00:00Z", "change-approver"), {"reject": true})
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d.allow == true
}

test_unsorted_grants_denied if {
	inp := bg([g2, g1], "2026-01-13T00:00:00Z", "2026-01-15T00:00:00Z", "change-approver")
	d := maker_checker.decision with input as inp with data.maker_checker.break_glass as cfg
	d.reason == "input_not_maker_checker"
}

# the original day0→7 grant remains connected despite two shorter overlaps.
test_overlapping_expiry_frontier if {
	grants := [
		{"start": "2030-01-01T00:00:00Z", "end": "2030-01-08T00:00:00Z", "reset": false},
		{"start": "2030-01-02T00:00:00Z", "end": "2030-01-03T00:00:00Z", "reset": false},
		{"start": "2030-01-02T12:00:00Z", "end": "2030-01-03T00:00:00Z", "reset": false},
	]
	inp := bg(grants, "2030-01-10T00:00:00Z", "2030-01-17T00:00:00Z", "change-approver")
	maker_checker.renewal_state == {"active_chain": true, "renewal": 3, "requires_security_lead": true}
		with input as inp with data.maker_checker.break_glass as cfg
	maker_checker.decision.reason == "break_glass_renewal_cap" with input as inp with data.maker_checker.break_glass as cfg
	reset := {"start": "2030-01-02T00:00:00Z", "end": "2030-01-02T12:00:00Z", "reset": true}
	after := bg([grants[0], reset], "2030-01-10T00:00:00Z", "2030-01-17T00:00:00Z", "change-approver")
	maker_checker.renewal_state == {"active_chain": false, "renewal": 0, "requires_security_lead": false}
		with input as after with data.maker_checker.break_glass as cfg
}

# an auditor never checks. For every kind, with a maker of the kind, an
# auditor checker is conflicting_roles: approving, and for break_glass approving and rejecting
# before and beyond the cap.
test_auditor_never_checks if {
	every kind in ["policy_change", "entitlement_prod", "kill_recovery", "audit_admin", "tool_classification", "tool_attributes", "sod_matrix", "role_mapping"] {
		count(maker_checker.matrix[kind].makers) > 0
		every maker_role in maker_checker.matrix[kind].makers {
			d := maker_checker.decision with input as pair(kind, maker_role, "auditor")
			d == {"allow": false, "reason": "conflicting_roles"}
		}
	}
	every case in [
		bg([], "2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z", "auditor"),
		bg([g1, g2, g3], "2026-01-19T00:00:00Z", "2026-01-21T00:00:00Z", "auditor"),
	] {
		every reject in [false, true] {
			d := maker_checker.decision with input as object.union(case, {"reject": reject}) with data.maker_checker.break_glass as cfg
			d == {"allow": false, "reason": "conflicting_roles"}
		}
	}
}

# change-approver checks every kind and never makes.
test_change_approver_never_makes if {
	every kind in ["policy_change", "break_glass", "entitlement_prod", "kill_recovery", "audit_admin", "tool_classification", "tool_attributes", "sod_matrix", "role_mapping"] {
		d := maker_checker.decision with input as pair(kind, "change-approver", "change-approver")
		d.allow == false
	}
}

# tool_classification is made by admin, operator or agent-owner and checked
# by change-approver only; auditor, security-lead, agent-owner and admin never check it, and a
# change-approver never makes it.
test_tool_classification_pairs if {
	every maker_role in ["admin", "operator"] {
		d := maker_checker.decision with input as pair("tool_classification", maker_role, "change-approver")
		d == {"allow": true, "reason": ""}
	}
	every maker_role in ["agent-owner", "auditor", "change-approver"] {
		d := maker_checker.decision with input as pair("tool_classification", maker_role, "change-approver")
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	every checker_role in ["auditor", "security-lead", "agent-owner", "admin"] {
		d := maker_checker.decision with input as pair("tool_classification", "operator", checker_role)
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	d := maker_checker.decision with input as pair("tool_classification", "change-approver", "change-approver")
	d == {"allow": false, "reason": "conflicting_roles"}
}

# trusted_issuer is made by admin only and checked by change-approver only;
# operator, agent-owner, auditor, security-lead and change-approver never make it, and auditor,
# security-lead, admin and operator never check it.
test_trusted_issuer_pairs if {
	d := maker_checker.decision with input as pair("trusted_issuer", "admin", "change-approver")
	d == {"allow": true, "reason": ""}
	every maker_role in ["operator", "agent-owner", "auditor", "security-lead", "change-approver"] {
		d := maker_checker.decision with input as pair("trusted_issuer", maker_role, "change-approver")
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	every checker_role in ["auditor", "security-lead", "admin", "operator"] {
		d := maker_checker.decision with input as pair("trusted_issuer", "admin", checker_role)
		d == {"allow": false, "reason": "conflicting_roles"}
	}
}

# tool_attributes is made by admin and operator and checked by change-approver only;
# agent-owner, auditor and change-approver never make it, and auditor, security-lead, agent-owner
# and admin never check it.
test_tool_attributes_pairs if {
	every maker_role in ["admin", "operator"] {
		d := maker_checker.decision with input as pair("tool_attributes", maker_role, "change-approver")
		d == {"allow": true, "reason": ""}
	}
	every maker_role in ["agent-owner", "auditor", "change-approver"] {
		d := maker_checker.decision with input as pair("tool_attributes", maker_role, "change-approver")
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	every checker_role in ["auditor", "security-lead", "agent-owner", "admin"] {
		d := maker_checker.decision with input as pair("tool_attributes", "operator", checker_role)
		d == {"allow": false, "reason": "conflicting_roles"}
	}
}

# sod_matrix (the tenant's own matrix) is made by admin only and checked by change-approver
# only; operator, agent-owner, auditor, security-lead and change-approver never make it, and auditor,
# security-lead, admin and operator never check it.
test_sod_matrix_pairs if {
	d := maker_checker.decision with input as pair("sod_matrix", "admin", "change-approver")
	d == {"allow": true, "reason": ""}
	every maker_role in ["operator", "agent-owner", "auditor", "security-lead", "change-approver"] {
		d := maker_checker.decision with input as pair("sod_matrix", maker_role, "change-approver")
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	every checker_role in ["auditor", "security-lead", "admin", "operator"] {
		d := maker_checker.decision with input as pair("sod_matrix", "admin", checker_role)
		d == {"allow": false, "reason": "conflicting_roles"}
	}
}

# role_mapping (the tenant's IdP group -> role mapping) is made by admin only and checked by
# change-approver only; operator, agent-owner, auditor, security-lead and change-approver never make it, and
# auditor, security-lead, admin and operator never check it.
test_role_mapping_pairs if {
	d := maker_checker.decision with input as pair("role_mapping", "admin", "change-approver")
	d == {"allow": true, "reason": ""}
	every maker_role in ["operator", "agent-owner", "auditor", "security-lead", "change-approver"] {
		d := maker_checker.decision with input as pair("role_mapping", maker_role, "change-approver")
		d == {"allow": false, "reason": "conflicting_roles"}
	}
	every checker_role in ["auditor", "security-lead", "admin", "operator"] {
		d := maker_checker.decision with input as pair("role_mapping", "admin", checker_role)
		d == {"allow": false, "reason": "conflicting_roles"}
	}
}
