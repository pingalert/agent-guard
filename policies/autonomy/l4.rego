package autonomy.l4

import rego.v1

# named deterministic policy pack l4-autonomy-v1 (pack agp.autonomy.l4).
# Same ordered, first-match table as internal/modules/governance/autonomy (Go parity is
# tested in TestScoreMapsToL3L4):
#
#   risk_deny         risk deny                                         -> no label, deny
#   bounded_l4_allow  risk allow, risk_score < l4_max_score, no HITL    -> L4, allow
#   l3_hitl_approved  allow/step_up/approve, HITL approved              -> L3, allow
#   l3_hitl_refused   allow/step_up/approve, HITL denied or expired     -> L3, deny
#   l3_hitl_required  allow/step_up/approve, HITL not_requested/pending -> L3, hitl_required
#
# input: {risk_decision, risk_score (integer 0-100, must match its risk_map.rego band),
# hitl_decision, high_consequence (boolean), enforcement_point ("tool_gateway" only),
# l4_max_score (integer 1-40, trusted configuration)}.
#
# HITL and maker-checker are distinct controls: maker_checker_required is high_consequence
# on every row and no label or HITL approval clears it. An input key naming maker-checker (or
# a change request) is maker_checker_bypass; any other unknown, missing, null, mistyped,
# out-of-range or inconsistent input is invalid_input. Both fail closed: deny, no label,
# maker_checker_required true.

allowed_keys := {"risk_decision", "risk_score", "hitl_decision", "high_consequence", "enforcement_point", "l4_max_score"}

risk_decisions := {"allow", "step_up", "approve", "deny"}

hitl_decisions := {"not_requested", "pending", "approved", "denied", "expired"}

labeled_risk := {"allow", "step_up", "approve"}

fail_closed(rule) := {
	"autonomy_pack": "l4-autonomy-v1",
	"autonomy_label": null,
	"outcome": "deny",
	"rule": rule,
	"maker_checker_required": true,
}

default decision := {
	"autonomy_pack": "l4-autonomy-v1",
	"autonomy_label": null,
	"outcome": "deny",
	"rule": "invalid_input",
	"maker_checker_required": true,
}

bypass if {
	is_object(input)
	some key, _ in input
	bypass_key(lower(key))
}

bypass_key(key) if contains(key, "maker")

bypass_key(key) if contains(key, "checker")

bypass_key("change_request")

# An integer is an integer JSON numeral: 5 is accepted, 5.0, 5e0 and 5E0 are not (the Go
# parser, strconv.Atoi on the raw token, rejects them too). OPA keeps the literal, which
# json.marshal returns unchanged.
is_int(x) if {
	is_number(x)
	regex.match(`^-?(0|[1-9][0-9]*)$`, json.marshal(x))
}

band(score) := "allow" if score < 40

band(score) := "step_up" if {
	score >= 40
	score < 70
}

band(score) := "approve" if {
	score >= 70
	score < 90
}

band(score) := "deny" if score >= 90

valid if {
	is_object(input)
	not bypass
	{key | some key, _ in input} == allowed_keys
	is_string(input.risk_decision)
	input.risk_decision in risk_decisions
	is_int(input.risk_score)
	input.risk_score >= 0
	input.risk_score <= 100
	band(input.risk_score) == input.risk_decision
	is_string(input.hitl_decision)
	input.hitl_decision in hitl_decisions
	is_boolean(input.high_consequence)
	input.enforcement_point == "tool_gateway"
	is_int(input.l4_max_score)
	input.l4_max_score >= 1
	input.l4_max_score <= 40
}

row(label, outcome, rule) := {
	"autonomy_pack": "l4-autonomy-v1",
	"autonomy_label": label,
	"outcome": outcome,
	"rule": rule,
	"maker_checker_required": input.high_consequence,
}

# First match, expressed with mutually exclusive guards so exactly one row holds.
matched := row(null, "deny", "risk_deny") if {
	input.risk_decision == "deny"
}

matched := row("L4", "allow", "bounded_l4_allow") if {
	input.risk_decision == "allow"
	input.risk_score < input.l4_max_score
	input.hitl_decision == "not_requested"
}

matched := row("L3", "allow", "l3_hitl_approved") if {
	input.risk_decision in labeled_risk
	input.hitl_decision == "approved"
}

matched := row("L3", "deny", "l3_hitl_refused") if {
	input.risk_decision in labeled_risk
	input.hitl_decision in {"denied", "expired"}
}

matched := row("L3", "hitl_required", "l3_hitl_required") if {
	input.risk_decision in labeled_risk
	input.hitl_decision in {"not_requested", "pending"}
	not l4_band
}

l4_band if {
	input.risk_decision == "allow"
	input.risk_score < input.l4_max_score
	input.hitl_decision == "not_requested"
}

decision := fail_closed("maker_checker_bypass") if bypass

decision := matched if valid
