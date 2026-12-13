package platform.autonomy

import rego.v1

# the second OPA evaluation of a Tool
# Gateway call, run only at the autonomy gate (after approval, before peer_call) while
# agp.autonomy.l4 is on. The first OPA gate (data.platform.authz, authz.rego) is unchanged and
# never reads this input.
#
# input: the policy.Input of the call with input.autonomy set only by tool-gw:
#   {enabled, label ("L3"|"L4"), pack ("l4-autonomy-v1"), high_consequence (operator-declared,
#    worst case true), maker_checker_required (= high_consequence), maker_checker_decision
#    ("approved"|"absent": the verified server-side two-approver HITL record for this call
#    digest)}.
# A missing label while the switch is on, an inconsistent or mistyped autonomy input, and a
# high-consequence call without an approved maker-checker decision all deny.

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

autonomy := object.get(input, "autonomy", null)

valid_shape if {
	is_object(autonomy)
	{k | some k, _ in autonomy} == {"enabled", "label", "pack", "high_consequence", "maker_checker_required", "maker_checker_decision"}
	is_boolean(autonomy.enabled)
	is_string(autonomy.label)
	is_boolean(autonomy.high_consequence)
	is_boolean(autonomy.maker_checker_required)
	autonomy.maker_checker_decision in {"approved", "absent"}
}

default decision := {"outcome": "deny", "reasons": ["autonomy_input_invalid"], "obligations": []}

decision := deny("autonomy_input_invalid") if {
	not valid_shape
} else := deny("autonomy_disabled") if {
	autonomy.enabled != true
} else := deny("autonomy_label_required") if {
	not autonomy.label in {"L3", "L4"}
} else := deny("autonomy_pack_unknown") if {
	autonomy.pack != "l4-autonomy-v1"
} else := deny("autonomy_input_invalid") if {
	autonomy.maker_checker_required != autonomy.high_consequence
} else := deny("maker_checker_required") if {
	autonomy.high_consequence
	autonomy.maker_checker_decision != "approved"
} else := {"outcome": "allow", "reasons": [sprintf("autonomy_%s", [lower(autonomy.label)])], "obligations": []}
