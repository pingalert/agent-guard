package governance.risk_map

import rego.v1

# risk map. input is {"score": <integer 0-100>} computed by the pure Go
# scorer (internal/modules/governance/risk.Score); this policy only maps it to a
# decision and is never an LLM call:
#
#   allow    0-39
#   step_up  40-69
#   approve  70-89   (HITL; the Tool Gateway returns 412 hitl_required and never executes)
#   deny     >= 90   (the Tool Gateway emits risk.threshold_exceeded and never executes)
#
# Fail closed: a missing, null, non-numeric, fractional, negative or > 100 score, or a
# non-object input, is deny. The gateway (internal/exec/toolgw risk_register.go) also
# treats an evaluation error or an undefined/unknown result as deny.

default decision := "deny"

valid_score if {
	is_object(input)
	is_number(input.score)
	input.score == round(input.score)
	input.score >= 0
	input.score <= 100
}

decision := "allow" if {
	valid_score
	input.score < 40
}

decision := "step_up" if {
	valid_score
	input.score >= 40
	input.score < 70
}

decision := "approve" if {
	valid_score
	input.score >= 70
	input.score < 90
}
