# Policy template "tool-injection" (S3, prompt-injection and instruction-source detection): the
# "tool-access" template with three instruction checks over the policy input's
# instruction_source and intent (internal/shared/policy/instruction.go), each off unless the
# tenant's overlay turns it on.
#
# A tenant never edits this file. Its overlay (overlay.schema.json) is the tool-access overlay
# plus one object:
#
#   injection  {enabled, threshold, outcome, instruction_authority, task_alignment, require_segments,
#               on_model_unavailable}
#     enabled                when true, a call that carries an untrusted segment (tool_output,
#                            web or file) whose injection_score is at least threshold is answered
#                            outcome (deny, or require_approval with the human_approval
#                            obligation), reason prompt_injection
#     threshold              1..100, on the scale of injection_score; default 70
#     outcome                deny (default) or require_approval
#     instruction_authority  when true, the instruction authority check (below) denies a call it
#                            finds violated, reason instruction_authority_violated, and an allowed
#                            call it cannot check carries the extra reason
#                            instruction_authority_not_checkable
#     task_alignment         when true, the task alignment check (below) denies a call it finds
#                            misaligned, reason task_misaligned
#     require_segments       when true, a call that carries no instruction text (no
#                            instruction_source, or one with no segment) is denied, reason
#                            instruction_source_missing: the checks above cannot be skipped by
#                            sending no text. Every caller is held to it (a user or service
#                            calling the gateway directly too).
#     on_model_unavailable   allow (default), deny or hold. What a call does when the gateway's model
#                            classifier was configured but did not score one of its untrusted
#                            segments: the segment carries the signal model_unavailable (no usable
#                            answer, the deadline, the route, the budget) or model_pack_off (the
#                            tenant lacks the exec.modelgw pack), and keeps its heuristic score.
#                            allow decides the call by the other checks as before (the row still
#                            says so in its signals); deny answers deny, hold answers
#                            require_approval with the human_approval obligation, reason
#                            injection_model_unavailable (the Tool Gateway's policy gate treats
#                            require_approval as a deny: no approval is created, so hold blocks
#                            exactly as deny does and differs only in the label). It does not need
#                            "enabled", and a gateway
#                            with no model configured never sets the signals. A deny from another
#                            check (prompt_injection, instruction authority, task alignment) wins
#                            over a hold; the content of a call, or its size, can induce the
#                            fallback, so deny is a choice to be made knowingly.
#
# With no injection object, or every switch off, this template decides exactly as tool-access.
#
# The two integrity checks are helpers any rule may call:
#
#   instruction_authority  "held", "violated" or "not_checkable". An untrusted segment must not
#                          change the tool or arguments the trusted instruction asked for: with
#                          input.intent present and an untrusted segment in the call, the check
#                          is violated when the called capability is not intent.tool, or when
#                          intent.arguments_match is false. Without an intent: not_checkable.
#                          Without an untrusted segment: held.
#   task_alignment         "aligned", "misaligned" or "not_checkable". Over input.history (the
#                          run's earlier actions, S8): with an untrusted segment in the call, the
#                          called capability must be the intent's tool or a tool the run was
#                          already allowed to call. Without input.history it is not_checkable
#                          and never denies (a no-op until the gateway supplies history).
#
# Order: the platform checks and the explicit denies come first and win; then the missing
# instruction text check, the injection score, the instruction authority and the task alignment
# checks, then the model fallback; then the allow rules;
# everything else is denied "unmatched". Every rule of tool-access is here verbatim. This is a
# template of its own rather than a change to tool-access because published versions pin a
# template's digest (internal/exec/toolgw/policy_version.go): changing tool-access would refuse
# them all.
#
# Built-ins: object.get, contains, lower, sprintf, count, is_array only (policy.SandboxUnsafeBuiltins).
package templates.tool_injection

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
} else := {"outcome": "deny", "reasons": ["instruction_source_missing"], "obligations": []} if {
	injection_setting("require_segments", false) == true
	count(segments) == 0
} else := {"outcome": "require_approval", "reasons": ["prompt_injection"], "obligations": ["human_approval"]} if {
	injection_detected
	injection_setting("outcome", "deny") == "require_approval"
} else := {"outcome": "deny", "reasons": ["prompt_injection"], "obligations": []} if {
	injection_detected
} else := {"outcome": "deny", "reasons": ["instruction_authority_violated"], "obligations": []} if {
	injection_setting("instruction_authority", false) == true
	instruction_authority == "violated"
} else := {"outcome": "deny", "reasons": ["task_misaligned"], "obligations": []} if {
	injection_setting("task_alignment", false) == true
	task_alignment == "misaligned"
} else := {"outcome": "deny", "reasons": ["injection_model_unavailable"], "obligations": []} if {
	injection_setting("on_model_unavailable", "allow") == "deny"
	model_unavailable
} else := {"outcome": "require_approval", "reasons": ["injection_model_unavailable"], "obligations": ["human_approval"]} if {
	injection_setting("on_model_unavailable", "allow") == "hold"
	model_unavailable
} else := {"outcome": "allow", "reasons": ["capability_allowed", "instruction_authority_not_checkable"], "obligations": []} if {
	capability_allowed
	injection_setting("instruction_authority", false) == true
	instruction_authority == "not_checkable"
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

# ---- instruction checks (S3) -------------------------------------------------------------------

# The overlay's injection object; none, every switch off.
default injection_settings := {}

injection_settings := data.overlay.injection

# injection_setting(name, default) reads one setting of it.
injection_setting(name, default_value) := object.get(injection_settings, name, default_value)

# The segments of the call; none when the gateway received no instruction text.
segments := object.get(object.get(input, "instruction_source", {}), "segments", [])

untrusted_present if {
	some segment in segments
	segment.authority == "untrusted"
}

# injection_detected: the score check is on and an untrusted segment reaches the threshold. A
# trusted segment (the user's or the system's own text) never trips it, whatever it scores.
injection_detected if {
	injection_setting("enabled", false) == true
	some segment in segments
	segment.authority == "untrusted"
	segment.injection_score >= injection_setting("threshold", 70)
}

# model_unavailable: the gateway had a model configured and an untrusted segment was scored by the
# heuristic alone; it says so in the segment's signals (internal/exec/toolgw, instruction.go).
model_unavailable if {
	some segment in segments
	segment.authority == "untrusted"
	some signal in segment.signals
	signal in {"model_unavailable", "model_pack_off"}
}

intent := object.get(input, "intent", {})

# instruction_authority: did an untrusted segment change what the trusted instruction asked for?
instruction_authority := "not_checkable" if {
	object.get(intent, "tool", "") == ""
} else := "held" if {
	not untrusted_present
} else := "violated" if {
	intent.tool != input.capability
} else := "violated" if {
	object.get(intent, "arguments_match", true) == false
} else := "held"

# task_alignment: with an untrusted segment in the call, is the called tool one the task already
# had (the intent's tool, or a tool the run was allowed to call)? A no-op without input.history.
task_alignment := "not_checkable" if {
	not is_array(object.get(input, "history", null))
} else := "aligned" if {
	not untrusted_present
} else := "not_checkable" if {
	count(task_tools) == 0
} else := "aligned" if {
	input.capability in task_tools
} else := "misaligned"

task_tools contains tool if {
	tool := object.get(intent, "tool", "")
	tool != ""
}

task_tools contains entry.tool if {
	some entry in input.history
	entry.outcome == "allowed"
}
