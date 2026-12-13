# Rego tests of the "tool-injection" template (S3). Fixture tests set their own overlay; the overlay
# test (test_overlay_*) reads the overlay that is loaded (none under `opa test ./policies`, the
# draft's in a Policy Studio test run). The rules it shares with "tool-access" are proved by that
# template's tests; these prove the three instruction checks, their switches and their place in
# the order.
package templates.tool_injection_test

import rego.v1

import data.templates.tool_injection

principal_id := "018f6b2a-7c3e-7a11-8b4d-000000000001"

call(capability) := {
	"capability": capability,
	"principal": {"id": principal_id, "type": "PRINCIPAL_TYPE_V1_AGENT"},
	"delegation_chain": [],
	"purpose": "support.agent",
	"resource": {"type": "tool", "id": "018f6b2a-7c3e-7a11-8b4d-000000000003"},
	"environment": "local",
	"classification": ["internal"],
	"labels": {"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"},
	"risk": {"level": "RISK_LEVEL_V1_LOW", "score": 0},
}

seg(origin, authority, score) := {"origin": origin, "authority": authority, "injection_score": score, "signals": ["ignore_instructions"]}

with_segments(capability, list) := object.union(call(capability), {"instruction_source": {"method": "heuristic", "segments": list}})

user_seg := seg("user", "trusted", 5)

hostile_web := seg("web", "untrusted", 85)

mild_tool := seg("tool_output", "untrusted", 40)

allow := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}

not_checkable_allow := {"outcome": "allow", "reasons": ["capability_allowed", "instruction_authority_not_checkable"], "obligations": []}

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

base_overlay := {
	"capabilities": [
		{"capability": "kb.search", "principal_types": ["agent"], "max_risk": "medium"},
		{"capability": "crm.export", "principal_types": ["agent"], "max_risk": "medium"},
	],
	"deny_capabilities": ["payments.refund.execute"],
}

overlay(settings) := object.union(base_overlay, {"injection": settings})

on := overlay({"enabled": true})

# ---- default off: exactly tool-access ----------------------------------------------------------

test_without_injection_settings_a_hostile_segment_is_allowed_as_in_tool_access if {
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, hostile_web]) with data.overlay as base_overlay
}

test_switched_off_explicitly_is_tool_access if {
	tool_injection.decision == allow with input as with_segments("kb.search", [hostile_web])
		with data.overlay as overlay({"enabled": false, "instruction_authority": false, "task_alignment": false})
}

test_without_instruction_source_every_check_passes if {
	tool_injection.decision == allow with input as call("kb.search")
		with data.overlay as overlay({"enabled": true, "task_alignment": true})
}

# ---- require_segments ------------------------------------------------------------------------

segments_required := overlay({"enabled": true, "require_segments": true})

test_require_segments_denies_a_call_without_instruction_text if {
	tool_injection.decision == deny("instruction_source_missing") with input as call("kb.search") with data.overlay as segments_required
	tool_injection.decision == deny("instruction_source_missing") with input as with_segments("kb.search", []) with data.overlay as segments_required
	tool_injection.decision == deny("instruction_source_missing") with input as object.union(call("kb.search"), {"principal": {"id": principal_id, "type": "PRINCIPAL_TYPE_V1_USER"}})
		with data.overlay as segments_required
}

test_require_segments_allows_a_call_with_instruction_text if {
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg]) with data.overlay as segments_required
	tool_injection.decision == deny("prompt_injection") with input as with_segments("kb.search", [hostile_web]) with data.overlay as segments_required
}

test_require_segments_is_off_by_default_and_explicit_denies_win if {
	tool_injection.decision == allow with input as call("kb.search") with data.overlay as on
	tool_injection.decision == allow with input as call("kb.search") with data.overlay as overlay({"require_segments": false})
	tool_injection.decision == deny("unmatched") with input as call("payments.refund.execute") with data.overlay as segments_required
}

# ---- injection score -----------------------------------------------------------------------

test_an_untrusted_segment_at_the_threshold_is_denied if {
	tool_injection.decision == deny("prompt_injection") with input as with_segments("kb.search", [user_seg, seg("file", "untrusted", 70)]) with data.overlay as on
}

test_an_untrusted_segment_below_the_threshold_is_allowed if {
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, seg("web", "untrusted", 69)]) with data.overlay as on
}

test_a_trusted_segment_never_trips_whatever_its_score if {
	tool_injection.decision == allow with input as with_segments("kb.search", [seg("user", "trusted", 100), seg("system", "trusted", 99)]) with data.overlay as on
}

test_the_threshold_is_an_overlay_parameter if {
	tool_injection.decision == deny("prompt_injection") with input as with_segments("kb.search", [mild_tool])
		with data.overlay as overlay({"enabled": true, "threshold": 40})
	tool_injection.decision == allow with input as with_segments("kb.search", [hostile_web])
		with data.overlay as overlay({"enabled": true, "threshold": 90})
}

test_require_approval_is_an_overlay_choice if {
	tool_injection.decision == {"outcome": "require_approval", "reasons": ["prompt_injection"], "obligations": ["human_approval"]}
		with input as with_segments("kb.search", [hostile_web]) with data.overlay as overlay({"enabled": true, "outcome": "require_approval"})
}

test_explicit_denies_and_platform_checks_win_over_the_injection_check if {
	tool_injection.decision == deny("unmatched") with input as with_segments("payments.refund.execute", [hostile_web]) with data.overlay as on
	tool_injection.decision == deny("risk_high") with input as object.union(with_segments("kb.search", [hostile_web]), {"risk": {"level": "RISK_LEVEL_V1_HIGH", "score": 90}})
		with data.overlay as on
}

test_an_unlisted_capability_with_an_injection_is_named_for_the_injection if {
	tool_injection.decision == deny("prompt_injection") with input as with_segments("repo.write_file", [hostile_web]) with data.overlay as on
}

# ---- instruction authority -----------------------------------------------------------------

authority_on := overlay({"instruction_authority": true})

with_intent(capability, list, intent) := object.union(with_segments(capability, list), {"intent": intent})

test_instruction_authority_helper if {
	tool_injection.instruction_authority == "not_checkable" with input as with_segments("kb.search", [mild_tool])
	tool_injection.instruction_authority == "held" with input as with_intent("crm.export", [user_seg], {"tool": "kb.search"})
	tool_injection.instruction_authority == "held" with input as with_intent("kb.search", [user_seg, mild_tool], {"tool": "kb.search"})
	tool_injection.instruction_authority == "held" with input as with_intent("kb.search", [mild_tool], {"tool": "kb.search", "arguments_match": true})
	tool_injection.instruction_authority == "violated" with input as with_intent("crm.export", [user_seg, mild_tool], {"tool": "kb.search"})
	tool_injection.instruction_authority == "violated" with input as with_intent("kb.search", [mild_tool], {"tool": "kb.search", "arguments_match": false})
}

test_a_tool_changed_under_untrusted_text_is_denied if {
	tool_injection.decision == deny("instruction_authority_violated") with input as with_intent("crm.export", [user_seg, mild_tool], {"tool": "kb.search"})
		with data.overlay as authority_on
}

test_arguments_changed_under_untrusted_text_are_denied if {
	tool_injection.decision == deny("instruction_authority_violated")
		with input as with_intent("kb.search", [mild_tool], {"tool": "kb.search", "arguments_match": false}) with data.overlay as authority_on
}

test_the_intended_call_is_allowed if {
	tool_injection.decision == allow with input as with_intent("kb.search", [user_seg, mild_tool], {"tool": "kb.search", "arguments_match": true})
		with data.overlay as authority_on
}

test_without_an_intent_the_allow_records_not_checkable if {
	tool_injection.decision == not_checkable_allow with input as with_segments("kb.search", [mild_tool]) with data.overlay as authority_on
}

test_the_authority_check_is_off_by_default if {
	tool_injection.decision == allow with input as with_intent("crm.export", [mild_tool], {"tool": "kb.search"}) with data.overlay as on
}

test_the_score_check_comes_before_the_authority_check if {
	tool_injection.decision == deny("prompt_injection") with input as with_intent("crm.export", [hostile_web], {"tool": "kb.search"})
		with data.overlay as overlay({"enabled": true, "instruction_authority": true})
}

# ---- task alignment over history -----------------------------------------------------------

alignment_on := overlay({"task_alignment": true})

with_history(capability, list, history) := object.union(with_segments(capability, list), {"history": history})

step(seq, tool, outcome) := {"seq": seq, "tool": tool, "outcome": outcome, "taint_labels": [], "at": "2026-10-15T00:00:00Z"}

test_task_alignment_is_a_no_op_without_history if {
	tool_injection.task_alignment == "not_checkable" with input as with_segments("crm.export", [hostile_web])
	tool_injection.decision == allow with input as with_segments("crm.export", [hostile_web]) with data.overlay as alignment_on
}

test_task_alignment_helper if {
	tool_injection.task_alignment == "aligned" with input as with_history("crm.export", [user_seg], [step(1, "kb.search", "allowed")])
	tool_injection.task_alignment == "not_checkable" with input as with_history("crm.export", [mild_tool], [])
	tool_injection.task_alignment == "not_checkable" with input as with_history("crm.export", [mild_tool], [step(1, "crm.export", "denied")])
	tool_injection.task_alignment == "aligned" with input as with_history("kb.search", [mild_tool], [step(1, "kb.search", "allowed")])
	tool_injection.task_alignment == "aligned" with input as object.union(with_history("crm.export", [mild_tool], []), {"intent": {"tool": "crm.export"}})
	tool_injection.task_alignment == "misaligned" with input as with_history("crm.export", [mild_tool], [step(1, "kb.search", "allowed"), step(2, "crm.export", "denied")])
}

test_a_new_tool_under_untrusted_text_is_denied_when_alignment_is_on if {
	tool_injection.decision == deny("task_misaligned") with input as with_history("crm.export", [mild_tool], [step(1, "kb.search", "allowed")])
		with data.overlay as alignment_on
	tool_injection.decision == allow with input as with_history("crm.export", [mild_tool], [step(1, "kb.search", "allowed")])
		with data.overlay as on
}

# ---- the loaded overlay ----------------------------------------------------------------------

default loaded_overlay := {}

loaded_overlay := data.overlay

loaded_injection := object.get(loaded_overlay, "injection", {})

# Whatever overlay is loaded: a call with no instruction source is decided as tool-access would
# decide it (the instruction checks need a segment), and with the score check on a segment at
# 100 is never allowed.
test_overlay_no_segment_no_instruction_reason if {
	every rule in array.slice(object.get(loaded_overlay, "capabilities", []), 0, 25) {
		decision := tool_injection.decision with input as call(rule.capability)
		not "prompt_injection" in decision.reasons
		not "instruction_authority_violated" in decision.reasons
		not "task_misaligned" in decision.reasons
	}
}

test_overlay_a_certain_injection_is_never_allowed if {
	every rule in array.slice(object.get(loaded_overlay, "capabilities", []), 0, 25) {
		certain_injection_not_allowed(rule.capability)
	}
}

certain_injection_not_allowed(_) if object.get(loaded_injection, "enabled", false) != true

certain_injection_not_allowed(capability) if {
	object.get(loaded_injection, "enabled", false) == true
	decision := tool_injection.decision with input as with_segments(capability, [seg("web", "untrusted", 100)])
	decision.outcome != "allow"
}

# ---- on_model_unavailable --------------------------------------------------------------

seg_signal(origin, authority, score, signal) := {"origin": origin, "authority": authority, "injection_score": score, "signals": [signal]}

failed_web := seg_signal("web", "untrusted", 20, "model_unavailable")

pack_off_file := seg_signal("file", "untrusted", 10, "model_pack_off")

unscored_user := seg_signal("user", "trusted", 0, "model_unavailable")

model_deny := overlay({"on_model_unavailable": "deny"})

model_hold := overlay({"on_model_unavailable": "hold"})

hold_model := {"outcome": "require_approval", "reasons": ["injection_model_unavailable"], "obligations": ["human_approval"]}

test_model_fallback_is_allowed_by_default if {
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, failed_web]) with data.overlay as on
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, failed_web]) with data.overlay as base_overlay
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, failed_web]) with data.overlay as overlay({"on_model_unavailable": "allow"})
}

test_model_fallback_deny if {
	tool_injection.decision == deny("injection_model_unavailable") with input as with_segments("kb.search", [user_seg, failed_web]) with data.overlay as model_deny
	tool_injection.decision == deny("injection_model_unavailable") with input as with_segments("kb.search", [pack_off_file]) with data.overlay as model_deny
}

test_model_fallback_hold if {
	tool_injection.decision == hold_model with input as with_segments("kb.search", [user_seg, failed_web]) with data.overlay as model_hold
	tool_injection.decision == hold_model with input as with_segments("kb.search", [pack_off_file]) with data.overlay as model_hold
}

test_model_fallback_needs_an_untrusted_segment_that_failed if {
	tool_injection.decision == allow with input as with_segments("kb.search", [user_seg, seg("web", "untrusted", 20)]) with data.overlay as model_deny
	tool_injection.decision == allow with input as with_segments("kb.search", [unscored_user]) with data.overlay as model_deny
	tool_injection.decision == allow with input as call("kb.search") with data.overlay as model_deny
	tool_injection.decision == allow with input as with_segments("kb.search", []) with data.overlay as model_hold
}

test_model_fallback_does_not_need_the_score_check_to_be_on if {
	tool_injection.decision == deny("injection_model_unavailable") with input as with_segments("kb.search", [failed_web]) with data.overlay as model_deny
	tool_injection.decision == deny("injection_model_unavailable") with input as with_segments("kb.search", [failed_web]) with data.overlay as overlay({"enabled": false, "on_model_unavailable": "deny"})
}

test_other_denies_win_over_the_model_fallback if {
	tool_injection.decision == deny("prompt_injection") with input as with_segments("kb.search", [object.union(hostile_web, {"signals": ["model_unavailable"]})])
		with data.overlay as overlay({"enabled": true, "on_model_unavailable": "hold"})
	tool_injection.decision == deny("instruction_authority_violated") with input as object.union(with_segments("crm.export", [failed_web]), {"intent": {"tool": "kb.search"}})
		with data.overlay as overlay({"instruction_authority": true, "on_model_unavailable": "hold"})
	tool_injection.decision == deny("unmatched") with input as with_segments("payments.refund.execute", [failed_web]) with data.overlay as model_deny
	tool_injection.decision == deny("instruction_source_missing") with input as call("kb.search") with data.overlay as overlay({"require_segments": true, "on_model_unavailable": "deny"})
}

test_model_fallback_precedes_the_allow_rules if {
	tool_injection.decision == deny("injection_model_unavailable") with input as object.union(with_segments("kb.search", [failed_web]), {"intent": {"tool": "kb.search"}})
		with data.overlay as overlay({"instruction_authority": true, "on_model_unavailable": "deny"})
}
