# Rego tests of the "tool-steer" template. Fixture tests set their own overlay; the overlay
# test (test_overlay_*) reads the overlay that is loaded (none under `opa test ./policies`, the
# draft's in a Policy Studio test run). The rules it shares with "tool-access" are proved by that
# template's tests; these prove the steer and its place in the order.
package templates.tool_steer_test

import rego.v1

import data.templates.tool_steer

principal_id := "018f6b2a-7c3e-7a11-8b4d-000000000001"

denied_agent_id := "018f6b2a-7c3e-7a11-8b4d-000000000009"

call(capability, kind, level, environment) := {
	"capability": capability,
	"principal": {"id": principal_id, "type": kind},
	"delegation_chain": [],
	"purpose": "support.agent",
	"resource": {"type": "tool", "id": "018f6b2a-7c3e-7a11-8b4d-000000000003"},
	"environment": environment,
	"classification": ["internal"],
	"labels": {"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"},
	"risk": {"level": level, "score": 0},
}

agent_call(capability) := call(capability, "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW", "local")

allow := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

steered(tool, reason, args) := {"outcome": "steer", "reasons": ["steer"], "obligations": [], "steer": {"tool": tool, "reason": reason, "args": args}}

fixture_overlay := {
	"capabilities": [
		{"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "crm.export", "principal_types": ["agent"], "max_risk": "medium"},
		{"capability": "crm.export_summary", "principal_types": ["agent"], "max_risk": "medium"},
	],
	"deny_capabilities": ["payments.refund.execute"],
	"deny_agent_capabilities": [{"agent_id": denied_agent_id, "capability": "repo.write_file"}],
	"steers": [
		{"capability": "crm.export", "tool": "crm.export_summary", "reason": "Export the summary, not the raw records.", "args": {"limit": 100}},
		{"capability": "repo.write_file", "tool": "repo.open_pull_request", "reason": "Propose the change as a pull request."},
		{"capability": "payments.refund.execute", "tool": "payments.refund.request", "reason": "Request the refund for approval."},
	],
}

test_a_listed_capability_is_steered_with_its_args if {
	tool_steer.decision == steered("crm.export_summary", "Export the summary, not the raw records.", {"limit": 100})
		with input as agent_call("crm.export") with data.overlay as fixture_overlay
}

test_a_steer_without_args_has_null_args if {
	tool_steer.decision == steered("repo.open_pull_request", "Propose the change as a pull request.", null)
		with input as agent_call("repo.write_file") with data.overlay as fixture_overlay
}

test_a_steer_wins_over_an_allow_rule if {
	# crm.export has an allow rule as well; the steer answers first.
	tool_steer.decision.outcome == "steer" with input as agent_call("crm.export") with data.overlay as fixture_overlay
	tool_steer.decision == allow with input as agent_call("crm.export_summary") with data.overlay as fixture_overlay
	tool_steer.decision == allow with input as agent_call("kb.search") with data.overlay as fixture_overlay
}

test_an_explicit_deny_wins_over_a_steer if {
	tool_steer.decision == deny("unmatched") with input as agent_call("payments.refund.execute") with data.overlay as fixture_overlay
	tool_steer.decision == deny("unmatched")
		with input as object.union(agent_call("repo.write_file"), {"principal": {"id": denied_agent_id, "type": "PRINCIPAL_TYPE_V1_AGENT"}})
		with data.overlay as fixture_overlay
}

test_the_platform_checks_win_over_a_steer if {
	other := agent_call("crm.export")
	tool_steer.decision == deny("risk_high") with input as object.union(other, {"risk": {"level": "RISK_LEVEL_V1_HIGH", "score": 90}})
		with data.overlay as fixture_overlay
	tool_steer.decision == deny("input_not_authorization_subset") with input as object.union(other, {"tenant_id": "t"})
		with data.overlay as fixture_overlay
	tool_steer.decision == deny("secret_in_input") with input as object.union(other, {"labels": {"x": "a token"}})
		with data.overlay as fixture_overlay
}

test_unlisted_and_no_overlay_are_unmatched if {
	tool_steer.decision == deny("unmatched") with input as agent_call("dataset.write") with data.overlay as fixture_overlay
	every capability in {"crm.export", "kb.search", "repo.write_file"} {
		tool_steer.decision == deny("unmatched") with input as agent_call(capability) with data.overlay as {}
	}
}

test_a_steer_matches_the_capability_exactly if {
	every capability in {"CRM.EXPORT", "crm.export ", "crm", ""} {
		tool_steer.decision == deny("unmatched") with input as agent_call(capability) with data.overlay as fixture_overlay
	}
}

default loaded_overlay := {}

loaded_overlay := data.overlay

# Bounded like tool-access's overlay tests: a sample of the loaded steers.
loaded_steers := array.slice(object.get(loaded_overlay, "steers", []), 0, 25)

# Every steer of the loaded overlay whose capability is not denied outright answers steer, with
# the entry's own alternative.
test_overlay_every_steer_answers_steer if {
	every entry in loaded_steers {
		denied := entry.capability in object.get(loaded_overlay, "deny_capabilities", [])
		decision := tool_steer.decision with input as agent_call(entry.capability)
		any_of(denied, decision, entry)
	}
}

any_of(true, decision, _) if decision.outcome == "deny"

any_of(false, decision, entry) if {
	decision.outcome == "steer"
	decision.steer.tool == entry.tool
}
