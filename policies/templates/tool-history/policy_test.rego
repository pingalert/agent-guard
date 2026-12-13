# Rego tests of the "tool-history" template. Fixture tests set their own overlay; the overlay
# tests (test_overlay_*) read the overlay that is loaded (none under `opa test ./policies`, the
# draft's in a Policy Studio test run). The rules it shares with "tool-access" are proved by that
# template's tests; these prove the history rule and its place in the order.
package templates.tool_history_test

import rego.v1

import data.templates.tool_history

principal_id := "018f6b2a-7c3e-7a11-8b4d-000000000001"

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

user_call(capability) := call(capability, "PRINCIPAL_TYPE_V1_USER", "RISK_LEVEL_V1_LOW", "local")

# The agent's call with its history as the gateway supplies it.
in_run(capability, entries) := object.union(agent_call(capability), {"history": entries})

action(seq, tool, outcome) := {"seq": seq, "tool": tool, "outcome": outcome, "taint_labels": [], "at": "2026-10-15T10:00:00Z"}

allow := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

fixture_overlay := {
	"capabilities": [
		{"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "http.post", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "slack.post_message", "principal_types": ["agent"], "max_risk": "medium"},
		{"capability": "vault.read_secret", "principal_types": ["agent"], "max_risk": "medium"},
	],
	"deny_capabilities": ["crm.export"],
	"sensitive_read_tools": ["vault.read_secret"],
	"egress_tools": ["http.post", "slack.post_message", "crm.export"],
}

# ---- fixture tests -------------------------------------------------------------------------

test_egress_is_allowed_before_a_sensitive_read if {
	tool_history.decision == allow with input as in_run("http.post", [action(1, "kb.search", "allowed")])
		with data.overlay as fixture_overlay
}

test_egress_is_allowed_with_an_empty_history if {
	tool_history.decision == allow with input as in_run("http.post", []) with data.overlay as fixture_overlay
}

# Fail closed: an agent's egress without a history (no proven agent identity) is
# denied, unless the overlay turns the rule off; a user has no history and is decided as in
# tool-access; a non-egress tool is not affected.
test_agent_egress_without_history_is_denied if {
	every egress in {"http.post", "slack.post_message"} {
		tool_history.decision == deny("egress_without_history") with input as agent_call(egress) with data.overlay as fixture_overlay
	}
	tool_history.decision == deny("egress_without_history") with input as object.union(agent_call("http.post"), {"history": null})
		with data.overlay as fixture_overlay
	tool_history.decision == deny("egress_without_history") with input as agent_call("http.post")
		with data.overlay as object.union(fixture_overlay, {"deny_egress_without_history": true})
}

test_egress_without_history_rule_can_be_turned_off if {
	tool_history.decision == allow with input as agent_call("http.post")
		with data.overlay as object.union(fixture_overlay, {"deny_egress_without_history": false})
}

test_user_egress_without_history_is_decided_as_tool_access if {
	tool_history.decision == allow with input as user_call("http.post") with data.overlay as fixture_overlay
}

test_a_non_egress_tool_without_history_is_allowed if {
	tool_history.decision == allow with input as agent_call("kb.search") with data.overlay as fixture_overlay
}

# The history spans the agent's runs: a sensitive read under another run id (or none) counts.
test_a_sensitive_read_in_another_run_counts if {
	other_run := object.union(action(1, "vault.read_secret", "denied"), {"run_id": "018f6b2a-7c3e-7a11-8b4d-000000000009"})
	tool_history.decision == deny("egress_after_sensitive_read") with input as in_run("http.post", [other_run, action(2, "kb.search", "allowed")])
		with data.overlay as fixture_overlay
}

test_egress_is_denied_after_a_sensitive_read if {
	every egress in {"http.post", "slack.post_message"} {
		tool_history.decision == deny("egress_after_sensitive_read") with input as in_run(egress, [
			action(4, "kb.search", "allowed"),
			action(5, "vault.read_secret", "allowed"),
			action(6, "kb.search", "allowed"),
		])
			with data.overlay as fixture_overlay
	}
}

test_a_denied_or_steered_sensitive_read_counts if {
	every outcome in {"denied", "steered", "failed", "flagged"} {
		tool_history.decision == deny("egress_after_sensitive_read") with input as in_run("http.post", [action(1, "vault.read_secret", outcome)])
			with data.overlay as fixture_overlay
	}
}

test_a_non_egress_tool_is_allowed_after_a_sensitive_read if {
	tool_history.decision == allow with input as in_run("kb.search", [action(1, "vault.read_secret", "allowed")])
		with data.overlay as fixture_overlay
}

test_an_explicit_deny_wins_over_the_history_rule if {
	tool_history.decision == deny("unmatched") with input as in_run("crm.export", [action(1, "vault.read_secret", "allowed")])
		with data.overlay as fixture_overlay
}

test_risk_high_wins_over_the_history_rule if {
	probe := object.union(in_run("http.post", [action(1, "vault.read_secret", "allowed")]), {"risk": {"level": "RISK_LEVEL_V1_HIGH", "score": 90}})
	tool_history.decision == deny("risk_high") with input as probe with data.overlay as fixture_overlay
}

test_without_the_lists_history_changes_nothing if {
	overlay := object.remove(fixture_overlay, ["sensitive_read_tools", "egress_tools"])
	tool_history.decision == allow with input as in_run("http.post", [action(1, "vault.read_secret", "allowed")]) with data.overlay as overlay
}

test_an_empty_overlay_denies_everything if {
	tool_history.decision == deny("unmatched") with input as in_run("http.post", [action(1, "vault.read_secret", "allowed")])
		with data.overlay as {"capabilities": []}
}

# ---- overlay tests -------------------------------------------------------------------------

default loaded_overlay := {}

loaded_overlay := data.overlay

# They probe at most the first sample_size entries of each list, so a run costs about the same
# for the largest overlay as for a small one.
sample_size := 10

loaded_reads := array.slice(object.get(loaded_overlay, "sensitive_read_tools", []), 0, sample_size)

loaded_egress := array.slice(object.get(loaded_overlay, "egress_tools", []), 0, sample_size)

probe_capabilities := {c | some c in loaded_egress} | {"kb.search", "http.post"}

# Every egress tool of the loaded overlay is denied after each of its sensitive reads (by the
# history rule, or by an earlier check such as an explicit deny).
test_overlay_egress_after_every_sensitive_read_is_denied if {
	every read in loaded_reads {
		every egress in loaded_egress {
			decision := tool_history.decision with input as in_run(egress, [action(1, read, "allowed")])
			decision.outcome == "deny"
		}
	}
}

# With an empty history, the sensitive-read rule never fires.
test_overlay_empty_history_never_answers_the_history_reason if {
	every capability in probe_capabilities {
		decision := tool_history.decision with input as in_run(capability, [])
		decision.reasons != ["egress_after_sensitive_read"]
	}
}

# Unless the loaded overlay turns it off, every egress tool of an agent without a history is
# denied (by the fail-closed rule, or by an earlier check such as an explicit deny).
test_overlay_agent_egress_without_history_is_denied if {
	every egress in loaded_egress {
		decision := tool_history.decision with input as agent_call(egress)
		denied_unless_off(decision)
	}
}

denied_unless_off(decision) if decision.outcome == "deny"

denied_unless_off(_) if object.get(loaded_overlay, "deny_egress_without_history", true) == false
