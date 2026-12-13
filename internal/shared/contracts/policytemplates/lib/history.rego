# Trajectory history helpers (S8): the shared policy library's view of input.history, the last
# actions of the calling agent that the Tool Gateway reads from the decision log
# (internal/shared/policy/history.go). Each entry is
#
#   {"seq": int, "tool": capability, "outcome": "allowed" | "denied" | "failed" | "flagged" | "steered",
#    "taint_labels": [label, ...], "at": RFC 3339 time, "run_id": UUID (absent without a run label)}
#
# oldest first, seq its position in the window. The history is keyed by the agent's proven
# identity across its runs; run_id is the caller-asserted agent_run_id label, a label only.
#
# The window is bounded: at most 128 entries (32 by default) within the last 24 hours by
# default; an action older than the window is not seen. It is filled by the agent's own calls,
# a denied attempt included, so an agent can age an action out of it by making more calls (at
# the gateway's rate limit): a rule over it slows an exfiltration and does not guarantee to stop
# it. input.history is [] for an agent with no action in the window and absent when the gateway
# has no history for the caller (a user or service, or an agent without a proven identity); the
# helpers treat an absent history as empty, so a template that must fail closed checks for it
# (tool-history's egress_without_history).
#
# A policy imports the library and calls the helpers by their package name:
#
#   import data.lib.history
#   deny if { input.capability == "http.post"; history.has_tool("vault.read_secret") }
#
# A template uses it by naming it in template.json ("libraries": ["history"]); the catalogue
# then compiles this module with the template's and covers it with the template's digest
# (internal/shared/contracts/policytemplates). Built-ins: object.get and sum only.
package lib.history

import rego.v1

# has_tool(name): the agent called the tool named name within the window, whatever the outcome (a
# denied or steered attempt counts: the intent is in the history).
has_tool(name) if {
	some entry in object.get(input, "history", [])
	entry.tool == name
}

# count(outcome): the number of the window's actions with that outcome; 0 when there is none.
# Inside this package the name is the helper, so the body counts with sum.
count(outcome) := sum([1 |
	some entry in object.get(input, "history", [])
	entry.outcome == outcome
])
