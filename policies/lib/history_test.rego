package lib.history_test

import rego.v1

import data.lib.history

entries := [
	{"seq": 7, "tool": "kb.search", "outcome": "allowed", "taint_labels": [], "at": "2026-10-15T10:00:00Z"},
	{"seq": 8, "tool": "vault.read_secret", "outcome": "denied", "taint_labels": ["pii"], "at": "2026-10-15T10:00:01Z"},
	{"seq": 9, "tool": "kb.search", "outcome": "allowed", "taint_labels": [], "at": "2026-10-15T10:00:02Z"},
]

test_has_tool_true_for_a_tool_in_the_window if {
	history.has_tool("vault.read_secret") with input as {"history": entries}
}

test_has_tool_counts_a_denied_attempt if {
	history.has_tool("vault.read_secret") with input as {"history": [entries[1]]}
}

test_has_tool_false_for_another_tool if {
	not history.has_tool("http.post") with input as {"history": entries}
}

test_has_tool_false_without_history if {
	not history.has_tool("vault.read_secret") with input as {"capability": "http.post"}
}

test_has_tool_matches_exactly if {
	not history.has_tool("vault.read") with input as {"history": entries}
	not history.has_tool("VAULT.READ_SECRET") with input as {"history": entries}
}

test_count_by_outcome if {
	history.count("allowed") == 2 with input as {"history": entries}
	history.count("denied") == 1 with input as {"history": entries}
	history.count("steered") == 0 with input as {"history": entries}
}

test_count_is_zero_without_history if {
	history.count("denied") == 0 with input as {}
	history.count("denied") == 0 with input as {"history": []}
}
