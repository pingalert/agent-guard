# Rego tests of the "tool-access" template. Two kinds:
#
#   fixture tests    set their own overlay (`with data.overlay as ...`) and prove the template's
#                    rules. They give the same result whatever overlay is loaded.
#   overlay tests    (test_overlay_*) read the overlay that is actually loaded, data.overlay, and
#                    prove properties every valid overlay must have. `opa test ./policies` loads
#                    no overlay, so there they run over the empty one; a Policy Studio test run
#                    loads the draft's overlay, so there they check the draft itself.
package templates.tool_access_test

import rego.v1

import data.templates.tool_access

principal_id := "018f6b2a-7c3e-7a11-8b4d-000000000001"

# The one agent the fixture overlay names in an agent deny and in a pre-approval.
denied_agent_id := "018f6b2a-7c3e-7a11-8b4d-000000000009"

call(capability, kind, level, environment) := {
	"capability": capability,
	"principal": {"id": principal_id, "type": kind},
	"delegation_chain": [{"id": "018f6b2a-7c3e-7a11-8b4d-000000000002", "type": "PRINCIPAL_TYPE_V1_USER"}],
	"purpose": "support.agent",
	"resource": {"type": "tool", "id": "018f6b2a-7c3e-7a11-8b4d-000000000003"},
	"environment": environment,
	"classification": ["internal"],
	"labels": {"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"},
	"risk": {"level": level, "score": 0},
}

agent_call(capability, level) := call(capability, "PRINCIPAL_TYPE_V1_AGENT", level, "local")

allow := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

# The overlay equivalent to the local demo policy (deploy/local/policy/authz_demo.rego).
demo_overlay := {
	"capabilities": [
		{"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "repo.read_file", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "billing.lookup", "principal_types": ["agent", "user"], "max_risk": "medium"},
	],
	"deny_capabilities": ["crm.export"],
}

fixture_overlay := {
	"capabilities": [
		{"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
		{"capability": "billing.lookup", "principal_types": ["agent"], "max_risk": "low", "environments": ["local", "staging"]},
		{"capability": "crm.export", "principal_types": ["agent", "user", "service"], "max_risk": "medium"},
		{"capability": "repo.read_file", "principal_types": ["service"], "max_risk": "medium"},
	],
	"deny_capabilities": ["crm.export"],
	"deny_agent_capabilities": [{"agent_id": denied_agent_id, "capability": "kb.search"}],
	"pre_approvals": [{"agent_id": denied_agent_id, "capability": "payments.refund.execute", "max_per_day": 5}],
}

# ---- fixture tests -------------------------------------------------------------------------

test_demo_overlay_allows_the_demo_capabilities if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup"} {
		every kind in {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER"} {
			every level in {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"} {
				every environment in {"local", "staging", "prod-saas"} {
					tool_access.decision == allow with input as call(capability, kind, level, environment)
						with data.overlay as demo_overlay
				}
			}
		}
	}
}

test_demo_overlay_denies_crm_export_and_everything_unlisted if {
	every capability in {"crm.export", "payments.refund.execute", "dataset.read", "KB.SEARCH", "kb", ""} {
		tool_access.decision == deny("unmatched") with input as agent_call(capability, "RISK_LEVEL_V1_LOW")
			with data.overlay as demo_overlay
	}
}

test_no_overlay_denies_everything if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup", "crm.export"} {
		tool_access.decision == deny("unmatched") with input as agent_call(capability, "RISK_LEVEL_V1_LOW")
			with data.overlay as {}
	}
}

test_principal_types_are_per_rule if {
	tool_access.decision == allow with input as call("kb.search", "PRINCIPAL_TYPE_V1_USER", "RISK_LEVEL_V1_LOW", "local")
		with data.overlay as fixture_overlay
	tool_access.decision == deny("unmatched") with input as call("kb.search", "PRINCIPAL_TYPE_V1_SERVICE", "RISK_LEVEL_V1_LOW", "local")
		with data.overlay as fixture_overlay
	tool_access.decision == allow with input as call("repo.read_file", "PRINCIPAL_TYPE_V1_SERVICE", "RISK_LEVEL_V1_LOW", "local")
		with data.overlay as fixture_overlay
	tool_access.decision == deny("unmatched") with input as call("repo.read_file", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW", "local")
		with data.overlay as fixture_overlay
	every kind in {"PRINCIPAL_TYPE_V1_UNSPECIFIED", "", "agent", "service"} {
		tool_access.decision == deny("unmatched") with input as call("repo.read_file", kind, "RISK_LEVEL_V1_LOW", "local")
			with data.overlay as fixture_overlay
	}
}

test_max_risk_is_the_highest_level_allowed if {
	other := agent_call("billing.lookup", "RISK_LEVEL_V1_LOW")
	tool_access.decision == allow with input as other with data.overlay as fixture_overlay
	tool_access.decision == deny("unmatched") with input as object.union(other, {"risk": {"level": "RISK_LEVEL_V1_MEDIUM"}})
		with data.overlay as fixture_overlay
	every level in {"risk_level_v1_low", "RISK_LEVEL_V1_UNSPECIFIED", "RISK_LEVEL_V1_LOW ", "", 1, null, true} {
		tool_access.decision == deny("unmatched") with input as object.union(other, {"risk": {"level": level}})
			with data.overlay as fixture_overlay
	}
	tool_access.decision == deny("unmatched") with input as object.remove(other, ["risk"]) with data.overlay as fixture_overlay
}

test_environments_limit_a_rule if {
	other := agent_call("billing.lookup", "RISK_LEVEL_V1_LOW")
	every environment in {"local", "staging"} {
		tool_access.decision == allow with input as object.union(other, {"environment": environment})
			with data.overlay as fixture_overlay
	}
	every environment in {"prod-saas", "ci", "LOCAL", ""} {
		tool_access.decision == deny("unmatched") with input as object.union(other, {"environment": environment})
			with data.overlay as fixture_overlay
	}
	tool_access.decision == deny("unmatched") with input as object.remove(other, ["environment"]) with data.overlay as fixture_overlay
}

test_a_capability_deny_wins_over_its_rule if {
	every kind in {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE"} {
		tool_access.decision == deny("unmatched") with input as call("crm.export", kind, "RISK_LEVEL_V1_LOW", "local")
			with data.overlay as fixture_overlay
	}
}

test_an_agent_deny_is_for_that_agent_only if {
	tool_access.decision == deny("unmatched") with input as object.union(
		agent_call("kb.search", "RISK_LEVEL_V1_LOW"),
		{"principal": {"id": denied_agent_id}},
	)
		with data.overlay as fixture_overlay
	tool_access.decision == allow with input as agent_call("kb.search", "RISK_LEVEL_V1_LOW")
		with data.overlay as fixture_overlay
}

test_a_pre_approval_allows_nothing if {
	every level in {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"} {
		tool_access.decision == deny("unmatched") with input as object.union(
			agent_call("payments.refund.execute", level),
			{"principal": {"id": denied_agent_id}},
		)
			with data.overlay as fixture_overlay
	}
}

test_risk_high_denied_before_any_rule if {
	every capability in {"kb.search", "billing.lookup", "crm.export", "payments.refund.execute"} {
		tool_access.decision == deny("risk_high") with input as agent_call(capability, "RISK_LEVEL_V1_HIGH")
			with data.overlay as fixture_overlay
	}
}

test_envelope_fields_outside_the_authorization_subset_denied if {
	extras := {
		"tenant_id": "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d",
		"action_id": "018f6b2a-7c3e-7a11-8b4d-000000000005",
		"idempotency_key": "demo-1",
		"occurred_at": "2026-10-11T00:00:00Z",
		"trace": {"trace_id": "0af7651916cd43dd8448eb211c80319c"},
		"policy": {"bundle_id": "demo"},
	}
	every field, value in extras {
		tool_access.decision == deny("input_not_authorization_subset") with input as object.union(
			call("kb.search", "PRINCIPAL_TYPE_V1_USER", "RISK_LEVEL_V1_LOW", "local"),
			{field: value},
		)
			with data.overlay as fixture_overlay
	}
}

test_label_naming_a_token_denied if {
	tool_access.decision == deny("secret_in_input") with input as object.union(
		call("kb.search", "PRINCIPAL_TYPE_V1_USER", "RISK_LEVEL_V1_LOW", "local"),
		{"labels": {"note": "my Token here"}},
	)
		with data.overlay as fixture_overlay
}

# ---- overlay tests: the overlay that is loaded ------------------------------------------------
#
# They probe at most the first sample_size entries of each list, so a run costs about the same
# for the largest overlay as for a small one.

default loaded_overlay := {}

loaded_overlay := data.overlay

sample_size := 25

loaded_rules := array.slice(object.get(loaded_overlay, "capabilities", []), 0, sample_size)

loaded_denies := array.slice(object.get(loaded_overlay, "deny_capabilities", []), 0, sample_size)

loaded_agent_denies := array.slice(object.get(loaded_overlay, "deny_agent_capabilities", []), 0, sample_size)

principal_kinds := {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE"}

risk_levels := {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"}

all_levels := risk_levels | {"RISK_LEVEL_V1_HIGH"}

environments := {"local", "prod-saas"}

# Every capability the overlay could answer differently for, and one it cannot name.
probe_capabilities contains rule.capability if some rule in loaded_rules

probe_capabilities contains capability if some capability in loaded_denies

probe_capabilities contains entry.capability if some entry in loaded_agent_denies

probe_capabilities contains "NOT.A.CAPABILITY"

test_overlay_never_requires_approval_and_uses_known_reasons if {
	every capability in probe_capabilities {
		every kind in principal_kinds {
			every level in all_levels {
				decision := tool_access.decision with input as call(capability, kind, level, "local")
				decision.outcome in {"allow", "deny"}
				decision.obligations == []
				count(decision.reasons) == 1
				decision.reasons[0] in {"capability_allowed", "unmatched", "risk_high"}
			}
		}
	}
}

test_overlay_denied_capabilities_are_never_allowed if {
	every capability in loaded_denies {
		every kind in principal_kinds {
			every level in risk_levels {
				every environment in environments {
					tool_access.decision == deny("unmatched") with input as call(capability, kind, level, environment)
				}
			}
		}
	}
}

test_overlay_agent_denies_hold_for_that_agent if {
	every entry in loaded_agent_denies {
		every kind in principal_kinds {
			every level in risk_levels {
				tool_access.decision == deny("unmatched") with input as object.union(
					call(entry.capability, kind, level, "local"),
					{"principal": {"id": entry.agent_id}},
				)
			}
		}
	}
}

test_overlay_risk_high_is_always_denied if {
	every capability in probe_capabilities {
		every kind in principal_kinds {
			tool_access.decision == deny("risk_high") with input as call(capability, kind, "RISK_LEVEL_V1_HIGH", "local")
		}
	}
}

test_overlay_unlisted_capability_is_unmatched if {
	every kind in principal_kinds {
		every level in risk_levels {
			every environment in environments {
				tool_access.decision == deny("unmatched") with input as call("NOT.A.CAPABILITY", kind, level, environment)
			}
		}
	}
}

# pre_approvals change no decision of this policy: with them removed every probe answers the same.
test_overlay_pre_approvals_change_no_decision if {
	without := object.remove(loaded_overlay, ["pre_approvals"])
	every capability in probe_capabilities {
		every kind in principal_kinds {
			every level in risk_levels {
				probe := call(capability, kind, level, "local")
				with_them := tool_access.decision with input as probe
				without_them := tool_access.decision with input as probe with data.overlay as without
				with_them == without_them
			}
		}
	}
}
