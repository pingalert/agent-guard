# Rego tests of the local demo policy (authz_demo.rego). They are run by authz_demo_test.go through
# policy.RunRegoTests on exactly these two files, the way internal/shared/policy runs the platform
# policy's fixtures; `opa test ./policies` does not see this directory.
package platform.authz_demo_test

import rego.v1

import data.platform.authz

agent_call(capability, level) := {
	"capability": capability,
	"principal": {"id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "type": "PRINCIPAL_TYPE_V1_AGENT"},
	"delegation_chain": [{"id": "018f6b2a-7c3e-7a11-8b4d-000000000002", "type": "PRINCIPAL_TYPE_V1_USER"}],
	"purpose": "support.agent",
	"resource": {"type": "tool", "id": "018f6b2a-7c3e-7a11-8b4d-000000000003"},
	"environment": "local",
	"classification": ["internal"],
	"labels": {"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"},
	"risk": {"level": level, "score": 0},
}

allow := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}

deny(reason) := {"outcome": "deny", "reasons": [reason], "obligations": []}

test_demo_capabilities_allowed_for_an_agent if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup"} {
		every level in {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"} {
			authz.decision == allow with input as agent_call(capability, level)
		}
	}
}

test_demo_capabilities_allowed_for_a_user if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup"} {
		authz.decision == allow with input as object.union(
			agent_call(capability, "RISK_LEVEL_V1_LOW"),
			{"principal": {"id": "018f6b2a-7c3e-7a11-8b4d-000000000002", "type": "PRINCIPAL_TYPE_V1_USER"}},
		)
	}
}

# The allow is on exactly LOW or MEDIUM: anything else the policy does not recognise is unmatched.
test_unrecognised_risk_levels_unmatched if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup"} {
		every kind in {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER"} {
			base := object.union(
				agent_call(capability, "RISK_LEVEL_V1_LOW"),
				{"principal": {"id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "type": kind}},
			)
			every level in {
				"risk_level_v1_low", "risk_level_v1_medium", "RISK_LEVEL_V1_UNSPECIFIED", "RISK_LEVEL_V1_LOW ",
				" RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_CRITICAL", "7", "", 3, 1, null, true,
			} {
				authz.decision == deny("unmatched") with input as object.union(base, {"risk": {"level": level, "score": 0}})
			}
			# object.union merges recursively, so these start from the input without its risk.
			bare := object.remove(base, ["risk"])
			authz.decision == deny("unmatched") with input as object.union(bare, {"risk": {"score": 0}})
			authz.decision == deny("unmatched") with input as object.union(bare, {"risk": {}})
			authz.decision == deny("unmatched") with input as bare
		}
	}
}

test_other_principal_types_unmatched if {
	every kind in {"PRINCIPAL_TYPE_V1_SERVICE", "PRINCIPAL_TYPE_V1_UNSPECIFIED", "", "agent"} {
		authz.decision == deny("unmatched") with input as object.union(
			agent_call("kb.search", "RISK_LEVEL_V1_LOW"),
			{"principal": {"id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "type": kind}},
		)
	}
	authz.decision == deny("unmatched") with input as object.remove(agent_call("kb.search", "RISK_LEVEL_V1_LOW"), ["principal"])
}

test_crm_export_unmatched if {
	every level in {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM"} {
		authz.decision == deny("unmatched") with input as agent_call("crm.export", level)
	}
}

test_unlisted_capabilities_unmatched if {
	every capability in {
		"payments.refund.execute", "repo.post_review_comment", "dataset.read", "dataset.write",
		"kb.search.admin", "KB.SEARCH", "kb", "",
	} {
		authz.decision == deny("unmatched") with input as agent_call(capability, "RISK_LEVEL_V1_LOW")
	}
	authz.decision == deny("unmatched") with input as object.remove(agent_call("kb.search", "RISK_LEVEL_V1_LOW"), ["capability"])
}

test_risk_high_denied_before_the_allow if {
	every capability in {"kb.search", "repo.read_file", "billing.lookup", "crm.export", "payments.refund.execute"} {
		authz.decision == deny("risk_high") with input as agent_call(capability, "RISK_LEVEL_V1_HIGH")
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
		authz.decision == deny("input_not_authorization_subset") with input as object.union(
			agent_call("kb.search", "RISK_LEVEL_V1_LOW"),
			{field: value},
		)
	}
}

test_label_naming_a_token_denied if {
	authz.decision == deny("secret_in_input") with input as object.union(
		agent_call("kb.search", "RISK_LEVEL_V1_LOW"),
		{"labels": {"note": "my Token here"}},
	)
}

test_never_requires_approval if {
	capabilities := {"kb.search", "repo.read_file", "billing.lookup", "crm.export", "dataset.write", "payments.refund.execute"}
	levels := {"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_HIGH"}
	kinds := {"PRINCIPAL_TYPE_V1_AGENT", "PRINCIPAL_TYPE_V1_USER"}
	every capability in capabilities {
		every level in levels {
			every kind in kinds {
				decision := authz.decision with input as object.union(
					agent_call(capability, level),
					{"principal": {"id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "type": kind}},
				)
				decision.outcome in {"allow", "deny"}
				decision.obligations == []
			}
		}
	}
}
