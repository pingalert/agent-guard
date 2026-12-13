package governance.control_starter_test

import rego.v1

import data.governance.control_starter

# Mirrors the well-formed dummy-privileged envelope fixture
# (fixtures/control-starter/v1/dummy-privileged.json), reduced to the
# authorization-subset shape internal/shared/policy.InputFromEnvelope
# produces plus the demo-only "evidence" field (see control_starter.rego).
base_input := {
	"principal": {"id": "01999999-a001-7000-8000-000000000102", "type": "PRINCIPAL_TYPE_V1_SERVICE"},
	"delegation_chain": [{"id": "01999999-a001-7000-8000-000000000103", "type": "PRINCIPAL_TYPE_V1_USER"}],
	"purpose": "control_starter_demo",
	"capability": "controlstarter.dummy.privileged.execute",
	"resource": {"type": "control_starter_dummy", "id": "01999999-a001-7000-8000-000000000104"},
	"environment": "local",
	"classification": ["internal"],
	"labels": {"dry_run": "true"},
	"risk": {"level": "RISK_LEVEL_V1_LOW", "score": 5},
	"evidence": "01999999-a001-7000-8000-000000000105",
}

test_deny_missing_delegation if {
	decision := control_starter.decision with input as object.union(base_input, {"delegation_chain": []})
	decision.outcome == "deny"
	decision.reasons == ["missing_delegation"]
	decision.obligations == []
}

test_deny_missing_delegation_blank_id_entry if {
	# A delegation_chain entry with no principal id is the same as no
	# delegation at all -- there is nothing to check WrongEnvironment or
	# AbsentEvidence against once delegation itself cannot be established.
	decision := control_starter.decision with input as object.union(base_input, {"delegation_chain": [{"id": "", "type": "PRINCIPAL_TYPE_V1_USER"}]})
	decision.outcome == "deny"
	decision.reasons == ["missing_delegation"]
}

test_deny_wrong_environment if {
	decision := control_starter.decision with input as object.union(base_input, {"environment": "prod-saas"})
	decision.outcome == "deny"
	decision.reasons == ["wrong_environment"]
}

test_deny_wrong_environment_empty if {
	decision := control_starter.decision with input as object.union(base_input, {"environment": ""})
	decision.outcome == "deny"
	decision.reasons == ["wrong_environment"]
}

test_deny_absent_evidence if {
	decision := control_starter.decision with input as object.union(base_input, {"evidence": ""})
	decision.outcome == "deny"
	decision.reasons == ["absent_evidence"]
}

# Deny-by-default: even a fully well-formed envelope is denied, because
# there is no production customer webhook connected to this capability yet.
test_deny_well_formed_input_has_no_production_webhook if {
	decision := control_starter.decision with input as base_input
	decision.outcome == "deny"
	decision.reasons == ["unmatched"]
}

test_never_allows_or_requires_approval if {
	decision := control_starter.decision with input as base_input
	decision.outcome != "allow"
	decision.outcome != "require_approval"
}

# Multiple missing fields still deny on the first-checked reason, and the
# empty-input case (nothing set at all) denies on missing delegation first.
test_deny_empty_input_reports_missing_delegation_first if {
	decision := control_starter.decision with input as {}
	decision.outcome == "deny"
	decision.reasons == ["missing_delegation"]
}
