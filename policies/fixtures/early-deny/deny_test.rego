package fixtures.early_deny_test

import rego.v1

import data.fixtures.early_deny

# Mirrors the four missing-* envelope fixtures in this directory, reduced to
# the authorization-subset shape internal/shared/policy.InputFromEnvelope
# produces (see deny.rego). A well-formed envelope is otherwise identical to
# base_input.
base_input := {
	"principal": {"id": "018f7777-7777-7777-8777-777777777779", "type": "PRINCIPAL_TYPE_V1_USER"},
	"purpose": "evaluate",
	"capability": "dataset.read",
	"resource": {"type": "dataset", "id": "018f7777-7777-7777-8777-77777777777a"},
	"environment": "local",
	"classification": ["internal"],
	"labels": {"team": "quality", "dry_run": "true"},
	"risk": {"level": "RISK_LEVEL_V1_LOW", "score": 10},
}

test_deny_missing_identity if {
	decision := early_deny.decision with input as object.union(base_input, {"principal": {"id": "", "type": "PRINCIPAL_TYPE_V1_USER"}})
	decision.outcome == "deny"
	decision.reasons == ["missing_identity"]
	decision.obligations == []
}

test_deny_missing_purpose if {
	decision := early_deny.decision with input as object.union(base_input, {"purpose": ""})
	decision.outcome == "deny"
	decision.reasons == ["missing_purpose"]
}

test_deny_missing_capability if {
	decision := early_deny.decision with input as object.union(base_input, {"capability": ""})
	decision.outcome == "deny"
	decision.reasons == ["missing_capability"]
}

test_deny_missing_environment if {
	decision := early_deny.decision with input as object.union(base_input, {"environment": ""})
	decision.outcome == "deny"
	decision.reasons == ["missing_environment"]
}

test_deny_missing_dry_run_flag if {
	# object.union deep-merges nested objects, so the "labels" override must
	# clear dry_run explicitly rather than omit it.
	decision := early_deny.decision with input as object.union(base_input, {"labels": {"team": "quality", "dry_run": ""}})
	decision.outcome == "deny"
	decision.reasons == ["missing_dry_run_flag"]
}

# Deny-by-default: even a fully well-formed envelope is denied, because
# there is no production Tool Gateway to execute it against yet.
test_deny_well_formed_input_has_no_gateway if {
	decision := early_deny.decision with input as base_input
	decision.outcome == "deny"
	decision.reasons == ["unmatched"]
}

test_never_allows_or_requires_approval if {
	decision := early_deny.decision with input as base_input
	decision.outcome != "allow"
	decision.outcome != "require_approval"
}

# Multiple missing fields still deny on the first-checked reason, and the
# empty-input case (nothing set at all) denies on identity first.
test_deny_empty_input_reports_identity_first if {
	decision := early_deny.decision with input as {}
	decision.outcome == "deny"
	decision.reasons == ["missing_identity"]
}
