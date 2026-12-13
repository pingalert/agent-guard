package fixtures.early_deny

import rego.v1

# early-deny fixture.
#
# This bundle stands in for OPA policy evaluation at the Fabric level before
# the production Tool Gateway exists. It is a standalone Rego fixture
# exercised directly by `opa test` (see deny_test.rego) and by
# internal/shared/policy.RunRegoTests from
# internal/shared/policy/early_deny_integration_test.go; it is never loaded
# into an internal/shared/policy.Evaluator (that hardcodes the query
# "data.platform.authz.decision" for the real policies/platform/authz.rego
# bundle -- reusing that package name here would make `opa test ./policies`
# load both bundles' "decision" rule into one conflicting compilation unit).
# The integration test proves the full audit/trace/no-side-effect pipeline
# against the real, unforked policies/platform/authz.rego bundle instead;
# this file only has to prove the Rego-level deny logic in isolation.
#
# The bundle never defines an "allow" or "require_approval" outcome, so no
# envelope evaluated by this fixture can ever authorize a privileged action
# -- deny by default, unconditionally. The reason code names the first
# missing required field so an operator can tell a malformed request apart
# from the deliberate "no production gateway yet" deny.
#
# input is the reduced authorization-subset document internal/shared/policy
# builds from ActionEnvelopeV1 (policy.InputFromEnvelope): principal,
# purpose, capability, resource, environment, classification, labels, risk.
# It never carries tenant_id, action_id, or other full-envelope/audit
# fields (see internal/shared/policy/input.go), matching the same input
# contract policies/platform/authz.rego consumes.

decision := {"outcome": "deny", "reasons": ["missing_identity"], "obligations": []} if {
	object.get(object.get(input, "principal", {}), "id", "") == ""
} else := {"outcome": "deny", "reasons": ["missing_purpose"], "obligations": []} if {
	object.get(input, "purpose", "") == ""
} else := {"outcome": "deny", "reasons": ["missing_capability"], "obligations": []} if {
	object.get(input, "capability", "") == ""
} else := {"outcome": "deny", "reasons": ["missing_environment"], "obligations": []} if {
	object.get(input, "environment", "") == ""
} else := {"outcome": "deny", "reasons": ["missing_dry_run_flag"], "obligations": []} if {
	object.get(object.get(input, "labels", {}), "dry_run", "") != "true"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
