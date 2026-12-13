package governance.control_starter

import rego.v1

# Control Starter deny fixture.
#
# Seeded dummy privileged capability's policy-side deny-by-default proof.
# controlstarter.dummy.privileged.execute (internal/modules/governance/denydemo)
# is dry-run only: this bundle never defines an "allow" or "require_approval"
# outcome, so no envelope evaluated by this fixture can ever authorize a
# privileged action, whether or not every required field is present -- there
# is no production customer webhook connected yet.
#
# input is the reduced authorization-subset document
# internal/shared/policy.InputFromEnvelope produces from ActionEnvelopeV1
# (principal, delegation_chain, purpose, capability, resource, environment,
# classification, labels, risk), plus one demo-only field this change adds on
# top without forking the P0 envelope schema: "evidence", the caller-supplied
# evidence reference (internal/modules/governance/denydemo/demo.go copies
# envelope.labels["evidence_ref"] into this field before evaluation).
# delegation_chain and environment are the real, unmodified ActionEnvelopeV1
# fields -- delegated identity is not implemented, so
# delegation here is reduced to "does the envelope carry at least one
# delegation_chain entry with a non-empty principal id", never resolved or
# verified.
#
# This bundle is never loaded into an internal/shared/policy.Evaluator (its
# Decide() hardcodes the query "data.platform.authz.decision" for the real,
# unforked policies/platform/authz.rego bundle -- reusing that package name
# here would create a second, conflicting "decision" rule and break
# `opa test ./policies`, exactly as the early-deny precedent
# in policies/fixtures/early-deny/deny.rego documents). It is exercised
# directly by `opa test` (control_starter_test.rego) and by Go through
# policy.RunRegoTests (internal/modules/governance/denydemo/demo_test.go and
# integration_test.go). internal/modules/governance/denydemo/demo.go proves
# the Fabric-level OPA deny-by-default separately, through the real
# policies/platform/authz.rego bundle and internal/shared/policy.Evaluator,
# and never through this package.

allowed_environment := {"local", "staging"}

has_delegation if {
	some principal in object.get(input, "delegation_chain", [])
	object.get(principal, "id", "") != ""
}

decision := {"outcome": "deny", "reasons": ["missing_delegation"], "obligations": []} if {
	not has_delegation
} else := {"outcome": "deny", "reasons": ["wrong_environment"], "obligations": []} if {
	not object.get(input, "environment", "") in allowed_environment
} else := {"outcome": "deny", "reasons": ["absent_evidence"], "obligations": []} if {
	object.get(input, "evidence", "") == ""
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
