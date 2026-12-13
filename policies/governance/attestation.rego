package governance.attestation

import rego.v1

# invoke-time attestation decision.
#
# AGP admits a run start that dep.promotion gates only when the attested qualification
# evidence for the agent version is current for exactly what is about to run. The public
# qualification client (internal/shared/qualification.Client) verifies the evidence and
# reports one verification outcome; this bundle turns that outcome, the attested state and
# the attested coverage mode into the run-start decision for the run's environment.
#
# input: {
#   "environment":   canonical topology name of the run start,
#   "verification":  "current" | "missing" | "stale" | "expired" | "revoked" |
#                    "unverifiable" | "fingerprint_mismatch" | "scope_mismatch" | "unavailable",
#   "state":         attested state ("QUALIFIED" | "BLOCKED"),
#   "coverage_mode": attested coverage mode ("full" | "partial")
# }
#
# Only current, QUALIFIED evidence whose coverage mode the environment accepts is allowed.
# Production topologies accept full coverage only; local and ci also accept partial
# coverage. An unknown environment accepts nothing. "unavailable" (the evidence could not be
# fetched) is a retryable failure; every other outcome is FAILED_PRECONDITION. Anything this
# bundle cannot classify is failed_precondition: it never allows what it cannot classify.
#
# The Go decision (internal/modules/governance/invoke/attestation.go, EvidenceDecision and
# AcceptedCoverage) is authoritative at runtime; attestation_test.go evaluates this bundle
# over the full input matrix and fails on any disagreement. This package is exercised by
# `opa test` and never loaded into the platform authz evaluator (it defines no
# data.platform.authz rule).

accepted_coverage := {
	"local": {"full", "partial"},
	"ci": {"full", "partial"},
	"staging": {"full"},
	"prod-saas": {"full"},
	"dedicated": {"full"},
	"hybrid-control": {"full"},
	"hybrid-dp": {"full"},
	"airgap": {"full"},
}

not_current := {
	"missing", "stale", "expired", "revoked", "unverifiable",
	"fingerprint_mismatch", "scope_mismatch",
}

coverage_accepted if {
	some mode in accepted_coverage[input.environment]
	mode == input.coverage_mode
}

default decision := {"outcome": "failed_precondition", "reason": "unverifiable"}

decision := {"outcome": "allow", "reason": "current"} if {
	input.verification == "current"
	input.state == "QUALIFIED"
	coverage_accepted
}

decision := {"outcome": "failed_precondition", "reason": "state_not_qualified"} if {
	input.verification == "current"
	input.state != "QUALIFIED"
}

decision := {"outcome": "failed_precondition", "reason": "scope_mismatch"} if {
	input.verification == "current"
	input.state == "QUALIFIED"
	not coverage_accepted
}

decision := {"outcome": "failed_precondition", "reason": input.verification} if {
	input.verification in not_current
}

decision := {"outcome": "unavailable", "reason": "unavailable"} if {
	input.verification == "unavailable"
}
