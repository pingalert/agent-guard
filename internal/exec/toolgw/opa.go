package toolgw

import (
	"context"
	"encoding/json"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// ReasonInputTooLarge is the first gate's deny of a call whose policy input, history included,
// is larger than the decision log stores (decisionlog.MaxInputBytes): the call is denied
// (recorded as policy_input_too_large, with no stored input and no policy outcome) and the
// policy is not asked, so no decision is ever made on an input its row cannot keep for replay.
const ReasonInputTooLarge = "input_too_large"

// authorize asks the P0 OPA evaluator (internal/shared/policy with the platform
// authz.rego bundle; no parallel policy) whether the call may execute. Only the outcome
// "allow" proceeds: deny, require_approval (no HITL before P4), an unknown outcome, a
// missing bundle and an evaluator error all deny, before any hook or executor runs.
//
// The policy input is the envelope's authorization subset (policy.InputFromEnvelope)
// with two server-side corrections: the environment is canonicalized (legacy prod ->
// prod-saas), and the risk level/score are raised to the maximum of the envelope, the
// authenticated caller's trusted assessment and the registry base_risk of the pinned
// ToolVersion, so a caller can never lower a tool's risk by declaring it low.
//
// history is the agent's history (history.go), read by the gateway from its decision log;
// it is the only source of input.history. An input that the decision log could not store whole
// (storableSize) is denied input_too_large before the policy runs (fail closed).
//
// A steer (steer.go) is not an allow either: the evaluator accepts it only for a tool caps
// entitles the caller to in this environment and, when the delegation gate runs, that the
// caller's delegation covers (gate nil: it does not), and authorize returns it as a *SteeredError.
func authorize(ctx context.Context, eval *policy.Evaluator, caps CapabilityLookup, envelope *platformv1.ActionEnvelopeV1, trusted *policy.TrustedContext, capability Capability, history []policy.HistoryEntry, gate DelegationChecker) (policy.Decision, error) {
	input := policy.InputFromEnvelope(envelope)
	input.History = history
	input.Environment = canonicalEnvironment(input.Environment)
	input.SteerTarget = steerTarget(caps, input.Environment, trusted, envelope, gate)
	input.InstructionSource, input.Intent = instructionFrom(ctx) // S3 (instruction.go)
	level := envelope.GetRisk().GetLevel()
	if trusted.RiskLevel > level {
		level = trusted.RiskLevel
	}
	if base := baseRiskLevel(capability.BaseRisk); base > level {
		level = base
	}
	input.Risk.Level = level.String()
	if trusted.RiskScore > input.Risk.Score {
		input.Risk.Score = trusted.RiskScore
	}
	if input.Storable() && !storableSize(input) {
		decision := policy.Decision{Outcome: "deny", Reasons: []string{ReasonInputTooLarge}, Obligations: []string{}}
		return decision, deny(denyReason(decision))
	}
	decision := eval.Decide(ctx, input)
	recordPolicyInput(ctx, input, decision.Outcome) // the replay input of this call's decision rows
	if decision.Outcome == policy.OutcomeSteer {
		return decision, steeredFrom(decision)
	}
	if decision.Outcome != "allow" {
		return decision, deny(denyReason(decision))
	}
	return decision, nil
}

// storableSize reports whether input, as recordPolicyInput stores it, is within the decision
// log's bound (decisionlog.CanonicalInput).
func storableSize(input policy.Input) bool {
	raw, err := json.Marshal(input)
	if err != nil {
		return false
	}
	_, ok := decisionlog.CanonicalInput(raw)
	return ok
}

// baseRiskLevel maps the registry vocabulary; an unknown value is treated as high.
func baseRiskLevel(risk string) platformv1.RiskLevelV1 {
	switch risk {
	case "low":
		return platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	case "medium":
		return platformv1.RiskLevelV1_RISK_LEVEL_V1_MEDIUM
	default:
		return platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH
	}
}

func denyReason(decision policy.Decision) string {
	if decision.Outcome == "require_approval" {
		return "approval_required"
	}
	if len(decision.Reasons) > 0 {
		return "policy_" + decision.Reasons[0]
	}
	return "policy_deny"
}
