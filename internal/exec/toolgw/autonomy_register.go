package toolgw

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// autonomy gate (moved here; option A; I6).
//
// With agp.autonomy.l4 on (AGP_AUTONOMY_L4_ENABLED), the autonomy gate runs after the HITL
// approval gate and before peer_call: limiter, opa, delegation, identity, risk, approval,
// autonomy, peer_call, bundle, kill, observe, execute. It is a SECOND, separate OPA
// evaluation: the first opa gate (data.platform.authz) is unchanged and never sees
// policy.Input.Autonomy; this gate queries data.platform.autonomy.decision only.
//
// The gate builds policy.Input.Autonomy itself, from server-side state only:
//
//   - label: the l4-autonomy-v1 pack (injected Label; internal/exec may not import
//     internal/modules) over this call's risk decision and score (recorded by the risk gate)
//     and its HITL decision (recorded by the approval gate when a token was redeemed);
//   - high_consequence: the operator-declared flag of the tool version (injected
//     HighConsequence; a miss or read error is true);
//   - maker_checker_decision: the verified server-side two-approver HITL record for this call
//     digest (injected MakerChecker), "approved" or "absent". It is never read from caller
//     labels, the envelope or any input.
//
// A label the pack cannot compute is sent as missing and the policy denies; a pack outcome
// other than allow is enforced (deny 403, hitl_required 412); a policy that is not "allow",
// an evaluation error or a missing risk outcome denies. Everything fails closed before any
// side effect.

// Autonomy reasons (audited through the gateway deny path).
const (
	reasonAutonomyLabelMissing = "autonomy_label_required"
	reasonAutonomyPolicyError  = "autonomy_policy_error"
	reasonAutonomyDenied       = "autonomy_denied"

	autonomyQuery   = "data.platform.autonomy.decision"
	autonomyTimeout = time.Second
	// AutonomyPack is the l4-autonomy-v1 pack the label comes from.
	AutonomyPack = "l4-autonomy-v1"
)

// HITL decisions the gate passes to the pack.
const (
	HITLNotRequested = "not_requested"
	HITLApproved     = "approved"
)

// callState is the per-call record of the risk and approval outcomes (created by runP4).
type callState struct {
	mu           sync.Mutex
	riskSet      bool
	riskDecision string
	riskScore    int
	scorePresent bool
	hitl         string
	// explanation is the risk gate's score and breakdown for a hitl_required 412.
	explanation *RiskExplanation
}

type callStateKey struct{}

func withCallState(ctx context.Context) context.Context {
	return context.WithValue(ctx, callStateKey{}, &callState{hitl: HITLNotRequested})
}

func callStateFrom(ctx context.Context) *callState {
	st, _ := ctx.Value(callStateKey{}).(*callState)
	return st
}

func recordRisk(ctx context.Context, decision string, score int, present bool) {
	if st := callStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.riskSet, st.riskDecision, st.riskScore, st.scorePresent = true, decision, score, present
		st.mu.Unlock()
	}
	recordDecisionRisk(ctx, decision, score, present) // the score and band of the decision row
}

func recordHITLApproved(ctx context.Context) {
	if st := callStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.hitl = HITLApproved
		st.mu.Unlock()
	}
}

// AutonomyFactors is the pack input (mirrors internal/modules/governance/autonomy.Input).
type AutonomyFactors struct {
	RiskDecision    string
	RiskScore       int
	HITLDecision    string
	HighConsequence bool
}

// AutonomyLabel is the pack result (mirrors autonomy.Decision).
type AutonomyLabel struct {
	Label                string // "L3", "L4" or "" (no label)
	Outcome              string // allow, hitl_required or deny
	MakerCheckerRequired bool
}

// AutonomyPolicy is the prepared policies/platform/autonomy.rego query.
type AutonomyPolicy struct{ prepared rego.PreparedEvalQuery }

// NewAutonomyPolicy compiles the autonomy policy source (entrypoint
// data.platform.autonomy.decision).
func NewAutonomyPolicy(source string) (*AutonomyPolicy, error) {
	prepared, err := rego.New(rego.Query(autonomyQuery), rego.SetRegoVersion(ast.RegoV1),
		rego.Module("autonomy.rego", source)).PrepareForEval(context.Background())
	if err != nil {
		return nil, err
	}
	return &AutonomyPolicy{prepared: prepared}, nil
}

// Decide evaluates one input: (allowed, first reason). Any error is a deny.
func (p *AutonomyPolicy) Decide(ctx context.Context, input policy.Input) (bool, string) {
	if p == nil {
		return false, reasonAutonomyPolicyError
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return false, reasonAutonomyPolicyError
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		return false, reasonAutonomyPolicyError
	}
	ctx, cancel := context.WithTimeout(ctx, autonomyTimeout)
	defer cancel()
	results, err := p.prepared.Eval(ctx, rego.EvalInput(doc))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return false, reasonAutonomyPolicyError
	}
	out, _ := results[0].Expressions[0].Value.(map[string]any)
	outcome, _ := out["outcome"].(string)
	reasons := stringSlice(out["reasons"])
	if outcome == "allow" {
		return true, ""
	}
	if len(reasons) == 0 || !autonomyPolicyReasons[reasons[0]] {
		return false, reasonAutonomyDenied
	}
	return false, reasons[0]
}

var autonomyPolicyReasons = map[string]bool{
	"autonomy_input_invalid": true, "autonomy_disabled": true, reasonAutonomyLabelMissing: true,
	"autonomy_pack_unknown": true, "maker_checker_required": true,
}

func stringSlice(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// AutonomyGateHook is the autonomy gate. Every field is required.
type AutonomyGateHook struct {
	// Label is the l4-autonomy-v1 pack (autonomy.Pack.Evaluate in production).
	Label func(AutonomyFactors) (AutonomyLabel, error)
	// HighConsequence is the operator-declared flag of the tool version; a miss is true.
	HighConsequence func(ctx context.Context, tenantID, capability string, toolVersion int) bool
	// MakerChecker is the server-side two-approver lookup by call digest: "approved" or
	// "absent". It never reads the envelope's labels or caller input.
	MakerChecker func(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) string
	// Policy is the compiled policies/platform/autonomy.rego.
	Policy *AutonomyPolicy
}

// autonomyRegistry holds the autonomy gate (kept here so the P4 registrar files are not
// rewritten). Until RegisterAutonomyGate is called the gate is a no-op: agp.autonomy.l4 off
// means no autonomy gate and no label.
var autonomyRegistry = struct {
	sync.RWMutex
	gate AutonomyGate
}{}

// RegisterAutonomyGate installs the autonomy gate (process-wide, at boot).
func RegisterAutonomyGate(gate AutonomyGate) error {
	if gate == nil {
		return errNilHook
	}
	autonomyRegistry.Lock()
	defer autonomyRegistry.Unlock()
	autonomyRegistry.gate = gate
	return nil
}

type noopAutonomy struct{}

func (noopAutonomy) Authorize(context.Context, Call, *platformv1.ActionEnvelopeV1) error { return nil }

func currentAutonomy() AutonomyGate {
	autonomyRegistry.RLock()
	defer autonomyRegistry.RUnlock()
	if autonomyRegistry.gate == nil {
		return noopAutonomy{}
	}
	return autonomyRegistry.gate
}

// resetAutonomyGate restores the no-op gate (tests; production never unregisters).
func resetAutonomyGate() {
	autonomyRegistry.Lock()
	defer autonomyRegistry.Unlock()
	autonomyRegistry.gate = nil
}

// InstallAutonomyGate validates the hook and registers it through the P4 registrars.
func InstallAutonomyGate(hook AutonomyGateHook) error {
	if hook.Label == nil || hook.HighConsequence == nil || hook.MakerChecker == nil || hook.Policy == nil {
		return errNilHook
	}
	return RegisterAutonomyGate(hook)
}

// Authorize enforces the autonomy decision for one call. It never executes anything.
func (h AutonomyGateHook) Authorize(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error {
	if h.Label == nil || h.HighConsequence == nil || h.MakerChecker == nil || h.Policy == nil || envelope == nil {
		return ErrDependency
	}
	st := callStateFrom(ctx)
	if st == nil {
		return deny(reasonAutonomyLabelMissing)
	}
	st.mu.Lock()
	riskSet, riskDecision, riskScore, present, hitlDecision := st.riskSet, st.riskDecision, st.riskScore, st.scorePresent, st.hitl
	st.mu.Unlock()
	highConsequence := h.HighConsequence(ctx, call.TenantID, call.Capability, call.ToolVersion)
	label := AutonomyLabel{MakerCheckerRequired: highConsequence}
	if riskSet && present {
		if got, err := h.Label(AutonomyFactors{RiskDecision: riskDecision, RiskScore: riskScore, HITLDecision: hitlDecision,
			HighConsequence: highConsequence}); err == nil {
			label = got
		}
	}
	decision := "absent"
	if highConsequence {
		decision = h.MakerChecker(ctx, call, envelope)
		if decision != "approved" {
			decision = "absent"
		}
	}
	input := policy.InputFromEnvelope(envelope)
	input.Environment = canonicalEnvironment(input.Environment)
	input.Autonomy = &policy.AutonomyInput{Enabled: true, Label: label.Label, Pack: AutonomyPack, HighConsequence: highConsequence,
		MakerCheckerRequired: label.MakerCheckerRequired, MakerCheckerDecision: decision}
	allowed, reason := h.Policy.Decide(ctx, input)
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("toolgw.autonomy_label", label.Label),
		attribute.Bool("toolgw.high_consequence", highConsequence), attribute.String("toolgw.maker_checker_decision", decision))
	if !allowed {
		return deny(reason)
	}
	switch label.Outcome {
	case "allow":
		return nil
	case "hitl_required":
		return hitlRequired(ctx) // with the score the risk gate computed for this call
	}
	return deny(reasonAutonomyDenied)
}
