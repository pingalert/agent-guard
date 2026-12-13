package toolgw

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/types/known/structpb"
)

// RiskGate. RiskGateHook is registered through the P4 RegisterRiskGate hook
// (p4register.go) and runs inside the agp.identity checks after DelegationChecker and
// IdentityVerifier and before ApprovalGate and execute; gateway.go is not edited.
//
// The score is deterministic Go, never an LLM call: internal/exec may not import
// internal/modules, so the process wiring injects internal/modules/governance/risk.Score as
// the RiskScorer (RiskFactors mirrors risk.RiskInput field for field). The score is mapped
// by policies/governance/risk_map.rego (RiskMap):
//
//	allow    proceed to ApprovalGate / kill / observe / execute
//	step_up  412 step_up_required (no step-up authenticator exists yet: fail closed)
//	approve  412 hitl_required, nothing executes (HITL waits on it), unless a
//	         capped pre-approval of the tenant's policy version releases the call (
//	         preapproval.go)
//	deny     403 risk_exceeded; a score >= 70 first records a
//	         risk.threshold_exceeded PlatformCloudEventV1 (audit + outbox, one transaction)
//
// Fail closed: a scorer panic (missing score), a score the map cannot classify, an
// evaluation error, an undefined or unknown outcome are all deny (403 risk_map_error);
// a risk context the source cannot supply is scored with the worst case (blast radius 5,
// trust 0); an event that cannot be recorded is 503. Every non-allow outcome is audited by
// the gateway deny path before any side effect. The gateway stays the side-effect owner.

// Risk decisions returned by RiskMap.Decide.
const (
	RiskAllow   = "allow"
	RiskStepUp  = "step_up"
	RiskApprove = "approve"
	RiskDeny    = "deny"
)

const (
	// EventRiskThresholdExceeded is the spec's risk.threshold_exceeded CloudEvent. The P0
	// PlatformCloudEventV1 type grammar (internal/shared/contracts eventType) forbids "_",
	// so the wire type spells the same name with a hyphen.
	EventRiskThresholdExceeded = "risk.threshold-exceeded"
	// RiskEventThreshold is the score at or above which a deny emits the event.
	RiskEventThreshold = 70
	// MaxRiskBlastRadius is the worst-case blast radius used when no context is known.
	MaxRiskBlastRadius = 5

	actionRiskThreshold = "agp.tool.risk.threshold.exceeded"
	riskEventSchema     = "https://schemas.agentguard.pingalert.io/v1/risk.threshold-exceeded.json"
	riskMapQuery        = "data.governance.risk_map.decision"
	riskMapTimeout      = time.Second

	// Reasons, the audit action and the event schema avoid "risk_"/"risk-" followed by 12+
	// identifier characters: the P0 audit/outbox secret detector reads "sk_..."/"sk-..."
	// as a credential and would refuse the row (TestRiskIdentifiersPassAuditScan).
	reasonHITLRequired   = "hitl_required"
	reasonStepUp         = "step_up_required"
	reasonRiskExceeded   = "risk_exceeded"
	reasonRiskPolicyErr  = "risk_map_error"
	maxRiskScore         = 100
	riskBaseRiskHigh     = 5
	riskLabelSeparator   = "."
	riskReversibleMarker = "reversible"
)

// RiskFactors is the scored metadata; it mirrors internal/modules/governance/risk.RiskInput.
type RiskFactors struct {
	ToolName    string   `json:"tool_name"`
	BaseRisk    int      `json:"base_risk"`
	Labels      []string `json:"labels"`
	Environment string   `json:"environment"`
	BlastRadius int      `json:"blast_radius"`
	Reversible  bool     `json:"reversible"`
	TrustScore  int      `json:"trust_score"`
	ChainDepth  int      `json:"chain_depth"`
}

// RiskScorer is the deterministic Go scorer (risk.Score(...).Score in production).
type RiskScorer func(RiskFactors) int

// RiskContext is the per-call metadata the tool registry does not hold.
type RiskContext struct {
	BlastRadius int `json:"blast_radius"`
	TrustScore  int `json:"trust_score"`
}

// RiskContextSource supplies blast radius and trust for one call from trusted server-side
// state; it never reads caller-asserted envelope risk.
type RiskContextSource interface {
	RiskContext(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) (RiskContext, error)
}

// FailClosedRiskContext is the worst-case context (blast radius 5, trust 0), used until a
// trusted source exists and whenever a source fails.
type FailClosedRiskContext struct{}

func (FailClosedRiskContext) RiskContext(context.Context, Call, *platformv1.ActionEnvelopeV1) (RiskContext, error) {
	return RiskContext{BlastRadius: MaxRiskBlastRadius, TrustScore: 0}, nil
}

// RiskEvent is one deny at or above RiskEventThreshold.
type RiskEvent struct {
	Call     Call
	Record   AuditRecord
	Score    int
	Decision string
}

// RiskEventEmitter records risk.threshold_exceeded before the deny is returned.
type RiskEventEmitter interface {
	EmitRisk(ctx context.Context, event RiskEvent) error
}

// RiskMap is the prepared policies/governance/risk_map.rego query.
type RiskMap struct {
	prepared rego.PreparedEvalQuery
	bundle   string
}

// NewRiskMap compiles the risk_map.rego source; an unparseable source is an error.
func NewRiskMap(source string) (*RiskMap, error) {
	prepared, err := rego.New(rego.Query(riskMapQuery), rego.SetRegoVersion(ast.RegoV1),
		rego.Module("risk_map.rego", source)).PrepareForEval(context.Background())
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(source))
	return &RiskMap{prepared: prepared, bundle: "governance-risk-map@sha256:" + hex.EncodeToString(sum[:])}, nil
}

// Decide maps a score. present=false evaluates a missing score. Anything but one of the
// four known outcomes, and any evaluation error, is RiskDeny.
func (m *RiskMap) Decide(ctx context.Context, score int, present bool) string {
	if m == nil || ctx.Err() != nil {
		return RiskDeny
	}
	ctx, cancel := context.WithTimeout(ctx, riskMapTimeout)
	defer cancel()
	input := map[string]any{}
	if present {
		input["score"] = score
	}
	results, err := m.prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
		return RiskDeny
	}
	outcome, _ := results[0].Expressions[0].Value.(string)
	switch outcome {
	case RiskAllow, RiskStepUp, RiskApprove:
		return outcome
	}
	return RiskDeny
}

// RiskGateHook is the RiskGate registered by InstallRiskGate. All fields are required except
// Explain, which adds the score breakdown to a hitl_required 412 (precondition_details.go),
// and PreApprovals, without which the approve band always holds.
type RiskGateHook struct {
	Scorer  RiskScorer
	Map     *RiskMap
	Context RiskContextSource
	Emitter RiskEventEmitter
	Explain RiskExplainer
	// PreApprovals counts the capped pre-approvals of tenants' policy versions.
	PreApprovals *PreApprovals
}

// InstallRiskGate validates the configuration and registers it with RegisterRiskGate.
func InstallRiskGate(hook RiskGateHook) error {
	if hook.Scorer == nil || hook.Map == nil || hook.Context == nil || hook.Emitter == nil {
		return errNilHook
	}
	return RegisterRiskGate(hook)
}

// Evaluate scores the call and enforces the mapped decision. It never executes anything.
func (h RiskGateHook) Evaluate(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error {
	if h.Scorer == nil || h.Map == nil || h.Context == nil || h.Emitter == nil || envelope == nil {
		return ErrDependency
	}
	rc, err := h.Context.RiskContext(ctx, call, envelope)
	if err != nil {
		rc, _ = FailClosedRiskContext{}.RiskContext(ctx, call, envelope)
	}
	factors := RiskFactorsFor(call, envelope, rc)
	score, present := safeScore(h.Scorer, factors)
	decision := h.Map.Decide(ctx, score, present)
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("toolgw.risk_score", score), attribute.String("toolgw.risk_decision", decision))
	recordRisk(ctx, decision, score, present) // input of the autonomy gate
	var explanation *RiskExplanation
	if present && (decision == RiskAllow || decision == RiskApprove) {
		// what a hitl_required 412 of this call says (this gate's, or the autonomy
		// gate's after an allow). Never computed for a step_up or a deny.
		explanation = explainRisk(h.Explain, factors, score)
		recordRiskExplanation(ctx, explanation)
	}
	switch decision {
	case RiskAllow:
		return nil
	case RiskStepUp:
		return &PreconditionError{Reason: reasonStepUp}
	case RiskApprove:
		// only this hold, and only for a present score, can be lifted by a capped
		// pre-approval; when none applies, or its counter cannot be asked, the hold stands.
		if present && h.PreApprovals.release(ctx, call) {
			return nil
		}
		return &PreconditionError{Reason: reasonHITLRequired, Risk: explanation}
	}
	reason := reasonRiskPolicyErr
	if present && score >= 90 && score <= maxRiskScore {
		reason = reasonRiskExceeded
	}
	if present && score >= RiskEventThreshold {
		rec := riskRecord(call, envelope, h.Map.bundle, reason)
		if err = h.Emitter.EmitRisk(ctx, RiskEvent{Call: call, Record: rec, Score: score, Decision: RiskDeny}); err != nil {
			return ErrDependency
		}
	}
	return deny(reason)
}

// safeScore runs the scorer; a panic is a missing score (deny), never a low one.
func safeScore(scorer RiskScorer, factors RiskFactors) (score int, present bool) {
	defer func() {
		if recover() != nil {
			score, present = 0, false
		}
	}()
	return scorer(factors), true
}

// RiskFactorsFor derives the scored factors from the pinned registry metadata (call), the
// validated envelope and the trusted context. The envelope's caller-asserted risk is never
// read. Unknown registry values take the riskier interpretation.
func RiskFactorsFor(call Call, envelope *platformv1.ActionEnvelopeV1, rc RiskContext) RiskFactors {
	return RiskFactors{
		ToolName: call.Capability, BaseRisk: registryBaseRisk(call.BaseRisk), Labels: riskLabels(call.Capability, envelope),
		Environment: call.Environment, BlastRadius: rc.BlastRadius, Reversible: call.Reversibility == riskReversibleMarker,
		TrustScore: rc.TrustScore, ChainDepth: len(envelope.GetDelegationChain()) + 1,
	}
}

// registryBaseRisk maps the P3 registry enum onto the 0-5 scale; unknown is the maximum.
func registryBaseRisk(risk string) int {
	switch risk {
	case "low":
		return 1
	case "medium":
		return 3
	default:
		return riskBaseRiskHigh
	}
}

// riskLabels are the capability's dotted segments plus the envelope label keys and values
// and classification, trimmed, lowercased, deduplicated and sorted. Labels only add risk.
// The taint label also adds each comma-separated part, so the joined run and envelope taint
// scores every label it holds.
func riskLabels(capability string, envelope *platformv1.ActionEnvelopeV1) []string {
	seen := map[string]bool{}
	add := func(value string) {
		if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
			seen[value] = true
		}
	}
	for _, segment := range strings.Split(capability, riskLabelSeparator) {
		add(segment)
	}
	for key, value := range envelope.GetLabels() {
		add(key)
		add(value)
		if key == taint.LabelKey {
			// the effective taint is a comma-joined set; each label scores on its own (additive only).
			for _, part := range strings.Split(value, ",") {
				add(part)
			}
		}
	}
	for _, classification := range envelope.GetClassification() {
		add(classification)
	}
	out := make([]string, 0, len(seen))
	for label := range seen {
		out = append(out, label)
	}
	slices.Sort(out)
	return out
}

// riskRecord is the audit record for the risk event. The envelope principal is the
// authenticated principal (bindIdentity ran before any P4 check).
func riskRecord(call Call, envelope *platformv1.ActionEnvelopeV1, bundle, reason string) AuditRecord {
	return AuditRecord{
		RequestID: call.RequestID, ActionID: call.ActionID, PrincipalID: envelope.GetPrincipal().GetId(),
		TraceID: envelope.GetTrace().GetTraceId(), SpanID: envelope.GetTrace().GetSpanId(), IdempotencyKey: call.IdempotencyKey,
		Capability: call.Capability, ToolVersion: call.ToolVersion, Environment: call.Environment, DryRun: call.DryRun,
		Outcome: outcomeDenied, Reason: reason, PolicyBundle: bundle,
	}
}

// RiskCloudEvent builds risk.threshold_exceeded. Data values are strings and never carry
// arguments, output, secrets, the raw idempotency key or UUIDs.
func RiskCloudEvent(tenantID string, ev RiskEvent, id string, now time.Time) (*platformv1.PlatformCloudEventV1, error) {
	data, err := structpb.NewStruct(map[string]any{
		"capability": ev.Call.Capability, "tool_version": strconv.Itoa(ev.Call.ToolVersion), "environment": ev.Call.Environment,
		"score": strconv.Itoa(ev.Score), "decision": ev.Decision, "threshold": strconv.Itoa(RiskEventThreshold),
		"reason": ev.Record.Reason,
	})
	if err != nil {
		return nil, err
	}
	return &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: EventRiskThresholdExceeded, Subject: ev.Record.ActionID,
		Time: now.UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: riskEventSchema,
		Tenantid: tenantID, Idempotencykey: "toolgw.risk:" + keyDigest(ev.Record.IdempotencyKey),
		Traceparent: "00-" + ev.Record.TraceID + "-" + ev.Record.SpanID + "-01", Data: data,
	}, nil
}

// PostgresRiskEmitter writes the redacted agp.tool.risk.threshold.exceeded audit row and
// the risk.threshold_exceeded outbox event in one transaction in the tenant bound to ctx.
type PostgresRiskEmitter struct {
	DB     *sql.DB
	Audit  audit.AuditWriter
	Outbox events.OutboxWriter
}

var errRiskTenant = errors.New("toolgw: risk event tenant mismatch")

func (p PostgresRiskEmitter) EmitRisk(ctx context.Context, ev RiskEvent) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != ev.Call.TenantID {
		return errRiskTenant
	}
	recorder := PostgresRecorder{DB: p.DB, Audit: p.Audit, Outbox: p.Outbox}
	tx, err := recorder.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = recorder.appendAudit(ctx, tx, scope, ev.Record, actionRiskThreshold); err != nil {
		return err
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrDependency
	}
	event, err := RiskCloudEvent(scope.TenantID, ev, id, time.Now())
	if err != nil {
		return ErrDependency
	}
	if err = p.Outbox.AddTx(ctx, tx, event); err != nil {
		return ErrDependency
	}
	return tx.Commit()
}
