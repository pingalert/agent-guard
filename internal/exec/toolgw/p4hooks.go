package toolgw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// P4 extension SPI. This file, p4register.go and the single insertion
// in gateway.go are owned by; later tasks register from their own
// *_register.go and never edit them:
//
//   - DelegationChecker (delegation_register.go) and RetryEmitter
//     (retry_event.go, CloudEvent tool.retry);
//   - later tasks IdentityVerifier, RiskGate and ApprovalGate.
//
// Order inside invoke: authn -> limiter -> capability -> OPA allow -> [agp.identity on:
// DelegationChecker.Check -> IdentityVerifier.Verify -> RiskGate.Evaluate ->
// ApprovalGate.Authorize] -> kill -> observe -> pre-execute audit -> execute (with the
// bounded retry that emits tool.retry). With agp.identity off the four checks are skipped
// and the P3 pipeline is unchanged. Every error fails closed before execute: a
// *DeniedError is 403 (audited), a *PreconditionError is 412 (audited), anything else 503.

// DelegationDecision is an allowed delegation chain. OrphanSponsor asks the gateway to
// audit an orphan-sponsor flag for a non-privileged call before it proceeds. DelegationID is
// the grant that satisfied the check for the calling principal (the last hop of the chain;
// empty for a human acting for themselves, who needs no grant): the decision log records it
// and nothing decides on it.
type DelegationDecision struct {
	Depth         int
	OrphanSponsor bool
	DelegationID  string
}

// DelegationChecker proves the envelope's delegation chain for this call.
type DelegationChecker interface {
	Check(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) (DelegationDecision, error)
}

// IdentityVerifier binds the caller's workload identity (later task).
type IdentityVerifier interface {
	Verify(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error
}

// RiskGate evaluates deterministic Go risk scoring (later task).
type RiskGate interface {
	Evaluate(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error
}

// ApprovalGate enforces HITL tool approval (later task; HITL is not maker-checker).
type ApprovalGate interface {
	Authorize(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error
}

// AutonomyGate is the second OPA evaluation (autonomy_register.go).
type AutonomyGate interface {
	Authorize(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error
}

// RetryEmitter records the tool.retry CloudEvent before the gateway re-attempts a call
// whose executor reported ErrRetryable. An error means no retry happens.
type RetryEmitter interface {
	Emit(ctx context.Context, event RetryEvent) error
}

// ErrFailedPrecondition is the FAILED_PRECONDITION (412) class of P4 denies.
var ErrFailedPrecondition = errors.New("toolgw: failed precondition")

// PreconditionError is a 412 deny with a safe, fixed reason recorded in audit (for example
// delegation_depth_exceeded). Risk is set by the risk gate for hitl_required: the score and
// breakdown it computed. The response names the reason, and for hitl_required the score and
// breakdown, in ErrorV1.details (precondition_details.go); the audit row is unchanged.
type PreconditionError struct {
	Reason string
	Risk   *RiskExplanation
}

func (e *PreconditionError) Error() string        { return "toolgw: precondition: " + e.Reason }
func (e *PreconditionError) Is(target error) bool { return target == ErrFailedPrecondition }

// runP4 runs the agp.identity checks for one allowed call. It never executes anything.
func (g *Gateway) runP4(ctx context.Context, hooks p4HookSet, call Call, envelope *platformv1.ActionEnvelopeV1, rec AuditRecord) error {
	if g.identity == nil || !g.identity(ctx) {
		return nil
	}
	ctx = withCallState(ctx) // the risk and approval outcomes the autonomy gate reads
	decision, err := hooks.delegation.Check(atStage(ctx, StageDelegation), call, envelope)
	if err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	recordDelegation(ctx, decision.DelegationID)
	recordDelegatedSubject(ctx, envelope) // the human a brokered credential acts for
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("toolgw.delegation_depth", decision.Depth),
		attribute.Bool("toolgw.orphan_sponsor", decision.OrphanSponsor))
	if decision.OrphanSponsor {
		// Never silent: the flag is audited before the call proceeds, or the call is 503.
		rec.Outcome, rec.Reason = outcomeFlagged, "orphan_sponsor"
		if err = g.record(ctx, rec); err != nil {
			return ErrDependency
		}
		g.logger.WarnContext(ctx, "toolgw.orphan_sponsor", "capability", rec.Capability)
	}
	if err = hooks.identity.Verify(atStage(ctx, StageIdentity), call, envelope); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	// With the HITL gate installed the risk hook also redeems a presented token in the approve
	// band; it marks StageApproval itself before it does (approval_register.go).
	if err = hooks.risk.Evaluate(atStage(ctx, StageRisk), call, envelope); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	if err = hooks.approval.Authorize(atStage(ctx, StageApproval), call, envelope); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	// the autonomy gate is a second OPA evaluation after
	// approval and before peer_call; a no-op unless agp.autonomy.l4 installed it.
	if err = currentAutonomy().Authorize(atStage(ctx, StageAutonomy), call, envelope); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	return nil
}

// p4Denied audits 403/412 denies through the gateway deny path; any other error is 503.
func (g *Gateway) p4Denied(ctx context.Context, rec AuditRecord, err error) error {
	var denied *DeniedError
	if errors.As(err, &denied) {
		return g.denied(ctx, rec, err)
	}
	var precondition *PreconditionError
	if errors.As(err, &precondition) {
		if auditErr := g.denied(ctx, rec, deny(precondition.Reason)); errors.Is(auditErr, ErrDependency) {
			return ErrDependency
		}
		return precondition
	}
	return ErrDependency
}

// outcomeFlagged marks an audited, non-blocking P4 finding (orphan_sponsor).
const outcomeFlagged = "flagged"
