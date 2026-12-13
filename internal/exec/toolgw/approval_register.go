package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// HITL ApprovalGate. It is registered only through the P4 registrars
// (p4register.go); gateway.go, p4hooks.go and cmd/tool-gw are not edited.
//
// The P4 pipeline runs RiskGate.Evaluate before ApprovalGate.Authorize and stops at the
// first error, so the approve band (412 hitl_required from the RiskGate)
// would never reach an approval gate. InstallApprovalGate therefore registers two hooks:
//
//   - RegisterRiskGate(hitlRiskGate{inner}): the configured risk gate runs unchanged; only
//     its hitl_required result, and only when a capability token was presented, is handed
//     to ApprovalGateHook.Authorize. Every other risk outcome (allow, step_up, deny,
//     errors) passes through untouched, so a token never overrides a deny.
//   - RegisterApprovalGate(ApprovalGateHook): in the approve band, no token is 412
//     FAILED_PRECONDITION hitl_required and nothing executes; a valid unused token that
//     matches this exact call (tenant, principal, action, capability, tool version,
//     resource, environment, arguments) is consumed once and the gateway executes; any
//     other token is 403 with an audited reason (approval_reused, approval_invalid,
//     approval_expired, approval_mismatch). A token presented in the allow band is
//     verified and consumed the same way. A redeemer failure is 503.
//
// The token travels in ApprovalTokenHeader. WithApprovalToken must wrap the gateway
// handler: it removes the header before the gateway (or anything else) sees the request
// and keeps the value in a per-request context slot, so the token never reaches the
// envelope, the audit record, the executor or a log. Without the middleware no token can
// be presented and the approve band stays 412 (fail closed). Verification and the atomic
// one-shot consume are the injected TokenRedeemer (internal/exec may not import
// internal/modules; the process wiring adapts internal/modules/governance/hitl
// Tokens.Redeem, whose Binding mirrors TokenBinding field for field). The gateway remains
// the sole side-effect owner: the approval path only decides whether this call may
// continue to kill/observe/execute.

// ApprovalTokenHeader carries the one-shot capability token (same literal as
// internal/modules/governance/hitl TokenHeader).
const ApprovalTokenHeader = "X-Ent-Hitl-Capability-Token" // #nosec G101 -- HTTP header name, not a credential

// maxApprovalTokenBytes bounds the header value (hitl maxTokenBytes).
const maxApprovalTokenBytes = 4096

// TokenBinding is the exact call a token must authorize (mirrors hitl.Binding).
type TokenBinding struct {
	TenantID     string
	PrincipalID  string
	ActionID     string
	Capability   string
	ToolVersion  int
	ResourceType string
	ResourceID   string
	Environment  string
	Arguments    json.RawMessage
}

// TokenRedeemer verifies and atomically consumes token for b. "" allows this call once;
// any other reason denies (403); an error is a dependency failure (503).
type TokenRedeemer func(ctx context.Context, token string, b TokenBinding) (reason string, err error)

// Deny reasons the approval gate audits; anything else a redeemer returns is
// approval_invalid.
var approvalReasons = map[string]bool{
	"approval_reused": true, "approval_invalid": true, "approval_expired": true, "approval_mismatch": true,
}

const reasonApprovalInvalid = "approval_invalid"

// ApprovalGateHook is the HITL ApprovalGate. Both fields are required.
type ApprovalGateHook struct {
	// Risk is the configured risk gate (for example the RiskGateHook of InstallRiskGate).
	Risk RiskGate
	// Redeem verifies and consumes capability tokens.
	Redeem TokenRedeemer
}

// InstallApprovalGate validates the hook and registers it, and the risk wrapper, through
// the P4 registrars.
func InstallApprovalGate(hook ApprovalGateHook) error {
	if hook.Risk == nil || hook.Redeem == nil {
		return errNilHook
	}
	if err := RegisterRiskGate(hitlRiskGate{inner: hook.Risk, gate: hook}); err != nil {
		return err
	}
	return RegisterApprovalGate(hook)
}

// approvalState is the per-request token slot WithApprovalToken creates.
type approvalState struct {
	token       string
	present     bool
	malformed   bool
	approveBand bool
	redeemed    bool
}

type approvalStateKey struct{}

func approvalStateFrom(ctx context.Context) *approvalState {
	state, _ := ctx.Value(approvalStateKey{}).(*approvalState)
	return state
}

// WithApprovalToken strips ApprovalTokenHeader from the request and keeps its value for
// the approval gate. More than one value, an empty value or an oversized value is
// malformed (403 approval_invalid, never redeemed).
func WithApprovalToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := &approvalState{}
		if values := r.Header.Values(ApprovalTokenHeader); len(values) > 0 {
			state.present = true
			state.malformed = len(values) != 1 || values[0] == "" || len(values[0]) > maxApprovalTokenBytes
			if !state.malformed {
				state.token = values[0]
			}
		}
		r = r.Clone(context.WithValue(r.Context(), approvalStateKey{}, state))
		r.Header.Del(ApprovalTokenHeader)
		next.ServeHTTP(w, r)
	})
}

// Authorize enforces the approval decision for one call. It never executes anything.
func (h ApprovalGateHook) Authorize(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error {
	state := approvalStateFrom(ctx)
	if state == nil || state.redeemed {
		return nil
	}
	if state.present {
		if state.malformed {
			return deny(reasonApprovalInvalid)
		}
		if h.Redeem == nil || envelope == nil {
			return ErrDependency
		}
		reason, err := h.Redeem(ctx, state.token, bindingFor(call, envelope))
		if err != nil {
			approvalSpan(ctx, "unavailable")
			return ErrDependency
		}
		if reason != "" {
			if !approvalReasons[reason] {
				reason = reasonApprovalInvalid
			}
			approvalSpan(ctx, reason)
			return deny(reason)
		}
		state.redeemed = true
		recordHITLApproved(ctx) // input of the autonomy gate
		confirmApproval(ctx)    // the approval the redeemer named released this call
		approvalSpan(ctx, "consumed")
		return nil
	}
	if state.approveBand {
		approvalSpan(ctx, reasonHITLRequired)
		return &PreconditionError{Reason: reasonHITLRequired}
	}
	return nil
}

// approvalSpan records the approval outcome on the request span (a fixed vocabulary; never
// the token, the arguments or a tenant label).
func approvalSpan(ctx context.Context, outcome string) {
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("toolgw.approval_outcome", outcome))
}

func bindingFor(call Call, envelope *platformv1.ActionEnvelopeV1) TokenBinding {
	return TokenBinding{
		TenantID: call.TenantID, PrincipalID: envelope.GetPrincipal().GetId(), ActionID: call.ActionID, Capability: call.Capability,
		ToolVersion: call.ToolVersion, ResourceType: envelope.GetResource().GetType(), ResourceID: envelope.GetResource().GetId(),
		Environment: call.Environment, Arguments: append(json.RawMessage(nil), call.Arguments...),
	}
}

// hitlRiskGate runs the configured risk gate and hands only its hitl_required result,
// when a token was presented, to the approval gate.
type hitlRiskGate struct {
	inner RiskGate
	gate  ApprovalGateHook
}

func (g hitlRiskGate) Evaluate(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error {
	err := g.inner.Evaluate(ctx, call, envelope)
	var precondition *PreconditionError
	if !errors.As(err, &precondition) || precondition.Reason != reasonHITLRequired {
		return err
	}
	state := approvalStateFrom(ctx)
	if state == nil || !state.present {
		return err
	}
	state.approveBand = true
	return g.gate.Authorize(atStage(ctx, StageApproval), call, envelope)
}
