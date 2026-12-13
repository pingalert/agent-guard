package toolgw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// P4 defaults installed until a task registers its hook (p4register.go). They only
// run when agp.identity is on (the gateway skips all four checks when it is off):
// delegation is deny-closed; identity, risk and approval are no-ops until their later P4
// PRs register. The retry emitter default refuses, so nothing is retried silently.

// ErrDelegationNotConfigured is the deny-closed delegation default: with agp.identity on
// and no checker registered nothing may execute (503).
var ErrDelegationNotConfigured = errors.New("toolgw: delegation checker not configured")

// ErrRetryEmitterNotConfigured stops a retry when no tool.retry producer is registered.
var ErrRetryEmitterNotConfigured = errors.New("toolgw: retry emitter not configured")

type denyClosedDelegation struct{}

func (denyClosedDelegation) Check(context.Context, Call, *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	return DelegationDecision{}, ErrDelegationNotConfigured
}

type noopIdentity struct{}

func (noopIdentity) Verify(context.Context, Call, *platformv1.ActionEnvelopeV1) error { return nil }

type noopRisk struct{}

func (noopRisk) Evaluate(context.Context, Call, *platformv1.ActionEnvelopeV1) error { return nil }

type noopApproval struct{}

func (noopApproval) Authorize(context.Context, Call, *platformv1.ActionEnvelopeV1) error { return nil }

type refuseRetry struct{}

func (refuseRetry) Emit(context.Context, RetryEvent) error { return ErrRetryEmitterNotConfigured }

// resetP4Hooks restores every P4 default. Tests use it; production never unregisters.
func resetP4Hooks() {
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.delegation, p4registry.identity, p4registry.risk, p4registry.approval, p4registry.retry = nil, nil, nil, nil, nil
}
