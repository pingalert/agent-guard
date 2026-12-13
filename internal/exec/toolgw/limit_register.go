package toolgw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// gateway quota wiring (carried into by decision
//). The shared internal/shared/ratelimit Checker enforces the per-tenant "gateway"
// dimension; a measured denial is recorded through the shared DenyRecorder (audit
// platform.ratelimit.denied + outbox event, same transaction) and returned as 429.

// SharedLimiter adapts ratelimit.Checker to LimiterGuard.
type SharedLimiter struct {
	Checker ratelimit.Checker
	Deny    ratelimit.DenyRecorder
}

// InstallSharedLimiter registers the shared limiter. Both the checker and the deny
// recorder are required: a gateway 429 is never returned without its audit row.
func InstallSharedLimiter(checker ratelimit.Checker, deny ratelimit.DenyRecorder) error {
	if checker == nil || deny == nil {
		return errors.New("toolgw: shared limiter needs a checker and a deny recorder")
	}
	return RegisterLimiter(SharedLimiter{Checker: checker, Deny: deny})
}

// Allow debits the tenant bound to ctx by the authenticated caller, never the tenant
// named in the envelope. Counter-store failure and an unrecorded denial fail closed (503).
func (s SharedLimiter) Allow(ctx context.Context, _ *platformv1.ActionEnvelopeV1) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || s.Checker == nil || s.Deny == nil {
		return ErrDependency
	}
	decision, err := s.Checker.Allow(ctx, scope.TenantID, ratelimit.DimensionGateway)
	if err != nil {
		return ErrDependency
	}
	if decision.Allowed {
		return nil
	}
	if err = s.Deny.RecordDenied(ctx, scope.TenantID, ratelimit.DimensionGateway, decision, RequestIDFrom(ctx)); err != nil {
		return ErrDependency
	}
	return &RateLimitedError{RetryAfter: decision.RetryAfter}
}
