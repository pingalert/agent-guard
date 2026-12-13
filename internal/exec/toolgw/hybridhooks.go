package toolgw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// P5 extension SPI (agp.hybrid). This file, hybridregister.go, hybridnoop.go
// and the single additive g.runHybrid call in gateway.go are owned by. The
// P3 registrars (register.go, hooks.go), the P4 SPI (p4hooks.go, p4register.go, p4noop.go)
// and the P6 SPI (p6hooks.go, p6register.go, p6noop.go) are not edited by it, and neither is
// cmd/tool-gw/main.go.
//
// Order inside invoke: authn -> limiter -> capability -> OPA allow -> [agp.identity on: P4
// delegation -> identity -> risk -> approval] -> [agp.a2a on, peer hop: PeerCallGuard.Allow]
// -> [agp.hybrid on, privileged tool: BundleGuard.Allow] -> kill -> observe -> pre-execute
// audit -> execute. BundleGuard proves that the data-plane bundle presenting this call (its
// signed workload bundle, rotated under docs/operator/hybrid.md "rotate bundle") is still
// authorized to run a privileged tool; it is the last guard before the kill/observe/execute
// chain. With agp.hybrid off the guard never runs and the P3/P4/P6 pipeline is unchanged
// (skip-when-off); a non-privileged tool (BaseRisk != "high" and Reversibility !=
// "irreversible", the same definition delegation_register.go's subjectFor uses) is never
// handed to the guard either, on or off. With agp.hybrid on and a privileged tool, no guard
// registered denies closed (503); a registered guard's error fails closed before execute: a
// *DeniedError is 403 (audited), a *PreconditionError is 412 (audited), anything else 503.

// BundleGuard proves one privileged tool call is authorized for the presenting data-plane
// bundle before the side effect. envelope is the already-authenticated, already-authorized
// ActionEnvelopeV1 for this call.
type BundleGuard interface {
	Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) error
}

// ErrBundleGuardNotConfigured is the deny-closed default with agp.hybrid on and a
// privileged tool (503).
var ErrBundleGuardNotConfigured = errors.New("toolgw: bundle guard not configured")

// privileged mirrors delegation_register.go's subjectFor: a high base risk or an
// irreversible effect is privileged.
func privileged(call Call) bool {
	return call.BaseRisk == "high" || call.Reversibility == "irreversible"
}

// runHybrid runs the agp.hybrid BundleGuard for one privileged call that passed every
// earlier guard. It never executes anything.
func (g *Gateway) runHybrid(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, call Call, rec AuditRecord) error {
	hooks := currentHybrid()
	if hooks.pack == nil || !hooks.pack(ctx) {
		return nil
	}
	if !privileged(call) {
		return nil
	}
	if err := hooks.guard.Allow(atStage(ctx, StageBundle), envelope); err != nil {
		return g.p4Denied(ctx, rec, err)
	}
	return nil
}
