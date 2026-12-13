package toolgw

import (
	"context"
	"os"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// P6 defaults (the spec's p6noop.Install). InstallP6Noop runs from this package's init(),
// so neither gateway.go nor cmd/tool-gw/main.go wires it: the agp.a2a pack follows the
// process flag AGP_A2A_ENABLED ("true" only; the Helm fragment defaults it off) and the
// PeerCallGuard is deny-closed until peercall_register.go installs the Postgres guard. With
// the pack off the guard is skipped entirely (skip-when-off); with it on and no guard every
// peer call is 503 before any side effect. RegisterA2APack and RegisterPeerCallGuard replace
// either default.

func init() { InstallP6Noop() }

// InstallP6Noop installs the P6 defaults where nothing is registered yet.
func InstallP6Noop() {
	enabled := os.Getenv("AGP_A2A_ENABLED") == "true"
	p6registry.Lock()
	defer p6registry.Unlock()
	if p6registry.pack == nil {
		p6registry.pack = func(context.Context) bool { return enabled }
	}
}

type denyClosedPeerCall struct{}

func (denyClosedPeerCall) Allow(context.Context, *platformv1.ActionEnvelopeV1, Peer) error {
	return ErrPeerCallGuardNotConfigured
}

func packOff(context.Context) bool { return false }

// resetP6Hooks clears every P6 registration (tests only; production never unregisters).
func resetP6Hooks() {
	p6registry.Lock()
	defer p6registry.Unlock()
	p6registry.guard, p6registry.pack = nil, nil
}
