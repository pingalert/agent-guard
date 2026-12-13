package toolgw

import (
	"context"
	"sync"
)

// P6 registrars. The A2A pack changes gateway behavior only through these;
// gateway.go carries one additive g.runP6 call and cmd/tool-gw/main.go is not edited.
// Registration is process-wide and expected at boot.

var p6registry = struct {
	sync.RWMutex
	guard PeerCallGuard
	pack  func(context.Context) bool
}{}

// RegisterPeerCallGuard installs the agp.a2a PeerCallGuard (peercall_register.go). Until it
// is called, a peer call with agp.a2a on is refused (deny-closed, 503).
func RegisterPeerCallGuard(guard PeerCallGuard) error {
	if guard == nil {
		return errNilHook
	}
	p6registry.Lock()
	defer p6registry.Unlock()
	p6registry.guard = guard
	return nil
}

// RegisterA2APack installs the agp.a2a entitlement check for the tenant bound to ctx,
// replacing the p6noop default (the AGP_A2A_ENABLED process flag).
func RegisterA2APack(enabled func(context.Context) bool) error {
	if enabled == nil {
		return errNilHook
	}
	p6registry.Lock()
	defer p6registry.Unlock()
	p6registry.pack = enabled
	return nil
}

type p6HookSet struct {
	guard PeerCallGuard
	pack  func(context.Context) bool
}

// currentP6 returns the registered P6 hooks, falling back to the p6noop.go defaults: the
// pack is off and the guard is deny-closed.
func currentP6() p6HookSet {
	p6registry.RLock()
	defer p6registry.RUnlock()
	set := p6HookSet{guard: p6registry.guard, pack: p6registry.pack}
	if set.guard == nil {
		set.guard = denyClosedPeerCall{}
	}
	if set.pack == nil {
		set.pack = packOff
	}
	return set
}
