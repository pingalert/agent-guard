package toolgw

import (
	"context"
	"sync"
)

// P5 registrars. The agp.hybrid pack changes gateway behavior only through
// these; gateway.go carries one additive g.runHybrid call and cmd/tool-gw/main.go is not
// edited. Registration is process-wide and expected at boot.

var hybridregistry = struct {
	sync.RWMutex
	guard BundleGuard
	pack  func(context.Context) bool
}{}

// RegisterBundleGuard installs the agp.hybrid BundleGuard. Until it is called, a privileged
// call with agp.hybrid on is refused (deny-closed, 503).
func RegisterBundleGuard(guard BundleGuard) error {
	if guard == nil {
		return errNilHook
	}
	hybridregistry.Lock()
	defer hybridregistry.Unlock()
	hybridregistry.guard = guard
	return nil
}

// RegisterHybridPack installs the agp.hybrid entitlement check for the tenant bound to ctx,
// replacing the hybridnoop default (the AGP_HYBRID_ENABLED process flag).
func RegisterHybridPack(enabled func(context.Context) bool) error {
	if enabled == nil {
		return errNilHook
	}
	hybridregistry.Lock()
	defer hybridregistry.Unlock()
	hybridregistry.pack = enabled
	return nil
}

type hybridHookSet struct {
	guard BundleGuard
	pack  func(context.Context) bool
}

// currentHybrid returns the registered P5 hooks, falling back to the hybridnoop.go
// defaults: the pack is off and the guard is deny-closed.
func currentHybrid() hybridHookSet {
	hybridregistry.RLock()
	defer hybridregistry.RUnlock()
	set := hybridHookSet{guard: hybridregistry.guard, pack: hybridregistry.pack}
	if set.guard == nil {
		set.guard = denyClosedBundleGuard{}
	}
	if set.pack == nil {
		set.pack = hybridPackOff
	}
	return set
}
