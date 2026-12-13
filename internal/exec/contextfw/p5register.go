package contextfw

import (
	"errors"
	"sync"
)

// P5 registrars (frozen). Registration is process-wide and expected at
// boot; later code calls these from its own files (for example RegisterDestinationGuard).

// ErrNilHook rejects registering a nil hook.
var ErrNilHook = errors.New("contextfw: nil hook")

var p5registry = struct {
	sync.RWMutex
	scanner InjectionScanner
	stamper TaintStamper
	guard   DestinationGuard
}{}

// RegisterInjectionScanner replaces the deny-closed default scanner.
func RegisterInjectionScanner(scanner InjectionScanner) error {
	if scanner == nil {
		return ErrNilHook
	}
	p5registry.Lock()
	defer p5registry.Unlock()
	p5registry.scanner = scanner
	return nil
}

// RegisterTaintStamper replaces the default shared-taint stamper.
func RegisterTaintStamper(stamper TaintStamper) error {
	if stamper == nil {
		return ErrNilHook
	}
	p5registry.Lock()
	defer p5registry.Unlock()
	p5registry.stamper = stamper
	return nil
}

// RegisterDestinationGuard replaces the deny-closed default guard (IFC).
func RegisterDestinationGuard(guard DestinationGuard) error {
	if guard == nil {
		return ErrNilHook
	}
	p5registry.Lock()
	defer p5registry.Unlock()
	p5registry.guard = guard
	return nil
}

type p5HookSet struct {
	scanner InjectionScanner
	stamper TaintStamper
	guard   DestinationGuard
}

// currentP5 returns the registered hooks, falling back to the p5noop.go defaults.
func currentP5() p5HookSet {
	p5registry.RLock()
	defer p5registry.RUnlock()
	set := p5HookSet{scanner: p5registry.scanner, stamper: p5registry.stamper, guard: p5registry.guard}
	if set.scanner == nil {
		set.scanner = denyClosedScanner{}
	}
	if set.stamper == nil {
		set.stamper = sharedStamper{}
	}
	if set.guard == nil {
		set.guard = denyClosedGuard{}
	}
	return set
}
