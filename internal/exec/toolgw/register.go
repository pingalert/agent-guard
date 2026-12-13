package toolgw

import (
	"errors"
	"sync"
)

// The registrars are the only way later tasks change gateway behavior; gateway.go and
// cmd/tool-gw/main.go read the registered hooks at call time and are not edited by later
// PRs. Registration is process-wide and is expected at boot, before serving.

var registry = struct {
	sync.RWMutex
	executor Executor
	observe  ObserveGate
	kill     KillPoller
	limiter  LimiterGuard
}{}

var errNilHook = errors.New("toolgw: nil hook")

// RegisterExecutor replaces the in-process stub executor (webhook).
func RegisterExecutor(executor Executor) error {
	if executor == nil {
		return errNilHook
	}
	registry.Lock()
	defer registry.Unlock()
	registry.executor = executor
	return nil
}

// RegisterObserveGate replaces the allow-all observe gate.
func RegisterObserveGate(gate ObserveGate) error {
	if gate == nil {
		return errNilHook
	}
	registry.Lock()
	defer registry.Unlock()
	registry.observe = gate
	return nil
}

// RegisterKillPoller replaces the never-denied kill poller.
func RegisterKillPoller(poller KillPoller) error {
	if poller == nil {
		return errNilHook
	}
	registry.Lock()
	defer registry.Unlock()
	registry.kill = poller
	return nil
}

// RegisterLimiter (additive) installs the per-tenant gateway quota guard.
// Until it is called the deny-closed default refuses every call.
func RegisterLimiter(limiter LimiterGuard) error {
	if limiter == nil {
		return errNilHook
	}
	registry.Lock()
	defer registry.Unlock()
	registry.limiter = limiter
	return nil
}

type hookSet struct {
	executor Executor
	observe  ObserveGate
	kill     KillPoller
	limiter  LimiterGuard
	// credential is the registered executor when it brokers credentials, else nil. It stays the
	// registered executor when invoke wraps executor for the retry.
	credential CredentialPlanner
}

// current returns the registered hooks, falling back to the noop.go defaults.
func current() hookSet {
	registry.RLock()
	defer registry.RUnlock()
	set := hookSet{executor: registry.executor, observe: registry.observe, kill: registry.kill, limiter: registry.limiter}
	if set.executor == nil {
		set.executor = InprocStub{}
	}
	set.credential, _ = set.executor.(CredentialPlanner)
	if set.observe == nil {
		set.observe = allowObserve{}
	}
	if set.kill == nil {
		set.kill = notKilled{}
	}
	if set.limiter == nil {
		set.limiter = denyClosedLimiter{}
	}
	return set
}
