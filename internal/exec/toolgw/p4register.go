package toolgw

import "sync"

// P4 registrars. Later tasks change gateway behavior only by calling
// these from their own *_register.go; gateway.go, cmd/tool-gw/main.go, p4hooks.go and this
// file are not edited by them. Registration is process-wide and expected at boot.

var p4registry = struct {
	sync.RWMutex
	delegation DelegationChecker
	identity   IdentityVerifier
	risk       RiskGate
	approval   ApprovalGate
	retry      RetryEmitter
}{}

// RegisterDelegationChecker installs the delegation check (delegation_register.go).
// Until it is called, a call with agp.identity on is refused (deny-closed, 503).
func RegisterDelegationChecker(checker DelegationChecker) error {
	if checker == nil {
		return errNilHook
	}
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.delegation = checker
	return nil
}

// RegisterIdentityVerifier replaces the no-op workload identity verifier.
func RegisterIdentityVerifier(verifier IdentityVerifier) error {
	if verifier == nil {
		return errNilHook
	}
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.identity = verifier
	return nil
}

// RegisterRiskGate replaces the no-op risk gate.
func RegisterRiskGate(gate RiskGate) error {
	if gate == nil {
		return errNilHook
	}
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.risk = gate
	return nil
}

// RegisterApprovalGate replaces the no-op HITL approval gate.
func RegisterApprovalGate(gate ApprovalGate) error {
	if gate == nil {
		return errNilHook
	}
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.approval = gate
	return nil
}

// RegisterRetryEmitter installs the tool.retry producer. Until it is called the gateway
// never retries (a retry without its event would break the producer contract).
func RegisterRetryEmitter(emitter RetryEmitter) error {
	if emitter == nil {
		return errNilHook
	}
	p4registry.Lock()
	defer p4registry.Unlock()
	p4registry.retry = emitter
	return nil
}

type p4HookSet struct {
	delegation DelegationChecker
	identity   IdentityVerifier
	risk       RiskGate
	approval   ApprovalGate
	retry      RetryEmitter
}

// currentP4 returns the registered P4 hooks, falling back to the p4noop.go defaults.
func currentP4() p4HookSet {
	p4registry.RLock()
	defer p4registry.RUnlock()
	set := p4HookSet{delegation: p4registry.delegation, identity: p4registry.identity, risk: p4registry.risk,
		approval: p4registry.approval, retry: p4registry.retry}
	if set.delegation == nil {
		set.delegation = denyClosedDelegation{}
	}
	if set.identity == nil {
		set.identity = noopIdentity{}
	}
	if set.risk == nil {
		set.risk = noopRisk{}
	}
	if set.approval == nil {
		set.approval = noopApproval{}
	}
	if set.retry == nil {
		set.retry = refuseRetry{}
	}
	return set
}
