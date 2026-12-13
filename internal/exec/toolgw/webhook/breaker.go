package webhook

import (
	"errors"
	"sync"
	"time"
)

// Circuit breaker, one per (tenant, capability) executor target.
//
//	closed    -> open       after FailureThreshold consecutive failed attempts
//	open      -> half-open  once Cooldown has passed; exactly one probe is admitted
//	half-open -> closed     when the probe succeeds (2xx)
//	half-open -> open       when the probe fails (cooldown restarts)
//
// An open breaker fails closed: Execute returns ErrCircuitOpen without resolving secrets
// or sending anything, the gateway maps it to 503, and it is never recorded as a success.
// Any attempt that is not a 2xx response counts as a failure.

// ErrCircuitOpen is returned while the executor target's breaker is open.
var ErrCircuitOpen = errors.New("webhook: circuit open for executor")

// BreakerConfig configures every breaker of an Executor.
type BreakerConfig struct {
	FailureThreshold int
	Cooldown         time.Duration
}

const (
	maxBreakerThreshold = 100
	maxBreakerCooldown  = 10 * time.Minute
)

func (c BreakerConfig) validate() error {
	if c.FailureThreshold < 1 || c.FailureThreshold > maxBreakerThreshold || c.Cooldown <= 0 || c.Cooldown > maxBreakerCooldown {
		return errors.New("webhook: breaker threshold must be 1..100 and cooldown in (0, 10m]")
	}
	return nil
}

type breakerState int

const (
	stateClosed breakerState = iota
	stateOpen
	stateHalfOpen
)

type breaker struct {
	state    breakerState
	failures int
	openedAt time.Time
	probing  bool
}

type breakers struct {
	cfg BreakerConfig
	mu  sync.Mutex
	m   map[string]*breaker
}

func newBreakers(cfg BreakerConfig) (*breakers, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &breakers{cfg: cfg, m: map[string]*breaker{}}, nil
}

// allow admits an attempt for key or returns ErrCircuitOpen. Every admitted attempt must
// be followed by exactly one record call.
func (s *breakers) allow(key string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[key]
	if b == nil {
		b = &breaker{}
		s.m[key] = b
	}
	switch b.state {
	case stateOpen:
		if now.Sub(b.openedAt) < s.cfg.Cooldown {
			return ErrCircuitOpen
		}
		b.state, b.probing = stateHalfOpen, true
		return nil
	case stateHalfOpen:
		if b.probing {
			return ErrCircuitOpen
		}
		b.probing = true
		return nil
	}
	return nil
}

// record reports the outcome of an admitted attempt.
func (s *breakers) record(key string, success bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[key]
	if b == nil {
		return
	}
	if success {
		*b = breaker{}
		return
	}
	switch b.state {
	case stateHalfOpen:
		b.state, b.openedAt, b.probing, b.failures = stateOpen, now, false, 0
	case stateClosed:
		b.failures++
		if b.failures >= s.cfg.FailureThreshold {
			b.state, b.openedAt, b.failures = stateOpen, now, 0
		}
	}
}

// isOpen reports, without admitting anything, whether key would be refused now. Execute
// uses it to fail closed before resolving secrets or minting a credential.
func (s *breakers) isOpen(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[key]
	if b == nil {
		return false
	}
	return (b.state == stateOpen && now.Sub(b.openedAt) < s.cfg.Cooldown) || (b.state == stateHalfOpen && b.probing)
}
