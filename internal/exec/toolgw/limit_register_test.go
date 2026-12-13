package toolgw

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
)

type fakeChecker struct {
	mu      sync.Mutex
	allowed int
	calls   []string
	err     error
}

func (f *fakeChecker) Allow(_ context.Context, tenant string, dim ratelimit.Dimension) (ratelimit.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, tenant+"/"+string(dim))
	if f.err != nil {
		return ratelimit.Decision{}, f.err
	}
	if len(f.calls) > f.allowed {
		return ratelimit.Decision{Allowed: false, RetryAfter: 42 * time.Second}, nil
	}
	return ratelimit.Decision{Allowed: true, Remaining: f.allowed - len(f.calls)}, nil
}

type fakeDeny struct {
	mu       sync.Mutex
	recorded []string
	err      error
}

func (f *fakeDeny) RecordDenied(_ context.Context, tenant string, dim ratelimit.Dimension, _ ratelimit.Decision, requestID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.recorded = append(f.recorded, tenant+"/"+string(dim)+"/"+requestID)
	return nil
}

// TestLimitRegisterUsesSharedChecker: InstallSharedLimiter wires the shared
// ratelimit.Checker for the gateway dimension, keyed by the authenticated tenant (never
// the envelope); a burst past the quota is 429 with Retry-After, recorded through the
// shared DenyRecorder with the request id, and never reaches OPA or the executor.
func TestLimitRegisterUsesSharedChecker(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	checker, deny := &fakeChecker{allowed: 1}, &fakeDeny{}
	if err := InstallSharedLimiter(nil, deny); err == nil {
		t.Fatal("nil checker accepted")
	}
	if err := InstallSharedLimiter(checker, nil); err == nil {
		t.Fatal("nil deny recorder accepted")
	}
	if err := InstallSharedLimiter(checker, deny); err != nil {
		t.Fatal(err)
	}
	if _, ok := current().limiter.(SharedLimiter); !ok {
		t.Fatalf("limiter = %T, want SharedLimiter", current().limiter)
	}
	body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
	if rec := post(t, h.gw, body); rec.Code != 200 {
		t.Fatalf("first call status = %d: %s", rec.Code, rec.Body.String())
	}
	rec := post(t, h.gw, body)
	assertErrorV1(t, rec, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if rec.Header().Get("Retry-After") != "42" {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	if len(checker.calls) != 2 || checker.calls[0] != tenantA+"/gateway" {
		t.Fatalf("checker calls = %v", checker.calls)
	}
	if len(deny.recorded) != 1 || deny.recorded[0][:len(tenantA)+8] != tenantA+"/gateway" {
		t.Fatalf("deny records = %v", deny.recorded)
	}
	if h.executor.calls.Load() != 1 || h.listener.hits.Load() != 1 {
		t.Fatalf("limited call executed: calls=%d", h.executor.calls.Load())
	}

	// Store failure and unrecorded denial fail closed.
	for name, setup := range map[string]func(){
		"checker_error": func() { checker.err = ratelimit.ErrUnavailable },
		"deny_unrecorded": func() {
			checker.err, deny.err = nil, errors.New("audit down")
		},
	} {
		setup()
		before := h.executor.calls.Load()
		assertErrorV1(t, post(t, h.gw, body), 503, "ERROR_CODE_V1_UNAVAILABLE")
		if h.executor.calls.Load() != before {
			t.Fatalf("%s: executed", name)
		}
	}
}

// TestRegisterLimiterDenyClosedWhenPackOn: with agp.tools on and no limiter registered,
// every call is refused (503) before OPA or execute; with the pack off the route is a 404
// and the limiter is never consulted.
func TestRegisterLimiterDenyClosedWhenPackOn(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	resetLimiterOnly()
	body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)
	assertErrorV1(t, post(t, h.gw, body), 503, "ERROR_CODE_V1_UNAVAILABLE")
	live := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
	assertErrorV1(t, post(t, h.gw, live), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if h.sideEffects() != 0 || len(h.recorder.outcomes()) != 0 {
		t.Fatalf("deny-closed limiter let a call through: side effects=%d audit=%v", h.sideEffects(), h.recorder.outcomes())
	}

	counting := &allowLimiter{}
	if err := RegisterLimiter(counting); err != nil {
		t.Fatal(err)
	}
	off, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder, PackEnabled: func(context.Context) bool { return false }, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, post(t, off, body), 404, "ERROR_CODE_V1_NOT_FOUND")
	if counting.calls.Load() != 0 {
		t.Fatal("pack-off call consulted the limiter")
	}
	if rec := post(t, h.gw, body); rec.Code != 200 || counting.calls.Load() != 1 {
		t.Fatalf("registered limiter not used: status=%d calls=%d", rec.Code, counting.calls.Load())
	}
}
