package toolgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

type countingExecutor struct{ calls int }

func (c *countingExecutor) Execute(context.Context, Call) (Result, error) {
	c.calls++
	return Result{Output: json.RawMessage(`{"registered":true}`)}, nil
}

// TestNoopHooksUntilRegister: until a later task registers its hook, the gateway runs the
// noop.go defaults (in-process stub executor, observe allows, kill not denied, limiter
// deny-closed); each registrar replaces exactly its own hook, rejects nil, and the
// gateway picks the registered hook up at call time without being rebuilt.
func TestNoopHooksUntilRegister(t *testing.T) {
	resetHooks()
	t.Cleanup(resetHooks)
	ctx := context.Background()

	defaults := current()
	if _, ok := defaults.executor.(InprocStub); !ok {
		t.Fatalf("default executor = %T, want InprocStub", defaults.executor)
	}
	if allowed, err := defaults.observe.AllowPrivileged(ctx, Call{}); !allowed || err != nil {
		t.Fatalf("default observe gate = %t %v, want allow", allowed, err)
	}
	if denied, err := defaults.kill.Denied(ctx, Call{}); denied || err != nil {
		t.Fatalf("default kill poller = %t %v, want not denied", denied, err)
	}
	if err := defaults.limiter.Allow(ctx, &platformv1.ActionEnvelopeV1{}); !errors.Is(err, ErrLimiterNotConfigured) {
		t.Fatalf("default limiter = %v, want deny-closed", err)
	}

	// The stub: deterministic dry run, no live execution.
	args := json.RawMessage(`{"dataset":"support-tickets"}`)
	call := Call{Capability: "dataset.read", ToolVersion: 1, Environment: "staging", Arguments: args, DryRun: true}
	first, err := InprocStub{}.Execute(ctx, call)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := InprocStub{}.Execute(ctx, call)
	if string(first.Output) != string(second.Output) {
		t.Fatal("dry-run output is not deterministic")
	}
	var out DryRunOutput
	if err = json.Unmarshal(first.Output, &out); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(args)
	if out.Mode != "dry_run" || !out.WouldExecute || out.Capability != "dataset.read" || out.ArgumentsSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("dry-run output = %+v", out)
	}
	call.DryRun = false
	if _, err = (InprocStub{}).Execute(ctx, call); !errors.Is(err, ErrNoLiveExecutor) {
		t.Fatalf("live stub call = %v, want ErrNoLiveExecutor", err)
	}

	// Nil registrations are refused and leave the defaults in place.
	for name, err := range map[string]error{
		"executor": RegisterExecutor(nil), "observe": RegisterObserveGate(nil),
		"kill": RegisterKillPoller(nil), "limiter": RegisterLimiter(nil),
	} {
		if err == nil {
			t.Fatalf("Register %s(nil) accepted", name)
		}
	}
	if _, ok := current().executor.(InprocStub); !ok {
		t.Fatal("nil registration replaced the default")
	}

	// Each registrar replaces only its own hook.
	exec := &countingExecutor{}
	if err = RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	after := current()
	if after.executor != Executor(exec) {
		t.Fatal("registered executor not active")
	}
	if _, ok := after.observe.(allowObserve); !ok {
		t.Fatal("executor registration changed the observe gate")
	}
	if _, ok := after.kill.(notKilled); !ok {
		t.Fatal("executor registration changed the kill poller")
	}
	if err = RegisterObserveGate(observeDeny{}); err != nil {
		t.Fatal(err)
	}
	if err = RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := current().observe.(observeDeny); !ok {
		t.Fatal("registered observe gate not active")
	}
	if _, ok := current().kill.(killAll); !ok {
		t.Fatal("registered kill poller not active")
	}

	// End to end: the already-built gateway uses the registered hooks at call time.
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	resetHooks()
	_ = RegisterLimiter(&allowLimiter{})
	body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)
	if rec := post(t, h.gw, body); rec.Code != 200 {
		t.Fatalf("stub dry run status = %d: %s", rec.Code, rec.Body.String())
	}
	_ = RegisterKillPoller(killAll{})
	if rec := post(t, h.gw, body); rec.Code != 403 {
		t.Fatalf("after RegisterKillPoller status = %d, want 403", rec.Code)
	}
	resetHooks()
	_ = RegisterLimiter(&allowLimiter{})
	counting := &countingExecutor{}
	_ = RegisterExecutor(counting)
	if rec := post(t, h.gw, body); rec.Code != 200 || counting.calls != 0 {
		t.Fatalf("dry run must stay on the stub: status=%d registered calls=%d", rec.Code, counting.calls)
	}
	live := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
	rec := post(t, h.gw, live)
	if rec.Code != 200 || counting.calls != 1 {
		t.Fatalf("after RegisterExecutor status=%d calls=%d", rec.Code, counting.calls)
	}
}

// TestCallSecretIsRecordedForScrubbing: Call.Secret resolves through the SecretProvider
// and remembers the value so the sanitizer can scrub it.
func TestCallSecretIsRecordedForScrubbing(t *testing.T) {
	binder := &secretBinder{provider: secrets.NewLocalStub(map[string][]byte{"webhook": []byte("fixture-value-NOT-REAL")})}
	call := Call{secrets: binder}
	value, err := call.Secret(context.Background(), "webhook")
	if err != nil || string(value) != "fixture-value-NOT-REAL" {
		t.Fatalf("Secret = %q %v", value, err)
	}
	if got := binder.resolved(); len(got) != 1 || string(got[0]) != "fixture-value-NOT-REAL" {
		t.Fatalf("resolved = %q", got)
	}
	if _, err = call.Secret(context.Background(), "missing"); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("missing secret = %v", err)
	}
	if _, err = (Call{}).Secret(context.Background(), "webhook"); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("no provider = %v", err)
	}
}
