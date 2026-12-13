package toolgw

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"google.golang.org/protobuf/encoding/protojson"
)

// flakyExecutor fails with a retryable error (no side effect happened) failures times.
type flakyExecutor struct {
	failures int
	calls    atomic.Int64
	effects  atomic.Int64
}

func (f *flakyExecutor) Execute(context.Context, Call) (Result, error) {
	n := f.calls.Add(1)
	if int(n) <= f.failures {
		return Result{}, fmt.Errorf("upstream 503: %w", ErrRetryable)
	}
	f.effects.Add(1)
	return Result{Output: []byte(`{"merged":true}`)}, nil
}

type captureRetry struct {
	mu     sync.Mutex
	events []RetryEvent
	err    error
}

func (c *captureRetry) Emit(_ context.Context, event RetryEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, event)
	return c.err
}

// TestRetryEventEmittedOnGatewayRetry (producer contract): a retryable executor error is
// followed by a tool.retry PlatformCloudEventV1 before the next attempt; retries are
// bounded; without a registered emitter, or when the event cannot be emitted, the gateway
// never retries; a non-retryable error is never retried. The event is a valid P0
// CloudEvent carrying no arguments, output or UUID-shaped data.
func TestRetryEventEmittedOnGatewayRetry(t *testing.T) {
	h := newP4Harness(t, trustedAgent(tenantA, agentP4), false)
	flaky := &flakyExecutor{failures: 2}
	if err := RegisterExecutor(flaky); err != nil {
		t.Fatal(err)
	}
	emitter := &captureRetry{}
	if err := RegisterRetryEmitter(emitter); err != nil {
		t.Fatal(err)
	}
	env := delegatedEnvelope(agentP4, "github.pr.merge", "staging", "retry-1")
	if rec := post(t, h.gw, invocation(env, 1, mergeArgs, false)); rec.Code != 200 {
		t.Fatalf("retried call: %d %s", rec.Code, rec.Body.String())
	}
	if flaky.calls.Load() != 3 || flaky.effects.Load() != 1 || len(emitter.events) != 2 {
		t.Fatalf("attempts=%d effects=%d events=%d", flaky.calls.Load(), flaky.effects.Load(), len(emitter.events))
	}
	for i, ev := range emitter.events {
		if ev.Attempt != i+1 || ev.NextAttempt != i+2 || ev.Call.Capability != "github.pr.merge" || ev.Call.TenantID != tenantA || ev.Record.ActionID != actionID {
			t.Fatalf("event %d = %+v", i, ev)
		}
	}
	// One pre-execute reservation for the whole invocation: a retry is not a new call.
	if got := h.recorder.outcomes(); len(got) != 1 || got[0] != outcomeAllowed+":policy_allow" {
		t.Fatalf("audit = %v", got)
	}

	// Bounded: MaxExecuteAttempts attempts, then 503 executor_error.
	always := &flakyExecutor{failures: 100}
	if err := RegisterExecutor(always); err != nil {
		t.Fatal(err)
	}
	emitter.events = nil
	env["idempotency_key"] = "retry-2"
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, mergeArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if always.calls.Load() != MaxExecuteAttempts || len(emitter.events) != MaxExecuteAttempts-1 {
		t.Fatalf("bounded retry: attempts=%d events=%d", always.calls.Load(), len(emitter.events))
	}

	// Emit fails: no event, no retry.
	failing := &flakyExecutor{failures: 1}
	if err := RegisterExecutor(failing); err != nil {
		t.Fatal(err)
	}
	if err := RegisterRetryEmitter(&captureRetry{err: errors.New("outbox down")}); err != nil {
		t.Fatal(err)
	}
	env["idempotency_key"] = "retry-3"
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, mergeArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if failing.calls.Load() != 1 {
		t.Fatalf("retried without an emitted event: %d", failing.calls.Load())
	}

	// No registered emitter (default): never retries.
	resetP4Hooks()
	unregistered := &flakyExecutor{failures: 1}
	if err := RegisterExecutor(unregistered); err != nil {
		t.Fatal(err)
	}
	env["idempotency_key"] = "retry-4"
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, mergeArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if unregistered.calls.Load() != 1 {
		t.Fatalf("default emitter allowed a silent retry: %d", unregistered.calls.Load())
	}

	// Non-retryable errors are never retried (unchanged P3 behavior).
	plain := &countingEffectErr{}
	if err := RegisterExecutor(plain); err != nil {
		t.Fatal(err)
	}
	if err := RegisterRetryEmitter(&captureRetry{}); err != nil {
		t.Fatal(err)
	}
	env["idempotency_key"] = "retry-5"
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, mergeArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if plain.calls.Load() != 1 {
		t.Fatalf("non-retryable error retried: %d", plain.calls.Load())
	}

	// The CloudEvent itself.
	event, err := RetryCloudEvent(tenantA, RetryEvent{Attempt: 1, NextAttempt: 2, Call: Call{TenantID: tenantA, Capability: "github.pr.merge", ToolVersion: 1, Environment: "staging"},
		Record: AuditRecord{ActionID: actionID, IdempotencyKey: "retry-1", TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", EnvelopeSHA256: strings.Repeat("a", 64)}},
		"01999999-0000-7000-8000-00000000ee01", time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = contracts.ParseCloudEventJSON(raw); err != nil {
		t.Fatalf("tool.retry is not a valid PlatformCloudEventV1: %v\n%s", err, raw)
	}
	if event.GetType() != EventRetry || EventRetry != "tool.retry" || event.GetSubject() != actionID || event.GetTenantid() != tenantA {
		t.Fatalf("event = %s", raw)
	}
	data := event.GetData().AsMap()
	if data["attempt"] != "1" || data["next_attempt"] != "2" || data["capability"] != "github.pr.merge" {
		t.Fatalf("data = %v", data)
	}
	for _, v := range data {
		s, _ := v.(string)
		if uuidLike.MatchString(s) {
			t.Fatalf("event data carries a UUID: %v", data)
		}
	}
	if event.GetIdempotencykey() == "retry-1" || !strings.HasPrefix(event.GetIdempotencykey(), "toolgw.retry:") || !strings.HasSuffix(event.GetIdempotencykey(), ":1") {
		t.Fatalf("retry idempotency key = %s", event.GetIdempotencykey())
	}
}

var uuidLike = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

type countingEffectErr struct{ calls atomic.Int64 }

func (c *countingEffectErr) Execute(context.Context, Call) (Result, error) {
	c.calls.Add(1)
	return Result{}, errors.New("permanent failure")
}
