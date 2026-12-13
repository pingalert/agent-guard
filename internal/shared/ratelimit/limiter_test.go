package ratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/testkit"
)

// fakeCounter is an in-memory Counter used by unit tests; it never talks to a
// real Valkey instance, keeping these tests fast and network-free.
type fakeCounter struct {
	mu      sync.Mutex
	counts  map[string]int64
	expires map[string]time.Time
	now     func() time.Time
	err     error
}

func newFakeCounter() *fakeCounter {
	return &fakeCounter{counts: map[string]int64{}, expires: map[string]time.Time{}, now: time.Now}
}

func (f *fakeCounter) IncrWindow(_ context.Context, key string, window time.Duration) (int64, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, 0, f.err
	}
	now := f.now()
	if exp, ok := f.expires[key]; !ok || now.After(exp) {
		f.counts[key] = 0
		f.expires[key] = now.Add(window)
	}
	f.counts[key]++
	return f.counts[key], f.expires[key].Sub(now), nil
}

const tenantA = "01999999-0000-7000-8000-0000000000a1"
const tenantB = "01999999-0000-7000-8000-0000000000b2"

func fixedLimits(l EditionLimits) func(string) EditionLimits {
	return func(string) EditionLimits { return l }
}

// TestLimiterUnit is the task's named "Limiter unit" requirement: it covers
// capacity enforcement, per-dimension isolation, input validation, and the
// fail-closed behavior when the counter store errors.
func TestLimiterUnit(t *testing.T) {
	t.Run("allows up to capacity then denies", func(t *testing.T) {
		counter := newFakeCounter()
		limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 3}), Fairness{})
		for i := 0; i < 3; i++ {
			decision, err := limiter.Allow(context.Background(), tenantA, DimensionIngest)
			if err != nil {
				t.Fatalf("call %d: unexpected error: %v", i, err)
			}
			if !decision.Allowed {
				t.Fatalf("call %d: expected allowed, got denied", i)
			}
		}
		decision, err := limiter.Allow(context.Background(), tenantA, DimensionIngest)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if decision.Allowed {
			t.Fatal("expected burst beyond capacity to be denied")
		}
		if decision.RetryAfter <= 0 {
			t.Fatal("expected a positive retry-after on denial")
		}
	})

	t.Run("tracks dimensions independently", func(t *testing.T) {
		counter := newFakeCounter()
		limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 1, Eval: 1, Gateway: 1}), Fairness{})
		for _, dim := range []Dimension{DimensionIngest, DimensionEval, DimensionGateway} {
			decision, err := limiter.Allow(context.Background(), tenantA, dim)
			if err != nil || !decision.Allowed {
				t.Fatalf("dimension %s: expected allowed, got %+v err=%v", dim, decision, err)
			}
		}
		for _, dim := range []Dimension{DimensionIngest, DimensionEval, DimensionGateway} {
			decision, err := limiter.Allow(context.Background(), tenantA, dim)
			if err != nil {
				t.Fatalf("dimension %s: unexpected error: %v", dim, err)
			}
			if decision.Allowed {
				t.Fatalf("dimension %s: expected denial after exhausting its own capacity", dim)
			}
		}
	})

	t.Run("rejects empty tenant", func(t *testing.T) {
		limiter := NewLimiter(newFakeCounter(), fixedLimits(EditionLimits{Ingest: 5}), Fairness{})
		if _, err := limiter.Allow(context.Background(), "", DimensionIngest); !errors.Is(err, ErrTenantRequired) {
			t.Fatalf("expected ErrTenantRequired, got %v", err)
		}
	})

	t.Run("rejects unknown dimension", func(t *testing.T) {
		limiter := NewLimiter(newFakeCounter(), fixedLimits(EditionLimits{Ingest: 5}), Fairness{})
		if _, err := limiter.Allow(context.Background(), tenantA, Dimension("bogus")); !errors.Is(err, ErrUnknownDimension) {
			t.Fatalf("expected ErrUnknownDimension, got %v", err)
		}
	})

	t.Run("counter unavailable fails closed", func(t *testing.T) {
		counter := newFakeCounter()
		counter.err = errors.New("boom")
		limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 5}), Fairness{})
		decision, err := limiter.Allow(context.Background(), tenantA, DimensionIngest)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		if decision.Allowed {
			t.Fatal("an unavailable counter store must never resolve to allowed")
		}
	})
}

// TestFairnessDoesNotStarve is the task's named integration-adjacent unit
// test for the spec's failure mode "fairness that starves a weight-1
// tenant": tenant A bursts far past its own capacity at a higher weight,
// and tenant B (default weight 1) must still receive its full, independent
// edition capacity because counters are keyed per tenant.
func TestFairnessDoesNotStarve(t *testing.T) {
	counter := newFakeCounter()
	fairness := Fairness{Weights: map[string]float64{tenantA: 3}}
	limiter := NewLimiter(counter, fixedLimits(EditionLimits{Gateway: 5}), fairness)
	ctx := context.Background()

	allowedA := 0
	for i := 0; i < 100; i++ {
		decision, err := limiter.Allow(ctx, tenantA, DimensionGateway)
		if err != nil {
			t.Fatalf("tenant A call %d: unexpected error: %v", i, err)
		}
		if decision.Allowed {
			allowedA++
		}
	}
	if allowedA != 15 { // weight 3 * base 5
		t.Fatalf("expected tenant A to be capped at weight*base=15, got %d", allowedA)
	}

	allowedB := 0
	for i := 0; i < 5; i++ {
		decision, err := limiter.Allow(ctx, tenantB, DimensionGateway)
		if err != nil {
			t.Fatalf("tenant B call %d: unexpected error: %v", i, err)
		}
		if decision.Allowed {
			allowedB++
		}
	}
	if allowedB != 5 {
		t.Fatalf("tenant A's burst starved tenant B: got %d of 5 allowed", allowedB)
	}
	denied, err := limiter.Allow(ctx, tenantB, DimensionGateway)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if denied.Allowed {
		t.Fatal("expected tenant B denied on its own 6th call, independent of tenant A")
	}

	t.Run("zero or negative weight override falls back to default", func(t *testing.T) {
		f := Fairness{Weights: map[string]float64{tenantA: 0, tenantB: -2}}
		if got := f.Weight(tenantA); got != DefaultWeight {
			t.Fatalf("expected default weight for zero override, got %v", got)
		}
		if got := f.Weight(tenantB); got != DefaultWeight {
			t.Fatalf("expected default weight for negative override, got %v", got)
		}
		if got := f.Capacity(tenantA, 10); got != 10 {
			t.Fatalf("expected unscaled capacity 10, got %d", got)
		}
	})
}

// --- HTTP middleware tests (no Valkey, no Postgres) ---

type fakeChecker struct {
	decision Decision
	err      error
	calls    []struct {
		tenant string
		dim    Dimension
	}
}

func (f *fakeChecker) Allow(_ context.Context, tenantID string, dim Dimension) (Decision, error) {
	f.calls = append(f.calls, struct {
		tenant string
		dim    Dimension
	}{tenantID, dim})
	return f.decision, f.err
}

type fakeDenyRecorder struct {
	calls int
	err   error
}

func (f *fakeDenyRecorder) RecordDenied(context.Context, string, Dimension, Decision, string) error {
	f.calls++
	return f.err
}

func withTenant(t *testing.T, id string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestMiddlewareAllowsAndPassesThrough(t *testing.T) {
	checker := &fakeChecker{decision: Decision{Allowed: true, Remaining: 4}}
	deny := &fakeDenyRecorder{}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusOK) })
	handler := Middleware(DimensionIngest, checker, deny)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !called {
		t.Fatal("expected next handler to run when allowed")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if deny.calls != 0 {
		t.Fatal("deny recorder must not be called on an allowed decision")
	}
}

func TestMiddlewareDeniesWith429AndRecordsAudit(t *testing.T) {
	checker := &fakeChecker{decision: Decision{Allowed: false, RetryAfter: 30 * time.Second}}
	deny := &fakeDenyRecorder{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("next handler must not run on denial") })
	handler := Middleware(DimensionEval, checker, deny)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "30" {
		t.Fatalf("expected Retry-After=30, got %q", rec.Header().Get("Retry-After"))
	}
	if deny.calls != 1 {
		t.Fatalf("expected exactly one audit recording, got %d", deny.calls)
	}
	if got := rec.Body.String(); !contains(got, "ERROR_CODE_V1_RESOURCE_EXHAUSTED") {
		t.Fatalf("expected ErrorV1 resource-exhausted body, got %q", got)
	}
}

func TestMiddlewareMissingAuditFailsClosedAs503(t *testing.T) {
	checker := &fakeChecker{decision: Decision{Allowed: false, RetryAfter: time.Second}}
	deny := &fakeDenyRecorder{err: errors.New("audit store down")}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("next handler must not run") })
	handler := Middleware(DimensionGateway, checker, deny)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a denial that cannot be durably audited must fail closed as 503, got %d", rec.Code)
	}
}

func TestMiddlewareUnavailableCounterReturns503NotAllow(t *testing.T) {
	checker := &fakeChecker{err: ErrUnavailable}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler must not run when the store is unavailable")
	})
	handler := Middleware(DimensionIngest, checker, nil)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when the counter store is unavailable, got %d", rec.Code)
	}
}

func TestMiddlewareRequiresTenantContext(t *testing.T) {
	checker := &fakeChecker{decision: Decision{Allowed: true}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("next handler must not run without a tenant") })
	handler := Middleware(DimensionIngest, checker, nil)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without tenant context, got %d", rec.Code)
	}
}

// TestMiddlewareNeverUsesRequestInputForTenant proves the tenant used for the
// quota check comes only from context, never from anything an attacker
// controls in the request itself (headers/query), preventing one tenant from
// spoofing another tenant's identity to read or affect its quota.
func TestMiddlewareNeverUsesRequestInputForTenant(t *testing.T) {
	checker := &fakeChecker{decision: Decision{Allowed: true}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	handler := Middleware(DimensionIngest, checker, nil)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	req.Header.Set("X-Tenant-Id", tenantB)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if len(checker.calls) != 1 || checker.calls[0].tenant != tenantA {
		t.Fatalf("expected the checker to see only the context tenant %q, got %+v", tenantA, checker.calls)
	}
}

// burstFixture is the shape of testdata/burst-429.json: the canonical
// status/headers/body a burst denial must produce, independent of the
// per-request dynamic request_id.
type burstFixture struct {
	Status  int `json:"status"`
	Headers struct {
		RetryAfterSeconds int `json:"retry_after_seconds"`
	} `json:"headers"`
	Body struct {
		Code    string   `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	} `json:"body"`
}

// TestBurstFixtureMatchesMiddlewareResponse loads testdata/burst-429.json and
// asserts a real burst denial through Middleware produces exactly that
// status, Retry-After, and ErrorV1 body shape (the request_id is dynamic and
// is checked only for presence, not equality).
func TestBurstFixtureMatchesMiddlewareResponse(t *testing.T) {
	loader, err := testkit.NewGoldenLoader("testdata")
	if err != nil {
		t.Fatal(err)
	}
	defer loader.Close()
	raw, err := loader.Load("burst-429.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture burstFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}

	checker := &fakeChecker{decision: Decision{Allowed: false, RetryAfter: time.Duration(fixture.Headers.RetryAfterSeconds) * time.Second}}
	deny := &fakeDenyRecorder{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("next handler must not run on denial") })
	handler := Middleware(DimensionGateway, checker, deny)(next)
	req := httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(withTenant(t, tenantA))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != fixture.Status {
		t.Fatalf("status: fixture wants %d, got %d", fixture.Status, rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != strconv.Itoa(fixture.Headers.RetryAfterSeconds) {
		t.Fatalf("Retry-After: fixture wants %d, got %q", fixture.Headers.RetryAfterSeconds, got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != fixture.Body.Code {
		t.Fatalf("body.code: fixture wants %q, got %v", fixture.Body.Code, body["code"])
	}
	if body["message"] != fixture.Body.Message {
		t.Fatalf("body.message: fixture wants %q, got %v", fixture.Body.Message, body["message"])
	}
	if requestID, _ := body["request_id"].(string); requestID == "" {
		t.Fatal("expected a non-empty request_id")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
