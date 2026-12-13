package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestControlAPIRegisterMountsIngestEval proves RegisterIngestEval wraps
// caller-supplied ingest/eval routes with per-dimension rate-limit
// middleware on a real *http.ServeMux, and that a burst on one route/tenant
// does not affect the other route or another tenant. The ingest/eval HTTP
// contract itself belongs to a later change; this test mounts only
// placeholder handlers at test-only patterns to prove the mounting behavior.
func TestControlAPIRegisterMountsIngestEval(t *testing.T) {
	counter := newFakeCounter()
	limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 1, Eval: 1}), Fairness{})
	deny := &fakeDenyRecorder{}

	ingestCalls, evalCalls := 0, 0
	ingest := Route{Pattern: "POST /api/v1/test-ingest", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ingestCalls++
		w.WriteHeader(http.StatusAccepted)
	})}
	eval := Route{Pattern: "POST /api/v1/test-eval", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evalCalls++
		w.WriteHeader(http.StatusAccepted)
	})}

	mux := http.NewServeMux()
	RegisterIngestEval(mux, limiter, deny, ingest, eval)

	scoped := func(id string) context.Context {
		ctx, err := tenancy.WithTenant(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}

	do := func(pattern, tenant string) int {
		req := httptest.NewRequest(http.MethodPost, pattern, nil).WithContext(scoped(tenant))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := do("/api/v1/test-ingest", tenantA); code != http.StatusAccepted {
		t.Fatalf("first ingest call for tenant A: expected 202, got %d", code)
	}
	if code := do("/api/v1/test-ingest", tenantA); code != http.StatusTooManyRequests {
		t.Fatalf("second ingest call for tenant A: expected 429, got %d", code)
	}
	if ingestCalls != 1 {
		t.Fatalf("expected exactly 1 ingest handler call, got %d", ingestCalls)
	}

	// The eval route is a distinct dimension: tenant A's ingest burst must not
	// affect it.
	if code := do("/api/v1/test-eval", tenantA); code != http.StatusAccepted {
		t.Fatalf("eval call for tenant A after ingest burst: expected 202, got %d", code)
	}
	if evalCalls != 1 {
		t.Fatalf("expected exactly 1 eval handler call, got %d", evalCalls)
	}

	// Tenant B's ingest quota must be independent of tenant A's exhausted one.
	if code := do("/api/v1/test-ingest", tenantB); code != http.StatusAccepted {
		t.Fatalf("ingest call for tenant B: expected 202 (independent of tenant A), got %d", code)
	}
	if ingestCalls != 2 {
		t.Fatalf("expected 2 total ingest handler calls, got %d", ingestCalls)
	}

	if deny.calls != 1 {
		t.Fatalf("expected exactly one recorded denial (tenant A's second ingest call), got %d", deny.calls)
	}
}

// TestRegisterIngestEvalSkipsEmptyRoute proves a caller with only one of the
// two routes ready does not need to fabricate the other; RegisterIngestEval
// never invents an ingest or eval endpoint on its own.
func TestRegisterIngestEvalSkipsEmptyRoute(t *testing.T) {
	limiter := NewLimiter(newFakeCounter(), fixedLimits(EditionLimits{Ingest: 5}), Fairness{})
	mux := http.NewServeMux()
	ingest := Route{Pattern: "POST /api/v1/only-ingest", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})}
	RegisterIngestEval(mux, limiter, nil, ingest, Route{})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/only-ingest", nil)
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req.WithContext(ctx))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected the mounted ingest route to work, got %d", rec.Code)
	}
}
