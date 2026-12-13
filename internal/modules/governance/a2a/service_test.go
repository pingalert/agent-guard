package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Unit tests (no database): every deny runs before storage is touched. A service built
// without a *sql.DB returns ErrUnavailable only if a request gets that far, so any other
// error proves the check ran first.

const (
	unitTenant  = "01999999-0000-7000-8000-000000000001"
	unitActor   = "01999999-0000-7000-8000-0000000000a0"
	unitRequest = "01999999-0000-7000-8000-0000000000b1"
	unitCaller  = "01999999-0000-7000-8000-0000000000e1"
	unitCallee  = "01999999-0000-7000-8000-0000000000e2"
)

type stubAgents struct{}

func (stubAgents) Agent(context.Context, string) (AgentInfo, bool, error) {
	return AgentInfo{}, false, errors.New("must not be reached")
}

type stubGrants struct{}

func (stubGrants) Sources(context.Context, string, string, string, time.Time) ([]Source, error) {
	return nil, errors.New("must not be reached")
}

func unitService(pack bool) *Service {
	return NewService(nil, WithPack(func(context.Context) bool { return pack }), WithAgents(stubAgents{}), WithGrants(stubGrants{}),
		WithClock(func() time.Time { return time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC) }))
}

func unitCtx(t *testing.T, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitActor, Role: role, RequestID: unitRequest, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
}

func strp(s string) *string { return &s }

func validInput() CreateInput {
	return CreateInput{CallerAgentID: strp(unitCaller), CalleeAgentID: strp(unitCallee), Capability: strp("github.pr.merge"),
		Environment: strp("prod-saas"), TrustTier: strp("internal")}
}

// TestServiceFailsClosedBeforeStore: pack off is 404 for every operation; missing tenant or
// actor is 401; a role without agent.manage is 403; an unsafe idempotency key is 400; a
// service without its registry adapters is 503; every create field is presence-checked
// (missing or null is 400, never zero-valued) and validated before any lookup.
func TestServiceFailsClosedBeforeStore(t *testing.T) {
	ctx := unitCtx(t, "agent-owner", "unit-key")
	off := unitService(false)
	if _, err := off.Create(ctx, validInput()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off create = %v", err)
	}
	if _, err := off.Get(ctx, unitCaller); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off get = %v", err)
	}
	if _, err := off.List(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off list = %v", err)
	}
	if _, err := off.Revoke(ctx, unitCaller); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off revoke = %v", err)
	}
	if _, err := off.Coverage(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off coverage = %v", err)
	}
	if _, err := NewService(nil).List(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nil pack func = %v", err)
	}

	on := unitService(true)
	if _, err := on.List(context.Background()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("no tenant = %v", err)
	}
	bare, _ := tenancy.WithTenant(context.Background(), unitTenant)
	if _, err := on.List(bare); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("no actor = %v", err)
	}
	for _, role := range []string{"reviewer", "auditor", "adjudicator", "", "root"} {
		if _, err := on.Create(unitCtx(t, role, "unit-key"), validInput()); !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("role %q create = %v", role, err)
		}
	}
	for _, key := range []string{"", "has space", "secret-token-1", strings.Repeat("k", 257)} {
		if _, err := on.Create(unitCtx(t, "agent-owner", key), validInput()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("key %q create = %v", key, err)
		}
	}
	if _, err := NewService(nil, WithPack(func(context.Context) bool { return true })).List(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no adapters = %v", err)
	}

	mutate := func(fn func(*CreateInput)) CreateInput {
		in := validInput()
		fn(&in)
		return in
	}
	past := time.Date(2026, 9, 30, 11, 0, 0, 0, time.UTC)
	tooLong := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	for name, in := range map[string]CreateInput{
		"missing caller":      mutate(func(in *CreateInput) { in.CallerAgentID = nil }),
		"missing callee":      mutate(func(in *CreateInput) { in.CalleeAgentID = nil }),
		"missing capability":  mutate(func(in *CreateInput) { in.Capability = nil }),
		"missing environment": mutate(func(in *CreateInput) { in.Environment = nil }),
		"missing tier":        mutate(func(in *CreateInput) { in.TrustTier = nil }),
		"bad caller":          mutate(func(in *CreateInput) { in.CallerAgentID = strp("not-a-uuid") }),
		"bad callee":          mutate(func(in *CreateInput) { in.CalleeAgentID = strp("01999999-0000-4000-8000-0000000000e2") }),
		"self call":           mutate(func(in *CreateInput) { in.CalleeAgentID = strp(unitCaller) }),
		"bad capability":      mutate(func(in *CreateInput) { in.Capability = strp("merge") }),
		"legacy prod":         mutate(func(in *CreateInput) { in.Environment = strp("prod") }),
		"unknown env":         mutate(func(in *CreateInput) { in.Environment = strp("mars") }),
		"unknown tier":        mutate(func(in *CreateInput) { in.TrustTier = strp("root") }),
		"expired":             mutate(func(in *CreateInput) { in.ExpiresAt = &past }),
		"over max lifetime":   mutate(func(in *CreateInput) { in.ExpiresAt = &tooLong }),
	} {
		if _, err := on.Create(ctx, in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	// A valid request gets as far as storage (nil db): 503, never a silent success.
	if _, err := on.Create(ctx, validInput()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("valid create without db = %v", err)
	}
	if _, err := on.Get(ctx, "not-a-uuid"); !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed id = %v", err)
	}
}

// TestHandlerStrictDecodingAndPackOff: with agp.a2a off every path, known or unknown, is
// the same 404 ErrorV1 body shape; request bodies are decoded strictly (unknown field,
// trailing data, null or missing required field, oversized body are 400); list/coverage
// reject query strings.
func TestHandlerStrictDecodingAndPackOff(t *testing.T) {
	ctx := unitCtx(t, "agent-owner", "unit-key")
	serveUnit := func(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	off := NewHandler(unitService(false))
	var bodies []string
	for _, tc := range [][2]string{{"POST", "/v1/a2a/peer-calls"}, {"GET", "/v1/a2a/peer-calls"}, {"GET", "/v1/a2a/peer-calls/" + unitCaller},
		{"POST", "/v1/a2a/peer-calls/" + unitCaller + "/revoke"}, {"GET", "/v1/a2a/coverage"}, {"GET", "/v1/a2a/unknown"}} {
		rec := serveUnit(off, tc[0], tc[1], `{}`)
		if rec.Code != 404 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("pack off %s %s = %d", tc[0], tc[1], rec.Code)
		}
		bodies = append(bodies, rec.Body.String())
	}
	for _, b := range bodies {
		var e map[string]any
		if err := json.Unmarshal([]byte(b), &e); err != nil || e["code"] != "ERROR_CODE_V1_NOT_FOUND" || e["message"] != "not found" || e["request_id"] != unitRequest {
			t.Fatalf("pack off body = %s", b)
		}
		if b != bodies[0] {
			t.Fatalf("pack off bodies differ: %s vs %s", b, bodies[0])
		}
	}

	on := NewHandler(unitService(true))
	valid := `{"caller_agent_id":"` + unitCaller + `","callee_agent_id":"` + unitCallee + `","capability":"github.pr.merge","environment":"prod-saas","trust_tier":"internal"}`
	for name, body := range map[string]string{
		"unknown field": strings.TrimSuffix(valid, "}") + `,"chain_depth":1}`,
		"trailing data": valid + `{}`,
		"null tier":     strings.Replace(valid, `"internal"`, `null`, 1),
		"missing tier":  strings.Replace(valid, `,"trust_tier":"internal"`, ``, 1),
		"not an object": `[]`,
		"empty":         ``,
		"oversized":     `{"capability":"` + strings.Repeat("a", 1<<20) + `"}`,
		"number tier":   strings.Replace(valid, `"internal"`, `1`, 1),
	} {
		if rec := serveUnit(on, "POST", "/v1/a2a/peer-calls", body); rec.Code != 400 {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
	}
	for _, path := range []string{"/v1/a2a/peer-calls?state=active", "/v1/a2a/coverage?x=1"} {
		if rec := serveUnit(on, "GET", path, ""); rec.Code != 400 {
			t.Fatalf("query %s = %d", path, rec.Code)
		}
	}
	if rec := serveUnit(on, "POST", "/v1/a2a/peer-calls/"+unitCaller+"/revoke", `{"force":true}`); rec.Code != 400 {
		t.Fatalf("revoke body = %d", rec.Code)
	}
	// Error bodies never echo request data.
	rec := serveUnit(on, "POST", "/v1/a2a/peer-calls", strings.Replace(valid, "github.pr.merge", "<script>", 1))
	if rec.Code != 400 || bytes.Contains(rec.Body.Bytes(), []byte("script")) {
		t.Fatalf("echo = %d %s", rec.Code, rec.Body.String())
	}
}
