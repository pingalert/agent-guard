package kill

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// The two kill reads (GET /v1/kill, GET /v1/kill/{id}) need no Idempotency-Key and ignore
// any they are sent; the three writes (engage, acknowledge, re-enable) still refuse a missing
// or unusable one with 400. Identity and role answer exactly as before on both. No Postgres:
// an authorized read reaches the absent database (503), a refused write never does.

const (
	readTrace = "0123456789abcdef0123456789abcdef"
	readSpan  = "0123456789abcdef"
)

// unusableKeys are the keys a write refuses: absent, malformed, secret-looking, too long.
// Each is low entropy on purpose.
var unusableKeys = map[string]string{
	"absent":         "",
	"malformed":      "not a key!",
	"secret_looking": "bearer-token-plain",
	"too_long":       strings.Repeat("k", 257),
}

// keyCtx is tenantA's actor with role and key.
func keyCtx(t testing.TB, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: operatorID, Role: role, RequestID: requestID, TraceID: readTrace, SpanID: readSpan, IdempotencyKey: key})
}

func headRequest(ctx context.Context, path string) *http.Request {
	return httptest.NewRequest(http.MethodHead, path, nil).WithContext(ctx)
}

func TestKillReadsNeedNoIdempotencyKey(t *testing.T) {
	h := newRecoveryHandler(t)
	keys := map[string]string{"well_formed": "kill-read-1"}
	for name, key := range unusableKeys {
		keys[name] = key
	}
	for name, key := range keys {
		for _, role := range []string{"operator", "admin"} {
			ctx := keyCtx(t, role, key)
			t.Run("http/"+role+"/"+name, func(t *testing.T) {
				for route, w := range map[string]*httptest.ResponseRecorder{
					"list": serve(h, listRequest(ctx, "")),
					"view": serve(h, viewRequest(ctx, agentA)),
				} {
					if w.Code != http.StatusServiceUnavailable {
						t.Fatalf("%s with key %s = %d, want 503 (the read reaches storage): %s", route, name, w.Code, w.Body.String())
					}
					assertError(t, w, 503, "ERROR_CODE_V1_UNAVAILABLE")
				}
			})
			t.Run("service/"+role+"/"+name, func(t *testing.T) {
				svc := NewService(nil, nil)
				if _, err := svc.List(ctx, ListFilter{}); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("List with key %s = %v, want ErrUnavailable", name, err)
				}
				if _, err := svc.View(ctx, agentA); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("View with key %s = %v, want ErrUnavailable", name, err)
				}
				if _, err := svc.ViewDetail(ctx, agentA); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("ViewDetail with key %s = %v, want ErrUnavailable", name, err)
				}
			})
		}
	}

	// Identity and role are unchanged for a keyless read: 401 and 403 exactly as before.
	keyless, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: readTrace, SpanID: readSpan})
	for name, c := range map[string]struct {
		ctx    context.Context
		status int
		code   string
	}{
		"no_tenant":     {noTenant, 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		"no_actor":      {keyless, 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		"reviewer":      {keyCtx(t, "reviewer", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		"auditor":       {keyCtx(t, "auditor", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		"agent_owner":   {keyCtx(t, "agent-owner", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		"security_lead": {keyCtx(t, "security-lead", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		"upper_case":    {keyCtx(t, "OPERATOR", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
	} {
		t.Run("keyless_refusal/"+name, func(t *testing.T) {
			assertError(t, serve(h, listRequest(c.ctx, "")), c.status, c.code)
			assertError(t, serve(h, viewRequest(c.ctx, agentA)), c.status, c.code)
		})
	}
	// HEAD is a read like GET: keyless, an operator reaches storage and a reviewer is refused.
	for route, path := range map[string]string{"list": "/v1/kill", "view": "/v1/kill/" + agentA} {
		t.Run("head/"+route, func(t *testing.T) {
			assertError(t, serve(h, headRequest(keyCtx(t, "operator", ""), path)), 503, "ERROR_CODE_V1_UNAVAILABLE")
			assertError(t, serve(h, headRequest(keyCtx(t, "reviewer", ""), path)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		})
	}
	// The list's parameters are still checked without a key, after the role.
	assertError(t, serve(h, listRequest(keyCtx(t, "operator", ""), "?limit=0")), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	assertError(t, serve(h, listRequest(keyCtx(t, "reviewer", ""), "?limit=0")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
}

func TestKillWritesStillNeedIdempotencyKey(t *testing.T) {
	h := newRecoveryHandler(t)
	scope, scopeID, reason := "tool", "dataset.write", "runaway writes"
	engageBody := `{"scope":"tool","scope_id":"dataset.write","reason":"runaway writes"}`
	reenableJSON := `{"scope":"agent","scope_id":"` + agentA + `"}`
	writes := []struct {
		name string
		req  func(context.Context) *http.Request
		call func(*Service, context.Context) error
	}{
		{"engage", func(ctx context.Context) *http.Request { return engageRequestFor(t, ctx, engageBody) },
			func(s *Service, ctx context.Context) error {
				_, _, err := s.Engage(ctx, EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
				return err
			}},
		{"ack", func(ctx context.Context) *http.Request { return ackRequestFor(t, ctx, agentA, "{}") },
			func(s *Service, ctx context.Context) error { _, err := s.Acknowledge(ctx, agentA); return err }},
		{"reenable", func(ctx context.Context) *http.Request { return reenableRequestFor(t, ctx, agentA, reenableJSON) },
			func(s *Service, ctx context.Context) error {
				_, _, err := s.Reenable(ctx, agentA, ReenableInput{Scope: strPtr("agent"), ScopeID: strPtr(agentA)})
				return err
			}},
	}
	for _, write := range writes {
		for name, key := range unusableKeys {
			t.Run(write.name+"/"+name, func(t *testing.T) {
				for _, role := range []string{"operator", "admin"} {
					ctx := keyCtx(t, role, key)
					w := serve(h, write.req(ctx))
					if w.Code != http.StatusBadRequest {
						t.Fatalf("%s as %s with key %s = %d, want 400 (refused before storage): %s", write.name, role, name, w.Code, w.Body.String())
					}
					assertError(t, w, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
					if err := write.call(NewService(nil, nil), ctx); !errors.Is(err, ErrInvalid) {
						t.Fatalf("%s as %s with key %s = %v, want ErrInvalid", write.name, role, name, err)
					}
				}
				// The role is still checked first: a reviewer without a key is 403, not 400.
				assertError(t, serve(h, write.req(keyCtx(t, "reviewer", key))), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			})
		}
		// Control: the same write with a well-formed key passes the check and reaches storage.
		t.Run(write.name+"/well_formed", func(t *testing.T) {
			assertError(t, serve(h, write.req(keyCtx(t, "operator", "kill-write-1"))), 503, "ERROR_CODE_V1_UNAVAILABLE")
		})
	}
}

// TestAuthorizeReadDropsTheKey: authorizeRead answers identity and role exactly as authorize
// does, and the actor it returns carries no key, so nothing on a read path can use it.
func TestAuthorizeReadDropsTheKey(t *testing.T) {
	svc := NewService(nil, nil)
	for name, key := range map[string]string{"well_formed": "kill-read-1", "malformed": "not a key!", "secret_looking": "bearer-token-plain"} {
		t.Run(name, func(t *testing.T) {
			scope, actor, err := svc.authorizeRead(keyCtx(t, "operator", key))
			if err != nil || scope.TenantID != tenantA {
				t.Fatalf("authorizeRead = %v, %v", scope, err)
			}
			want := Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: readTrace, SpanID: readSpan}
			if actor != want {
				t.Fatalf("authorizeRead actor = %+v, want %+v (no key)", actor, want)
			}
		})
	}
	// authorize keeps a usable key for the write that stores it.
	if _, actor, err := svc.authorize(keyCtx(t, "operator", "kill-write-1")); err != nil || actor.IdempotencyKey != "kill-write-1" {
		t.Fatalf("authorize = %+v, %v; want the key kept", actor, err)
	}
	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: readTrace, SpanID: readSpan, IdempotencyKey: "kill-read-1"})
	tenantOnly, _ := tenancy.WithTenant(context.Background(), tenantA)
	badTrace, _ := tenancy.WithTenant(context.Background(), tenantA)
	badTrace = WithActor(badTrace, Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID, TraceID: strings.Repeat("0", 32), SpanID: readSpan, IdempotencyKey: "kill-read-1"})
	for name, ctx := range map[string]context.Context{
		"no_tenant": noTenant, "no_actor": tenantOnly, "zero_trace": badTrace, "empty_role": keyCtx(t, "", "kill-read-1"),
		"reviewer": keyCtx(t, "reviewer", "kill-read-1"), "agent_owner": keyCtx(t, "agent-owner", "kill-read-1"),
		"auditor": keyCtx(t, "auditor", "kill-read-1"), "operator": keyCtx(t, "operator", "kill-read-1"), "admin": keyCtx(t, "admin", "kill-read-1"),
	} {
		_, _, readErr := svc.authorizeRead(ctx)
		_, _, writeErr := svc.authorize(ctx)
		if !errors.Is(readErr, writeErr) && readErr != writeErr {
			t.Errorf("%s: authorizeRead = %v, authorize = %v; want the same answer for a usable key", name, readErr, writeErr)
		}
	}
}

// TestKillReadKeyNeverSurfaces: a key sent to a read appears in no response body, span or log
// line, whether the read is refused or reaches storage.
func TestKillReadKeyNeverSurfaces(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })
	var logs bytes.Buffer
	resetHTTP()
	t.Cleanup(resetHTTP)
	svc := NewService(nil, nil, WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	if err := RegisterRecoveryRoutes(svc); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc)
	const sentValue = "bearer-token-plain"
	for _, role := range []string{"operator", "reviewer"} {
		ctx := keyCtx(t, role, sentValue)
		for _, r := range []*http.Request{listRequest(ctx, ""), listRequest(ctx, "?limit=0"), viewRequest(ctx, agentA)} {
			r.Header.Set("Idempotency-Key", sentValue)
			w := serve(h, r)
			if strings.Contains(w.Body.String(), sentValue) {
				t.Fatalf("%s %s as %s echoed the key in the body: %d %s", r.Method, r.URL, role, w.Code, w.Body.String())
			}
			for name, values := range w.Header() {
				if strings.Contains(strings.ToLower(name), "idempotency") || strings.Contains(strings.Join(values, " "), sentValue) {
					t.Fatalf("%s %s as %s echoed the key in response header %s: %v", r.Method, r.URL, role, name, values)
				}
			}
		}
	}
	spans := recorder.Ended()
	if len(spans) != 6 {
		t.Fatalf("recorded %d spans, want 6", len(spans))
	}
	for _, span := range spans {
		if strings.Contains(span.Name(), sentValue) || strings.Contains(span.Status().Description, sentValue) {
			t.Fatalf("span %s carries the key: %+v", span.Name(), span.Status())
		}
		for _, kv := range span.Attributes() {
			if strings.Contains(kv.Value.Emit(), sentValue) || strings.Contains(string(kv.Key), "idempotency") {
				t.Fatalf("span %s attribute %s = %s carries the key", span.Name(), kv.Key, kv.Value.Emit())
			}
		}
	}
	if strings.Contains(logs.String(), sentValue) {
		t.Fatalf("a read logged the key: %s", logs.String())
	}
}

// TestKillWriteRoutesAreKeyChecked pins the kill mux's write routes. Every write must call
// authorize, and TestKillWritesStillNeedIdempotencyKey proves it for exactly these three; a
// route added through RegisterHTTP with any method but GET fails here until that test covers it.
func TestKillWriteRoutesAreKeyChecked(t *testing.T) {
	newRecoveryHandler(t)
	want := map[string]bool{EngageRoute: true, AckRoute: true, ReenableRoute: true}
	got := map[string]bool{EngageRoute: true}
	for _, route := range registeredRoutes() {
		if !strings.HasPrefix(route.pattern, http.MethodGet+" ") {
			got[route.pattern] = true
		}
	}
	for pattern := range got {
		if !want[pattern] {
			t.Errorf("new write route %s: add it to TestKillWritesStillNeedIdempotencyKey (writes must call authorize)", pattern)
		}
	}
	for pattern := range want {
		if !got[pattern] {
			t.Errorf("write route %s is no longer mounted", pattern)
		}
	}
}

// TestKillMuxReadsCarryNoKey: on the kill mux, the actor every GET and HEAD handler sees
// carries no Idempotency-Key, whatever the route; a write (POST, PUT, PATCH, DELETE) keeps its key.
func TestKillMuxReadsCarryNoKey(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, _ := r.Context().Value(actorKey{}).(Actor)
		w.Header().Set("X-Probe", actor.IdempotencyKey)
		w.WriteHeader(http.StatusNoContent)
	})
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if err := RegisterHTTP(method, "/v1/kill/probe", probe); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandler(NewService(nil, nil))
	for _, key := range []string{"kill-read-1", "not a key!", "bearer-token-plain"} {
		for method, want := range map[string]string{http.MethodGet: "", http.MethodHead: "", http.MethodPost: key,
			http.MethodPut: key, http.MethodPatch: key, http.MethodDelete: key} {
			w := serve(h, httptest.NewRequest(method, "/v1/kill/probe", nil).WithContext(keyCtx(t, "operator", key)))
			if w.Code != http.StatusNoContent {
				t.Fatalf("%s probe = %d: %s", method, w.Code, w.Body.String())
			}
			if got := w.Header().Get("X-Probe"); got != want {
				if want == "" {
					t.Fatalf("%s: the handler's context still carries the key %q", method, got)
				}
				t.Fatalf("%s: the handler's context key = %q, want %q (a write keeps its key)", method, got, want)
			}
		}
	}
}
