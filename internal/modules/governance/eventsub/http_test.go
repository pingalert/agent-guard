package eventsub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitPrincipal = "01999999-0000-7000-8000-0000000001c9"
	unitRequest   = "01999999-0000-7000-8000-0000000001d1"
	unitSubID     = "01999999-0000-7000-8000-0000000001e1"
	unitTrace     = "0123456789abcdef0123456789abcdef"
	unitSpan      = "0123456789abcdef"
	validBody     = `{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing"}`
)

func unitCtx(t *testing.T, role, key string, withActor bool) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenantA)
	if err != nil {
		t.Fatal(err)
	}
	if !withActor {
		return ctx
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan,
		IdempotencyKey: key, Environment: "staging"})
}

type answer struct {
	status  int
	code    string
	details []string
	cache   string
}

func serve(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) answer {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	a := answer{status: rec.Code, cache: rec.Header().Get("Cache-Control")}
	if rec.Code >= 400 {
		var e struct {
			Code    string   `json:"code"`
			Details []string `json:"details"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("%s %s: %d body %q", method, path, rec.Code, rec.Body.String())
		}
		a.code, a.details = e.Code, e.Details
	}
	return a
}

// routePath turns a Routes pattern into a method and a concrete path.
func routePath(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	return method, strings.ReplaceAll(path, "{id}", unitSubID)
}

// TestEventSubscriptionHandlerGuards (F2, F3, F7, F12, F13): every refusal the handler and the
// service make before the database. The Service has no database, so a request that passes every
// guard is 503.
func TestEventSubscriptionHandlerGuards(t *testing.T) {
	packOn := false
	svc := NewService(nil, WithPack(func(context.Context) bool { return packOn }), WithEgress(allowList(t, false, "hooks.example.com:443")))
	h := NewHandler(svc)
	expect := func(name string, got answer, status int, code string, details ...string) {
		t.Helper()
		if got.status != status || (code != "" && got.code != code) {
			t.Errorf("%s: %d %s, want %d %s", name, got.status, got.code, status, code)
		}
		if got.status >= 400 && !slices.Equal(got.details, append([]string{}, details...)) {
			t.Errorf("%s: details %v, want %v", name, got.details, details)
		}
		if got.cache != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, got.cache)
		}
	}

	// 1. Pack off: the handler's gate and the service's gate.
	admin := unitCtx(t, "admin", "k1", true)
	for _, pattern := range Routes {
		method, path := routePath(pattern)
		expect("pack off "+pattern, serve(t, h, admin, method, path, validBody), 404, "ERROR_CODE_V1_NOT_FOUND")
	}
	expect("pack off malformed POST", serve(t, h, admin, "POST", "/v1/event-subscriptions", "{"), 404, "ERROR_CODE_V1_NOT_FOUND")
	in := CreateInput{EventTypes: listp("platform.kill.engaged"), Endpoint: strp("https://hooks.example.com/ent"), SecretRef: strp("hooks-signing")}
	if _, err := svc.Create(admin, in); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Create: %v", err)
	}
	if _, err := svc.List(admin); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off List: %v", err)
	}
	if _, err := svc.Get(admin, unitSubID); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Get: %v", err)
	}
	if err := svc.Delete(admin, unitSubID); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Delete: %v", err)
	}
	packOn = true

	// 2. A tenant but no actor.
	expect("no actor", serve(t, h, unitCtx(t, "", "", false), "GET", "/v1/event-subscriptions", ""), 401, "ERROR_CODE_V1_UNAUTHENTICATED")

	// 3. Roles.
	operator := unitCtx(t, "operator", "k1", true)
	auditor := unitCtx(t, "auditor", "k1", true)
	const denied = "ERROR_CODE_V1_PERMISSION_DENIED"
	expect("operator list", serve(t, h, operator, "GET", "/v1/event-subscriptions", ""), 403, denied)
	expect("operator create", serve(t, h, operator, "POST", "/v1/event-subscriptions", validBody), 403, denied)
	expect("operator delete", serve(t, h, operator, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 403, denied)
	expect("auditor create", serve(t, h, auditor, "POST", "/v1/event-subscriptions", validBody), 403, denied)
	expect("auditor delete", serve(t, h, auditor, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 403, denied)
	expect("auditor list", serve(t, h, auditor, "GET", "/v1/event-subscriptions", ""), 503, "ERROR_CODE_V1_UNAVAILABLE")

	// 4. Admin bodies.
	const invalid = "ERROR_CODE_V1_INVALID_ARGUMENT"
	expect("unknown field", serve(t, h, admin, "POST", "/v1/event-subscriptions",
		`{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing","extra":1}`), 400, invalid)
	expect("trailing data", serve(t, h, admin, "POST", "/v1/event-subscriptions", validBody+`{}`), 400, invalid)
	expect("missing endpoint", serve(t, h, admin, "POST", "/v1/event-subscriptions",
		`{"event_types":["platform.kill.engaged"],"secret_ref":"hooks-signing"}`), 400, invalid)
	for _, endpoint := range []string{"https://evil.example.org/x", "https://10.0.0.1/x", "https://hooks.example.com/a@b"} {
		body := `{"event_types":["platform.kill.engaged"],"endpoint":"` + endpoint + `","secret_ref":"hooks-signing"}`
		expect("endpoint "+endpoint, serve(t, h, admin, "POST", "/v1/event-subscriptions", body), 400, invalid, "endpoint_not_allowed")
	}
	oversize := `{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"` +
		strings.Repeat("a", maxBody) + `"}`
	expect("body over 64 KiB", serve(t, h, admin, "POST", "/v1/event-subscriptions", oversize), 400, invalid)
	expect("valid body", serve(t, h, admin, "POST", "/v1/event-subscriptions", validBody), 503, "ERROR_CODE_V1_UNAVAILABLE")

	// 5. An empty Idempotency-Key.
	expect("empty key", serve(t, h, unitCtx(t, "admin", "", true), "POST", "/v1/event-subscriptions", validBody), 400, invalid)

	// 6. Query strings, malformed ids, and every route reaching the service.
	expect("list query", serve(t, h, admin, "GET", "/v1/event-subscriptions?x=1", ""), 400, invalid)
	expect("get query", serve(t, h, admin, "GET", "/v1/event-subscriptions/"+unitSubID+"?x=1", ""), 400, invalid)
	expect("post query", serve(t, h, admin, "POST", "/v1/event-subscriptions?x=1", validBody), 400, invalid)
	expect("get malformed id", serve(t, h, admin, "GET", "/v1/event-subscriptions/not-a-uuid", ""), 404, "ERROR_CODE_V1_NOT_FOUND")
	expect("delete malformed id", serve(t, h, admin, "DELETE", "/v1/event-subscriptions/not-a-uuid", ""), 404, "ERROR_CODE_V1_NOT_FOUND")
	expect("list", serve(t, h, admin, "GET", "/v1/event-subscriptions", ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
	expect("get", serve(t, h, admin, "GET", "/v1/event-subscriptions/"+unitSubID, ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
	expect("delete", serve(t, h, admin, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
}
