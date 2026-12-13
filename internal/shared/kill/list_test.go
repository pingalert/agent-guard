package kill

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// unit tests of GET /v1/kill: everything the route refuses before it reads storage
// (identity, role, parameters, cursor), with no Postgres. list_integration_test.go covers
// what it returns.

func listRequest(ctx context.Context, query string) *http.Request {
	return httptest.NewRequest(http.MethodGet, "/v1/kill"+query, nil).WithContext(ctx)
}

func viewRequest(ctx context.Context, id string) *http.Request {
	return httptest.NewRequest(http.MethodGet, "/v1/kill/"+id, nil).WithContext(ctx)
}

// badListQueries are refused with 400 whatever the tenant holds.
var badListQueries = map[string]string{
	"unknown_parameter":  "?scope=agent",
	"tenant_parameter":   "?tenant_id=" + tenantB,
	"repeated_limit":     "?limit=10&limit=10",
	"repeated_status":    "?status=engaged&status=expired",
	"repeated_cursor":    "?cursor=a&cursor=b",
	"limit_zero":         "?limit=0",
	"limit_negative":     "?limit=-1",
	"limit_above_max":    "?limit=201",
	"limit_not_a_number": "?limit=ten",
	"limit_signed":       "?limit=%2B5",
	"limit_padded":       "?limit=05",
	"limit_fraction":     "?limit=1.5",
	"unknown_status":     "?status=active",
	"status_case":        "?status=Engaged",
	"status_list":        "?status=engaged,expired",
	"cursor_not_base64":  "?cursor=%21%21%21",
	"cursor_garbage":     "?cursor=" + base64.RawURLEncoding.EncodeToString([]byte("v1.1.x")),
	"cursor_too_long":    "?cursor=" + strings.Repeat("A", 200),
	"unparseable_query":  "?limit=%zz",
}

func TestListRefusals(t *testing.T) {
	h := newRecoveryHandler(t)
	operator := actorCtx(t, tenantA, "operator")

	// Identity and role: the same answers as GET /v1/kill/{id}, for the same callers.
	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "k-list-1"})
	noActor, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	noKey := WithActor(noActor, Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"})
	callers := []struct {
		name   string
		ctx    context.Context
		status int
		code   string
	}{
		{"no_tenant", noTenant, 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"no_actor", noActor, 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"reviewer", actorCtx(t, tenantA, "reviewer"), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"auditor", actorCtx(t, tenantA, "auditor"), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		// agent-owner does not hold kill.engage (rbac.matrix.v2): it may read no kill, one or many.
		{"agent_owner", actorCtx(t, tenantA, "agent-owner"), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"unknown_role", actorCtx(t, tenantA, "unknown"), 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"no_idempotency_key", noKey, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		// Authorized and well formed, but no Postgres wired (db == nil).
		{"operator", operator, 503, "ERROR_CODE_V1_UNAVAILABLE"},
		{"admin", actorCtx(t, tenantA, "admin"), 503, "ERROR_CODE_V1_UNAVAILABLE"},
	}
	for _, c := range callers {
		t.Run("caller/"+c.name, func(t *testing.T) {
			assertError(t, serve(h, listRequest(c.ctx, "")), c.status, c.code)
			assertError(t, serve(h, viewRequest(c.ctx, agentA)), c.status, c.code)
		})
	}

	// A caller without access learns nothing about the parameters: the refusal comes first.
	assertError(t, serve(h, listRequest(actorCtx(t, tenantA, "reviewer"), "?limit=0")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	for name, query := range badListQueries {
		t.Run("query/"+name, func(t *testing.T) {
			assertError(t, serve(h, listRequest(operator, query)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	// Valid parameters pass validation and reach storage (503 here); an empty value is absent.
	valid := encodeListCursor(tenantA, t0, agentA)
	for _, query := range []string{"?limit=1", "?limit=200", "?status=engaged", "?status=acknowledged", "?status=reenabled", "?status=expired",
		"?status=&limit=&cursor=", "?cursor=" + valid, "?status=expired&limit=7&cursor=" + valid} {
		assertError(t, serve(h, listRequest(operator, query)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	}
	// A cursor issued to another tenant is refused, not read as a position.
	assertError(t, serve(h, listRequest(operator, "?cursor="+encodeListCursor(tenantB, t0, agentA))), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")

	// Only GET lists; the service refuses a limit the handler would never pass.
	if _, err := NewService(nil, nil).List(operator, ListFilter{Limit: MaxListPage + 1}); err != ErrInvalid {
		t.Fatalf("List(limit above max) = %v, want ErrInvalid", err)
	}
	if _, err := NewService(nil, nil).List(operator, ListFilter{Limit: -1}); err != ErrInvalid {
		t.Fatalf("List(negative limit) = %v, want ErrInvalid", err)
	}
}

// Without the recovery routes registered, GET /v1/kill is the same 404 as any unknown kill
// path (the kill fabric has no pack; "not mounted" is its only off state).
func TestListNotRegisteredIs404(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	h := NewHandler(NewService(nil, nil))
	operator := actorCtx(t, tenantA, "operator")
	list, unknown := serve(h, listRequest(operator, "")), serve(h, viewRequest(operator, agentA))
	assertError(t, list, 404, "ERROR_CODE_V1_NOT_FOUND")
	assertError(t, unknown, 404, "ERROR_CODE_V1_NOT_FOUND")
	if list.Body.String() != unknown.Body.String() {
		t.Fatalf("404 bodies differ: %s vs %s", list.Body.String(), unknown.Body.String())
	}
}

func TestListCursor(t *testing.T) {
	at := time.Date(2026, 10, 1, 12, 0, 0, 123456000, time.UTC)
	cursor := encodeListCursor(tenantA, at, agentA)
	gotAt, gotID, err := decodeListCursor(tenantA, cursor)
	if err != nil || !gotAt.Equal(at) || gotID != agentA {
		t.Fatalf("round trip = %v %s %v", gotAt, gotID, err)
	}
	if _, _, err = decodeListCursor(tenantB, cursor); err != ErrInvalid {
		t.Fatalf("another tenant's cursor = %v, want ErrInvalid", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(cursor)
	parts := strings.Split(string(raw), ".")
	for name, tampered := range map[string][]string{
		"other_id":      {parts[0], parts[1], agentB, parts[3]},
		"other_instant": {parts[0], "1", parts[2], parts[3]},
		"other_version": {"v2", parts[1], parts[2], parts[3]},
		"no_binding":    {parts[0], parts[1], parts[2]},
		"zero_instant":  {parts[0], "0", parts[2], listCursorBinding(tenantA, "0", parts[2])},
		"padded":        {parts[0], "0" + parts[1], parts[2], listCursorBinding(tenantA, "0"+parts[1], parts[2])},
		"not_an_id":     {parts[0], parts[1], "x", listCursorBinding(tenantA, parts[1], "x")},
	} {
		if _, _, err = decodeListCursor(tenantA, base64.RawURLEncoding.EncodeToString([]byte(strings.Join(tampered, ".")))); err != ErrInvalid {
			t.Fatalf("%s cursor = %v, want ErrInvalid", name, err)
		}
	}
	if len(cursor) > 160 {
		t.Fatalf("a cursor is %d characters, above what decodeListCursor accepts", len(cursor))
	}
}
