//go:build integration

package binding

// the role-binding API against Postgres 18.6 as tenancy_app (F21 to F24, F31 to F33).

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var anyUUID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// apiCtx is a bridged caller of tenant with a full Actor.
func apiCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: newID(t), TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
}

func (fx *pgFixture) handler() http.Handler { return NewHandler(NewService(fx.app)) }

func do(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx))
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: Cache-Control %q", method, path, rec.Header().Get("Cache-Control"))
	}
	return rec
}

// strict decodes a response body into v with DisallowUnknownFields (the P-12 wire contract).
func strict(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("body does not decode strictly: %v: %s", err, rec.Body.String())
	}
}

// wantError asserts status and ErrorV1 code.
func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var e struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	strict(t, rec, &e)
	if e.Code != code || e.Message == "" || e.RequestID == "" {
		t.Fatalf("ErrorV1 = %+v, want code %s", e, code)
	}
}

func body(subjectKind, subject, role, group string) string {
	raw, _ := json.Marshal(map[string]any{"subject": map[string]string{"kind": subjectKind, "id": subject}, "role": role,
		"scope": map[string]string{"kind": "agent_set", "owner_group_id": group}})
	return string(raw)
}

func (fx *pgFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// writes is the tenant's binding rows, binding audit rows and binding events: a refusal changes none.
func (fx *pgFixture) writes(t *testing.T, tenant string) [3]int {
	t.Helper()
	return [3]int{
		fx.count(t, `SELECT count(*) FROM role_bindings WHERE tenant_id = $1`, tenant),
		fx.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'rbac.role_binding.%'`, tenant),
		fx.count(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type LIKE 'platform.rbac.role-binding.%'`, tenant),
	}
}

// assertNoIdentifiers: the audit payload and event data of key hold no UUID, tenant id or name.
func (fx *pgFixture) assertNoIdentifiers(t *testing.T, tenant, action, eventType, key string, names ...string) {
	t.Helper()
	var auditPayload, bundle, eventData string
	if err := fx.admin.QueryRow(`SELECT a.payload_redacted::text, a.policy_bundle FROM audit_events a
		JOIN outbox_events o ON o.tenant_id = a.tenant_id AND o.xmin = a.xmin
		WHERE a.tenant_id = $1 AND a.action = $2 AND o.idempotency_key = $3`, tenant, action, key).Scan(&auditPayload, &bundle); err != nil {
		t.Fatalf("%s audit row: %v", action, err)
	}
	if bundle != rbac.BundleID() {
		t.Fatalf("%s policy bundle %s, want %s", action, bundle, rbac.BundleID())
	}
	if err := fx.admin.QueryRow(`SELECT payload->'data' FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 AND idempotency_key = $3`,
		tenant, eventType, key).Scan(&eventData); err != nil {
		t.Fatalf("%s event: %v", eventType, err)
	}
	for what, text := range map[string]string{"audit payload": auditPayload, "event data": eventData} {
		if anyUUID.MatchString(text) || strings.Contains(text, tenant) {
			t.Fatalf("%s %s holds an id: %s", action, what, text)
		}
		for _, name := range names {
			if strings.Contains(text, name) {
				t.Fatalf("%s %s holds the name %q: %s", action, what, name, text)
			}
		}
		if !strings.Contains(text, "request_sha256") || !strings.Contains(text, "envelope_sha256") {
			t.Fatalf("%s %s is not bound to its request and envelope: %s", action, what, text)
		}
		// The platform redacts a UUID value to [REDACTED] on its way in, so the key set is pinned too: exactly
		// payload's strings plus envelope_sha256, none of them redacted (an id field would show here).
		var fields map[string]any
		if err := json.Unmarshal([]byte(text), &fields); err != nil {
			t.Fatalf("%s %s is not a JSON object: %v", action, what, err)
		}
		want := []string{"envelope_sha256", "request_sha256", "role", "scope_kind", "state", "subject_kind"}
		var keys []string
		for key, value := range fields {
			keys = append(keys, key)
			if str, ok := value.(string); !ok || str == "" || strings.Contains(str, "[REDACTED]") {
				t.Fatalf("%s %s field %s = %v, want a plain string", action, what, key, value)
			}
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != strings.Join(want, ",") {
			t.Fatalf("%s %s fields = %v, want %v", action, what, keys, want)
		}
	}
}

// TestRoleBindingLifecycle (F24, F31, F33).
func TestRoleBindingLifecycle(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenant := newID(t)
	adminID, otherAdmin := newID(t), newID(t)
	user := fx.scimUser(t, tenant, "sub-life-"+newID(t), true)
	group := fx.scimGroup(t, tenant, true, newID(t))
	group2 := fx.scimGroup(t, tenant, true, newID(t))
	var names []string
	rows, err := fx.admin.Query(`SELECT user_name, display_name FROM principals WHERE tenant_id = $1`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var u, d string
		if err := rows.Scan(&u, &d); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{u, d} {
			if n != "" {
				names = append(names, n)
			}
		}
	}
	rows.Close()
	createBody := body(SubjectPrincipal, user, "agent-owner", group)

	rec := do(t, h, apiCtx(t, tenant, adminID, "admin", "life-create"), http.MethodPost, "/v1/rbac/role-bindings", createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var created RoleBinding
	strict(t, rec, &created)
	if created.State != StateActive || created.Subject != (SubjectRef{Kind: SubjectPrincipal, ID: user}) || created.Role != "agent-owner" ||
		created.Scope != (ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: group}) || created.CreatedBy != adminID || created.RevokedAt != nil ||
		created.RevokedBy != nil || strings.Contains(rec.Body.String(), "revoked_") {
		t.Fatalf("created = %+v (%s)", created, rec.Body.String())
	}
	if got := fx.writes(t, tenant); got != [3]int{1, 1, 1} {
		t.Fatalf("after create: rows, audits, events = %v", got)
	}
	fx.assertNoIdentifiers(t, tenant, actionCreate, eventCreated, "life-create", names...)

	// Replay returns the same binding; another body under the key is 409; another admin's reuse is 409.
	rec = do(t, h, apiCtx(t, tenant, adminID, "admin", "life-create"), http.MethodPost, "/v1/rbac/role-bindings", createBody)
	var replayed RoleBinding
	strict(t, rec, &replayed)
	if rec.Code != http.StatusCreated || replayed.ID != created.ID {
		t.Fatalf("replay = %d %+v", rec.Code, replayed)
	}
	wantError(t, do(t, h, apiCtx(t, tenant, adminID, "admin", "life-create"), http.MethodPost, "/v1/rbac/role-bindings",
		body(SubjectPrincipal, user, "agent-owner", group2)), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	wantError(t, do(t, h, apiCtx(t, tenant, otherAdmin, "admin", "life-create"), http.MethodPost, "/v1/rbac/role-bindings", createBody),
		http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if got := fx.writes(t, tenant); got != [3]int{1, 1, 1} {
		t.Fatalf("after the refused reuses: rows, audits, events = %v", got)
	}

	// List and get.
	rec = do(t, h, apiCtx(t, tenant, adminID, "auditor", ""), http.MethodGet, "/v1/rbac/role-bindings", "")
	var page ListPage
	strict(t, rec, &page)
	if rec.Code != http.StatusOK || len(page.Items) != 1 || page.Items[0].ID != created.ID || page.NextCursor != nil {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, apiCtx(t, tenant, adminID, "admin", ""), http.MethodGet, "/v1/rbac/role-bindings/"+created.ID, "")
	var got RoleBinding
	strict(t, rec, &got)
	if rec.Code != http.StatusOK || got.ID != created.ID || got.State != StateActive {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}

	// Revoke: 204 with its audit row and event; a replay is 204; a second revoke under a new key is 404.
	if rec = do(t, h, apiCtx(t, tenant, adminID, "admin", "life-revoke"), http.MethodDelete, "/v1/rbac/role-bindings/"+created.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body.String())
	}
	if got := fx.writes(t, tenant); got != [3]int{1, 2, 2} {
		t.Fatalf("after revoke: rows, audits, events = %v", got)
	}
	fx.assertNoIdentifiers(t, tenant, actionRevoke, eventRevoked, "life-revoke", names...)
	if rec = do(t, h, apiCtx(t, tenant, adminID, "admin", "life-revoke"), http.MethodDelete, "/v1/rbac/role-bindings/"+created.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke replay = %d %s", rec.Code, rec.Body.String())
	}
	wantError(t, do(t, h, apiCtx(t, tenant, adminID, "admin", "life-revoke-2"), http.MethodDelete, "/v1/rbac/role-bindings/"+created.ID, ""),
		http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	if got := fx.writes(t, tenant); got != [3]int{1, 2, 2} {
		t.Fatalf("after the second revoke: rows, audits, events = %v", got)
	}
	rec = do(t, h, apiCtx(t, tenant, adminID, "admin", ""), http.MethodGet, "/v1/rbac/role-bindings/"+created.ID, "")
	got = RoleBinding{}
	strict(t, rec, &got)
	if got.State != StateRevoked || got.RevokedBy == nil || *got.RevokedBy != adminID || got.RevokedAt == nil {
		t.Fatalf("get after revoke = %s", rec.Body.String())
	}
	rec = do(t, h, apiCtx(t, tenant, adminID, "admin", ""), http.MethodGet, "/v1/rbac/role-bindings", "")
	page = ListPage{}
	strict(t, rec, &page)
	if len(page.Items) != 0 {
		t.Fatalf("list after revoke = %s", rec.Body.String())
	}
	// A replay of the create key returns the binding in its current state.
	rec = do(t, h, apiCtx(t, tenant, adminID, "admin", "life-create"), http.MethodPost, "/v1/rbac/role-bindings", createBody)
	replayed = RoleBinding{}
	strict(t, rec, &replayed)
	if rec.Code != http.StatusCreated || replayed.ID != created.ID || replayed.State != StateRevoked {
		t.Fatalf("create replay after revoke = %d %s", rec.Code, rec.Body.String())
	}
}

// TestRoleBindingRefusals (F23): an unknown, wrong-kind, inactive or foreign subject or owner group, or a role
// that may not be bound, is 400 with nothing stored or audited.
func TestRoleBindingRefusals(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenant, other := newID(t), newID(t)
	admin := newID(t)
	user := fx.scimUser(t, tenant, "sub-ref-"+newID(t), true)
	inactiveUser := fx.scimUser(t, tenant, "sub-ref-in-"+newID(t), false)
	group := fx.scimGroup(t, tenant, true)
	inactiveGroup := fx.scimGroup(t, tenant, false)
	foreignUser := fx.scimUser(t, other, "sub-ref-f-"+newID(t), true)
	foreignGroup := fx.scimGroup(t, other, true)
	before := fx.writes(t, tenant)
	for name, b := range map[string]string{
		"unknown subject":             body(SubjectPrincipal, newID(t), "agent-owner", group),
		"principal subject a group":   body(SubjectPrincipal, group, "agent-owner", group),
		"group subject a user":        body(SubjectGroup, user, "agent-owner", group),
		"inactive subject user":       body(SubjectPrincipal, inactiveUser, "agent-owner", group),
		"inactive subject group":      body(SubjectGroup, inactiveGroup, "agent-owner", group),
		"unknown owner group":         body(SubjectPrincipal, user, "agent-owner", newID(t)),
		"inactive owner group":        body(SubjectPrincipal, user, "agent-owner", inactiveGroup),
		"user as owner group":         body(SubjectPrincipal, user, "agent-owner", user),
		"another tenant's user":       body(SubjectPrincipal, foreignUser, "agent-owner", group),
		"another tenant's owner":      body(SubjectPrincipal, user, "agent-owner", foreignGroup),
		"non-bindable role operator":  body(SubjectPrincipal, user, "operator", group),
		"non-bindable role admin":     body(SubjectPrincipal, user, "admin", group),
		"non-bindable role auditor":   body(SubjectPrincipal, user, "auditor", group),
		"scope kind tool_set":         strings.Replace(body(SubjectPrincipal, user, "agent-owner", group), "agent_set", "tool_set", 1),
		"subject kind user (unknown)": strings.Replace(body(SubjectPrincipal, user, "agent-owner", group), `"principal"`, `"user"`, 1),
	} {
		wantError(t, do(t, h, apiCtx(t, tenant, admin, "admin", "ref-"+strings.ReplaceAll(name, " ", "-")), http.MethodPost, "/v1/rbac/role-bindings", b),
			http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	if got := fx.writes(t, tenant); got != before {
		t.Fatalf("refusals wrote: %v -> %v", before, got)
	}
}

// TestRoleBindingDuplicate: a second live binding of the same subject, role and group is 409; after a revoke it
// may be created again.
func TestRoleBindingDuplicate(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenant, admin := newID(t), newID(t)
	b := body(SubjectPrincipal, fx.scimUser(t, tenant, "sub-dup-"+newID(t), true), "agent-owner", fx.scimGroup(t, tenant, true))
	rec := do(t, h, apiCtx(t, tenant, admin, "admin", "dup-1"), http.MethodPost, "/v1/rbac/role-bindings", b)
	var first RoleBinding
	strict(t, rec, &first)
	wantError(t, do(t, h, apiCtx(t, tenant, admin, "admin", "dup-2"), http.MethodPost, "/v1/rbac/role-bindings", b), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if rec = do(t, h, apiCtx(t, tenant, admin, "admin", "dup-3"), http.MethodDelete, "/v1/rbac/role-bindings/"+first.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, apiCtx(t, tenant, admin, "admin", "dup-4"), http.MethodPost, "/v1/rbac/role-bindings", b)
	var second RoleBinding
	strict(t, rec, &second)
	if rec.Code != http.StatusCreated || second.ID == first.ID {
		t.Fatalf("bind again after revoke = %d %s", rec.Code, rec.Body.String())
	}
}

// TestRoleBindingIsolation: tenant B lists, gets and revokes none of tenant A's bindings.
func TestRoleBindingIsolation(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenantA, tenantB, admin := newID(t), newID(t), newID(t)
	rec := do(t, h, apiCtx(t, tenantA, admin, "admin", "iso-1"), http.MethodPost, "/v1/rbac/role-bindings",
		body(SubjectPrincipal, fx.scimUser(t, tenantA, "sub-iso-"+newID(t), true), "agent-owner", fx.scimGroup(t, tenantA, true)))
	var a RoleBinding
	strict(t, rec, &a)
	rec = do(t, h, apiCtx(t, tenantB, admin, "admin", ""), http.MethodGet, "/v1/rbac/role-bindings", "")
	var page ListPage
	strict(t, rec, &page)
	if rec.Code != http.StatusOK || len(page.Items) != 0 {
		t.Fatalf("tenant B list = %s", rec.Body.String())
	}
	wantError(t, do(t, h, apiCtx(t, tenantB, admin, "admin", ""), http.MethodGet, "/v1/rbac/role-bindings/"+a.ID, ""), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	wantError(t, do(t, h, apiCtx(t, tenantB, admin, "admin", "iso-2"), http.MethodDelete, "/v1/rbac/role-bindings/"+a.ID, ""), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	if fx.count(t, `SELECT count(*) FROM role_bindings WHERE id = $1 AND revoked_at IS NULL`, a.ID) != 1 {
		t.Fatal("tenant B revoked tenant A's binding")
	}
}

// TestRoleBindingForbidden (F21): agent-owner POST, DELETE and GET, operator POST and auditor POST are 403
// ERROR_CODE_V1_PERMISSION_DENIED, with nothing stored and nothing audited.
func TestRoleBindingForbidden(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenant, admin := newID(t), newID(t)
	user, group := fx.scimUser(t, tenant, "sub-fb-"+newID(t), true), fx.scimGroup(t, tenant, true)
	rec := do(t, h, apiCtx(t, tenant, admin, "admin", "fb-0"), http.MethodPost, "/v1/rbac/role-bindings", body(SubjectPrincipal, user, "agent-owner", group))
	var b RoleBinding
	strict(t, rec, &b)
	before := fx.writes(t, tenant)
	other := body(SubjectGroup, fx.scimGroup(t, tenant, true, user), "agent-owner", group)
	for _, c := range []struct{ role, method, path, body string }{
		{"agent-owner", http.MethodPost, "/v1/rbac/role-bindings", other},
		{"agent-owner", http.MethodDelete, "/v1/rbac/role-bindings/" + b.ID, ""},
		{"agent-owner", http.MethodGet, "/v1/rbac/role-bindings", ""},
		{"agent-owner", http.MethodGet, "/v1/rbac/role-bindings/" + b.ID, ""},
		{"operator", http.MethodPost, "/v1/rbac/role-bindings", other},
		{"auditor", http.MethodPost, "/v1/rbac/role-bindings", other},
	} {
		wantError(t, do(t, h, apiCtx(t, tenant, newID(t), c.role, "fb-"+c.role+"-"+c.method), c.method, c.path, c.body), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	if got := fx.writes(t, tenant); got != before {
		t.Fatalf("refusals wrote: %v -> %v", before, got)
	}
	if fx.count(t, `SELECT count(*) FROM role_bindings WHERE id = $1 AND revoked_at IS NULL`, b.ID) != 1 {
		t.Fatal("a refused revoke revoked")
	}
}

// TestRoleBindingHTTPLimits (F32): each refusal asserts its status and ErrorV1 code, with nothing stored or audited.
func TestRoleBindingHTTPLimits(t *testing.T) {
	fx := mustFixture(t)
	h := fx.handler()
	tenant, admin := newID(t), newID(t)
	user, group := fx.scimUser(t, tenant, "sub-lim-"+newID(t), true), fx.scimGroup(t, tenant, true)
	valid := body(SubjectPrincipal, user, "agent-owner", group)
	ctx := func(key string) context.Context { return apiCtx(t, tenant, admin, "admin", key) }
	before := fx.writes(t, tenant)
	for _, q := range []string{"limit=0", "limit=201", "limit=abc", "limit=010", "cursor=x", "foo=1", "limit=1&limit=2"} {
		wantError(t, do(t, h, ctx(""), http.MethodGet, "/v1/rbac/role-bindings?"+q, ""), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	padded := func(n int) string { return valid + strings.Repeat(" ", n-len(valid)) }
	wantError(t, do(t, h, ctx("lim-big"), http.MethodPost, "/v1/rbac/role-bindings", padded(64<<10+1)), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	unknown := strings.Replace(valid, `"role"`, `"extra":1,"role"`, 1)
	wantError(t, do(t, h, ctx("lim-unknown"), http.MethodPost, "/v1/rbac/role-bindings", unknown), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantError(t, do(t, h, ctx("lim-trailing"), http.MethodPost, "/v1/rbac/role-bindings", valid+"{}"), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantError(t, do(t, h, ctx("lim-query"), http.MethodPost, "/v1/rbac/role-bindings?x=1", valid), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantError(t, do(t, h, ctx(""), http.MethodPost, "/v1/rbac/role-bindings", valid), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	for _, id := range []string{"not-a-uuid", strings.ToUpper(newID(t)), newID(t) + "0"} {
		wantError(t, do(t, h, ctx(""), http.MethodGet, "/v1/rbac/role-bindings/"+id, ""), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
		wantError(t, do(t, h, ctx("lim-del-"+id[:4]), http.MethodDelete, "/v1/rbac/role-bindings/"+id, ""), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	}
	if got := fx.writes(t, tenant); got != before {
		t.Fatalf("refusals wrote: %v -> %v", before, got)
	}
	// The cap, not the content, refused the first: the same body padded to exactly 64 KiB is created.
	rec := do(t, h, ctx("lim-exact"), http.MethodPost, "/v1/rbac/role-bindings", padded(64<<10))
	var b RoleBinding
	strict(t, rec, &b)
	if rec.Code != http.StatusCreated {
		t.Fatalf("64 KiB body = %d %s", rec.Code, rec.Body.String())
	}
	wantError(t, do(t, h, ctx(""), http.MethodDelete, "/v1/rbac/role-bindings/"+b.ID, ""), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if fx.count(t, `SELECT count(*) FROM role_bindings WHERE id = $1 AND revoked_at IS NULL`, b.ID) != 1 {
		t.Fatal("a revoke without a key revoked")
	}
}
