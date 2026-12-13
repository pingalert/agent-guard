package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// TestAuthenticateSession: only a live P0 session (idle and absolute expiry enforced, groups
// mapped to exactly one role) authenticates; anything else is 401 written by authenticate.
func TestAuthenticateSession(t *testing.T) {
	now := time.Now().UTC()
	expiredAbs := liveSession("abs", tenantA, principalA, csrfA, "ops")
	expiredAbs.AbsoluteExpiry = now.Add(-time.Second)
	expiredIdle := liveSession("idle", tenantA, principalA, csrfA, "ops")
	expiredIdle.IdleExpiry = now.Add(-time.Second)
	unmapped := liveSession("unmapped", tenantA, principalA, csrfA, "nobody")
	conflicting := liveSession("conflict", tenantA, principalA, csrfA, "ops", "admins")
	badTenant := liveSession("badtenant", "not-a-uuid", principalA, csrfA, "ops")
	store := newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"), expiredAbs, expiredIdle, unmapped, conflicting, badTenant)
	comp, _, _ := testComposition(t, func(d *deps) { d.sessions = store })

	get := func(cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		return do(comp.handler, r)
	}
	for _, tc := range []struct{ name, cookie string }{
		{"no cookie", ""}, {"unknown session", "missing"}, {"absolute expiry", "abs"}, {"idle expiry", "idle"},
		{"groups map to no role", "unmapped"}, {"conflicting roles without precedence", "conflict"}, {"non-canonical tenant", "badtenant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := get(tc.cookie)
			if w.Code != http.StatusUnauthorized || errorBody(t, w)["code"] != "ERROR_CODE_V1_UNAUTHENTICATED" {
				t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
	if _, err := store.GetSession(context.Background(), "abs"); err == nil {
		t.Fatal("an expired session must be deleted")
	}
	before, _ := store.GetSession(context.Background(), sessionA)
	// A live session authenticates: the request reaches Pack (agp.tools off -> 404, not 401).
	if w := get(sessionA); w.Code != http.StatusNotFound {
		t.Fatalf("live session = %d %s", w.Code, w.Body.String())
	}
	after, _ := store.GetSession(context.Background(), sessionA)
	if !after.IdleExpiry.After(before.IdleExpiry) && !after.IdleExpiry.Equal(after.AbsoluteExpiry) {
		t.Fatalf("idle expiry did not slide: %v -> %v", before.IdleExpiry, after.IdleExpiry)
	}
	var _ identity.SessionStore = store
}

// TestAuthenticateSessionCarriesSubject: a session's IdP subject reaches verified, for
// binding.Covers' SCIM self; a mock identity carries none.
func TestAuthenticateSessionCarriesSubject(t *testing.T) {
	session := liveSession(sessionA, tenantA, principalA, csrfA, "ops")
	session.Subject = "idp-subject-0144"
	auth := authenticator{sessions: sessionAuth{store: newMemSessions(session), roles: testRoles}}
	r := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	v, err := auth.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	if v.Subject != "idp-subject-0144" || v.PrincipalID != principalA || v.Role != "operator" {
		t.Fatalf("verified = %+v, want the session's subject", v)
	}
	mock := authenticator{sessions: sessionAuth{store: newMemSessions(), roles: testRoles}, local: true}
	m := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
	m.Header.Set(localTenantHeader, tenantA)
	m.Header.Set(localPrincipalHeader, principalA)
	m.Header.Set(localRoleHeader, "operator")
	if mv, err := mock.authenticate(m); err != nil || !mv.Mock || mv.Subject != "" {
		t.Fatalf("mock identity = %+v %v, want no subject", mv, err)
	}
}

// TestMiddlewareOrder: authenticate (401) -> bridge -> Pack (404) -> CSRF (403) -> module.
func TestMiddlewareOrder(t *testing.T) {
	comp, _, ents := testComposition(t, nil)
	post := func(cookie bool, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/tools", nil)
		if cookie {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
		}
		if csrf != "" {
			r.Header.Set(csrfHeader, csrf)
		}
		return do(comp.handler, r)
	}
	// Unauthenticated first, even with the pack off.
	if w := post(false, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d", w.Code)
	}
	// Pack off: a POST without CSRF is 404, indistinguishable from an absent route.
	w := post(true, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("pack-off POST without CSRF = %d", w.Code)
	}
	absent := do(comp.handler, sessionRequest(http.MethodPost, "/v1/no-such-route", "", ""))
	if got, want := errorBody(t, w), errorBody(t, absent); got["code"] != want["code"] || got["message"] != want["message"] {
		t.Fatalf("pack-off %v != absent %v", got, want)
	}
	ents.set(tenantA, "agp.tools", "enabled")
	// Pack on: missing or wrong CSRF is 403 before the module runs.
	for _, csrf := range []string{"", "wrong-token"} {
		if w := post(true, csrf); w.Code != http.StatusForbidden {
			t.Fatalf("pack-on POST csrf=%q = %d", csrf, w.Code)
		}
	}
	// Matching CSRF reaches the module (the tool registry's own DB is the fake: 503 from the module).
	if w := post(true, csrfA); w.Code == http.StatusForbidden || w.Code == http.StatusNotFound || w.Code == http.StatusUnauthorized {
		t.Fatalf("pack-on POST with CSRF stopped in the chain: %d %s", w.Code, w.Body.String())
	}
	// Safe methods need no CSRF.
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/tools", "", "")); w.Code == http.StatusForbidden {
		t.Fatalf("GET required CSRF: %d", w.Code)
	}
}

// TestMockHeadersRefusedOutsideLocal: the local mock identity headers authenticate only in
// CONTROL_API_MODE=local with CONTROL_API_MOCK_AUTH=enabled.
func TestMockHeadersRefusedOutsideLocal(t *testing.T) {
	mock := func(r *http.Request) *http.Request {
		r.Header.Set(localTenantHeader, tenantA)
		r.Header.Set(localPrincipalHeader, principalA)
		r.Header.Set(localRoleHeader, "admin")
		return r
	}
	prod, _, _ := testComposition(t, nil)
	if w := do(prod.handler, mock(httptest.NewRequest(http.MethodGet, "/v1/tools", nil))); w.Code != http.StatusUnauthorized {
		t.Fatalf("production mode honored mock headers: %d", w.Code)
	}
	local, _, _ := testComposition(t, func(d *deps) { d.cfg.local = true })
	if w := do(local.handler, mock(httptest.NewRequest(http.MethodGet, "/v1/tools", nil))); w.Code != http.StatusNotFound {
		t.Fatalf("local mock identity should reach Pack (404 off), got %d", w.Code)
	}
	// Boot refuses CONTROL_API_MOCK_AUTH outside local mode.
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_MOCK_AUTH": "enabled", "CONTROL_API_MODE": "production"})); err == nil {
		t.Fatal("mock auth accepted outside local mode")
	}
}

// envMap serves m. A map that does not name CONTROL_API_VERDICT_SIGNING_KEY_FILE gets the
// package's test verdict key (testVerdictKeyFile) and its keyring (testVerdictKeyringFile), so a
// configuration outside local boots as it did before made the key required there; naming the
// key (even as "") opts out of both.
func envMap(m map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := m[k]; ok || (k != envVerdictKeyFile && k != envVerdictKeyringFile) {
			return v
		}
		if _, named := m[envVerdictKeyFile]; named {
			return ""
		}
		if k == envVerdictKeyringFile {
			return testVerdictKeyringFile
		}
		return testVerdictKeyFile
	}
}

// TestAuthSessionReportsResolvedRole (demo-profile): GET /auth/session reports the session's
// tenant, principal, display name and the role the request path resolves from its groups
// through the same role map; groups that resolve no role report "" (the request path is 401),
// and a session stored without a display name reports "".
func TestAuthSessionReportsResolvedRole(t *testing.T) {
	named := liveSession(sessionA, tenantA, principalA, csrfA, "ops")
	named.DisplayName = "Sam Okafor"
	unmapped := liveSession("unmapped", tenantA, principalA, csrfA, "nobody")
	store := newMemSessions(named, unmapped)
	comp, _, _ := testComposition(t, func(d *deps) { d.sessions = store })
	get := func(cookie string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		w := do(comp.handler, r)
		if w.Code != http.StatusOK {
			t.Fatalf("/auth/session %s = %d %s", cookie, w.Code, w.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	// the operator's rbac.matrix.v2 actions plus kill.manage (the kill handler's kill.engage rule), sorted.
	want := map[string]any{"tenant_id": tenantA, "principal_id": principalA, "role": "operator", "display_name": "Sam Okafor",
		"capabilities": []any{"a2a.grant", "agent.manage", "approval.decide", "approval.deny", "delegation.grant", "delegation.revoke",
			"directory.read", "kill.engage", "kill.manage", "kill.recover.make", "marketplace.approve", "mcp.register", "policy.draft",
			"policy.propose", "riskcontext.approve", "riskcontext.reject", "tool.classify", "tool.register"}}
	if got := get(sessionA); !reflect.DeepEqual(got, want) {
		t.Fatalf("/auth/session = %v, want %v", got, want)
	}
	want = map[string]any{"tenant_id": tenantA, "principal_id": principalA, "role": "", "display_name": "", "capabilities": []any{}}
	if got := get("unmapped"); !reflect.DeepEqual(got, want) {
		t.Fatalf("/auth/session unmapped = %v, want %v", got, want)
	}
}
