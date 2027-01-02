package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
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
	session.Subject, session.UserName = "idp-subject-0144", "person@example.test"
	auth := authenticator{sessions: sessionAuth{store: newMemSessions(session), roles: fixedRoles{doc: testRoles}}}
	r := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	v, err := auth.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	if v.Subject != "idp-subject-0144" || v.UserName != "person@example.test" || v.PrincipalID != principalA || v.Role != "operator" {
		t.Fatalf("verified = %+v, want the session's subject and login name", v)
	}
	mock := authenticator{sessions: sessionAuth{store: newMemSessions(), roles: fixedRoles{doc: testRoles}}, local: true}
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
		// Console P0-1: both expiries are reported (TestConfiguredSessionTTLReachesRequestPath pins their values).
		for _, key := range []string{"idle_expires_at", "absolute_expires_at"} {
			if _, err := time.Parse(time.RFC3339, fmt.Sprint(body[key])); err != nil {
				t.Fatalf("/auth/session %s = %v, want RFC 3339", key, body[key])
			}
			delete(body, key)
		}
		return body
	}
	// the operator's rbac.matrix.v2 actions plus kill.manage (the kill handler's kill.engage rule), sorted.
	want := map[string]any{"tenant_id": tenantA, "principal_id": principalA, "role": "operator", "display_name": "Sam Okafor",
		"capabilities": []any{"a2a.grant", "agent.manage", "approval.decide", "approval.deny", "delegation.grant", "delegation.revoke",
			"directory.read", "kill.engage", "kill.manage", "kill.recover.make", "marketplace.approve", "mcp.register", "policy.draft",
			"policy.propose", "riskcontext.approve", "riskcontext.reject", "tool.classify", "tool.register"}, "bootstrap_admin": false,
		"groups": []any{"ops"}}
	if got := get(sessionA); !reflect.DeepEqual(got, want) {
		t.Fatalf("/auth/session = %v, want %v", got, want)
	}
	want = map[string]any{"tenant_id": tenantA, "principal_id": principalA, "role": "", "display_name": "", "capabilities": []any{}, "bootstrap_admin": false,
		"groups": []any{"nobody"}}
	if got := get("unmapped"); !reflect.DeepEqual(got, want) {
		t.Fatalf("/auth/session unmapped = %v, want %v", got, want)
	}
}

// TestLoadConfigSessionTTLDefaults (console P0-1): unset or empty, the session lifetime is 30m idle and 12h absolute.
func TestLoadConfigSessionTTLDefaults(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"unset": {},
		"empty": {"CONTROL_API_SESSION_IDLE_TTL": "", "CONTROL_API_SESSION_ABSOLUTE_TTL": ""},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := loadConfig(envMap(env))
			if err != nil {
				t.Fatal(err)
			}
			if c.sessionIdleTTL != 30*time.Minute || c.sessionAbsoluteTTL != 12*time.Hour {
				t.Fatalf("session TTLs = %v / %v, want 30m / 12h", c.sessionIdleTTL, c.sessionAbsoluteTTL)
			}
		})
	}
}

// TestLoadConfigSessionTTLAcceptsBounds (console P0-1): 1m <= idle <= absolute <= 24h holds at its edges, and a
// variable left unset keeps its default.
func TestLoadConfigSessionTTLAcceptsBounds(t *testing.T) {
	for _, tc := range []struct {
		name, idle, absolute string
		wantIdle, wantAbs    time.Duration
	}{
		{"idle_1m_absolute_24h", "1m", "24h", time.Minute, 24 * time.Hour},
		{"idle_equals_absolute", "2h", "2h", 2 * time.Hour, 2 * time.Hour},
		{"idle_only", "45m", "", 45 * time.Minute, 12 * time.Hour},
		{"absolute_only", "", "1h", 30 * time.Minute, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := loadConfig(envMap(map[string]string{"CONTROL_API_SESSION_IDLE_TTL": tc.idle, "CONTROL_API_SESSION_ABSOLUTE_TTL": tc.absolute}))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.sessionIdleTTL != tc.wantIdle || c.sessionAbsoluteTTL != tc.wantAbs {
				t.Fatalf("session TTLs = %v / %v, want %v / %v", c.sessionIdleTTL, c.sessionAbsoluteTTL, tc.wantIdle, tc.wantAbs)
			}
		})
	}
}

// TestLoadConfigSessionTTLRefusesBadValues (console P0-1): a value that is not a duration, outside [1m, 24h], or an
// idle timeout longer than the absolute lifetime refuses boot with an error naming the variable.
func TestLoadConfigSessionTTLRefusesBadValues(t *testing.T) {
	const idleVar, absVar = "CONTROL_API_SESSION_IDLE_TTL", "CONTROL_API_SESSION_ABSOLUTE_TTL"
	for _, tc := range []struct{ name, idle, absolute, names string }{
		{"idle_zero", "0s", "", idleVar},
		{"idle_negative", "-1m", "", idleVar},
		{"idle_not_a_duration", "abc", "", idleVar},
		{"idle_under_a_minute", "59s", "", idleVar},
		{"idle_over_24h", "25h", "24h", idleVar},
		{"absolute_zero", "", "0s", absVar},
		{"absolute_not_a_duration", "", "12 hours", absVar},
		{"absolute_over_24h", "", "25h", absVar},
		{"idle_over_absolute", "13h", "", idleVar},
		{"absolute_under_idle", "", "20m", absVar},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(envMap(map[string]string{idleVar: tc.idle, absVar: tc.absolute}))
			if err == nil {
				t.Fatalf("idle=%q absolute=%q accepted", tc.idle, tc.absolute)
			}
			if !strings.Contains(err.Error(), tc.names) {
				t.Fatalf("error %q does not name %s", err, tc.names)
			}
		})
	}
}

// passiveSession is a live tenantA session created at t0 with 10 minutes of idle time left.
func passiveSession(t0 time.Time) identity.Session {
	s := liveSession(sessionA, tenantA, principalA, csrfA, "ops")
	s.CreatedAt, s.AbsoluteExpiry, s.IdleExpiry = t0, t0.Add(12*time.Hour), t0.Add(10*time.Minute)
	return s
}

func cookieRequest(method string, passive bool) *http.Request {
	r := httptest.NewRequest(method, "/v1/tools", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if passive {
		r.Header.Set(identity.PassiveHeader, "1")
	}
	return r
}

// TestSessionAuthPassiveGetDoesNotExtendIdle (console P0-1): a GET or HEAD with X-AG-Passive: 1 authenticates but
// leaves the stored idle expiry as it was; the same read without the header slides it.
func TestSessionAuthPassiveGetDoesNotExtendIdle(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			store := newMemSessions(passiveSession(t0))
			auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(time.Minute) }}
			got, err := auth.resolve(context.Background(), cookieRequest(method, true))
			if err != nil || got.ID != sessionA {
				t.Fatal("a passive read refused a live session")
			}
			stored, _ := store.GetSession(context.Background(), sessionA)
			if !stored.IdleExpiry.Equal(t0.Add(10*time.Minute)) || !got.IdleExpiry.Equal(t0.Add(10*time.Minute)) {
				t.Fatalf("passive %s extended idle: stored %v, returned %v", method, stored.IdleExpiry, got.IdleExpiry)
			}
			if _, err := auth.resolve(context.Background(), cookieRequest(method, false)); err != nil {
				t.Fatal("an active read refused a live session")
			}
			stored, _ = store.GetSession(context.Background(), sessionA)
			if !stored.IdleExpiry.Equal(t0.Add(31 * time.Minute)) {
				t.Fatalf("active %s did not slide idle: %v", method, stored.IdleExpiry)
			}
		})
	}
}

// TestSessionAuthPassiveGetStillRefusesExpired (console P0-1): a passive read of an expired session is refused
// and the session deleted, and a session of the wrong shape (tenant not a UUIDv7, no CSRF token) is refused, exactly
// as for any other request: the passive short-circuit comes after every check.
func TestSessionAuthPassiveGetStillRefusesExpired(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		at   time.Duration
	}{{"idle_expired", 11 * time.Minute}, {"absolute_expired", 13 * time.Hour}} {
		t.Run(tc.name, func(t *testing.T) {
			session := passiveSession(t0)
			if tc.name == "absolute_expired" {
				session.IdleExpiry = t0.Add(14 * time.Hour)
			}
			store := newMemSessions(session)
			auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(tc.at) }}
			if _, err := auth.resolve(context.Background(), cookieRequest(http.MethodGet, true)); err == nil {
				t.Fatal("a passive read authenticated an expired session")
			}
			if _, err := store.GetSession(context.Background(), sessionA); err == nil {
				t.Fatal("the expired session was not deleted")
			}
		})
	}
	t.Run("id_mismatch", func(t *testing.T) {
		session := passiveSession(t0)
		session.ID = "another-session-id"
		store := newMemSessions()
		store.sessions[sessionA] = session
		auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(time.Minute) }}
		if _, err := auth.resolve(context.Background(), cookieRequest(http.MethodGet, true)); err == nil {
			t.Fatal("passive read skipped the session-id match")
		}
	})
	for _, tc := range []struct {
		name  string
		shape func(*identity.Session)
	}{
		{"bad_tenant_shape", func(s *identity.Session) { s.TenantID = "not-a-uuid" }},
		{"empty_csrf", func(s *identity.Session) { s.CSRF = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := passiveSession(t0)
			tc.shape(&session)
			auth := sessionAuth{store: newMemSessions(session), roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(time.Minute) }}
			if _, err := auth.resolve(context.Background(), cookieRequest(http.MethodGet, true)); err == nil {
				t.Fatal("a passive read authenticated a session of the wrong shape")
			}
		})
	}
}

// TestSessionAuthPassiveHeaderIgnoredOnWrite (console P0-1, Review Focus 4): on a POST, PUT, PATCH or DELETE the
// header is ignored (the write slides the idle expiry), and it never lets a write past the CSRF check.
func TestSessionAuthPassiveHeaderIgnoredOnWrite(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			store := newMemSessions(passiveSession(t0))
			auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(time.Minute) }}
			if _, err := auth.resolve(context.Background(), cookieRequest(method, true)); err != nil {
				t.Fatal("a write refused a live session")
			}
			stored, _ := store.GetSession(context.Background(), sessionA)
			if !stored.IdleExpiry.Equal(t0.Add(31 * time.Minute)) {
				t.Fatalf("passive header on %s kept idle at %v", method, stored.IdleExpiry)
			}
		})
	}
	t.Run("csrf", func(t *testing.T) {
		comp, _, ents := testComposition(t, nil)
		ents.set(tenantA, "agp.tools", "enabled")
		for _, csrf := range []string{"", "wrong-token"} {
			r := sessionRequest(http.MethodPost, "/v1/tools", "", csrf)
			r.Header.Set(identity.PassiveHeader, "1")
			w := do(comp.handler, r)
			if w.Code != http.StatusForbidden || errorBody(t, w)["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" {
				t.Fatalf("passive POST csrf=%q = %d %s, want 403 without CSRF", csrf, w.Code, w.Body.String())
			}
		}
		// Control: the same passive POST with the session's token passes the CSRF check.
		r := sessionRequest(http.MethodPost, "/v1/tools", "", csrfA)
		r.Header.Set(identity.PassiveHeader, "1")
		if w := do(comp.handler, r); w.Code == http.StatusForbidden {
			t.Fatalf("CSRF control refused: passive POST with the token = %d %s", w.Code, w.Body.String())
		}
	})
}

// TestConfiguredSessionTTLReachesRequestPath (console P0-1): the configured lifetime reaches every session reader:
// the human chain, ext_proc and the /auth handler.
func TestConfiguredSessionTTLReachesRequestPath(t *testing.T) {
	store := newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"))
	comp, d, _ := testComposition(t, func(d *deps) {
		d.sessions = store
		d.cfg.sessionIdleTTL, d.cfg.sessionAbsoluteTTL = 5*time.Minute, 2*time.Hour
	})
	slid := func(t *testing.T, where string, run func()) {
		t.Helper()
		before := time.Now().UTC()
		run()
		after := time.Now().UTC()
		s, err := store.GetSession(context.Background(), sessionA)
		if err != nil {
			t.Fatal(err)
		}
		if s.IdleExpiry.Before(before.Add(5*time.Minute)) || s.IdleExpiry.After(after.Add(5*time.Minute)) {
			t.Fatalf("%s: idle expiry %v, want now+5m (%v..%v)", where, s.IdleExpiry, before.Add(5*time.Minute), after.Add(5*time.Minute))
		}
	}
	t.Run("request_path", func(t *testing.T) {
		slid(t, "request path", func() { do(comp.handler, sessionRequest(http.MethodGet, "/v1/tools", "", "")) })
	})
	t.Run("ext_proc", func(t *testing.T) {
		slid(t, "ext_proc", func() { _, _ = d.extprocAuthenticator()(cookieRequest(http.MethodGet, false)) })
	})
	t.Run("identity_config", func(t *testing.T) {
		if cfg := d.identityConfig(); cfg.IdleTTL != 5*time.Minute || cfg.AbsoluteTTL != 2*time.Hour {
			t.Fatalf("identity config TTLs = %v / %v, want 5m / 2h", cfg.IdleTTL, cfg.AbsoluteTTL)
		}
	})
	t.Run("auth_session", func(t *testing.T) {
		before := time.Now().UTC().Truncate(time.Second)
		r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
		w := do(comp.handler, r)
		after := time.Now().UTC()
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
			t.Fatalf("/auth/session = %d %s", w.Code, w.Body.String())
		}
		idle, err := time.Parse(time.RFC3339, fmt.Sprint(body["idle_expires_at"]))
		if err != nil || idle.Before(before.Add(5*time.Minute)) || idle.After(after.Add(5*time.Minute)) {
			t.Fatalf("auth session: idle_expires_at %v, want now+5m", body["idle_expires_at"])
		}
	})
}

// TestSessionAuthPassiveReadStillGated (console P0-1): a passive read passes the SCIM login gate like any
// request: a deprovisioned principal's passive read is refused and its session deleted, and a gate that cannot
// decide is errGateUnavailable.
func TestSessionAuthPassiveReadStillGated(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		gate *fakeGate
		want error
	}{
		{"deprovisioned", &fakeGate{refuse: true, match: "subject"}, errGateRefused},
		{"gate_unavailable", &fakeGate{err: errors.New("principal store down")}, errGateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSessions(passiveSession(t0))
			auth := authenticator{sessions: sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute,
				now: func() time.Time { return t0.Add(time.Minute) }}, gate: tc.gate}
			if _, err := auth.authenticate(cookieRequest(http.MethodGet, true)); !errors.Is(err, tc.want) {
				t.Fatalf("passive read passed the login gate: err = %v, want %v", err, tc.want)
			}
			_, err := store.GetSession(context.Background(), sessionA)
			if deleted := err != nil; deleted != (tc.want == errGateRefused) {
				t.Fatalf("session deleted = %v after %s", deleted, tc.name)
			}
		})
	}
}

// outageSessions is a session store that cannot answer: GetSession (or, with putOnly, only PutSession) returns
// identity.ErrUnavailable; it counts DeleteSession calls.
type outageSessions struct {
	*memSessions
	putOnly bool
	deletes int
}

func (o *outageSessions) GetSession(ctx context.Context, id string) (identity.Session, error) {
	if !o.putOnly {
		return identity.Session{}, identity.ErrUnavailable
	}
	return o.memSessions.GetSession(ctx, id)
}

func (o *outageSessions) PutSession(context.Context, identity.Session, time.Duration) error {
	return identity.ErrUnavailable
}

func (o *outageSessions) RefreshSession(context.Context, identity.Session, time.Duration) error {
	return identity.ErrUnavailable
}

func (o *outageSessions) DeleteSession(ctx context.Context, id string) error {
	o.deletes++
	return o.memSessions.DeleteSession(ctx, id)
}

// TestSessionAuthStoreUnavailableIs503 (console P0-1): when the session store cannot answer, every method is
// 503 ERROR_CODE_V1_UNAVAILABLE on the request path, the session is not deleted and no cookie is cleared.
func TestSessionAuthStoreUnavailableIs503(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  string
		passive bool
		putOnly bool
	}{
		{"get_outage_passive_GET", http.MethodGet, true, false},
		{"get_outage_GET", http.MethodGet, false, false},
		{"get_outage_POST", http.MethodPost, false, false},
		{"put_outage_GET", http.MethodGet, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &outageSessions{memSessions: newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops")), putOnly: tc.putOnly}
			comp, _, _ := testComposition(t, func(d *deps) { d.sessions = store })
			r := sessionRequest(tc.method, "/v1/tools", "", "")
			if tc.passive {
				r.Header.Set(identity.PassiveHeader, "1")
			}
			w := do(comp.handler, r)
			if w.Code != http.StatusServiceUnavailable || errorBody(t, w)["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
				t.Fatalf("%s = %d %s, want 503 on store outage", tc.name, w.Code, w.Body.String())
			}
			if store.deletes != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("store outage deleted the session (%d) or set cookies %v", store.deletes, w.Header().Values("Set-Cookie"))
			}
		})
	}
}

// roleProbe reads, for one session cookie, the role /auth/session reports and the status of a gated route:
// POST /v1/tools (tool.register: admin, operator and agent-owner; never auditor) with agp.tools enabled and an
// empty body, so 400 once authorized, 403 for a role without tool.register, 401 without a role, 503 when the
// mapping cannot be read.
func roleProbe(t *testing.T, comp *composition, cookie string) (role string, sessionStatus, routeStatus int) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	w := do(comp.handler, r)
	if w.Code == http.StatusOK {
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		role, _ = body["role"].(string)
	}
	g := httptest.NewRequest(http.MethodPost, "/v1/tools", strings.NewReader(`{}`))
	g.Header.Set("Content-Type", "application/json")
	g.Header.Set(csrfHeader, csrfA)
	g.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	return role, w.Code, do(comp.handler, g).Code
}

// TestSessionRoleComesFromStoredMapping (P0-4, P0-5): every session path resolves the role from the
// tenant's stored mapping, never from the file: no row is no role; a write through this replica's cache is seen at
// once; a write by another replica is seen after 5 s and not before, on /auth/session and on the authorization of
// POST /v1/tools (operator 400, auditor 403); the same group resolves by each tenant's own mapping.
func TestSessionRoleComesFromStoredMapping(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	mem := rolemap.NewMemoryStore("")
	cache := rolemap.NewCache(mem, "", rolemap.CacheTTL, func() time.Time { return now })
	comp, _, ents := testComposition(t, func(d *deps) {
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"),
			liveSession("session-b", tenantB, principalA, csrfA, "ops"))
		d.roles, d.roleMaps = nil, cache
	})
	ents.set(tenantA, "agp.tools", "enabled")
	ents.set(tenantB, "agp.tools", "enabled")
	check := func(step, cookie, wantRole string, wantRoute int) {
		t.Helper()
		role, sessionStatus, routeStatus := roleProbe(t, comp, cookie)
		if sessionStatus != http.StatusOK || role != wantRole || routeStatus != wantRoute {
			t.Fatalf("%s: /auth/session %d role %q, POST /v1/tools %d; want role %q, POST /v1/tools %d", step, sessionStatus, role, routeStatus, wantRole, wantRoute)
		}
	}
	check("no row", sessionA, "", http.StatusUnauthorized)
	ctx := context.Background()
	if ok, err := cache.SeedIfEmpty(ctx, tenantA, rolemap.Document{Groups: map[string]string{"ops": "operator", "admins": "admin"}}); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	check("seeded through this replica", sessionA, "operator", http.StatusBadRequest)
	check("tenant B without a row", "session-b", "", http.StatusUnauthorized)
	if ok, err := cache.SeedIfEmpty(ctx, tenantB, rolemap.Document{Groups: map[string]string{"ops": "auditor", "admins": "admin"}}); !ok || err != nil {
		t.Fatalf("seed B: %v %v", ok, err)
	}
	check("tenant B's ops by B's mapping", "session-b", "auditor", http.StatusForbidden)
	check("tenant A's ops still by A's mapping", sessionA, "operator", http.StatusBadRequest)
	actor := principalA
	if _, err := mem.Append(ctx, tenantA, rolemap.Document{Groups: map[string]string{"ops": "auditor", "admins": "admin"}}, rolemap.SourceSetup, nil, &actor, 1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Second)
	check("another replica's write at +4 s", sessionA, "operator", http.StatusBadRequest)
	now = now.Add(time.Second)
	check("another replica's write at +5 s", sessionA, "auditor", http.StatusForbidden)
	if _, err := mem.Append(ctx, tenantA, rolemap.Document{Groups: map[string]string{"admins": "admin"}}, rolemap.SourceSetup, nil, &actor, 2); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	check("ops unmapped", sessionA, "", http.StatusUnauthorized)
	check("tenant B unchanged", "session-b", "auditor", http.StatusForbidden)
}

// TestBootstrapGroupIsAdminOnEveryPath (P0-8): with the production wiring (no override, no stored
// mapping), a member of CONTROL_API_BOOTSTRAP_ADMIN_GROUP is admin on /auth/session, authenticates on the request
// path and is admitted by ext_proc.
func TestBootstrapGroupIsAdminOnEveryPath(t *testing.T) {
	comp, d, ents := testComposition(t, func(d *deps) {
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "platform-bootstrap"))
		d.roles, d.roleMaps = nil, nil
		d.cfg.bootstrapAdminGroup = "platform-bootstrap"
	})
	ents.set(tenantA, "agp.tools", "enabled")
	role, sessionStatus, routeStatus := roleProbe(t, comp, sessionA)
	if sessionStatus != http.StatusOK || role != "admin" || routeStatus != http.StatusBadRequest {
		t.Fatalf("bootstrap admin: /auth/session %d role %q, POST /v1/tools %d", sessionStatus, role, routeStatus)
	}
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if tenant, err := d.extprocAuthenticator()(r); err != nil || tenant != tenantA {
		t.Fatalf("ext_proc: %q %v", tenant, err)
	}
}

// TestSessionRoleStoreDownIs503: when the role mapping cannot be read, a gated route and /auth/session
// answer 503 and keep the session, ext_proc refuses, and each path logs role_mapping.unavailable without ids; a
// bootstrap-group member is still admin (no store read).
func TestSessionRoleStoreDownIs503(t *testing.T) {
	logs := captureDefaultLog(t)
	mem := rolemap.NewMemoryStore("platform-bootstrap")
	mem.Fail = rolemap.ErrUnavailable
	sessions := newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"),
		liveSession("boot", tenantA, principalA, csrfA, "platform-bootstrap"))
	comp, d, ents := testComposition(t, func(d *deps) {
		d.sessions = sessions
		d.roles, d.roleMaps = nil, rolemap.NewCache(mem, "platform-bootstrap", rolemap.CacheTTL, nil)
		d.cfg.bootstrapAdminGroup = "platform-bootstrap"
	})
	ents.set(tenantA, "agp.tools", "enabled")
	r := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if w := do(comp.handler, r); w.Code != http.StatusServiceUnavailable || errorBody(t, w)["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("gated route with the store down = %d %s", w.Code, w.Body.String())
	}
	if _, sessionStatus, _ := roleProbe(t, comp, sessionA); sessionStatus != http.StatusServiceUnavailable {
		t.Fatalf("/auth/session with the store down = %d", sessionStatus)
	}
	for _, path := range []string{`"path":"request"`, `"path":"/auth/session"`} {
		if !strings.Contains(logs.String(), `"msg":"role_mapping.unavailable",`+path) {
			t.Fatalf("no role_mapping.unavailable line for %s in %s", path, logs.String())
		}
	}
	if strings.Contains(logs.String(), tenantA) || strings.Contains(logs.String(), principalA) {
		t.Fatal("the role_mapping.unavailable lines carry ids")
	}
	if _, err := sessions.GetSession(context.Background(), sessionA); err != nil {
		t.Fatalf("the session was dropped on a store outage: %v", err)
	}
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	x := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	x.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if _, err := d.extprocAuthenticator()(x); err == nil {
		t.Fatal("ext_proc admitted a session whose role could not be read")
	}
	if role, sessionStatus, routeStatus := roleProbe(t, comp, "boot"); sessionStatus != http.StatusOK || role != "admin" || routeStatus != http.StatusBadRequest {
		t.Fatalf("bootstrap admin with the store down: /auth/session %d role %q, POST /v1/tools %d", sessionStatus, role, routeStatus)
	}
}
