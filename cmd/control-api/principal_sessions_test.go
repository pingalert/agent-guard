package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// Console P0-2, P0-3 fixtures: the SCIM user personSCIM of tenantA, external id personSubject, whose login principal
// personLogin has two sessions in tenantA and one in tenantB; foreignSCIM is tenantB's user; groupSCIM a group.
const (
	personSCIM    = "01900000-0000-7000-8000-0000000005c1"
	personLogin   = "01900000-0000-7000-8000-0000000001c1"
	foreignSCIM   = "01900000-0000-7000-8000-0000000005c2"
	groupSCIM     = "01900000-0000-7000-8000-0000000005c3"
	personSubject = "placeholder-subject-person"
	personIssuer  = "https://idp.example"
)

// roleGroups maps one IdP group per matrix role ("g-<role>").
func roleGroups() rolemap.Document {
	doc := rolemap.Document{Groups: map[string]string{}}
	for _, role := range rbac.Roles() {
		doc.Groups["g-"+role] = role
	}
	return doc
}

// adminComposition composes control-api with a session per matrix role ("session-<role>", CSRF "csrf-<role>",
// principalA, tenantA), the person's sessions, the SCIM directory above and an OIDC issuer.
func adminComposition(t *testing.T, mutate func(*deps)) (*composition, *memSessions) {
	t.Helper()
	sessions := newMemSessions()
	for _, role := range rbac.Roles() {
		s := liveSession("session-"+role, tenantA, principalA, "csrf-"+role, "g-"+role)
		sessions.sessions[s.ID] = s
	}
	for _, s := range []identity.Session{
		liveSession("session-person-desk", tenantA, personLogin, "csrf-person", "g-operator"),
		liveSession("session-person-phone", tenantA, personLogin, "csrf-person", "g-operator"),
		liveSession("session-person-elsewhere", tenantB, personLogin, "csrf-person", "g-operator"),
	} {
		sessions.sessions[s.ID] = s
	}
	sessions.opaque = map[string]string{identity.LoginPrincipalKey(personIssuer, personSubject): personLogin}
	directory := scim.NewMemoryStore()
	ctx := context.Background()
	for _, p := range []scim.Principal{
		{ID: personSCIM, TenantID: tenantA, ExternalID: personSubject, Kind: "user", UserName: "person", Active: true},
		{ID: foreignSCIM, TenantID: tenantB, ExternalID: personSubject, Kind: "user", UserName: "person", Active: true},
		{ID: groupSCIM, TenantID: tenantA, ExternalID: "placeholder-group", Kind: "group", DisplayName: "group", Active: true},
	} {
		if err := directory.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	comp, _, _ := testComposition(t, func(d *deps) {
		d.sessions = sessions
		d.roles = fixedRoles{doc: roleGroups()}
		d.cfg.oidcIssuer = personIssuer + "/"
		d.scimStore = directory
		d.login.Logins = recordedLogins{} // nobody signed in since the records began: the session store decides
		if mutate != nil {
			mutate(d)
		}
	})
	return comp, sessions
}

// adminRequest is method path as role's session, with its CSRF token and an Idempotency-Key on a POST.
func adminRequest(role, method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "session-" + role})
	if method != http.MethodGet {
		r.Header.Set(csrfHeader, "csrf-"+role)
		r.Header.Set("Idempotency-Key", "placeholder-key-"+role)
	}
	return r
}

func personStored(m *memSessions, id string) bool {
	_, err := m.GetSession(context.Background(), id)
	return err == nil
}

// TestAdminSessionRoutesRequireSessionManage (console P0-3) through the composed human chain: every matrix role
// without session.manage is 403 on both admin routes and ends nothing; admin and security-lead list the person's two
// tenantA sessions; a revoke without the CSRF token is 403 (the chain's csrfGuard). A security-lead revoke reaches
// the audit chain, which the fake database fails: 503 and, audit first, nothing ended (the {revoked: n} answer is
// identity's TestPrincipalSessionsListAndRevoke).
func TestAdminSessionRoutesRequireSessionManage(t *testing.T) {
	list, revoke := "/v1/principals/"+personSCIM+"/sessions", "/v1/principals/"+personSCIM+"/sessions/revoke"
	comp, sessions := adminComposition(t, nil)
	for _, role := range rbac.Roles() {
		if role == "admin" || role == "security-lead" {
			continue
		}
		for _, r := range []*http.Request{adminRequest(role, http.MethodGet, list, ""), adminRequest(role, http.MethodPost, revoke, `{"reason":"incident"}`)} {
			if w := do(comp.handler, r); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_PERMISSION_DENIED") {
				t.Errorf("role %s %s: %d %s, admitted without session.manage", role, r.Method, w.Code, w.Body)
			}
		}
	}
	if !personStored(sessions, "session-person-desk") {
		t.Fatal("a refused role ended a session")
	}
	noCSRF := adminRequest("admin", http.MethodPost, revoke, `{"reason":"incident"}`)
	noCSRF.Header.Del(csrfHeader)
	if w := do(comp.handler, noCSRF); w.Code != http.StatusForbidden || !personStored(sessions, "session-person-desk") {
		t.Fatalf("admin revoke without CSRF: %d, want 403 and nothing ended", w.Code)
	}
	for _, role := range []string{"security-lead", "admin"} {
		w := do(comp.handler, adminRequest(role, http.MethodGet, list, ""))
		var body struct {
			Items []identity.SessionView `json:"items"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusOK || len(body.Items) != 2 || strings.Contains(w.Body.String(), "session-person") {
			t.Fatalf("%s list: %d %s, want the person's 2 tenantA sessions by ref", role, w.Code, w.Body)
		}
	}
	w := do(comp.handler, adminRequest("security-lead", http.MethodPost, revoke, `{"reason":"incident"}`))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("security-lead revoke over the failing audit chain: %d %s, want 503", w.Code, w.Body)
	}
	if !personStored(sessions, "session-person-desk") || !personStored(sessions, "session-person-phone") {
		t.Fatal("a session ended without its audit row")
	}
}

// TestAdminRevokeUnknownPrincipalIs404 (console P0-2): an unknown id, a malformed one and a SCIM group are 404 on
// both admin routes, and the error never echoes the id.
func TestAdminRevokeUnknownPrincipalIs404(t *testing.T) {
	comp, sessions := adminComposition(t, nil)
	for name, id := range map[string]string{"unknown": "01900000-0000-7000-8000-0000000005ff", "malformed": "person", "group": groupSCIM} {
		for _, r := range []*http.Request{
			adminRequest("admin", http.MethodGet, "/v1/principals/"+id+"/sessions", ""),
			adminRequest("admin", http.MethodPost, "/v1/principals/"+id+"/sessions/revoke", `{"reason":"incident"}`),
		} {
			w := do(comp.handler, r)
			if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), id) {
				t.Errorf("%s %s: %d %s, want 404 (unknown principal)", name, r.Method, w.Code, w.Body)
			}
		}
	}
	if !personStored(sessions, "session-person-desk") {
		t.Fatal("an unknown principal's revoke ended a session")
	}
}

// leakyDirectory answers Get with its one principal whatever tenant is asked (a directory whose tenant binding
// failed): the resolver must still refuse another tenant's principal.
type leakyDirectory struct {
	scim.PrincipalStore
	principal scim.Principal
	err       error
}

func (l leakyDirectory) Get(context.Context, string, string) (scim.Principal, error) {
	return l.principal, l.err
}

// TestAdminRevokeOtherTenantPrincipalIs404 (console P0-2): tenantA's admin gets 404 for tenantB's SCIM user (from the
// tenant-bound directory, and from a directory that returns it anyway) and ends nothing; a directory failure and a
// login-lookup failure are 503; with no OIDC issuer, or a user without an externalId, the sessions cannot be
// resolved (412 ERROR_CODE_V1_FAILED_PRECONDITION on both routes, never an empty answer). (A user who never signed
// in lists none: identity's TestPrincipalSessionsRevokeValidatesInput "no login".)
func TestAdminRevokeOtherTenantPrincipalIs404(t *testing.T) {
	comp, sessions := adminComposition(t, nil)
	for _, r := range []*http.Request{
		adminRequest("admin", http.MethodGet, "/v1/principals/"+foreignSCIM+"/sessions", ""),
		adminRequest("admin", http.MethodPost, "/v1/principals/"+foreignSCIM+"/sessions/revoke", `{"reason":"incident"}`),
	} {
		if w := do(comp.handler, r); w.Code != http.StatusNotFound {
			t.Fatalf("tenantB principal %s: %d, want 404", r.Method, w.Code)
		}
	}
	if !personStored(sessions, "session-person-elsewhere") || !personStored(sessions, "session-person-desk") {
		t.Fatal("another tenant's principal revoke ended a session")
	}
	leaky, _ := adminComposition(t, func(d *deps) {
		d.scimStore = leakyDirectory{principal: scim.Principal{ID: foreignSCIM, TenantID: tenantB, ExternalID: personSubject, Kind: "user", Active: true}}
	})
	if w := do(leaky.handler, adminRequest("admin", http.MethodGet, "/v1/principals/"+foreignSCIM+"/sessions", "")); w.Code != http.StatusNotFound {
		t.Fatalf("another tenant's principal from a leaky directory: %d, want 404", w.Code)
	}
	failing, _ := adminComposition(t, func(d *deps) { d.scimStore = leakyDirectory{err: errors.New("directory down")} })
	if w := do(failing.handler, adminRequest("admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("directory failure: %d, want 503", w.Code)
	}
	lookupDown, _ := adminComposition(t, func(d *deps) { d.sessions.(*memSessions).opaque = nil })
	if w := do(lookupDown.handler, adminRequest("admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("login lookup failure: %d %s, want 503", w.Code, w.Body)
	}
	noIssuer, _ := adminComposition(t, func(d *deps) { d.cfg.oidcIssuer = "" })
	noExternal, _ := adminComposition(t, func(d *deps) {
		d.scimStore = leakyDirectory{principal: scim.Principal{ID: personSCIM, TenantID: tenantA, Kind: "user", Active: true}}
	})
	for name, comp := range map[string]*composition{"no OIDC issuer": noIssuer, "no externalId": noExternal} {
		for _, r := range []*http.Request{
			adminRequest("admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", ""),
			adminRequest("admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", `{"reason":"incident"}`),
		} {
			w := do(comp.handler, r)
			if w.Code != http.StatusPreconditionFailed || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_FAILED_PRECONDITION") {
				t.Errorf("%s %s: %d %s, want 412 (sessions not resolvable)", name, r.Method, w.Code, w.Body)
			}
		}
	}
}

// TestRevokedSessionNotRecreatedByWriteBack (console P0-2): a revoke that deletes the session
// between the request path's GET and its write-back wins: the session stays deleted and the request is refused.
func TestRevokedSessionNotRecreatedByWriteBack(t *testing.T) {
	store := newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"))
	store.afterGet = func(id string) { _ = store.DeleteSession(context.Background(), id) }
	auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute}
	r := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if _, err := auth.resolve(context.Background(), r); !errors.Is(err, errNoIdentity) {
		t.Fatalf("resolve after a revoke: %v, want errNoIdentity", err)
	}
	store.afterGet = nil
	if personStored(store, sessionA) {
		t.Fatal("the request path's write-back recreated a revoked session")
	}
}

// TestRequestPathLastSeen (console P0-2): the request path's resolve sets last_seen_at on an active request and
// leaves it on a passive GET (X-AG-Passive: 1).
func TestRequestPathLastSeen(t *testing.T) {
	t0 := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	for _, passive := range []bool{true, false} {
		s := liveSession(sessionA, tenantA, principalA, csrfA, "ops")
		s.CreatedAt, s.LastSeenAt, s.IdleExpiry, s.AbsoluteExpiry = t0, t0, t0.Add(30*time.Minute), t0.Add(12*time.Hour)
		store := newMemSessions(s)
		auth := sessionAuth{store: store, roles: fixedRoles{doc: testRoles}, idleTTL: 30 * time.Minute, now: func() time.Time { return t0.Add(time.Minute) }}
		r := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
		if passive {
			r.Header.Set(identity.PassiveHeader, "1")
		}
		if _, err := auth.resolve(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		stored, _ := store.GetSession(context.Background(), sessionA)
		want := t0.Add(time.Minute)
		if passive {
			want = t0
		}
		if !stored.LastSeenAt.Equal(want) {
			t.Errorf("passive=%v: last_seen_at %v, want %v", passive, stored.LastSeenAt, want)
		}
	}
}

// TestIdentityAuditRowSessionRevoked (console P0-2): a session_revoked record is the audit action
// identity.session_revoke; on the self routes the actor is the session's principal; an admin's revoke has the admin
// as actor, the person as the session_principal digest and the reason; a record naming another capability, or an
// actor that is not a UUIDv7, is refused.
func TestIdentityAuditRowSessionRevoked(t *testing.T) {
	self := auditRecord("session_revoked")
	self.ActorID, self.Capability, self.SessionRef = principalA, "session.revoke", identity.SessionRef("placeholder-session-laptop")
	action, actor, payload, err := identityAuditRow(self)
	if err != nil || action != "identity.session_revoke" || actor != identityActor(tenantA, principalA) {
		t.Fatalf("self revoke row: %q %q %v", action, actor, err)
	}
	var fields map[string]string
	_ = json.Unmarshal(payload, &fields)
	if fields["capability"] != "session.revoke" || fields["event_type"] != "identity.session.revoked" || fields["session_principal"] != "" ||
		fields["session_ref"] != identity.SessionRef("placeholder-session-laptop") {
		t.Fatalf("self revoke payload %v", fields)
	}
	admin := auditRecord("session_revoked")
	admin.PrincipalID, admin.ActorID, admin.Capability, admin.Reason = personLogin, principalA, "session.manage", "laptop stolen"
	admin.SessionRef = identity.SessionRef("placeholder-session-phone")
	_, actor, payload, err = identityAuditRow(admin)
	_ = json.Unmarshal(payload, &fields)
	if err != nil || actor != identityActor(tenantA, principalA) {
		t.Fatalf("admin revoke actor %q (%v), want the admin's digest", actor, err)
	}
	if fields["session_principal"] != identityActor(tenantA, personLogin) || fields["reason"] != "laptop stolen" || fields["capability"] != "session.manage" {
		t.Fatalf("admin revoke payload %v: want the person's digest, the reason and session.manage", fields)
	}
	if strings.Contains(string(payload), personLogin) || strings.Contains(string(payload), principalA) {
		t.Fatalf("payload stores a raw principal: %s", payload)
	}
	for name, rec := range map[string]identity.AuditRecord{
		"unknown capability": func() identity.AuditRecord { r := admin; r.Capability = "agent.manage"; return r }(),
		"no capability":      func() identity.AuditRecord { r := admin; r.Capability = ""; return r }(),
		"actor not uuid":     func() identity.AuditRecord { r := admin; r.ActorID = "admin"; return r }(),
		"no session ref":     func() identity.AuditRecord { r := admin; r.SessionRef = ""; return r }(),
		"session id as ref":  func() identity.AuditRecord { r := admin; r.SessionRef = "placeholder-session-phone"; return r }(),
	} {
		if _, _, _, err := identityAuditRow(rec); !errors.Is(err, errIdentityAuditInvalid) {
			t.Errorf("%s: %v, want errIdentityAuditInvalid", name, err)
		}
	}
	login := auditRecord("login")
	if _, actor, payload, err := identityAuditRow(login); err != nil || actor != identityActor(tenantA, principalA) ||
		string(payload) != `{"event_type":"identity.session.created","issuer":"agent-guard"}` {
		t.Fatalf("login row changed: %q %s %v", actor, payload, err)
	}
}
