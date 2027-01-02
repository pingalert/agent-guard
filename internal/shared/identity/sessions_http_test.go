package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// Console P0-2 fixtures. Session ids and CSRF tokens are low-entropy placeholder words (L-0016); principals are
// UUIDv7 literals.
const (
	otherPrincipal = "018f6b2a-7c3e-7a11-8b4d-00000000b001"
	adminPrincipal = "018f6b2a-7c3e-7a11-8b4d-00000000a0d1"
	personLogin    = "018f6b2a-7c3e-7a11-8b4d-00000000c001"
	personSCIM     = "018f6b2a-7c3e-7a11-8b4d-00000000c5c1"
	firefoxUA      = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
)

// storedSession is a session of tenant/principal created at createdAt, idle-expiring 2h and absolutely 12h later
// (so one created 3h before the clock is expired).
func storedSession(id, tenant, principal string, createdAt time.Time) identity.Session {
	return identity.Session{ID: id, TenantID: tenant, PrincipalID: principal, Issuer: "local", Subject: "placeholder-subject",
		CSRF: "placeholder-csrf-" + id, CreatedAt: createdAt, LastSeenAt: createdAt, Browser: identity.BrowserFirefox,
		AbsoluteExpiry: createdAt.Add(12 * time.Hour), IdleExpiry: createdAt.Add(2 * time.Hour)}
}

func putSession(t *testing.T, store identity.SessionStore, session identity.Session) {
	t.Helper()
	if err := store.PutSession(context.Background(), session, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func storedOrNil(store identity.SessionStore, id string) *identity.Session {
	session, err := store.GetSession(context.Background(), id)
	if err != nil {
		return nil
	}
	return &session
}

// sessionsCall sends method path with the harness client (its jar holds the login cookies), the CSRF token and the
// Idempotency-Key when non-empty, and X-AG-Passive: 1 when passive.
func sessionsCall(t *testing.T, h *harness, method, path, csrf, key string, passive bool) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, h.app.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if passive {
		req.Header.Set(identity.PassiveHeader, "1")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// listBody decodes GET /auth/sessions; raw is the body as sent.
func listBody(t *testing.T, resp *http.Response) (items []map[string]any, raw string) {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatalf("list body %s: %v", b, err)
	}
	return body.Items, string(b)
}

func refs(items []map[string]any) []string {
	out := []string{}
	for _, item := range items {
		ref, _ := item["ref"].(string)
		out = append(out, ref)
	}
	return out
}

// cookieCleared reports whether resp expires the named cookie.
func cookieCleared(resp *http.Response, name string) bool {
	c := cookieByName(resp, name)
	return c != nil && c.Value == "" && c.MaxAge < 0
}

func revokedRecords(a *auditLog) []identity.AuditRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []identity.AuditRecord
	for _, rec := range a.recs {
		if rec.Outcome == "session_revoked" {
			out = append(out, rec)
		}
	}
	return out
}

// TestSessionRef (console P0-2): a ref is the first 32 hex characters of SHA-256(id).
func TestSessionRef(t *testing.T) {
	for _, id := range []string{"placeholder-session-laptop", "x", ""} {
		sum := sha256.Sum256([]byte(id))
		if got, want := identity.SessionRef(id), hex.EncodeToString(sum[:])[:32]; got != want {
			t.Errorf("ref of %q = %q, want %q", id, got, want)
		}
	}
	// Literal vectors: SHA-256 computed outside the code under test.
	for id, want := range map[string]string{"placeholder-session-laptop": "cdb556b0140d231d17ce85fa5cd43986", "": "e3b0c44298fc1c149afbf4c8996fb924"} {
		if got := identity.SessionRef(id); got != want {
			t.Errorf("ref of %q = %q, want the literal %q", id, got, want)
		}
	}
}

// TestNewSessionRecordsBrowserAndLastSeen (console P0-2): a login records the browser family of its callback
// request's User-Agent (never the header) and last_seen_at at the login time.
func TestNewSessionRecordsBrowserAndLastSeen(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	code, state, _ := h.callbackFromLogin(t, "")
	req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", firefoxUA)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cookie := cookieByName(resp, "ag_session")
	if cookie == nil {
		t.Fatalf("callback status %d set no session", resp.StatusCode)
	}
	session, err := h.store.GetSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if session.Browser != identity.BrowserFirefox {
		t.Errorf("browser at login = %q, want firefox", session.Browser)
	}
	raw, _ := json.Marshal(session)
	if strings.Contains(string(raw), "Gecko") {
		t.Errorf("the stored session keeps the User-Agent: %s", raw)
	}
	if now := h.clock.Now(); !session.LastSeenAt.Equal(now) || !session.CreatedAt.Equal(now) {
		t.Errorf("last_seen_at at login = %v (created %v), want %v", session.LastSeenAt, session.CreatedAt, now)
	}
	// A client without a browser User-Agent records other.
	if s := h.loginSession(t); s.Browser != identity.BrowserOther {
		t.Errorf("browser at login for Go-http-client = %q, want other", s.Browser)
	}
}

// TestListSessionsNeverReturnsIDs (console P0-2): GET /auth/sessions lists the caller's live sessions newest first,
// each named only by ref == SessionRef(id), with whole-second UTC times and current set on the caller's own; the
// body never holds a session id or CSRF token; expired sessions and other principals' (same tenant or another) are
// not listed; a session stored before P0-2 reports created_at as last_seen_at and browser other.
func TestListSessionsNeverReturnsIDs(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	t0 := h.clock.Now()
	older := storedSession("placeholder-session-older", own.TenantID, own.PrincipalID, t0.Add(-time.Hour))
	older.LastSeenAt, older.Browser = time.Time{}, "" // stored before P0-2
	older.CreatedAt = older.CreatedAt.Add(400 * time.Millisecond).In(time.FixedZone("x", 19800))
	expired := storedSession("placeholder-session-expired", own.TenantID, own.PrincipalID, t0.Add(-3*time.Hour))
	other := storedSession("placeholder-session-other", own.TenantID, otherPrincipal, t0.Add(-time.Minute))
	foreign := storedSession("placeholder-session-foreign", forgedTenant, own.PrincipalID, t0.Add(-time.Minute))
	for _, s := range []identity.Session{older, expired, other, foreign} {
		putSession(t, h.store, s)
	}
	resp := sessionsCall(t, h, http.MethodGet, "/auth/sessions", "", "", false)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /auth/sessions = %d, Cache-Control %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	items, raw := listBody(t, resp)
	for _, secret := range []string{own.ID, own.CSRF, older.ID, older.CSRF, own.ID[:32], subjectID} {
		if strings.Contains(raw, secret) {
			t.Fatalf("the list leaks %q: %s", secret, raw)
		}
	}
	if got, want := refs(items), []string{identity.SessionRef(own.ID), identity.SessionRef(older.ID)}; !slices.Equal(got, want) {
		if slices.Contains(got, identity.SessionRef(expired.ID)) {
			t.Fatalf("expired session listed: %v", got)
		}
		if slices.Contains(got, identity.SessionRef(other.ID)) || slices.Contains(got, identity.SessionRef(foreign.ID)) {
			t.Fatalf("another principal's or tenant's session listed: %v", got)
		}
		if len(got) == 2 && got[0] == want[1] {
			t.Fatalf("not newest first: %v, want %v", got, want)
		}
		t.Fatalf("ref is not SessionRef(id): %v, want %v", got, want)
	}
	if items[0]["current"] != true || items[1]["current"] != false {
		t.Errorf("current flags = %v, %v, want true, false", items[0]["current"], items[1]["current"])
	}
	for _, item := range items {
		for _, key := range []string{"created_at", "last_seen_at", "idle_expires_at", "absolute_expires_at"} {
			if v, _ := item[key].(string); !wholeSecondUTC.MatchString(v) {
				t.Errorf("%s = %q: not whole-second UTC", key, v)
			}
		}
		if len(item) != 7 {
			t.Errorf("item has %d fields, want the 7 of SessionView: %v", len(item), item)
		}
	}
	legacy := items[1]
	if legacy["last_seen_at"] != legacy["created_at"] || legacy["created_at"] != older.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339) {
		t.Errorf("legacy session last_seen_at %v, created_at %v, want both %s", legacy["last_seen_at"], legacy["created_at"],
			older.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339))
	}
	if legacy["browser"] != identity.BrowserOther || items[0]["browser"] != identity.BrowserOther {
		t.Errorf("browser of legacy session %v, of login %v, want other", legacy["browser"], items[0]["browser"])
	}
}

// TestRevokeOwnSessionByRef (console P0-2): DELETE /auth/sessions/{ref} ends one of the caller's sessions (204),
// audits it (session_revoked, session.revoke, the caller as actor) and leaves the others; ending another session
// keeps the caller's cookies, ending the current one clears them.
func TestRevokeOwnSessionByRef(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	laptop := storedSession("placeholder-session-laptop", own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Hour))
	putSession(t, h.store, laptop)
	resp := sessionsCall(t, h, http.MethodDelete, "/auth/sessions/"+identity.SessionRef(laptop.ID), own.CSRF, "placeholder-key-1", false)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke own session = %d, want 204", resp.StatusCode)
	}
	if storedOrNil(h.store, laptop.ID) != nil {
		t.Fatal("revoked session still stored")
	}
	if storedOrNil(h.store, own.ID) == nil || cookieCleared(resp, "ag_session") {
		t.Fatal("revoking another session ended the current one or cleared its cookie")
	}
	recs := revokedRecords(h.audit)
	if len(recs) != 1 || recs[0].PrincipalID != own.PrincipalID || recs[0].ActorID != own.PrincipalID ||
		recs[0].Capability != "session.revoke" || recs[0].TenantID != own.TenantID || recs[0].Reason != "" {
		t.Fatalf("audit records %+v, want one session_revoked by its own principal with session.revoke", recs)
	}
	if strings.Contains(recs[0].IdempotencyKey, laptop.ID) {
		t.Fatalf("audit idempotency key carries the session id: %q", recs[0].IdempotencyKey)
	}
	t.Run("current", func(t *testing.T) {
		resp := sessionsCall(t, h, http.MethodDelete, "/auth/sessions/"+identity.SessionRef(own.ID), own.CSRF, "placeholder-key-2", false)
		if resp.StatusCode != http.StatusNoContent || storedOrNil(h.store, own.ID) != nil {
			t.Fatalf("revoke current = %d, stored %v", resp.StatusCode, storedOrNil(h.store, own.ID) != nil)
		}
		if !cookieCleared(resp, "ag_session") || !cookieCleared(resp, "ag_csrf") {
			t.Fatal("ending the current session did not clear its cookies")
		}
	})
}

// TestRevokeOtherPrincipalsRefIs404 (console Review Focus 1): a ref of another principal's session, in this tenant
// or another, an ended session's ref, or a malformed ref is 404; nothing is ended and nothing is audited.
func TestRevokeOtherPrincipalsRefIs404(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	now := h.clock.Now()
	other := storedSession("placeholder-session-other", own.TenantID, otherPrincipal, now.Add(-time.Minute))
	foreign := storedSession("placeholder-session-foreign", forgedTenant, own.PrincipalID, now.Add(-time.Minute))
	expired := storedSession("placeholder-session-expired", own.TenantID, own.PrincipalID, now.Add(-3*time.Hour))
	for _, s := range []identity.Session{other, foreign, expired} {
		putSession(t, h.store, s)
	}
	for name, ref := range map[string]string{
		"other_principal": identity.SessionRef(other.ID), "other_tenant": identity.SessionRef(foreign.ID),
		"expired": identity.SessionRef(expired.ID), "unknown": identity.SessionRef("placeholder-session-unknown"),
		"session_id": own.ID, "uppercase": strings.ToUpper(identity.SessionRef(own.ID)), "short": identity.SessionRef(own.ID)[:31],
	} {
		resp := sessionsCall(t, h, http.MethodDelete, "/auth/sessions/"+ref, own.CSRF, "placeholder-key-"+name, false)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "ERROR_CODE_V1_NOT_FOUND") {
			t.Errorf("%s: DELETE = %d %s, want 404", name, resp.StatusCode, body)
		}
		if strings.Contains(string(body), ref) {
			t.Errorf("%s: the error echoes the ref", name)
		}
	}
	for _, s := range []identity.Session{other, foreign, own} {
		if storedOrNil(h.store, s.ID) == nil {
			t.Fatalf("session %s ended by a ref that is not the caller's", s.ID)
		}
	}
	if recs := revokedRecords(h.audit); len(recs) != 0 {
		t.Fatalf("audited %d revokes, want none", len(recs))
	}
}

// TestRevokeAllClearsCookiesAndEndsCurrent (console P0-2): POST /auth/sessions/revoke-all ends every live session of
// the caller, the current one included, audits each, clears both cookies; another principal's session survives;
// the next request is 401.
func TestRevokeAllClearsCookiesAndEndsCurrent(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	phone := storedSession("placeholder-session-phone", own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Hour))
	other := storedSession("placeholder-session-other", own.TenantID, otherPrincipal, h.clock.Now().Add(-time.Hour))
	foreign := storedSession("placeholder-session-foreign", forgedTenant, own.PrincipalID, h.clock.Now().Add(-time.Hour))
	putSession(t, h.store, phone)
	putSession(t, h.store, other)
	putSession(t, h.store, foreign)
	resp := sessionsCall(t, h, http.MethodPost, "/auth/sessions/revoke-all", own.CSRF, "placeholder-key-all", false)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke-all = %d, want 204", resp.StatusCode)
	}
	if storedOrNil(h.store, own.ID) != nil {
		t.Fatal("current session survived revoke-all")
	}
	if storedOrNil(h.store, phone.ID) != nil {
		t.Fatal("another own session survived revoke-all")
	}
	if storedOrNil(h.store, other.ID) == nil || storedOrNil(h.store, foreign.ID) == nil {
		t.Fatal("revoke-all ended another principal's session, or the same principal's in another tenant")
	}
	if !cookieCleared(resp, "ag_session") || !cookieCleared(resp, "ag_csrf") {
		t.Fatal("revoke-all: session cookie not cleared")
	}
	if recs := revokedRecords(h.audit); len(recs) != 2 {
		t.Fatalf("audited %d revokes, want 2", len(recs))
	}
	if next := sessionsCall(t, h, http.MethodGet, "/auth/sessions", "", "", false); next.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after revoke-all GET = %d, want 401", next.StatusCode)
	}
}

// TestSessionWritesRequireCSRFAndKey (console P0-2): both writes need the session's X-CSRF-Token (403 without or
// with another) and an Idempotency-Key of 1 to 200 characters of [a-zA-Z0-9._:/-] (400 otherwise), checked before
// the ref; nothing is ended on a refusal. Without a session every route is 401.
func TestSessionWritesRequireCSRFAndKey(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	laptop := storedSession("placeholder-session-laptop", own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Hour))
	putSession(t, h.store, laptop)
	deletePath := "/auth/sessions/" + identity.SessionRef(laptop.ID)
	for _, path := range []struct{ method, path string }{{http.MethodDelete, deletePath}, {http.MethodPost, "/auth/sessions/revoke-all"}} {
		for name, tc := range map[string]struct {
			csrf, key string
			want      int
		}{
			"no_csrf":        {"", "placeholder-key", http.StatusForbidden},
			"wrong CSRF":     {"placeholder-csrf-wrong", "placeholder-key", http.StatusForbidden},
			"no_key":         {own.CSRF, "", http.StatusBadRequest},
			"key_201_chars":  {own.CSRF, strings.Repeat("k", 201), http.StatusBadRequest},
			"key_with_space": {own.CSRF, "placeholder key", http.StatusBadRequest},
		} {
			resp := sessionsCall(t, h, path.method, path.path, tc.csrf, tc.key, false)
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.want || !strings.Contains(string(body), map[int]string{http.StatusForbidden: "ERROR_CODE_V1_PERMISSION_DENIED",
				http.StatusBadRequest: "ERROR_CODE_V1_INVALID_ARGUMENT"}[tc.want]) {
				t.Errorf("%s %s %s: %d %s, want %d", path.method, path.path, name, resp.StatusCode, body, tc.want)
			}
		}
	}
	// Review Focus 4: X-AG-Passive on a write is ignored; it never skips the CSRF check.
	for _, path := range []struct{ method, path string }{{http.MethodDelete, deletePath}, {http.MethodPost, "/auth/sessions/revoke-all"}} {
		if resp := sessionsCall(t, h, path.method, path.path, "", "placeholder-key", true); resp.StatusCode != http.StatusForbidden {
			t.Errorf("passive %s %s without CSRF: %d, want 403", path.method, path.path, resp.StatusCode)
		}
	}
	if storedOrNil(h.store, laptop.ID) == nil || storedOrNil(h.store, own.ID) == nil {
		t.Fatal("a refused write ended a session")
	}
	if resp := sessionsCall(t, h, http.MethodDelete, deletePath, own.CSRF, strings.Repeat("k", 200), false); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("key_200_chars: %d, want 204", resp.StatusCode)
	}
	anonymous := &http.Client{Transport: h.client.Transport}
	for _, path := range []struct{ method, path string }{{http.MethodGet, "/auth/sessions"}, {http.MethodDelete, deletePath},
		{http.MethodPost, "/auth/sessions/revoke-all"}} {
		req, _ := http.NewRequest(path.method, h.app.URL+path.path, nil)
		resp, err := anonymous.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Errorf("%s %s without a session = %d %s, want 401", path.method, path.path, resp.StatusCode, body)
		}
	}
	// A cookie over 256 bytes is 401 before the store is asked.
	gets := h.counted.gets
	for _, path := range []struct{ method, path string }{{http.MethodGet, "/auth/sessions"}, {http.MethodPost, "/auth/sessions/revoke-all"}} {
		req, _ := http.NewRequest(path.method, h.app.URL+path.path, nil)
		req.AddCookie(&http.Cookie{Name: "ag_session", Value: strings.Repeat("s", 257)})
		resp, err := anonymous.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("oversized_cookie %s: %d, want 401", path.method, resp.StatusCode)
		}
	}
	if h.counted.gets != gets {
		t.Errorf("oversized_cookie: the store was asked %d times", h.counted.gets-gets)
	}
}

// TestPassiveRequestDoesNotUpdateLastSeen (console P0-1, P0-2): a passive read of /auth/sessions or /auth/session
// leaves the stored last_seen_at and idle expiry as they were; an active read sets last_seen_at to now.
func TestPassiveRequestDoesNotUpdateLastSeen(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	t0 := h.clock.Now()
	h.clock.Advance(time.Minute)
	for _, path := range []string{"/auth/sessions", "/auth/session"} {
		resp := sessionsCall(t, h, http.MethodGet, path, "", "", true)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("passive GET %s = %d", path, resp.StatusCode)
		}
		stored := storedOrNil(h.store, own.ID)
		if stored == nil || !stored.LastSeenAt.Equal(t0) || !stored.IdleExpiry.Equal(own.IdleExpiry) {
			t.Fatalf("passive GET %s updated last_seen_at or idle: %+v", path, stored)
		}
	}
	resp := sessionsCall(t, h, http.MethodGet, "/auth/sessions", "", "", false)
	items, _ := listBody(t, resp)
	stored := storedOrNil(h.store, own.ID)
	if stored == nil || !stored.LastSeenAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("active read did not update last_seen_at: %+v", stored)
	}
	if len(items) != 1 || items[0]["last_seen_at"] != t0.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("active read reports %v", items)
	}
}

// TestSessionRoutesApplyLoginGate (console P0-2): the self routes pass Config.Admit as GET /auth/session does: a
// refused session is 401 with both cookies cleared, and nothing is listed or ended.
func TestSessionRoutesApplyLoginGate(t *testing.T) {
	refuse := false
	var mu sync.Mutex
	admit := func(context.Context, identity.Session) error {
		mu.Lock()
		defer mu.Unlock()
		if refuse {
			return identity.ErrUnauthenticated
		}
		return nil
	}
	h := newHarnessWithIdentity(t, 15*time.Minute, 8*time.Hour, nil, nil, admit)
	own := h.loginSession(t)
	mu.Lock()
	refuse = true
	mu.Unlock()
	resp := sessionsCall(t, h, http.MethodPost, "/auth/sessions/revoke-all", own.CSRF, "placeholder-key", false)
	if resp.StatusCode != http.StatusUnauthorized || !cookieCleared(resp, "ag_session") {
		t.Fatalf("revoke-all of a deprovisioned session = %d: passed the login gate", resp.StatusCode)
	}
	if recs := revokedRecords(h.audit); len(recs) != 0 {
		t.Fatalf("a refused session audited %d revokes", len(recs))
	}
}

// TestSessionRoutesStoreUnavailable (console P0-2): a session-store outage while listing or deleting is 503
// ERROR_CODE_V1_UNAVAILABLE, never a sign-out: no cookie is cleared and, when listing fails, nothing is ended.
func TestSessionRoutesStoreUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		failList, failDel  bool
	}{
		{"list_GET", http.MethodGet, "/auth/sessions", true, false},
		{"list_DELETE", http.MethodDelete, "", true, false},
		{"list_revoke_all", http.MethodPost, "/auth/sessions/revoke-all", true, false},
		{"delete_DELETE", http.MethodDelete, "", false, true},
		{"delete_revoke_all", http.MethodPost, "/auth/sessions/revoke-all", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			own := h.loginSession(t)
			path := tc.path
			if path == "" {
				path = "/auth/sessions/" + identity.SessionRef(own.ID)
			}
			h.counted.mu.Lock()
			h.counted.failList, h.counted.failDelete = tc.failList, tc.failDel
			h.counted.mu.Unlock()
			resp := sessionsCall(t, h, tc.method, path, own.CSRF, "placeholder-key", false)
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "ERROR_CODE_V1_UNAVAILABLE") {
				t.Fatalf("want 503 on store outage, got %d %s", resp.StatusCode, body)
			}
			if len(resp.Header.Values("Set-Cookie")) != 0 {
				t.Fatalf("a store outage set cookies: %v", resp.Header.Values("Set-Cookie"))
			}
			if tc.failList && storedOrNil(h.store, own.ID) == nil {
				t.Fatal("a failed list ended the session")
			}
		})
	}
}

// TestListSessionsSkipsForeignRecords (console P0-2): ValkeyStore.ListSessions returns only the records of the
// principal in the tenant asked, even when an index entry under it names another principal's session; an id that
// is not a UUIDv7 (a glob) is ErrUnavailable before Valkey is asked.
func TestListSessionsSkipsForeignRecords(t *testing.T) {
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	store, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mine := storedSession("placeholder-session-mine", claimTenant, personLogin, now)
	other := storedSession("placeholder-session-other", claimTenant, otherPrincipal, now)
	foreign := storedSession("placeholder-session-foreign", forgedTenant, personLogin, now)
	for _, s := range []identity.Session{mine, other, foreign} {
		putSession(t, store, s)
	}
	raw, err := valkey.New(valkey.Config{Addr: addr, Password: "valkey-pass"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// The person's set index names another principal's session and one whose record is gone.
	if _, err := raw.Do(ctx, "SADD", "it:session:set:t/"+claimTenant+"/p/"+personLogin, other.ID, "placeholder-session-gone"); err != nil {
		t.Fatal(err)
	}
	got, err := store.ListSessions(ctx, claimTenant, personLogin)
	if err != nil {
		t.Fatal(err)
	}
	var each []identity.Session
	if err := store.EachSession(ctx, claimTenant, personLogin, func(s identity.Session) error { each = append(each, s); return nil }); err != nil {
		t.Fatal(err)
	}
	for name, sessions := range map[string][]identity.Session{"ListSessions": got, "EachSession": each} {
		if len(sessions) != 1 || sessions[0].ID != mine.ID {
			ids := []string{}
			for _, s := range sessions {
				ids = append(ids, s.ID)
			}
			t.Fatalf("foreign record listed by %s: %v, want [%s]", name, ids, mine.ID)
		}
	}
	for _, bad := range [][2]string{{claimTenant, "*"}, {"*", personLogin}} {
		if err := store.EachSession(ctx, bad[0], bad[1], func(identity.Session) error { return nil }); !errors.Is(err, identity.ErrUnavailable) {
			t.Errorf("glob principal %v on EachSession: err %v, want ErrUnavailable", bad, err)
		}
	}
	for _, bad := range [][2]string{{claimTenant, "*"}, {"*", personLogin}, {claimTenant, "placeholder-principal"}} {
		if _, err := store.ListSessions(ctx, bad[0], bad[1]); !errors.Is(err, identity.ErrUnavailable) {
			t.Errorf("glob principal %v: err %v, want ErrUnavailable", bad, err)
		}
	}
}

// failingAudit is an audit sink that refuses every record (a database outage).
type failingAudit struct{ calls int }

func (f *failingAudit) Record(context.Context, identity.AuditRecord) error {
	f.calls++
	return errors.New("audit sink down")
}

// adminFixture is NewPrincipalSessionsHandler over a fake-Valkey store holding personLogin's sessions in claimTenant
// (two live, one expired) and forgedTenant (one), with a resolver that maps personSCIM to personLogin in
// claimTenant only and counts its calls.
type adminFixture struct {
	store    identity.SessionStore
	counted  *countingStore
	audit    *auditLog
	clock    *fakeClock
	resolved int
	sessions []identity.Session
	resolve  identity.PrincipalResolver
	audits   identity.AuditSink
}

func newAdminFixture(t *testing.T) *adminFixture {
	t.Helper()
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	inner, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	f := &adminFixture{counted: &countingStore{inner: inner}, audit: &auditLog{},
		clock: &fakeClock{now: time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)}}
	f.store, f.audits = f.counted, f.audit
	now := f.clock.Now()
	f.sessions = []identity.Session{
		storedSession("placeholder-session-desk", claimTenant, personLogin, now.Add(-time.Minute)),
		storedSession("placeholder-session-phone", claimTenant, personLogin, now.Add(-2*time.Minute)),
		storedSession("placeholder-session-stale", claimTenant, personLogin, now.Add(-3*time.Hour)),
		storedSession("placeholder-session-foreign", forgedTenant, personLogin, now.Add(-time.Minute)),
	}
	for _, s := range f.sessions {
		putSession(t, f.store, s)
	}
	f.resolve = func(_ context.Context, tenantID, id string) (string, bool, error) {
		f.resolved++
		if tenantID == claimTenant && id == personSCIM {
			return personLogin, true, nil
		}
		return "", false, nil
	}
	return f
}

// call sends method path as a verified caller of claimTenant in role (no identity when role is "-").
func (f *adminFixture) call(t *testing.T, role, method, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := identity.NewPrincipalSessionsHandler(identity.Config{IssuerName: "agent-guard"},
		identity.Deps{Store: f.store, Clock: f.clock, Audit: f.audits}, f.resolve)
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if role != "-" {
		ctx, err := tenancy.WithTenant(r.Context(), claimTenant)
		if err != nil {
			t.Fatal(err)
		}
		r = r.WithContext(audit.WithVerifiedIdentity(ctx, role, adminPrincipal))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestPrincipalSessionsRequireSessionManage (console P0-3): every matrix role without session.manage, and an unknown
// role, is 403 on both admin routes before the id, the key or the body is read (the resolver is never called, a
// missing key and a bad body still answer 403); without a verified identity both are 401; admin and security-lead
// pass.
func TestPrincipalSessionsRequireSessionManage(t *testing.T) {
	f := newAdminFixture(t)
	listPath, revokePath := "/v1/principals/"+personSCIM+"/sessions", "/v1/principals/"+personSCIM+"/sessions/revoke"
	refused := []string{"unknown"}
	for _, role := range rbac.Roles() {
		if role != "admin" && role != "security-lead" {
			refused = append(refused, role)
		}
	}
	for _, role := range refused {
		for _, req := range [][3]string{{http.MethodGet, listPath, ""}, {http.MethodPost, revokePath, "{not json"}} {
			if w := f.call(t, role, req[0], req[1], "", req[2]); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_PERMISSION_DENIED") {
				t.Errorf("role %s %s: %d %s, admitted without session.manage or input read before the role check", role, req[0], w.Code, w.Body)
			}
		}
	}
	if f.resolved != 0 {
		t.Fatalf("the resolver ran %d times for refused roles", f.resolved)
	}
	for _, req := range [][2]string{{http.MethodGet, listPath}, {http.MethodPost, revokePath}} {
		if w := f.call(t, "-", req[0], req[1], "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Errorf("no identity %s: %d %s, want 401", req[0], w.Code, w.Body)
		}
	}
	for _, req := range [][2]string{{http.MethodGet, listPath}, {http.MethodPost, revokePath}} {
		r := httptest.NewRequest(req[0], req[1], strings.NewReader(`{"reason":"incident"}`))
		r.Header.Set("Idempotency-Key", "placeholder-key")
		ctx, err := tenancy.WithTenant(r.Context(), claimTenant)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		identity.NewPrincipalSessionsHandler(identity.Config{}, identity.Deps{Store: f.store, Clock: f.clock, Audit: f.audits},
			f.resolve).ServeHTTP(w, r.WithContext(ctx))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("no identity (tenant only) %s: %d, want 401", req[0], w.Code)
		}
	}
	for _, role := range []string{"admin", "security-lead"} {
		if w := f.call(t, role, http.MethodGet, listPath, "", ""); w.Code != http.StatusOK {
			t.Errorf("%s GET: %d, want 200", role, w.Code)
		}
	}
}

// TestPrincipalSessionsListAndRevoke (console P0-2, P0-3): the admin list shows the person's live sessions in the
// caller's tenant (never another tenant's, never an expired one, current false, no id); the revoke ends every stored
// session of the person in the tenant, the expired one included, answers {revoked: 3}, and
// audits each with the admin as actor, session.manage, the reason and its ref; the other tenant's session survives.
func TestPrincipalSessionsListAndRevoke(t *testing.T) {
	f := newAdminFixture(t)
	w := f.call(t, "security-lead", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "", "")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin list = %d %s", w.Code, w.Body)
	}
	for _, s := range f.sessions {
		if strings.Contains(w.Body.String(), s.ID) {
			t.Fatalf("admin list leaks a session id: %s", w.Body)
		}
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	want := []string{identity.SessionRef(f.sessions[0].ID), identity.SessionRef(f.sessions[1].ID)}
	if got := refs(list.Items); !slices.Equal(got, want) {
		t.Fatalf("admin list refs %v, want %v (live, this tenant, newest first)", got, want)
	}
	for _, item := range list.Items {
		if item["current"] != false {
			t.Fatalf("admin list marks current: %v", item)
		}
	}
	w = f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"laptop stolen"}`)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"revoked":3}` {
		t.Fatalf("admin revoke = %d %s, want 200 {\"revoked\":3}", w.Code, w.Body)
	}
	for i, s := range f.sessions {
		gone := storedOrNil(f.store, s.ID) == nil
		if (i < 3) != gone {
			t.Errorf("session %s: ended %v, want %v (another tenant's survives)", s.ID, gone, i < 3)
		}
	}
	recs := revokedRecords(f.audit)
	refsAudited := []string{}
	for _, rec := range recs {
		refsAudited = append(refsAudited, rec.SessionRef)
	}
	slices.Sort(refsAudited)
	wantRefs := []string{identity.SessionRef(f.sessions[0].ID), identity.SessionRef(f.sessions[1].ID), identity.SessionRef(f.sessions[2].ID)}
	slices.Sort(wantRefs)
	if !slices.Equal(refsAudited, wantRefs) {
		t.Errorf("audit session_ref %v, want %v", refsAudited, wantRefs)
	}
	if len(recs) != 3 {
		t.Fatalf("audited %d revokes, want 3", len(recs))
	}
	for _, rec := range recs {
		if rec.ActorID != adminPrincipal || rec.PrincipalID != personLogin || rec.TenantID != claimTenant {
			t.Errorf("audit actor %q, principal %q, tenant %q", rec.ActorID, rec.PrincipalID, rec.TenantID)
		}
		if rec.Capability != "session.manage" || rec.Reason != "laptop stolen" {
			t.Errorf("audit capability %q reason %q, want session.manage and the reason", rec.Capability, rec.Reason)
		}
	}
}

// TestPrincipalSessionsRevokeValidatesInput (console P0-2): a manager's revoke needs a well-formed Idempotency-Key
// and exactly {reason} (1 to 500 characters, not blank, no control character) in at most 4096 bytes, else 400 and
// nothing ends; a malformed, unknown or foreign id is 404, a resolver failure 503, a person without a login 200
// with revoked 0. Error bodies never echo the input.
func TestPrincipalSessionsRevokeValidatesInput(t *testing.T) {
	f := newAdminFixture(t)
	path := "/v1/principals/" + personSCIM + "/sessions/revoke"
	for name, tc := range map[string]struct{ key, body string }{
		"no_key":            {"", `{"reason":"incident"}`},
		"key_201_chars":     {strings.Repeat("k", 201), `{"reason":"incident"}`},
		"empty_object":      {"placeholder-key", `{}`},
		"null_reason":       {"placeholder-key", `{"reason":null}`},
		"blank_reason":      {"placeholder-key", `{"reason":"   "}`},
		"reason_501":        {"placeholder-key", `{"reason":"` + strings.Repeat("r", 501) + `"}`},
		"control_char":      {"placeholder-key", `{"reason":"line\u0007bell"}`},
		"newline":           {"placeholder-key", `{"reason":"two\nlines"}`},
		"c1_control":        {"placeholder-key", `{"reason":"next\u0085line"}`},
		"bidi_override":     {"placeholder-key", `{"reason":"laptop \u202estolen"}`},
		"zero_width":        {"placeholder-key", `{"reason":"lap\u200btop"}`},
		"line_separator":    {"placeholder-key", `{"reason":"two\u2028lines"}`},
		"unknown_field":     {"placeholder-key", `{"reason":"incident","force":true}`},
		"trailing_data":     {"placeholder-key", `{"reason":"incident"}{"reason":"again"}`},
		"not_json":          {"placeholder-key", `reason=incident`},
		"body_4097_bytes":   {"placeholder-key", `{"reason":"incident"}` + strings.Repeat(" ", 4097-len(`{"reason":"incident"}`))},
		"reason_not_string": {"placeholder-key", `{"reason":7}`},
	} {
		w := f.call(t, "admin", http.MethodPost, path, tc.key, tc.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_INVALID_ARGUMENT") {
			t.Errorf("%s: %d %s, want 400", name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "incident") || strings.Contains(w.Body.String(), "force") {
			t.Errorf("%s: the error echoes the input: %s", name, w.Body)
		}
	}
	if storedOrNil(f.store, f.sessions[0].ID) == nil {
		t.Fatal("a refused revoke ended a session")
	}
	for name, tc := range map[string]struct {
		id   string
		want int
	}{
		"malformed_id": {"not-a-uuid", http.StatusNotFound},
		"unknown_id":   {otherPrincipal, http.StatusNotFound},
	} {
		if w := f.call(t, "admin", http.MethodPost, "/v1/principals/"+tc.id+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`); w.Code != tc.want {
			t.Errorf("%s: %d, want %d (unknown principal)", name, w.Code, tc.want)
		}
		if w := f.call(t, "admin", http.MethodGet, "/v1/principals/"+tc.id+"/sessions", "", ""); w.Code != tc.want {
			t.Errorf("%s GET: %d, want %d (unknown principal)", name, w.Code, tc.want)
		}
	}
	edge := `{"reason":"` + strings.Repeat("r", 500) + `"}`
	edge += strings.Repeat(" ", 4096-len(edge))
	if w := f.call(t, "admin", http.MethodPost, path, strings.Repeat("k", 200), edge); w.Code != http.StatusOK {
		t.Fatalf("reason_500 in a 4096-byte body with a 200-character key: %d %s, want 200", w.Code, w.Body)
	}
	f.resolve = func(context.Context, string, string) (string, bool, error) { return "", false, identity.ErrUnavailable }
	if w := f.call(t, "admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("resolver failure: %d, want 503", w.Code)
	}
	f.resolve = func(context.Context, string, string) (string, bool, error) { return "", true, nil }
	if w := f.call(t, "admin", http.MethodPost, path, "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"revoked":0}` {
		t.Fatalf("no login: %d %s, want 200 {\"revoked\":0}", w.Code, w.Body)
	}
	// A person whose sessions cannot be resolved is 412 on both routes, never an empty answer.
	f.resolve = func(context.Context, string, string) (string, bool, error) {
		return "", false, identity.ErrSessionsUnresolvable
	}
	for _, req := range [][3]string{{http.MethodGet, "/v1/principals/" + personSCIM + "/sessions", ""}, {http.MethodPost, path, `{"reason":"incident"}`}} {
		w := f.call(t, "admin", req[0], req[1], "placeholder-key", req[2])
		if w.Code != http.StatusPreconditionFailed || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_FAILED_PRECONDITION") {
			t.Errorf("unresolvable %s: %d %s, want 412", req[0], w.Code, w.Body)
		}
	}
}

// TestSessionRevokeAuditFailureEndsNothing (console P0-2): every ended session is audited before it is deleted, so
// an audit sink that fails answers 503 and ends nothing; a delete that fails after the audit is 503 too.
func TestSessionRevokeAuditFailureEndsNothing(t *testing.T) {
	f := newAdminFixture(t)
	sink := &failingAudit{}
	f.audits = sink
	w := f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure: %d %s, want 503", w.Code, w.Body)
	}
	for _, s := range f.sessions[:2] {
		if storedOrNil(f.store, s.ID) == nil {
			t.Fatalf("session %s ended without its audit row", s.ID)
		}
	}
	// Without an audit sink nothing is ended (503), on the admin and the self routes.
	f.audits = nil
	if w := f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusServiceUnavailable || storedOrNil(f.store, f.sessions[0].ID) == nil {
		t.Fatalf("no audit sink: %d, want 503 and nothing ended", w.Code)
	}
	self := storedSession("placeholder-session-self", claimTenant, personLogin, f.clock.Now().Add(-time.Minute))
	putSession(t, f.store, self)
	bare := identity.NewHandler(identity.Config{IdleTTL: time.Hour, AbsoluteTTL: 12 * time.Hour}, identity.Deps{Store: f.store, Clock: f.clock})
	for _, target := range []struct{ method, path string }{{http.MethodDelete, "/auth/sessions/" + identity.SessionRef(self.ID)}, {http.MethodPost, "/auth/sessions/revoke-all"}} {
		r := httptest.NewRequest(target.method, target.path, nil)
		r.AddCookie(&http.Cookie{Name: "ag_session", Value: self.ID})
		r.Header.Set("X-CSRF-Token", self.CSRF)
		r.Header.Set("Idempotency-Key", "placeholder-key")
		w := httptest.NewRecorder()
		bare.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || storedOrNil(f.store, self.ID) == nil {
			t.Fatalf("no audit sink %s: %d, want 503 and nothing ended", target.method, w.Code)
		}
	}
	f.audits = f.audit
	f.counted.mu.Lock()
	f.counted.failDelete = true
	f.counted.mu.Unlock()
	if w := f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("delete failure: %d, want 503", w.Code)
	}
}

// TestLiveSessionBoundaries (console P0-2): a session is live only while the clock is strictly before both
// expiries. At its idle expiry, or at its absolute expiry with idle time left, it is neither listed nor ended; one
// second before both it is both.
func TestLiveSessionBoundaries(t *testing.T) {
	f := newAdminFixture(t)
	now := f.clock.Now()
	atIdle := storedSession("placeholder-session-idle-edge", claimTenant, personLogin, now.Add(-time.Hour))
	atIdle.IdleExpiry = now
	atAbsolute := storedSession("placeholder-session-absolute-edge", claimTenant, personLogin, now.Add(-time.Hour))
	atAbsolute.AbsoluteExpiry, atAbsolute.IdleExpiry = now, now.Add(time.Hour)
	lastSecond := storedSession("placeholder-session-last-second", claimTenant, personLogin, now.Add(-time.Hour))
	lastSecond.AbsoluteExpiry, lastSecond.IdleExpiry = now.Add(time.Second), now.Add(time.Second)
	for _, s := range []identity.Session{atIdle, atAbsolute, lastSecond} {
		putSession(t, f.store, s)
	}
	w := f.call(t, "admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "", "")
	var list struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	want := []string{identity.SessionRef(f.sessions[0].ID), identity.SessionRef(f.sessions[1].ID), identity.SessionRef(lastSecond.ID)}
	if got := refs(list.Items); w.Code != http.StatusOK || !slices.Equal(got, want) {
		t.Fatalf("live at the edge: %d refs %v, want %v (not at idle %s or absolute %s expiry)", w.Code, got, want,
			identity.SessionRef(atIdle.ID), identity.SessionRef(atAbsolute.ID))
	}
	// The revoke ends every stored session of the person in the tenant, expired or not (a replica
	// whose clock is behind could still slide one): desk, phone, stale and the three edge sessions.
	w = f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"revoked":6}` {
		t.Fatalf("revoke at the edge: %d %s, want 200 {\"revoked\":6}", w.Code, w.Body)
	}
	for _, s := range []identity.Session{atIdle, atAbsolute, lastSecond, f.sessions[2]} {
		if storedOrNil(f.store, s.ID) != nil {
			t.Fatalf("revoke at the edge kept stored session %s", s.ID)
		}
	}
}

// TestPrincipalSessionsStoreUnavailable (console P0-2): a session-store outage on the admin routes is 503
// ERROR_CODE_V1_UNAVAILABLE, never an empty list or {"revoked":0}, and nothing is ended or audited.
func TestPrincipalSessionsStoreUnavailable(t *testing.T) {
	f := newAdminFixture(t)
	f.counted.failList = true
	for _, req := range [][3]string{{http.MethodGet, "/v1/principals/" + personSCIM + "/sessions", ""},
		{http.MethodPost, "/v1/principals/" + personSCIM + "/sessions/revoke", `{"reason":"incident"}`}} {
		w := f.call(t, "admin", req[0], req[1], "placeholder-key", req[2])
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAVAILABLE") {
			t.Errorf("admin %s on store outage: %d %s, want 503 on store outage", req[0], w.Code, w.Body)
		}
	}
	f.counted.failList = false
	for _, s := range f.sessions {
		if storedOrNil(f.store, s.ID) == nil {
			t.Fatalf("session %s ended during a store outage", s.ID)
		}
	}
	if recs := revokedRecords(f.audit); len(recs) != 0 {
		t.Fatalf("a store outage audited %d revokes", len(recs))
	}
}

// TestRevokedSessionNotRecreatedByWriteBack (console P0-2): a revoke that deletes the session
// between GET /auth/session's read and its write-back wins: no record, legacy index key or set member remains, and
// the read is 401.
func TestRevokedSessionNotRecreatedByWriteBack(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	h.clock.Advance(time.Minute)
	h.counted.mu.Lock()
	h.counted.afterGet = func(id string) { _ = h.counted.inner.DeleteSession(context.Background(), id) }
	h.counted.mu.Unlock()
	resp := sessionsCall(t, h, http.MethodGet, "/auth/session", "", "", false)
	h.counted.mu.Lock()
	h.counted.afterGet = nil
	h.counted.mu.Unlock()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("read racing a revoke = %d, want 401", resp.StatusCode)
	}
	if storedOrNil(h.store, own.ID) != nil {
		t.Fatal("the write-back recreated a revoked session")
	}
	listed, err := h.store.ListSessions(context.Background(), own.TenantID, own.PrincipalID)
	if err != nil || len(listed) != 0 {
		t.Fatalf("a revoked session is still indexed: %v %v", listed, err)
	}
}

// TestRevokePartialFailureRetry (console P0-2): when the audit or the delete of the 2nd of 3
// sessions fails, the answer is 503, the 1st stays ended with one row, and on revoke-all the caller's current session
// (ended last) survives; a retry with the same key ends the rest (204, or 200 {"revoked":2}).
func TestRevokePartialFailureRetry(t *testing.T) {
	for _, failing := range []string{"audit", "delete"} {
		t.Run("self_"+failing, func(t *testing.T) {
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			own := h.loginSession(t)
			first := storedSession("placeholder-session-a", own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Hour))
			second := storedSession("placeholder-session-b", own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Hour))
			putSession(t, h.store, first)
			putSession(t, h.store, second)
			h.counted.mu.Lock()
			if failing == "delete" {
				h.counted.failDeleteAt = h.counted.deletes + 2
			}
			h.counted.mu.Unlock()
			if failing == "audit" {
				h.audit.mu.Lock()
				h.audit.failAt = h.audit.calls + 2
				h.audit.mu.Unlock()
			}
			resp := sessionsCall(t, h, http.MethodPost, "/auth/sessions/revoke-all", own.CSRF, "placeholder-key-all", false)
			if resp.StatusCode != http.StatusServiceUnavailable || cookieCleared(resp, "ag_session") {
				t.Fatalf("partial failure: %d, cookies cleared %v; want 503, cookies kept", resp.StatusCode, cookieCleared(resp, "ag_session"))
			}
			if storedOrNil(h.store, first.ID) != nil || storedOrNil(h.store, second.ID) == nil || storedOrNil(h.store, own.ID) == nil {
				t.Fatalf("after the partial failure: first ended %v, second kept %v, current kept %v (current must be ended last)",
					storedOrNil(h.store, first.ID) == nil, storedOrNil(h.store, second.ID) != nil, storedOrNil(h.store, own.ID) != nil)
			}
			if n := countRef(revokedRecords(h.audit), first.ID); n != 1 {
				t.Fatalf("first session audited %d times, want 1", n)
			}
			retry := sessionsCall(t, h, http.MethodPost, "/auth/sessions/revoke-all", own.CSRF, "placeholder-key-all", false)
			if retry.StatusCode != http.StatusNoContent || storedOrNil(h.store, second.ID) != nil || storedOrNil(h.store, own.ID) != nil {
				t.Fatalf("retry after a partial failure = %d, want 204 with every session ended", retry.StatusCode)
			}
		})
		t.Run("admin_"+failing, func(t *testing.T) {
			f := newAdminFixture(t)
			if failing == "audit" {
				f.audit.failAt = 2
			} else {
				f.counted.failDeleteAt = 2
			}
			path := "/v1/principals/" + personSCIM + "/sessions/revoke"
			if w := f.call(t, "admin", http.MethodPost, path, "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("partial failure: %d %s, want 503", w.Code, w.Body)
			}
			ended := 0
			for _, s := range f.sessions[:3] {
				if storedOrNil(f.store, s.ID) == nil {
					ended++
					if n := countRef(revokedRecords(f.audit), s.ID); n != 1 {
						t.Fatalf("ended session audited %d times, want 1", n)
					}
				}
			}
			if ended != 1 {
				t.Fatalf("after the partial failure %d sessions ended, want 1", ended)
			}
			if w := f.call(t, "admin", http.MethodPost, path, "placeholder-key", `{"reason":"incident"}`); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"revoked":2}` {
				t.Fatalf("retry after a partial failure: %d %s, want 200 {\"revoked\":2}", w.Code, w.Body)
			}
		})
	}
}

func countRef(recs []identity.AuditRecord, id string) int {
	n := 0
	for _, rec := range recs {
		if rec.SessionRef == identity.SessionRef(id) {
			n++
		}
	}
	return n
}

// TestRevokeAboveListCap (console P0-2): with more sessions than the list cap (500) the lists
// answer 503, but the admin revoke and the self revoke-all still end every one (the current session last).
func TestRevokeAboveListCap(t *testing.T) {
	f := newAdminFixture(t)
	for i := 0; i < 500; i++ {
		putSession(t, f.store, storedSession(fmt.Sprintf("placeholder-session-bulk-%03d", i), claimTenant, personLogin, f.clock.Now().Add(-time.Minute)))
	}
	if w := f.call(t, "admin", http.MethodGet, "/v1/principals/"+personSCIM+"/sessions", "", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("admin list above the cap: %d, want 503", w.Code)
	}
	w := f.call(t, "admin", http.MethodPost, "/v1/principals/"+personSCIM+"/sessions/revoke", "placeholder-key", `{"reason":"incident"}`)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"revoked":503}` {
		t.Fatalf("admin revoke above the cap: %d %s, want 200 {\"revoked\":503}", w.Code, w.Body)
	}
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	own := h.loginSession(t)
	for i := 0; i < 501; i++ {
		putSession(t, h.store, storedSession(fmt.Sprintf("placeholder-session-bulk-%03d", i), own.TenantID, own.PrincipalID, h.clock.Now().Add(-time.Minute)))
	}
	if resp := sessionsCall(t, h, http.MethodGet, "/auth/sessions", "", "", false); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("self list above the cap: %d, want 503", resp.StatusCode)
	}
	if resp := sessionsCall(t, h, http.MethodPost, "/auth/sessions/revoke-all", own.CSRF, "placeholder-key-all", false); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("self revoke-all above the cap: %d, want 204", resp.StatusCode)
	}
	if listed, err := h.store.ListSessions(context.Background(), own.TenantID, own.PrincipalID); err != nil || len(listed) != 0 {
		t.Fatalf("after revoke-all above the cap %d sessions remain (%v)", len(listed), err)
	}
	if recs := revokedRecords(h.audit); len(recs) != 502 || recs[len(recs)-1].SessionRef != identity.SessionRef(own.ID) {
		t.Fatalf("revoke-all above the cap audited %d, the current one last: want 502", len(recs))
	}
}

// TestListSessionsSetIndex (console P0-2): ValkeyStore lists a principal's sessions from its set
// index; a member whose record is gone or foreign is skipped and removed; over maxPrincipalSessions members the
// stale ones are pruned first, and more than maxPrincipalSessions live ones is ErrSessionLimit; a malformed reply is ErrUnavailable; a session stored before the index (record and legacy key
// only) is listed after one refresh; the set lives as long as its longest member.
func TestListSessionsSetIndex(t *testing.T) {
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	store, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := valkey.New(valkey.Config{Addr: addr, Password: "valkey-pass"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t0 := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	mine := storedSession("placeholder-session-mine", claimTenant, personLogin, t0)
	gone := storedSession("placeholder-session-gone", claimTenant, personLogin, t0)
	if err := store.PutSession(ctx, gone, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := store.PutSession(ctx, mine, 12*time.Hour); err != nil {
		t.Fatal(err)
	}
	set := "it:session:set:t/" + claimTenant + "/p/" + personLogin
	if reply, _ := raw.Do(ctx, "TTL", set); reply.Str != "43200" {
		t.Fatalf("set TTL %q after a 1h and then a 12h member, want 43200 (the longest member)", reply.Str)
	}
	_, _ = raw.Do(ctx, "DEL", "it:session:id:"+gone.ID)
	foreign := storedSession("placeholder-session-foreign", forgedTenant, personLogin, t0)
	if err := store.PutSession(ctx, foreign, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Do(ctx, "SADD", set, foreign.ID)
	listed, err := store.ListSessions(ctx, claimTenant, personLogin)
	if err != nil || len(listed) != 1 || listed[0].ID != mine.ID {
		t.Fatalf("set index lists %v (%v), want only %s (stale member not skipped or foreign record listed)", listed, err, mine.ID)
	}
	if reply, _ := raw.Do(ctx, "SCARD", set); reply.Str != "1" {
		t.Fatalf("stale and foreign members not removed: SCARD %s", reply.Str)
	}
	legacy := storedSession("placeholder-session-legacy", claimTenant, personLogin, t0)
	body, _ := json.Marshal(legacy)
	_, _ = raw.Do(ctx, "SET", "it:session:id:"+legacy.ID, string(body))
	_, _ = raw.Do(ctx, "SET", "it:session:t/"+claimTenant+"/p/"+personLogin+"/"+legacy.ID, legacy.ID)
	if listed, _ := store.ListSessions(ctx, claimTenant, personLogin); len(listed) != 1 {
		t.Fatalf("a legacy session is listed before its first refresh: %v", listed)
	}
	if err := store.RefreshSession(ctx, legacy, time.Hour); err != nil {
		t.Fatal(err)
	}
	if listed, _ := store.ListSessions(ctx, claimTenant, personLogin); len(listed) != 2 {
		t.Fatalf("legacy session not indexed by its refresh: %v", listed)
	}
	if err := store.DeleteSession(ctx, mine.ID); err != nil {
		t.Fatal(err)
	}
	if reply, _ := raw.Do(ctx, "SCARD", set); reply.Str != "1" {
		t.Fatalf("DeleteSession left the set member: SCARD %s, want 1", reply.Str)
	}
	if err := store.RefreshSession(ctx, storedSession("placeholder-session-never", claimTenant, personLogin, t0), time.Hour); !errors.Is(err, identity.ErrSessionGone) {
		t.Fatalf("refresh of a session never stored: %v, want ErrSessionGone", err)
	}
	// Over the cap on stale members alone: 499 live sessions (legacy and 498 more) and 3 members whose records are
	// gone. The list prunes the stale ones, counts again and lists the 499.
	for i := 0; i < 498; i++ {
		if err := store.PutSession(ctx, storedSession(fmt.Sprintf("placeholder-member-%03d", i), claimTenant, personLogin, t0), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		_, _ = raw.Do(ctx, "SADD", set, fmt.Sprintf("placeholder-stale-%d", i))
	}
	if listed, err := store.ListSessions(ctx, claimTenant, personLogin); err != nil || len(listed) != 499 {
		t.Fatalf("499 live and 3 stale members: %d listed (%v), want 499 (stale members over the cap not pruned)", len(listed), err)
	}
	if reply, _ := raw.Do(ctx, "SCARD", set); reply.Str != "499" {
		t.Fatalf("stale members over the cap not pruned: SCARD %s, want 499", reply.Str)
	}
	for i := 498; i < 500; i++ {
		if err := store.PutSession(ctx, storedSession(fmt.Sprintf("placeholder-member-%03d", i), claimTenant, personLogin, t0), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.ListSessions(ctx, claimTenant, personLogin); !errors.Is(err, identity.ErrSessionLimit) {
		t.Fatalf("501 members: %v, want ErrSessionLimit", err)
	}
	if _, err := store.ListSessions(ctx, claimTenant, badSetPrincipal); !errors.Is(err, identity.ErrUnavailable) {
		t.Fatalf("malformed reply: %v, want ErrUnavailable", err)
	}
	if err := store.EachSession(ctx, claimTenant, badSetPrincipal, func(identity.Session) error { return nil }); !errors.Is(err, identity.ErrUnavailable) {
		t.Fatalf("malformed SSCAN reply: %v, want ErrUnavailable", err)
	}
}
