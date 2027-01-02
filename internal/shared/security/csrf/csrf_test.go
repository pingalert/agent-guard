// Package csrf holds CSRF pen-test fixtures for the cookie session. It drives
// the P0 identity HTTP handler over real HTTP and never edits it.
package csrf

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/identity"
)

type csrfCase struct {
	Name              string `json:"name"`
	SessionCookie     string `json:"session_cookie"`
	CSRFCookie        string `json:"csrf_cookie"`
	CSRFHeader        string `json:"csrf_header"`
	CSRFForm          bool   `json:"csrf_form"`
	CSRFQuery         bool   `json:"csrf_query"`
	WantStatus        int    `json:"want_status"`
	WantCode          string `json:"want_code"`
	WantSessionIntact bool   `json:"want_session_intact"`
}

type csrfFixture struct {
	SchemaVersion int    `json:"schema_version"`
	TaskID        string `json:"task_id"`
	Description   string `json:"description"`
	Target        struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"target"`
	Cases []csrfCase `json:"cases"`
}

var symbolic = map[string]bool{"valid": true, "wrong": true, "other_session": true, "absent": true, "empty": true}

func loadCSRFFixture(t *testing.T) csrfFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/missing-csrf-cookie.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var fx csrfFixture
	if err := dec.Decode(&fx); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if fx.SchemaVersion != 1 || fx.Target.Method != http.MethodPost || fx.Target.Path != "/auth/logout" || len(fx.Cases) == 0 {
		t.Fatal("fixture is incomplete")
	}
	rejected, control := 0, 0
	for _, c := range fx.Cases {
		if !symbolic[c.SessionCookie] || !symbolic[c.CSRFCookie] || !symbolic[c.CSRFHeader] {
			t.Fatalf("case %s uses an unknown symbolic value", c.Name)
		}
		switch {
		case c.WantStatus == http.StatusNoContent && !c.WantSessionIntact:
			control++
		case (c.WantStatus == http.StatusForbidden || c.WantStatus == http.StatusUnauthorized) && c.WantSessionIntact && c.WantCode != "":
			rejected++
		default:
			t.Fatalf("case %s: rejections must be 401/403 without mutation", c.Name)
		}
	}
	if control != 1 || rejected == 0 {
		t.Fatalf("fixture needs exactly one positive control and at least one rejection (control=%d rejected=%d)", control, rejected)
	}
	return fx
}

// memStore is an in-memory identity.SessionStore that counts mutations.
type memStore struct {
	mu       sync.Mutex
	sessions map[string]identity.Session
	opaque   map[string]string
	writes   int
}

func newMemStore() *memStore {
	return &memStore{sessions: map[string]identity.Session{}, opaque: map[string]string{}}
}

func (m *memStore) SavePending(context.Context, string, identity.Pending, time.Duration) error {
	return errors.New("not used")
}

func (m *memStore) ConsumePending(context.Context, string) (identity.Pending, error) {
	return identity.Pending{}, errors.New("not used")
}

func (m *memStore) PutSession(_ context.Context, s identity.Session, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	m.writes++
	return nil
}

func (m *memStore) GetSession(_ context.Context, id string) (identity.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return identity.Session{}, errors.New("not found")
	}
	return s, nil
}

func (m *memStore) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	m.writes++
	return nil
}

// ListSessions is identity.SessionStore's (console P0-2); the CSRF suite never lists sessions.
func (m *memStore) ListSessions(context.Context, string, string) ([]identity.Session, error) {
	return nil, errors.New("not used")
}

// EachSession is identity.SessionStore's (console P0-2); the CSRF suite never revokes sessions.
func (m *memStore) EachSession(context.Context, string, string, func(identity.Session) error) error {
	return errors.New("not used")
}

// RefreshSession writes back a session that is still stored (console P0-2), as PutSession does.
func (m *memStore) RefreshSession(_ context.Context, s identity.Session, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.ID]; !ok {
		return identity.ErrSessionGone
	}
	m.sessions[s.ID] = s
	m.writes++
	return nil
}

func (m *memStore) PutOpaque(_ context.Context, key, value string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opaque[key] = value
	m.writes++
	return nil
}

func (m *memStore) GetOpaque(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.opaque[key]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

type auditSink struct {
	mu      sync.Mutex
	records []identity.AuditRecord
}

func (a *auditSink) Record(_ context.Context, rec identity.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.records = append(a.records, rec)
	return nil
}

func (a *auditSink) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.records)
}

func randomToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func newSession(t *testing.T, tenant, principal string) identity.Session {
	t.Helper()
	now := time.Now().UTC()
	return identity.Session{
		ID: randomToken(t), TenantID: tenant, PrincipalID: principal,
		Issuer: "fixture", Subject: "fixture-subject", CSRF: randomToken(t),
		CreatedAt: now, AbsoluteExpiry: now.Add(time.Hour), IdleExpiry: now.Add(15 * time.Minute),
	}
}

func resolve(t *testing.T, symbol string, victim, other identity.Session, pick func(identity.Session) string) (string, bool) {
	t.Helper()
	switch symbol {
	case "valid":
		return pick(victim), true
	case "other_session":
		return pick(other), true
	case "wrong":
		return randomToken(t), true
	case "empty":
		return "", true
	case "absent":
		return "", false
	}
	t.Fatalf("unknown symbol %q", symbol)
	return "", false
}

const (
	tenantA    = "01999999-0000-7000-8000-00000000000a"
	principalA = "01999999-0000-7000-8000-0000000000a1"
	principalB = "01999999-0000-7000-8000-0000000000a2"
)

// runCSRFSuite runs every fixture case against a fresh victim session in the
// given store, over real HTTP, and asserts status, ErrorV1 code, and that no
// rejected request mutates state (session kept, no audit, no cookie clearing).
// storeWrites reports the store's mutation counter (-1 when not observable).
func runCSRFSuite(t *testing.T, store identity.SessionStore, storeWrites func() int) {
	t.Helper()
	fx := loadCSRFFixture(t)
	for _, c := range fx.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ctx := context.Background()
			audit := &auditSink{}
			srv := httptest.NewServer(identity.NewHandler(identity.Config{PublicBase: func() string { return "https://app.example.test" }},
				identity.Deps{Store: store, Audit: audit, Clock: identity.SystemClock()}))
			defer srv.Close()
			victim := newSession(t, tenantA, principalA)
			other := newSession(t, tenantA, principalB)
			for _, s := range []identity.Session{victim, other} {
				if err := store.PutSession(ctx, s, time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			before := storeWrites()
			csrfValue, _ := resolve(t, "valid", victim, other, func(s identity.Session) string { return s.CSRF })
			target := srv.URL + fx.Target.Path
			if c.CSRFQuery {
				target += "?" + url.Values{"csrf": {csrfValue}, "csrf_token": {csrfValue}, "X-CSRF-Token": {csrfValue}}.Encode()
			}
			var body io.Reader
			if c.CSRFForm {
				body = strings.NewReader(url.Values{"csrf": {csrfValue}, "csrf_token": {csrfValue}, "X-CSRF-Token": {csrfValue}}.Encode())
			}
			req, err := http.NewRequest(fx.Target.Method, target, body)
			if err != nil {
				t.Fatal(err)
			}
			if c.CSRFForm {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			req.Header.Set("Origin", "https://attacker.example.net")
			if v, ok := resolve(t, c.SessionCookie, victim, other, func(s identity.Session) string { return s.ID }); ok {
				req.AddCookie(&http.Cookie{Name: "ag_session", Value: v})
			}
			if v, ok := resolve(t, c.CSRFCookie, victim, other, func(s identity.Session) string { return s.CSRF }); ok {
				req.AddCookie(&http.Cookie{Name: "ag_csrf", Value: v})
			}
			if v, ok := resolve(t, c.CSRFHeader, victim, other, func(s identity.Session) string { return s.CSRF }); ok {
				req.Header["X-Csrf-Token"] = []string{v}
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != c.WantStatus {
				t.Fatalf("status = %d, want %d body=%s", resp.StatusCode, c.WantStatus, raw)
			}
			_, getErr := store.GetSession(ctx, victim.ID)
			if c.WantSessionIntact {
				errV1, err := contracts.ParseErrorJSON(raw)
				if err != nil {
					t.Fatalf("rejection is not ErrorV1: %v body=%s", err, raw)
				}
				if errV1.GetCode().String() != c.WantCode || errV1.GetRequestId() == "" {
					t.Fatalf("code = %s request_id=%q, want %s", errV1.GetCode(), errV1.GetRequestId(), c.WantCode)
				}
				if strings.Contains(string(raw), victim.CSRF) || strings.Contains(string(raw), victim.ID) {
					t.Fatal("rejection echoes session material")
				}
				if getErr != nil {
					t.Fatalf("rejected request deleted the session: %v", getErr)
				}
				if n := audit.count(); n != 0 {
					t.Fatalf("rejected request emitted %d audit records", n)
				}
				if after := storeWrites(); before >= 0 && after != before {
					t.Fatalf("rejected request mutated the store (%d -> %d writes)", before, after)
				}
				if len(resp.Header.Values("Set-Cookie")) != 0 {
					t.Fatalf("rejected request changed cookies: %v", resp.Header.Values("Set-Cookie"))
				}
			} else {
				if getErr == nil {
					t.Fatal("positive control did not revoke the session")
				}
				if n := audit.count(); n != 1 {
					t.Fatalf("positive control emitted %d audit records, want 1", n)
				}
				if len(resp.Header.Values("Set-Cookie")) != 2 {
					t.Fatalf("positive control cleared cookies %v, want session and csrf", resp.Header.Values("Set-Cookie"))
				}
			}
			if _, err := store.GetSession(ctx, other.ID); err != nil {
				t.Fatalf("another session was affected: %v", err)
			}
			_ = store.DeleteSession(ctx, other.ID)
			_ = store.DeleteSession(ctx, victim.ID)
		})
	}
}

// TestMissingCSRFCookieRejected: a cookie-session mutation without the
// matching X-CSRF-Token header is rejected 403 (401 without a session) and
// changes nothing; the valid-token control proves the harness sees mutation.
func TestMissingCSRFCookieRejected(t *testing.T) {
	store := newMemStore()
	runCSRFSuite(t, store, func() int {
		store.mu.Lock()
		defer store.mu.Unlock()
		return store.writes
	})
}
