package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestCookieNamesAreAgentGuard pins the renamed session cookies (D-11: no alias): the human session is
// ag_session and the double-submit CSRF cookie is ag_csrf, and identity's own session route accepts a live session's
// token under ag_session only: under the old name it answers 401. control-api (cmd/control-api/identity.go) and the
// console (ui/lib/api/transport.ts) read the same names; scripts/release/test_names_runtime.py holds the three together.
func TestCookieNamesAreAgentGuard(t *testing.T) {
	if sessionCookie != "ag_session" || csrfCookie != "ag_csrf" {
		t.Fatalf("cookies %q and %q, want ag_session and ag_csrf", sessionCookie, csrfCookie)
	}
	now := time.Now().UTC()
	live := Session{ID: "live-session-token", TenantID: "tenant", PrincipalID: "principal", CreatedAt: now,
		AbsoluteExpiry: now.Add(time.Hour), IdleExpiry: now.Add(time.Hour)}
	handler := NewHandler(Config{}, Deps{Store: &oneSessionStore{session: live}})
	for cookie, want := range map[string]int{"ag_session": http.StatusOK, "eh" + "_session": http.StatusUnauthorized} {
		r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
		r.AddCookie(&http.Cookie{Name: cookie, Value: live.ID})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("GET /auth/session with only the %s cookie of a live session: %d, want %d", cookie, w.Code, want)
		}
	}
}

// oneSessionStore holds one live session; identity's session route reads it and refreshes its idle expiry.
type oneSessionStore struct {
	SessionStore
	session Session
}

func (s *oneSessionStore) GetSession(_ context.Context, id string) (Session, error) {
	if id != s.session.ID {
		return Session{}, ErrUnauthenticated
	}
	return s.session, nil
}

func (s *oneSessionStore) PutSession(_ context.Context, session Session, _ time.Duration) error {
	s.session = session
	return nil
}

func (s *oneSessionStore) RefreshSession(_ context.Context, session Session, _ time.Duration) error {
	s.session = session
	return nil
}
