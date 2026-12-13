package audit

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterComposesTrailAndPrivilegedReadAlert(t *testing.T) {
	mux := http.NewServeMux()
	var trailMounted, alertWrapped bool
	err := Register(mux, nil, Registrars{
		Trail: func(m *http.ServeMux, _ *sql.DB) {
			trailMounted = true
			m.HandleFunc("GET /api/v1/agents/{id}/evidence-trail", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
		},
		PrivilegedReadAlert: func(_ *sql.DB, next http.Handler) http.Handler {
			alertWrapped = true
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Alert", "wrapped")
				next.ServeHTTP(w, r)
			})
		},
	})
	if err != nil || !trailMounted || !alertWrapped {
		t.Fatalf("register err=%v trail=%v alert=%v", err, trailMounted, alertWrapped)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit-events", nil))
	// The unchanged P0 handler answers (401 without a verified identity) behind the alert.
	if w.Code != http.StatusUnauthorized || w.Header().Get("X-Alert") != "wrapped" {
		t.Fatalf("audit-events status=%d alert=%q", w.Code, w.Header().Get("X-Alert"))
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/agents/x/evidence-trail", nil))
	if w.Code != http.StatusTeapot {
		t.Fatalf("trail status=%d", w.Code)
	}
}

func TestRegisterRejectsMissingRegistrar(t *testing.T) {
	trail := func(*http.ServeMux, *sql.DB) {}
	alert := func(_ *sql.DB, next http.Handler) http.Handler { return next }
	for name, r := range map[string]Registrars{"no-trail": {PrivilegedReadAlert: alert}, "no-alert": {Trail: trail}, "nil-wrap": {Trail: trail, PrivilegedReadAlert: func(*sql.DB, http.Handler) http.Handler { return nil }}} {
		mux := http.NewServeMux()
		if err := Register(mux, nil, r); !errors.Is(err, ErrRegistrarMissing) {
			t.Fatalf("%s: err=%v", name, err)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit-events", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s: partial composition mounted a route: %d", name, w.Code)
		}
	}
}

func TestVerifiedIdentityFromOnlyTrustsContext(t *testing.T) {
	if _, _, ok := VerifiedIdentityFrom(context.Background()); ok {
		t.Fatal("empty context verified")
	}
	if _, _, ok := VerifiedIdentityFrom(WithVerifiedIdentity(context.Background(), "auditor", "not-a-uuid")); ok {
		t.Fatal("non-UUIDv7 principal verified")
	}
	role, principal, ok := VerifiedIdentityFrom(WithVerifiedIdentity(context.Background(), "auditor", "01999999-0000-7000-8000-00000000a001"))
	if !ok || role != "auditor" || principal != "01999999-0000-7000-8000-00000000a001" {
		t.Fatalf("identity = %q %q %v", role, principal, ok)
	}
}
