package archive

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterTrailMountsBoundedRoute(t *testing.T) {
	if TrailRoute != "GET /api/v1/agents/{id}/evidence-trail" {
		t.Fatalf("TrailRoute = %q", TrailRoute)
	}
	mux := http.NewServeMux()
	RegisterTrail(mux, nil)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		// Mounted: an unauthenticated read is 401, not a missing route.
		{http.MethodGet, "/api/v1/agents/01999999-0000-7000-8000-00000000a0a1/evidence-trail?from=2026-09-01T00:00:00Z&to=2026-09-02T00:00:00Z", http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/agents/01999999-0000-7000-8000-00000000a0a1/evidence-trail", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/v1/agents/01999999-0000-7000-8000-00000000a0a1/evidence", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	RegisterTrail(nil, nil) // a nil mux is ignored, never a panic
}
