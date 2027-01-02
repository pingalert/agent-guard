package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const providerTenant = "01900000-0000-7000-8000-00000000000a"

func providerRequest(t *testing.T, role string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/v1/identity/provider", nil)
	if role == "" {
		return r
	}
	ctx, err := tenancy.WithTenant(r.Context(), providerTenant)
	if err != nil {
		t.Fatal(err)
	}
	return r.WithContext(audit.WithVerifiedIdentity(ctx, role, "01900000-0000-7000-8000-0000000000a1"))
}

// TestProviderFacts: a fact never written (the store's not found) and a fact that is not a time read null; a
// recorded time reads in UTC, whole seconds; a store that cannot answer is an error (503), never null.
func TestProviderFacts(t *testing.T) {
	store := newHealthStore()
	store.opaque[HealthLastLoginKey] = "2026-12-20T11:11:12.987654+01:00"
	store.opaque[HealthLastSCIMKey] = "placeholder"
	ctx := context.Background()
	if got, err := providerFact(ctx, store, HealthLastLoginKey); err != nil || got == nil || *got != "2026-12-20T10:11:12Z" {
		t.Fatalf("recorded sign-in = %v %v, want 2026-12-20T10:11:12Z", got, err)
	}
	if got, err := providerFact(ctx, store, HealthLastSCIMKey); err != nil || got != nil {
		t.Fatalf("a fact that is not a time = %v %v, want null", got, err)
	}
	if got, err := providerFact(ctx, store, HealthLastGroupsKey); err != nil || got != nil {
		t.Fatalf("a fact never written = %v %v, want null", got, err)
	}
	if got, err := providerFact(ctx, nil, HealthLastLoginKey); err != nil || got != nil {
		t.Fatalf("no store = %v %v, want null", got, err)
	}
	store.failKey = HealthLastLoginKey
	if got, err := providerFact(ctx, store, HealthLastLoginKey); err == nil {
		t.Fatalf("a failing store = %v, want an error", got)
	}
}

// TestProviderHandler: 401 without a verified identity and 403 without entitlement.manage, reading nothing; an admin
// gets the view (an unknown protocol and the SCIM base URL of an install without SCIM read null); a store that
// cannot answer (for either fact) and a missing health status are 503; any other path is 404. Every answer is
// no-store.
func TestProviderHandler(t *testing.T) {
	store := newHealthStore()
	cfg := ProviderConfig{Protocol: "placeholder", Issuer: "https://idp.example/placeholder", ClientID: "placeholder-client-id",
		SCIMBaseURL: "https://scim.example/scim/v2", Store: store, Health: NewHealthStatus(HealthConfig{Store: store})}
	h := NewProviderHandler(cfg)
	for role, want := range map[string]int{"": http.StatusUnauthorized, "operator": http.StatusForbidden, "auditor": http.StatusForbidden} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, providerRequest(t, role))
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("role %q: %d %q, want %d", role, w.Code, w.Header().Get("Cache-Control"), want)
		}
	}
	if store.reads() != 0 {
		t.Fatalf("%d facts read for refused callers", store.reads())
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, providerRequest(t, "admin"))
	var view ProviderView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || w.Code != http.StatusOK || view.Protocol != nil || view.SCIMBaseURL != nil ||
		view.Issuer == nil || len(view.Checks) != 4 || strings.Contains(w.Body.String(), "remedy") {
		t.Fatalf("admin view: %d %s %v", w.Code, w.Body, err)
	}
	for name, broken := range map[string]ProviderConfig{
		"store fails":       {Store: &healthStore{failGet: true}, Health: cfg.Health},
		"second fact fails": {Store: &healthStore{failKey: HealthLastSCIMKey}, Health: cfg.Health},
		"no status":         {Store: store},
	} {
		w := httptest.NewRecorder()
		NewProviderHandler(broken).ServeHTTP(w, providerRequest(t, "admin"))
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAVAILABLE") {
			t.Fatalf("%s: %d %s, want 503", name, w.Code, w.Body)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/identity/provider/other", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("other path: %d", w.Code)
	}
}
