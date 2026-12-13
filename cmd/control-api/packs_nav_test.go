package main

// GET /api/v1/packs keeps the anonymous local body and
// answers an identified request with the tenant's enabled pack ids through the human chain.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

func packIDs(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	var body struct {
		Packs []map[string]any `json:"packs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("not a pack list (%d): %s", w.Code, w.Body.String())
	}
	ids := []string{}
	for _, p := range body.Packs {
		if len(p) != 2 || p["enabled"] != true {
			t.Fatalf("tenant view item %v is not exactly {pack_id, enabled:true}", p)
		}
		ids = append(ids, p["pack_id"].(string))
	}
	return ids
}

func localPacksComposition(t *testing.T, local bool) (*composition, *entDriver) {
	t.Helper()
	env := map[string]string{"CONTROL_API_AUDIT_TRAIL": "enabled"}
	resolved, install, err := resolveInstall(allInstall(), local, envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	comp, _, ents := testComposition(t, func(d *deps) {
		d.cfg.local = local
		d.resolved = resolved
		d.install = install
	})
	return comp, ents
}

func TestPacksRouteAnonymousLocalLegacy(t *testing.T) {
	resolved, err := (kernel.Registry{Packs: []kernel.Pack{navPack{}}, Entitlements: kernel.Entitlements{"agp.policy": kernel.PackEnabled}}).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	legacy := httptest.NewRecorder()
	packsHandler(resolved, true).ServeHTTP(legacy, httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil))
	comp, _, _ := testComposition(t, func(d *deps) { d.cfg.local = true; d.resolved = resolved })
	for name, mutate := range map[string]func(*http.Request){
		"anonymous":    func(*http.Request) {},
		"other cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "ag_csrf", Value: "x"}) },
		"other header": func(r *http.Request) { r.Header.Set(localRoleHeader, "admin") },
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil)
		mutate(r)
		w := do(comp.handler, r)
		if w.Code != http.StatusOK || w.Body.String() != legacy.Body.String() || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %q, want the legacy body %q", name, w.Code, w.Body.String(), legacy.Body.String())
		}
	}
	if legacy.Body.String() != `{"packs":[]}`+"\n" {
		t.Fatalf("legacy body changed: %s", legacy.Body.String())
	}
}

func TestPacksRouteIdentifiedUsesTenantView(t *testing.T) {
	comp, ents := localPacksComposition(t, true)
	ents.set(tenantA, "agp.policy", "enabled")
	ents.set(tenantA, "agp.identity", "licensed")
	ents.set(tenantA, "agp.core", "off")
	want := []string{"agp.policy", "audit-trail"}
	session := sessionRequest(http.MethodGet, "/api/v1/packs", "", "")
	if w := do(comp.handler, session); w.Code != http.StatusOK || !reflect.DeepEqual(packIDs(t, w), want) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("session tenant view = %d %s", w.Code, w.Body.String())
	}
	mock := httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil)
	mock.Header.Set(localTenantHeader, tenantA)
	mock.Header.Set(localPrincipalHeader, principalA)
	mock.Header.Set(localRoleHeader, "reviewer")
	if w := do(comp.handler, mock); w.Code != http.StatusOK || !reflect.DeepEqual(packIDs(t, w), want) {
		t.Fatalf("local identity tenant view = %d %s", w.Code, w.Body.String())
	}
	// Identified but not authenticated: never the anonymous body.
	for name, mutate := range map[string]func(*http.Request){
		"unknown session":       func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "no-such-session"}) },
		"bearer":                func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
		"half a local identity": func(r *http.Request) { r.Header.Set(localTenantHeader, tenantA) },
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil)
		mutate(r)
		if w := do(comp.handler, r); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401 through the chain", name, w.Code, w.Body.String())
		}
	}
}

func TestPacksRouteNonLocalRequiresIdentity(t *testing.T) {
	comp, ents := localPacksComposition(t, false)
	ents.set(tenantA, "agp.policy", "enabled")
	anon := do(comp.handler, httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil))
	if anon.Code != http.StatusUnauthorized || errorBody(t, anon)["code"] != "ERROR_CODE_V1_UNAUTHENTICATED" {
		t.Fatalf("non-local anonymous = %d %s", anon.Code, anon.Body.String())
	}
	mock := httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil)
	mock.Header.Set(localTenantHeader, tenantA)
	mock.Header.Set(localPrincipalHeader, principalA)
	mock.Header.Set(localRoleHeader, "admin")
	if w := do(comp.handler, mock); w.Code != http.StatusUnauthorized {
		t.Fatalf("non-local honored the mock identity: %d", w.Code)
	}
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/api/v1/packs", "", "")); w.Code != http.StatusOK ||
		!reflect.DeepEqual(packIDs(t, w), []string{"agp.policy", "audit-trail"}) {
		t.Fatalf("non-local session = %d %s", w.Code, w.Body.String())
	}
}

// Observability: an identified GET /api/v1/packs is counted under group "shared"; the anonymous
// local body is not a mounted chain route and is not counted.
func TestPacksRouteCounted(t *testing.T) {
	m := newCompositionMetrics()
	resolved, install, err := resolveInstall(allInstall(), true, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	comp, _, ents := testComposition(t, func(d *deps) { d.cfg.local = true; d.resolved = resolved; d.install = install; d.metrics = m })
	ents.set(tenantA, "agp.policy", "enabled")
	do(comp.handler, sessionRequest(http.MethodGet, "/api/v1/packs", "", ""))
	do(comp.handler, httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil))
	if got := metricValue(t, m, "control_api_requests_total", "group", planeShared); got != 1 {
		t.Fatalf("shared group count = %v, want 1 (the identified request only)", got)
	}
}

func TestTenantPacksBody(t *testing.T) {
	ctxA, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	enabled := []kernel.PackID{"agp.policy", "agp.core", "audit-trail", "agp.identity", "agp.a2a", "agp.local-preview"}
	states := map[kernel.PackID]kernel.PackState{"agp.policy": kernel.PackEnabled, "agp.core": kernel.PackLicensed, "agp.identity": kernel.PackEnabled, "agp.a2a": kernel.PackOff}
	var asked []kernel.PackID
	state := func(ctx context.Context, id kernel.PackID) (kernel.PackState, error) {
		if _, ok := tenancy.FromContext(ctx); !ok {
			return kernel.PackOff, tenancy.ErrTenantContextRequired
		}
		asked = append(asked, id)
		if s, ok := states[id]; ok {
			return s, nil
		}
		return kernel.PackOff, nil
	}
	installOnly := map[kernel.PackID]bool{"audit-trail": true, "agp.local-preview": true}
	serve := func(h http.Handler, ctx context.Context) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/packs", nil).WithContext(ctx))
		return w
	}

	w := serve(tenantPacksHandler(enabled, installOnly, state), ctxA)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("tenant view = %d %v", w.Code, w.Header())
	}
	if got := packIDs(t, w); !reflect.DeepEqual(got, []string{"agp.identity", "agp.local-preview", "agp.policy", "audit-trail"}) {
		t.Fatalf("licensed or off included, unsorted, or install-only dropped: %v", got)
	}
	for _, id := range asked {
		if installOnly[id] {
			t.Fatalf("install-only pack %s consulted the tenant store", id)
		}
	}
	if w.Body.String() != `{"packs":[{"pack_id":"agp.identity","enabled":true},{"pack_id":"agp.local-preview","enabled":true},{"pack_id":"agp.policy","enabled":true},{"pack_id":"audit-trail","enabled":true}]}`+"\n" {
		t.Fatalf("body %s", w.Body.String())
	}
	if w := serve(tenantPacksHandler(nil, nil, state), ctxA); w.Code != http.StatusOK || w.Body.String() != `{"packs":[]}`+"\n" {
		t.Fatalf("empty tenant view = %d %s", w.Code, w.Body.String())
	}

	failing := func(_ context.Context, id kernel.PackID) (kernel.PackState, error) {
		if id == "agp.identity" {
			return kernel.PackOff, errors.New("store down")
		}
		return kernel.PackEnabled, nil
	}
	for name, h := range map[string]http.Handler{
		"store error": tenantPacksHandler(enabled, installOnly, failing),
		"nil store":   tenantPacksHandler(enabled, installOnly, nil),
	} {
		w := serve(h, ctxA)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
			t.Fatalf("%s body %s", name, w.Body.String())
		}
	}
	if w := serve(tenantPacksHandler(enabled, installOnly, state), context.Background()); w.Code != http.StatusUnauthorized ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("no tenant = %d", w.Code)
	}
}
