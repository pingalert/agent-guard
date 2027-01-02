package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// TestRoleMappingRoutesComposed: the composed control-api serves the role-mapping routes behind the session chain:
// an auditor session reads its own tenant's mapping and the install's bootstrap group, never tenant B's; a reviewer
// session is 403; no session is 401; a composition whose store is down answers 503.
func TestRoleMappingRoutesComposed(t *testing.T) {
	store := rolemap.NewMemoryStore("platform-bootstrap")
	for tenant, group := range map[string]string{tenantA: "platform-admins", tenantB: "b-admins"} {
		if ok, err := store.SeedIfEmpty(context.Background(), tenant, rolemap.Document{Groups: map[string]string{group: "admin"}}); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	const sessReviewer = "session-reviewer"
	comp, _, _ := testComposition(t, func(d *deps) {
		d.cfg.bootstrapAdminGroup = "platform-bootstrap"
		d.roleMaps = rolemap.NewCache(store, "platform-bootstrap", rolemap.CacheTTL, nil)
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "audit"),
			liveSession(sessReviewer, tenantA, principalA, csrfA, "readers"))
	})
	for _, path := range []string{"/v1/identity/role-mapping", "/v1/identity/role-mapping/history"} {
		w := do(comp.handler, sessionRequest(http.MethodGet, path, "", ""))
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("auditor %s = %d %s", path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		body := w.Body.String()
		if !strings.Contains(body, "platform-admins") || strings.Contains(body, "b-admins") {
			t.Fatalf("auditor %s reads another tenant or not its own: %s", path, body)
		}
		if path == "/v1/identity/role-mapping" && out["bootstrap_admin_group"] != "platform-bootstrap" {
			t.Fatalf("bootstrap group: %s", body)
		}
		reviewer := sessionRequest(http.MethodGet, path, "", "")
		reviewer.Header.Del("Cookie")
		reviewer.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessReviewer})
		if w := do(comp.handler, reviewer); w.Code != http.StatusForbidden {
			t.Fatalf("reviewer %s = %d %s", path, w.Code, w.Body.String())
		}
		anonymous := sessionRequest(http.MethodGet, path, "", "")
		anonymous.Header.Del("Cookie")
		if w := do(comp.handler, anonymous); w.Code != http.StatusUnauthorized {
			t.Fatalf("no session %s = %d %s", path, w.Code, w.Body.String())
		}
	}
	store.Fail = context.DeadlineExceeded
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/identity/role-mapping", "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("store down = %d %s", w.Code, w.Body.String())
	}
}

// TestMakerCheckerWiresRoleMappings: the composed maker-checker service writes role_mapping changes through this
// replica's role-mapping cache with the install's bootstrap admin group.
func TestMakerCheckerWiresRoleMappings(t *testing.T) {
	_, d, _ := testComposition(t, func(d *deps) { d.cfg.bootstrapAdminGroup = "platform-bootstrap" })
	d.temporal = &temporalDeps{taskQueue: "platform-workflows"}
	svc, err := d.makerChecker()
	if err != nil {
		t.Fatal(err)
	}
	if group, ok := svc.RoleMappingsConfigured(); !ok || group != "platform-bootstrap" {
		t.Fatalf("maker-checker role mappings: %q %t", group, ok)
	}
}
