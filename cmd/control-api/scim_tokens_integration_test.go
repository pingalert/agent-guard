//go:build integration

// SCIM tokens minted through the composed control API (PostgreSQL 18.6, Valkey) authenticate the
// SCIM routes, and stop at rotation and revocation.

package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

const itScimBaseURL = "https://scim.example.invalid/scim/v2"

// TestScimTokenEndToEnd : an admin session mints a token; that bearer passes SCIM auth; a rotation stops the
// old bearer, a DELETE the new one; another tenant gets 404, a non-admin 403; a write without CSRF is refused by the
// chain. The 201 names the configured SCIM base URL.
func TestScimTokenEndToEnd(t *testing.T) {
	fx := newSCIMFx(t, func(d *deps) { d.cfg.scimBaseURL = itScimBaseURL })
	for _, s := range []struct{ id, tenant, principal, csrf, group string }{
		{sessionA, tenantA, principalA, csrfA, "admins"}, {sessReviewer, tenantA, itReviewer, csrfR, "readers"},
		{sessB, tenantB, itAdminB, csrfB, "admins"},
	} {
		fx.putSession(t, liveSession(s.id, s.tenant, s.principal, s.csrf, s.group))
	}
	const path = "/v1/identity/scim-tokens"
	create := func(body string) (int, map[string]string) {
		r := fx.call(t, http.MethodPost, path, body, sessionA, csrfA, "")
		out := map[string]string{}
		_ = json.Unmarshal([]byte(r.body), &out)
		return r.code, out
	}
	admitted := func(token string) bool {
		t.Helper()
		switch r := fx.scim(t, http.MethodGet, "/scim/v2/Users"+"/"+principalA, "", token); r.code {
		case http.StatusNotFound:
			return true
		case http.StatusUnauthorized:
			return false
		default:
			t.Fatalf("scim probe = %d %s", r.code, r.body)
			return false
		}
	}
	code, first := create(`{"label":"Okta production"}`)
	if code == http.StatusNotFound || code == http.StatusServiceUnavailable {
		t.Fatalf("token route not mounted: create = %d", code)
	}
	if code != http.StatusCreated || first["token"] == "" {
		t.Fatalf("create = %d %v", code, first)
	}
	if first["scim_base_url"] != itScimBaseURL {
		t.Fatalf("scim base url missing: %q", first["scim_base_url"])
	}
	if !admitted(first["token"]) {
		t.Fatal("token route: a minted token was refused by SCIM")
	}
	code, second := create(`{"label":"Okta rotated","replaces":"` + first["id"] + `"}`)
	if code != http.StatusCreated {
		t.Fatalf("rotation = %d", code)
	}
	if admitted(first["token"]) || !admitted(second["token"]) {
		t.Fatal("after rotation the old bearer must be refused and the new one admitted")
	}
	if r := fx.call(t, http.MethodDelete, path+"/"+second["id"], "", sessB, csrfB, ""); r.code != http.StatusNotFound {
		t.Fatalf("other tenant's DELETE = %d", r.code)
	}
	if r := fx.call(t, http.MethodGet, path, "", sessReviewer, "", ""); r.code != http.StatusForbidden {
		t.Fatalf("non-admin GET = %d", r.code)
	}
	if r := fx.call(t, http.MethodPost, path, `{"label":"no csrf"}`, sessionA, "", ""); r.code != http.StatusForbidden {
		t.Fatalf("create without CSRF = %d %s", r.code, r.body)
	}
	if r := fx.call(t, http.MethodDelete, path+"/"+second["id"], "", sessionA, "", ""); r.code != http.StatusForbidden {
		t.Fatalf("DELETE without CSRF = %d %s", r.code, r.body)
	}
	if !admitted(second["token"]) {
		t.Fatal("a DELETE without CSRF revoked the token")
	}
	if r := fx.call(t, http.MethodDelete, path+"/"+second["id"], "", sessionA, csrfA, ""); r.code != http.StatusNoContent {
		t.Fatalf("DELETE = %d", r.code)
	}
	if admitted(second["token"]) {
		t.Fatal("a revoked token still authenticates")
	}
}
