//go:build integration

package main

// the tenant view of GET /api/v1/packs over PostgreSQL. Tenant A
// (admin and reviewer sessions) sees every enabled pack, an explicit off row is excluded, tenant
// B sees none of A's packs, and an anonymous request outside local mode is 401.

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"testing"
)

func TestPacksRouteTenantViewIntegration(t *testing.T) {
	fx := newCompFx(t, false)
	ids := func(t *testing.T, resp itResp) []string {
		t.Helper()
		if resp.code != http.StatusOK {
			t.Fatalf("pack list = %d %s", resp.code, resp.body)
		}
		var body struct {
			Packs []struct {
				PackID  string `json:"pack_id"`
				Enabled bool   `json:"enabled"`
			} `json:"packs"`
		}
		if err := json.Unmarshal([]byte(resp.body), &body); err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, p := range body.Packs {
			if !p.Enabled {
				t.Fatalf("listed a pack that is not enabled: %s", resp.body)
			}
			out = append(out, p.PackID)
		}
		return out
	}
	all := []string{}
	for _, id := range fx.d.resolved.Enabled {
		all = append(all, string(id))
	}
	sort.Strings(all)
	if len(all) < 10 {
		t.Fatalf("resolved install has only %v", all)
	}
	for _, session := range []string{sessionA, sessReviewer} {
		if got := ids(t, fx.call(t, http.MethodGet, "/api/v1/packs", "", session, "", "")); !reflect.DeepEqual(got, all) {
			t.Fatalf("tenant A (%s) = %v, want %v", session, got, all)
		}
	}
	if got := ids(t, fx.call(t, http.MethodGet, "/api/v1/packs", "", sessB, "", "")); !reflect.DeepEqual(got, []string{}) {
		t.Fatalf("tenant B sees %v", got)
	}
	if _, err := fx.admin.Exec(`UPDATE entitlements SET state = 'off' WHERE tenant_id = $1 AND pack_id = 'agp.a2a'`, tenantA); err != nil {
		t.Fatal(err)
	}
	want := []string{}
	for _, id := range all {
		if id != "agp.a2a" {
			want = append(want, id)
		}
	}
	if got := ids(t, fx.call(t, http.MethodGet, "/api/v1/packs", "", sessionA, "", "")); !reflect.DeepEqual(got, want) {
		t.Fatalf("an off row was listed: %v", got)
	}
	if got := ids(t, fx.call(t, http.MethodGet, "/api/v1/packs", "", sessB, "", "")); !reflect.DeepEqual(got, []string{}) {
		t.Fatalf("tenant B sees %v after A's change", got)
	}
	if resp := fx.call(t, http.MethodGet, "/api/v1/packs", "", "", "", ""); resp.code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d %s", resp.code, resp.body)
	}
}
