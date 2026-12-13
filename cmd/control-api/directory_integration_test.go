//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// TestPrincipalDirectory: GET /v1/principals lists the tenant's active users only, by
// principal id and paged, with no role, group or external id, and never another tenant's.
func TestPrincipalDirectory(t *testing.T) {
	admin, _, app := cxPostgres(t)
	insert := func(tenant, id, kind, user, name string, active bool) {
		t.Helper()
		if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
			VALUES ($1, $2, $7, $3, $4, $5, $6)`, id, tenant, kind, user, name, active, "ext-"+id); err != nil {
			t.Fatal(err)
		}
	}
	id := func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000d0%02x", n) }
	insert(tenantA, id(1), "user", "avery", "Avery Stone", true)
	insert(tenantA, id(2), "user", "olivia", "Olivia Park", true)
	insert(tenantA, id(3), "user", "gone", "Gone Person", false)
	insert(tenantA, id(4), "group", "", "Admins", true)
	insert(tenantA, id(5), "user", "sam", "", true)
	insert(tenantB, id(9), "user", "other", "Other Tenant", true)

	h := directory.NewHandler(directory.NewService(app))
	callAs := func(role, tenant, target string) (int, directory.Page) {
		t.Helper()
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = audit.WithVerifiedIdentity(ctx, role, id(1))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
		var page directory.Page
		_ = json.Unmarshal(w.Body.Bytes(), &page)
		return w.Code, page
	}
	call := func(tenant, target string) (int, directory.Page) { return callAs("operator", tenant, target) }
	// A role without agent.manage or entitlement.manage sees names but no login key.
	if code, page := callAs("auditor", tenantA, "/v1/principals?limit=2"); code != 200 || len(page.Items) != 2 ||
		page.Items[0].DisplayName != "Avery Stone" || page.Items[0].UserName != "" || page.Items[1].UserName != "" {
		t.Fatalf("auditor: %d %+v", code, page)
	}
	code, page := call(tenantA, "/v1/principals?limit=2")
	if code != 200 || len(page.Items) != 2 || page.Items[0].PrincipalID != id(1) || page.Items[1].PrincipalID != id(2) ||
		page.Items[0].DisplayName != "Avery Stone" || page.Items[0].UserName != "avery" || page.NextCursor == nil || *page.NextCursor != id(2) {
		t.Fatalf("page 1: %d %+v", code, page)
	}
	code, page = call(tenantA, "/v1/principals?limit=2&cursor="+*page.NextCursor)
	if code != 200 || len(page.Items) != 1 || page.Items[0].PrincipalID != id(5) || page.Items[0].DisplayName != "" || page.NextCursor != nil {
		t.Fatalf("page 2 (the deactivated user and the group are not listed): %d %+v", code, page)
	}
	if code, page = call(tenantB, "/v1/principals"); code != 200 || len(page.Items) != 1 || page.Items[0].PrincipalID != id(9) {
		t.Fatalf("tenant B: %d %+v", code, page)
	}
	if code, page = call("01999999-0000-7000-8000-0000000e0eff", "/v1/principals"); code != 200 || len(page.Items) != 0 || page.Items == nil {
		t.Fatalf("empty tenant: %d %+v", code, page)
	}
}

// TestPrincipalDirectoryGroups: ?kind=group lists the tenant's active SCIM groups only
// (not users, inactive groups or another tenant's groups), each with no user_name and no members, paged; the
// default listing still holds no group.
func TestPrincipalDirectoryGroups(t *testing.T) {
	admin, _, app := cxPostgres(t)
	id := func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000e0%02x", n) }
	insert := func(tenant, pid, kind, user, name string, active bool, members ...string) {
		t.Helper()
		if members == nil {
			members = []string{}
		}
		if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active, members)
			VALUES ($1, $2, $7, $3, $4, $5, $6, $8::uuid[])`, pid, tenant, kind, user, name, active, "ext-"+pid, pq.Array(members)); err != nil {
			t.Fatal(err)
		}
	}
	insert(tenantA, id(1), "user", "avery", "Avery Stone", true)
	insert(tenantA, id(2), "group", "", "Payments owners", true, id(1))
	insert(tenantA, id(3), "group", "", "Retired owners", false, id(1))
	insert(tenantA, id(4), "group", "", "Support owners", true)
	insert(tenantA, id(5), "group", "", "Risk owners", true, id(1))
	insert(tenantB, id(9), "group", "", "Other tenant owners", true)

	h := directory.NewHandler(directory.NewService(app))
	call := func(tenant, target string) (int, string, directory.Page) {
		t.Helper()
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = audit.WithVerifiedIdentity(ctx, "admin", id(1))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
		var page directory.Page
		_ = json.Unmarshal(w.Body.Bytes(), &page)
		return w.Code, w.Body.String(), page
	}
	code, raw, page := call(tenantA, "/v1/principals?kind=group&limit=2")
	if code != 200 || len(page.Items) != 2 || page.Items[0].PrincipalID != id(2) || page.Items[1].PrincipalID != id(4) ||
		page.Items[0].DisplayName != "Payments owners" || page.NextCursor == nil || *page.NextCursor != id(4) {
		t.Fatalf("groups page 1: %d %s", code, raw)
	}
	if strings.Contains(raw, "user_name") || strings.Contains(raw, "members") || strings.Contains(raw, id(1)) {
		t.Fatalf("a group item carries a user name or members: %s", raw)
	}
	code, raw, page = call(tenantA, "/v1/principals?kind=group&limit=2&cursor="+*page.NextCursor)
	if code != 200 || len(page.Items) != 1 || page.Items[0].PrincipalID != id(5) || page.NextCursor != nil {
		t.Fatalf("groups page 2 (the inactive group is not listed): %d %s", code, raw)
	}
	if code, raw, page = call(tenantB, "/v1/principals?kind=group"); code != 200 || len(page.Items) != 1 || page.Items[0].PrincipalID != id(9) {
		t.Fatalf("tenant B groups: %d %s", code, raw)
	}
	if code, raw, page = call(tenantA, "/v1/principals"); code != 200 || len(page.Items) != 1 || page.Items[0].PrincipalID != id(1) {
		t.Fatalf("the default listing holds a group: %d %s", code, raw)
	}
	if code, raw, _ = call(tenantA, "/v1/principals?kind=agent"); code != 400 {
		t.Fatalf("kind=agent: %d %s", code, raw)
	}
}
