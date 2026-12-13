//go:build integration

package main

import (
	"context"
	"testing"
)

// TestTenantNameFromOrganization: GET /auth/session's tenant name is the tenant's
// organization name, read under the tenant's own row-level security; another tenant and an
// unknown tenant read nothing.
func TestTenantNameFromOrganization(t *testing.T) {
	admin, _, app := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	if _, err := admin.Exec("UPDATE organizations SET name = ' Acme Research ' WHERE tenant_id = $1", tenantA); err != nil {
		t.Fatal(err)
	}
	d := &deps{db: app}
	ctx := context.Background()
	if got := d.tenantName(ctx, tenantA); got != "Acme Research" {
		t.Fatalf("tenant A name = %q", got)
	}
	if got := d.tenantName(ctx, tenantB); got != "org" {
		t.Fatalf("tenant B name = %q", got)
	}
	if got := d.tenantName(ctx, "01999999-0000-7000-8000-0000000e0eff"); got != "" {
		t.Fatalf("unknown tenant name = %q", got)
	}
	if got := (&deps{}).tenantName(ctx, tenantA); got != "" {
		t.Fatalf("no database name = %q", got)
	}
}
