//go:build integration

package main

// Console P0-3: the boot seeds the tenant role mappings from CONTROL_API_ROLE_MAP_FILE over PostgreSQL 18.6
// (tenancy_app), exactly as the binary boots: once per tenant without a row, never over a row, audited; the request
// path then resolves through the database.

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// TestBootSeedsRoleMappings (F11): the first boot seeds A, never B (a setup row); a second boot with another file
// changes nothing (the file is not read again into a tenant with a row).
func TestBootSeedsRoleMappings(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	if _, err := admin.Exec(`INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_by)
		VALUES ($1, 1, '{"groups":{"admins":"auditor"},"precedence":[]}', repeat('b', 64), 'setup', $2)`, tenantB, principalA); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":           "ci",
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", appDSN),
		"PLATFORM_ENTITLEMENTS_FILE":        writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":         writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin","readers":"reviewer"}}`),
		"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": "platform-bootstrap",
	}
	file := rolemap.Document{Groups: map[string]string{"admins": "admin", "readers": "reviewer"}}
	digest, err := file.Digest()
	if err != nil {
		t.Fatal(err)
	}
	state := func(tenant string) (rows, audits int, lastDigest string) {
		t.Helper()
		if err := admin.QueryRow(`SELECT count(*), coalesce(max(digest), '') FROM role_mappings WHERE tenant_id = $1`, tenant).Scan(&rows, &lastDigest); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'role_mapping.seeded'`, tenant).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		return rows, audits, lastDigest
	}
	boot := func() *boot {
		t.Helper()
		b, err := newBoot(context.Background(), envMap(env))
		if err != nil {
			t.Fatalf("boot refused: %v", err)
		}
		t.Cleanup(b.close)
		return b
	}

	b := boot()
	if rows, audits, got := state(tenantA); rows != 1 || audits != 1 || got != digest {
		t.Fatalf("tenant A after the boot: %d rows, %d audit rows, digest %s (want 1, 1, %s)", rows, audits, got, digest)
	}
	var source string
	var actor sql.NullString
	if err := admin.QueryRow(`SELECT source, created_by::text FROM role_mappings WHERE tenant_id = $1 AND revision = 1`, tenantA).Scan(&source, &actor); err != nil ||
		source != "seed" || actor.Valid {
		t.Fatalf("tenant A row: source %q actor %v (%v)", source, actor, err)
	}
	if rows, audits, got := state(tenantB); rows != 1 || audits != 0 || got == digest {
		t.Fatalf("tenant B was seeded over its setup row: %d rows, %d audit rows", rows, audits)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct {
		tenant string
		groups []string
		want   string
	}{
		{tenantA, []string{"admins"}, "admin"},
		{tenantA, []string{"readers"}, "reviewer"},
		{tenantB, []string{"admins"}, "auditor"},
		{tenantB, []string{"platform-bootstrap"}, "admin"},
	} {
		role, ok, err := b.deps.roleResolver().Resolve(ctx, tc.tenant, tc.groups)
		if err != nil || !ok || role != tc.want {
			t.Fatalf("%s %v resolved %q %v %v, want %s", tc.tenant, tc.groups, role, ok, err, tc.want)
		}
	}

	// A second boot with a different file seeds nothing and never reads the new document into a tenant with a row.
	writeFile(t, dir, "role-map.json", `{"groups":{"admins":"auditor"}}`)
	second := boot()
	if rows, audits, got := state(tenantA); rows != 1 || audits != 1 || got != digest {
		t.Fatalf("tenant A after a second boot with another file: %d rows, %d audit rows, digest %s (want 1, 1, %s)", rows, audits, got, digest)
	}
	if rows, audits, _ := state(tenantB); rows != 1 || audits != 0 {
		t.Fatalf("tenant B after a second boot: %d rows, %d audit rows", rows, audits)
	}
	if role, ok, err := second.deps.roleResolver().Resolve(ctx, tenantA, []string{"admins"}); err != nil || !ok || role != "admin" {
		t.Fatalf("tenant A's admins after the second boot: %q %v %v, want admin", role, ok, err)
	}
}
