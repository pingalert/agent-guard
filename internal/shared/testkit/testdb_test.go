//go:build integration

package testkit

import (
	"context"
	"database/sql"
	"regexp"
	"testing"
)

func TestTestDBCreatesTwoIsolatedTenants(t *testing.T) {
	ctx := context.Background()
	db, err := NewTestDB(ctx, "../../../docker-compose.test.yml")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	a, b := db.Tenants[0].ID, db.Tenants[1].ID
	if db.AppRole != "testkit_app" || db.MigrationVersion != 1 {
		t.Fatalf("unexpected role or test migration: %s %d", db.AppRole, db.MigrationVersion)
	}
	uuid7 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if a == b || !uuid7.MatchString(a) || !uuid7.MatchString(b) {
		t.Fatalf("invalid independent UUIDv7 tenants: %q %q", a, b)
	}
	for _, tenant := range []struct{ id, value string }{{a, "a"}, {b, "b"}} {
		if err := db.WithTenant(ctx, tenant.id, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO testkit_rows (tenant_id, value) VALUES ($1, $2)", tenant.id, tenant.value)
			return err
		}); err != nil {
			t.Fatalf("own-tenant INSERT denied: %v", err)
		}
	}
	for _, pair := range []struct{ own, foreign string }{{a, b}, {b, a}} {
		if err := db.WithTenant(ctx, pair.own, func(tx *sql.Tx) error {
			var role string
			var super, bypass bool
			if err := tx.QueryRowContext(ctx, "SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&role, &super, &bypass); err != nil {
				return err
			}
			if role != "testkit_app" || super || bypass {
				t.Fatalf("RLS exercised with privileged or wrong role: %q", role)
			}
			var own, foreign int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM testkit_rows WHERE tenant_id = $1", pair.own).Scan(&own); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM testkit_rows WHERE tenant_id = $1", pair.foreign).Scan(&foreign); err != nil {
				return err
			}
			if own != 1 || foreign != 0 {
				t.Errorf("tenant SELECT returned own=%d foreign=%d; want 1,0", own, foreign)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := db.WithTenant(ctx, pair.own, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO testkit_rows (tenant_id, value) VALUES ($1, 'foreign')", pair.foreign)
			return err
		}); err == nil {
			t.Fatal("cross-tenant INSERT allowed")
		}
	}
	if err := db.WithTenant(ctx, "", func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM testkit_rows").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			t.Errorf("unset context SELECT returned %d rows; want zero", count)
		}
		return nil
	}); err != nil {
		t.Fatalf("unset context SELECT visible: %v", err)
	}
	if err := db.WithTenant(ctx, "", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO testkit_rows (tenant_id, value) VALUES ($1, 'unset')", a)
		return err
	}); err == nil {
		t.Fatal("unset context INSERT allowed")
	}
}
