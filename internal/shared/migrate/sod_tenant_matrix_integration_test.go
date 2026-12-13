//go:build integration

package migrate

// governance 0045: change requests recorded before the upgrade are kept as they are and
// every tenant starts at the platform floor (no tenant matrix row), the change request kind sod_matrix is
// admitted, sod_tenant_matrices and sod_change_request_approvals have forced row level security, tenancy_app may
// read and insert but never update or delete either table, and both guard triggers exist. The down and up
// scripts run as raw SQL.

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// sodMatrixMigration is this change's governance migration (the controller may renumber it).
const sodMatrixMigration = 45

// matrixPend is a change request pending across the upgrade.
const matrixPend = "01970000-0000-7000-8000-0000000045c1"

// TestSoDTenantMatrixMigration: a database one governance migration before this one, holding a pending change
// request, upgrades; the request is unchanged, no tenant has a matrix, and the tables, grants and triggers
// are as P-1 says.
func TestSoDTenantMatrixMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version < sodMatrixMigration)
	})
	if ledgerHas(ctx, t, db, "governance", sodMatrixMigration) || !ledgerHas(ctx, t, db, "governance", sodMatrixMigration-1) {
		t.Fatalf("fixture is not at governance %d", sodMatrixMigration-1)
	}
	if err := insertSodRow(ctx, db, sodRow{id: matrixPend, kind: "policy_change", makerRole: "admin", state: "pending", execution: "waiting"}); err != nil {
		t.Fatalf("pending request: %v", err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over a pending request: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", sodMatrixMigration) {
		t.Fatalf("ledger lacks governance %d", sodMatrixMigration)
	}
	if s, c, e, _ := rowState(ctx, t, db, matrixPend); s != "pending" || c != "" || e != "waiting" {
		t.Fatalf("pending request after the upgrade: %s %q %s", s, c, e)
	}
	var matrices, approvals int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sod_tenant_matrices), (SELECT count(*) FROM sod_change_request_approvals)`).
		Scan(&matrices, &approvals); err != nil {
		t.Fatal(err)
	}
	if matrices != 0 || approvals != 0 {
		t.Fatalf("after the upgrade: %d matrices, %d approvals; want none (every tenant at the floor)", matrices, approvals)
	}
	kindCheck := func() string {
		t.Helper()
		var def string
		if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'sod_change_requests_kind'`).Scan(&def); err != nil {
			t.Fatal(err)
		}
		return def
	}
	if def := kindCheck(); !strings.Contains(def, "'sod_matrix'") || !strings.Contains(def, "'tool_attributes'") {
		t.Fatalf("sod_change_requests_kind = %s, want sod_matrix and tool_attributes", def)
	}
	for _, table := range []string{"sod_tenant_matrices", "sod_change_request_approvals"} {
		var enabled, forced bool
		if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`, table).Scan(&enabled, &forced); err != nil {
			t.Fatal(err)
		}
		if !enabled || !forced {
			t.Fatalf("%s rls %t forced %t, want both true", table, enabled, forced)
		}
		for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false} {
			var got bool
			if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', $1, $2)`, table, privilege).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("tenancy_app %s on %s = %t, want %t", privilege, table, got, want)
			}
		}
		var trigger int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname = $1 AND tgrelid = $2::regclass`, table+"_guard", table).
			Scan(&trigger); err != nil {
			t.Fatal(err)
		}
		if trigger != 1 {
			t.Fatalf("%s_guard triggers = %d, want 1", table, trigger)
		}
	}

	// The down script, then the up script, as raw SQL (Runner.Down refuses every module down).
	name := fmt.Sprintf("sql/modules/governance/%04d_sod_tenant_matrices", sodMatrixMigration)
	for _, step := range []struct {
		file    string
		present bool
	}{{name + ".down.sql", false}, {name + ".up.sql", true}} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var tables int
		if err = db.QueryRowContext(ctx, `SELECT (to_regclass('public.sod_tenant_matrices') IS NOT NULL)::int
			+ (to_regclass('public.sod_change_request_approvals') IS NOT NULL)::int`).Scan(&tables); err != nil {
			t.Fatal(err)
		}
		if (tables == 2) != step.present || (tables == 0) == step.present || strings.Contains(kindCheck(), "'sod_matrix'") != step.present {
			t.Fatalf("after %s: %d tables, kind CHECK %s; want present %t", step.file, tables, kindCheck(), step.present)
		}
	}
}
