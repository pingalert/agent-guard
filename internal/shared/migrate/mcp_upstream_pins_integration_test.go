//go:build integration

package migrate

// governance 0047: a database at governance 46 holding a tool bound to an MCP server upgrades
// to 47 with no pinned definition and no quarantine (no backfill); both new tables have forced row level security,
// tenancy_app may only read and insert them, the guard and the two immutability triggers exist, and the down and
// up scripts run as raw SQL.

import (
	"context"
	"testing"
)

const (
	pinsTenant = "01970000-0000-7000-8000-0000000004a1"
	pinsTool   = "01970000-0000-7000-8000-0000000004b1"
)

// TestMCPUpstreamPinsMigration: governance 46 to 47 over a bound tool; tables, grants and triggers; down and up.
func TestMCPUpstreamPinsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 46)
	})
	if ledgerHas(ctx, t, db, "governance", 47) || !ledgerHas(ctx, t, db, "governance", 46) {
		t.Fatal("fixture is not at governance 46")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
		VALUES (gen_random_uuid(), $1, 'legacy.mcp', 'vault:legacy', ARRAY['legacy.tool'], now(), 'pins-mcp')`, pinsTenant); err != nil {
		t.Fatalf("legacy server: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'legacy.tool', 'A bound tool from before the upgrade', 'legacy.mcp', 1, now(), now(), 'pins-tool')`, pinsTool, pinsTenant); err != nil {
		t.Fatalf("legacy tool: %v", err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over a bound tool: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 47) {
		t.Fatal("ledger lacks governance 47")
	}
	for _, table := range []string{"tool_version_mcp_definitions", "mcp_tool_quarantines"} {
		var rows int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("%s has %d rows (%v), want 0", table, rows, err)
		}
		var enabled, forced bool
		if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`, table).Scan(&enabled, &forced); err != nil {
			t.Fatal(err)
		}
		if !enabled || !forced {
			t.Fatalf("%s rls %t forced %t, want both true", table, enabled, forced)
		}
		var sel, ins, upd, del bool
		if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', $1, 'SELECT'), has_table_privilege('tenancy_app', $1, 'INSERT'),
			has_table_privilege('tenancy_app', $1, 'UPDATE'), has_table_privilege('tenancy_app', $1, 'DELETE')`, table).Scan(&sel, &ins, &upd, &del); err != nil {
			t.Fatal(err)
		}
		if !sel || !ins || upd || del {
			t.Fatalf("tenancy_app on %s: SELECT %t INSERT %t UPDATE %t DELETE %t; want true, true, false, false", table, sel, ins, upd, del)
		}
	}
	triggers := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname IN ('tool_version_mcp_definitions_guard',
			'tool_version_mcp_definitions_immutable', 'mcp_tool_quarantines_immutable')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := triggers(); n != 3 {
		t.Fatalf("governance 0047 triggers = %d, want 3", n)
	}

	// The down script, then the up script, as raw SQL (Runner.Down refuses every module down); governance 0049's
	// down first, since its scores reference 0047's definitions.
	for _, step := range []struct {
		file    string
		present bool
	}{
		{"sql/modules/governance/0049_mcp_pin_holds.down.sql", true},
		{"sql/modules/governance/0047_mcp_upstream_pins.down.sql", false},
		{"sql/modules/governance/0047_mcp_upstream_pins.up.sql", true},
	} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var definitions, quarantines bool
		if err = db.QueryRowContext(ctx, `SELECT to_regclass('public.tool_version_mcp_definitions') IS NOT NULL,
			to_regclass('public.mcp_tool_quarantines') IS NOT NULL`).Scan(&definitions, &quarantines); err != nil {
			t.Fatal(err)
		}
		want := 0
		if step.present {
			want = 3
		}
		if definitions != step.present || quarantines != step.present || triggers() != want {
			t.Fatalf("after %s: tables %t %t triggers %d; want present %t", step.file, definitions, quarantines, triggers(), step.present)
		}
	}
}
