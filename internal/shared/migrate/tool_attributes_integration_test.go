//go:build integration

package migrate

// governance 0043: tool versions recorded before the upgrade have no attributes row
// (no backfill; they read as the worst case), the change request kind tool_attributes is admitted,
// tool_version_attributes has forced row level security, tenancy_app may read, insert and update only the
// value columns and never delete, and the guard trigger exists. The down and up scripts run as raw SQL.

import (
	"context"
	"strings"
	"testing"
)

const (
	attrsTenant = "01970000-0000-7000-8000-0000000000a1"
	attrsTool   = "01970000-0000-7000-8000-0000000000b1"
	attrsV1     = "01970000-0000-7000-8000-0000000000c1"
)

// TestToolAttributesMigration: a database at governance 42 holding one tool and one legacy version
// upgrades to 43; the version has no attributes row and the table, grants and trigger are as P-1 says.
func TestToolAttributesMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 42)
	})
	if ledgerHas(ctx, t, db, "governance", 43) || !ledgerHas(ctx, t, db, "governance", 42) {
		t.Fatal("fixture is not at governance 42")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'legacy.tool', 'A tool from before the upgrade', 1, now(), now(), 'attrs-legacy-tool')`, attrsTool, attrsTenant); err != nil {
		t.Fatalf("legacy tool: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments,
		classification, created_at, idempotency_key) VALUES ($1, $2, $3, 1, '{"type":"object"}', 'low', 'reversible', ARRAY['local'], 'legacy', now(),
		'attrs-legacy-v1')`, attrsV1, attrsTenant, attrsTool); err != nil {
		t.Fatalf("legacy version: %v", err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over a legacy version: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 43) {
		t.Fatal("ledger lacks governance 43")
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM tool_version_attributes WHERE tool_id = $1`, attrsTool).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("legacy version has %d attributes rows, want 0", rows)
	}
	kindCheck := func() string {
		t.Helper()
		var def string
		if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'sod_change_requests_kind'`).Scan(&def); err != nil {
			t.Fatal(err)
		}
		return def
	}
	if def := kindCheck(); !strings.Contains(def, "tool_attributes") {
		t.Fatalf("sod_change_requests_kind = %s, want tool_attributes", def)
	}
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'tool_version_attributes'`).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("tool_version_attributes rls %t forced %t, want both true", enabled, forced)
	}
	var sel, ins, del bool
	if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', 'tool_version_attributes', 'SELECT'),
		has_table_privilege('tenancy_app', 'tool_version_attributes', 'INSERT'),
		has_table_privilege('tenancy_app', 'tool_version_attributes', 'DELETE')`).Scan(&sel, &ins, &del); err != nil {
		t.Fatal(err)
	}
	if !sel || !ins || del {
		t.Fatalf("tenancy_app on tool_version_attributes: SELECT %t INSERT %t DELETE %t; want true, true, false", sel, ins, del)
	}
	for column, want := range map[string]bool{"tenant_id": false, "tool_id": false, "ordinal": false, "revision": true} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'tool_version_attributes', $1, 'UPDATE')`, column).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("tenancy_app UPDATE of %s = %t, want %t", column, got, want)
		}
	}
	var trigger int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname = 'tool_version_attributes_guard'
		AND tgrelid = 'tool_version_attributes'::regclass`).Scan(&trigger); err != nil {
		t.Fatal(err)
	}
	if trigger != 1 {
		t.Fatalf("tool_version_attributes_guard triggers = %d, want 1", trigger)
	}

	// The down script, then the up script, as raw SQL (Runner.Down refuses every module down).
	for _, step := range []struct {
		file    string
		present bool
	}{
		{"sql/modules/governance/0043_tool_version_attributes.down.sql", false},
		{"sql/modules/governance/0043_tool_version_attributes.up.sql", true},
	} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var table bool
		if err = db.QueryRowContext(ctx, `SELECT to_regclass('public.tool_version_attributes') IS NOT NULL`).Scan(&table); err != nil {
			t.Fatal(err)
		}
		if table != step.present || strings.Contains(kindCheck(), "tool_attributes") != step.present {
			t.Fatalf("after %s: table %t, kind CHECK %s; want present %t", step.file, table, kindCheck(), step.present)
		}
	}
}
