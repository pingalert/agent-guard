//go:build integration

package migrate

// governance 0034: tool versions recorded before the upgrade keep their
// stored class as legacy (no backfill, no rewrite); the classification column has no default
// afterwards, the new change request kind is admitted, the application role can no longer
// update a tool's description, and the approval table has forced row level security.

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

const (
	classTenant = "01940000-0000-7000-8000-0000000000a1"
	classTool   = "01940000-0000-7000-8000-0000000000b1"
	classV1     = "01940000-0000-7000-8000-0000000000c1"
	classV2     = "01940000-0000-7000-8000-0000000000c2"
)

// TestToolClassificationMigrationKeepsLegacy: a database at governance 33 holding one tool with
// a low/reversible and a medium/compensable version upgrades; both versions read legacy with
// their stored class and no description or classifying principal.
func TestToolClassificationMigrationKeepsLegacy(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 33)
	})
	if ledgerHas(ctx, t, db, "governance", 34) || !ledgerHas(ctx, t, db, "governance", 33) {
		t.Fatal("fixture is not at governance 33")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'legacy.tool', 'A tool from before the upgrade', 1, now(), now(), 'legacy-tool')`, classTool, classTenant); err != nil {
		t.Fatalf("legacy tool: %v", err)
	}
	for _, v := range []struct {
		id, risk, rev string
		ordinal       int
	}{{classV1, "low", "reversible", 1}, {classV2, "medium", "compensable", 2}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments,
			created_at, idempotency_key) VALUES ($1, $2, $3, $4, '{"type":"object"}', $5, $6, ARRAY['local'], now(), $7)`,
			v.id, classTenant, classTool, v.ordinal, v.risk, v.rev, fmt.Sprintf("legacy-v%d", v.ordinal)); err != nil {
			t.Fatalf("legacy version %d: %v", v.ordinal, err)
		}
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over legacy versions: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 34) {
		t.Fatal("ledger lacks governance 34")
	}
	state := func() string {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT ordinal, base_risk::text, reversibility::text, classification, classified_by IS NULL, description IS NULL
			FROM tool_versions WHERE tool_id = $1 ORDER BY ordinal`, classTool)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := ""
		for rows.Next() {
			var ordinal int
			var risk, rev, class string
			var noClassifier, noDescription bool
			if err = rows.Scan(&ordinal, &risk, &rev, &class, &noClassifier, &noDescription); err != nil {
				t.Fatal(err)
			}
			if !noClassifier || !noDescription {
				t.Fatalf("version %d gained a classifying principal or a description", ordinal)
			}
			out += risk + "/" + rev + "/" + class + ";"
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := state(); got != "low/reversible/legacy;medium/compensable/legacy;" {
		t.Fatalf("legacy versions after the upgrade = %s", got)
	}
	var kinds string
	if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'sod_change_requests_kind'`).Scan(&kinds); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kinds, "tool_classification") {
		t.Fatalf("sod_change_requests_kind = %s, want tool_classification", kinds)
	}
	var description, ref bool
	if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'tools', 'description', 'UPDATE'),
		has_column_privilege('tenancy_app', 'tools', 'mcp_server_ref', 'UPDATE')`).Scan(&description, &ref); err != nil {
		t.Fatal(err)
	}
	if description || !ref {
		t.Fatalf("tenancy_app UPDATE on tools: description %t, mcp_server_ref %t; want false, true", description, ref)
	}
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'tool_version_classifications'`).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("tool_version_classifications rls %t forced %t", enabled, forced)
	}
	var defaultIsNull bool
	if err := db.QueryRowContext(ctx, `SELECT column_default IS NULL FROM information_schema.columns
		WHERE table_name = 'tool_versions' AND column_name = 'classification'`).Scan(&defaultIsNull); err != nil {
		t.Fatal(err)
	}
	if !defaultIsNull {
		t.Fatal("tool_versions.classification keeps a default")
	}
	var ledger int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.platform_migration_ledger`).Scan(&ledger); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("second up: %v", err)
	}
	var again int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.platform_migration_ledger`).Scan(&again); err != nil {
		t.Fatal(err)
	}
	if again != ledger || state() != "low/reversible/legacy;medium/compensable/legacy;" {
		t.Fatalf("a second up changed the ledger (%d -> %d) or the versions", ledger, again)
	}
}
