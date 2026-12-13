//go:build integration

package migrate

// governance 0049: at governance 48 a version that lowers nothing cannot be held; after 49 a
// version of a tool bound to an MCP server may be, a version of an unbound tool still may not, and a lowering version
// must still be held. tool_version_mcp_scores has forced row level security, tenancy_app may only read and insert it,
// its CHECKs hold, its guard keeps scores for held versions only, its rows are immutable; the down and up scripts
// run as raw SQL and restore 0034's guard and 0049's in turn.

import (
	"context"
	"errors"
	"testing"

	"github.com/lib/pq"
)

const (
	holdsTenant  = "01970000-0000-7000-8000-0000000049a1"
	holdsBound   = "01970000-0000-7000-8000-0000000049b1"
	holdsPlain   = "01970000-0000-7000-8000-0000000049b2"
	holdsAuthor  = "01970000-0000-7000-8000-0000000049c1"
	holdsDigest  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	holdsSchema  = `{"type":"object"}`
	holdsMessage = "a tool version is held exactly when it lowers the previous class"
)

// TestMCPPinHoldsMigration: governance 48 to 49; the guard's three cases; the scores table; down and up.
func TestMCPPinHoldsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 48)
	})
	if ledgerHas(ctx, t, db, "governance", 49) || !ledgerHas(ctx, t, db, "governance", 48) {
		t.Fatal("fixture is not at governance 48")
	}
	for _, seed := range []string{
		`INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
			VALUES (gen_random_uuid(), '` + holdsTenant + `', 'holds.mcp', 'vault:holds', ARRAY['bound.tool'], now(), 'holds-mcp')`,
		`INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
			VALUES ('` + holdsBound + `', '` + holdsTenant + `', 'bound.tool', 'Bound', 'holds.mcp', 1, now(), now(), 'holds-bound')`,
		`INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ('` + holdsPlain + `', '` + holdsTenant + `', 'plain.tool', 'Plain', 1, now(), now(), 'holds-plain')`,
	} {
		if _, err := db.ExecContext(ctx, seed); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	version := func(tool string, ordinal int, class, risk, rev string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key) VALUES (gen_random_uuid(), $1, $2, $3, 'd', $4::jsonb,
			$5::agp_tool_base_risk, $6::agp_tool_reversibility, ARRAY['local'], $7, $8, now(), 'holds-v-' || gen_random_uuid()::text)`,
			holdsTenant, tool, ordinal, holdsSchema, risk, rev, class, holdsAuthor)
		return err
	}
	refused := func(err error, what string) {
		t.Helper()
		if !checkViolation(err) || err.Error() != "pq: "+holdsMessage {
			t.Fatalf("%s: %v, want 23514 %q", what, err, holdsMessage)
		}
	}
	refused(version(holdsBound, 1, "held", "high", "irreversible"), "a held bound version lowering nothing at 48")

	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 49) {
		t.Fatal("ledger lacks governance 49")
	}
	if err := version(holdsBound, 1, "held", "high", "irreversible"); err != nil {
		t.Fatalf("a held bound version lowering nothing at 49: %v", err)
	}
	refused(version(holdsPlain, 1, "held", "high", "irreversible"), "a held unbound version lowering nothing at 49")
	refused(version(holdsBound, 2, "declared", "low", "reversible"), "a declared lowering version at 49")

	var enabled, forced, sel, ins, upd, del bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'tool_version_mcp_scores'`).
		Scan(&enabled, &forced); err != nil || !enabled || !forced {
		t.Fatalf("scores rls %t forced %t (%v), want both true", enabled, forced, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('tenancy_app', 'tool_version_mcp_scores', 'SELECT'),
		has_table_privilege('tenancy_app', 'tool_version_mcp_scores', 'INSERT'), has_table_privilege('tenancy_app', 'tool_version_mcp_scores', 'UPDATE'),
		has_table_privilege('tenancy_app', 'tool_version_mcp_scores', 'DELETE')`).Scan(&sel, &ins, &upd, &del); err != nil || !sel || !ins || upd || del {
		t.Fatalf("tenancy_app on scores: SELECT %t INSERT %t UPDATE %t DELETE %t (%v); want true, true, false, false", sel, ins, upd, del, err)
	}
	pin := func(ordinal int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
			definition_sha256, created_at) VALUES ($1, $2, $3, 'holds.mcp', 'bound', jsonb_build_object('name', 'bound', 'inputSchema', $4::jsonb), $5, now())`,
			holdsTenant, holdsBound, ordinal, holdsSchema, holdsDigest); err != nil {
			t.Fatalf("pin v%d: %v", ordinal, err)
		}
	}
	scores := func(ordinal, score int, flagged bool, status, classifier, model any) error {
		_, err := db.ExecContext(ctx, `INSERT INTO tool_version_mcp_scores (tenant_id, tool_id, ordinal, injection_score, injection_signals,
			injection_flagged, model_status, model_classifier, model_score, scored_at) VALUES ($1, $2, $3, $4, '{}', $5, $6, $7, $8, now())`,
			holdsTenant, holdsBound, ordinal, score, flagged, status, classifier, model)
		return err
	}
	pin(1)
	// Each refused row in order; a row wrongly admitted fails its own case (and would make the next a duplicate).
	for _, c := range []struct {
		name string
		err  error
	}{
		{"a score of 70 not flagged", scores(1, 70, false, nil, nil, nil)},
		{"a score above 100", scores(1, 101, true, nil, nil, nil)},
		{"scored without a model score", scores(1, 0, false, "scored", "modelgw:m@v", nil)},
		{"scored without a classifier", scores(1, 0, false, "scored", nil, 5)},
		{"unusable with a model score", scores(1, 0, false, "unusable", nil, 5)},
		{"an unknown model status", scores(1, 0, false, "failed", nil, nil)},
		{"a model score above 100", scores(1, 0, false, "scored", "modelgw:m@v", 101)},
		{"a model score without a status", scores(1, 0, false, nil, nil, 5)},
	} {
		if !checkViolation(c.err) {
			t.Fatalf("%s: %v, want a check violation", c.name, c.err)
		}
	}
	if err := scores(1, 94, true, "scored", "modelgw:m@v", 88); err != nil {
		t.Fatalf("scores of the held v1: %v", err)
	}
	for _, statement := range []string{`UPDATE tool_version_mcp_scores SET injection_score = 0`, `DELETE FROM tool_version_mcp_scores`} {
		if _, err := db.ExecContext(ctx, statement); err == nil {
			t.Fatalf("%s succeeded", statement)
		}
	}
	if err := version(holdsBound, 2, "declared", "high", "irreversible"); err != nil {
		t.Fatalf("a declared bound v2: %v", err)
	}
	pin(2)
	if err := scores(2, 0, false, nil, nil, nil); !isPQCode(err, "42501") {
		t.Fatalf("scores of the declared v2: %v, want 42501", err)
	}

	// The down script, then the up script, as raw SQL (Runner.Down refuses every module down).
	raw := func(file string) {
		t.Helper()
		body, err := migrationFiles.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	present := func() bool {
		t.Helper()
		var table bool
		if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.tool_version_mcp_scores') IS NOT NULL`).Scan(&table); err != nil {
			t.Fatal(err)
		}
		return table
	}
	raw("sql/modules/governance/0049_mcp_pin_holds.down.sql")
	if present() {
		t.Fatal("the down left tool_version_mcp_scores")
	}
	refused(version(holdsBound, 3, "held", "high", "irreversible"), "a held bound version lowering nothing after the down")
	raw("sql/modules/governance/0049_mcp_pin_holds.up.sql")
	if !present() {
		t.Fatal("the up again did not create tool_version_mcp_scores")
	}
	if err := version(holdsBound, 3, "held", "high", "irreversible"); err != nil {
		t.Fatalf("a held bound version lowering nothing after the up again: %v", err)
	}
}

// isPQCode reports whether err is a Postgres error with code.
func isPQCode(err error, code string) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && string(pqErr.Code) == code
}
