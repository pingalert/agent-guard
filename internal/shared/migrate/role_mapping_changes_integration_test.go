//go:build integration

package migrate

// governance 0054: the change request kind role_mapping is admitted, and a role_mappings row
// with source change_request is written only for an approved, still waiting role_mapping change request of the same
// tenant whose payload holds exactly that document and names the revision it replaces, by its checker. Seed and
// setup rows are not looked at. The down and up scripts run as raw SQL.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

// roleMappingChangesMigration is this change's governance migration (the controller may renumber it).
const roleMappingChangesMigration = 54

const rmcGuardMessage = "a role mapping changes only through an approved role_mapping change request"

const rmcDocument = `{"groups": {"platform-admins": "admin", "platform-ops": "operator"}, "precedence": ["admin", "operator"]}`

// rmcChange inserts a change request as the superuser: kind, state and execution state as given, maker rmcMaker,
// checker (when decided) checker, payload {"document": document, "base_revision": base}.
func rmcChange(ctx context.Context, db *sql.DB, id, tenant, kind, state, execution, checker, document string, base int) error {
	_, err := db.ExecContext(ctx, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest,
		maker_principal_id, maker_role, checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256,
		created_at, expires_at, decided_at, executed_at, idempotency_key, request_sha256)
	VALUES ($1::uuid, $2::uuid, $3, 'role_mapping', jsonb_build_object('document', $7::jsonb, 'base_revision', $8::int), repeat('a', 64),
		$9::uuid, 'admin', CASE WHEN $4::text = 'pending' THEN NULL ELSE $6::uuid END,
		CASE WHEN $4::text = 'pending' THEN NULL ELSE 'change-approver' END, $4, $5,
		CASE WHEN $4::text = 'pending' THEN NULL ELSE 'tenants/' || $2 || '/sod/' || $2 || '/' || $1 || '.json' END,
		CASE WHEN $4::text = 'pending' THEN NULL ELSE repeat('e', 64) END,
		now() - interval '1 hour', now() + interval '71 hours',
		CASE WHEN $4::text = 'pending' THEN NULL ELSE now() END,
		CASE WHEN $5::text = 'waiting' THEN NULL ELSE now() END,
		'key-' || $1, repeat('b', 64))`, id, tenant, kind, state, execution, checker, document, base, rmcMaker)
	return err
}

var rmcMaker = rmID()

// rmcRow inserts a change_request row as tenancy_app bound to tenant.
func rmcRow(t *testing.T, db *sql.DB, tenant string, revision int, document, change, actor string) error {
	t.Helper()
	return rbApp(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by)
			VALUES ($1::uuid, $2, $3::jsonb, $4, 'change_request', $5::uuid, $6::uuid)`, tenant, revision, document, rmDigest, change, actor)
		return err
	})
}

// TestRoleMappingChangesMigration: the kind, the guard's refusals one condition at a time, the accepted row, the
// untouched seed and setup rows, and the raw down and up scripts.
func TestRoleMappingChangesMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version < roleMappingChangesMigration)
	})
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", roleMappingChangesMigration) {
		t.Fatalf("ledger lacks governance %d", roleMappingChangesMigration)
	}
	kindCheck := func() string {
		t.Helper()
		var def string
		if err := db.QueryRowContext(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'sod_change_requests_kind'`).Scan(&def); err != nil {
			t.Fatal(err)
		}
		return def
	}
	guard := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname = 'role_mappings_change_guard' AND tgrelid = 'role_mappings'::regclass`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if def := kindCheck(); !strings.Contains(def, "'role_mapping'") || !strings.Contains(def, "'sod_matrix'") || guard() != 1 {
		t.Fatalf("sod_change_requests_kind = %s, guard triggers %d", def, guard())
	}
	// The down script, then the up script, as raw SQL (Runner.Down refuses every module down), before any
	// role_mapping change request exists (the down's kind CHECK would refuse one).
	name := fmt.Sprintf("sql/modules/governance/%04d_role_mapping_changes", roleMappingChangesMigration)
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
		if (guard() == 1) != step.present || strings.Contains(kindCheck(), "'role_mapping'") != step.present {
			t.Fatalf("after %s: guard triggers %d, kind CHECK %s; want present %t", step.file, guard(), kindCheck(), step.present)
		}
	}
	refused := func(name string, err error) {
		t.Helper()
		if rbCode(err) != "42501" || !strings.Contains(err.Error(), rmcGuardMessage) {
			t.Fatalf("%s: %v, want 42501 %q", name, err, rmcGuardMessage)
		}
	}

	// The accepted row: approved, waiting, this tenant, this document, base 0, by its checker. The same change
	// cannot write a second revision.
	tenant, change, checker := rmID(), rmID(), rmID()
	if err := rmcChange(ctx, db, change, tenant, "role_mapping", "approved", "waiting", checker, rmcDocument, 0); err != nil {
		t.Fatal(err)
	}
	if err := rmcRow(t, db, tenant, 1, rmcDocument, change, checker); err != nil {
		t.Fatalf("the approved change's own row: %v", err)
	}
	refused("a second revision of one change", rmcRow(t, db, tenant, 2, rmcDocument, change, checker))

	// One condition broken at a time, each on a fresh tenant at revision 1.
	other := `{"groups": {"platform-admins": "admin"}, "precedence": []}`
	for name, c := range map[string]struct {
		kind, state, execution string
		document               string
		base                   int
		rowDocument            string
		byMaker                bool
		otherTenant            bool
	}{
		"another kind":            {kind: "sod_matrix", state: "approved", execution: "waiting", document: rmcDocument, rowDocument: rmcDocument},
		"pending":                 {kind: "role_mapping", state: "pending", execution: "waiting", document: rmcDocument, rowDocument: rmcDocument},
		"rejected":                {kind: "role_mapping", state: "rejected", execution: "waiting", document: rmcDocument, rowDocument: rmcDocument},
		"already executed":        {kind: "role_mapping", state: "approved", execution: "executed", document: rmcDocument, rowDocument: rmcDocument},
		"another document":        {kind: "role_mapping", state: "approved", execution: "waiting", document: rmcDocument, rowDocument: other},
		"another base revision":   {kind: "role_mapping", state: "approved", execution: "waiting", document: rmcDocument, base: 1, rowDocument: rmcDocument},
		"written by the maker":    {kind: "role_mapping", state: "approved", execution: "waiting", document: rmcDocument, rowDocument: rmcDocument, byMaker: true},
		"another tenant's change": {kind: "role_mapping", state: "approved", execution: "waiting", document: rmcDocument, rowDocument: rmcDocument, otherTenant: true},
	} {
		tenant, change, checker := rmID(), rmID(), rmID()
		owner := tenant
		if c.otherTenant {
			owner = rmID()
		}
		if err := rmcChange(ctx, db, change, owner, c.kind, c.state, c.execution, checker, c.document, c.base); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		actor := checker
		if c.byMaker {
			actor = rmcMaker
		}
		refused(name, rmcRow(t, db, tenant, 1, c.rowDocument, change, actor))
	}
	refused("an unknown change", rmcRow(t, db, rmID(), 1, rmcDocument, rmID(), rmID()))
	// As the superuser (no row-level security), the guard still refuses another tenant's change: its tenant predicate
	// holds on its own, not only through tenancy_app's policies.
	{
		tenant, owner, change, checker := rmID(), rmID(), rmID(), rmID()
		if err := rmcChange(ctx, db, change, owner, "role_mapping", "approved", "waiting", checker, rmcDocument, 0); err != nil {
			t.Fatal(err)
		}
		_, err := db.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by)
			VALUES ($1::uuid, 1, $2::jsonb, $3, 'change_request', $4::uuid, $5::uuid)`, tenant, rmcDocument, rmDigest, change, checker)
		refused("another tenant's change, without row-level security", err)
	}

	// Seed and setup rows are not the guard's.
	seeded := rmID()
	if err := rbApp(t, db, seeded, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source) VALUES ($1, 1, '{}', $2, 'seed')`,
			seeded, rmDigest); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_by)
			VALUES ($1, 2, '{}', $2, 'setup', $3)`, seeded, rmDigest, rmID())
		return err
	}); err != nil {
		t.Fatalf("seed and setup rows: %v", err)
	}
}
