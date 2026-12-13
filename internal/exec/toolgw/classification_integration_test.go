//go:build integration

package toolgw

// a tool version held for classification (governance 0034: classification
// 'held' with no approval row) reads as high and irreversible, and counts as privileged, until
// its tool_classification change request is approved.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	classTenantA  = "01980000-0000-7000-8000-0000000000a1"
	classTenantB  = "01980000-0000-7000-8000-0000000000b1"
	classAuthor   = "01980000-0000-7000-8000-0000000000c1"
	classMaker    = "01980000-0000-7000-8000-0000000000c2"
	classApprover = "01980000-0000-7000-8000-0000000000c3"
)

// seedClassified registers a tool with one version of the given stored classification as
// tenancy_app; legacy rows name 'legacy' explicitly (governance 0034 dropped the default).
func seedClassified(t *testing.T, db *sql.DB, tenant, toolID, name, class, risk, rev string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1, $2, $3, 'seeded', 1, now(), now(), 'tool-' || $3)`, toolID, tenant, name); err != nil {
			t.Fatal(err)
		}
		var author, description any
		if class != "legacy" {
			author, description = classAuthor, "d"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key)
			VALUES (gen_random_uuid(), $1, $2, 1, $3, '{"type":"object"}', $4::agp_tool_base_risk, $5::agp_tool_reversibility, ARRAY['local'], $6, $7,
			now(), 'version-' || gen_random_uuid()::text)`, tenant, toolID, description, risk, rev, class, author); err != nil {
			t.Fatal(err)
		}
	})
}

// approveClassification records an approved tool_classification change request (as the owner)
// and its approval row (as tenancy_app, through governance 0034's guard).
func approveClassification(t *testing.T, fx *pgFixture, tenant, changeID, toolID, name string) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_classification', 'tool-class:' || $3::text || '@1',
		jsonb_build_object('tool_name', $3::text, 'tool_version', 1, 'base_risk', 'low', 'reversibility', 'reversible'),
		repeat('a', 64), $4::uuid, 'operator', $5::uuid, 'change-approver', 'approved', 'waiting',
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), 'cr-' || $1::uuid::text, repeat('b', 64))`,
		changeID, tenant, name, classMaker, classApprover); err != nil {
		t.Fatal(err)
	}
	inTenant(t, fx.app, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_version_classifications (tenant_id, tool_id, ordinal, base_risk, reversibility,
			change_request_id, approved_by, approved_at) VALUES ($1, $2, 1, 'low', 'reversible', $3, $4, now())`, tenant, toolID, changeID, classApprover); err != nil {
			t.Fatal(err)
		}
	})
}

func lookupIn(t *testing.T, fx *pgFixture, tenant, name string) (Capability, error) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return PostgresCapabilities{DB: fx.app}.Lookup(ctx, name, 1)
}

func requireClass(t *testing.T, fx *pgFixture, tenant, name, risk, rev string) {
	t.Helper()
	got, err := lookupIn(t, fx, tenant, name)
	if err != nil || got.BaseRisk != risk || got.Reversibility != rev {
		t.Fatalf("Lookup(%s) = %s/%s %v, want %s/%s", name, got.BaseRisk, got.Reversibility, err, risk, rev)
	}
}

// TestHeldVersionReadsHighIrreversible: Lookup reads a held version as high and irreversible
// until its approval is recorded; legacy and declared versions keep their stored class; RLS
// keeps another tenant out.
func TestHeldVersionReadsHighIrreversible(t *testing.T) {
	fx := startPostgres(t)
	const held = "01980000-0000-7000-8000-0000000000d1"
	seedClassified(t, fx.app, classTenantA, held, "repo.read_file", "held", "low", "reversible")
	seedClassified(t, fx.app, classTenantA, "01980000-0000-7000-8000-0000000000d2", "kb.search", "legacy", "low", "reversible")
	seedClassified(t, fx.app, classTenantA, "01980000-0000-7000-8000-0000000000d3", "github.pr.merge", "declared", "high", "irreversible")
	requireClass(t, fx, classTenantA, "repo.read_file", "high", "irreversible")
	requireClass(t, fx, classTenantA, "kb.search", "low", "reversible")
	requireClass(t, fx, classTenantA, "github.pr.merge", "high", "irreversible")
	if _, err := lookupIn(t, fx, classTenantB, "repo.read_file"); !errors.Is(err, ErrCapabilityNotFound) {
		t.Fatalf("tenant B reads tenant A's held tool: %v", err)
	}
	approveClassification(t, fx, classTenantA, "01980000-0000-7000-8000-0000000000e1", held, "repo.read_file")
	requireClass(t, fx, classTenantA, "repo.read_file", "low", "reversible")
}

// TestHeldVersionIsPrivileged: steer's privileged read counts a held version as privileged
// until it is approved; a legacy low/reversible version is not privileged.
func TestHeldVersionIsPrivileged(t *testing.T) {
	fx := startPostgres(t)
	const held = "01980000-0000-7000-8000-0000000000d4"
	seedClassified(t, fx.app, classTenantA, held, "repo.post_comment", "held", "low", "reversible")
	seedClassified(t, fx.app, classTenantA, "01980000-0000-7000-8000-0000000000d5", "kb.lookup", "legacy", "low", "reversible")
	privileged := func(name string) bool {
		t.Helper()
		ctx, err := tenancy.WithTenant(context.Background(), classTenantA)
		if err != nil {
			t.Fatal(err)
		}
		got, err := PostgresCapabilities{DB: fx.app}.Privileged(ctx, name, "local")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if !privileged("repo.post_comment") {
		t.Fatal("a held version is not privileged")
	}
	if privileged("kb.lookup") {
		t.Fatal("a legacy low/reversible version is privileged")
	}
	approveClassification(t, fx, classTenantA, "01980000-0000-7000-8000-0000000000e2", held, "repo.post_comment")
	if privileged("repo.post_comment") {
		t.Fatal("an approved low/reversible version is still privileged")
	}
}
