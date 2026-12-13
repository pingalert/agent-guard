//go:build integration

package migrate

// governance 0039: context_source_acls and context_retrievals gain
// injection_threshold (1..100, default 70) and on_injection (deny | quarantine | label, default
// deny). Rows from before the upgrade read the defaults, the CHECKs refuse values outside the
// set, tenancy_app may update the two ACL columns only, and retrievals stay immutable.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lib/pq"
)

const (
	ciTenant    = "01950000-0000-7000-8000-0000000000a1"
	ciSource    = "01950000-0000-7000-8000-0000000000d1"
	ciPrincipal = "01950000-0000-7000-8000-0000000000c1"
	ciDigest    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

func ciInsertACL(ctx context.Context, db execer, source string, extra string, args ...any) error {
	cols, vals := "", ""
	if extra != "" {
		cols, vals = ", injection_threshold, on_injection", ", $3, $4"
	}
	_, err := db.ExecContext(ctx, `INSERT INTO context_source_acls (tenant_id, source_id, allow_principals, allow_purposes, max_classification,
		allow_regions, version, created_at, updated_at`+cols+`) VALUES ($1, $2, ARRAY['`+ciPrincipal+`']::uuid[], ARRAY['support.answer'],
		'internal', ARRAY['eu-west-1'], 1, now(), now()`+vals+`)`, append([]any{ciTenant, source}, args...)...)
	return err
}

func ciInsertRetrieval(ctx context.Context, db execer, id, key string, extra string, args ...any) error {
	cols, vals := "", ""
	if extra != "" {
		cols, vals = ", injection_threshold, on_injection", ", $4, $5"
	}
	_, err := db.ExecContext(ctx, `INSERT INTO context_retrievals (id, tenant_id, principal_id, purpose, source_id, query_ref, classification,
		destination_kind, destination_id, destination_region, decision, max_classification, allow_regions, policy_digest, acl_version,
		created_at, idempotency_key`+cols+`) VALUES ($1, $2, '`+ciPrincipal+`', 'support.answer', '`+ciSource+`',
		'tenants/`+ciTenant+`/context/queries/q1.json', ARRAY['internal'], 'model', 'chat-eu', 'eu-west-1', 'allow', 'internal',
		ARRAY['eu-west-1'], '`+ciDigest+`', 1, now(), $3`+vals+`)`, append([]any{id, ciTenant, key}, args...)...)
	return err
}

func requireCheckViolation(t *testing.T, what string, err error) {
	t.Helper()
	var pe *pq.Error
	if !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatalf("%s: %v, want SQLSTATE 23514", what, err)
	}
}

// TestContextInjectionTermsMigration (F17).
func TestContextInjectionTermsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 38)
	})
	if ledgerHas(ctx, t, db, "governance", 39) || !ledgerHas(ctx, t, db, "governance", 38) {
		t.Fatal("fixture is not at governance 38")
	}
	if err := ciInsertACL(ctx, db, ciSource, ""); err != nil {
		t.Fatalf("pre-upgrade ACL: %v", err)
	}
	if err := ciInsertRetrieval(ctx, db, "01950000-0000-7000-8000-0000000000e1", "pre-upgrade", ""); err != nil {
		t.Fatalf("pre-upgrade retrieval: %v", err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 39) {
		t.Fatal("ledger lacks governance 39")
	}

	for _, table := range []string{"context_source_acls", "context_retrievals"} {
		var threshold int
		var action string
		if err := db.QueryRowContext(ctx, `SELECT injection_threshold, on_injection FROM `+table+` WHERE tenant_id = $1`, ciTenant).
			Scan(&threshold, &action); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if threshold != 70 || action != "deny" {
			t.Fatalf("%s pre-upgrade row reads (%d, %q), want (70, deny)", table, threshold, action)
		}
	}

	bad := []struct {
		threshold int
		action    string
	}{{0, "deny"}, {101, "deny"}, {70, "allow"}}
	for i, b := range bad {
		source := []string{"01950000-0000-7000-8000-0000000000d2", "01950000-0000-7000-8000-0000000000d3", "01950000-0000-7000-8000-0000000000d4"}[i]
		requireCheckViolation(t, "context_source_acls "+b.action, ciInsertACL(ctx, db, source, "terms", b.threshold, b.action))
		id := []string{"01950000-0000-7000-8000-0000000000e2", "01950000-0000-7000-8000-0000000000e3", "01950000-0000-7000-8000-0000000000e4"}[i]
		requireCheckViolation(t, "context_retrievals "+b.action, ciInsertRetrieval(ctx, db, id, "bad-"+b.action+string(rune('0'+i)), "terms", b.threshold, b.action))
	}
	if err := ciInsertACL(ctx, db, "01950000-0000-7000-8000-0000000000d5", "terms", 40, "quarantine"); err != nil {
		t.Fatalf("valid ACL terms refused: %v", err)
	}
	if err := ciInsertRetrieval(ctx, db, "01950000-0000-7000-8000-0000000000e5", "valid", "terms", 100, "label"); err != nil {
		t.Fatalf("valid retrieval terms refused: %v", err)
	}

	var threshold, action, retrieval bool
	if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'context_source_acls', 'injection_threshold', 'UPDATE'),
		has_column_privilege('tenancy_app', 'context_source_acls', 'on_injection', 'UPDATE'),
		has_column_privilege('tenancy_app', 'context_retrievals', 'on_injection', 'UPDATE')`).Scan(&threshold, &action, &retrieval); err != nil {
		t.Fatal(err)
	}
	if !threshold || !action || retrieval {
		t.Fatalf("tenancy_app UPDATE: acl threshold %t, acl action %t, retrieval action %t; want true, true, false", threshold, action, retrieval)
	}

	_, err := db.ExecContext(ctx, `UPDATE context_retrievals SET on_injection = 'label' WHERE tenant_id = $1`, ciTenant)
	var pe *pq.Error
	if !errors.As(err, &pe) || pe.Code != "40001" {
		t.Fatalf("update of a context retrieval: %v, want the immutability trigger (40001)", err)
	}
}
