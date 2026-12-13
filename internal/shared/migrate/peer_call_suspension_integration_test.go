//go:build integration

package migrate

// governance 0036: a2a_peer_calls gains the state suspended and suspended_at.
// Rows from before the upgrade are unchanged; the trigger admits active <-> suspended and either to
// revoked, and nothing else; the CHECK ties suspended_at to the suspended state; tenancy_app may
// update suspended_at; the kill service's caller index exists.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/lib/pq"
)

const (
	suspTenant  = "01940000-0000-7000-8000-0000000003a1"
	suspCaller  = "01940000-0000-7000-8000-0000000003b1"
	suspCallee  = "01940000-0000-7000-8000-0000000003b2"
	suspRoot    = "01940000-0000-7000-8000-0000000003b3"
	suspActive  = "01940000-0000-7000-8000-0000000003c1"
	suspRevoked = "01940000-0000-7000-8000-0000000003c2"
	suspSecond  = "01940000-0000-7000-8000-0000000003c3"
)

func insertPeerCall(ctx context.Context, t *testing.T, db *sql.DB, id, state string) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id,
		capability, environment, trust_tier, chain_depth, state, created_at, expires_at, revoked_at, idempotency_key, source_kind, source_id)
		VALUES ($1, $2, $3, $4, $5, 'github.pr.merge', 'prod-saas', 'internal', 2, $6, now(), now() + interval '1 hour',
		CASE WHEN $6 = 'revoked' THEN now() END, $7, 'delegation', $5)`, id, suspTenant, suspCaller, suspCallee, suspRoot, state, "seed-"+id); err != nil {
		t.Fatalf("insert %s PeerCall: %v", state, err)
	}
}

func sqlState(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

// TestPeerCallSuspensionMigration (F13): the upgrade over existing active and revoked rows, the legal
// and illegal transitions, the application role's column grant and the caller index.
func TestPeerCallSuspensionMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 35)
	})
	if ledgerHas(ctx, t, db, "governance", 36) || !ledgerHas(ctx, t, db, "governance", 35) {
		t.Fatal("fixture is not at governance 35")
	}
	insertPeerCall(ctx, t, db, suspActive, "active")
	insertPeerCall(ctx, t, db, suspRevoked, "revoked")
	state := func(id string) string {
		t.Helper()
		var s string
		var revoked, suspended bool
		if err := db.QueryRowContext(ctx, `SELECT state, revoked_at IS NOT NULL, suspended_at IS NOT NULL FROM a2a_peer_calls WHERE id = $1`, id).
			Scan(&s, &revoked, &suspended); err != nil {
			t.Fatal(err)
		}
		if revoked {
			s += "+revoked_at"
		}
		if suspended {
			s += "+suspended_at"
		}
		return s
	}

	// 1. The upgrade leaves existing rows as they were.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up over existing PeerCalls: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 36) {
		t.Fatal("ledger lacks governance 36")
	}
	if a, rv := state(suspActive), state(suspRevoked); a != "active" || rv != "revoked+revoked_at" {
		t.Fatalf("rows after the upgrade: %s, %s", a, rv)
	}

	// 2. Legal transitions.
	for _, step := range []struct{ name, stmt, want string }{
		{"active -> suspended", `UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = now() WHERE id = $1`, "suspended+suspended_at"},
		{"suspended -> active", `UPDATE a2a_peer_calls SET state = 'active', suspended_at = NULL WHERE id = $1`, "active"},
		{"active -> suspended again", `UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = now() WHERE id = $1`, "suspended+suspended_at"},
		{"suspended -> revoked", `UPDATE a2a_peer_calls SET state = 'revoked', revoked_at = now(), suspended_at = NULL WHERE id = $1`, "revoked+revoked_at"},
	} {
		if _, err := db.ExecContext(ctx, step.stmt, suspActive); err != nil {
			t.Fatalf("%s refused: %v", step.name, err)
		}
		if got := state(suspActive); got != step.want {
			t.Fatalf("%s: row = %s, want %s", step.name, got, step.want)
		}
	}

	// 3. Illegal transitions and edits.
	insertPeerCall(ctx, t, db, suspSecond, "active")
	for _, step := range []struct{ name, stmt, id, code string }{
		{"revoked -> active", `UPDATE a2a_peer_calls SET state = 'active', revoked_at = NULL WHERE id = $1`, suspActive, "40001"},
		{"revoked -> suspended", `UPDATE a2a_peer_calls SET state = 'suspended', revoked_at = NULL, suspended_at = now() WHERE id = $1`, suspActive, "40001"},
		{"suspended without suspended_at", `UPDATE a2a_peer_calls SET state = 'suspended' WHERE id = $1`, suspSecond, "23514"},
		{"trust_tier edit", `UPDATE a2a_peer_calls SET trust_tier = 'prod-write' WHERE id = $1`, suspSecond, "40001"},
		{"delete", `DELETE FROM a2a_peer_calls WHERE id = $1`, suspSecond, "40001"},
	} {
		_, err := db.ExecContext(ctx, step.stmt, step.id)
		if got := sqlState(err); got != step.code {
			t.Fatalf("%s: SQLSTATE %q (%v), want %s", step.name, got, err, step.code)
		}
	}
	if a, s := state(suspActive), state(suspSecond); a != "revoked+revoked_at" || s != "active" {
		t.Fatalf("rows after refused edits: %s, %s", a, s)
	}

	// 4. tenancy_app may update suspended_at, and still not trust_tier.
	var suspendedAt, tier bool
	if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'a2a_peer_calls', 'suspended_at', 'UPDATE'),
		has_column_privilege('tenancy_app', 'a2a_peer_calls', 'trust_tier', 'UPDATE')`).Scan(&suspendedAt, &tier); err != nil {
		t.Fatal(err)
	}
	if !suspendedAt || tier {
		t.Fatalf("tenancy_app UPDATE on a2a_peer_calls: suspended_at %t, trust_tier %t; want true, false", suspendedAt, tier)
	}

	// 5. The caller index, and a second up changes nothing.
	var def string
	if err := db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE indexname = 'a2a_peer_calls_caller'`).Scan(&def); err != nil {
		t.Fatalf("index a2a_peer_calls_caller: %v", err)
	}
	if !strings.Contains(def, "(tenant_id, caller_agent_id, state, expires_at)") {
		t.Fatalf("a2a_peer_calls_caller = %s", def)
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
	if again != ledger || state(suspActive) != "revoked+revoked_at" || state(suspSecond) != "active" || state(suspRevoked) != "revoked+revoked_at" {
		t.Fatalf("a second up changed the ledger (%d -> %d) or the rows", ledger, again)
	}
}
