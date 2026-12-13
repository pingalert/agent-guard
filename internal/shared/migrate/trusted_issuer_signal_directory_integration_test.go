//go:build integration

package migrate

// governance 0046: agp_trusted_issuer_signal_directory returns 0041's directory rows
// (subjects narrowed to live agents) of active, suspended and offboarding tenants, never an offboarded
// one's; it is SECURITY DEFINER with a pinned search_path, executable by tenancy_app and not by PUBLIC;
// 0041's agp_trusted_issuer_directory() still returns active tenants only; the down drops the new
// function alone.

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"
)

// TestTrustedIssuerSignalDirectoryMigration (F14, F22).
func TestTrustedIssuerSignalDirectoryMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 45)
	})
	if ledgerHas(ctx, t, db, "governance", 46) || !ledgerHas(ctx, t, db, "governance", 45) {
		t.Fatal("fixture is not at governance 45")
	}

	// 1. Up applies 0046.
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 46) {
		t.Fatal("ledger lacks governance 46")
	}

	// 2. Grants and definer.
	var public, app, definer bool
	var config string
	if err := db.QueryRowContext(ctx, `SELECT has_function_privilege('public', $1, 'EXECUTE'), has_function_privilege('tenancy_app', $1, 'EXECUTE'),
		p.prosecdef, coalesce(p.proconfig::text, '') FROM pg_proc p WHERE p.oid = $1::regprocedure`, "agp_trusted_issuer_signal_directory()").
		Scan(&public, &app, &definer, &config); err != nil {
		t.Fatal(err)
	}
	if public || !app || !definer || config != "{search_path=pg_catalog}" {
		t.Fatalf("signal directory: public %t, tenancy_app %t, prosecdef %t, proconfig %q", public, app, definer, config)
	}

	// 3. One tenant per lifecycle state, each with a registration mapping a live and a deleted agent.
	f := &tiFixture{t: t, ctx: ctx, db: db}
	states := map[string]string{
		"01960000-0000-7000-8000-0000000046a1": "active",
		"01960000-0000-7000-8000-0000000046a2": "suspended",
		"01960000-0000-7000-8000-0000000046a3": "offboarding",
		"01960000-0000-7000-8000-0000000046a4": "offboarded",
	}
	live := map[string]string{}
	for tenant := range states {
		f.owner(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "sd-"+tenant)
		f.owner(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "sd-"+tenant)
		agent, gone := f.id(), f.id()
		for _, a := range []string{agent, gone} {
			f.owner(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
				qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, $4, 'hosted', 'hosted', 'enforce', 'optional',
				$3, true, now(), now(), $4)`, a, tenant, tiMaker, "sd-"+a)
		}
		f.mustPut("registration of "+tenant, tiPut(tenant, "sd", "tool-gw:"+tenant, map[string]string{"live": agent, "gone": gone}))
		f.owner(`UPDATE agents SET deleted_at = now() WHERE id = $1`, gone)
		live[tenant] = agent
	}
	for tenant, state := range states {
		path := map[string][]string{"active": nil, "suspended": {"suspended"}, "offboarding": {"offboarding"}, "offboarded": {"offboarding", "offboarded"}}[state]
		for _, next := range path {
			f.owner(`UPDATE tenants SET state = $2 WHERE id = $1`, tenant, next)
		}
	}
	read := func(function string) map[string]map[string]string {
		t.Helper()
		out := map[string]map[string]string{}
		if err := f.as("", func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `SELECT tenant_id::text, subjects::text FROM `+function)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var tenant, subjects string
				if err = rows.Scan(&tenant, &subjects); err != nil {
					return err
				}
				var m map[string]string
				if err = json.Unmarshal([]byte(subjects), &m); err != nil {
					return err
				}
				out[tenant] = m
			}
			return rows.Err()
		}); err != nil {
			t.Fatalf("%s as tenancy_app: %v", function, err)
		}
		return out
	}
	signals, tokens := read("agp_trusted_issuer_signal_directory()"), read("agp_trusted_issuer_directory()")
	for tenant, state := range states {
		subjects, ok := signals[tenant]
		if want := state != "offboarded"; ok != want {
			t.Fatalf("signal directory holds the %s tenant: %t, want %t", state, ok, want)
		}
		if ok && (len(subjects) != 1 || subjects["live"] != live[tenant]) {
			t.Fatalf("signal directory subjects of the %s tenant = %v, want only the live agent", state, subjects)
		}
		if _, ok = tokens[tenant]; ok != (state == "active") {
			t.Fatalf("token directory holds the %s tenant: %t", state, ok)
		}
	}
	if len(signals) != 3 || len(tokens) != 1 {
		t.Fatalf("signal directory %d rows, token directory %d rows, want 3 and 1", len(signals), len(tokens))
	}

	// 4. The down drops the signal directory only.
	down, err := migrationFiles.ReadFile("sql/modules/governance/0046_trusted_issuer_signal_directory.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var signal, token sql.NullString
	if err = db.QueryRowContext(ctx, `SELECT to_regprocedure('agp_trusted_issuer_signal_directory()')::text,
		to_regprocedure('agp_trusted_issuer_directory()')::text`).Scan(&signal, &token); err != nil || signal.Valid || !token.Valid {
		t.Fatalf("after the down: signal directory %v, token directory %v, %v", signal, token, err)
	}
}
