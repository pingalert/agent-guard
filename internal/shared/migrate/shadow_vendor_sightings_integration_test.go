//go:build integration

package migrate

// governance 0053: the vendor registry kinds and shadow_vendor_sightings. FORCE RLS; the
// application role inserts and advances last_seen_at only (a column grant); the guard refuses any other change, a
// decrease, DELETE and TRUNCATE for every role; the admit trigger ties a sighting to its own tenant's item of the
// same connector, resource id and vendor kind; the connector CHECKs accept settings per kind and refuse each
// mismatch; and the down and up scripts on a second empty database.

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

const (
	svsTenantA   = "01970000-0000-7000-8000-0000000053a1"
	svsTenantB   = "01970000-0000-7000-8000-0000000053b1"
	svsCreator   = "01970000-0000-7000-8000-0000000053c1"
	svsConnector = "01970000-0000-7000-8000-0000000053d1"
	svsOtherConn = "01970000-0000-7000-8000-0000000053d2"
	svsAccount   = "111122223333"
	svsRegion    = "us-east-1"
	svsARN1      = "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghijkl/record/AAAAAAAAAAA1"
	svsARN2      = "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghijkl/record/AAAAAAAAAAA2"
	svsAWSConfig = `{"endpoint":"https://agent-registry-control.us-east-1.api.aws","region":"us-east-1"}`
	svsGCPConfig = `{"endpoint":"https://agentregistry.googleapis.com","project":"acme-agents-01","location":"us-central1"}`
)

// svsItem inserts, as the owner, a discovered agent and its shadow item of kind for tenant and returns the item id.
func svsItem(ctx context.Context, t *testing.T, db *sql.DB, tenant, kind, connector, external string, n int) string {
	t.Helper()
	agentID := "01970000-0000-7000-8000-0000000531" + string(rune('0'+n/10)) + string(rune('0'+n%10))
	itemID := "01970000-0000-7000-8000-0000000532" + string(rune('0'+n/10)) + string(rune('0'+n%10))
	if _, err := db.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'vendor agent', 'discovered', 'discovered', 'observe', 'off', $3, false, now(), now(), $4)`,
		agentID, tenant, svsCreator, "svs-agent-"+agentID); err != nil {
		t.Fatalf("agent: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO shadow_items (id, tenant_id, agent_id, connector_id, kind, external_id, source_feed, origin,
		attachment_mode, coverage_percent, qualify_eligible, observed_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5::agp_shadow_kind, $6, 'vendor-feed', 'discovered', 'discovered', 0, false, now(), $7)`,
		itemID, tenant, agentID, connector, kind, external, "svs-item-"+itemID); err != nil {
		t.Fatalf("item: %v", err)
	}
	return itemID
}

// TestShadowVendorSightingsMigration: governance 52 to 53.
func TestShadowVendorSightingsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 52)
	})
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}

	// 1. Row security, forced.
	var enabled, forced bool
	if err := db.QueryRowContext(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'shadow_vendor_sightings'`).
		Scan(&enabled, &forced); err != nil {
		t.Fatalf("shadow_vendor_sightings has no pg_class row: %v", err)
	}
	if !enabled || !forced {
		t.Fatalf("shadow_vendor_sightings rls %t forced %t", enabled, forced)
	}
	if !ledgerHas(ctx, t, db, "governance", 53) {
		t.Fatal("ledger lacks governance 53")
	}

	// 2. Grants: SELECT and INSERT, UPDATE of last_seen_at only, never DELETE or TRUNCATE.
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_table_privilege('tenancy_app', 'shadow_vendor_sightings', 'SELECT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_vendor_sightings', 'INSERT')`, true},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_vendor_sightings', 'UPDATE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_vendor_sightings', 'DELETE')`, false},
		{`SELECT has_table_privilege('tenancy_app', 'shadow_vendor_sightings', 'TRUNCATE')`, false},
	} {
		var got bool
		if err := db.QueryRowContext(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Fatalf("%s = %t, want %t", c.query, got, c.want)
		}
	}
	for _, column := range []string{"tenant_id", "item_id", "connector_id", "vendor", "vendor_resource_id", "region", "account", "first_seen_at", "last_seen_at"} {
		var got bool
		if err := db.QueryRowContext(ctx, `SELECT has_column_privilege('tenancy_app', 'shadow_vendor_sightings', $1, 'UPDATE')`, column).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != (column == "last_seen_at") {
			t.Fatalf("tenancy_app UPDATE on %s = %t", column, got)
		}
	}

	// 3. Items: two aws items of one connector and an http_inventory item in tenant A, an aws item in tenant B.
	item1 := svsItem(ctx, t, db, svsTenantA, "aws_agent_registry", svsConnector, svsARN1, 1)
	item2 := svsItem(ctx, t, db, svsTenantA, "aws_agent_registry", svsConnector, svsARN2, 2)
	itemHTTP := svsItem(ctx, t, db, svsTenantA, "http_inventory", svsOtherConn, "svc-1", 3)
	itemB := svsItem(ctx, t, db, svsTenantB, "aws_agent_registry", svsConnector, svsARN1, 4)

	// appTx runs fn as tenancy_app bound to tenant, committing only when fn succeeds.
	appTx := func(tenant string, fn func(tx *sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE tenancy_app"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
			t.Fatal(err)
		}
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	exec := func(query string, args ...any) func(tx *sql.Tx) error {
		return func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		}
	}
	const upsert = `INSERT INTO shadow_vendor_sightings (tenant_id, item_id, connector_id, vendor, vendor_resource_id, region, account,
		first_seen_at, last_seen_at) VALUES (nullif(current_setting('app.tenant_id', true), '')::uuid, $1, $2, $3, $4, $5, $6, $7, $7)
		ON CONFLICT (tenant_id, item_id) DO UPDATE SET last_seen_at = greatest(shadow_vendor_sightings.last_seen_at, EXCLUDED.last_seen_at)`
	const insert = `INSERT INTO shadow_vendor_sightings (tenant_id, item_id, connector_id, vendor, vendor_resource_id, region, account,
		first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	t1 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	t2, t0 := t1.Add(time.Hour), t1.Add(-time.Hour)
	want := func(what, code string, err error) {
		t.Helper()
		if got := sqlState(err); got != code || (code == "" && err != nil) {
			t.Fatalf("%s: SQLSTATE %q (%v), want %q", what, got, err, code)
		}
	}

	// 4. As tenancy_app: insert, advance (the upsert and a plain update), a repeat at an older time keeps the later.
	want("insert", "", appTx(svsTenantA, exec(upsert, item1, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t1)))
	want("advance by upsert", "", appTx(svsTenantA, exec(upsert, item1, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t2)))
	want("an older pull", "", appTx(svsTenantA, exec(upsert, item1, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t0)))
	var first, last time.Time
	if err := db.QueryRowContext(ctx, `SELECT first_seen_at, last_seen_at FROM shadow_vendor_sightings WHERE item_id = $1`, item1).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(t1) || !last.Equal(t2) {
		t.Fatalf("first %v last %v, want %v and %v", first, last, t1, t2)
	}
	want("advance by update", "", appTx(svsTenantA, exec(`UPDATE shadow_vendor_sightings SET last_seen_at = $2 WHERE item_id = $1`, item1, t2.Add(time.Minute))))
	want("a decrease", "42501", appTx(svsTenantA, exec(`UPDATE shadow_vendor_sightings SET last_seen_at = $2 WHERE item_id = $1`, item1, t0)))
	want("a region change", "42501", appTx(svsTenantA, exec(`UPDATE shadow_vendor_sightings SET region = 'eu-west-1' WHERE item_id = $1`, item1)))
	want("delete", "42501", appTx(svsTenantA, exec(`DELETE FROM shadow_vendor_sightings WHERE item_id = $1`, item1)))
	want("truncate", "42501", appTx(svsTenantA, exec(`TRUNCATE shadow_vendor_sightings`)))
	// The guard holds for the owner too.
	for _, step := range []struct{ name, stmt string }{
		{"owner decrease", `UPDATE shadow_vendor_sightings SET last_seen_at = first_seen_at - interval '1 day' WHERE item_id = '` + item1 + `'`},
		{"owner account change", `UPDATE shadow_vendor_sightings SET account = '444455556666' WHERE item_id = '` + item1 + `'`},
		{"owner first_seen change", `UPDATE shadow_vendor_sightings SET first_seen_at = first_seen_at - interval '1 day' WHERE item_id = '` + item1 + `'`},
		{"owner delete", `DELETE FROM shadow_vendor_sightings WHERE item_id = '` + item1 + `'`},
		{"owner truncate", `TRUNCATE shadow_vendor_sightings`},
	} {
		_, err := db.ExecContext(ctx, step.stmt)
		want(step.name, "42501", err)
	}

	// 5. Row security: tenant B reads none of A's rows and cannot write one for A.
	var n int
	if err := appTx(svsTenantB, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM shadow_vendor_sightings`).Scan(&n)
	}); err != nil || n != 0 {
		t.Fatalf("tenant B reads %d sightings (%v), want 0", n, err)
	}
	if err := appTx(svsTenantA, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM shadow_vendor_sightings`).Scan(&n)
	}); err != nil || n != 1 {
		t.Fatalf("tenant A reads %d sightings (%v), want 1", n, err)
	}
	// Bound to B, A's item is invisible to the admit trigger (23514) and the row fails B's policy (42501): either refuses.
	if code := sqlState(appTx(svsTenantB, exec(insert, svsTenantA, item2, svsConnector, "aws", svsARN2, svsRegion, svsAccount, t1, t1))); code != "23514" && code != "42501" {
		t.Fatalf("an insert for another tenant: SQLSTATE %q, want refused", code)
	}
	want("tenant B's own item", "", appTx(svsTenantB, exec(upsert, itemB, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t1)))

	// 6. The admit trigger: the tenant's own item, same connector, resource id and vendor kind; born first = last.
	for _, c := range []struct {
		name string
		args []any
	}{
		{"an http_inventory item", []any{itemHTTP, svsOtherConn, "aws", "svc-1", svsRegion, svsAccount, t1, t1}},
		{"item 2 with item 1's resource", []any{item2, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t1, t1}},
		{"item 2 with another connector", []any{item2, svsOtherConn, "aws", svsARN2, svsRegion, svsAccount, t1, t1}},
		{"an aws item as google", []any{item2, svsConnector, "google", svsARN2, svsRegion, svsAccount, t1, t1}},
		{"another tenant's item", []any{itemB, svsConnector, "aws", svsARN1, svsRegion, svsAccount, t1, t1}},
		{"an unknown item", []any{"01970000-0000-7000-8000-0000000532ff", svsConnector, "aws", svsARN2, svsRegion, svsAccount, t1, t1}},
		{"born seen twice", []any{item2, svsConnector, "aws", svsARN2, svsRegion, svsAccount, t1, t2}},
		{"a vendor outside the set", []any{item2, svsConnector, "azure", svsARN2, svsRegion, svsAccount, t1, t1}},
		{"a bad region", []any{item2, svsConnector, "aws", svsARN2, "US East", svsAccount, t1, t1}},
		{"a bad account", []any{item2, svsConnector, "aws", svsARN2, svsRegion, "Acct_1", t1, t1}},
	} {
		args := append([]any{svsTenantA}, c.args...)
		want(c.name, "23514", appTx(svsTenantA, exec(insert, args...)))
	}
	want("item 2", "", appTx(svsTenantA, exec(insert, svsTenantA, item2, svsConnector, "aws", svsARN2, svsRegion, svsAccount, t1, t1)))

	// 7. The connector CHECKs: per kind.
	connector := func(kind, config string) error {
		_, err := db.ExecContext(ctx, `INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by, created_at,
			updated_by, updated_at) VALUES (gen_random_uuid(), $1, $2::agp_shadow_kind, 'Vendor registry', true, $3::jsonb, $4, $5, now(), $5, now())`,
			svsTenantA, kind, config, "tenants/"+svsTenantA+"/shadow-connectors/vendor-key", svsCreator)
		return err
	}
	for name, c := range map[string][2]string{
		"aws":            {"aws_agent_registry", svsAWSConfig},
		"aws eu-west-2":  {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.eu-west-2.api.aws","region":"eu-west-2"}`},
		"google":         {"google_agent_registry", svsGCPConfig},
		"http_inventory": {"http_inventory", `{"endpoint":"https://saas-inventory.example.com/v1/inventory/a"}`},
	} {
		want(name, "", connector(c[0], c[1]))
	}
	for name, c := range map[string][2]string{
		"aws endpoint mismatch":       {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.eu-west-1.api.aws","region":"us-east-1"}`},
		"aws endpoint other host":     {"aws_agent_registry", `{"endpoint":"https://saas-inventory.example.com","region":"us-east-1"}`},
		"aws endpoint with a path":    {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.us-east-1.api.aws/x","region":"us-east-1"}`},
		"aws region pattern":          {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.US-east-1.api.aws","region":"US-east-1"}`},
		"aws region not text":         {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.1.api.aws","region":1}`},
		"aws no region":               {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.us-east-1.api.aws"}`},
		"aws with a project":          {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.us-east-1.api.aws","region":"us-east-1","project":"acme-agents-01"}`},
		"aws with another key":        {"aws_agent_registry", `{"endpoint":"https://agent-registry-control.us-east-1.api.aws","region":"us-east-1","account":"111122223333"}`},
		"google endpoint mismatch":    {"google_agent_registry", `{"endpoint":"https://agentregistry.example.com","project":"acme-agents-01","location":"us-central1"}`},
		"google project pattern":      {"google_agent_registry", `{"endpoint":"https://agentregistry.googleapis.com","project":"Acme","location":"us-central1"}`},
		"google location pattern":     {"google_agent_registry", `{"endpoint":"https://agentregistry.googleapis.com","project":"acme-agents-01","location":"US"}`},
		"google with a region":        {"google_agent_registry", `{"endpoint":"https://agentregistry.googleapis.com","project":"acme-agents-01","location":"us-central1","region":"us-east-1"}`},
		"google no location":          {"google_agent_registry", `{"endpoint":"https://agentregistry.googleapis.com","project":"acme-agents-01"}`},
		"http_inventory with region":  {"http_inventory", `{"endpoint":"https://saas-inventory.example.com/v1/inventory/a","region":"us-east-1"}`},
		"http_inventory with no path": {"http_inventory", `{"endpoint":"http://saas-inventory.example.com/a"}`},
		"kind cloud_agent":            {"cloud_agent", svsAWSConfig},
		"aws settings as google":      {"google_agent_registry", svsAWSConfig},
		"google settings as aws":      {"aws_agent_registry", svsGCPConfig},
	} {
		want(name, "23514", connector(c[0], c[1]))
	}

	// 8. The down script, then the up script, as raw SQL on a second empty database (vendor rows cannot be deleted).
	other := emptyDB(t)
	if err := (Runner{DB: other}).Up(ctx); err != nil {
		t.Fatalf("second database up: %v", err)
	}
	for _, step := range []struct {
		file    string
		present bool
	}{
		{"sql/modules/governance/0053_shadow_vendor_sightings.down.sql", false},
		{"sql/modules/governance/0053_shadow_vendor_sightings.up.sql", true},
	} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = other.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var table bool
		var functions int
		if err = other.QueryRowContext(ctx, `SELECT to_regclass('public.shadow_vendor_sightings') IS NOT NULL,
			(SELECT count(*) FROM pg_proc WHERE proname IN ('shadow_vendor_sightings_admit', 'shadow_vendor_sightings_guard'))`).Scan(&table, &functions); err != nil {
			t.Fatal(err)
		}
		if table != step.present || (functions == 2) != step.present {
			t.Fatalf("after %s: table %t functions %d, want present %t", step.file, table, functions, step.present)
		}
		_, err = other.ExecContext(ctx, `INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by, created_at,
			updated_by, updated_at) VALUES (gen_random_uuid(), $1, 'aws_agent_registry', 'Vendor registry', true, $2::jsonb, $3, $4, now(), $4, now())`,
			svsTenantA, svsAWSConfig, "tenants/"+svsTenantA+"/shadow-connectors/vendor-key", svsCreator)
		if step.present {
			want("an aws connector after up", "", err)
		} else {
			want("an aws connector after down", "23514", err)
		}
	}
}
