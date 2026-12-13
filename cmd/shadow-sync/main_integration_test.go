//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

var pgStop func()

func TestMain(m *testing.M) {
	code := m.Run()
	if pgStop != nil {
		pgStop()
	}
	os.Exit(code)
}

func testHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func dsn(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/shadow"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// logins are the DSNs the test runs the job with: the owner (bypasses row-level security), the application login
// alone (tenancy_app, as control-api's) and the job's login (tenancy_app and shadow_sync_app, governance 0051).
type logins struct{ owner, app, job string }

// startPostgres builds the schema with the real migration runner and returns the owner connection and the three
// DSNs. The container is unique to the test run and removed by its handle.
func startPostgres(t *testing.T) (*sql.DB, logins) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, jobPassword := testHex(t, 18), testHex(t, 18), testHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "ah0194-shadow-sync-pg-" + testHex(t, 4), Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "shadow"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		pgStop = func() { _ = container.Terminate(context.Background()) }
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	l := logins{owner: dsn(host, mapped.Port(), "postgres", password), app: dsn(host, mapped.Port(), "tenancy_app", appPassword),
		job: dsn(host, mapped.Port(), "shadow_sync_job", jobPassword)}
	admin, err := sql.Open("postgres", l.owner)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for err = admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE shadow TO tenancy_app",
		"CREATE ROLE shadow_sync_job LOGIN PASSWORD " + pq.QuoteLiteral(jobPassword) + " IN ROLE tenancy_app, shadow_sync_app",
		"GRANT CONNECT ON DATABASE shadow TO shadow_sync_job",
	} {
		if _, err = admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return admin, l
}

// runJob runs the job once with the environment m and returns its exit status, stdout and stderr.
func runJob(m map[string]string) (int, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	oldOut, oldErr := stdout, stderr
	stdout, stderr = &out, &errOut
	defer func() { stdout, stderr = oldOut, oldErr }()
	return run(nil, getenv(m)), &out, &errOut
}

// TestRunAgainstPostgres runs the job end to end against Postgres 18.6 under its own login. With no enabled connector
// anywhere it exits 0 with nothing to do. Then, from the registry: tenant A is entitled to everything and its
// credential key is absent from the mounted Secret (its job fails FAILED_PRECONDITION before any network); tenant B's
// agp.shadow row and tenant C's agp.shadow.saas_inventory row are off (counted not_entitled, never pulled); tenant D's
// only connector is disabled (never listed). The summary says so and the exit status is 4. The owner login and the
// application login alone are refused.
func TestRunAgainstPostgres(t *testing.T) {
	admin, l := startPostgres(t)
	tenantA, tenantB, tenantC, tenantD := "01999999-0000-7000-8000-0000000000c1", "01999999-0000-7000-8000-0000000000c2", "01999999-0000-7000-8000-0000000000c3",
		"01999999-0000-7000-8000-0000000000c4"
	dir := t.TempDir()
	m := env(t)
	m["SHADOW_SYNC_DATABASE_URL_FILE"] = writeFile(t, dir, "job-dsn", l.job+"\n")

	code, out, errOut := runJob(m)
	var got summary
	if err := json.Unmarshal(out.Bytes(), &got); code != 0 || err != nil || got.Jobs != 0 || len(got.Failed) != 0 {
		t.Fatalf("no connector: exit %d summary %+v (%v) stderr %q; want exit 0 and nothing to do", code, got, err, errOut.String())
	}

	for _, tenant := range []string{tenantA, tenantB, tenantC, tenantD} {
		if _, err := admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "ah0194-"+tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "ah0194-"+tenant); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range [][3]string{
		{tenantA, "agp.core", "enabled"}, {tenantA, "agp.shadow", "enabled"}, {tenantA, "agp.shadow.saas_inventory", "enabled"},
		{tenantB, "agp.core", "enabled"}, {tenantB, "agp.shadow", "off"}, {tenantB, "agp.shadow.saas_inventory", "enabled"},
		{tenantC, "agp.core", "enabled"}, {tenantC, "agp.shadow", "enabled"}, {tenantC, "agp.shadow.saas_inventory", "off"},
		{tenantD, "agp.core", "enabled"}, {tenantD, "agp.shadow", "enabled"}, {tenantD, "agp.shadow.saas_inventory", "enabled"},
	} {
		if _, err := admin.Exec("INSERT INTO entitlements (tenant_id, pack_id, state, revision) VALUES ($1, $2, $3, 1)", row[0], row[1], row[2]); err != nil {
			t.Fatal(err)
		}
	}
	connectors := map[string]string{tenantA: testConnector, tenantB: "01999999-0000-7000-8000-0000000000d2", tenantC: "01999999-0000-7000-8000-0000000000d3",
		tenantD: "01999999-0000-7000-8000-0000000000d4"}
	for tenant, id := range connectors {
		if _, err := admin.Exec(`INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by, created_at, updated_by, updated_at)
			VALUES ($1, $2, 'http_inventory', 'Inventory feed', $3, jsonb_build_object('endpoint', $4::text), $5, $6, now(), $6, now())`,
			id, tenant, tenant != tenantD, testEndpoint, "tenants/"+tenant+"/shadow-connectors/feed-ref-a", testPrincipal); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut = runJob(m)
	if code != exitConnectors {
		t.Fatalf("exit %d, stdout %q stderr %q; want %d", code, out.String(), errOut.String(), exitConnectors)
	}
	got = summary{}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("summary %q: %v", out.String(), err)
	}
	if got.Jobs != 3 || got.Syncs != 0 || got.Created != 0 || got.NotEntitled != 2 || len(got.Failed) != 1 ||
		got.Failed[0].TenantID != tenantA || got.Failed[0].ConnectorID != testConnector || got.Failed[0].Code != "ERROR_CODE_V1_FAILED_PRECONDITION" ||
		got.Failures["ERROR_CODE_V1_FAILED_PRECONDITION"] != 1 {
		t.Fatalf("summary = %+v; want 3 jobs, tenant A's failed FAILED_PRECONDITION, tenants B and C not entitled, D not listed", got)
	}
	if bytes.Contains(out.Bytes(), []byte("example.invalid")) || bytes.Contains(out.Bytes(), []byte("feed-ref-a")) {
		t.Fatalf("the summary carries the endpoint or the credential name: %s", out.String())
	}
	var rows int
	if err := admin.QueryRow("SELECT count(*) FROM shadow_items").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("shadow_items = %d %v; nothing was discovered", rows, err)
	}
	// A login that bypasses row-level security (the owner), and the application login alone, are refused before any sync.
	for name, tc := range map[string]struct{ dsn, want string }{
		"owner":    {l.owner, "BYPASSRLS"},
		"app-only": {l.app, "tenancy_app and shadow_sync_app"},
	} {
		m["SHADOW_SYNC_DATABASE_URL_FILE"] = writeFile(t, dir, name+"-dsn", tc.dsn+"\n")
		code, out, errOut = runJob(m)
		if code != exitFailed || out.Len() != 0 || !bytes.Contains(errOut.Bytes(), []byte("database login refused")) || !bytes.Contains(errOut.Bytes(), []byte(tc.want)) {
			t.Fatalf("%s login: exit %d stdout %q stderr %q; want exit 1 and a refused login naming %q", name, code, out.String(), errOut.String(), tc.want)
		}
	}
}

// TestVendorRecordedFeedsLandOnce: the job in recorded mode, local only, syncs a tenant's
// aws_agent_registry row through the embedded pages with no credential: four discovered, observe-only,
// never-qualifying agents and items (five records, one quarantined for credential-like text), one sighting each with
// vendor aws, region us-east-1 and account 111122223333. A second run records nothing new, keeps first_seen_at and
// advances last_seen_at. The summary names no credential and no endpoint.
func TestVendorRecordedFeedsLandOnce(t *testing.T) {
	previous := pgStop
	admin, l := startPostgres(t)
	stop := pgStop
	pgStop = previous
	t.Cleanup(stop)
	const (
		tenant    = "01999999-0000-7000-8000-0000000000e1"
		connector = "01999999-0000-7000-8000-0000000000e2"
		host      = "agent-registry-control.us-east-1.api.aws"
	)
	if _, err := admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "ah0203-"+tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "ah0203-"+tenant); err != nil {
		t.Fatal(err)
	}
	for _, pack := range []string{"agp.core", "agp.shadow", "agp.shadow.saas_inventory"} {
		if _, err := admin.Exec("INSERT INTO entitlements (tenant_id, pack_id, state, revision) VALUES ($1, $2, 'enabled', 1)", tenant, pack); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(`INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by, created_at, updated_by, updated_at)
		VALUES ($1, $2, 'aws_agent_registry', 'AWS agents', true, jsonb_build_object('endpoint', $3::text, 'region', 'us-east-1'), $4, $5, now(), $5, now())`,
		connector, tenant, "https://"+host, "tenants/"+tenant+"/shadow-connectors/aws-registry", testPrincipal); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := env(t)
	m["SHADOW_SYNC_DATABASE_URL_FILE"] = writeFile(t, dir, "job-dsn", l.job+"\n")
	m["SHADOW_SYNC_VENDOR_FEEDS"] = "recorded"
	m["SHADOW_SYNC_ENVIRONMENT"] = "local"
	m["SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"] = host + ":443"
	want := []string{
		"arn:aws:agent-registry:us-east-1:111122223333:registry/demoRegistry01/record/QuoteAgent01",
		"arn:aws:agent-registry:us-east-1:111122223333:registry/demoRegistry01/record/RenewalBot01",
		"arn:aws:agent-registry:us-east-1:111122223333:registry/demoRegistry01/record/SalesAgent01",
		"arn:aws:agent-registry:us-east-1:111122223333:registry/demoRegistry03/record/ResearchAg01",
	}
	check := func(run string, created int) map[string][2]time.Time {
		t.Helper()
		code, out, errOut := runJob(m)
		var got summary
		if err := json.Unmarshal(out.Bytes(), &got); code != 0 || err != nil || got.Jobs != 1 || got.Syncs != 1 || got.Created != created || len(got.Failed) != 0 {
			t.Fatalf("%s: exit %d summary %+v (%v) stderr %q; want exit 0, one sync, %d created", run, code, got, err, errOut.String(), created)
		}
		for _, leak := range []string{"aws-registry", host, "recorded/"} {
			if bytes.Contains(out.Bytes(), []byte(leak)) || bytes.Contains(errOut.Bytes(), []byte(leak)) {
				t.Fatalf("%s: the output carries %q: %s %s", run, leak, out.String(), errOut.String())
			}
		}
		rows, err := admin.Query(`SELECT s.external_id, v.vendor, v.region, v.account, v.first_seen_at, v.last_seen_at
			FROM shadow_items s JOIN agents a ON a.id = s.agent_id AND a.tenant_id = s.tenant_id
			JOIN shadow_vendor_sightings v ON v.tenant_id = s.tenant_id AND v.item_id = s.id
			WHERE s.tenant_id = $1 AND s.connector_id = $2 AND s.kind = 'aws_agent_registry' AND s.origin = 'discovered'
			AND NOT s.qualify_eligible AND a.origin = 'discovered' AND NOT a.qualify_eligible AND v.connector_id = s.connector_id
			ORDER BY s.external_id`, tenant, connector)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		seen := map[string][2]time.Time{}
		var ids []string
		for rows.Next() {
			var id, vendor, region, account string
			var first, last time.Time
			if err := rows.Scan(&id, &vendor, &region, &account, &first, &last); err != nil {
				t.Fatal(err)
			}
			if vendor != "aws" || region != "us-east-1" || account != "111122223333" {
				t.Fatalf("%s: sighting of %s: %s %s %s", run, id, vendor, region, account)
			}
			ids = append(ids, id)
			seen[id] = [2]time.Time{first, last}
		}
		if strings.Join(ids, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: items with sightings %v, want %v", run, ids, want)
		}
		var items, agents, quarantined, sightings int
		if err := admin.QueryRow(`SELECT (SELECT count(*) FROM shadow_items WHERE tenant_id = $1), (SELECT count(*) FROM agents WHERE tenant_id = $1),
			(SELECT count(*) FROM shadow_quarantine WHERE tenant_id = $1), (SELECT count(*) FROM shadow_vendor_sightings WHERE tenant_id = $1)`, tenant).
			Scan(&items, &agents, &quarantined, &sightings); err != nil {
			t.Fatal(err)
		}
		if items != 4 || agents != 4 || quarantined != 1 || sightings != 4 {
			t.Fatalf("%s: items %d agents %d quarantined %d sightings %d, want 4, 4, 1, 4", run, items, agents, quarantined, sightings)
		}
		return seen
	}
	first := check("first run", 4)
	for id, at := range first {
		if !at[0].Equal(at[1]) {
			t.Fatalf("first run: %s first %v last %v", id, at[0], at[1])
		}
	}
	time.Sleep(10 * time.Millisecond)
	second := check("second run", 0)
	for id, at := range second {
		if !at[0].Equal(first[id][0]) || !at[1].After(first[id][1]) {
			t.Fatalf("second run: %s first %v (was %v) last %v (was %v); want first kept and last later", id, at[0], first[id][0], at[1], first[id][1])
		}
	}
}

// TestGoogleRecordedFeedsLandOnce (P-8): the job in recorded mode, local only, syncs a tenant's
// google_agent_registry row (project acme-demo, location us-central1) through the embedded pages with no credential and
// no token request: three discovered, observe-only, never-qualifying agents and items (four agents, one quarantined
// for credential-like text), one sighting each with vendor google, region us-central1 and account acme-demo. A second
// run records nothing new, keeps first_seen_at and advances last_seen_at. The output names no credential and no host.
func TestGoogleRecordedFeedsLandOnce(t *testing.T) {
	previous := pgStop
	admin, l := startPostgres(t)
	stop := pgStop
	pgStop = previous
	t.Cleanup(stop)
	const (
		tenant    = "01999999-0000-7000-8000-0000000000f1"
		connector = "01999999-0000-7000-8000-0000000000f2"
		host      = "agentregistry.googleapis.com"
		tokenHost = "oauth2.googleapis.com"
	)
	if _, err := admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "ah0205-"+tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "ah0205-"+tenant); err != nil {
		t.Fatal(err)
	}
	for _, pack := range []string{"agp.core", "agp.shadow"} {
		if _, err := admin.Exec("INSERT INTO entitlements (tenant_id, pack_id, state, revision) VALUES ($1, $2, 'enabled', 1)", tenant, pack); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(`INSERT INTO shadow_connectors (id, tenant_id, kind, name, enabled, config, auth_ref, created_by, created_at, updated_by, updated_at)
		VALUES ($1, $2, 'google_agent_registry', 'Google agents', true,
		jsonb_build_object('endpoint', $3::text, 'project', 'acme-demo', 'location', 'us-central1'), $4, $5, now(), $5, now())`,
		connector, tenant, "https://"+host, "tenants/"+tenant+"/shadow-connectors/google-registry", testPrincipal); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := env(t)
	m["SHADOW_SYNC_DATABASE_URL_FILE"] = writeFile(t, dir, "job-dsn", l.job+"\n")
	m["SHADOW_SYNC_VENDOR_FEEDS"] = "recorded"
	m["SHADOW_SYNC_ENVIRONMENT"] = "local"
	m["SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"] = host + ":443," + tokenHost + ":443"
	const prefix = "projects/acme-demo/locations/us-central1/agents/"
	want := []string{
		prefix + "agentregistry-4f2c9a10-7d3e-4b8a-9c61-2e5f0a7b3d01",
		prefix + "agentregistry-8b1d3e22-5a6f-4c7d-8e90-1f2a3b4c5d02",
		prefix + "agentregistry-c3e5f7a9-2b4d-4f6a-8c0e-3d5f7a9b1c03",
	}
	check := func(run string, created int) map[string][2]time.Time {
		t.Helper()
		code, out, errOut := runJob(m)
		var got summary
		if err := json.Unmarshal(out.Bytes(), &got); code != 0 || err != nil || got.Jobs != 1 || got.Syncs != 1 || got.Created != created || len(got.Failed) != 0 {
			t.Fatalf("%s: exit %d summary %+v (%v) stderr %q; want exit 0, one sync, %d created", run, code, got, err, errOut.String(), created)
		}
		for _, leak := range []string{"google-registry", host, tokenHost, "recorded/"} {
			if bytes.Contains(out.Bytes(), []byte(leak)) || bytes.Contains(errOut.Bytes(), []byte(leak)) {
				t.Fatalf("%s: the output carries %q: %s %s", run, leak, out.String(), errOut.String())
			}
		}
		rows, err := admin.Query(`SELECT s.external_id, v.vendor, v.region, v.account, v.vendor_resource_id, v.first_seen_at, v.last_seen_at
			FROM shadow_items s JOIN agents a ON a.id = s.agent_id AND a.tenant_id = s.tenant_id
			JOIN shadow_vendor_sightings v ON v.tenant_id = s.tenant_id AND v.item_id = s.id
			WHERE s.tenant_id = $1 AND s.connector_id = $2 AND s.kind = 'google_agent_registry' AND s.origin = 'discovered'
			AND NOT s.qualify_eligible AND a.origin = 'discovered' AND NOT a.qualify_eligible AND v.connector_id = s.connector_id
			ORDER BY s.external_id`, tenant, connector)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		seen := map[string][2]time.Time{}
		var ids []string
		for rows.Next() {
			var id, vendor, region, account, resource string
			var first, last time.Time
			if err := rows.Scan(&id, &vendor, &region, &account, &resource, &first, &last); err != nil {
				t.Fatal(err)
			}
			if vendor != "google" || region != "us-central1" || account != "acme-demo" || resource != id {
				t.Fatalf("%s: sighting of %s: %s %s %s %s", run, id, vendor, region, account, resource)
			}
			ids = append(ids, id)
			seen[id] = [2]time.Time{first, last}
		}
		if strings.Join(ids, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: items with sightings %v, want %v", run, ids, want)
		}
		var items, agents, quarantined, sightings int
		if err := admin.QueryRow(`SELECT (SELECT count(*) FROM shadow_items WHERE tenant_id = $1), (SELECT count(*) FROM agents WHERE tenant_id = $1),
			(SELECT count(*) FROM shadow_quarantine WHERE tenant_id = $1), (SELECT count(*) FROM shadow_vendor_sightings WHERE tenant_id = $1)`, tenant).
			Scan(&items, &agents, &quarantined, &sightings); err != nil {
			t.Fatal(err)
		}
		if items != 3 || agents != 3 || quarantined != 1 || sightings != 3 {
			t.Fatalf("%s: items %d agents %d quarantined %d sightings %d, want 3, 3, 1, 3", run, items, agents, quarantined, sightings)
		}
		return seen
	}
	first := check("first run", 3)
	for id, at := range first {
		if !at[0].Equal(at[1]) {
			t.Fatalf("first run: %s first %v last %v", id, at[0], at[1])
		}
	}
	time.Sleep(10 * time.Millisecond)
	second := check("second run", 0)
	for id, at := range second {
		if !at[0].Equal(first[id][0]) || !at[1].After(first[id][1]) {
			t.Fatalf("second run: %s first %v (was %v) last %v (was %v); want first kept and last later", id, at[0], first[id][0], at[1], first[id][1])
		}
	}
}
