//go:build integration

// PostgresStore against PostgreSQL 18.6 with every embedded migration applied by the migrate
// runner as the owner, queried as tenancy_app (the cxPostgres fixture shape,
// cmd/control-api/cx_audit_register_test.go).

package scim_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/migrate"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgImage  = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	itTenA   = "01900000-0000-7000-8000-00000000a001"
	itTenB   = "01900000-0000-7000-8000-00000000b001"
	itUserA  = "01900000-0000-7000-8000-00000000a101"
	itUserA2 = "01900000-0000-7000-8000-00000000a102"
	itGroupA = "01900000-0000-7000-8000-00000000a201"
	itUserB  = "01900000-0000-7000-8000-00000000b101"
)

func principalsDB(t *testing.T) (admin, app *sql.DB) {
	t.Helper()
	ctx := context.Background()
	password, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	suffix, _ := randomPassword()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: pgImage, Name: "scim-principals-pg-" + suffix[:12], ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_PASSWORD": password, "POSTGRES_DB": "scim"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, _ := c.Host(ctx)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dsn := func(user, pw string) string {
		return (&url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: net.JoinHostPort(host, port.Port()), Path: "/scim", RawQuery: "sslmode=disable"}).String()
	}
	open := func(d string) *sql.DB {
		db, err := sql.Open("postgres", d)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for err = db.Ping(); err != nil && time.Now().Before(deadline); err = db.Ping() {
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin = open(dsn("postgres", password))
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	appPassword, _ := randomPassword()
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD '" + appPassword + "'", "GRANT CONNECT ON DATABASE scim TO tenancy_app"} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return admin, open(dsn("tenancy_app", appPassword))
}

func user(id, tenant, external, name string, active bool) scim.Principal {
	return scim.Principal{ID: id, TenantID: tenant, ExternalID: external, Kind: "user", UserName: name, DisplayName: name, Active: active}
}

// asTenant runs fn as tenancy_app in one transaction bound to tenant, then rolls it back.
func asTenant(t *testing.T, app *sql.DB, tenant string, fn func(*sql.Tx)) {
	t.Helper()
	tx, err := app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	fn(tx)
}

func sqlState(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return ""
}

// TestPrincipalsMigrationGuards (F10, F11): RLS enabled and forced, the tenant policy
// predicate, exact tenancy_app grants (no DELETE or TRUNCATE, UPDATE only on the mutable
// columns), nothing for PUBLIC, and the kind and user CHECKs.
func TestPrincipalsMigrationGuards(t *testing.T) {
	admin, app := principalsDB(t)
	var enabled, forced bool
	if err := admin.QueryRow(`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'public.principals'::regclass`).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced {
		t.Fatalf("row level security enabled=%v forced=%v", enabled, forced)
	}
	var using, check string
	if err := admin.QueryRow(`SELECT qual, with_check FROM pg_policies WHERE tablename = 'principals' AND policyname = 'principals_tenant_isolation'`).Scan(&using, &check); err != nil {
		t.Fatal(err)
	}
	var policies int
	if err := admin.QueryRow(`SELECT count(*) FROM pg_policies WHERE tablename = 'principals'`).Scan(&policies); err != nil || policies != 1 {
		t.Fatalf("policies = %d: %v", policies, err)
	}
	for name, expr := range map[string]string{"USING": using, "WITH CHECK": check} {
		if !strings.Contains(expr, "tenant_id = (NULLIF(current_setting('app.tenant_id'::text, true), ''::text))::uuid") {
			t.Fatalf("%s predicate = %s", name, expr)
		}
	}
	rows, err := admin.Query(`SELECT privilege_type FROM information_schema.role_table_grants WHERE table_name = 'principals' AND grantee = 'tenancy_app' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var table []string
	for rows.Next() {
		var p string
		_ = rows.Scan(&p)
		table = append(table, p)
	}
	rows.Close()
	if fmt.Sprint(table) != "[INSERT SELECT]" {
		t.Fatalf("tenancy_app table grants = %v", table)
	}
	rows, err = admin.Query(`SELECT column_name FROM information_schema.column_privileges WHERE table_name = 'principals' AND grantee = 'tenancy_app'
		AND privilege_type = 'UPDATE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var columns []string
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		columns = append(columns, c)
	}
	rows.Close()
	if fmt.Sprint(columns) != "[active audited deactivated_at display_name external_id members updated_at user_name]" {
		t.Fatalf("tenancy_app UPDATE columns = %v", columns)
	}
	for _, privilege := range []string{"DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
		var has bool
		if err := admin.QueryRow(`SELECT has_table_privilege('tenancy_app', 'public.principals', $1)`, privilege).Scan(&has); err != nil || has {
			t.Fatalf("tenancy_app %s = %v %v", privilege, has, err)
		}
	}
	var public int
	if err := admin.QueryRow(`SELECT count(*) FROM information_schema.role_table_grants WHERE table_name = 'principals' AND grantee = 'PUBLIC'`).Scan(&public); err != nil || public != 0 {
		t.Fatalf("PUBLIC grants = %d %v", public, err)
	}
	asTenant(t, app, itTenA, func(tx *sql.Tx) {
		if _, err := tx.Exec(`DELETE FROM principals`); sqlState(err) != "42501" {
			t.Fatalf("DELETE as tenancy_app = %v", err)
		}
	})
	asTenant(t, app, itTenA, func(tx *sql.Tx) {
		if _, err := tx.Exec(`TRUNCATE principals`); sqlState(err) != "42501" {
			t.Fatalf("TRUNCATE as tenancy_app = %v", err)
		}
	})
	for name, stmt := range map[string]string{
		"kind":          `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, 'x', 'service', 'u', true)`,
		"user name":     `INSERT INTO principals (id, tenant_id, external_id, kind, active) VALUES ($1, $2, 'x', 'user', true)`,
		"user members":  `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active, members) VALUES ($1, $2, 'x', 'user', 'u', true, ARRAY[$1::uuid])`,
		"external long": `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, repeat('x', 257), 'user', 'u', true)`,
	} {
		if _, err := admin.Exec(stmt, itUserA, itTenA); sqlState(err) != "23514" {
			t.Fatalf("%s CHECK: %v", name, err)
		}
	}
}

// TestPostgresStoreRoundTrip: users and groups round-trip, members in order; Update rewrites
// the mutable fields.
func TestPostgresStoreRoundTrip(t *testing.T) {
	_, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	u := user(itUserA, itTenA, "okta|00u1", "Alice@Example.com", true)
	if err := s.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	group := scim.Principal{ID: itGroupA, TenantID: itTenA, ExternalID: "entra-g1", Kind: "group", DisplayName: "Engineers", Active: true,
		Members: []string{itUserA2, itUserA}}
	if err := s.Create(ctx, group); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, itTenA, itUserA)
	if err != nil || got.ExternalID != "okta|00u1" || got.UserName != "Alice@Example.com" || got.Kind != "user" || !got.Active || got.Audited || got.Members != nil {
		t.Fatalf("user = %+v %v", got, err)
	}
	g, err := s.Get(ctx, itTenA, itGroupA)
	if err != nil || g.Kind != "group" || g.DisplayName != "Engineers" || fmt.Sprint(g.Members) != fmt.Sprint([]string{itUserA2, itUserA}) {
		t.Fatalf("group = %+v %v", g, err)
	}
	u.ExternalID, u.UserName, u.Active = "okta|00u9", "alice2@example.com", false
	if err := s.Update(ctx, got, u); err != nil {
		t.Fatal(err)
	}
	if got, err = s.Get(ctx, itTenA, itUserA); err != nil || got.ExternalID != "okta|00u9" || got.UserName != "alice2@example.com" || got.Active {
		t.Fatalf("updated = %+v %v", got, err)
	}
	if _, err := s.Get(ctx, itTenA, itUserB); !errors.Is(err, scim.ErrNotFound) {
		t.Fatalf("unknown principal = %v", err)
	}
}

// TestPostgresStoreConflict (F6): a duplicate (tenant, kind, external_id) is ErrConflict on
// create and on update; the same external id in another tenant or of another kind is not.
func TestPostgresStoreConflict(t *testing.T) {
	_, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	if err := s.Create(ctx, user(itUserA, itTenA, "okta|dup", "a", true)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, user(itUserA2, itTenA, "okta|dup", "b", true)); !errors.Is(err, scim.ErrConflict) {
		t.Fatalf("duplicate create = %v", err)
	}
	if err := s.Create(ctx, user(itUserA, itTenA, "okta|other", "a", true)); !errors.Is(err, scim.ErrConflict) {
		t.Fatalf("duplicate id = %v", err)
	}
	if err := s.Create(ctx, user(itUserA2, itTenA, "okta|second", "b", true)); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, user(itUserA2, itTenA, "okta|second", "b", true), user(itUserA2, itTenA, "okta|dup", "b", true)); !errors.Is(err, scim.ErrConflict) {
		t.Fatalf("update onto a taken external id = %v", err)
	}
	if err := s.Create(ctx, user(itUserB, itTenB, "okta|dup", "a", true)); err != nil {
		t.Fatalf("same external id in another tenant = %v", err)
	}
	if err := s.Create(ctx, scim.Principal{ID: itGroupA, TenantID: itTenA, ExternalID: "okta|dup", Kind: "group", DisplayName: "g", Active: true}); err != nil {
		t.Fatalf("same external id of another kind = %v", err)
	}
}

// TestPostgresStoreUpdateOnlyWhatWasRead: an Update stores nothing, and answers unavailable, when the row's state, audit
// mark, external id, user name or display name is no longer what the request read; the same Update over the row as it is succeeds.
func TestPostgresStoreUpdateOnlyWhatWasRead(t *testing.T) {
	_, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	for _, tenant := range []struct{ id, tenant string }{{itUserA, itTenA}, {itUserB, itTenB}} {
		if err := s.Create(ctx, user(tenant.id, tenant.tenant, "okta|1", "a", true)); err != nil {
			t.Fatal(err)
		}
	}
	row, err := s.Get(ctx, itTenA, itUserA)
	if err != nil {
		t.Fatal(err)
	}
	next := row
	next.ExternalID, next.UserName = "okta|2", "b"
	for name, change := range map[string]func(*scim.Principal){
		"state":       func(p *scim.Principal) { p.Active = !p.Active },
		"audit mark":  func(p *scim.Principal) { p.Audited = !p.Audited },
		"external id": func(p *scim.Principal) { p.ExternalID = "okta|0" },
		"user name":   func(p *scim.Principal) { p.UserName = "A" },
		"name":        func(p *scim.Principal) { p.DisplayName = "Dana Stale" },
	} {
		stale := row
		change(&stale)
		if err := s.Update(ctx, stale, next); !errors.Is(err, scim.ErrUnavailable) {
			t.Errorf("an update that read another %s = %v, want unavailable", name, err)
		}
	}
	if got, err := s.Get(ctx, itTenA, itUserA); err != nil || got.ExternalID != "okta|1" || got.UserName != "a" || !got.Active {
		t.Fatalf("the row after stale updates: %+v %v", got, err)
	}
	if err := s.Update(ctx, row, next); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, itTenB, itUserB); got.ExternalID != "okta|1" || got.UserName != "a" {
		t.Fatalf("tenant B's row changed: %+v", got)
	}
}

// TestPostgresStoreDisableAndAudited (F9, F12, F13): Disable clears active, MarkAudited sets
// audited and a later Update (the SCIM sync after a deprovision) never clears audited. Every
// active-to-inactive transition (Disable, Update, or a Create inactive) records deactivated_at;
// a Disable of an inactive principal (a retry) keeps it and audited; a reactivation keeps both;
// the Disable after a reactivation records a later instant and clears audited (controller
// ruling 2026-10-07: the new deactivation is not audited yet).
func TestPostgresStoreDisableAndAudited(t *testing.T) {
	admin, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	deactivatedAt := func(id string) sql.NullTime {
		t.Helper()
		var at sql.NullTime
		if err := admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	// update stores u over the row as it is now.
	update := func(u scim.Principal) error {
		read, err := s.Get(ctx, itTenA, u.ID)
		if err != nil {
			return err
		}
		return s.Update(ctx, read, u)
	}
	u := user(itUserA, itTenA, "okta|1", "a", true)
	if err := s.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if at := deactivatedAt(itUserA); at.Valid {
		t.Fatalf("active principal deactivated_at = %v", at.Time)
	}
	if err := s.Disable(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, itTenA, itUserA); got.Active || got.Audited {
		t.Fatalf("after disable = %+v", got)
	}
	first := deactivatedAt(itUserA)
	if !first.Valid {
		t.Fatal("Disable recorded no deactivated_at")
	}
	if err := s.Disable(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	if again := deactivatedAt(itUserA); !again.Valid || !again.Time.Equal(first.Time) {
		t.Fatalf("Disable of an inactive principal moved deactivated_at %v -> %v", first.Time, again.Time)
	}
	if err := s.MarkAudited(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	u.Active = false
	u.Audited = false
	u.UserName = "renamed"
	if err := update(u); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, itTenA, itUserA)
	if err != nil || got.Active || !got.Audited || got.UserName != "renamed" {
		t.Fatalf("after update = %+v %v", got, err)
	}
	if err := s.Disable(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, itTenA, itUserA); !got.Audited || !deactivatedAt(itUserA).Time.Equal(first.Time) {
		t.Fatalf("retry Disable of an audited inactive principal = %+v at %v", got, deactivatedAt(itUserA).Time)
	}
	u.Active = true
	if err := update(u); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, itTenA, itUserA); !got.Active || !got.Audited || !deactivatedAt(itUserA).Time.Equal(first.Time) {
		t.Fatalf("after reactivation = %+v at %v", got, deactivatedAt(itUserA).Time)
	}
	if err := s.Disable(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	second := deactivatedAt(itUserA)
	if got, _ := s.Get(ctx, itTenA, itUserA); got.Active || got.Audited || !second.Valid || !second.Time.After(first.Time) {
		t.Fatalf("Disable after reactivation = %+v at %v (first %v)", got, second.Time, first.Time)
	}
	// Update deactivating an active principal is the same transition; Create inactive records it.
	if err := s.MarkAudited(ctx, itTenA, itUserA); err != nil {
		t.Fatal(err)
	}
	u.Active = true
	if err := update(u); err != nil {
		t.Fatal(err)
	}
	u.Active = false
	if err := update(u); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, itTenA, itUserA); got.Active || got.Audited || !deactivatedAt(itUserA).Time.After(second.Time) {
		t.Fatalf("Update deactivating = %+v at %v (previous %v)", got, deactivatedAt(itUserA).Time, second.Time)
	}
	const createdInactive = "01900000-0000-7000-8000-00000000a1f1"
	if err := s.Create(ctx, user(createdInactive, itTenA, "okta|2", "b", false)); err != nil {
		t.Fatal(err)
	}
	if at := deactivatedAt(createdInactive); !at.Valid {
		t.Fatal("Create inactive recorded no deactivated_at")
	}
	for name, err := range map[string]error{"disable": s.Disable(ctx, itTenA, itUserA2), "audited": s.MarkAudited(ctx, itTenA, itUserA2),
		"update": update(user(itUserA2, itTenA, "okta|x", "x", true))} {
		if !errors.Is(err, scim.ErrNotFound) {
			t.Fatalf("%s of an unknown principal = %v", name, err)
		}
	}
}

// TestPostgresStoreTenantIsolation (F5, F10): the owner tenant holds an eligible
// active row; through the store tenant B cannot read, update, disable or mark it (ErrNotFound)
// and it is unchanged; as tenancy_app bound to B, SELECT sees 0 rows, the exact UPDATE predicate
// affects 0 rows while the same statement bound to A affects 1 (the positive control, rolled
// back), and an INSERT of A's tenant id is refused by the policy.
func TestPostgresStoreTenantIsolation(t *testing.T) {
	admin, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	if err := s.Create(ctx, user(itUserA, itTenA, "okta|a", "alice", true)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, user(itUserB, itTenB, "okta|b", "bob", true)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, itTenB, itUserA); !errors.Is(err, scim.ErrNotFound) {
		t.Fatalf("foreign get = %v", err)
	}
	for name, err := range map[string]error{
		"disable": s.Disable(ctx, itTenB, itUserA), "audited": s.MarkAudited(ctx, itTenB, itUserA),
	} {
		if !errors.Is(err, scim.ErrNotFound) {
			t.Fatalf("foreign %s = %v", name, err)
		}
	}
	foreign := user(itUserA, itTenB, "okta|a", "alice", true)
	if err := s.Update(ctx, foreign, foreign); !errors.Is(err, scim.ErrUnavailable) {
		t.Fatalf("foreign update = %v", err)
	}
	if m, err := s.LoginState(ctx, itTenB, "okta|a", "alice"); err != nil || m.Status != scim.LoginNoMatch {
		t.Fatalf("foreign login state = %+v %v", m, err)
	}
	var active, audited bool
	var name string
	if err := admin.QueryRow(`SELECT active, audited, user_name FROM principals WHERE id = $1`, itUserA).Scan(&active, &audited, &name); err != nil ||
		!active || audited || name != "alice" {
		t.Fatalf("owner row changed: active=%v audited=%v name=%q %v", active, audited, name, err)
	}
	const update = `UPDATE principals SET active = false, updated_at = now() WHERE id = $1 AND tenant_id = $2`
	asTenant(t, app, itTenB, func(tx *sql.Tx) {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM principals WHERE tenant_id = $1`, itTenA).Scan(&n); err != nil || n != 0 {
			t.Fatalf("foreign SELECT = %d %v", n, err)
		}
		res, err := tx.Exec(update, itUserA, itTenA)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Fatalf("foreign UPDATE affected %d rows", n)
		}
	})
	asTenant(t, app, itTenA, func(tx *sql.Tx) {
		res, err := tx.Exec(update, itUserA, itTenA)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("owner UPDATE (positive control) affected %d rows", n)
		}
	})
	asTenant(t, app, itTenB, func(tx *sql.Tx) {
		_, err := tx.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, 'okta|x', 'user', 'x', true)`, itUserA2, itTenA)
		if sqlState(err) != "42501" {
			t.Fatalf("foreign INSERT = %v", err)
		}
	})
	if err := admin.QueryRow(`SELECT active FROM principals WHERE id = $1`, itUserA).Scan(&active); err != nil || !active {
		t.Fatalf("owner row after the rolled-back control: active=%v %v", active, err)
	}
}

// TestPostgresStoreLoginState: external_id decides first; otherwise every user with the same
// lower-cased user name, any inactive one refusing; groups never match; unknown is no match.
func TestPostgresStoreLoginState(t *testing.T) {
	_, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	ids := []string{itUserA, itUserA2, "01900000-0000-7000-8000-00000000a103", "01900000-0000-7000-8000-00000000a104", "01900000-0000-7000-8000-00000000a105"}
	for _, p := range []scim.Principal{
		user(ids[0], itTenA, "okta|active", "Alice@Example.com", true),
		user(ids[1], itTenA, "okta|gone", "Bob@Example.com", false),
		user(ids[2], itTenA, "okta|carol1", "carol", true),
		user(ids[3], itTenA, "okta|carol2", "CAROL", false),
		{ID: ids[4], TenantID: itTenA, ExternalID: "grp", Kind: "group", DisplayName: "dave", UserName: "dave", Active: false},
	} {
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		subject, name string
		want          scim.LoginMatch
	}{
		{"okta|active", "", scim.LoginMatch{Status: scim.LoginActive, By: "external_id"}},
		{"okta|gone", "", scim.LoginMatch{Status: scim.LoginInactive, By: "external_id"}},
		{"okta|active", "bob@example.com", scim.LoginMatch{Status: scim.LoginActive, By: "external_id"}},
		{"oidc-sub-1", "bob@example.com", scim.LoginMatch{Status: scim.LoginInactive, By: "user_name"}},
		{"oidc-sub-1", "alice@example.com", scim.LoginMatch{Status: scim.LoginActive, By: "user_name"}},
		{"oidc-sub-1", "carol", scim.LoginMatch{Status: scim.LoginInactive, By: "user_name"}},
		{"oidc-sub-1", "dave", scim.LoginMatch{Status: scim.LoginNoMatch}},
		{"oidc-sub-1", "", scim.LoginMatch{Status: scim.LoginNoMatch}},
		{"OKTA|GONE", "", scim.LoginMatch{Status: scim.LoginNoMatch}},
	} {
		got, err := s.LoginState(ctx, itTenA, tc.subject, tc.name)
		if err != nil || got != tc.want {
			t.Fatalf("LoginState(%q, %q) = %+v %v, want %+v", tc.subject, tc.name, got, err, tc.want)
		}
	}
}

// TestPostgresStoreFindByExternalID: the (tenant, kind, external_id) lookup a
// conflicting POST uses finds the tenant's own principal of that kind only; another tenant's
// or another kind's principal with the same external id is not found.
func TestPostgresStoreFindByExternalID(t *testing.T) {
	_, app := principalsDB(t)
	ctx := context.Background()
	s := scim.NewPostgresStore(app)
	if err := s.Create(ctx, user(itUserA, itTenA, "okta|find", "find@example.com", false)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, user(itUserB, itTenB, "okta|find", "other@example.com", true)); err != nil {
		t.Fatal(err)
	}
	got, err := s.FindByExternalID(ctx, itTenA, "user", "okta|find")
	if err != nil || got.ID != itUserA || got.TenantID != itTenA || got.Active || got.UserName != "find@example.com" {
		t.Fatalf("find = %+v %v", got, err)
	}
	for name, call := range map[string][3]string{
		"other kind":     {itTenA, "group", "okta|find"},
		"unknown":        {itTenA, "user", "okta|missing"},
		"bad kind":       {itTenA, "robot", "okta|find"},
		"empty external": {itTenA, "user", ""},
	} {
		if _, err := s.FindByExternalID(ctx, call[0], call[1], call[2]); !errors.Is(err, scim.ErrNotFound) {
			t.Fatalf("%s: err = %v, want ErrNotFound", name, err)
		}
	}
	if b, err := s.FindByExternalID(ctx, itTenB, "user", "okta|find"); err != nil || b.ID != itUserB {
		t.Fatalf("tenant B's own = %+v %v", b, err)
	}
}
