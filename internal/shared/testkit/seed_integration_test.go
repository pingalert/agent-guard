//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net"
	"net/url"
	"os/exec"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const seedPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

// otherTenant is a tenant that is not seeded.
const otherTenant = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c99"

func seedSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// F15: the seed plan, applied twice by the superuser after the real migration chain, leaves the
// demo tenant active at revision 1 with its organization, readable by tenancy_app (NOSUPERUSER,
// NOBYPASSRLS, logged in the way db-app-login does it) under RLS for the demo tenant and invisible
// to another tenant. The positive read comes first.
func TestSeedDevDemoTenantReadsAsActive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	password, appPassword := seedSecret(t), seedSecret(t)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: seedPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "local_preview"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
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
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dsn := func(user, pass string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, port.Port()), Path: "/local_preview", RawQuery: "sslmode=disable"}
		return u.String()
	}
	admin, err := sql.Open("postgres", dsn("postgres", password))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	deadline := time.Now().Add(30 * time.Second)
	for err = admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := (migrate.Runner{DB: admin, LockTimeout: 10 * time.Second}).Up(ctx); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	plan, err := exec.Command("bash", "../../../scripts/seed_dev.sh", "--plan").Output()
	if err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	for run := 1; run <= 2; run++ {
		if _, err := admin.ExecContext(ctx, string(plan)); err != nil {
			t.Fatalf("seed plan run %d: %v", run, err)
		}
	}
	var organizations, tenants int
	if err := admin.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM organizations), (SELECT count(*) FROM tenants)").Scan(&organizations, &tenants); err != nil {
		t.Fatal(err)
	}
	if organizations != 1 || tenants != 1 {
		t.Fatalf("after two runs: %d organizations, %d tenants; want 1 and 1", organizations, tenants)
	}
	// The db-app-login statement: tenancy_app gains LOGIN, nothing else.
	if _, err := admin.ExecContext(ctx, "ALTER ROLE tenancy_app WITH LOGIN PASSWORD "+pq.QuoteLiteral(appPassword)); err != nil {
		t.Fatal(err)
	}
	app, err := sql.Open("postgres", dsn("tenancy_app", appPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	var login, super, bypass bool
	if err := app.QueryRowContext(ctx, "SELECT rolcanlogin, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&login, &super, &bypass); err != nil {
		t.Fatal(err)
	}
	if !login || super || bypass {
		t.Fatalf("tenancy_app login=%v super=%v bypassrls=%v; want true false false", login, super, bypass)
	}
	read := func(tenant string) (rows int, state string, revision int64, organization string) {
		t.Helper()
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM tenants").Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows == 1 {
			if err := tx.QueryRowContext(ctx,
				"SELECT t.state, t.lifecycle_revision, o.name FROM tenants t JOIN organizations o ON o.id = t.organization_id WHERE t.id = $1", tenant,
			).Scan(&state, &revision, &organization); err != nil {
				t.Fatalf("demo tenant's organization unreadable under RLS: %v", err)
			}
		}
		return rows, state, revision, organization
	}
	rows, state, revision, organization := read(demoTenant)
	if rows != 1 || state != "active" || revision != 1 || organization != "Demo Organization" {
		t.Fatalf("demo tenant under RLS: rows=%d state=%q revision=%d organization=%q", rows, state, revision, organization)
	}
	if rows, _, _, _ := read(otherTenant); rows != 0 {
		t.Fatalf("another tenant sees %d tenant rows", rows)
	}
}
