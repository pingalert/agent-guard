//go:build integration

package idor

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Same pinned image as the P0 tenancy isolation suite.
const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func dsn(host, port, user, password, database string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: host + ":" + port, Path: database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// startRLSStore starts Postgres, applies the P0 tenancy migration, seeds the
// fixture tenants as the owner, and returns the P0 PostgresStore connected as
// the non-owner tenancy_app role so RLS is enforced on every read.
func startRLSStore(t *testing.T, fx idorFixture) *tenancy.PostgresStore {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password := randomHex(t, 18)
	appPassword := randomHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Name:         "cx-sec-idor-pg-" + randomHex(t, 6),
			Image:        postgresImage,
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "tenancy"},
			WaitingFor:   wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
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
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("postgres", dsn(host, mapped.Port(), "postgres", password, "tenancy"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err = admin.PingContext(ctx); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../../../migrations/0001_tenancy.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.ExecContext(ctx, string(migration)); err != nil {
		t.Fatalf("apply tenancy migration: %v", err)
	}
	for _, stmt := range []string{
		"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword),
		"GRANT CONNECT ON DATABASE tenancy TO tenancy_app",
	} {
		if _, err = admin.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	a, b := fx.Tenants.Actor, fx.Tenants.Foreign
	if _, err = admin.ExecContext(ctx, `INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'idor-org-a', $2), ($3, 'idor-org-b', $4)`, a.OrganizationID, a.ID, b.OrganizationID, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.ExecContext(ctx, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1), ($4, $5, $6, 'active', $4)`, a.ID, a.OrganizationID, a.Slug, b.ID, b.OrganizationID, b.Slug); err != nil {
		t.Fatal(err)
	}
	// Precondition: both rows exist, so a 404 below is RLS, not a missing seed.
	var rows int
	if err = admin.QueryRowContext(ctx, `SELECT count(*) FROM tenants WHERE id IN ($1, $2)`, a.ID, b.ID).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("seed rows = %d (%v), want 2", rows, err)
	}
	app, err := sql.Open("postgres", dsn(host, mapped.Port(), "tenancy_app", appPassword, "tenancy"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	if err = app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var bypass bool
	if err = app.QueryRowContext(ctx, `SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&bypass); err != nil || bypass {
		t.Fatalf("app role bypasses RLS (%v)", err)
	}
	store, err := tenancy.NewPostgres(app, tenancy.TopologyPooled)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// TestCrossTenantGetReturns404 is the automated IDOR suite for the isolation
// gate: every fixture case runs over real HTTP against the P0 tenancy handler
// backed by Postgres RLS. A cross-tenant GET must be a 404 indistinguishable
// from an absent resource and never 403.
func TestCrossTenantGetReturns404(t *testing.T) {
	fx := loadIDORFixture(t)
	store := startRLSStore(t, fx)
	results := runIDORSuite(t, fx, newHarness(t, fx, tenancy.NewHandler(store)))
	if len(results) != len(fx.Cases) {
		t.Fatalf("ran %d of %d cases", len(results), len(fx.Cases))
	}
	if path := os.Getenv("IDOR_CASE_LOG"); path != "" {
		raw, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(fmt.Errorf("write case log: %w", err))
		}
	}
}
