//go:build integration

package spireentries

// companion: PostgresRegistry against real Postgres with the governance schema applied by
// the embedded migration runner, read as the non-BYPASSRLS tenancy_app role, and the reconciler
// driven by that registry (the API server is the package's httptest fake).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func dsn(host, port, user, password, db string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + db}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// startPostgres returns (admin, app) pools over a migrated database.
func startPostgres(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := randomHex(t), randomHex(t)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "entries"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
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
	admin, err := sql.Open("postgres", dsn(host, port.Port(), "postgres", password, "entries"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(30 * time.Second)
	for err = admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE entries TO tenancy_app"} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	app, err := sql.Open("postgres", dsn(host, port.Port(), "tenancy_app", appPassword, "entries"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return admin, app
}

func insertAgent(t *testing.T, admin *sql.DB, tenant, agent string, deleted bool) {
	t.Helper()
	now := time.Now().UTC()
	var deletedAt any
	if deleted {
		deletedAt = now
	}
	if _, err := admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, deleted_at, idempotency_key)
		VALUES ($1,$2,'agent','hosted','hosted','enforce','required',$3,true,$4,$4,$5,$6)`,
		agent, tenant, "01999999-0000-7000-8000-0000000000aa", now, deletedAt, "seed-"+agent); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresRegistryActiveAgents(t *testing.T) {
	admin, app := startPostgres(t)
	insertAgent(t, admin, tenantA, agentA1, false)
	insertAgent(t, admin, tenantA, agentA2, true) // retired (soft-deleted)
	insertAgent(t, admin, tenantB, agentB1, false)
	reg := PostgresRegistry{DB: app}
	ctx := context.Background()

	got, err := reg.ActiveAgents(ctx, tenantA)
	if err != nil || len(got) != 1 || got[0] != (AgentRef{TenantID: tenantA, AgentID: agentA1}) {
		t.Fatalf("tenant A: %+v %v", got, err)
	}
	got, err = reg.ActiveAgents(ctx, tenantB)
	if err != nil || len(got) != 1 || got[0].AgentID != agentB1 {
		t.Fatalf("tenant B: %+v %v", got, err)
	}
	if _, err := reg.ActiveAgents(ctx, "not-a-tenant"); err == nil {
		t.Fatal("malformed tenant accepted")
	}
	// RLS: without app.tenant_id bound the application role sees no agents at all, so the
	// registry's rows come only through the tenant-bound transaction.
	var n int
	if err := app.QueryRow(`SELECT count(*) FROM agents`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unbound tenancy_app read %d agents (%v); RLS must hide them", n, err)
	}

	t.Run("reconcile with the Postgres registry", func(t *testing.T) {
		f := newFakeAPI(t)
		r, _ := newReconciler(t, f, reg)
		res, err := r.Tick(ctx)
		if err != nil || res.Created != 2 {
			t.Fatalf("tick: %+v %v", res, err)
		}
		if _, ok := f.get(NamePrefix + agentA2); ok {
			t.Fatal("object created for a soft-deleted agent")
		}
		if _, err := admin.Exec(`UPDATE agents SET deleted_at = now() WHERE id = $1`, agentA1); err != nil {
			t.Fatal(err)
		}
		if res, err := r.Tick(ctx); err != nil || res.Deleted != 1 {
			t.Fatalf("retire tick: %+v %v", res, err)
		}
		// Registry unreachable: no tenant changes, nothing deleted.
		closed, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
		if err != nil {
			t.Fatal(err)
		}
		r.Registry = PostgresRegistry{DB: closed}
		before := len(f.writes())
		res, err = r.Tick(ctx)
		if err != nil || len(res.FailedTenants) != 2 || len(f.writes()) != before {
			t.Fatalf("unreachable registry changed state: %+v %v", res, err)
		}
		if _, ok := f.get(NamePrefix + agentB1); !ok {
			t.Fatal("object deleted while the registry was unreachable")
		}
		if errors.Is(err, ErrUnavailable) {
			t.Fatal("registry failure reported as API unavailability")
		}
	})
}

// TestPostgresRegistrySkipsSuspendedAgents: a suspended agent has no registration entry; the same
// agent re-sponsored (active again) is listed again.
func TestPostgresRegistrySkipsSuspendedAgents(t *testing.T) {
	admin, app := startPostgres(t)
	insertAgent(t, admin, tenantA, agentA1, false)
	insertAgent(t, admin, tenantA, agentA2, false)
	reg := PostgresRegistry{DB: app}
	ctx := context.Background()
	if _, err := admin.Exec(`UPDATE agents SET state = 'suspended_pending_sponsor', suspended_at = now(), sponsor_grace_until = now() + interval '168 hours',
		suspension_cascade_id = '01999999-0000-7000-8000-0000000004c1' WHERE id = $1`, agentA2); err != nil {
		t.Fatal(err)
	}
	got, err := reg.ActiveAgents(ctx, tenantA)
	if err != nil || len(got) != 1 || got[0].AgentID != agentA1 {
		t.Fatalf("suspended agent listed: %+v %v", got, err)
	}
	if _, err := admin.Exec(`UPDATE agents SET state = 'active', sponsor_grace_until = NULL WHERE id = $1`, agentA2); err != nil {
		t.Fatal(err)
	}
	got, err = reg.ActiveAgents(ctx, tenantA)
	if err != nil || len(got) != 2 || got[0].AgentID != min(agentA1, agentA2) || got[1].AgentID != max(agentA1, agentA2) {
		t.Fatalf("re-sponsored agent not listed: %+v %v", got, err)
	}
}
