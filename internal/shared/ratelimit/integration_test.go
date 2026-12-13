//go:build integration

package ratelimit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	pgImageRatelimit     = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	valkeyImageRatelimit = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
	integrationTenant    = "01999999-1000-7000-8000-000000000001"
)

func ratelimitDB(t *testing.T) *sql.DB {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: pgImageRatelimit, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_PASSWORD": "ratelimit-fixture-password", "POSTGRES_DB": "ratelimit"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	open := func(user, password string) *sql.DB {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/ratelimit"}
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
		db, err := sql.Open("postgres", u.String())
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(25 * time.Second)
		for {
			err = db.Ping()
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin := open("postgres", "ratelimit-fixture-password")
	for _, file := range []string{"../../../migrations/0001_tenancy.up.sql", "../../../migrations/0003_audit_events.up.sql", "../../../migrations/0004_outbox.up.sql"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(body)); err != nil {
			t.Fatalf("migration %s: %v", file, err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD 'ratelimit-app-password'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE ratelimit TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	app := open("tenancy_app", "ratelimit-app-password")
	var bypass bool
	if err := app.QueryRow("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil || bypass {
		t.Fatalf("application role bypasses RLS: %v", err)
	}
	return app
}

func ratelimitValkey(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	password := "ratelimit-valkey-fixture"
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: valkeyImageRatelimit, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
	}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(host, port.Port())
	// wait.ForLog can observe the server's own readiness log slightly before
	// the mapped port is actually connect()-able through Rancher Desktop's
	// port forwarder; poll the TCP port itself before handing addr back.
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, time.Second)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey fixture port never became connectable: %v", dialErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Setenv("RATELIMIT_TEST_VALKEY_PASSWORD", password)
	return addr
}

// TestBurstReturns429AndAudit is the task's named integration requirement
// ("Burst -> 429 + audit"): it drives real Valkey counters and a real,
// RLS-enforced Postgres database end to end through the HTTP middleware,
// proving a burst is denied with 429 and that the denial is durably recorded
// as both an audit row and an outbox CloudEvent in the tenant's own
// transaction.
func TestBurstReturns429AndAudit(t *testing.T) {
	db := ratelimitDB(t)
	addr := ratelimitValkey(t)
	counter, err := NewValkeyCounter(addr, os.Getenv("RATELIMIT_TEST_VALKEY_PASSWORD"))
	if err != nil {
		t.Fatal(err)
	}
	limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 2}), Fairness{}, WithNamespace("it:"+t.Name()+":"))
	deny := AuditDenyRecorder{DB: db}
	handler := Middleware(DimensionIngest, limiter, deny)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))

	scopedCtx, err := tenancy.WithTenant(context.Background(), integrationTenant)
	if err != nil {
		t.Fatal(err)
	}
	fire := func() int {
		req := httptest.NewRequest(http.MethodPost, "/ingest", nil).WithContext(scopedCtx)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	for i := 0; i < 2; i++ {
		if code := fire(); code != http.StatusAccepted {
			t.Fatalf("call %d: expected 202 within capacity, got %d", i, code)
		}
	}
	burst := fire()
	if burst != http.StatusTooManyRequests {
		t.Fatalf("expected burst to return 429, got %d", burst)
	}

	// The denial must be visible as this tenant's own audit row.
	readCtx, tx := boundRead(t, db, integrationTenant)
	var action, outcome, resource string
	err = tx.QueryRowContext(readCtx,
		"SELECT action, outcome, resource FROM audit_events WHERE tenant_id = $1 AND action = 'platform.ratelimit.denied' ORDER BY sequence DESC LIMIT 1",
		integrationTenant).Scan(&action, &outcome, &resource)
	if err != nil {
		t.Fatalf("expected an audit row for the denial, got error: %v", err)
	}
	if outcome != "denied" || resource != "ratelimit/ingest" {
		t.Fatalf("unexpected audit row: action=%s outcome=%s resource=%s", action, outcome, resource)
	}

	// And as a corresponding outbox CloudEvent, tenant-scoped.
	var eventType string
	var payload []byte
	err = tx.QueryRowContext(readCtx,
		"SELECT event_type, payload FROM outbox_events WHERE tenant_id = $1 AND event_type = 'platform.ratelimit.denied' ORDER BY available_at DESC LIMIT 1",
		integrationTenant).Scan(&eventType, &payload)
	if err != nil {
		t.Fatalf("expected an outbox event for the denial, got error: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("outbox payload not valid JSON: %v", err)
	}
	if decoded["tenantid"] != integrationTenant {
		t.Fatalf("outbox event leaked or omitted tenant scoping: %+v", decoded)
	}
	_ = tx.Rollback()

	// Cross-tenant isolation: a different tenant sees none of this.
	otherCtx, otherTx := boundRead(t, db, "01999999-1000-7000-8000-000000000002")
	var count int
	if err := otherTx.QueryRowContext(otherCtx, "SELECT count(*) FROM audit_events WHERE action = 'platform.ratelimit.denied'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected 0 visible denial rows for a foreign tenant, got %d", count)
	}
	_ = otherTx.Rollback()
}

func boundRead(t *testing.T, db *sql.DB, tenantID string) (context.Context, *sql.Tx) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return ctx, tx
}

// TestBurstReturns429WhenValkeyUnavailable proves the spec's fail-closed
// contract: when the counter store cannot be reached at all, the middleware
// never silently allows the request through; it returns 503 (a retryable
// dependency failure per the P0 error contract), which is distinct from a
// measured 429 quota denial.
func TestBurstReturns429WhenValkeyUnavailable(t *testing.T) {
	counter, err := NewValkeyCounter("127.0.0.1:1", "") // nothing listens here
	if err != nil {
		t.Fatal(err)
	}
	limiter := NewLimiter(counter, fixedLimits(EditionLimits{Ingest: 5}), Fairness{})
	scopedCtx, err := tenancy.WithTenant(context.Background(), integrationTenant)
	if err != nil {
		t.Fatal(err)
	}
	handler := Middleware(DimensionIngest, limiter, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler must not run when Valkey is unreachable")
	}))
	req := httptest.NewRequest(http.MethodPost, "/ingest", nil).WithContext(scopedCtx)
	rec := httptest.NewRecorder()
	ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	handler.ServeHTTP(rec, req.WithContext(ctx))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Valkey is unreachable, got %d", rec.Code)
	}
}
