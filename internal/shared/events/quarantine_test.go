package events

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const quarantineTenantA = "01999999-0000-7000-8000-000000000021"
const quarantineTenantB = "01999999-0000-7000-8000-000000000022"

// quarantineDB provisions a fresh Postgres (testcontainers, matching the
// pattern already used without a build tag by internal/shared/migrate's
// migrate_test.go) with exactly the migrations this package's quarantine
// path needs: tenancy, audit_events, outbox, and the new outbox_quarantine
// table. It never runs cmd/migrate.
func quarantineDB(t *testing.T) (admin, app *sql.DB) {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280",
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "quarantine-fixture-password", "POSTGRES_DB": "quarantine"},
			WaitingFor:   wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/quarantine"}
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
	admin = open("postgres", "quarantine-fixture-password")
	for _, file := range []string{"../../../migrations/0001_tenancy.up.sql", "../../../migrations/0003_audit_events.up.sql", "../../../migrations/0004_outbox.up.sql", "../../../migrations/0009_outbox_quarantine.up.sql"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(body)); err != nil {
			t.Fatalf("migration %s: %v", file, err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD 'quarantine-app-password'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE quarantine TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	app = open("tenancy_app", "quarantine-app-password")
	return admin, app
}

func quarantineBound(t *testing.T, db *sql.DB, tenant string) (context.Context, *sql.Tx) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return ctx, tx
}

func poisonFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/poison-message.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestPoisonMessageQuarantined proves the named spec fixture (an invalid
// CloudEvent) is quarantined rather than retried: a tenant-RLS
// outbox_quarantine row is written with a redacted payload, a redacted
// audit event is appended, a platform.outbox.quarantined outbox event is
// enqueued, and a foreign tenant can never see the quarantine row.
func TestPoisonMessageQuarantined(t *testing.T) {
	_, db := quarantineDB(t)
	raw := poisonFixture(t)
	outboxID := "01999999-0000-7000-8000-000000000031"

	ctx, tx := quarantineBound(t, db, quarantineTenantA)
	if err := (Quarantine{}).Put(ctx, tx, outboxID, "invalid_event", raw); err != nil {
		t.Fatalf("quarantine rejected poison message: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// The ledger row exists, is redacted, and is scoped to tenant A only.
	ctx, tx = quarantineBound(t, db, quarantineTenantA)
	var reason, payload string
	if err := tx.QueryRowContext(ctx, "SELECT reason, payload_redacted::text FROM outbox_quarantine WHERE outbox_id=$1", outboxID).Scan(&reason, &payload); err != nil {
		t.Fatalf("quarantine row missing: %v", err)
	}
	if reason != "invalid_event" {
		t.Fatalf("reason = %q", reason)
	}
	for _, secret := range []string{"do-not-persist-this-secret", "hunter2"} {
		if strings.Contains(payload, secret) {
			t.Fatalf("quarantine payload leaked secret %q: %s", secret, payload)
		}
	}
	// The fixture's keyed "password" field is scrubbed in place; its URL-embedded
	// credential ("callback": "https://bob:hunter2@...") is not a keyed secret, so
	// the whole payload is safely withheld instead of partially redacted. Either
	// outcome is acceptable here; only a leaked secret (checked above) is not.
	if !strings.Contains(payload, "[REDACTED]") && !strings.Contains(payload, "withheld") {
		t.Fatalf("quarantine payload gives no redaction signal: %s", payload)
	}
	var auditCount int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='outbox.quarantine'").Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("quarantine audit missing: %d %v", auditCount, err)
	}
	var eventType, subject string
	if err := tx.QueryRowContext(ctx, "SELECT event_type, aggregate_id FROM outbox_events WHERE event_type=$1", eventQuarantined).Scan(&eventType, &subject); err != nil {
		t.Fatalf("platform.outbox.quarantined event missing: %v", err)
	}
	if subject != outboxID {
		t.Fatalf("quarantine event subject = %q, want %q", subject, outboxID)
	}
	_ = tx.Rollback()

	// Cross-tenant: tenant B must never see tenant A's quarantine row (RLS).
	ctx, tx = quarantineBound(t, db, quarantineTenantB)
	var foreign int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_quarantine WHERE outbox_id=$1", outboxID).Scan(&foreign); err != nil || foreign != 0 {
		t.Fatalf("cross-tenant quarantine row visible: %d %v", foreign, err)
	}
	_ = tx.Rollback()
}

// TestPoisonDoesNotRetryUnbounded proves that repeatedly re-observing the
// same poison record (e.g. across several relay polls) converges to exactly
// one quarantine row, one audit event, and one outbox event: Put never
// retries or grows the ledger unbounded, and never errors on a replay.
func TestPoisonDoesNotRetryUnbounded(t *testing.T) {
	_, db := quarantineDB(t)
	raw := poisonFixture(t)
	outboxID := "01999999-0000-7000-8000-000000000032"

	for i := 0; i < 5; i++ {
		ctx, tx := quarantineBound(t, db, quarantineTenantA)
		if err := (Quarantine{}).Put(ctx, tx, outboxID, "invalid_event", raw); err != nil {
			t.Fatalf("replay %d: quarantine returned an error instead of a bounded no-op: %v", i, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	ctx, tx := quarantineBound(t, db, quarantineTenantA)
	var rows, auditCount, eventCount int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_quarantine WHERE outbox_id=$1", outboxID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("quarantine ledger grew unbounded: %d rows, err=%v", rows, err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='outbox.quarantine'").Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("quarantine audit re-emitted on replay: %d %v", auditCount, err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events WHERE event_type=$1", eventQuarantined).Scan(&eventCount); err != nil || eventCount != 1 {
		t.Fatalf("quarantine outbox event re-emitted on replay: %d %v", eventCount, err)
	}
	_ = tx.Rollback()
}

// TestQuarantinePutFailureModes asserts the named guard conditions fail
// closed without ever writing a partial ledger row, audit event, or outbox
// event.
func TestQuarantinePutFailureModes(t *testing.T) {
	_, db := quarantineDB(t)
	raw := poisonFixture(t)

	if err := (Quarantine{}).Put(context.Background(), nil, "id", "reason", raw); err == nil {
		t.Fatal("nil transaction accepted")
	}
	unboundTx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := (Quarantine{}).Put(context.Background(), unboundTx, "id", "reason", raw); err == nil {
		t.Fatal("missing tenant context accepted")
	}

	ctx, tx := quarantineBound(t, db, quarantineTenantA)
	if err := (Quarantine{}).Put(ctx, tx, "", "reason", raw); err == nil {
		t.Fatal("empty outbox id accepted")
	}
	_ = tx.Rollback()

	ctx, tx = quarantineBound(t, db, quarantineTenantA)
	if err := (Quarantine{}).Put(ctx, tx, "id", "", raw); err == nil {
		t.Fatal("empty reason accepted")
	}
	_ = tx.Rollback()

	// A transaction bound to a different tenant than the caller's context is refused.
	ctx, tx = quarantineBound(t, db, quarantineTenantA)
	foreignCtx, err := tenancy.WithTenant(context.Background(), quarantineTenantB)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Quarantine{}).Put(foreignCtx, tx, "01999999-0000-7000-8000-000000000033", "invalid_event", raw); err == nil {
		t.Fatal("tenant/transaction mismatch accepted")
	}

	// No partial state: nothing was written for any of the rejected calls above.
	ctx, tx = quarantineBound(t, db, quarantineTenantA)
	var rows int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox_quarantine").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rejected Put left a partial row: %d %v", rows, err)
	}
	_ = tx.Rollback()
}
