//go:build integration

package events

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/testkit"
	"github.com/pingalert/agent-guard/internal/shared/testkit/rlsprobe"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const tenantA = "01999999-0000-7000-8000-000000000001"
const tenantB = "01999999-0000-7000-8000-000000000002"

func outboxDB(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280", ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": "outbox-fixture-password", "POSTGRES_DB": "outbox"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second)}, Started: true})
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/outbox"}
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
	admin := open("postgres", "outbox-fixture-password")
	for _, file := range []string{"../../../migrations/0001_tenancy.up.sql", "../../../migrations/0003_audit_events.up.sql", "../../../migrations/0004_outbox.up.sql"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(body)); err != nil {
			t.Fatalf("migration %s: %v", file, err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD 'outbox-app-password'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE outbox TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	app := open("tenancy_app", "outbox-app-password")
	var bypass bool
	if err := app.QueryRow("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&bypass); err != nil || bypass {
		t.Fatalf("application bypasses RLS: %v", err)
	}
	return admin, app
}

func bound(t *testing.T, db *sql.DB, tenant string) (context.Context, *sql.Tx) {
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

func fixtureEvent(tenant, id, key string) *platformv1.PlatformCloudEventV1 {
	return &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: id, Tenantid: tenant, Source: "urn:platform:test", Type: "platform.event.created", Subject: "object", Time: "2026-09-27T00:00:00Z", Datacontenttype: "application/json", Dataschema: "https://example.org/v1/event.json", Idempotencykey: key, Traceparent: "00-11111111111111111111111111111111-2222222222222222-01", Data: &structpb.Struct{}}
}

func enqueue(t *testing.T, db *sql.DB, tenant, id, key string) {
	t.Helper()
	ctx, tx := bound(t, db, tenant)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if err := (OutboxWriter{}).AddTx(ctx, tx, fixtureEvent(tenant, id, key)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestPublisherRestartDeliversOnceVisible(t *testing.T) {
	_, db := outboxDB(t)
	id := "01999999-0000-7000-8000-000000000003"
	enqueue(t, db, tenantA, id, "restart-key")
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	consumer := testkit.ConsumerHarness{DB: db}
	var mu sync.Mutex
	calls := 0
	sink := SinkFunc(func(ctx context.Context, e *platformv1.PlatformCloudEventV1) error {
		mu.Lock()
		calls++
		mu.Unlock()
		_, err := consumer.Consume(ctx, e)
		return err
	})
	first := Publisher{DB: db, Sink: SinkFunc(func(ctx context.Context, e *platformv1.PlatformCloudEventV1) error {
		if err := sink.Publish(ctx, e); err != nil {
			return err
		}
		panic("publisher killed after sink ack")
	}), SinkTimeout: time.Second, MaxAttempts: 3}
	crashed := false
	func() {
		defer func() {
			if recover() != nil {
				crashed = true
			}
		}()
		_ = first.PollOnce(ctx)
	}()
	if !crashed {
		t.Fatal("expected publisher crash simulation")
	}
	var published sql.NullTime
	readCtx, tx := bound(t, db, tenantA)
	if err := tx.QueryRowContext(readCtx, "SELECT published_at FROM outbox_events WHERE id=$1", id).Scan(&published); err != nil || published.Valid {
		t.Fatalf("marked published before ack: %v %v", published, err)
	}
	_ = tx.Rollback()
	// A process restart has no in-memory dedupe state; only the durable consumer row counts.
	result, err := db.Exec("UPDATE outbox_events SET available_at=now()-interval '1 second' WHERE id=$1", id)
	if err != nil {
		t.Fatal(err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 0 {
		t.Fatalf("unscoped app write bypassed RLS: %d %v", n, err)
	}
	readCtx, tx = bound(t, db, tenantA)
	if _, err := tx.ExecContext(readCtx, "UPDATE outbox_events SET available_at=now()-interval '1 second' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	second := Publisher{DB: db, Sink: sink, SinkTimeout: time.Second, MaxAttempts: 3}
	if err := second.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	readCtx, tx = bound(t, db, tenantA)
	var attempts, visible int
	if err := tx.QueryRowContext(readCtx, "SELECT attempts,published_at FROM outbox_events WHERE id=$1", id).Scan(&attempts, &published); err != nil || !published.Valid || attempts != 0 {
		t.Fatalf("restart did not ack: attempts=%d published=%v err=%v", attempts, published.Valid, err)
	}
	if err := tx.QueryRowContext(readCtx, "SELECT count(*) FROM consumer_events").Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("duplicate visible: %d %v", visible, err)
	}
	_ = tx.Rollback()
	mu.Lock()
	if calls != 2 {
		mu.Unlock()
		t.Fatalf("expected two transport deliveries, got %d", calls)
	}
	mu.Unlock()

	// Two pollers cannot claim a locked row; a different tenant cannot see it.
	enqueue(t, db, tenantA, "01999999-0000-7000-8000-000000000004", "locked-key")
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	blocking := Publisher{DB: db, Sink: SinkFunc(func(context.Context, *platformv1.PlatformCloudEventV1) error { close(entered); <-release; return nil }), SinkTimeout: 2 * time.Second}
	go func() { finished <- blocking.PollOnce(ctx) }()
	<-entered
	if err := second.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	other, _ := tenancy.WithTenant(context.Background(), tenantB)
	if err := second.PollOnce(other); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if calls != 2 {
		mu.Unlock()
		t.Fatalf("concurrent poller double-claimed: %d transport deliveries", calls)
	}
	mu.Unlock()
	readCtx, tx = bound(t, db, tenantB)
	if err := tx.QueryRowContext(readCtx, "SELECT count(*) FROM outbox_events").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("cross tenant row visible: %d %v", visible, err)
	}
	_ = tx.Rollback()
	// A foreign event cannot escape a caller-owned transaction, including a preceding business insert.
	readCtx, tx = bound(t, db, tenantB)
	if _, err := tx.ExecContext(readCtx, "INSERT INTO organizations(id,name,tenant_id) VALUES ($1,'test',$2)", "01999999-0000-7000-8000-000000000098", tenantB); err != nil {
		t.Fatal(err)
	}
	if err := (OutboxWriter{}).AddTx(readCtx, tx, fixtureEvent(tenantA, "01999999-0000-7000-8000-000000000007", "foreign")); err == nil {
		t.Fatal("foreign event accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("business write survived foreign event")
	}

	// A prior committed audit does not authorize a raw unaudited event in a later transaction.
	readCtx, tx = bound(t, db, tenantA)
	if _, err := tx.ExecContext(readCtx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key)
		VALUES ($1,$2,'platform.event.created','object','object','{}','raw-bypass')`, "01999999-0000-7000-8000-000000000008", tenantA); err == nil {
		t.Fatal("raw insert bypassed audit transaction guard")
	}
	_ = tx.Rollback()
	// An audit row alone does not license unsafe raw payloads from the application role.
	readCtx, tx = bound(t, db, tenantA)
	if _, err := (audit.AuditWriter{}).AppendTx(readCtx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(readCtx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key)
		VALUES ($1,$2,'platform.event.created','object','object',$3,'unsafe-key')`, "01999999-0000-7000-8000-000000000009", tenantA, `{"tenantid":"01999999-0000-7000-8000-000000000001","id":"01999999-0000-7000-8000-000000000009","idempotencykey":"unsafe-key","data":{"password":"cleartext"}}`); err == nil {
		t.Fatal("unsafe raw outbox payload accepted")
	}
	_ = tx.Rollback()

	// An unaudited event aborts an earlier business write even if the caller ignores the error.
	readCtx, tx = bound(t, db, tenantB)
	if _, err := tx.ExecContext(readCtx, "INSERT INTO organizations(id,name,tenant_id) VALUES ($1,'test',$2)", "01999999-0000-7000-8000-000000000099", tenantB); err != nil {
		t.Fatal(err)
	}
	if err := (OutboxWriter{}).AddTx(readCtx, tx, fixtureEvent(tenantB, "01999999-0000-7000-8000-000000000005", "unaudited")); err == nil {
		t.Fatal("unaudited write accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("business transaction committed after outbox error")
	}
	readCtx, tx = bound(t, db, tenantB)
	if err := tx.QueryRowContext(readCtx, "SELECT count(*) FROM organizations").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("business write persisted: %d %v", visible, err)
	}
	_ = tx.Rollback()

	// Poison retains its row and never presents as published.
	enqueue(t, db, tenantB, "01999999-0000-7000-8000-000000000006", "poison")
	failing := Publisher{DB: db, Sink: SinkFunc(func(context.Context, *platformv1.PlatformCloudEventV1) error {
		return errors.New("password=do-not-persist")
	}), MaxAttempts: 2, SinkTimeout: time.Second}
	if err := failing.PollOnce(other); err == nil {
		t.Fatal("sink failure accepted")
	}
	readCtx, tx = bound(t, db, tenantB)
	var poison bool
	var reason string
	var available time.Time
	if err := tx.QueryRowContext(readCtx, "SELECT poisoned,attempts,available_at,published_at,last_error FROM outbox_events WHERE id=$1", "01999999-0000-7000-8000-000000000006").Scan(&poison, &attempts, &available, &published, &reason); err != nil || poison || attempts != 1 || published.Valid || reason != "sink_rejected" {
		t.Fatalf("retry state unsafe: poison=%v attempts=%d available=%v published=%v reason=%q err=%v", poison, attempts, available, published.Valid, reason, err)
	}
	var delayed bool
	if err := tx.QueryRowContext(readCtx, "SELECT available_at > now() - interval '2 seconds' AND available_at < now() + interval '5 seconds' FROM outbox_events WHERE id=$1", "01999999-0000-7000-8000-000000000006").Scan(&delayed); err != nil || !delayed {
		t.Fatalf("retry timestamp outside bounded database-clock interval: %v %v", delayed, err)
	}
	_ = tx.Rollback()
	readCtx, tx = bound(t, db, tenantB)
	if _, err := tx.ExecContext(readCtx, "UPDATE outbox_events SET available_at=now()-interval '1 second' WHERE id=$1", "01999999-0000-7000-8000-000000000006"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := failing.PollOnce(other); err == nil {
		t.Fatal("poison threshold accepted")
	}
	readCtx, tx = bound(t, db, tenantB)
	if err := tx.QueryRowContext(readCtx, "SELECT poisoned,attempts,published_at,last_error FROM outbox_events WHERE id=$1", "01999999-0000-7000-8000-000000000006").Scan(&poison, &attempts, &published, &reason); err != nil || !poison || attempts != 2 || published.Valid || reason != "sink_rejected" {
		t.Fatalf("poison not retained safely: poison=%v attempts=%d published=%v reason=%q err=%v", poison, attempts, published.Valid, reason, err)
	}
	if err := tx.QueryRowContext(readCtx, "SELECT count(*) FROM audit_events WHERE action='outbox.quarantine'").Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("poison quarantine not audited: %d %v", visible, err)
	}
}

// A malformed, older row must not starve later events or reach a sink. A failed
// quarantine audit must leave its row untouched so it can be retried safely.
func TestMalformedStoredEventQuarantinedWithoutStarvation(t *testing.T) {
	admin, db := outboxDB(t)
	ctx, tx := bound(t, db, tenantA)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	bad := fixtureEvent(tenantA, "01999999-0000-7000-8000-000000000010", "malformed-key")
	bad.Source = "invalid-source"
	raw, err := protojson.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key,available_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,now()-interval '2 seconds')`, bad.Id, tenantA, bad.Type, bad.Type, bad.Subject, raw, bad.Idempotencykey); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	enqueue(t, db, tenantA, "01999999-0000-7000-8000-000000000011", "valid-after-malformed")
	ctx, _ = tenancy.WithTenant(context.Background(), tenantA)
	called := 0
	p := Publisher{DB: db, Sink: SinkFunc(func(context.Context, *platformv1.PlatformCloudEventV1) error { called++; return nil }), SinkTimeout: time.Second}
	if err := p.PollOnce(ctx); err == nil || strings.Contains(err.Error(), "invalid-source") || strings.Contains(err.Error(), tenantA) {
		t.Fatalf("malformed poll did not fail safely: %v", err)
	}
	if called != 0 {
		t.Fatal("malformed event reached sink")
	}
	ctx, tx = bound(t, db, tenantA)
	var poisoned bool
	var published sql.NullTime
	var lastError string
	var attempts, auditCount int
	if err := tx.QueryRowContext(ctx, "SELECT poisoned,published_at,last_error,attempts FROM outbox_events WHERE id=$1", bad.Id).Scan(&poisoned, &published, &lastError, &attempts); err != nil || !poisoned || published.Valid || lastError != "invalid_event" || attempts != 1 {
		t.Fatalf("malformed row not quarantined: poison=%v published=%v reason=%q attempts=%d err=%v", poisoned, published.Valid, lastError, attempts, err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='outbox.quarantine'").Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("quarantine audit missing: %d %v", auditCount, err)
	}
	_ = tx.Rollback()
	if err := p.PollOnce(ctx); err != nil || called != 1 {
		t.Fatalf("valid row starved: calls=%d err=%v", called, err)
	}

	// Force a same-transaction audit failure on a second malformed row.
	ctx, tx = bound(t, db, tenantA)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	bad.Id = "01999999-0000-7000-8000-000000000012"
	bad.Idempotencykey = "audit-unavailable"
	raw, err = protojson.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key,available_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,now()-interval '2 seconds')`, bad.Id, tenantA, bad.Type, bad.Type, bad.Subject, raw, bad.Idempotencykey); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("REVOKE INSERT ON audit_events FROM tenancy_app"); err != nil {
		t.Fatal(err)
	}
	if err := p.PollOnce(ctx); err == nil {
		t.Fatal("unavailable audit silently quarantined event")
	}
	ctx, tx = bound(t, db, tenantA)
	if err := tx.QueryRowContext(ctx, "SELECT poisoned,attempts,last_error FROM outbox_events WHERE id=$1", bad.Id).Scan(&poisoned, &attempts, &lastError); err != nil || poisoned || attempts != 0 || lastError != "" {
		t.Fatalf("audit failure committed quarantine: %v %d %q %v", poisoned, attempts, lastError, err)
	}
	_ = tx.Rollback()
	if called != 1 {
		t.Fatal("malformed event reached sink after audit failure")
	}
}

func TestOutboxTriggerRejectsCredentialURI(t *testing.T) {
	_, db := outboxDB(t)
	ctx, tx := bound(t, db, tenantA)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	e := fixtureEvent(tenantA, "01999999-0000-7000-8000-000000000013", "schema-safe")
	e.Dataschema = "https://example.org/v1/event.json?api_key=do-not-store"
	raw, err := protojson.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, e.Id, tenantA, e.Type, e.Type, e.Subject, raw, e.Idempotencykey)
	if err == nil {
		t.Fatal("audited raw credential URI persisted")
	}
	pg, ok := err.(*pq.Error)
	if !ok {
		t.Fatal("unexpected database error type")
	}
	if pg.Code != "23514" || pg.Message != "invalid outbox event" {
		t.Fatalf("credential URI rejection masked by another failure: SQLSTATE %s", pg.Code)
	}
}

func TestOutboxTriggerRejectsCredentialDataURL(t *testing.T) {
	_, db := outboxDB(t)
	for _, callback := range []string{
		"https://bob:hunter2@example.org/private",
		"https://bob%3Ahunter2@example.org/private",
		"https://bob%40example.org/private",
		"https://bob%gg.example.org/private",
		"https://example.org/private?api_key=hunter2",
		"https://example.org/private#token=hunter2",
	} {
		ctx, tx := bound(t, db, tenantA)
		if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{Actor: "publisher", Action: "event.create", Resource: "object", Outcome: "allowed"}); err != nil {
			t.Fatal(err)
		}
		e := fixtureEvent(tenantA, "01999999-0000-7000-8000-000000000014", "data-url-safe")
		data, err := structpb.NewStruct(map[string]any{"nested": []any{map[string]any{"callback": callback}}})
		if err != nil {
			t.Fatal(err)
		}
		e.Data = data
		raw, err := protojson.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, e.Id, tenantA, e.Type, e.Type, e.Subject, raw, e.Idempotencykey)
		if err == nil {
			t.Fatal("audited raw credential URL in data persisted")
		}
		pg, ok := err.(*pq.Error)
		if !ok || pg.Code != "23514" || pg.Message != "invalid outbox event" {
			t.Fatal("credential URL rejection masked by another database failure")
		}
		_ = tx.Rollback()
	}
}

// TestOutboxTenantUpdateIsolation: the publisher's retry UPDATE (available_at of
// a pending event) is legal for the owning tenant and affects its row, rolled back; the identical
// UPDATE bound to another tenant succeeds with zero rows.
func TestOutboxTenantUpdateIsolation(t *testing.T) {
	admin, db := outboxDB(t)
	id := "01999999-0000-7000-8000-000000000007"
	enqueue(t, db, tenantA, id, "rls-update-key")
	predicate := `id = $1 AND published_at IS NULL AND NOT poisoned`
	rlsprobe.AssertTenantUpdateIsolated(t, rlsprobe.TenantDBs{App: db, Admin: admin}, tenantA, tenantB, rlsprobe.TenantUpdate{
		Table:     "outbox_events",
		Count:     `SELECT count(*) FROM outbox_events WHERE ` + predicate,
		Update:    `UPDATE outbox_events SET available_at = now() - interval '1 second', attempts = attempts + 1 WHERE ` + predicate,
		CountArgs: []any{id},
	})
}
