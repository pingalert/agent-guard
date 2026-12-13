//go:build integration

package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const pgImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
const tenantOne = "01999999-0000-7000-8000-000000000001"
const tenantTwo = "01999999-0000-7000-8000-000000000002"

func auditDB(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: pgImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": "audit-fixture-password", "POSTGRES_DB": "audit"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second)}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(ctx) })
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
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port.Port()), Path: "/audit"}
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
	admin := open("postgres", "audit-fixture-password")
	for _, file := range []string{"../../../migrations/0001_tenancy.up.sql", "../../../migrations/0003_audit_events.up.sql", "../../../migrations/0012_audit_secret_detector.up.sql"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD 'app-fixture-password'"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("GRANT CONNECT ON DATABASE audit TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	return admin, open("tenancy_app", "app-fixture-password")
}

func scoped(t *testing.T, db *sql.DB, id string) (context.Context, *sql.Tx) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), id)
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

func appendFixture(t *testing.T, db *sql.DB, tenant string) Event {
	t.Helper()
	ctx, tx := scoped(t, db, tenant)
	e, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Actor: "test", Action: "tenant.create", Resource: "tenant", Outcome: "allowed", Payload: json.RawMessage(`{"headers":{"authorization":"Bearer topsecret"}}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAuditTableRejectsUpdateDeleteIntegration(t *testing.T) {
	admin, app := auditDB(t)
	e := appendFixture(t, app, tenantOne)
	for _, query := range []string{"UPDATE audit_events SET action = 'forged' WHERE id = $1", "DELETE FROM audit_events WHERE id = $1", "TRUNCATE audit_events"} {
		ctx, tx := scoped(t, app, tenantOne)
		if _, err := tx.ExecContext(ctx, query, e.ID); err == nil {
			t.Fatalf("app mutation accepted: %s", query)
		}
	}
	// The trigger still protects rows if a future migration accidentally broadens grants.
	if _, err := admin.Exec("GRANT UPDATE, DELETE, TRUNCATE ON audit_events TO tenancy_app"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("CREATE POLICY audit_fixture_mutation ON audit_events FOR ALL TO tenancy_app USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"UPDATE audit_events SET action = 'forged' WHERE id = $1", "DELETE FROM audit_events WHERE id = $1", "TRUNCATE audit_events"} {
		ctx, tx := scoped(t, app, tenantOne)
		if _, err := tx.ExecContext(ctx, query, e.ID); err == nil {
			t.Fatalf("trigger accepted: %s", query)
		}
	}
}

// the tenant audit log is read by every role holding audit.read (auditor, admin) and
// by no other role, whatever header the request carries.
func TestCreateTenantAuditVisibleOnlyToAuditRead(t *testing.T) {
	_, app := auditDB(t)
	e := appendFixture(t, app, tenantOne)
	appendFixture(t, app, tenantTwo)
	h := NewHandler(app)
	request := func(tenant, role, path string) *httptest.ResponseRecorder {
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		ctx = WithVerifiedIdentity(ctx, role, "01999999-0000-7000-8000-0000000000a2")
		r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
		r.Header.Set("X-Role", "auditor")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, role := range []string{"operator", "reviewer", "adjudicator", "agent-owner", "security-lead", "unknown"} {
		if got := request(tenantOne, role, "/api/v1/audit-events"); got.Code != http.StatusForbidden {
			t.Fatalf("%s (spoofed header) authorized: %d", role, got.Code)
		}
	}
	got := request(tenantOne, "auditor", "/api/v1/audit-events?limit=1")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), e.ID) || strings.Contains(got.Body.String(), tenantTwo) || strings.Contains(got.Body.String(), "topsecret") {
		t.Fatalf("auditor response status=%d body=%s", got.Code, got.Body.String())
	}
	// The auditor's read appended one audit.read row, so the fixture is the admin's second row.
	if got := request(tenantOne, "admin", "/api/v1/audit-events?limit=2"); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), e.ID) || strings.Contains(got.Body.String(), tenantTwo) {
		t.Fatalf("admin response status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request(tenantTwo, "auditor", "/api/v1/audit-events?cursor="+e.ID); got.Code != http.StatusNotFound {
		t.Fatalf("foreign cursor status=%d", got.Code)
	}
	ctx, err := tenancy.WithTenant(context.Background(), tenantOne)
	if err != nil {
		t.Fatal(err)
	}
	missingPrincipal := httptest.NewRecorder()
	h.ServeHTTP(missingPrincipal, httptest.NewRequest(http.MethodGet, "/api/v1/audit-events", nil).WithContext(WithVerifiedIdentity(ctx, "auditor", "")))
	if missingPrincipal.Code != http.StatusUnauthorized {
		t.Fatalf("missing verified principal authorized: %d", missingPrincipal.Code)
	}
	_, readTx := scoped(t, app, tenantOne)
	var actor string
	if err := readTx.QueryRowContext(ctx, "SELECT actor FROM audit_events WHERE action='audit.read' ORDER BY sequence DESC LIMIT 1").Scan(&actor); err != nil {
		t.Fatal(err)
	}
	if actor == "auditor" || !strings.HasPrefix(actor, "principal:") || strings.Contains(actor, "01999999") {
		t.Fatalf("audit read lacks pseudonym: %q", actor)
	}
}

func TestConcurrentHashChainAndBusinessRollback(t *testing.T) {
	_, app := auditDB(t)
	ctx, tx := scoped(t, app, tenantOne)
	if _, err := tx.ExecContext(ctx, "INSERT INTO organizations (id,name,tenant_id) VALUES ($1,'test',$2)", "01999999-0000-7000-8000-0000000000a1", tenantOne); err != nil {
		t.Fatal(err)
	}
	if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Action: "org.create", Actor: "test", Resource: "org", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	ctx, tx = scoped(t, app, tenantOne)
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback left audit rows: %d %v", count, err)
	}
	_ = tx.Rollback()
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, err := tenancy.WithTenant(context.Background(), tenantOne)
			if err != nil {
				errs <- err
				return
			}
			tx, err := app.BeginTx(ctx, nil)
			if err != nil {
				errs <- err
				return
			}
			defer tx.Rollback()
			if err = tenancy.BindTx(ctx, tx); err == nil {
				_, err = (AuditWriter{}).AppendTx(ctx, tx, Event{Action: "test", Actor: "test", Resource: "org", Outcome: "allowed"})
			}
			if err == nil {
				err = tx.Commit()
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, tx = scoped(t, app, tenantOne)
	rows, err := tx.QueryContext(ctx, "SELECT id, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle, payload_redacted, previous_hash, event_hash FROM audit_events ORDER BY sequence")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	previous := strings.Repeat("0", 64)
	for rows.Next() {
		var e Event
		e.TenantID = tenantOne
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID, &e.PolicyBundle, &e.Payload, &e.PreviousHash, &e.EventHash); err != nil {
			t.Fatal(err)
		}
		if e.PreviousHash != previous || HashEvent(e, previous) != e.EventHash {
			t.Fatal("concurrent chain fork or hash mismatch")
		}
		previous = e.EventHash
		count++
	}
	if count != 12 {
		t.Fatalf("chain length=%d", count)
	}
}

func TestAppendRequiresBoundTenant(t *testing.T) {
	_, app := auditDB(t)
	tx, err := app.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := (AuditWriter{}).AppendTx(context.Background(), tx, Event{}); err == nil {
		t.Fatal("nil scope accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("missing scope left tx usable")
	}
	ctx, err := tenancy.WithTenant(context.Background(), tenantOne)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{}); err == nil {
		t.Fatal("unbound transaction accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("unbound scope left tx usable")
	}
	tx, err = app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", RequestID: "Bearer raw-secret-1234"}); err == nil {
		t.Fatal("secret in metadata accepted")
	}
}

func TestStoredPayloadHashRoundTrip(t *testing.T) {
	_, app := auditDB(t)
	ctx, tx := scoped(t, app, tenantOne)
	e, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", Payload: json.RawMessage(`{"alpha":{"charlie":"safe","b":"safe"},"b":"safe"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	ctx, tx = scoped(t, app, tenantOne)
	var stored json.RawMessage
	if err := tx.QueryRowContext(ctx, "SELECT payload_redacted FROM audit_events WHERE id = $1", e.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	e.Payload = stored
	if got := HashEvent(e, e.PreviousHash); got != e.EventHash {
		t.Fatalf("stored JSON changed hash: %s versus %s", got, e.EventHash)
	}
}

func TestDirectAppInsertRejectsSecretsAndForgedChain(t *testing.T) {
	_, app := auditDB(t)
	for _, sample := range []struct {
		payload     string
		validDigest bool
		reason      string
	}{
		{`{"nested":{"credential":"sk_live_abcdefghijklmnop"}}`, true, "invalid audit event"},
		{`{"label":"sk_live_abcdefghijklmnop"}`, true, "invalid audit event"},
		{`{"note":"sk_live_abcdefghijklmnop","note":"safe"}`, true, "invalid audit event"},
		{`{"nested":{"note":"sk_live_abcdefghijklmnop","note":"safe"}}`, true, "invalid audit event"},
		{`{"sk_live_abcdefghijklmnop":"safe"}`, true, "invalid audit event"},
		{`{"ok":"safe"}`, false, "invalid audit chain"},
	} {
		ctx, tx := scoped(t, app, tenantOne)
		candidate := Event{ID: "01999999-0000-7000-8000-0000000000f1", TenantID: tenantOne, OccurredAt: time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", Payload: json.RawMessage(sample.payload)}
		digest := strings.Repeat("a", 64)
		if sample.validDigest {
			digest = HashEvent(candidate, strings.Repeat("0", 64))
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
			(id,tenant_id,occurred_at,actor,action,resource,outcome,request_id,trace_id,policy_bundle,payload_redacted,previous_hash,event_hash)
			VALUES ($1,$2,$3,'test','test','test','allowed','','','',$4,$5,$6)`,
			candidate.ID, tenantOne, candidate.OccurredAt, sample.payload, strings.Repeat("0", 64), digest)
		if err == nil {
			t.Fatal("direct app insert accepted unverified payload or digest")
		}
		if !strings.Contains(err.Error(), sample.reason) {
			t.Fatalf("direct app insert failed for wrong reason: %v", err)
		}
		_ = tx.Rollback()
	}
	head := appendFixture(t, app, tenantOne)
	ctx, tx := scoped(t, app, tenantOne)
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
		(id,tenant_id,occurred_at,actor,action,resource,outcome,request_id,trace_id,policy_bundle,payload_redacted,previous_hash,event_hash)
		VALUES ($1,$2,$3,'test','test','test','allowed','','','','{}',$4,$5)`,
		"01999999-0000-7000-8000-0000000000f2", tenantOne, time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), strings.Repeat("0", 64), strings.Repeat("b", 64))
	if err == nil {
		t.Fatal("forked predecessor accepted")
	}
	_ = tx.Rollback()
	ctx, tx = scoped(t, app, tenantOne)
	metadata := Event{ID: "01999999-0000-7000-8000-0000000000f3", TenantID: tenantOne, OccurredAt: time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", RequestID: "Bearer topsecretmetadata", Payload: json.RawMessage(`{}`)}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events
		(id,tenant_id,occurred_at,actor,action,resource,outcome,request_id,trace_id,policy_bundle,payload_redacted,previous_hash,event_hash)
		VALUES ($1,$2,$3,'test','test','test','allowed',$4,'','','{}',$5,$6)`, metadata.ID, tenantOne, metadata.OccurredAt, metadata.RequestID, head.EventHash, HashEvent(metadata, head.EventHash))
	if err == nil {
		t.Fatal("credential-bearing metadata accepted")
	}
}

func TestAppendErrorRollsBackEarlierBusinessWrite(t *testing.T) {
	_, app := auditDB(t)
	ctx, tx := scoped(t, app, tenantOne)
	org := "01999999-0000-7000-8000-0000000000d1"
	if _, err := tx.ExecContext(ctx, "INSERT INTO organizations (id,name,tenant_id) VALUES ($1,'test',$2)", org, tenantOne); err != nil {
		t.Fatal(err)
	}
	if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", Payload: json.RawMessage(`{"broken":`)}); err == nil {
		t.Fatal("malformed payload accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("caller committed unaudited business write")
	}
	ctx, check := scoped(t, app, tenantOne)
	var count int
	if err := check.QueryRowContext(ctx, "SELECT count(*) FROM organizations WHERE id=$1", org).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unaudited org persisted: %d %v", count, err)
	}
}

func TestAppendDBErrorRollsBackEarlierBusinessWrite(t *testing.T) {
	_, app := auditDB(t)
	existing := appendFixture(t, app, tenantOne)
	ctx, tx := scoped(t, app, tenantOne)
	org := "01999999-0000-7000-8000-0000000000d2"
	if _, err := tx.ExecContext(ctx, "INSERT INTO organizations (id,name,tenant_id) VALUES ($1,'test',$2)", org, tenantOne); err != nil {
		t.Fatal(err)
	}
	if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{ID: existing.ID, Actor: "test", Action: "test", Resource: "test", Outcome: "allowed"}); err == nil {
		t.Fatal("duplicate ID accepted")
	}
	if err := tx.Commit(); err == nil {
		t.Fatal("caller committed business write after DB insert error")
	}
	ctx, check := scoped(t, app, tenantOne)
	var count int
	if err := check.QueryRowContext(ctx, "SELECT count(*) FROM organizations WHERE id=$1", org).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unaudited org persisted: %d %v", count, err)
	}
}

// F6 at the database: the payload_safe and validate_audit_insert triggers must accept
// identifiers containing "sk_" and still refuse real-shaped keys inserted directly.
func TestDBSecretDetectorSkBoundaries(t *testing.T) {
	_, app := auditDB(t)
	for _, name := range skFalsePositives {
		ctx, tx := scoped(t, app, tenantOne)
		payload, _ := json.Marshal(map[string]any{name: "safe", "note": name, "task_id": "x"})
		if _, err := (AuditWriter{}).AppendTx(ctx, tx, Event{Actor: "test", Action: name, Resource: "test", Outcome: "allowed", TraceID: name, Payload: payload}); err != nil {
			t.Errorf("identifier %q refused: %v", name, err)
		}
		_ = tx.Rollback()
	}
	for _, key := range skRealShaped {
		for _, payload := range []map[string]any{{"note": key}, {"note": "line\n" + key}, {key: "safe"}} {
			raw, _ := json.Marshal(payload)
			ctx, tx := scoped(t, app, tenantOne)
			candidate := Event{ID: "01999999-0000-7000-8000-0000000000f4", TenantID: tenantOne, OccurredAt: time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), Actor: "test", Action: "test", Resource: "test", Outcome: "allowed", Payload: raw}
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
				(id,tenant_id,occurred_at,actor,action,resource,outcome,request_id,trace_id,policy_bundle,payload_redacted,previous_hash,event_hash)
				VALUES ($1,$2,$3,'test','test','test','allowed','','','',$4,$5,$6)`,
				candidate.ID, tenantOne, candidate.OccurredAt, string(raw), strings.Repeat("0", 64), HashEvent(candidate, strings.Repeat("0", 64)))
			if err == nil || !strings.Contains(err.Error(), "invalid audit event") {
				t.Errorf("direct insert of %s: err = %v, want invalid audit event", raw, err)
			}
			_ = tx.Rollback()
		}
		ctx, tx := scoped(t, app, tenantOne)
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
			(id,tenant_id,occurred_at,actor,action,resource,outcome,request_id,trace_id,policy_bundle,payload_redacted,previous_hash,event_hash)
			VALUES ($1,$2,$3,'test','test','test','allowed','',$4,'','{}',$5,$6)`,
			"01999999-0000-7000-8000-0000000000f5", tenantOne, time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), "trace "+key, strings.Repeat("0", 64), strings.Repeat("c", 64))
		if err == nil || !strings.Contains(err.Error(), "invalid audit event") {
			t.Errorf("metadata %q: err = %v, want invalid audit event", key, err)
		}
		_ = tx.Rollback()
	}
}
