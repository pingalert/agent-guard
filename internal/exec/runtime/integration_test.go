//go:build integration

// The integration test lives in the external runtime_test package so it can drive
// the shipped noop and script adapters (which import this package) without an
// import cycle. It imports no internal/modules package: the agent registry schema
// is reached only through the embedded migrations and the tenancy_app role.
package runtime_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantB    = "01999999-0000-7000-8000-000000000002"
	agentID    = "01999999-0000-7000-8000-0000000000a1"
	principal  = "01999999-0000-7000-8000-0000000000aa"
	requestID  = "01999999-0000-7000-8000-0000000000b1"
	traceID    = "0123456789abcdef0123456789abcdef"
	spanID     = "0123456789abcdef"
	fixtureRun = "01999999-0000-7000-8000-0000000000e1"
)

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		if fixture.app != nil {
			_ = fixture.app.Close()
		}
		if fixture.admin != nil {
			_ = fixture.admin.Close()
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

type startFixture struct {
	Start  runtime.StartRequest `json:"start"`
	Expect struct {
		Adapter          string   `json:"adapter"`
		State            string   `json:"state"`
		Events           []string `json:"events"`
		StateAfterCancel string   `json:"state_after_cancel"`
		StartEventType   string   `json:"start_event_type"`
		CancelEventType  string   `json:"cancel_event_type"`
	} `json:"expect"`
}

func loadFixture(t *testing.T) (startFixture, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/noop-start.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx startFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx, raw
}

func actorContext(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return runtime.WithActor(ctx, runtime.Actor{PrincipalID: principal, Role: "operator", RequestID: requestID, TraceID: traceID, SpanID: spanID})
}

func packOn(context.Context) bool { return true }

// sequence hands out fixed run IDs so assertions are deterministic.
func sequence(ids ...string) func() (string, error) {
	var mu sync.Mutex
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(ids) == 0 {
			return types.NewUUIDv7()
		}
		id := ids[0]
		ids = ids[1:]
		return id, nil
	}
}

// skippingStore is the negative control: a broken Start that returns a run without
// persisting it. The persistence assertion must reject it.
type skippingStore struct {
	*runtime.PostgresRunStore
}

func (s skippingStore) Start(_ context.Context, req runtime.StartRequest, _ string) (runtime.AgentRun, bool, error) {
	return runtime.AgentRun{ID: "01999999-0000-7000-8000-0000000000ee", TenantID: req.TenantID, AgentVersionID: req.AgentVersionID,
		Purpose: req.Purpose, Environment: req.Environment, State: runtime.RunRunning, StartedAt: time.Now().UTC()}, false, nil
}

func TestStartNoopRunWritesAgentRun(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA := string(start.Start.TenantID)
	seedAgentVersion(t, fx.app, tenantA, string(start.Start.AgentVersionID))

	registry := runtime.NewRegistry()
	if err := registry.Register(noop.Name, noop.New); err != nil {
		t.Fatal(err)
	}
	if start.Expect.Adapter != noop.Name {
		t.Fatalf("fixture adapter = %q", start.Expect.Adapter)
	}
	store := runtime.NewPostgresRunStore(fx.app, runtime.WithStoreIDs(sequence(fixtureRun)))
	manager, err := registry.NewManager(noop.Name, store, runtime.WithPack(packOn))
	if err != nil {
		t.Fatal(err)
	}
	ctx := actorContext(t, tenantA)

	run, err := manager.Start(ctx, start.Start)
	if err != nil {
		t.Fatal(err)
	}
	if run.ID != fixtureRun || run.State != start.Expect.State {
		t.Fatalf("run = %+v", run)
	}
	// The AgentRun row, its redacted audit row and its CloudEvent committed together.
	if err = assertPersisted(fx.app, tenantA, run, start.Expect.State, start.Start.IdempotencyKey, start.Expect.StartEventType, "agp.agent.run.start"); err != nil {
		t.Fatal(err)
	}
	events, err := manager.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first := <-events; string(first.Type) != start.Expect.Events[0] || first.RunID != run.ID {
		t.Fatalf("first event = %+v", first)
	}
	// A retried Start replays the same run: still one row and one event for the key.
	replay, err := manager.Start(ctx, start.Start)
	if err != nil || replay.ID != run.ID || !replay.StartedAt.Equal(run.StartedAt) {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	if n := countRows(t, fx.admin, "agent_runs", ""); n != 1 {
		t.Fatalf("agent_runs rows after replay = %d", n)
	}
	// The same key with different content is a conflict, not a second run.
	changed := start.Start
	changed.Purpose = "other"
	if _, err = manager.Start(ctx, changed); !errors.Is(err, runtime.ErrConflict) {
		t.Fatalf("key reuse = %v", err)
	}

	// Cross-tenant: tenant B cannot start a run of tenant A's version, read, or cancel A's run.
	ctxB := actorContext(t, tenantB)
	foreign := start.Start
	foreign.TenantID, foreign.IdempotencyKey = tenantB, "runtime-foreign-start"
	if _, err = manager.Start(ctxB, foreign); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign start = %v", err)
	}
	if _, err = manager.Events(ctxB, run.ID); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign events = %v", err)
	}
	if err = manager.Cancel(ctxB, runtime.CancelRequest{TenantID: tenantB, RunID: run.ID, IdempotencyKey: "runtime-foreign-cancel"}); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign cancel = %v", err)
	}
	// Pack off: 404 before any side effect.
	off, err := registry.NewManager(noop.Name, store, runtime.WithPack(func(context.Context) bool { return false }))
	if err != nil {
		t.Fatal(err)
	}
	offReq := start.Start
	offReq.IdempotencyKey = "runtime-pack-off"
	if _, err = off.Start(ctx, offReq); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("pack off = %v", err)
	}
	if n := countRows(t, fx.admin, "agent_runs", ""); n != 1 {
		t.Fatalf("denied starts wrote rows: %d", n)
	}

	// Cancel persists cancelled atomically with its audit row and event.
	if err = manager.Cancel(ctx, runtime.CancelRequest{TenantID: start.Start.TenantID, RunID: run.ID, Reason: "operator", IdempotencyKey: "runtime-noop-cancel-1"}); err != nil {
		t.Fatal(err)
	}
	cancelled, err := manager.Get(ctx, run.ID)
	if err != nil || cancelled.State != start.Expect.StateAfterCancel || cancelled.EndedAt == nil {
		t.Fatalf("after cancel = %+v, %v", cancelled, err)
	}
	if err = assertPersisted(fx.app, tenantA, cancelled, start.Expect.StateAfterCancel, "runtime-noop-cancel-1", start.Expect.CancelEventType, "agp.agent.run.end"); err != nil {
		t.Fatal(err)
	}
	var rest []string
	for event := range events {
		rest = append(rest, string(event.Type))
	}
	if strings.Join(rest, ",") != "run.cancelled" {
		t.Fatalf("stream after cancel = %v", rest)
	}
	// Cancel idempotent: no new run, no new event, ended_at unchanged.
	outboxBefore := countRows(t, fx.admin, "outbox_events", "")
	auditBefore := countRows(t, fx.admin, "audit_events", "")
	for _, key := range []string{"runtime-noop-cancel-1", "runtime-noop-cancel-2"} {
		if err = manager.Cancel(ctx, runtime.CancelRequest{TenantID: start.Start.TenantID, RunID: run.ID, IdempotencyKey: key}); err != nil {
			t.Fatalf("second cancel %s = %v", key, err)
		}
	}
	again, err := manager.Get(ctx, run.ID)
	if err != nil || again.State != runtime.RunCancelled || !again.EndedAt.Equal(*cancelled.EndedAt) {
		t.Fatalf("second cancel changed the run: %+v (%v)", again, err)
	}
	if countRows(t, fx.admin, "outbox_events", "") != outboxBefore || countRows(t, fx.admin, "audit_events", "") != auditBefore || countRows(t, fx.admin, "agent_runs", "") != 1 {
		t.Fatal("second cancel had a side effect or started a new run")
	}
	manager.Wait()

	// Negative control: a no-op Start that skips AgentRun persistence is caught.
	broken, err := registry.NewManager(noop.Name, skippingStore{store}, runtime.WithPack(packOn))
	if err != nil {
		t.Fatal(err)
	}
	skipReq := start.Start
	skipReq.IdempotencyKey = "runtime-noop-skip"
	skipped, err := broken.Start(ctx, skipReq)
	if err != nil {
		t.Fatal(err)
	}
	if err = assertPersisted(fx.app, tenantA, skipped, runtime.RunRunning, skipReq.IdempotencyKey, start.Expect.StartEventType, "agp.agent.run.start"); err == nil {
		t.Fatal("a Start that skipped AgentRun persistence passed the persistence assertion")
	}
}

func TestScriptRunEndsAndResumesPersisted(t *testing.T) {
	fx := mustFixture(t)
	start, raw := loadFixture(t)
	tenantA := string(start.Start.TenantID)
	seedAgentVersion(t, fx.app, tenantA, string(start.Start.AgentVersionID))
	steps, err := script.ParseFixture(raw)
	if err != nil {
		t.Fatal(err)
	}
	registry := runtime.NewRegistry()
	if err = registry.Register(script.Name, script.Factory(steps)); err != nil {
		t.Fatal(err)
	}
	manager, err := registry.NewManager(script.Name, runtime.NewPostgresRunStore(fx.app), runtime.WithPack(packOn))
	if err != nil {
		t.Fatal(err)
	}
	ctx := actorContext(t, tenantA)
	req := start.Start
	req.IdempotencyKey = "runtime-script-start"
	run, err := manager.Start(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	// The script waits for input, so the run is still running.
	if got, err := manager.Get(ctx, run.ID); err != nil || got.State != runtime.RunRunning {
		t.Fatalf("before resume = %+v, %v", got, err)
	}
	if err = manager.Resume(ctx, runtime.ResumeRequest{TenantID: req.TenantID, RunID: run.ID, Input: map[string]string{"approval": "granted"}, IdempotencyKey: "runtime-script-resume"}); err != nil {
		t.Fatal(err)
	}
	manager.Wait()
	done, err := manager.Get(ctx, run.ID)
	if err != nil || done.State != runtime.RunSucceeded || done.EndedAt == nil {
		t.Fatalf("after script = %+v, %v", done, err)
	}
	if err = assertPersisted(fx.app, tenantA, done, runtime.RunSucceeded, "runtime/end/succeeded/"+string(run.ID), "agp.agent.run.succeeded", "agp.agent.run.end"); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, fx.admin, "outbox_events", "WHERE idempotency_key = 'runtime-script-resume' AND event_type = 'agp.agent.run.resumed'"); n != 1 {
		t.Fatalf("resume events = %d", n)
	}
	// A replayed resume is a no-op; a resume of the ended run is FAILED_PRECONDITION.
	if err = manager.Resume(ctx, runtime.ResumeRequest{TenantID: req.TenantID, RunID: run.ID, IdempotencyKey: "runtime-script-resume"}); err != nil {
		t.Fatalf("resume replay = %v", err)
	}
	if err = manager.Resume(ctx, runtime.ResumeRequest{TenantID: req.TenantID, RunID: run.ID, IdempotencyKey: "runtime-script-resume-2"}); !errors.Is(err, runtime.ErrPrecondition) {
		t.Fatalf("resume ended = %v", err)
	}
	// Cancelling a succeeded run is a no-op that keeps it succeeded.
	if err = manager.Cancel(ctx, runtime.CancelRequest{TenantID: req.TenantID, RunID: run.ID, IdempotencyKey: "runtime-script-cancel"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := manager.Get(ctx, run.ID); got.State != runtime.RunSucceeded {
		t.Fatalf("cancel changed a succeeded run: %+v", got)
	}
}

// gatedNoop holds the real noop adapter's Start until released.
type gatedNoop struct {
	runtime.Adapter
	entered, release chan struct{}
}

func (g *gatedNoop) Start(ctx context.Context, run runtime.AgentRun) error {
	close(g.entered)
	<-g.release
	return g.Adapter.Start(ctx, run)
}

// TestStartCancelRaceOnPostgres: a Cancel committed after the AgentRun insert but
// before the adapter started the run is honored: the adapter run ends cancelled and
// no supervisor is left running.
func TestStartCancelRaceOnPostgres(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA := string(start.Start.TenantID)
	seedAgentVersion(t, fx.app, tenantA, string(start.Start.AgentVersionID))
	inner, err := noop.New()
	if err != nil {
		t.Fatal(err)
	}
	gated := &gatedNoop{Adapter: inner, entered: make(chan struct{}), release: make(chan struct{})}
	registry := runtime.NewRegistry()
	if err = registry.Register(noop.Name, func() (runtime.Adapter, error) { return gated, nil }); err != nil {
		t.Fatal(err)
	}
	manager, err := registry.NewManager(noop.Name, runtime.NewPostgresRunStore(fx.app), runtime.WithPack(packOn))
	if err != nil {
		t.Fatal(err)
	}
	ctx := actorContext(t, tenantA)
	req := start.Start
	req.IdempotencyKey = "runtime-race-start"
	started := make(chan error, 1)
	go func() {
		_, err := manager.Start(ctx, req)
		started <- err
	}()
	<-gated.entered
	run, err := manager.Start(ctx, req) // replay returns the committed run
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Cancel(ctx, runtime.CancelRequest{TenantID: req.TenantID, RunID: run.ID, IdempotencyKey: "runtime-race-cancel"}); err != nil {
		t.Fatal(err)
	}
	close(gated.release)
	if err = <-started; err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { manager.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Manager.Wait did not return: supervisor leaked for a cancelled run")
	}
	stored, err := manager.Get(ctx, run.ID)
	if err != nil || stored.State != runtime.RunCancelled {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	events, err := inner.Events(context.Background(), run.ID)
	if err != nil {
		t.Fatal(err)
	}
	var last runtime.EventType
	for event := range events {
		last = event.Type
	}
	if last != runtime.EventCancelled {
		t.Fatalf("adapter run still live after cancel: last event %s", last)
	}
}

// assertPersisted checks, as the tenancy_app role under RLS, that the AgentRun row
// exists in the expected state and that its audit row and the CloudEvent for key
// were written in the same transaction as the row's last change.
func assertPersisted(db *sql.DB, tenant string, run runtime.AgentRun, state, key, eventType, action string) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	var gotState, gotVersion, rowXmin, outboxXmin, gotType string
	err = tx.QueryRowContext(ctx, `SELECT r.state::text, r.agent_version_id::text, r.xmin::text, o.xmin::text, o.event_type
		FROM agent_runs r JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $2 AND o.aggregate_id = r.id::text
		WHERE r.id = $1`, run.ID, key).Scan(&gotState, &gotVersion, &rowXmin, &outboxXmin, &gotType)
	if err != nil {
		return fmt.Errorf("agent run %s not persisted with its event: %w", run.ID, err)
	}
	if gotState != state || gotVersion != string(run.AgentVersionID) || gotType != eventType {
		return fmt.Errorf("persisted run state=%s version=%s event=%s", gotState, gotVersion, gotType)
	}
	if rowXmin != outboxXmin {
		return fmt.Errorf("transaction split row=%s outbox=%s", rowXmin, outboxXmin)
	}
	var auditCount int
	var payload string
	if err = tx.QueryRowContext(ctx, `SELECT count(*), coalesce(max(payload_redacted::text), '') FROM audit_events WHERE action = $1 AND xmin::text = $2`, action, rowXmin).Scan(&auditCount, &payload); err != nil {
		return err
	}
	if auditCount != 1 {
		return fmt.Errorf("audit rows for %s in the run's transaction = %d", action, auditCount)
	}
	if strings.Contains(payload, principal) || strings.Contains(payload, string(run.ID)) || !strings.Contains(payload, "envelope_sha256") {
		return fmt.Errorf("audit payload not redacted or not bound to its envelope: %s", payload)
	}
	return nil
}

var seeded sync.Map

// seedAgentVersion inserts a live agent and version as tenancy_app under RLS,
// exactly the rows the registry writes (owns their HTTP API).
func seedAgentVersion(t *testing.T, db *sql.DB, tenant, version string) {
	t.Helper()
	if _, done := seeded.LoadOrStore(tenant+version, true); done {
		return
	}
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'runtime-spi-agent','hosted','hosted','observe','required',$3,true,1,$4,$4,'seed-agent')`, agentID, tenant, principal, now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,1,$4,$5,$6,'seed-version')`, version, tenant, agentID,
		"sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64), now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, admin *sql.DB, table, where string) int {
	t.Helper()
	var n int
	if err := admin.QueryRow("SELECT count(*) FROM " + table + " " + where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startPostgres() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

// startPostgres builds the schema with the real embedded per-module runner, then
// connects as the non-superuser, non-BYPASSRLS application role.
func startPostgres() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	suffix, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-runtime-spi-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "runtime"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "runtime"))
	if err != nil {
		return fx, err
	}
	fx.admin = admin
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE runtime TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "runtime"))
	if err != nil {
		return fx, err
	}
	fx.app = app
	if err = app.PingContext(ctx); err != nil {
		return fx, err
	}
	return fx, nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
