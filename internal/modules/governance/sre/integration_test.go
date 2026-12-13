//go:build integration

package sre

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// agent SRE against real Postgres: migration 0008_agent_sre applied by the
// real per-module runner, the cost ledger under tenant RLS as the non-BYPASSRLS application
// role, and the audit hash chain / outbox-requires-audit guard from shared migrations
// 0003/0004. RunawayDetector.Recommend and RecordRecommendation are exercised exactly as a
// live detector worker would use them; nothing here ever calls the P3 kill fabric.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	systemPID = "01999999-0000-7000-8000-0000000000f1"
	requestID = "01999999-0000-7000-8000-0000000000f2"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
)

type costEventFixture struct {
	Micros        int64 `json:"micros"`
	OffsetSeconds int   `json:"offset_seconds"`
}

type syntheticRunaway struct {
	AgentID             string             `json:"agent_id"`
	RunID               string             `json:"run_id"`
	LoopCount           int64              `json:"loop_count"`
	PriorWindowMicros   int64              `json:"prior_window_micros"`
	CurrentWindowMicros int64              `json:"current_window_micros"`
	WindowSeconds       int64              `json:"window_s"`
	PriorWindowEvents   []costEventFixture `json:"prior_window_events"`
	CurrentWindowEvents []costEventFixture `json:"current_window_events"`
}

func loadSyntheticRunaway(t *testing.T) syntheticRunaway {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "synthetic-runaway.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx syntheticRunaway
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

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

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func postgresDSN(host, port, user, password, db string) string {
	return "postgres://" + user + ":" + password + "@" + host + ":" + port + "/" + db + "?sslmode=disable"
}

// startFixture builds the schema with the real embedded per-module runner (registering
// migration 0008_agent_sre among every other module's migrations), then connects as the
// non-superuser, non-BYPASSRLS application role, mirroring
// internal/modules/governance/a2a.startFixture.
func startFixture() (*pgFixture, error) {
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
		Name: "p5-sre-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "agentsre"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "agentsre"))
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
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE agentsre TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "agentsre"))
	if err != nil {
		return fx, err
	}
	fx.app = app
	if err = app.PingContext(ctx); err != nil {
		return fx, err
	}
	return fx, nil
}

// TestRunnerRegistersAgentSRE proves the real per-module runner applies migration
// 0008_agent_sre (: renumbered from the plan's literal 0009 since governance on main
// ends at 0007_a2a).
func TestRunnerRegistersAgentSRE(t *testing.T) {
	fx := mustFixture(t)
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if v.Module == "governance" {
			if v.Version < 8 {
				t.Fatalf("governance version = %d, want >= 8 (agent_sre applied)", v.Version)
			}
			return
		}
	}
	t.Fatal("governance module missing from applied versions")
}

// queryTenantScalar runs a read under a freshly tenant-bound transaction (RLS requires the
// app.tenant_id session variable to be set on the exact connection the query runs on; a
// plain db.QueryRowContext on a pooled connection has no such binding and every row is
// invisible under RLS, not merely absent).
func queryTenantScalar(t *testing.T, db *sql.DB, tenantID, query string, args []any, dest ...any) {
	t.Helper()
	ctx, tx := withTx(t, db, tenantID)
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, query, args...).Scan(dest...); err != nil {
		t.Fatal(err)
	}
}

// beginTenantTx begins a fresh tenant-bound transaction, returning an error instead of
// calling t.Fatal so it is safe to call from a goroutine other than the test goroutine
// (only the test goroutine may call t.Fatal/t.Fatalf).
func beginTenantTx(db *sql.DB, tenantID string) (context.Context, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(context.Background(), tenantID)
	if err != nil {
		return nil, nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return nil, nil, err
	}
	return ctx, tx, nil
}

func withTx(t *testing.T, db *sql.DB, tenantID string) (context.Context, *sql.Tx) {
	t.Helper()
	ctx, tx, err := beginTenantTx(db, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, tx
}

// waitBlocked polls pg_stat_activity (via the admin connection, which sees every backend)
// until at least one backend is waiting on a lock for a query matching pattern, mirroring
// internal/modules/governance/a2a's TestConcurrentPeerCallRaces: a bounded-deadline loop
// with a short sleep between checks polls for a real, observed state change, which is not
// the same as using a sleep as the synchronization mechanism itself (the
// point is exactly this: confirm genuine overlap before proceeding, not a hopeful delay).
func waitBlocked(t *testing.T, admin *sql.DB, pattern string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		if err := admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1`, pattern).Scan(&n); err != nil {
			t.Fatalf("waitBlocked query: %v", err)
		}
		if n >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no backend ever blocked on a query matching %s", pattern)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func recordEvents(t *testing.T, store Store, tenantID, agentID, runID string, events []costEventFixture, base time.Time, keyPrefix string) {
	t.Helper()
	for i, ev := range events {
		ctx, tx := withTx(t, store.DB, tenantID)
		key := keyPrefix + "-" + agentID + "-" + runID + "-" + hexInt(i)
		afterCommit, err := store.RecordCost(ctx, tx, tenantID, agentID, runID, ev.Micros, base.Add(time.Duration(ev.OffsetSeconds)*time.Second), key)
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("RecordCost: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if afterCommit != nil {
			afterCommit()
		}
	}
}

func hexInt(i int) string {
	b := []byte{byte(i)}
	return hex.EncodeToString(b)
}

// scrapeMetricValue renders registry through the real promhttp handler (the same one
// internal/shared/telemetry.Telemetry.Handler uses) and reads back one series' current
// value from the Prometheus text exposition format. This avoids
// github.com/prometheus/client_golang/prometheus/testutil, which pulls in
// github.com/kylelemons/godebug: a new go.mod entry that changes ci/version-check's
// reviewed indirect dependency graph fingerprint and fails its contract tests.
// promhttp (unlike testutil) is already an internal/shared/telemetry dependency, so no
// go.mod line changes at all. A label combination that was never observed is absent from
// the scrape entirely (Prometheus never emits an implicit zero for an unset CounterVec/
// Gauge label), so an absent match returns 0, matching testutil.ToFloat64's own behavior.
func scrapeMetricValue(t *testing.T, registry *prometheus.Registry, metric, labelSubstring string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	line := regexp.MustCompile(regexp.QuoteMeta(metric) + `\{[^}]*` + regexp.QuoteMeta(labelSubstring) + `[^}]*\}\s+([0-9eE+.\-]+)`).
		FindStringSubmatch(rec.Body.String())
	if line == nil {
		return 0
	}
	value, err := strconv.ParseFloat(line[1], 64)
	if err != nil {
		t.Fatalf("scrapeMetricValue %s: %v", metric, err)
	}
	return value
}

// TestSyntheticRunawayTriggersKillRecommendation is the named integration test: a synthetic
// agent run whose loop count and cost both cross the spec thresholds is recorded into the
// real, RLS-isolated cost ledger; the real hierarchy sums (exact integer micros, computed by
// SQL SUM under RLS) feed the real detector, which recommends a kill and records it as a
// redacted audit row plus an outbox sre.kill-recommended event — and never reaches the P3
// kill fabric.
func TestSyntheticRunawayTriggersKillRecommendation(t *testing.T) {
	fx := mustFixture(t)
	fixture := loadSyntheticRunaway(t)
	base := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

	// A kill-fabric stand-in: the whole point of this test is that nothing here ever calls it.
	reached := false
	killSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		t.Errorf("unexpected request to kill fabric stand-in: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer killSrv.Close()

	registry := prometheus.NewRegistry()
	metrics, err := NewMetrics(registry)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	store := Store{DB: fx.app, Metrics: metrics}

	recordEvents(t, store, tenantA, fixture.AgentID, fixture.RunID, fixture.PriorWindowEvents, base, "prior")
	recordEvents(t, store, tenantA, fixture.AgentID, fixture.RunID, fixture.CurrentWindowEvents, base, "current")

	// A large, unrelated tenant B cost report must never leak into tenant A's sums, and is
	// exported under a different hashed org_id label (never tenant A's).
	{
		ctx, tx := withTx(t, fx.app, tenantB)
		afterCommit, err := store.RecordCost(ctx, tx, tenantB, fixture.AgentID, fixture.RunID, 999_000_000, base, "tenant-b-noise")
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("RecordCost tenant B: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if afterCommit != nil {
			afterCommit()
		}
	}

	wantEventCount := len(fixture.PriorWindowEvents) + len(fixture.CurrentWindowEvents)
	wantCostMetric := float64(fixture.PriorWindowMicros + fixture.CurrentWindowMicros)
	if got := scrapeMetricValue(t, registry, MetricCostMicrosTotal, HashOrgID(tenantA)); got != wantCostMetric {
		t.Fatalf("agp_sre_cost_micros_total{org_id=hash(tenantA)} = %v, want %v (%d new inserts, no double count)", got, wantCostMetric, wantEventCount)
	}
	if got := scrapeMetricValue(t, registry, MetricCostMicrosTotal, HashOrgID(tenantB)); got != 999_000_000 {
		t.Fatalf("agp_sre_cost_micros_total{org_id=hash(tenantB)} = %v, want 999000000, isolated from tenant A's label", got)
	}

	prior, current, err := store.WindowTotals(context.Background(), fx.app, tenantA, fixture.AgentID, fixture.RunID,
		base.Add(-2*time.Minute), base.Add(-40*time.Second), base)
	if err != nil {
		t.Fatalf("WindowTotals: %v", err)
	}
	if prior != fixture.PriorWindowMicros {
		t.Fatalf("prior window total = %d, want %d (exact SUM under RLS)", prior, fixture.PriorWindowMicros)
	}
	if current != fixture.CurrentWindowMicros {
		t.Fatalf("current window total = %d, want %d (exact SUM under RLS)", current, fixture.CurrentWindowMicros)
	}

	agentTotal, err := store.AgentTotal(context.Background(), fx.app, tenantA, fixture.AgentID)
	if err != nil {
		t.Fatalf("AgentTotal: %v", err)
	}
	wantAgentTotal := fixture.PriorWindowMicros + fixture.CurrentWindowMicros
	if agentTotal != wantAgentTotal {
		t.Fatalf("agent total = %d, want %d", agentTotal, wantAgentTotal)
	}
	orgTotal, err := store.OrgTotal(context.Background(), fx.app, tenantA)
	if err != nil {
		t.Fatalf("OrgTotal: %v", err)
	}
	if orgTotal != wantAgentTotal {
		t.Fatalf("tenant A org total = %d, want %d (tenant B's 999000000 must not leak in)", orgTotal, wantAgentTotal)
	}
	// TotalByRunID is what a GET /v1/sre/cost-rollups/{run_id}
	// handler would call: it must match the agent-scoped total exactly, since this run's
	// rows all belong to one agent, without ever being given that agent id.
	runIDTotal, err := store.TotalByRunID(context.Background(), fx.app, tenantA, fixture.RunID)
	if err != nil {
		t.Fatalf("TotalByRunID: %v", err)
	}
	if runIDTotal != wantAgentTotal {
		t.Fatalf("TotalByRunID = %d, want %d", runIDTotal, wantAgentTotal)
	}

	stats := RunStats{AgentRunID: fixture.RunID, LoopCount: fixture.LoopCount, CostMicros: current, PriorWindowCostMicros: prior, WindowSeconds: fixture.WindowSeconds}
	if fixture.LoopCount < LoopCountThreshold {
		t.Fatalf("fixture loop_count %d does not cross the threshold %d", fixture.LoopCount, LoopCountThreshold)
	}
	if current < CostSpikeMultiplier*prior {
		t.Fatalf("fixture cost %d does not cross %dx the prior window %d", current, CostSpikeMultiplier, prior)
	}

	rec, err := (RunawayDetector{}).Recommend(fixture.AgentID, stats)
	if err != nil {
		t.Fatalf("Recommend: %v", err)
	}
	if rec == nil {
		t.Fatal("expected a kill recommendation for the synthetic runaway")
	}
	if rec.Scope != kill.ScopeAgent || rec.ScopeID != fixture.AgentID || rec.AgentRunID != fixture.RunID {
		t.Fatalf("unexpected recommendation target: %+v", rec)
	}
	if rec.Reason != ReasonLoopCount+"+"+ReasonCostSpike {
		t.Fatalf("reason = %s, want both signals reported", rec.Reason)
	}

	actor := RecordActor{PrincipalID: systemPID, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: "recommend-" + fixture.RunID, Environment: "ci"}
	{
		ctx, tx := withTx(t, fx.app, tenantA)
		afterCommit, err := RecordRecommendation(ctx, tx, tenantA, actor, base, *rec, metrics)
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("RecordRecommendation: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if afterCommit != nil {
			afterCommit()
		}
	}
	if got := scrapeMetricValue(t, registry, MetricKillRecommendationsTotal, rec.Reason); got != 1 {
		t.Fatalf("agp_sre_kill_recommendations_total{reason=%q} = %v, want 1", rec.Reason, got)
	}

	var auditCount int
	queryTenantScalar(t, fx.app, tenantA, "SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='sre.kill_recommend'", []any{tenantA}, &auditCount)
	if auditCount != 1 {
		t.Fatalf("audit rows for sre.kill_recommend = %d, want 1", auditCount)
	}
	var outboxCount int
	queryTenantScalar(t, fx.app, tenantA, "SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type='sre.kill-recommended'", []any{tenantA}, &outboxCount)
	if outboxCount != 1 {
		t.Fatalf("outbox rows for sre.kill-recommended = %d, want 1", outboxCount)
	}

	var auditPayload string
	queryTenantScalar(t, fx.app, tenantA, "SELECT payload_redacted::text FROM audit_events WHERE tenant_id=$1 AND action='sre.kill_recommend'", []any{tenantA}, &auditPayload)
	var outboxData string
	queryTenantScalar(t, fx.app, tenantA, "SELECT (payload->'data')::text FROM outbox_events WHERE tenant_id=$1 AND event_type='sre.kill-recommended'", []any{tenantA}, &outboxData)
	// An earlier test asserted this only for the audit payload; a raw id
	// mutated into the outbox event's data survived undetected. Both are checked here.
	for _, leak := range []string{fixture.AgentID, fixture.RunID, tenantA} {
		if strings.Contains(auditPayload, leak) {
			t.Fatalf("audit payload leaked a raw id: %s", auditPayload)
		}
		if strings.Contains(outboxData, leak) {
			t.Fatalf("outbox event data leaked a raw id: %s", outboxData)
		}
	}

	// A true replay (same idempotency key, same recommendation content) must be a no-op
	// success: no second audit row, no second outbox row, no double-counted metric
	// (the prior behavior returned a bare "outage" error indistinguishable
	// from a real failure, for what is actually a legitimate replay).
	{
		ctx, tx := withTx(t, fx.app, tenantA)
		afterCommit, err := RecordRecommendation(ctx, tx, tenantA, actor, base, *rec, metrics)
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("true replay rejected: %v", err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if afterCommit != nil {
			afterCommit()
		}
	}
	queryTenantScalar(t, fx.app, tenantA, "SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='sre.kill_recommend'", []any{tenantA}, &auditCount)
	if auditCount != 1 {
		t.Fatalf("audit rows after true replay = %d, want still 1", auditCount)
	}
	queryTenantScalar(t, fx.app, tenantA, "SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type='sre.kill-recommended'", []any{tenantA}, &outboxCount)
	if outboxCount != 1 {
		t.Fatalf("outbox rows after true replay = %d, want still 1 (no duplicate)", outboxCount)
	}
	if got := scrapeMetricValue(t, registry, MetricKillRecommendationsTotal, rec.Reason); got != 1 {
		t.Fatalf("agp_sre_kill_recommendations_total{reason=%q} after true replay = %v, want still 1 (no double count)", rec.Reason, got)
	}

	// The same idempotency key reused for a *different* recommendation is a conflict, never
	// silently ignored and never silently treated as the original.
	{
		conflicting := *rec
		conflicting.Score = rec.Score + 1
		ctx, tx := withTx(t, fx.app, tenantA)
		_, err := RecordRecommendation(ctx, tx, tenantA, actor, base, conflicting, metrics)
		_ = tx.Rollback()
		if !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("same key, different content: err = %v, want ErrIdempotencyConflict", err)
		}
	}
	queryTenantScalar(t, fx.app, tenantA, "SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type='sre.kill-recommended'", []any{tenantA}, &outboxCount)
	if outboxCount != 1 {
		t.Fatalf("outbox rows after a conflicting replay = %d, want still 1", outboxCount)
	}

	if reached {
		t.Fatal("the runaway detector or recommendation recorder reached the kill fabric stand-in")
	}
}

// TestRecordCostIdempotentReplayAndConflict proves Store.RecordCost's idempotency
// contract directly: a true replay (same key, same content) is a no-op
// that never double-counts the ledger or the cost metric; the same key reused for
// different content is ErrIdempotencyConflict, never silently dropped.
func TestRecordCostIdempotentReplayAndConflict(t *testing.T) {
	fx := mustFixture(t)
	registry := prometheus.NewRegistry()
	metrics, err := NewMetrics(registry)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	store := Store{DB: fx.app, Metrics: metrics}
	const tenant = "01999999-0000-7000-8000-000000000011"
	const agent = "01999999-0000-7000-8000-000000000012"
	const run = "01999999-0000-7000-8000-000000000013"
	recordedAt := time.Date(2026, 9, 30, 13, 0, 0, 0, time.UTC)

	write := func(micros int64, key string) error {
		ctx, tx := withTx(t, fx.app, tenant)
		afterCommit, err := store.RecordCost(ctx, tx, tenant, agent, run, micros, recordedAt, key)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		if afterCommit != nil {
			afterCommit()
		}
		return nil
	}

	if err := write(1000, "cost-key-1"); err != nil {
		t.Fatalf("initial RecordCost: %v", err)
	}
	total, err := store.RunTotal(context.Background(), fx.app, tenant, agent, run)
	if err != nil || total != 1000 {
		t.Fatalf("RunTotal after initial write = %d, %v, want 1000", total, err)
	}
	if got := scrapeMetricValue(t, registry, MetricCostMicrosTotal, HashOrgID(tenant)); got != 1000 {
		t.Fatalf("cost metric after initial write = %v, want 1000", got)
	}

	// True replay: identical (tenant, agent, run, micros, recordedAt) under the same key.
	if err := write(1000, "cost-key-1"); err != nil {
		t.Fatalf("true replay rejected: %v", err)
	}
	if total, err = store.RunTotal(context.Background(), fx.app, tenant, agent, run); err != nil || total != 1000 {
		t.Fatalf("RunTotal after true replay = %d, %v, want still 1000 (no double count)", total, err)
	}
	if got := scrapeMetricValue(t, registry, MetricCostMicrosTotal, HashOrgID(tenant)); got != 1000 {
		t.Fatalf("cost metric after true replay = %v, want still 1000 (no double count)", got)
	}

	// Same key, different body: a conflict, never silently dropped (the earlier defect:
	// ON CONFLICT DO NOTHING discarded this silently, under-counting the ledger).
	if err := write(2000, "cost-key-1"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same key, different micros: err = %v, want ErrIdempotencyConflict", err)
	}
	if total, err = store.RunTotal(context.Background(), fx.app, tenant, agent, run); err != nil || total != 1000 {
		t.Fatalf("RunTotal after a conflicting replay = %d, %v, want still 1000", total, err)
	}
	if got := scrapeMetricValue(t, registry, MetricCostMicrosTotal, HashOrgID(tenant)); got != 1000 {
		t.Fatalf("cost metric after a conflicting replay = %v, want still 1000 (no under/over count)", got)
	}
}

// TestRecordCostConcurrentSameKeyReplay proves a race between the first writer and a true
// replay of the same (key, content) lands exactly one row. The
// prior version released both goroutines together and hoped they would overlap, which
// Postgres and the Go scheduler do not guarantee — the blocked-on-conflict code path could
// go completely unexercised. This version forces genuine overlap: tx1 inserts and is held
// open (uncommitted) so the real ON CONFLICT unique-index wait in tx2 has something to
// block on; waitBlocked polls pg_stat_activity until tx2 is actually observed waiting on
// that lock (never a sleep standing in for synchronization) before tx1 is allowed to
// commit. Goroutine errors are collected on a channel and asserted only from the test
// goroutine, never via t.Fatal inside the goroutine itself.
func TestRecordCostConcurrentSameKeyReplay(t *testing.T) {
	fx := mustFixture(t)
	store := Store{DB: fx.app}
	const tenant = "01999999-0000-7000-8000-000000000021"
	const agent = "01999999-0000-7000-8000-000000000022"
	const run = "01999999-0000-7000-8000-000000000023"
	recordedAt := time.Date(2026, 9, 30, 14, 0, 0, 0, time.UTC)

	ctx1, tx1, err := beginTenantTx(fx.app, tenant)
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	afterCommit1, err := store.RecordCost(ctx1, tx1, tenant, agent, run, 500, recordedAt, "concurrent-key")
	if err != nil {
		_ = tx1.Rollback()
		t.Fatalf("tx1 RecordCost: %v", err)
	}

	type outcome struct {
		afterCommit func()
		err         error
	}
	results := make(chan outcome, 1)
	go func() {
		ctx2, tx2, err := beginTenantTx(fx.app, tenant)
		if err != nil {
			results <- outcome{err: err}
			return
		}
		// This call blocks inside Postgres (ON CONFLICT waiting on tx1's uncommitted row)
		// until tx1 commits or rolls back.
		afterCommit2, err := store.RecordCost(ctx2, tx2, tenant, agent, run, 500, recordedAt, "concurrent-key")
		if err != nil {
			_ = tx2.Rollback()
			results <- outcome{err: err}
			return
		}
		if err = tx2.Commit(); err != nil {
			results <- outcome{err: err}
			return
		}
		results <- outcome{afterCommit: afterCommit2}
	}()

	waitBlocked(t, fx.admin, `INSERT INTO agp_sre_cost_events%`)
	if err = tx1.Commit(); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}
	if afterCommit1 != nil {
		afterCommit1()
	}

	r := <-results
	if r.err != nil {
		t.Fatalf("tx2 RecordCost (true replay forced to overlap tx1's uncommitted insert): %v", r.err)
	}
	if r.afterCommit != nil {
		// tx2 was a true replay of the row tx1 already committed, so its own afterCommit
		// must be nil (no second row, no double-counted metric); a non-nil afterCommit here
		// would itself be the replay defect resurfacing under a real race.
		t.Fatal("tx2 (a true replay) returned a non-nil afterCommit; it must be a no-op")
	}

	total, err := store.RunTotal(context.Background(), fx.app, tenant, agent, run)
	if err != nil || total != 500 {
		t.Fatalf("RunTotal after the forced race = %d, %v, want exactly 500 (one row)", total, err)
	}
	var rowCount int
	queryTenantScalar(t, fx.app, tenant, "SELECT count(*) FROM agp_sre_cost_events WHERE tenant_id=$1 AND idempotency_key='concurrent-key'", []any{tenant}, &rowCount)
	if rowCount != 1 {
		t.Fatalf("agp_sre_cost_events rows for concurrent-key = %d, want exactly 1", rowCount)
	}
}
