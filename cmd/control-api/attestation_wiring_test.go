package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

// fakeRunStore records run-taint starts.
type fakeRunStore struct {
	mu       sync.Mutex
	starts   []fakeStart
	renewals []fakeStart
	err      error
	merged   taint.Taint
}

type fakeStart struct {
	tenant string
	run    taint.Run
}

func (f *fakeRunStore) Start(_ context.Context, tenant string, run taint.Run) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, fakeStart{tenant, run})
	return f.err
}

func (f *fakeRunStore) Merge(context.Context, string, taint.Run, taint.Taint) (taint.Taint, error) {
	return f.merged, f.err
}

func (f *fakeRunStore) Renew(_ context.Context, tenant string, run taint.Run) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewals = append(f.renewals, fakeStart{tenant, run})
	return f.err
}

func (f *fakeRunStore) started() []fakeStart {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeStart(nil), f.starts...)
}

// enableRunTaint turns CONTROL_API_RUN_TAINT on in a deps under test, over a fake run store.
func enableRunTaint(d *deps, store taint.RunStore) {
	d.cfg.runTaint, d.cfg.runLease = true, time.Hour
	d.runStore = store
}

func registered(t *testing.T, m *compositionMetrics, name string) bool {
	t.Helper()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return true
		}
	}
	return false
}

// collectorValue reads the counter series of c whose label has value.
func collectorValue(t *testing.T, c prometheus.Collector, label, value string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// collectorSeries counts the series a collector exposes.
func collectorSeries(t *testing.T, c prometheus.Collector) int {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range families {
		n += len(f.GetMetric())
	}
	return n
}

// ---- scripted SQL spy: lets the composed agent service's real StartRun run without Postgres
// (the precedent is internal/modules/governance/invoke/qualify_test.go), so a created run's
// start hooks are observable in a unit test.

const (
	spyAgent   = "01900000-0000-7000-8000-0000000a7a01"
	spyVersion = "01900000-0000-7000-8000-0000000a7c01"
	spyCaller  = "01900000-0000-7000-8000-0000000a7aaa"
	spyRun     = "01900000-0000-7000-8000-0000000a7e01"
)

var spyTime = time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)

type runSpyDriver struct{}

type runSpyConn struct{}

type runSpyTx struct{}

func (runSpyTx) Commit() error   { return nil }
func (runSpyTx) Rollback() error { return nil }

func (runSpyDriver) Open(string) (driver.Conn, error)  { return runSpyConn{}, nil }
func (runSpyConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("prepare unsupported") }
func (runSpyConn) Close() error                        { return nil }
func (runSpyConn) Begin() (driver.Tx, error)           { return runSpyTx{}, nil }
func (runSpyConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return runSpyTx{}, nil
}

func (runSpyConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (runSpyConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "current_setting('app.tenant_id'"):
		return &runSpyRows{cols: []string{"t"}, rows: [][]driver.Value{{tenantA}}}, nil
	case strings.Contains(query, "SHOW transaction_isolation"):
		return &runSpyRows{cols: []string{"i"}, rows: [][]driver.Value{{"read committed"}}}, nil
	case strings.Contains(query, "FROM audit_events"), strings.Contains(query, "FROM outbox_events"):
		return &runSpyRows{cols: []string{"a", "b"}}, nil
	case strings.Contains(query, "FROM agents"):
		return &runSpyRows{cols: make([]string, 16), rows: [][]driver.Value{{spyAgent, tenantA, "support-triage", "hosted", "hosted", "observe", "required",
			spyCaller, true, int64(1), spyTime, spyTime, nil, "active", nil, ""}}}, nil
	case strings.Contains(query, "FROM agent_runs WHERE id = $1 FOR UPDATE"):
		// The runtime store's Settle (TestRuntimeBinderFollowsRunTaint): the run is running and
		// started now, so its first run-taint lease has not ended.
		return &runSpyRows{cols: make([]string, 12), rows: [][]driver.Value{{spyRun, tenantA, spyVersion, "evaluate", "local", "running",
			time.Now().UTC(), nil, nil, nil, nil, nil}}}, nil
	case strings.Contains(query, "UPDATE agent_runs SET supervisor_id"):
		// The runtime lease claim before the adapter starts the adopted run: epoch 1.
		return &runSpyRows{cols: []string{"lease_epoch"}, rows: [][]driver.Value{{int64(1)}}}, nil
	case strings.Contains(query, "FROM agent_versions"):
		return &runSpyRows{cols: make([]string, 10), rows: [][]driver.Value{{spyVersion, spyAgent, int64(1),
			"sha256:" + strings.Repeat("1", 64), "sha256:" + strings.Repeat("2", 64), nil, nil, nil, nil, spyTime}}}, nil
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}

type runSpyRows struct {
	cols []string
	rows [][]driver.Value
	at   int
}

func (r *runSpyRows) Columns() []string { return r.cols }
func (r *runSpyRows) Close() error      { return nil }
func (r *runSpyRows) Next(dest []driver.Value) error {
	if r.at >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.at])
	r.at++
	return nil
}

var runSpyOnce sync.Once

func runSpyDB(t *testing.T) *sql.DB {
	t.Helper()
	runSpyOnce.Do(func() { sql.Register("control-api-run-spy", runSpyDriver{}) })
	db, err := sql.Open("control-api-run-spy", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// startRunComposition composes control-api over the SQL spy (the agent registry) and the fake
// entitlement store with agp.core enabled for tenantA, and returns a function that starts one
// run through the composed agent handler (POST /v1/agents/{id}/runs).
func startRunComposition(t *testing.T, mutate func(*deps)) (*deps, func(key string) *httptest.ResponseRecorder) {
	t.Helper()
	entDB, ents := fakeEntDB(t)
	d := &deps{cfg: config{environment: "staging", maxInflight: 8}, roles: fixedRoles{doc: testRoles}, db: runSpyDB(t),
		ents: entitlement.NewPostgres(entDB, nil, nil, allInstall()), install: allInstall(), sessions: newMemSessions(), killChecker: noKills{}}
	forgetHybridOnCleanup(t, d)
	if mutate != nil {
		mutate(d)
	}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	ents.set(tenantA, string(agent.Pack), "enabled")
	h := comp.handlers["modules/governance/agent.NewHandler"]
	return d, func(key string) *httptest.ResponseRecorder {
		body := `{"agent_version_id":"` + spyVersion + `","purpose":"evaluate","environment":"local"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/agents/"+spyAgent+"/runs", strings.NewReader(body))
		ctx, err := tenancy.WithTenant(req.Context(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: spyCaller, Role: "operator", RequestID: "01900000-0000-7000-8000-0000000a7ab1",
			TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}
}

// TestRunTaintComposedOnlyWhenEnabled: with CONTROL_API_RUN_TAINT on, a run created
// through the composed agent service starts its taint exactly once (tenant, run and lease) and
// the start is counted ok on control_api_run_taint_starts_total; a run-store failure refuses
// the start (503). Off, nothing is built: no run taint, no metric, and a created run starts no
// taint.
func TestRunTaintComposedOnlyWhenEnabled(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		store := &fakeRunStore{}
		d, start := startRunComposition(t, func(d *deps) { enableRunTaint(d, store) })
		if d.runTaint == nil {
			t.Fatal("run taint on composed no run taint")
		}
		if !registered(t, d.metrics, "control_api_run_taint_starts_total") {
			t.Fatal("control_api_run_taint_starts_total not registered with run taint on")
		}
		if rec := start("taint-1"); rec.Code != http.StatusCreated {
			t.Fatalf("start = %d %s", rec.Code, rec.Body.String())
		}
		got := store.started()
		if len(got) != 1 || got[0].tenant != tenantA || got[0].run.ID == "" || !got[0].run.LeaseUntil.After(time.Now().Add(59*time.Minute)) {
			t.Fatalf("taint starts %+v, want one for tenant A with a 1h lease", got)
		}
		if ok := metricValue(t, d.metrics, "control_api_run_taint_starts_total", "result", "ok"); ok != 1 {
			t.Fatalf("ok starts counted %v", ok)
		}
		store.mu.Lock()
		store.err = errors.New("valkey down")
		store.mu.Unlock()
		if rec := start("taint-2"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("start with the run store down = %d, want 503", rec.Code)
		}
		if failed := metricValue(t, d.metrics, "control_api_run_taint_starts_total", "result", "error"); failed != 1 {
			t.Fatalf("error starts counted %v", failed)
		}
	})
	t.Run("off", func(t *testing.T) {
		store := &fakeRunStore{}
		d, start := startRunComposition(t, func(d *deps) { d.runStore = store })
		if d.runTaint != nil || d.cfg.runTaint {
			t.Fatalf("run taint off composed %+v", d.runTaint)
		}
		if registered(t, d.metrics, "control_api_run_taint_starts_total") {
			t.Fatal("control_api_run_taint_starts_total registered with run taint off")
		}
		if rec := start("plain-1"); rec.Code != http.StatusCreated {
			t.Fatalf("start = %d %s", rec.Code, rec.Body.String())
		}
		if got := store.started(); len(got) != 0 {
			t.Fatalf("run taint off started %+v", got)
		}
	})
	t.Run("valkey_store", func(t *testing.T) {
		db, _ := fakeEntDB(t)
		d := &deps{cfg: config{runTaint: true, runLease: time.Hour, valkeyAddr: "127.0.0.1:1", valkeyPassword: "x"}, db: db}
		rt, err := d.newRunTaint()
		if err != nil || rt == nil || d.runTaint != rt {
			t.Fatalf("run taint over Valkey = %v %v", rt, err)
		}
		d = &deps{cfg: config{runTaint: true, runLease: time.Hour, valkeyAddr: "127.0.0.1:1"}, db: db}
		if _, err := d.newRunTaint(); err == nil {
			t.Fatal("Valkey run store without a password")
		}
	})
}

// TestRunTaintWithoutDatabaseAbortsBoot: run taint on without a database is a
// compose (boot) error that names run taint; off, the same composition succeeds.
func TestRunTaintWithoutDatabaseAbortsBoot(t *testing.T) {
	d := &deps{cfg: config{environment: "staging", maxInflight: 8}, roles: fixedRoles{doc: testRoles}}
	enableRunTaint(d, &fakeRunStore{})
	_, err := compose(d)
	if err == nil || !strings.Contains(err.Error(), "run taint") || !strings.Contains(err.Error(), "CONTROL_API_RUN_TAINT") {
		t.Fatalf("compose without a database = %v, want an error naming run taint", err)
	}
	if _, err := (&deps{cfg: config{runTaint: true, runLease: time.Hour}}).newRunTaint(); !errors.Is(err, errRunTaintNoDatabase) {
		t.Fatalf("newRunTaint without a database = %v", err)
	}
	off := &deps{cfg: config{environment: "staging", maxInflight: 8}, roles: fixedRoles{doc: testRoles}}
	if _, err := compose(off); err != nil {
		t.Fatalf("run taint off without a database: %v", err)
	}
}

// TestRunTaintStartCounted (F24): every run-taint start is counted ok or error; an error is
// returned unchanged; Merge passes through.
func TestRunTaintStartCounted(t *testing.T) {
	store := &fakeRunStore{}
	starts := newRunTaintStarts()
	c := countingRunStore{next: store, starts: starts}
	run := taint.Run{ID: "01900000-0000-7000-8000-0000000a7302", LeaseUntil: time.Now().Add(time.Hour)}
	if err := c.Start(context.Background(), tenantA, run); err != nil {
		t.Fatal(err)
	}
	down := errors.New("valkey down")
	store.err = down
	if err := c.Start(context.Background(), tenantA, run); !errors.Is(err, down) {
		t.Fatalf("start error = %v", err)
	}
	if ok, failed := collectorValue(t, starts, "result", "ok"), collectorValue(t, starts, "result", "error"); ok != 1 || failed != 1 {
		t.Fatalf("starts ok=%v error=%v", ok, failed)
	}
	if len(store.starts) != 2 || store.starts[0].tenant != tenantA || store.starts[0].run != run {
		t.Fatalf("store saw %+v", store.starts)
	}
	store.err, store.merged = nil, taint.Taint{}
	if _, err := c.Merge(context.Background(), tenantA, run, taint.Taint{}); err != nil {
		t.Fatal(err)
	}
	if ok := collectorValue(t, starts, "result", "ok"); ok != 1 {
		t.Fatalf("merge counted as a start: %v", ok)
	}
	if n := collectorSeries(t, newRunTaintStarts()); n != 2 {
		t.Fatalf("pre-initialised series = %d, want ok and error", n)
	}
	// Through the composed hook: the agent run's tenant and lease reach the store once.
	rt, err := invoke.NewRunTaint(countingRunStore{next: store, starts: starts}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.Run(agent.AgentRun{ID: types.AgentRunID(run.ID), StartedAt: run.LeaseUntil}); !got.LeaseUntil.Equal(run.LeaseUntil.Add(time.Hour)) {
		t.Fatalf("lease %v", got.LeaseUntil)
	}
}
