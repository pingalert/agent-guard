//go:build integration

// agent_run_events (governance migration 0031) against PostgreSQL 18.6 with the
// shared fixture of integration_test.go: the Manager records a script run's events through
// PostgresRunEventStore as tenancy_app, a restarted Manager replays them, and the table keeps them
// tenant-isolated, bounded and append-only.
package runtime_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

const (
	agentB   = "01999999-0000-7000-8000-0000000000a2"
	versionB = "01999999-0000-7000-8000-0000000000c2"
)

// seedAgentVersionOf seeds a live agent and version with the given ids as tenancy_app under RLS
// (seedAgentVersion uses one fixed agent id, so a second tenant needs its own).
func seedAgentVersionOf(t *testing.T, db *sql.DB, tenant, agent, version string) {
	t.Helper()
	if _, done := seeded.LoadOrStore(tenant+version, true); done {
		return
	}
	withTenantTx(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,'runtime-events-agent','hosted','hosted','observe','required',$3,true,1,$4,$4,'seed-agent-events')`, agent, tenant, principal, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$5,$6,'seed-version-events')`, version, tenant, agent, "sha256:"+strings.Repeat("3", 64), "sha256:"+strings.Repeat("4", 64), now)
		return err
	})
}

// withTenantTx runs fn in a transaction of db bound to tenant (unbound when tenant is empty) and
// commits it; fn's error fails the test.
func withTenantTx(t *testing.T, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx) error) {
	t.Helper()
	if err := tenantTx(db, tenant, fn); err != nil {
		t.Fatal(err)
	}
}

func tenantTx(db *sql.DB, tenant string, fn func(context.Context, *sql.Tx) error) error {
	ctx := context.Background()
	if tenant != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			return err
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if tenant != "" {
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// newRun commits a running AgentRun of tenant's version through the run store.
func newRun(t *testing.T, fx *pgFixture, tenant, version, key string) types.AgentRunID {
	t.Helper()
	run, _, err := runtime.NewPostgresRunStore(fx.app).Start(actorContext(t, tenant), runtime.StartRequest{TenantID: types.TenantID(tenant),
		AgentVersionID: types.AgentVersionID(version), Purpose: "evaluate", Environment: "local", IdempotencyKey: key}, "noop")
	if err != nil {
		t.Fatal(err)
	}
	return run.ID
}

func event(run types.AgentRunID, seq int, typ runtime.EventType, data map[string]string) runtime.RuntimeEvent {
	return runtime.RuntimeEvent{RunID: run, Seq: seq, Type: typ, Data: data, At: time.Now().UTC()}
}

type storedEvent struct {
	seq      int
	typ      string
	data     sql.NullString
	withheld bool
}

func (e storedEvent) String() string {
	data := "NULL"
	if e.data.Valid {
		data = e.data.String
	}
	return fmt.Sprintf("%d %s %s %t", e.seq, e.typ, data, e.withheld)
}

// storedEvents reads a run's rows as tenancy_app bound to tenant, in seq order.
func storedEvents(t *testing.T, db *sql.DB, tenant string, run types.AgentRunID) []storedEvent {
	t.Helper()
	var out []storedEvent
	withTenantTx(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq, event_type, data::text, data_withheld FROM agent_run_events WHERE agent_run_id = $1 ORDER BY seq`, string(run))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e storedEvent
			if err = rows.Scan(&e.seq, &e.typ, &e.data, &e.withheld); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out
}

func joined(events []storedEvent) string {
	var parts []string
	for _, e := range events {
		parts = append(parts, e.String())
	}
	return strings.Join(parts, "; ")
}

// rawInsert inserts one row as tenancy_app, bound to bound (unbound when empty).
func rawInsert(db *sql.DB, bound, tenant string, run types.AgentRunID, seq int, data any, withheld bool) error {
	return tenantTx(db, bound, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agent_run_events (tenant_id, agent_run_id, seq, event_type, data, data_withheld, occurred_at)
			VALUES ($1, $2, $3, 'run.output', $4::jsonb, $5, now())`, tenant, string(run), seq, data, withheld)
		return err
	})
}

func sqlState(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return ""
}

// TestRunEventsSurviveRestart (F1, F10, F15): a script run's six events are recorded in its
// tenant; a Manager over a fresh adapter (a restart, or another replica) replays exactly them;
// another tenant cannot read them.
func TestRunEventsSurviveRestart(t *testing.T) {
	fx := mustFixture(t)
	start, raw := loadFixture(t)
	tenantA := string(start.Start.TenantID)
	seedAgentVersion(t, fx.app, tenantA, string(start.Start.AgentVersionID))
	steps, err := script.ParseFixture(raw)
	if err != nil {
		t.Fatal(err)
	}
	manager := func(observe func(string)) *runtime.Manager {
		registry := runtime.NewRegistry()
		if err := registry.Register(script.Name, script.Factory(steps)); err != nil {
			t.Fatal(err)
		}
		opts := []runtime.Option{runtime.WithPack(packOn), runtime.WithEventStore(runtime.NewPostgresRunEventStore(fx.app))}
		if observe != nil {
			opts = append(opts, runtime.WithEventObserver(observe))
		}
		m, err := registry.NewManager(script.Name, runtime.NewPostgresRunStore(fx.app), opts...)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	var mu sync.Mutex
	results := map[string]int{}
	first := manager(func(result string) { mu.Lock(); results[result]++; mu.Unlock() })
	ctx := actorContext(t, tenantA)
	req := start.Start
	req.IdempotencyKey = "runtime-events-start"
	run, err := first.Start(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if err = first.Resume(ctx, runtime.ResumeRequest{TenantID: req.TenantID, RunID: run.ID, Input: map[string]string{"approval": "granted"},
		IdempotencyKey: "runtime-events-resume"}); err != nil {
		t.Fatal(err)
	}
	first.Wait()
	if got, err := first.Get(ctx, run.ID); err != nil || got.State != runtime.RunSucceeded {
		t.Fatalf("run = %+v, %v", got, err)
	}
	rows := storedEvents(t, fx.app, tenantA, run.ID)
	want := `1 run.started NULL false; 2 run.output {"step": "plan"} false; 3 run.awaiting_input {"reason": "approval"} false; ` +
		`4 run.resumed NULL false; 5 run.output {"step": "act"} false; 6 run.succeeded NULL false`
	if got := joined(rows); got != want {
		t.Fatalf("recorded =\n%s\nwant\n%s", got, want)
	}
	if n := countRows(t, fx.admin, "agent_run_events", fmt.Sprintf("WHERE agent_run_id = '%s' AND tenant_id = '%s'", run.ID, tenantA)); n != 6 {
		t.Fatalf("rows of the run in its tenant = %d", n)
	}
	mu.Lock()
	if results[runtime.RecordOK] != 6 || len(results) != 1 {
		t.Fatalf("observer = %v", results)
	}
	mu.Unlock()

	// Restarted: a fresh script adapter does not know the run; the record is replayed.
	restarted := manager(nil)
	events, err := restarted.Events(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	var replayed []string
	var last time.Time
	for e := range events {
		if e.RunID != run.ID || e.At.Before(last) || e.At.IsZero() {
			t.Fatalf("replayed event = %+v", e)
		}
		last = e.At
		replayed = append(replayed, fmt.Sprintf("%d %s %v", e.Seq, e.Type, e.Data))
	}
	wantReplay := "1 run.started map[]; 2 run.output map[step:plan]; 3 run.awaiting_input map[reason:approval]; 4 run.resumed map[]; " +
		"5 run.output map[step:act]; 6 run.succeeded map[]"
	if got := strings.Join(replayed, "; "); got != wantReplay {
		t.Fatalf("replayed =\n%s\nwant\n%s", got, wantReplay)
	}
	if _, err = restarted.Events(actorContext(t, tenantB), run.ID); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("tenant B events = %v", err)
	}
}

// TestRunEventStoreTenancy (F9, F11, F12): tenant B can neither read nor append tenant A's events,
// and the database refuses a row naming another tenant's run, another tenant or no tenant.
func TestRunEventStoreTenancy(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA, versionA := string(start.Start.TenantID), string(start.Start.AgentVersionID)
	seedAgentVersion(t, fx.app, tenantA, versionA)
	seedAgentVersionOf(t, fx.app, tenantB, agentB, versionB)
	runA := newRun(t, fx, tenantA, versionA, "events-tenancy-a")
	runB := newRun(t, fx, tenantB, versionB, "events-tenancy-b")
	es := runtime.NewPostgresRunEventStore(fx.app)
	ctxA, ctxB := actorContext(t, tenantA), actorContext(t, tenantB)
	if got, err := es.Append(ctxA, event(runA, 1, runtime.EventStarted, nil)); err != nil || got != runtime.RecordOK {
		t.Fatalf("append A = %q, %v", got, err)
	}
	if got, err := es.Append(ctxB, event(runB, 1, runtime.EventStarted, nil)); err != nil || got != runtime.RecordOK {
		t.Fatalf("append B = %q, %v", got, err)
	}

	// Bound to B: A's row is invisible and its run cannot be appended to.
	var visible int
	withTenantTx(t, fx.app, tenantB, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_run_events WHERE agent_run_id = $1`, string(runA)).Scan(&visible)
	})
	if visible != 0 {
		t.Fatalf("tenant B sees %d of tenant A's rows", visible)
	}
	if listed, err := es.List(ctxB, runA, runtime.MaxReplayEvents); err != nil || len(listed) != 0 {
		t.Fatalf("tenant B lists A's run = %v, %v", listed, err)
	}
	if _, err := es.Append(ctxB, event(runA, 2, runtime.EventOutput, nil)); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("tenant B appends to A's run = %v", err)
	}
	if n := countRows(t, fx.admin, "agent_run_events", fmt.Sprintf("WHERE agent_run_id = '%s'", runA)); n != 1 {
		t.Fatalf("rows of A's run = %d", n)
	}
	// Bound to A, as tenancy_app: B's run, B's tenant and no tenant at all are refused.
	if err := rawInsert(fx.app, tenantA, tenantA, runB, 2, nil, false); err == nil {
		t.Fatal("a row of tenant A naming tenant B's run was accepted")
	}
	if err := rawInsert(fx.app, tenantA, tenantB, runB, 2, nil, false); err == nil {
		t.Fatal("a row of tenant B was accepted while bound to tenant A")
	}
	if err := rawInsert(fx.app, "", tenantA, runA, 2, nil, false); err == nil {
		t.Fatal("a row was accepted with no tenant bound")
	}
	if n := countRows(t, fx.admin, "agent_run_events", fmt.Sprintf("WHERE agent_run_id IN ('%s', '%s')", runA, runB)); n != 2 {
		t.Fatalf("refused inserts wrote rows: %d", n)
	}
	if _, err := es.Append(context.Background(), event(runA, 2, runtime.EventOutput, nil)); !errors.Is(err, runtime.ErrUnauthenticated) {
		t.Fatalf("append without a tenant = %v", err)
	}
}

// TestRunEventStoreAppendIsIdempotent (F7, F8, F22): the same event again is replayed and writes
// nothing; other content under the seq is a conflict; withheld data is stored as NULL; the
// largest data the redaction rule keeps fits the database bound.
func TestRunEventStoreAppendIsIdempotent(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA, versionA := string(start.Start.TenantID), string(start.Start.AgentVersionID)
	seedAgentVersion(t, fx.app, tenantA, versionA)
	run := newRun(t, fx, tenantA, versionA, "events-idempotent")
	es := runtime.NewPostgresRunEventStore(fx.app)
	ctx := actorContext(t, tenantA)

	output := event(run, 1, runtime.EventOutput, map[string]string{"step": "plan"})
	if got, err := es.Append(ctx, output); err != nil || got != runtime.RecordOK {
		t.Fatalf("first append = %q, %v", got, err)
	}
	again := output
	again.At = output.At.Add(time.Second) // the time is not compared
	if got, err := es.Append(ctx, again); err != nil || got != runtime.RecordReplayed {
		t.Fatalf("second append = %q, %v", got, err)
	}
	otherType := output
	otherType.Type = runtime.EventAwaitingInput
	otherData := output
	otherData.Data = map[string]string{"step": "act"}
	noData := output
	noData.Data = nil
	for name, e := range map[string]runtime.RuntimeEvent{"type": otherType, "data": otherData, "no_data": noData} {
		if got, err := es.Append(ctx, e); !errors.Is(err, runtime.ErrConflict) {
			t.Fatalf("other %s under seq 1 = %q, %v", name, got, err)
		}
	}
	if got := joined(storedEvents(t, fx.app, tenantA, run)); got != `1 run.output {"step": "plan"} false` {
		t.Fatalf("row after conflicts = %s", got)
	}

	secret := event(run, 2, runtime.EventOutput, map[string]string{"api_key": "x"})
	if got, err := es.Append(ctx, secret); err != nil || got != runtime.RecordWithheld {
		t.Fatalf("withheld append = %q, %v", got, err)
	}
	if got, err := es.Append(ctx, secret); err != nil || got != runtime.RecordReplayed {
		t.Fatalf("withheld again = %q, %v", got, err)
	}

	large := map[string]string{}
	for i := 0; i < 32; i++ {
		large[fmt.Sprintf("k%02d", i)] = strings.Repeat(`"`, 256)
	}
	if got, err := es.Append(ctx, event(run, 3, runtime.EventOutput, large)); err != nil || got != runtime.RecordOK {
		t.Fatalf("largest kept data = %q, %v", got, err)
	}
	rows := storedEvents(t, fx.app, tenantA, run)
	if len(rows) != 3 || rows[1].data.Valid || !rows[1].withheld || rows[2].withheld || !rows[2].data.Valid {
		t.Fatalf("rows = %s", joined(rows))
	}
	listed, err := es.List(ctx, run, runtime.MaxReplayEvents)
	if err != nil || len(listed) != 3 || listed[1].Data != nil || fmt.Sprint(listed[2].Data) != fmt.Sprint(large) || fmt.Sprint(listed[0].Data) != "map[step:plan]" {
		t.Fatalf("listed = %+v, %v", listed, err)
	}
}

// TestRunEventStoreAppendLimits (F26): seq 1 to 10 000 only, and a time is required.
func TestRunEventStoreAppendLimits(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA, versionA := string(start.Start.TenantID), string(start.Start.AgentVersionID)
	seedAgentVersion(t, fx.app, tenantA, versionA)
	run := newRun(t, fx, tenantA, versionA, "events-limits")
	es := runtime.NewPostgresRunEventStore(fx.app)
	ctx := actorContext(t, tenantA)
	for _, seq := range []int{1, runtime.MaxRunEventSeq} {
		if got, err := es.Append(ctx, event(run, seq, runtime.EventOutput, nil)); err != nil || got != runtime.RecordOK {
			t.Fatalf("seq %d = %q, %v", seq, got, err)
		}
	}
	zeroAt := event(run, 2, runtime.EventOutput, nil)
	zeroAt.At = time.Time{}
	for name, e := range map[string]runtime.RuntimeEvent{"seq_0": event(run, 0, runtime.EventOutput, nil),
		"seq_10001": event(run, runtime.MaxRunEventSeq+1, runtime.EventOutput, nil), "zero_at": zeroAt} {
		if got, err := es.Append(ctx, e); !errors.Is(err, runtime.ErrInvalid) {
			t.Fatalf("%s = %q, %v", name, got, err)
		}
	}
	if err := rawInsert(fx.app, tenantA, tenantA, run, 10001, nil, false); err == nil || sqlState(err) != "23514" {
		t.Fatalf("raw insert of seq 10001 = %v", err)
	}
	if got := storedEvents(t, fx.app, tenantA, run); len(got) != 2 || got[0].seq != 1 || got[1].seq != 10000 {
		t.Fatalf("rows = %s", joined(got))
	}
}

// TestRunEventsTableIsAppendOnly (F6, F13, F14): the application role may only read and insert;
// UPDATE, DELETE and TRUNCATE are refused for the owner too; the data shape is enforced.
func TestRunEventsTableIsAppendOnly(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA, versionA := string(start.Start.TenantID), string(start.Start.AgentVersionID)
	seedAgentVersion(t, fx.app, tenantA, versionA)
	run := newRun(t, fx, tenantA, versionA, "events-append-only")
	if got, err := runtime.NewPostgresRunEventStore(fx.app).Append(actorContext(t, tenantA), event(run, 1, runtime.EventStarted, nil)); err != nil || got != runtime.RecordOK {
		t.Fatalf("append = %q, %v", got, err)
	}
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		var has bool
		if err := fx.admin.QueryRow(`SELECT has_table_privilege('tenancy_app', 'agent_run_events', $1)`, privilege).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if has != want {
			t.Errorf("tenancy_app %s = %t, want %t", privilege, has, want)
		}
	}
	before := countRows(t, fx.admin, "agent_run_events", "")
	for _, stmt := range []string{
		fmt.Sprintf("UPDATE agent_run_events SET event_type = 'run.output' WHERE agent_run_id = '%s'", run),
		fmt.Sprintf("DELETE FROM agent_run_events WHERE agent_run_id = '%s'", run),
		"TRUNCATE agent_run_events",
	} {
		if _, err := fx.admin.Exec(stmt); sqlState(err) != "42501" {
			t.Errorf("as the owner, %q = %v, want 42501", stmt, err)
		}
	}
	if after := countRows(t, fx.admin, "agent_run_events", ""); after != before {
		t.Fatalf("rows %d after the refused mutations, want %d", after, before)
	}
	if got := joined(storedEvents(t, fx.app, tenantA, run)); got != "1 run.started NULL false" {
		t.Fatalf("row changed: %s", got)
	}
	for name, data := range map[string]any{
		"number_value": `{"n": 1}`, "array_value": `{"k": ["x"]}`, "empty_array": `{"k": []}`, "not_object": `"x"`, "array": `["x"]`,
	} {
		if err := rawInsert(fx.app, tenantA, tenantA, run, 2, data, false); err == nil {
			t.Errorf("data %s was accepted", name)
		}
	}
	if err := rawInsert(fx.app, tenantA, tenantA, run, 2, `{"k": "v"}`, true); err == nil {
		t.Error("data with data_withheld was accepted")
	}
	if err := rawInsert(fx.app, tenantA, tenantA, run, 0, nil, false); err == nil {
		t.Error("seq 0 was accepted")
	}
	if n := countRows(t, fx.admin, "agent_run_events", fmt.Sprintf("WHERE agent_run_id = '%s'", run)); n != 1 {
		t.Fatalf("refused inserts wrote rows: %d", n)
	}
}
