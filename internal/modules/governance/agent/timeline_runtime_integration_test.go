//go:build integration

package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// the run timeline shows the runtime events recorded in agent_run_events
// (governance migration 0031). Each test here owns its tenants.
const (
	tenantRuntimeEvents      = "01999999-0000-7000-8000-00000000001e"
	tenantRuntimeEventsOther = "01999999-0000-7000-8000-00000000001f"
)

// recordRuntimeEvents inserts a run's recorded events as tenancy_app bound to tenant, as the
// runtime Manager's event store would.
func recordRuntimeEvents(t *testing.T, db *sql.DB, tenant, run string, started time.Time, kinds ...string) {
	t.Helper()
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
	for i, kind := range kinds {
		if _, err = tx.ExecContext(ctx, `INSERT INTO agent_run_events (tenant_id, agent_run_id, seq, event_type, data, occurred_at)
			VALUES ($1, $2, $3, $4, '{"phase": "plan"}', $5)`, tenant, run, i+1, kind, started.Add(time.Duration(i+1)*time.Millisecond)); err != nil {
			t.Fatalf("record %s: %v", kind, err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestRunTimelineRuntimeEvents (F17, F18): the recorded run.output, run.awaiting_input and
// run.resumed events are in the timeline in seq order with their ids and no other field; the
// recorded run.started and terminal events are not shown twice; totals are unchanged; another
// run, another tenant and the cap behave as for every other source.
func TestRunTimelineRuntimeEvents(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	a := seedAgent(t, handler, tenantRuntimeEvents, "runtime-events")
	run := startRun(t, handler, tenantRuntimeEvents, a, "runtime-events-run", "support.agent", true)
	other := startRun(t, handler, tenantRuntimeEvents, a, "runtime-events-other", "support.agent", true)
	recordRuntimeEvents(t, fx.app, tenantRuntimeEvents, string(run.ID), run.StartedAt,
		"run.started", "run.output", "run.awaiting_input", "run.resumed", "run.output", "run.succeeded")
	time.Sleep(10 * time.Millisecond) // the run ends after its recorded events
	ended := decodeOK[Run](t, endRun(t, handler, tenantRuntimeEvents, "operator", a, string(run.ID), "runtime-events-end", "succeeded"), http.StatusOK)

	rec := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(run.ID)+"/timeline", tenantRuntimeEvents, "operator", "", "", nil)
	timeline := decodeOK[Timeline](t, rec, http.StatusOK)
	var got []string
	for _, e := range timeline.Events {
		got = append(got, e.ID)
	}
	id := string(run.ID)
	want := []string{"run.started:" + id, "run.output:" + id + ":2", "run.awaiting_input:" + id + ":3", "run.resumed:" + id + ":4",
		"run.output:" + id + ":5", "run.ended:" + id}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("timeline ids =\n%v\nwant\n%v", got, want)
	}
	for i, e := range timeline.Events[1:5] {
		if !e.At.Equal(run.StartedAt.Add(time.Duration(i+2)*time.Millisecond)) || e.Kind != strings.SplitN(e.ID, ":", 2)[0] {
			t.Fatalf("runtime event %d = %+v", i, e)
		}
	}
	if !timeline.Events[5].At.Equal(*ended.EndedAt) || timeline.Totals != (TimelineTotals{}) || timeline.Truncated {
		t.Fatalf("end %v totals %+v truncated %t", timeline.Events[5].At, timeline.Totals, timeline.Truncated)
	}
	var wire struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	for i, e := range wire.Events {
		for _, key := range contractKeys {
			value, ok := e[key]
			if !ok {
				t.Errorf("event %d (%v) lacks %q", i, e["kind"], key)
			}
			if i >= 1 && i <= 4 && key != "id" && key != "at" && key != "kind" && value != nil {
				t.Errorf("runtime event %d carries %s = %v", i, key, value)
			}
		}
	}
	if strings.Contains(rec.Body.String(), "plan") {
		t.Fatalf("the timeline exposes recorded event data: %s", rec.Body.String())
	}

	// Another run of the tenant shows none of them.
	otherTimeline := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(other.ID)+"/timeline", tenantRuntimeEvents, "operator", "", "", nil), http.StatusOK)
	if len(otherTimeline.Events) != 1 || otherTimeline.Events[0].Kind != KindRunStarted {
		t.Fatalf("other run = %+v", otherTimeline.Events)
	}

	// Another tenant's run with recorded events is the 404 of a missing run.
	b := seedAgent(t, handler, tenantRuntimeEventsOther, "runtime-events-other")
	foreignRun := startRun(t, handler, tenantRuntimeEventsOther, b, "runtime-events-foreign", "support.agent", true)
	recordRuntimeEvents(t, fx.app, tenantRuntimeEventsOther, string(foreignRun.ID), foreignRun.StartedAt, "run.started", "run.output")
	foreign := call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(foreignRun.ID)+"/timeline", tenantRuntimeEvents, "operator", "", "", nil)
	missing := call(t, handler, http.MethodGet, "/v1/agent-runs/"+missingID+"/timeline", tenantRuntimeEvents, "operator", "", "", nil)
	assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign %s vs missing %s", foreign.Body.String(), missing.Body.String())
	}
	if own := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(foreignRun.ID)+"/timeline", tenantRuntimeEventsOther, "operator", "", "", nil),
		http.StatusOK); len(own.Events) != 2 || own.Events[1].ID != "run.output:"+string(foreignRun.ID)+":2" {
		t.Fatalf("own tenant's timeline = %+v", own.Events)
	}

	// The cap applies to the merged list: 1001 recorded outputs are cut to run.started and seq 1-999.
	busy := startRun(t, handler, tenantRuntimeEvents, a, "runtime-events-busy", "support.agent", true)
	ctx, err := tenancy.WithTenant(context.Background(), tenantRuntimeEvents)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_run_events (tenant_id, agent_run_id, seq, event_type, occurred_at)
		SELECT $1, $2, s, 'run.output', $3::timestamptz + s * interval '1 microsecond' FROM generate_series(1, 1001) AS s`,
		tenantRuntimeEvents, string(busy.ID), busy.StartedAt); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	capped := decodeOK[Timeline](t, call(t, handler, http.MethodGet, "/v1/agent-runs/"+string(busy.ID)+"/timeline", tenantRuntimeEvents, "operator", "", "", nil), http.StatusOK)
	if !capped.Truncated || len(capped.Events) != MaxTimelineEvents || capped.Events[0].Kind != KindRunStarted {
		t.Fatalf("truncated=%t events=%d first=%s", capped.Truncated, len(capped.Events), capped.Events[0].Kind)
	}
	for i, e := range capped.Events[1:] {
		if e.ID != fmt.Sprintf("run.output:%s:%d", busy.ID, i+1) {
			t.Fatalf("capped event %d = %s", i+1, e.ID)
		}
	}
}
