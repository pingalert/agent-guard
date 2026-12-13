//go:build integration

// with CONTROL_API_RUNTIME=script the composed runtime records every event of
// the runs it supervises in agent_run_events, the run timeline shows the recorded outputs, and
// control_api_runtime_events_total counts them (PostgreSQL 18.6 and Valkey 9.1.2, Testcontainers).

package main

import (
	"net/http"
	"strings"
	"testing"
)

// TestRuntimeRunEventsRecordedAndOnTimeline (F2, F20): a demo-script run leaves its four events in
// its tenant, its timeline shows the two outputs between run.started and run.ended, and the
// counter reaches four recorded events.
func TestRuntimeRunEventsRecordedAndOnTimeline(t *testing.T) {
	fx := newRunTaintFx(t, false, withCompletion(t, func(c *completionConfig) { c.runtime, c.runtimeScript = "script", demoScript(t) }))
	m := fx.d.metrics
	v := fx.version(t, "runtime-events", nil)
	got := fx.start(t, v.id, "rt-events")
	if got.code != http.StatusCreated {
		t.Fatalf("start = %d %s", got.code, got.body)
	}
	run := runID(t, got)
	waitRunState(t, fx, run, "succeeded")
	waitMetric(t, m, "control_api_runtime_events_total", "result", "recorded", 4)

	var types string
	if err := fx.admin.QueryRow(`SELECT string_agg(seq || ' ' || event_type, ', ' ORDER BY seq) FROM agent_run_events WHERE agent_run_id = $1 AND tenant_id = $2`,
		run, tenantA).Scan(&types); err != nil {
		t.Fatal(err)
	}
	if types != "1 run.started, 2 run.output, 3 run.output, 4 run.succeeded" {
		t.Fatalf("recorded events = %s", types)
	}
	if n := fx.count(t, `SELECT count(*) FROM agent_run_events WHERE agent_run_id = $1`, run); n != 4 {
		t.Fatalf("rows of the run = %d", n)
	}
	timeline := fx.timeline(t, run)
	var kinds []string
	for _, e := range timeline.Events {
		kinds = append(kinds, e.Kind)
		if e.Kind == "run.output" && (e.Outcome != nil || e.Reason != nil) {
			t.Fatalf("run.output carries more than its kind and time: %+v", e)
		}
	}
	if strings.Join(kinds, ",") != "run.started,run.output,run.output,run.ended" {
		t.Fatalf("timeline kinds = %v", kinds)
	}
	for _, result := range []string{"replayed", "withheld", "conflict", "failed"} {
		if got := metricValue(t, m, "control_api_runtime_events_total", "result", result); got != 0 {
			t.Fatalf("control_api_runtime_events_total{result=%q} = %v", result, got)
		}
	}
}
