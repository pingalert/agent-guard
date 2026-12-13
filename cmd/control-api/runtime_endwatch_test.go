package main

import (
	"slices"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
)

// TestRuntimeEndWatchMetricSeries: after the completion composition the registry
// gathers control_api_runtime_end_watch_total with exactly the runtime.EndWatchResults series, at 0.
func TestRuntimeEndWatchMetricSeries(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: db, metrics: newCompositionMetrics()}
	b := &boot{}
	if err := d.composeCompletion(b); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.close)
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, family := range families {
		if family.GetName() != "control_api_runtime_end_watch_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			if v := m.GetCounter().GetValue(); v != 0 {
				t.Fatalf("series %v = %v, want 0", m.GetLabel(), v)
			}
			for _, label := range m.GetLabel() {
				if label.GetName() == "result" {
					got = append(got, label.GetValue())
				}
			}
		}
	}
	want := slices.Clone(runtime.EndWatchResults)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("control_api_runtime_end_watch_total series = %v, want %v", got, want)
	}
}
