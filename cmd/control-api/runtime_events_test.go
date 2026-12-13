package main

import (
	"sort"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
)

// TestRuntimeEventsMetricSeries: once the runtime is composed,
// control_api_runtime_events_total exposes every record result at 0, before the first event.
func TestRuntimeEventsMetricSeries(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "script", runtimeScript: demoScript(t)}}, db: db,
		metrics: newCompositionMetrics()}
	b := &boot{}
	t.Cleanup(b.close)
	if err := d.composeCompletion(b); err != nil {
		t.Fatal(err)
	}
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var series []string
	for _, f := range families {
		if f.GetName() != "control_api_runtime_events_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			if metric.GetCounter().GetValue() != 0 || len(metric.GetLabel()) != 1 || metric.GetLabel()[0].GetName() != "result" {
				t.Fatalf("series = %v", metric)
			}
			series = append(series, metric.GetLabel()[0].GetValue())
		}
	}
	want := append([]string(nil), runtime.RecordResults...)
	sort.Strings(series)
	sort.Strings(want)
	if strings.Join(series, ",") != strings.Join(want, ",") || len(want) != 5 {
		t.Fatalf("control_api_runtime_events_total series = %v, want %v", series, want)
	}
}
