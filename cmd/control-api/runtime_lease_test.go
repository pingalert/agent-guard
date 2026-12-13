package main

import (
	"slices"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
)

// TestRuntimeLeaseMetricSeries: after the completion composition the registry gathers
// control_api_runtime_leases_total and control_api_runtime_reclaims_total with exactly their
// runtime.LeaseResults and runtime.ReclaimResults series. The composition is stopped (its cleanup
// waits for the sweeper) before the registry is read. Every series is 0, except that
// reclaims{error} may count the one sweep the composed sweeper made at boot: the fake database
// refuses the expired-lease list.
func TestRuntimeLeaseMetricSeries(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: db, metrics: newCompositionMetrics()}
	b := &boot{}
	if err := d.composeCompletion(b); err != nil {
		t.Fatal(err)
	}
	b.close()
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{
		"control_api_runtime_leases_total":   runtime.LeaseResults,
		"control_api_runtime_reclaims_total": runtime.ReclaimResults,
	} {
		var got []string
		for _, family := range families {
			if family.GetName() != name {
				continue
			}
			for _, m := range family.GetMetric() {
				result := ""
				for _, label := range m.GetLabel() {
					if label.GetName() == "result" {
						result = label.GetValue()
					}
				}
				got = append(got, result)
				v := m.GetCounter().GetValue()
				if name == "control_api_runtime_reclaims_total" && result == runtime.ReclaimError && v <= 1 {
					continue
				}
				if v != 0 {
					t.Fatalf("%s{result=%q} = %v, want 0", name, result, v)
				}
			}
		}
		want = slices.Clone(want)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s series = %v, want %v", name, got, want)
		}
	}
}
