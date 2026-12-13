package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
)

// TestSaturationRatio: the maximum of the available ratios, clamped to 0..1; no input is
// unavailable (never 0).
func TestSaturationRatio(t *testing.T) {
	for _, tc := range []struct {
		in   saturationInputs
		want float64
		ok   bool
	}{
		{saturationInputs{inflight: 2, maxInflight: 8, poolInUse: 3, poolMaxOpen: 4}, 0.75, true},
		{saturationInputs{inflight: 6, maxInflight: 8, poolInUse: 1, poolMaxOpen: 4}, 0.75, true},
		{saturationInputs{inflight: 20, maxInflight: 8}, 1, true},
		{saturationInputs{inflight: 0, maxInflight: 8}, 0, true},
		{saturationInputs{poolInUse: 2, poolMaxOpen: 0, inflight: 1, maxInflight: 4}, 0.25, true}, // unlimited pool ignored
		{saturationInputs{}, 0, false},
	} {
		got, ok := saturationRatio(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("saturationRatio(%+v) = %v,%v want %v,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	// Sampling publishes the gauge and the status reading.
	n := &atomic.Int64{}
	n.Store(3)
	m := newCompositionMetrics()
	s := &statusMetrics{inflight: n, maxInflight: 4, metrics: m}
	s.sampleSaturation()
	if got := metricValue(t, m, "platform_saturation_ratio", "component", "control-api"); got != 0.75 {
		t.Fatalf("gauge = %v", got)
	}
	if r := s.Snapshot(context.Background())[statuspage.SignalSaturation]; !r.OK || r.Value != 0.75 {
		t.Fatalf("reading = %+v", r)
	}
}

// TestBacklogGaugeAbsentWithoutFunction: without a usable count function (no database, or a
// database where the probe fails) the backlog gauge is absent and the status tile is unknown.
func TestBacklogGaugeAbsentWithoutFunction(t *testing.T) {
	db, _ := fakeEntDB(t) // answers no pg_proc query: the probe fails
	for name, s := range map[string]*statusMetrics{
		"no database":       {metrics: newCompositionMetrics()},
		"function unusable": {db: db, metrics: newCompositionMetrics()},
	} {
		s.metrics.backlog.WithLabelValues("install").Set(42) // a previous good sample
		s.sampleBacklog(context.Background())
		if metricPresent(t, s.metrics, "platform_outbox_backlog") {
			t.Fatalf("%s: backlog gauge present", name)
		}
		if _, ok := s.Snapshot(context.Background())[statuspage.SignalOutboxBacklog]; ok {
			t.Fatalf("%s: backlog reading present", name)
		}
		page := httptest.NewRecorder()
		statuspage.Handler(s, time.Now, statuspage.DefaultStaleAfter).ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/status", nil))
		var body struct {
			Tiles []struct {
				Signal string   `json:"signal"`
				Status string   `json:"status"`
				Value  *float64 `json:"value"`
			} `json:"tiles"`
		}
		if err := json.Unmarshal(page.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v %s", name, err, page.Body.String())
		}
		found := false
		for _, tile := range body.Tiles {
			if tile.Signal == string(statuspage.SignalOutboxBacklog) {
				found = true
				if tile.Status != "unknown" || tile.Value != nil {
					t.Fatalf("%s: backlog tile %+v (must be unknown, never 0)", name, tile)
				}
			}
		}
		if !found {
			t.Fatalf("%s: no backlog tile: %s", name, page.Body.String())
		}
	}
}
