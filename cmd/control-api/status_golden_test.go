package main

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// TestP99FromBuckets: Prometheus histogram_quantile interpolation over the window's cumulative bucket counts; a
// rank in the +Inf bucket, no samples, or counts that are not a cumulative histogram give no reading.
func TestP99FromBuckets(t *testing.T) {
	bounds := prometheus.DefBuckets // .005 .01 .025 .05 .1 .25 .5 1 2.5 5 10
	fill := func(prefix []float64, rest float64) []float64 {
		out := append([]float64{}, prefix...)
		for len(out) < len(bounds) {
			out = append(out, rest)
		}
		return out
	}
	for _, tc := range []struct {
		name       string
		cumulative []float64
		total      float64
		want       float64
		ok         bool
	}{
		{"interpolates inside a bucket", fill([]float64{0, 0, 50, 90}, 100), 100, 0.095, true},
		{"first bucket starts at zero", fill(nil, 40), 40, 0.00495, true},
		{"last finite bucket", fill([]float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 99), 100, 10, true},
		{"rank in +Inf", fill([]float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 98), 100, 0, false},
		{"no samples", fill(nil, 0), 0, 0, false},
		{"non-monotonic", fill([]float64{0, 0, 50, 40}, 100), 100, 0, false},
		{"count above total", fill([]float64{0, 0, 50}, 101), 100, 0, false},
	} {
		got, ok := p99FromBuckets(bounds, tc.cumulative, tc.total)
		if ok != tc.ok || (ok && math.Abs(got-tc.want) > 1e-9) {
			t.Errorf("%s: p99FromBuckets = %v, %v; want %v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// goldenFx is a sampler over a real telemetry registry with a settable clock, and the mux its traffic goes
// through (200, 404 and 500 by path).
type goldenFx struct {
	tele *telemetry.Telemetry
	sm   *statusMetrics
	h    http.Handler
	now  time.Time
}

func newGoldenFx(t *testing.T) *goldenFx {
	t.Helper()
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tele.Shutdown(context.Background()) })
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/missing", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("/broken", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	fx := &goldenFx{tele: tele, h: tele.Wrap(mux), now: time.Now().Add(-60 * time.Second)}
	fx.sm = &statusMetrics{metrics: newCompositionMetrics(), gatherer: tele.Gatherer(), now: func() time.Time { return fx.now }}
	return fx
}

// serve sends n requests to path through the telemetry middleware.
func (fx *goldenFx) serve(t *testing.T, path string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		fx.h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
}

// tick moves the sampler clock to at and takes one golden sample.
func (fx *goldenFx) tick(at time.Time) {
	fx.now = at
	fx.sm.sampleGolden(context.Background())
}

type servedTile struct {
	Status string   `json:"status"`
	Value  *float64 `json:"value"`
}

// servedTiles serves /status from source as of now and returns its tiles by signal.
func servedTiles(t *testing.T, source statuspage.Source, now time.Time) map[statuspage.Signal]servedTile {
	t.Helper()
	w := httptest.NewRecorder()
	statuspage.Handler(source, func() time.Time { return now }, statuspage.DefaultStaleAfter).
		ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
	var body struct {
		Tiles []struct {
			Signal statuspage.Signal `json:"signal"`
			servedTile
		} `json:"tiles"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	out := map[statuspage.Signal]servedTile{}
	for _, tile := range body.Tiles {
		out[tile.Signal] = tile.servedTile
	}
	return out
}

var trafficSignals = []statuspage.Signal{statuspage.SignalRequestRate, statuspage.SignalErrorRate, statuspage.SignalLatency}

// TestGoldenSignalsFromTheTelemetryRegistry: one full window of real traffic through the telemetry middleware
// gives request rate, error rate (4xx are not errors) and p99 latency, and the status page serves them ok.
func TestGoldenSignalsFromTheTelemetryRegistry(t *testing.T) {
	fx := newGoldenFx(t)
	t0 := fx.now
	fx.tick(t0)
	fx.serve(t, "/ok", 36)
	fx.serve(t, "/missing", 2)
	fx.serve(t, "/broken", 2)
	end := t0.Add(60 * time.Second)
	fx.tick(end)

	snap := fx.sm.Snapshot(context.Background())
	if r := snap[statuspage.SignalRequestRate]; !r.OK || math.Abs(r.Value-40.0/60) > 1e-9 || !r.AsOf.Equal(end) {
		t.Fatalf("request rate %+v, want 40/60 as of %v", r, end)
	}
	if r := snap[statuspage.SignalErrorRate]; !r.OK || math.Abs(r.Value-0.05) > 1e-9 {
		t.Fatalf("error rate %+v, want 0.05", r)
	}
	if r := snap[statuspage.SignalLatency]; !r.OK || r.Value <= 0 || r.Value > 10 {
		t.Fatalf("latency %+v, want 0 < v <= 10", r)
	}

	tiles := servedTiles(t, fx.sm, end)
	for sig, want := range map[statuspage.Signal]float64{
		statuspage.SignalRequestRate: 40.0 / 60,
		statuspage.SignalErrorRate:   0.05,
		statuspage.SignalLatency:     snap[statuspage.SignalLatency].Value,
	} {
		tile := tiles[sig]
		if tile.Status != "ok" || tile.Value == nil || math.Abs(*tile.Value-want) > 1e-9 {
			t.Errorf("%s tile %+v, want ok %v", sig, tile, want)
		}
	}
}

type failingGatherer struct{}

func (failingGatherer) Gather() ([]*dto.MetricFamily, error) { return nil, errors.New("gather failed") }

// TestGoldenFailsClosed: every case that is not a full window of enough traffic serves the traffic tiles unknown
// with no value (never 0), and a reading whose sampler stopped degrades.
func TestGoldenFailsClosed(t *testing.T) {
	assertTiles := func(t *testing.T, fx *goldenFx, now time.Time, status string) {
		t.Helper()
		tiles := servedTiles(t, fx.sm, now)
		for _, sig := range trafficSignals {
			if tile := tiles[sig]; tile.Status != status || tile.Value != nil {
				t.Errorf("%s tile %+v, want %s with no value", sig, tile, status)
			}
		}
	}
	window := func(t *testing.T, fx *goldenFx, requests int, gap time.Duration) time.Time {
		t.Helper()
		t0 := fx.now
		fx.tick(t0)
		fx.serve(t, "/ok", requests)
		fx.tick(t0.Add(gap))
		return fx.now
	}

	t.Run("warm-up", func(t *testing.T) {
		fx := newGoldenFx(t)
		fx.tick(fx.now)
		fx.serve(t, "/ok", 40)
		assertTiles(t, fx, fx.now, "unknown")
	})
	t.Run("thin traffic", func(t *testing.T) {
		fx := newGoldenFx(t)
		end := window(t, fx, goldenMinRequests-1, goldenWindow)
		assertTiles(t, fx, end, "unknown")
	})
	t.Run("idle", func(t *testing.T) {
		fx := newGoldenFx(t)
		end := window(t, fx, 0, goldenWindow)
		assertTiles(t, fx, end, "unknown")
	})
	t.Run("gap", func(t *testing.T) {
		fx := newGoldenFx(t)
		fx.now = fx.now.Add(-2 * goldenWindow) // keep the second tick in the past
		end := window(t, fx, 40, 2*goldenWindow+time.Second)
		assertTiles(t, fx, end, "unknown")
	})
	t.Run("gather error", func(t *testing.T) {
		fx := newGoldenFx(t)
		fx.now = fx.now.Add(-goldenPeriod)
		end := window(t, fx, 40, goldenWindow)
		if tile := servedTiles(t, fx.sm, end)[statuspage.SignalRequestRate]; tile.Status != "ok" {
			t.Fatalf("good window not ok: %+v", tile)
		}
		fx.sm.gatherer = failingGatherer{}
		fx.tick(end.Add(goldenPeriod))
		assertTiles(t, fx, fx.now, "unknown")
	})
	t.Run("stale", func(t *testing.T) {
		fx := newGoldenFx(t)
		end := window(t, fx, 40, goldenWindow)
		if tile := servedTiles(t, fx.sm, end)[statuspage.SignalRequestRate]; tile.Status != "ok" {
			t.Fatalf("good window not ok: %+v", tile)
		}
		assertTiles(t, fx, end.Add(statuspage.DefaultStaleAfter+time.Second), "degraded")
	})
}

// TestGoldenReadinessSelfProbed: dependency readiness is probed on the golden tick, with no /readyz request.
func TestGoldenReadinessSelfProbed(t *testing.T) {
	now := time.Now()
	tile := func(t *testing.T, sm *statusMetrics) servedTile {
		t.Helper()
		sm.now = func() time.Time { return now }
		sm.sampleGolden(context.Background())
		return servedTiles(t, sm, now)[statuspage.SignalDependencyReadiness]
	}
	for _, tc := range []struct {
		name            string
		ready, required int
		status          string
		want            float64
	}{
		{"two of three", 2, 3, "ok", 2.0 / 3},
		{"nothing required", 0, 0, "unknown", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm := &statusMetrics{metrics: newCompositionMetrics(),
				readiness: func(context.Context) (int, int) { return tc.ready, tc.required }}
			got := tile(t, sm)
			if got.Status != tc.status || (tc.status == "ok" && (got.Value == nil || math.Abs(*got.Value-tc.want) > 1e-9)) ||
				(tc.status != "ok" && got.Value != nil) {
				t.Fatalf("tile %+v, want %s %v", got, tc.status, tc.want)
			}
		})
	}
	t.Run("through ProbeReadiness", func(t *testing.T) {
		tele, err := telemetry.New(telemetry.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tele.Shutdown(context.Background()) })
		deps := []telemetry.Dependency{
			{Name: "postgres", Required: true, Check: func(context.Context) error { return nil }},
			{Name: "valkey", Required: true, Check: func(context.Context) error { return context.DeadlineExceeded }},
		}
		sm := &statusMetrics{metrics: newCompositionMetrics(),
			readiness: func(ctx context.Context) (int, int) { return tele.ProbeReadiness(ctx, deps) }}
		if got := tile(t, sm); got.Status != "ok" || got.Value == nil || *got.Value != 0.5 {
			t.Fatalf("tile %+v, want ok 0.5", got)
		}
		families, err := tele.Gatherer().Gather()
		if err != nil {
			t.Fatal(err)
		}
		gauges := map[string]float64{}
		for _, family := range families {
			if family.GetName() != "control_api_dependency_ready" {
				continue
			}
			for _, m := range family.GetMetric() {
				for _, l := range m.GetLabel() {
					gauges[l.GetValue()] = m.GetGauge().GetValue()
				}
			}
		}
		if len(gauges) != 2 || gauges["postgres"] != 1 || gauges["valkey"] != 0 {
			t.Fatalf("dependency gauges %v, want postgres 1 valkey 0", gauges)
		}
	})
}
