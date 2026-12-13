package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
)

var fleetSignals = []statuspage.Signal{
	statuspage.SignalRequestRate, statuspage.SignalErrorRate, statuspage.SignalLatency,
	statuspage.SignalSaturation, statuspage.SignalDependencyReadiness,
}

const emptyVector = `{"status":"success","data":{"resultType":"vector","result":[]}}`

func vectorOf(value string) string {
	return `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"` + value + `"]}]}}`
}

// fleetFx is a per-server sampler with fixed readings (1.0 for the five fleet-able tiles, 7 for outbox backlog)
// under a fixed clock, a fleetSource over a Prometheus stub, and the stub's request log.
type fleetFx struct {
	now     time.Time
	local   *statusMetrics
	src     *fleetSource
	answers map[statuspage.Signal]string // signal -> body; absent: emptyVector
	hits    atomic.Int64
	path    atomic.Value // last request path
}

func newFleetFx(t *testing.T, handler http.HandlerFunc) *fleetFx {
	t.Helper()
	fx := &fleetFx{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), answers: map[statuspage.Signal]string{}}
	fx.local = &statusMetrics{metrics: newCompositionMetrics(), now: func() time.Time { return fx.now }}
	r := statuspage.Reading{Value: 1, AsOf: fx.now, OK: true}
	fx.local.requestRate, fx.local.errorRate, fx.local.latency, fx.local.saturation, fx.local.dependencyReady = r, r, r, r, r
	fx.local.backlog = statuspage.Reading{Value: 7, AsOf: fx.now, OK: true}
	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			fx.path.Store(r.URL.Path)
			body := emptyVector
			for sig, q := range fleetQueries {
				if q == r.URL.Query().Get("query") {
					if a, ok := fx.answers[sig]; ok {
						body = a
					}
				}
			}
			_, _ = w.Write([]byte(body))
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	fx.src = newFleetSource(fx.local, srv.URL)
	fx.src.now = func() time.Time { return fx.now }
	fx.src.timeout = 300 * time.Millisecond
	return fx
}

// sample runs one round, failing the test if it does not return promptly (an unbounded wait would hang).
func (fx *fleetFx) sample(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { fx.src.sample(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sample did not return: the query is not bounded")
	}
}

// wantLocal fails unless every tile is the per-server reading with no scope.
func (fx *fleetFx) wantLocal(t *testing.T, label string) {
	t.Helper()
	got := fx.src.Snapshot(context.Background())
	want := fx.local.Snapshot(context.Background())
	if len(got) != len(want) {
		t.Fatalf("%s: %d readings, want the %d per-server ones", label, len(got), len(want))
	}
	for sig, r := range want {
		if got[sig] != r || got[sig].Scope != "" {
			t.Fatalf("%s: %s = %+v, want the per-server %+v", label, sig, got[sig], r)
		}
	}
}

func (fx *fleetFx) answerAll(body string) {
	for _, sig := range fleetSignals {
		fx.answers[sig] = body
	}
}

// TestFleetTilesCarryTheFleetAnswerAndScope: with Prometheus answering all five queries, those tiles are its numbers
// marked fleet on the wire, outbox backlog stays the install-wide count with no scope, and the base URL's path is kept.
func TestFleetTilesCarryTheFleetAnswerAndScope(t *testing.T) {
	fx := newFleetFx(t, nil)
	fx.src.base += "/prom"
	want := map[statuspage.Signal]float64{
		statuspage.SignalRequestRate: 12.5, statuspage.SignalErrorRate: 0.02, statuspage.SignalLatency: 0.3,
		statuspage.SignalSaturation: 0.4, statuspage.SignalDependencyReadiness: 0.9,
	}
	for sig, v := range want {
		fx.answers[sig] = vectorOf(strconv.FormatFloat(v, 'g', -1, 64))
	}
	fx.sample(t)
	if p, _ := fx.path.Load().(string); p != "/prom/api/v1/query" {
		t.Fatalf("path = %q", p)
	}
	snap := fx.src.Snapshot(context.Background())
	for sig, v := range want {
		if r := snap[sig]; !r.OK || r.Value != v || r.Scope != statuspage.ScopeFleet {
			t.Fatalf("%s = %+v, want fleet %v", sig, r, v)
		}
	}
	if r := snap[statuspage.SignalOutboxBacklog]; r.Value != 7 || r.Scope != "" {
		t.Fatalf("outbox = %+v, want the install-wide 7 with no scope", r)
	}
	body, err := json.Marshal(statuspage.BuildPage(snap, fx.now, 0))
	if err != nil || strings.Count(string(body), `"scope":"fleet"`) != 5 || strings.Count(string(body), `"scope"`) != 5 {
		t.Fatalf("wire body = %s (%v)", body, err)
	}
}

// TestFleetFailsClosedToTheServerReading: whatever Prometheus does wrong, every tile is the per-server reading with
// no scope. Never a fleet-scoped tile, never a zero, never a green default.
func TestFleetFailsClosedToTheServerReading(t *testing.T) {
	var otherHits atomic.Int64
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte(vectorOf("5")))
	}))
	t.Cleanup(redirectTarget.Close)
	reply := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); _, _ = w.Write([]byte(body)) }
	}
	for name, handler := range map[string]http.HandlerFunc{
		"server error": reply(500, vectorOf("5")),
		"not found":    reply(404, vectorOf("5")),
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
		},
		"timeout": func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		},
		"empty result":        reply(200, emptyVector),
		"two series":          reply(200, `{"status":"success","data":{"resultType":"vector","result":[{"value":[1,"0.1"]},{"value":[1,"0.2"]}]}}`),
		"NaN":                 reply(200, vectorOf("NaN")),
		"+Inf":                reply(200, vectorOf("+Inf")),
		"not a number":        reply(200, vectorOf("up")),
		"negative":            reply(200, vectorOf("-1")),
		"error status":        reply(200, `{"status":"error","errorType":"timeout","error":"x","data":{"resultType":"vector","result":[{"value":[1,"0.5"]}]}}`),
		"matrix":              reply(200, `{"status":"success","data":{"resultType":"matrix","result":[{"value":[1,"0.5"]}]}}`),
		"scalar":              reply(200, `{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`),
		"malformed":           reply(200, `{"status":`),
		"empty body":          reply(200, ``),
		"oversized body":      reply(200, `{"status":"success","data":{"resultType":"vector","result":[{"value":[1,"0.5"]}]},"pad":"`+strings.Repeat("x", 2<<20)+`"}`),
		"not an object":       reply(200, `[1]`),
		"value is not string": reply(200, `{"status":"success","data":{"resultType":"vector","result":[{"value":[1,0.5]}]}}`),
	} {
		fx := newFleetFx(t, handler)
		fx.sample(t)
		fx.wantLocal(t, name)
		if name == "redirect" && otherHits.Load() != 0 {
			t.Fatalf("redirect was followed")
		}
	}
	// Unreachable: the server is gone.
	fx := newFleetFx(t, nil)
	fx.src.base = "http://127.0.0.1:1"
	fx.sample(t)
	fx.wantLocal(t, "unreachable")
}

// TestFleetRejectsAnImpossibleNumber: a ratio above one or a negative number is no fleet reading, so the tile is
// the per-server one rather than an unknown tile.
func TestFleetRejectsAnImpossibleNumber(t *testing.T) {
	fx := newFleetFx(t, nil)
	fx.answers[statuspage.SignalRequestRate] = vectorOf("-0.5")
	fx.answers[statuspage.SignalErrorRate] = vectorOf("1.5")
	fx.answers[statuspage.SignalSaturation] = vectorOf("2")
	fx.answers[statuspage.SignalDependencyReadiness] = vectorOf("1.0001")
	fx.answers[statuspage.SignalLatency] = vectorOf("0.2") // the one valid answer
	fx.sample(t)
	snap := fx.src.Snapshot(context.Background())
	for _, sig := range []statuspage.Signal{statuspage.SignalRequestRate, statuspage.SignalErrorRate, statuspage.SignalSaturation, statuspage.SignalDependencyReadiness} {
		if r := snap[sig]; r.Value != 1 || r.Scope != "" {
			t.Fatalf("%s = %+v, want the per-server reading", sig, r)
		}
	}
	if r := snap[statuspage.SignalLatency]; r.Value != 0.2 || r.Scope != statuspage.ScopeFleet {
		t.Fatalf("latency = %+v", r)
	}
}

// TestFleetQueriesAreTheAlertRulesQuestions pins the five questions: the same metrics, labels and 5m windows as
// deploy/monitoring/rules/p0.yaml, one series each.
func TestFleetQueriesAreTheAlertRulesQuestions(t *testing.T) {
	want := map[statuspage.Signal]string{
		statuspage.SignalRequestRate: `sum(rate(control_api_http_requests_total[5m]))`,
		statuspage.SignalErrorRate: `(sum(rate(control_api_http_requests_total{status_class="5xx"}[5m])) or vector(0))` +
			` / sum(rate(control_api_http_requests_total[5m]))`,
		statuspage.SignalLatency:             `histogram_quantile(0.99, sum by (le) (rate(control_api_http_request_duration_seconds_bucket[5m])))`,
		statuspage.SignalSaturation:          `max(platform_saturation_ratio{component="control-api"})`,
		statuspage.SignalDependencyReadiness: `avg(control_api_dependency_ready)`,
	}
	if len(fleetQueries) != len(want) {
		t.Fatalf("%d queries, want %d", len(fleetQueries), len(want))
	}
	for sig, q := range want {
		if fleetQueries[sig] != q {
			t.Fatalf("%s query = %q, want %q", sig, fleetQueries[sig], q)
		}
	}
}

// TestFleetAnswersEachTileOnItsOwn: one question answered is one fleet tile; the rest stay per-server.
func TestFleetAnswersEachTileOnItsOwn(t *testing.T) {
	fx := newFleetFx(t, nil)
	fx.answers[statuspage.SignalRequestRate] = vectorOf("3")
	fx.sample(t)
	snap := fx.src.Snapshot(context.Background())
	if r := snap[statuspage.SignalRequestRate]; r.Value != 3 || r.Scope != statuspage.ScopeFleet {
		t.Fatalf("request rate = %+v", r)
	}
	for _, sig := range fleetSignals[1:] {
		if r := snap[sig]; r.Value != 1 || r.Scope != "" {
			t.Fatalf("%s = %+v, want the per-server reading", sig, r)
		}
	}
}

// TestFleetFailedRoundClearsThePreviousRound: a good round, then a failing one, is the per-server reading at once.
func TestFleetFailedRoundClearsThePreviousRound(t *testing.T) {
	var fail atomic.Bool
	fx := newFleetFx(t, func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(vectorOf("0.25")))
	})
	fx.sample(t)
	if r := fx.src.Snapshot(context.Background())[statuspage.SignalSaturation]; r.Scope != statuspage.ScopeFleet {
		t.Fatalf("first round not fleet: %+v", r)
	}
	fail.Store(true)
	fx.sample(t)
	fx.wantLocal(t, "after a failed round")
}

// TestFleetStalledSamplerAgesOut: a fleet reading older than fleetMaxAge, or stamped in the future after the clock
// stepped back, is not shown.
func TestFleetStalledSamplerAgesOut(t *testing.T) {
	fx := newFleetFx(t, nil)
	fx.answerAll(vectorOf("0.5"))
	fx.sample(t)
	sampled := fx.now
	fx.now = sampled.Add(fleetMaxAge)
	if r := fx.src.Snapshot(context.Background())[statuspage.SignalSaturation]; r.Scope != statuspage.ScopeFleet {
		t.Fatalf("at exactly fleetMaxAge the reading is still current: %+v", r)
	}
	fx.now = sampled.Add(fleetMaxAge + time.Second)
	fx.local.saturation.AsOf = fx.now
	if r := fx.src.Snapshot(context.Background())[statuspage.SignalSaturation]; r.Scope != "" {
		t.Fatalf("a stalled sampler's reading is still shown: %+v", r)
	}
	fx.now = sampled.Add(-time.Second)
	fx.local.saturation.AsOf = fx.now
	if r := fx.src.Snapshot(context.Background())[statuspage.SignalSaturation]; r.Scope != "" {
		t.Fatalf("a reading from the future is shown: %+v", r)
	}
}

// TestFleetStatusSourceIsServerOnlyWithoutAURL: unset, or with the page off, the page's source is the per-server sampler
// itself; set, it is the fleet source over it.
func TestFleetStatusSourceIsServerOnlyWithoutAURL(t *testing.T) {
	local := &statusMetrics{metrics: newCompositionMetrics()}
	if got := statusSource(local, true, ""); got != statuspage.Source(local) {
		t.Fatalf("unset URL gave %T", got)
	}
	if got := statusSource(local, false, "http://prometheus:9090"); got != statuspage.Source(local) {
		t.Fatalf("page off gave %T", got)
	}
	f, ok := statusSource(local, true, "http://prometheus:9090").(*fleetSource)
	if !ok || f.local != local || f.base != "http://prometheus:9090" {
		t.Fatalf("set URL gave %+v", f)
	}
}

// TestFleetURLConfig: only an http(s) base URL with a host and no credentials, query or fragment boots.
func TestFleetURLConfig(t *testing.T) {
	for raw, want := range map[string]string{
		"http://prometheus:9090":                 "http://prometheus:9090",
		"https://prom.example/prefix/":           "https://prom.example/prefix",
		"http://prometheus.monitoring.svc:9090/": "http://prometheus.monitoring.svc:9090",
	} {
		c, err := loadConfig(envMap(map[string]string{"CONTROL_API_STATUS_PROMETHEUS_URL": raw}))
		if err != nil || c.statusFleetURL != want {
			t.Fatalf("%q: %q, %v; want %q", raw, c.statusFleetURL, err, want)
		}
	}
	if c, err := loadConfig(envMap(map[string]string{})); err != nil || c.statusFleetURL != "" {
		t.Fatalf("unset: %q, %v", c.statusFleetURL, err)
	}
	for _, raw := range []string{"ftp://prom", "http://", "prometheus:9090", "http://user:pw@prom", "http://prom?x=1", "http://prom#f", "/api"} {
		if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_STATUS_PROMETHEUS_URL": raw})); err == nil {
			t.Fatalf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "pw") {
			t.Fatalf("error leaks the credential: %v", err)
		}
	}
}
