package main

// Fleet-wide status source. With CONTROL_API_STATUS_PROMETHEUS_URL set, a background
// sampler asks that Prometheus HTTP API (the base URL, e.g. http://prometheus:9090) the same questions the P0 alert
// rules ask (deploy/monitoring/rules/p0.yaml) for five tiles and the status page shows the answer, marked
// Scope "fleet", instead of this one replica's own reading. Outbox backlog stays install-wide from Postgres.
//
// It only ever adds a better reading, never a greener one. For each tile the fleet reading is used only while it is
// fresh and valid; a missing URL, a transport error, a timeout, a non-200 answer, a redirect, an oversized or
// malformed body, an "error" status, an empty or multi-series result, NaN, Inf or an out-of-range number each give
// no fleet reading, and that tile is the per-server reading with no scope. A failed round clears the previous
// round's readings at once; a stalled sampler ages out after fleetMaxAge. The page handler never waits on
// Prometheus: it reads the last round.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
)

const (
	fleetPeriod  = 15 * time.Second
	fleetTimeout = 5 * time.Second // one whole round, all queries
	fleetMaxAge  = statuspage.DefaultStaleAfter
	fleetMaxBody = 1 << 20
)

// fleetQueries are the five fleet-wide questions; each returns one series. Windows are the alert rules' own 5m.
var fleetQueries = map[statuspage.Signal]string{
	statuspage.SignalRequestRate: `sum(rate(control_api_http_requests_total[5m]))`,
	statuspage.SignalErrorRate: `(sum(rate(control_api_http_requests_total{status_class="5xx"}[5m])) or vector(0))` +
		` / sum(rate(control_api_http_requests_total[5m]))`,
	statuspage.SignalLatency:    `histogram_quantile(0.99, sum by (le) (rate(control_api_http_request_duration_seconds_bucket[5m])))`,
	statuspage.SignalSaturation: `max(platform_saturation_ratio{component="control-api"})`,
	// Replicas times dependencies that are ready, over all of them (control_api_dependency_ready: 1 ready, 0 not).
	statuspage.SignalDependencyReadiness: `avg(control_api_dependency_ready)`,
}

// parseFleetURL validates CONTROL_API_STATUS_PROMETHEUS_URL: an absolute http(s) base with a host, no credentials,
// query or fragment. It returns the base without a trailing slash.
func parseFleetURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("CONTROL_API_STATUS_PROMETHEUS_URL must be an http(s) base URL with a host and no credentials, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// fleetValid mirrors statuspage's own range rule, so an impossible fleet number falls back instead of blanking the tile.
func fleetValid(sig statuspage.Signal, v float64) bool {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return false
	}
	switch sig {
	case statuspage.SignalErrorRate, statuspage.SignalSaturation, statuspage.SignalDependencyReadiness:
		return v <= 1
	}
	return true
}

// statusSource is the page's source: the per-server sampler alone when the page is off or no Prometheus base URL is
// configured.
func statusSource(local *statusMetrics, pageOn bool, fleetURL string) statuspage.Source {
	if !pageOn || fleetURL == "" {
		return local
	}
	return newFleetSource(local, fleetURL)
}

// fleetSource composes the per-server source with the last Prometheus round.
type fleetSource struct {
	local   *statusMetrics
	base    string
	client  *http.Client
	timeout time.Duration
	now     func() time.Time

	mu       sync.Mutex
	readings map[statuspage.Signal]statuspage.Reading
}

func newFleetSource(local *statusMetrics, base string) *fleetSource {
	return &fleetSource{
		local: local, base: base, timeout: fleetTimeout, now: time.Now,
		// A redirect is an answer, not something to follow to another host.
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// queryOne runs one instant query and returns its single finite value.
func (f *fleetSource) queryOne(ctx context.Context, promql string) (float64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+"/api/v1/query?"+url.Values{"query": {promql}}.Encode(), nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	var body struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Value [2]json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, fleetMaxBody)).Decode(&body); err != nil {
		return 0, false
	}
	if body.Status != "success" || body.Data.ResultType != "vector" || len(body.Data.Result) != 1 {
		return 0, false
	}
	var text string
	if err := json.Unmarshal(body.Data.Result[0].Value[1], &text); err != nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// sample runs one round and replaces the kept readings with what this round answered.
func (f *fleetSource) sample(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	got := map[statuspage.Signal]statuspage.Reading{}
	for sig, promql := range fleetQueries {
		v, ok := f.queryOne(ctx, promql)
		if !ok || !fleetValid(sig, v) {
			continue
		}
		got[sig] = statuspage.Reading{Value: v, AsOf: f.now().UTC(), OK: true, Scope: statuspage.ScopeFleet}
	}
	f.mu.Lock()
	f.readings = got
	f.mu.Unlock()
}

// Snapshot implements statuspage.Source: the per-server readings, each replaced by a fresh fleet reading when there is one.
func (f *fleetSource) Snapshot(ctx context.Context) map[statuspage.Signal]statuspage.Reading {
	out := f.local.Snapshot(ctx)
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	for sig, r := range f.readings {
		if r.OK && !r.AsOf.After(now) && now.Sub(r.AsOf) <= fleetMaxAge {
			out[sig] = r
		}
	}
	return out
}

// run samples the per-server gauges and the fleet source until ctx ends.
func (f *fleetSource) run(ctx context.Context) {
	go f.local.run(ctx)
	f.sample(ctx)
	tick := time.NewTicker(fleetPeriod)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			f.sample(ctx)
		}
	}
}
