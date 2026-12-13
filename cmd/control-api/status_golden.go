package main

// Golden-signal sampler: request rate, error rate, p99 latency and dependency readiness for the
// status page, measured by this control-api from its own telemetry registry (the one /metrics serves), so the
// tiles and a scrape agree by construction. The numbers count every HTTP request this server served on both
// listeners (probes, /metrics and the status page's own fetch included); they are not fleet-wide.
//
// Every goldenPeriod the sampler gathers once and keeps one cumulative snapshot stamped with its clock. The
// window's base is the newest kept snapshot at least goldenWindow older than the current one; with none (the
// first minute), a base more than 2*goldenWindow old (a stalled ticker), a negative delta (a reset), or fewer than
// goldenMinRequests requests in the window, the traffic tile has no reading and renders unknown, never 0. The
// definitions are the alert rules' own (deploy/helm/platform/templates/prometheusrules.yaml) over one minute:
// requests per second, 5xx over all requests, and histogram_quantile(0.99) interpolation, failing closed when the
// rank falls in the +Inf bucket. Dependency readiness is ready/required from a self-probe on the same tick, which
// also writes control_api_dependency_ready; it no longer waits for /readyz to be hit.

import (
	"context"
	"math"
	"sort"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
)

const (
	goldenPeriod      = 5 * time.Second
	goldenWindow      = 60 * time.Second
	goldenMinRequests = 20

	requestsFamily = "control_api_http_requests_total"
	latencyFamily  = "control_api_http_request_duration_seconds"
	// goldenKeep bounds the kept snapshots should the clock step backwards and no base ever qualify.
	goldenKeep = 64
)

// goldenSnapshot is one cumulative reading of the request families.
type goldenSnapshot struct {
	at       time.Time
	requests float64
	errors   float64
	buckets  map[float64]float64 // finite upper bound -> cumulative count, summed over the method label
	count    float64             // histogram sample count (the +Inf bucket)
}

// gatherGolden reads the request counter and the latency histogram from g; a family not there yet counts as zero.
func gatherGolden(g prometheus.Gatherer) (goldenSnapshot, error) {
	snap := goldenSnapshot{buckets: map[float64]float64{}}
	families, err := g.Gather()
	if err != nil {
		return goldenSnapshot{}, err
	}
	for _, family := range families {
		switch family.GetName() {
		case requestsFamily:
			for _, m := range family.GetMetric() {
				v := m.GetCounter().GetValue()
				snap.requests += v
				for _, l := range m.GetLabel() {
					if l.GetName() == "status_class" && l.GetValue() == "5xx" {
						snap.errors += v
					}
				}
			}
		case latencyFamily:
			for _, m := range family.GetMetric() {
				h := m.GetHistogram()
				snap.count += float64(h.GetSampleCount())
				for _, b := range h.GetBucket() {
					if math.IsInf(b.GetUpperBound(), 0) {
						continue
					}
					snap.buckets[b.GetUpperBound()] += float64(b.GetCumulativeCount())
				}
			}
		}
	}
	return snap, nil
}

// p99FromBuckets is Prometheus histogram_quantile(0.99) over finite cumulative buckets with total samples. It is
// not OK with no samples, with counts that are not a cumulative histogram, or when the rank falls in +Inf.
func p99FromBuckets(bounds, cumulative []float64, total float64) (float64, bool) {
	if total <= 0 || len(bounds) != len(cumulative) {
		return 0, false
	}
	for i := range cumulative {
		if cumulative[i] < 0 || cumulative[i] > total || (i > 0 && (cumulative[i] < cumulative[i-1] || bounds[i] <= bounds[i-1])) {
			return 0, false
		}
	}
	rank := 0.99 * total
	for i, c := range cumulative {
		if c < rank {
			continue
		}
		lower, below := 0.0, 0.0
		if i > 0 {
			lower, below = bounds[i-1], cumulative[i-1]
		}
		return lower + (bounds[i]-lower)*(rank-below)/(c-below), true
	}
	return 0, false
}

// goldenReadings are the traffic readings of one window; a zero Reading is no reading.
type goldenReadings struct {
	rate, errors, latency statuspage.Reading
}

// windowReadings computes the traffic readings between base and cur, stamped asOf.
func windowReadings(base, cur goldenSnapshot, asOf time.Time) goldenReadings {
	var out goldenReadings
	elapsed := cur.at.Sub(base.at)
	if elapsed < goldenWindow || elapsed > 2*goldenWindow {
		return out
	}
	dReq, dErr, dCount := cur.requests-base.requests, cur.errors-base.errors, cur.count-base.count
	if dReq < 0 || dErr < 0 || dCount < 0 {
		return out
	}
	for bound := range base.buckets {
		if _, ok := cur.buckets[bound]; !ok {
			return out
		}
	}
	bounds := make([]float64, 0, len(cur.buckets))
	for bound := range cur.buckets {
		bounds = append(bounds, bound)
	}
	sort.Float64s(bounds)
	cumulative := make([]float64, len(bounds))
	for i, bound := range bounds {
		cumulative[i] = cur.buckets[bound] - base.buckets[bound]
		if cumulative[i] < 0 {
			return out
		}
	}
	if dReq >= goldenMinRequests && dErr <= dReq {
		out.rate = statuspage.Reading{Value: dReq / elapsed.Seconds(), AsOf: asOf, OK: true}
		out.errors = statuspage.Reading{Value: dErr / dReq, AsOf: asOf, OK: true}
	}
	if dCount >= goldenMinRequests {
		if p99, ok := p99FromBuckets(bounds, cumulative, dCount); ok {
			out.latency = statuspage.Reading{Value: p99, AsOf: asOf, OK: true}
		}
	}
	return out
}

// sampleGolden takes one golden sample: the traffic window from the gatherer and the dependency self-probe.
func (s *statusMetrics) sampleGolden(ctx context.Context) {
	now := s.clock()
	asOf := now.UTC()
	var traffic goldenReadings
	var snap goldenSnapshot
	gathered := false
	if s.gatherer != nil {
		var err error
		if snap, err = gatherGolden(s.gatherer); err == nil {
			snap.at, gathered = now, true
		}
	}
	var ready statuspage.Reading
	if s.readiness != nil {
		if n, required := s.readiness(ctx); required > 0 {
			ready = statuspage.Reading{Value: float64(n) / float64(required), AsOf: asOf, OK: true}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if gathered {
		s.golden = append(s.golden, snap)
		base := -1
		for i := len(s.golden) - 2; i >= 0; i-- {
			if snap.at.Sub(s.golden[i].at) >= goldenWindow {
				base = i
				break
			}
		}
		if base >= 0 {
			traffic = windowReadings(s.golden[base], snap, asOf)
			s.golden = append([]goldenSnapshot(nil), s.golden[base:]...)
		}
		if len(s.golden) > goldenKeep {
			s.golden = append([]goldenSnapshot(nil), s.golden[len(s.golden)-goldenKeep:]...)
		}
	}
	s.requestRate, s.errorRate, s.latency = traffic.rate, traffic.errors, traffic.latency
	s.dependencyReady = ready
}
