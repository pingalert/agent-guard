package main

// Status-page metrics (spec §7, F9). The sampler below supplies all six status tiles from this control-api's own
// readings: saturation and outbox backlog here, and request rate, error rate, p99 latency and dependency readiness
// from status_golden.go, which samples the telemetry registry /metrics serves every goldenPeriod. Every
// tile but outbox backlog is this server's own measurement; outbox backlog is one install-wide count.
//
// platform_saturation_ratio{component="control-api"} (0..1, sampled every 5s) is the maximum of
// in-flight requests / CONTROL_API_MAX_INFLIGHT and Postgres pool in-use / max-open. The spec's
// third input, the telemetry span-queue fill, is not observable through
// internal/shared/telemetry's public API (the bounded queue is unexported and the package is
// outside this change's boundary), so it is reported as unavailable and left out of the maximum.
//
// platform_outbox_backlog{scope="install"} (every 15s) calls the SECURITY DEFINER function
// public.platform_outbox_backlog_count (shared migration 0013), which returns one
// integer. The gauge is published only while ALL of these hold, checked on every tick (the boot
// probe re-run): the function exists, current_user may EXECUTE it, and its owner is a superuser
// or has BYPASSRLS (outbox_events has FORCE RLS: any other owner would silently count only the
// rows visible to it). Otherwise the gauge is absent and the status tile is unknown, never 0.

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pingalert/agent-guard/internal/shared/statuspage"
)

const (
	saturationPeriod = 5 * time.Second
	backlogPeriod    = 15 * time.Second
	probeTimeout     = 5 * time.Second
)

// saturationInputs are the sampled ratios; a nil pointer is an unavailable input.
type saturationInputs struct {
	inflight    int64
	maxInflight int
	poolInUse   int
	poolMaxOpen int
}

// saturationRatio is the maximum of the available ratios, clamped to 0..1. ok is false when no
// input is available.
func saturationRatio(in saturationInputs) (float64, bool) {
	ratio, ok := 0.0, false
	add := func(num, den float64) {
		if den <= 0 {
			return
		}
		r := num / den
		if r < 0 {
			r = 0
		}
		if r > 1 {
			r = 1
		}
		if !ok || r > ratio {
			ratio = r
		}
		ok = true
	}
	add(float64(in.inflight), float64(in.maxInflight))
	add(float64(in.poolInUse), float64(in.poolMaxOpen))
	return ratio, ok
}

// backlogProbe reports whether the backlog function is usable (exists, executable, owner
// bypasses RLS).
func backlogProbe(ctx context.Context, db *sql.DB) bool {
	if db == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public' AND p.proname = 'platform_outbox_backlog_count' AND p.pronargs = 0)`).Scan(&exists); err != nil || !exists {
		return false
	}
	var executable, bypasses bool
	if err := db.QueryRowContext(ctx, `SELECT has_function_privilege(current_user, 'public.platform_outbox_backlog_count()', 'EXECUTE')`).Scan(&executable); err != nil || !executable {
		return false
	}
	if err := db.QueryRowContext(ctx, `SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
		WHERE p.oid = 'public.platform_outbox_backlog_count()'::regprocedure`).Scan(&bypasses); err != nil {
		return false
	}
	return bypasses
}

// readBacklog probes and, when usable, returns the install-wide count.
func readBacklog(ctx context.Context, db *sql.DB) (int64, bool) {
	if !backlogProbe(ctx, db) {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var n int64
	if err := db.QueryRowContext(ctx, `SELECT public.platform_outbox_backlog_count()`).Scan(&n); err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// statusMetrics samples both gauges and serves them as a statuspage.Source.
type statusMetrics struct {
	db          *sql.DB
	inflight    *atomic.Int64
	maxInflight int
	metrics     *compositionMetrics
	now         func() time.Time
	// gatherer is the telemetry registry the traffic signals are read from; nil leaves them absent.
	gatherer prometheus.Gatherer
	// readiness probes the required dependencies (ready, required); nil leaves dependency readiness absent.
	readiness func(context.Context) (ready, required int)

	mu              sync.Mutex
	saturation      statuspage.Reading
	backlog         statuspage.Reading
	golden          []goldenSnapshot
	requestRate     statuspage.Reading
	errorRate       statuspage.Reading
	latency         statuspage.Reading
	dependencyReady statuspage.Reading
}

func (s *statusMetrics) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// sampleSaturation updates the saturation gauge and reading.
func (s *statusMetrics) sampleSaturation() {
	in := saturationInputs{maxInflight: s.maxInflight}
	if s.inflight != nil {
		in.inflight = s.inflight.Load()
	}
	if s.db != nil {
		stats := s.db.Stats()
		in.poolInUse, in.poolMaxOpen = stats.InUse, stats.MaxOpenConnections
	}
	ratio, ok := saturationRatio(in)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		s.saturation = statuspage.Reading{}
		s.metrics.saturation.DeleteLabelValues("control-api")
		return
	}
	s.saturation = statuspage.Reading{Value: ratio, AsOf: s.clock().UTC(), OK: true}
	s.metrics.saturation.WithLabelValues("control-api").Set(ratio)
}

// sampleBacklog updates the backlog gauge and reading (absent unless the probe holds).
func (s *statusMetrics) sampleBacklog(ctx context.Context) {
	n, ok := readBacklog(ctx, s.db)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		s.backlog = statuspage.Reading{}
		s.metrics.backlog.DeleteLabelValues("install")
		return
	}
	s.backlog = statuspage.Reading{Value: float64(n), AsOf: s.clock().UTC(), OK: true}
	s.metrics.backlog.WithLabelValues("install").Set(float64(n))
}

// Snapshot implements statuspage.Source: all six signals are supplied, each only while its reading is OK; a
// signal without one is missing and renders unknown.
func (s *statusMetrics) Snapshot(context.Context) map[statuspage.Signal]statuspage.Reading {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[statuspage.Signal]statuspage.Reading{}
	for sig, r := range map[statuspage.Signal]statuspage.Reading{
		statuspage.SignalRequestRate:         s.requestRate,
		statuspage.SignalErrorRate:           s.errorRate,
		statuspage.SignalLatency:             s.latency,
		statuspage.SignalSaturation:          s.saturation,
		statuspage.SignalDependencyReadiness: s.dependencyReady,
		statuspage.SignalOutboxBacklog:       s.backlog,
	} {
		if r.OK {
			out[sig] = r
		}
	}
	return out
}

// run samples until ctx ends.
func (s *statusMetrics) run(ctx context.Context) {
	s.sampleSaturation()
	s.sampleBacklog(ctx)
	s.sampleGolden(ctx)
	sat := time.NewTicker(saturationPeriod)
	back := time.NewTicker(backlogPeriod)
	golden := time.NewTicker(goldenPeriod)
	defer sat.Stop()
	defer back.Stop()
	defer golden.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sat.C:
			s.sampleSaturation()
		case <-back.C:
			s.sampleBacklog(ctx)
		case <-golden.C:
			s.sampleGolden(ctx)
		}
	}
}
