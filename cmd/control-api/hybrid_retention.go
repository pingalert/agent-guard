package main

// Hybrid data-plane composition (spec §5, §6). One hybrid.Service serves both
// the admin registry (human listener) and work-pull/heartbeat (data-plane mTLS listener), so
// the hybrid_dataplanes_stale gauge sees both. Its RetentionScheduler is the post-commit
// adapter below: after a registration commits (and on the data plane's own registration replay
// or accepted heartbeat while retention_ensured_at is NULL) it ensures that data plane's
// Temporal retention schedule through hybridretention.Ensure. There is no cross-tenant
// listing. A Temporal error never changes the response; it increments
// hybrid_retention_ensure_failures_total and is retried on that data plane's next write.
//
// Settings (process environment; unset = default, invalid = start error):
//
//	HYBRID_HEARTBEAT_MIN_INTERVAL, HYBRID_STALE_AFTER, HYBRID_WORK_RETENTION  (hybrid.ConfigFromEnv)
//	HYBRID_RETENTION_INTERVAL     schedule interval, default 1h, 5m..24h
//	HYBRID_RETENTION_TASK_QUEUE   worker queue for HybridRetentionWorkflow (default TEMPORAL_TASK_QUEUE)
//	CONTROL_API_HYBRID_CURSOR_KEY_FILE  file holding the SecretProvider value agp/hybrid/cursor-key
//	                              (>= 32 bytes); unset: work-pull fails closed (503)

import (
	"context"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"

	"github.com/prometheus/client_golang/prometheus"
)

const defaultHybridTaskQueue = "platform-workflows"

// hybridComposition is the per-boot hybrid service and its retention adapter.
type hybridComposition struct {
	svc       *hybrid.Service
	retention *hybridRetention
}

// hybridByDeps keeps one composition per deps (the human and data-plane listeners are built
// by separate mount functions from the same deps).
var hybridByDeps sync.Map

// hybrid returns d's hybrid composition, building it once.
func (d *deps) hybrid() (*hybridComposition, error) {
	if v, ok := hybridByDeps.Load(d); ok {
		return v.(*hybridComposition), nil
	}
	hc, err := newHybridComposition(d, os.Getenv)
	if err != nil {
		return nil, err
	}
	actual, loaded := hybridByDeps.LoadOrStore(d, hc)
	if !loaded && d.metrics != nil {
		if err := d.metrics.registry.Register(hc.retention.failures); err != nil {
			return nil, err
		}
		if err := d.metrics.registry.Register(hc.svc.StaleCollector()); err != nil {
			return nil, err
		}
	}
	return actual.(*hybridComposition), nil
}

func newHybridComposition(d *deps, getenv func(string) string) (*hybridComposition, error) {
	cfg, err := hybrid.ConfigFromEnv(getenv)
	if err != nil {
		return nil, err
	}
	sched := hybridretention.ScheduleConfig{TaskQueue: getenv("HYBRID_RETENTION_TASK_QUEUE")}
	if sched.TaskQueue == "" && d.temporal != nil {
		sched.TaskQueue = d.temporal.taskQueue
	}
	if sched.TaskQueue == "" {
		sched.TaskQueue = defaultHybridTaskQueue
	}
	if raw := getenv("HYBRID_RETENTION_INTERVAL"); raw != "" {
		if sched.Interval, err = time.ParseDuration(raw); err != nil {
			return nil, errors.New("HYBRID_RETENTION_INTERVAL must be a duration between 5m and 24h")
		}
	}
	// Validate the schedule settings at boot with a syntactically valid identity.
	if _, err = hybridretention.ScheduleOptions("00000000-0000-7000-8000-000000000000", "boot-check", sched); err != nil {
		return nil, errors.New("HYBRID_RETENTION_INTERVAL (5m..24h) or HYBRID_RETENTION_TASK_QUEUE invalid")
	}
	ret := &hybridRetention{cfg: sched, failures: prometheus.NewCounter(prometheus.CounterOpts{
		Name: "hybrid_retention_ensure_failures_total",
		Help: "Hybrid data-plane retention schedule ensures that failed after a committed write.",
	})}
	if d.temporal != nil && d.temporal.schedules != nil {
		ret.schedules = d.temporal.schedules
	}
	opts := []hybrid.Option{hybrid.WithPack(d.packOn(packAgpHybrid)), hybrid.WithConfig(cfg), hybrid.WithRetention(ret)}
	if path := getenv("CONTROL_API_HYBRID_CURSOR_KEY_FILE"); path != "" {
		opts = append(opts, hybrid.WithSecrets(fileSecrets{hybrid.CursorKeySecret: path}))
	}
	return &hybridComposition{svc: hybrid.NewService(d.db, opts...), retention: ret}, nil
}

var _ secrets.SecretProvider = fileSecrets{}

// hybridRetention is the production hybrid.RetentionScheduler over the Temporal ScheduleClient.
type hybridRetention struct {
	schedules hybridretention.ScheduleClient
	cfg       hybridretention.ScheduleConfig
	failures  prometheus.Counter
}

var errNoHybridSchedules = errors.New("hybrid retention schedule client not configured")

// Ensure creates the data plane's schedule if absent (idempotent); any failure is counted.
func (h *hybridRetention) Ensure(ctx context.Context, tenantID, dataplaneID string) error {
	err := errNoHybridSchedules
	if h.schedules != nil {
		err = hybridretention.Ensure(ctx, h.schedules, tenantID, dataplaneID, h.cfg)
	}
	if err != nil && h.failures != nil {
		h.failures.Inc()
	}
	return err
}

// hybridActor hands the bridged identity to the hybrid registry (its own actor type, the same
// trusted values bindActors gives every other module).
func hybridActor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if b, ok := bridgedFrom(ctx); ok {
			ctx = hybrid.WithActor(ctx, hybrid.Actor{PrincipalID: b.PrincipalID, Role: b.Role, PrincipalType: b.PrincipalType,
				RequestID: b.RequestID, TraceID: b.TraceID, SpanID: b.SpanID, IdempotencyKey: b.IdempotencyKey, Environment: b.Environment})
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
