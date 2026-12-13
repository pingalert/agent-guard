package shadow

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// CronConfig is agp.shadow.cron (deploy/helm/platform/values-fragments/shadow.yaml). The
// cron is optional, off by default and not on the v1 core path.
type CronConfig struct {
	Enabled  bool   `json:"enabled"`
	Schedule string `json:"schedule"`
}

var cronSchedule = regexp.MustCompile(`^\S+( \S+){4}$`)

// DesiredWorkload is the number of scheduled sync workloads: zero unless both the
// agp.shadow pack and the cron are enabled with a valid five-field schedule.
func DesiredWorkload(packEnabled bool, cfg CronConfig) int {
	if !packEnabled || !cfg.Enabled || !cronSchedule.MatchString(cfg.Schedule) {
		return 0
	}
	return 1
}

// CronJob is one scheduled (tenant, connector) pull under a service identity.
type CronJob struct {
	TenantID    string
	ConnectorID string
	Actor       Actor
}

// CronReport summarizes one cron pass; Failures is keyed by ErrorV1 code only. Failed
// names each (tenant, connector) that did not sync, with its code and nothing else
//. NotEntitled counts the jobs of a tenant whose agp.shadow entitlement is off:
// the service answers them as it answers any caller of an off pack (not found), the pass
// counts them here and not as failures, and the next pass looks again.
type CronReport struct {
	Skipped     bool           `json:"skipped"`
	Syncs       int            `json:"syncs"`
	Created     int            `json:"created"`
	NotEntitled int            `json:"not_entitled"`
	Failures    map[string]int `json:"failures"`
	Failed      []CronFailure  `json:"failed"`
}

// CronRunner is the observe-only scheduled pull. It only calls Service.Sync: pull and
// normalize, never execute.
type CronRunner struct {
	Service *Service
	Config  CronConfig
	// Pack reports whether agp.shadow is enabled for the installation; Sync re-checks the
	// tenant's own entitlement.
	Pack        func(context.Context) bool
	Jobs        func(context.Context) ([]CronJob, error)
	MaxAttempts int
	Now         func() time.Time
}

// RunOnce performs one pass. With the pack or the cron off it does nothing: no job
// listing, no connector pull, no write.
func (r *CronRunner) RunOnce(ctx context.Context) (CronReport, error) {
	packOn := r.Pack != nil && r.Pack(ctx)
	if DesiredWorkload(packOn, r.Config) == 0 || r.Service == nil || r.Jobs == nil {
		return CronReport{Skipped: true, Failures: map[string]int{}, Failed: []CronFailure{}}, nil
	}
	jobs, err := r.Jobs(ctx)
	if err != nil {
		return CronReport{Failures: map[string]int{}, Failed: []CronFailure{}}, ErrUnavailable
	}
	attempts := r.MaxAttempts
	if attempts <= 0 || attempts > 5 {
		attempts = 3
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	report := CronReport{Failures: map[string]int{}, Failed: []CronFailure{}}
	for _, job := range jobs {
		res, err := r.runJob(ctx, job, attempts, now)
		switch {
		case errors.Is(err, ErrNotFound):
			report.NotEntitled++
		case err != nil:
			_, code := StatusOf(err)
			report.Failures[code]++
			report.Failed = append(report.Failed, CronFailure{TenantID: job.TenantID, ConnectorID: job.ConnectorID, Code: code})
		default:
			report.Syncs++
			report.Created += res.Created
		}
	}
	return report, nil
}

// runJob is one job's sync. A connector that panics fails its own job, never the pass: the
// other tenants still run.
func (r *CronRunner) runJob(ctx context.Context, job CronJob, attempts int, now func() time.Time) (res SyncResult, err error) {
	defer func() {
		if recover() != nil {
			res, err = SyncResult{}, ErrUnavailable
		}
	}()
	tctx, err := tenancy.WithTenant(ctx, job.TenantID)
	if err != nil {
		return SyncResult{}, ErrInvalid
	}
	actor := job.Actor
	actor.IdempotencyKey = "shadow-cron:" + job.ConnectorID + ":" + now().UTC().Format("20060102T1504") // passes safeKey and keyLeak
	tctx = WithActor(tctx, actor)
	for attempt := 1; ; attempt++ {
		res, err = r.Service.Sync(tctx, job.ConnectorID)
		// Only transient failures of the idempotent sync are retried, and boundedly.
		if err == nil || !errors.Is(err, ErrUnavailable) || attempt >= attempts {
			return res, err
		}
	}
}
