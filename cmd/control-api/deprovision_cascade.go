package main

// deprovision cascade starter. After a SCIM deprovision of a user commits (its
// cascade row recorded in the same transaction by scimAuditSink), and on every replay or revive
// of one, the SCIM service calls cascadeStarter.StartCascade, which within cascadeStartTimeout:
//
//  1. ensures the tenant's DeprovisionSweepWorkflow schedule (deprovisionwf.Ensure; one per
//     tenant, ensured on the tenant's own write path);
//  2. reads the principal's pending cascade ids (deprovision.Pending);
//  3. starts each through the P1 Starter (workflow id <tenant>/deprovision-cascade-<id>).
//
// It returns an error, so SCIM answers 503 and the IdP retries the now idempotent deprovision,
// only when the schedule could not be ensured and either a pending cascade exists or the pending
// read failed: then nothing would ever run a cascade whose start or run fails. Otherwise a
// failed start is counted only and the sweep runs the cascade within about 20 minutes; a tenant
// without agp.identity is not_entitled and the sweep runs it too.
//
// control_api_deprovision_cascade_starts_total{result}: started (per workflow started),
// not_entitled, start_failed, schedule_failed.

import (
	"context"
	"errors"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/deprovision"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

// Results of control_api_deprovision_cascade_starts_total.
const (
	cascadeStarted        = "started"
	cascadeNotEntitled    = "not_entitled"
	cascadeStartFailed    = "start_failed"
	cascadeScheduleFailed = "schedule_failed"
)

// cascadeResults are every series, pre-initialised at composition.
var cascadeResults = []string{cascadeStarted, cascadeNotEntitled, cascadeStartFailed, cascadeScheduleFailed}

// cascadeStartTimeout bounds one StartCascade (all Temporal calls and the pending read); tests
// lower it.
var cascadeStartTimeout = 10 * time.Second

// errCascadeUnscheduled: the tenant's sweep schedule could not be ensured while a cascade is (or
// may be) pending.
var errCascadeUnscheduled = errors.New("deprovision cascade: the tenant's sweep schedule could not be ensured")

// cascadeStarter is scim.CascadeStarter over Temporal and the cascade store.
type cascadeStarter struct {
	client    deprovisionwf.Client
	schedules deprovisionwf.ScheduleClient
	taskQueue string
	pending   func(ctx context.Context, tenantID, principalID string) ([]string, error)
	starts    *prometheus.CounterVec
}

var _ scim.CascadeStarter = cascadeStarter{}

func (c cascadeStarter) count(result string) {
	if c.starts != nil {
		c.starts.WithLabelValues(result).Inc()
	}
}

// StartCascade implements scim.CascadeStarter (see the file comment).
func (c cascadeStarter) StartCascade(ctx context.Context, tenantID, principalID string) error {
	ctx, cancel := context.WithTimeout(ctx, cascadeStartTimeout)
	defer cancel()
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	scheduled := deprovisionwf.Ensure(ctx, c.schedules, tenantID, deprovisionwf.ScheduleConfig{TaskQueue: c.taskQueue}) == nil
	if !scheduled {
		c.count(cascadeScheduleFailed)
	}
	if c.pending == nil {
		return errors.New("deprovision cascade: no cascade store")
	}
	ids, err := c.pending(ctx, tenantID, principalID)
	if err != nil {
		c.count(cascadeStartFailed)
		if !scheduled {
			return errCascadeUnscheduled
		}
		return nil
	}
	for _, id := range ids {
		switch err := c.client.StartCascade(ctx, tenantID, id); {
		case err == nil:
			c.count(cascadeStarted)
		case errors.Is(err, exectemporal.ErrWorkflowNotEntitled):
			c.count(cascadeNotEntitled)
		default:
			c.count(cascadeStartFailed)
		}
	}
	if !scheduled && len(ids) > 0 {
		return errCascadeUnscheduled
	}
	return nil
}

// deprovisionCascade is the SCIM handler's cascade starter: nil without Temporal or a database
// (the cascade row stays pending and nothing runs it, plan Risks).
func (d *deps) deprovisionCascade() scim.CascadeStarter {
	if d.temporal == nil || d.db == nil {
		return nil
	}
	db := d.db
	c := cascadeStarter{
		client:    deprovisionwf.Client{Starter: d.starter(d.temporal.taskQueue)},
		schedules: d.temporal.schedules,
		taskQueue: d.temporal.taskQueue,
		pending: func(ctx context.Context, tenantID, principalID string) ([]string, error) {
			return deprovision.Pending(ctx, db, tenantID, principalID)
		},
	}
	if d.metrics != nil {
		c.starts = d.metrics.deprovisionCascadeStarts
	}
	return c
}
