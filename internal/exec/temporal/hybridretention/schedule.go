package hybridretention

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	sdktemporal "go.temporal.io/sdk/temporal"
)

const (
	// DefaultInterval is HYBRID_RETENTION_INTERVAL's default.
	DefaultInterval = time.Hour
	// MinInterval and MaxInterval bound a configured interval.
	MinInterval = 5 * time.Minute
	MaxInterval = 24 * time.Hour
)

var queueName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,127}$`)

// ScheduleID is the stable, per-data-plane schedule id.
func ScheduleID(tenantID, dataplaneID string) string {
	return "agp-hybrid.retention." + tenantID + "." + dataplaneID
}

// WorkflowID is the id prefix of every scheduled run (Temporal appends the fire time).
func WorkflowID(tenantID, dataplaneID string) string {
	return "hybrid-retention." + tenantID + "." + dataplaneID
}

// ScheduleConfig is the deploy-time schedule configuration.
type ScheduleConfig struct {
	TaskQueue string
	// Interval is HYBRID_RETENTION_INTERVAL (zero: DefaultInterval), bounded 5m..24h.
	Interval time.Duration
}

func (c ScheduleConfig) interval() time.Duration {
	if c.Interval == 0 {
		return DefaultInterval
	}
	return c.Interval
}

// ScheduleOptions builds the data plane's schedule: one interval spec, overlap skipped (a slow
// run is never doubled), the TenantID search attribute set so the workflow can bind the tenant.
func ScheduleOptions(tenantID, dataplaneID string, cfg ScheduleConfig) (client.ScheduleOptions, error) {
	in := Input{TenantID: tenantID, DataplaneID: dataplaneID}
	interval := cfg.interval()
	if in.Validate() != nil || !queueName.MatchString(cfg.TaskQueue) || interval < MinInterval || interval > MaxInterval {
		return client.ScheduleOptions{}, ErrInvalid
	}
	return client.ScheduleOptions{
		ID:      ScheduleID(tenantID, dataplaneID),
		Spec:    client.ScheduleSpec{Intervals: []client.ScheduleIntervalSpec{{Every: interval}}},
		Overlap: enumspb.SCHEDULE_OVERLAP_POLICY_SKIP,
		Action: &client.ScheduleWorkflowAction{
			ID:                    WorkflowID(tenantID, dataplaneID),
			Workflow:              WorkflowName,
			Args:                  []any{in},
			TaskQueue:             cfg.TaskQueue,
			WorkflowRunTimeout:    maxAttempts * (activityTimeout + 30*time.Second),
			TypedSearchAttributes: sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(tenantID)),
		},
	}, nil
}

// ScheduleClient is the part of client.ScheduleClient Ensure needs.
type ScheduleClient interface {
	Create(ctx context.Context, options client.ScheduleOptions) (client.ScheduleHandle, error)
}

// Ensure makes sure the data plane's schedule exists: it creates it when absent and leaves an
// existing one unchanged. Inputs are validated before any call.
func Ensure(ctx context.Context, sc ScheduleClient, tenantID, dataplaneID string, cfg ScheduleConfig) error {
	opts, err := ScheduleOptions(tenantID, dataplaneID, cfg)
	if err != nil {
		return err
	}
	if sc == nil {
		return fmt.Errorf("hybridretention: nil schedule client: %w", ErrInvalid)
	}
	if _, err := sc.Create(ctx, opts); err != nil && !errors.Is(err, sdktemporal.ErrScheduleAlreadyRunning) {
		return err
	}
	return nil
}
