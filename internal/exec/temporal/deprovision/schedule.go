package deprovision

import (
	"context"
	"errors"
	"regexp"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/types"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	sdktemporal "go.temporal.io/sdk/temporal"
)

// SweepInterval is how often a tenant's sweep runs.
const SweepInterval = 15 * time.Minute

var queueName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,127}$`)

// errNoScheduleClient: Ensure was given no schedule client.
var errNoScheduleClient = errors.New("deprovision: nil schedule client")

// ScheduleID is the tenant's sweep schedule id. One schedule per tenant, ensured on that
// tenant's SCIM deprovision: nothing lists tenants.
func ScheduleID(tenantID string) string { return "agp-identity.deprovision-sweep." + tenantID }

// SweepWorkflowID is the id prefix of every scheduled sweep run (Temporal appends the fire time).
func SweepWorkflowID(tenantID string) string { return "deprovision-sweep." + tenantID }

// ScheduleConfig is the schedule's worker task queue.
type ScheduleConfig struct {
	TaskQueue string
}

// ScheduleOptions builds the tenant's sweep schedule: one SweepInterval spec, overlap skipped (a
// slow sweep is never doubled), the TenantID search attribute set so the workflow binds the
// tenant. The schedule-started run is not entitlement-checked by the P1 Starter (: the
// cascade is fail-safe), as for hybridretention.
func ScheduleOptions(tenantID string, cfg ScheduleConfig) (client.ScheduleOptions, error) {
	if !types.Valid(types.TenantID(tenantID)) || !queueName.MatchString(cfg.TaskQueue) {
		return client.ScheduleOptions{}, ErrInvalidInput
	}
	return client.ScheduleOptions{
		ID:      ScheduleID(tenantID),
		Spec:    client.ScheduleSpec{Intervals: []client.ScheduleIntervalSpec{{Every: SweepInterval}}},
		Overlap: enumspb.SCHEDULE_OVERLAP_POLICY_SKIP,
		Action: &client.ScheduleWorkflowAction{
			ID:                    SweepWorkflowID(tenantID),
			Workflow:              SweeperWorkflowName,
			Args:                  []any{SweepInput{TenantID: tenantID}},
			TaskQueue:             cfg.TaskQueue,
			TypedSearchAttributes: sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(tenantID)),
		},
	}, nil
}

// ScheduleClient is the part of client.ScheduleClient Ensure needs.
type ScheduleClient interface {
	Create(ctx context.Context, options client.ScheduleOptions) (client.ScheduleHandle, error)
}

// Ensure makes sure the tenant's sweep schedule exists: it creates it when absent and leaves an
// existing one unchanged. Inputs are validated before any call.
func Ensure(ctx context.Context, sc ScheduleClient, tenantID string, cfg ScheduleConfig) error {
	opts, err := ScheduleOptions(tenantID, cfg)
	if err != nil {
		return err
	}
	if sc == nil {
		return errors.Join(errNoScheduleClient, ErrInvalidInput)
	}
	if _, err := sc.Create(ctx, opts); err != nil && !errors.Is(err, sdktemporal.ErrScheduleAlreadyRunning) {
		return err
	}
	return nil
}
