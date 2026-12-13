// Package hybridretention is the per-data-plane hybrid retention job (spec §6):
// one Temporal Schedule per (tenant, data plane) starts HybridRetentionWorkflow every interval.
// The workflow owns orchestration only; its single local activity calls a Pruner, in production
// the governance hybrid Service's Prune, which deletes that data plane's expired work items and
// old request records in one tenant-bound transaction. internal/exec never imports
// internal/modules, so the Pruner arrives through Plugin.
//
// There is no cross-tenant listing: each data plane's schedule is ensured on its own
// registration path, and retried on its own heartbeat while unensured. A
// retired data plane keeps its schedule so its rows still age out. agp.hybrid gates the job:
// the workflow is registered only while the pack is entitled, and a Pruner reports ErrPackOff
// (final, nothing written) for a tenant with the pack off. Workflow code is deterministic; the
// run's time comes from workflow.Now and retries are bounded.
package hybridretention

import (
	"context"
	"errors"
	"regexp"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const (
	// WorkflowName is the registered Temporal workflow type.
	WorkflowName = "agp.hybrid.HybridRetentionWorkflow"
	// Pack gates the workflow and the schedule.
	Pack kernel.PackID = "agp.hybrid"

	// ErrorV1 codes carried as the ApplicationError type of a final failure.
	CodeInvalidArgument = "ERROR_CODE_V1_INVALID_ARGUMENT"
	CodeNotFound        = "ERROR_CODE_V1_NOT_FOUND"
	CodeUnavailable     = "ERROR_CODE_V1_UNAVAILABLE"

	activityTimeout = 2 * time.Minute
	maxAttempts     = 3
)

var (
	uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// dataplaneID is the data-plane chart's hybrid.dataplaneID as the control API accepts it in a
	// certificate identity (a SPIFFE path segment; "." and ".." are refused).
	dataplaneID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

	// ErrInvalid is a malformed tenant, data plane, interval, task queue or client.
	ErrInvalid = errors.New("hybridretention: invalid request")
	// ErrPackOff is returned by a Pruner when agp.hybrid is off for the tenant: final, never
	// retried, and nothing is written.
	ErrPackOff = errors.New("hybridretention: agp.hybrid is not enabled")
)

// ValidDataplaneID reports whether id satisfies the chart's hybrid.dataplaneID rule.
func ValidDataplaneID(id string) bool {
	return dataplaneID.MatchString(id) && id != "." && id != ".."
}

// Pruner deletes one data plane's work items older than the work retention and its request
// records older than 24h, in one transaction bound to tenantID (ctx is bound to exactly that
// tenant). It returns how many of each it deleted and must be idempotent.
type Pruner interface {
	Prune(ctx context.Context, tenantID, dataplaneID string, now time.Time) (items, requests int, err error)
}

// Input is the scheduled workflow argument.
type Input struct {
	TenantID    string `json:"tenant_id"`
	DataplaneID string `json:"dataplane_id"`
}

// Validate checks the input shape.
func (in Input) Validate() error {
	if !uuidV7.MatchString(in.TenantID) || !ValidDataplaneID(in.DataplaneID) {
		return ErrInvalid
	}
	return nil
}

// Result reports how many rows the run deleted.
type Result struct {
	TenantID    string `json:"tenant_id"`
	DataplaneID string `json:"dataplane_id"`
	Items       int    `json:"items"`
	Requests    int    `json:"requests"`
}

// PruneArgs is the activity argument: the input plus the run's deterministic time.
type PruneArgs struct {
	Input
	Now time.Time `json:"now"`
}

// Activities holds the prune side effect; it runs as a local activity so the exec.temporal
// registry (workflows only) stays the single registration point.
type Activities struct {
	Pruner Pruner
}

// Prune binds the tenant from the input (checked against the TenantID search attribute by the
// workflow) and prunes. Pack-off and invalid input are final; anything else is retried within
// the bounded policy without echoing storage detail.
func (a *Activities) Prune(ctx context.Context, args PruneArgs) (Result, error) {
	if a == nil || a.Pruner == nil {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("pruner not configured", CodeUnavailable, nil)
	}
	if err := args.Validate(); err != nil || args.Now.IsZero() {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid request", CodeInvalidArgument, nil)
	}
	tctx, err := tenancy.WithTenant(ctx, args.TenantID)
	if err != nil {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid request", CodeInvalidArgument, nil)
	}
	items, requests, err := a.Pruner.Prune(tctx, args.TenantID, args.DataplaneID, args.Now)
	switch {
	case err == nil:
		return Result{TenantID: args.TenantID, DataplaneID: args.DataplaneID, Items: items, Requests: requests}, nil
	case errors.Is(err, ErrPackOff):
		return Result{}, sdktemporal.NewNonRetryableApplicationError("pack disabled", CodeNotFound, nil)
	case errors.Is(err, ErrInvalid):
		return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid request", CodeInvalidArgument, nil)
	default:
		return Result{}, sdktemporal.NewApplicationError("retention unavailable", CodeUnavailable)
	}
}

// NewWorkflow returns the deterministic retention workflow bound to acts.
func NewWorkflow(acts *Activities) func(workflow.Context, Input) (Result, error) {
	return func(ctx workflow.Context, in Input) (Result, error) {
		metrics := workflow.GetMetricsHandler(ctx)
		count := func(outcome string) {
			metrics.WithTags(map[string]string{"outcome": outcome}).Counter("hybrid_retention_runs_total").Inc(1)
		}
		if err := in.Validate(); err != nil {
			count("invalid")
			return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid request", CodeInvalidArgument, nil)
		}
		tenant, ok := workflow.GetTypedSearchAttributes(ctx).GetKeyword(exectemporal.TenantIDKey)
		if !ok || tenant != in.TenantID {
			count("tenant_mismatch")
			return Result{}, sdktemporal.NewNonRetryableApplicationError("tenant search attribute does not match input", "TenantMismatch", nil)
		}
		ctx = workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
			StartToCloseTimeout:    activityTimeout,
			ScheduleToCloseTimeout: maxAttempts * (activityTimeout + 10*time.Second),
			RetryPolicy: &sdktemporal.RetryPolicy{
				InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: 10 * time.Second, MaximumAttempts: maxAttempts,
			},
		})
		var res Result
		if err := workflow.ExecuteLocalActivity(ctx, acts.Prune, PruneArgs{Input: in, Now: workflow.Now(ctx).UTC()}).Get(ctx, &res); err != nil {
			count("failed")
			return Result{}, err
		}
		count("ok")
		metrics.Counter("hybrid_retention_items_pruned_total").Inc(int64(res.Items))
		return res, nil
	}
}

// Plugin contributes HybridRetentionWorkflow to the exec.temporal registry. Without a Pruner it
// contributes nothing, so RegisterPlugin fails closed.
type Plugin struct {
	Pruner Pruner
}

// Workflows implements exectemporal.Plugin.
func (p Plugin) Workflows() []exectemporal.WorkflowDefinition {
	if p.Pruner == nil {
		return nil
	}
	return []exectemporal.WorkflowDefinition{{Name: WorkflowName, Pack: Pack, Func: NewWorkflow(&Activities{Pruner: p.Pruner})}}
}
