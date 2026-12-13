package hitl

import (
	"context"
	"errors"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the HITL workflow (in addition to exec.temporal): with agp.identity off the
// workflow is not registered or started and DesiredWorkloads counts it as zero.
const Pack kernel.PackID = "agp.identity"

// ErrInvalidInput: a start or signal the workflow would reject never reaches Temporal.
var ErrInvalidInput = errors.New("hitl: invalid approval workflow request")

// Plugin contributes HITLApprovalWorkflow through the P1 plugin API
// (exectemporal.Registry.RegisterPlugin); cmd/worker-temporal is not edited.
type Plugin struct {
	workflow Workflow
}

// NewPlugin binds the workflow to its activities.
func NewPlugin(acts Activities) (Plugin, error) {
	if acts == nil {
		return Plugin{}, ErrNoActivities
	}
	return Plugin{workflow: Workflow{local: localActivities{acts: acts}}}, nil
}

func (p Plugin) Workflows() []exectemporal.WorkflowDefinition {
	return []exectemporal.WorkflowDefinition{{Name: WorkflowName, Pack: Pack, Func: p.workflow.Run}}
}

// WorkflowID is the per-approval workflow id (the P1 Starter prefixes the tenant).
func WorkflowID(approvalID string) string { return "hitl-approval-" + approvalID }

// Signaler is satisfied by client.Client.
type Signaler interface {
	SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error
}

// Client starts and signals approval waits for internal/modules/governance/hitl (its
// Workflows interface has this method set). Starts go through the P1 Starter, so the
// tenant comes from the authenticated context, becomes the TenantID search attribute and
// the workflow must be entitled at start time.
type Client struct {
	Starter  exectemporal.Starter
	Signaler Signaler
}

// StartApproval starts the wait for one approval with its expires_at timeout.
func (c Client) StartApproval(ctx context.Context, tenantID, approvalID string, timeout time.Duration) error {
	seconds := int64(timeout / time.Second)
	if !types.Valid(types.PrincipalID(approvalID)) || timeout%time.Second != 0 || seconds < 1 || seconds > MaxTimeoutSeconds {
		return ErrInvalidInput
	}
	_, err := c.Starter.Start(ctx, WorkflowName, WorkflowID(approvalID), Input{TenantID: tenantID, ApprovalID: approvalID, TimeoutSeconds: seconds})
	return err
}

// SignalApproval wakes the wait after a decision was committed. The tenant must be the
// authenticated tenant bound to ctx.
func (c Client) SignalApproval(ctx context.Context, tenantID, approvalID, decision string) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.ErrTenantContextRequired
	}
	if scope.TenantID != tenantID {
		return exectemporal.ErrTenantMismatch
	}
	if !types.Valid(types.PrincipalID(approvalID)) || (decision != DecisionApprove && decision != DecisionDeny) {
		return ErrInvalidInput
	}
	if c.Signaler == nil {
		return exectemporal.ErrNotReady
	}
	return c.Signaler.SignalWorkflow(ctx, tenantID+"/"+WorkflowID(approvalID), "", SignalApprovalSubmitted, Submission{ApprovalID: approvalID, Decision: decision})
}
