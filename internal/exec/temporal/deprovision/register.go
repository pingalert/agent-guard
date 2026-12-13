package deprovision

import (
	"context"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Plugin contributes DeprovisionCascadeWorkflow and DeprovisionSweepWorkflow through the P1
// plugin API (exectemporal.Registry.RegisterPlugin).
type Plugin struct {
	workflow Workflow
}

// NewPlugin binds both workflows to their activities.
func NewPlugin(acts Activities) (Plugin, error) {
	if acts == nil {
		return Plugin{}, ErrNoActivities
	}
	return Plugin{workflow: Workflow{local: localActivities{acts: acts}}}, nil
}

// Workflows implements exectemporal.Plugin.
func (p Plugin) Workflows() []exectemporal.WorkflowDefinition {
	return []exectemporal.WorkflowDefinition{
		{Name: CascadeWorkflowName, Pack: Pack, Func: p.workflow.RunCascade},
		{Name: SweeperWorkflowName, Pack: Pack, Func: p.workflow.RunSweep},
	}
}

// CascadeWorkflowID is one cascade's workflow id (the P1 Starter prefixes the tenant):
// starting it again while it runs returns that run, and a finished one runs again.
func CascadeWorkflowID(cascadeID string) string { return "deprovision-cascade-" + cascadeID }

// Client starts cascades for cmd/control-api through the P1 Starter, so the tenant comes from
// the authenticated context, becomes the TenantID search attribute, and the workflow must be
// entitled at start time (exectemporal.ErrWorkflowNotEntitled otherwise).
type Client struct {
	Starter exectemporal.Starter
}

// StartCascade starts the cascade of one pending row.
func (c Client) StartCascade(ctx context.Context, tenantID, cascadeID string) error {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.PrincipalID(cascadeID)) {
		return ErrInvalidInput
	}
	_, err := c.Starter.Start(ctx, CascadeWorkflowName, CascadeWorkflowID(cascadeID), CascadeInput{TenantID: tenantID, CascadeID: cascadeID})
	return err
}
