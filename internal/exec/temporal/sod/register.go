package sod

import (
	"context"
	"errors"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the maker-checker workflow (in addition to exec.temporal): with agp.identity
// off the workflow is not registered or started and DesiredWorkloads counts it as zero.
const Pack kernel.PackID = "agp.identity"

var (
	// ErrInvalidInput: a start or signal the workflow would reject never reaches Temporal.
	ErrInvalidInput = errors.New("sod: invalid change workflow request")
	// ErrNoActivities: a plugin without activities cannot be registered.
	ErrNoActivities = errors.New("sod: workflow activities are required")
)

// Activities is the canonical ChangeRequest state the workflow acts on. The process wiring
// supplies internal/modules/governance/sod WorkflowActivities (same method set; internal/exec
// may not import internal/modules). Every method is tenant-scoped by the tenant the workflow
// verified against its TenantID search attribute.
type Activities interface {
	// ChangeState reads the canonical state (StateMissing when not visible in the tenant).
	ChangeState(ctx context.Context, tenantID, changeID string) (string, error)
	// ExpireChange moves pending -> expired (compare-and-set) and returns the resulting state.
	ExpireChange(ctx context.Context, tenantID, changeID string) (string, error)
	// ExecuteChange runs the approved change once; it returns ExecExecuted, ExecRecorded or
	// ExecFailed. The workflow never retries it; the activity itself retries its all-or-nothing
	// execute transaction a bounded number of times.
	ExecuteChange(ctx context.Context, tenantID, changeID string) (string, error)
}

type localActivities struct{ acts Activities }

func (l localActivities) State(ctx context.Context, tenantID, changeID string) (string, error) {
	return l.acts.ChangeState(ctx, tenantID, changeID)
}

func (l localActivities) Expire(ctx context.Context, tenantID, changeID string) (string, error) {
	return l.acts.ExpireChange(ctx, tenantID, changeID)
}

func (l localActivities) Execute(ctx context.Context, tenantID, changeID string) (string, error) {
	return l.acts.ExecuteChange(ctx, tenantID, changeID)
}

// Plugin contributes MakerCheckerWorkflow through the P1 plugin API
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

// WorkflowID is the per-change workflow id (the P1 Starter prefixes the tenant).
func WorkflowID(changeID string) string { return "sod-change-" + changeID }

// Signaler is satisfied by client.Client.
type Signaler interface {
	SignalWorkflow(ctx context.Context, workflowID, runID, signalName string, arg interface{}) error
}

// Client starts and signals change waits for internal/modules/governance/sod (its Workflows
// interface has this method set). Starts go through the P1 Starter, so the tenant comes from
// the authenticated context, becomes the TenantID search attribute and the workflow must be
// entitled at start time.
type Client struct {
	Starter  exectemporal.Starter
	Signaler Signaler
}

// StartChange starts the wait for one change with its decision timeout.
func (c Client) StartChange(ctx context.Context, tenantID, changeID string, timeout time.Duration) error {
	seconds := int64(timeout / time.Second)
	if !types.Valid(types.PrincipalID(changeID)) || timeout%time.Second != 0 || seconds < 1 || seconds > MaxTimeoutSeconds {
		return ErrInvalidInput
	}
	_, err := c.Starter.Start(ctx, WorkflowName, WorkflowID(changeID), Input{TenantID: tenantID, ChangeID: changeID, TimeoutSeconds: seconds})
	return err
}

// SignalChange wakes the wait after a decision was committed. The tenant must be the
// authenticated tenant bound to ctx.
func (c Client) SignalChange(ctx context.Context, tenantID, changeID, decision string) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.ErrTenantContextRequired
	}
	if scope.TenantID != tenantID {
		return exectemporal.ErrTenantMismatch
	}
	if !types.Valid(types.PrincipalID(changeID)) || (decision != DecisionApprove && decision != DecisionReject) {
		return ErrInvalidInput
	}
	if c.Signaler == nil {
		return exectemporal.ErrNotReady
	}
	return c.Signaler.SignalWorkflow(ctx, tenantID+"/"+WorkflowID(changeID), "", SignalChangeDecided, Decided{ChangeID: changeID, Decision: decision})
}
