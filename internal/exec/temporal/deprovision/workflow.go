// Package deprovision is the SCIM deprovision cascade. A committed SCIM
// deprovision of a user records a pending cascade row (governance 0033) and control-api starts
// agp.identity.DeprovisionCascadeWorkflow for it; a per-tenant Temporal Schedule starts
// agp.identity.DeprovisionSweepWorkflow every SweepInterval, which runs every pending cascade
// whose start was lost. Both workflows run one runCascade:
//
//   - BeginCascade reads the row and the SCIM principal: a row out of pending (or missing) ends
//     the run; a principal active again (or gone) supersedes the cascade, which runs no step;
//   - each step of CascadeSteps runs page by page (RunStepPage with the last cursor) until a page
//     reports done: delegations (revoke the user's grants and their descendants), then approvals
//     (cancel the user's pending approvals and stop their approved, not yet resumed calls);
//   - then, for histories recorded with (AgentsChange), agents (suspend the live agents the
//     user sponsors:);
//   - CompleteCascade moves the row out of pending once, with the evidence record.
//
// Under the same version gate, the sweep then claims the tenant's suspended agents whose grace has
// ended and engages an agent-scope kill for each (ClaimSponsorKills, EngageSponsorKill), with
// killActivityOptions per kill; it stops engaging after maxSweepKillFailures failures, and the rest
// stay pending for the next sweep.
//
// Every activity is idempotent, so a re-run after a partial failure is safe. The workflow holds
// no authority of its own: the activities are internal/modules/governance/deprovision
// WorkflowActivities (internal/exec may not import internal/modules), run as local activities.
// The tenant is the input's, verified against the TenantID search attribute; a mismatch is
// non-retryable. appends its step to CascadeSteps behind a workflow.GetVersion gate
// (AgentsChange) so histories recorded before it replay with the two steps they ran.
package deprovision

import (
	"context"
	"errors"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"

	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const (
	// CascadeWorkflowName runs one cascade.
	CascadeWorkflowName = "agp.identity.DeprovisionCascadeWorkflow"
	// SweeperWorkflowName runs every pending cascade of one tenant that is old enough (the
	// tenant's schedule starts it).
	SweeperWorkflowName = "agp.identity.DeprovisionSweepWorkflow"
	// Pack gates both workflows (in addition to exec.temporal).
	Pack kernel.PackID = "agp.identity"
)

// Cascade steps, in CascadeSteps order.
const (
	StepDelegations = "delegations"
	StepApprovals   = "approvals"
	// StepAgents suspends the live agents the departed user sponsors.
	StepAgents = "agents"
	// AgentsChange is the workflow.GetVersion change id of agents step and sponsor kills: histories
	// recorded before it replay without them.
	AgentsChange = "ar-001b-sponsorless-agents"
)

// CascadeSteps is the ordered list of steps RunStepPage dispatches by name.
var CascadeSteps = []string{StepDelegations, StepApprovals, StepAgents}

// SponsorKill is one claimed kill of a sponsorless agent: the agent and the cascade that suspended it.
type SponsorKill struct {
	AgentID   string `json:"agent_id"`
	CascadeID string `json:"cascade_id"`
}

// steps is CascadeSteps for histories recorded with, and its first two steps for older ones.
func steps(ctx workflow.Context) []string {
	if workflow.GetVersion(ctx, AgentsChange, workflow.DefaultVersion, 1) == workflow.DefaultVersion {
		return append([]string(nil), CascadeSteps[:2]...)
	}
	return append([]string(nil), CascadeSteps...)
}

// Cascade row states the activities report.
const (
	StatePending    = "pending"
	StateCompleted  = "completed"
	StateSuperseded = "superseded"
	StateMissing    = "missing"
)

var (
	// ErrInvalidInput: a start the workflow would reject never reaches Temporal.
	ErrInvalidInput = errors.New("deprovision: invalid cascade request")
	// ErrNoActivities: a plugin without activities cannot be registered.
	ErrNoActivities = errors.New("deprovision: workflow activities are required")
)

// Begin is BeginCascade's answer: the row's state and, while pending, whether the cascade is
// superseded (the SCIM principal is active again or gone).
type Begin struct {
	State      string `json:"state"`
	Superseded bool   `json:"superseded"`
}

// Page is one page of a step: how many rows it settled, the last id (the next cursor) and
// whether it was the last page. Workflow history carries these counts only.
type Page struct {
	Count int    `json:"count"`
	Last  string `json:"last"`
	Done  bool   `json:"done"`
}

// Activities is the cascade's canonical state (internal/modules/governance/deprovision
// WorkflowActivities has this method set). Every method is bound to the tenant the workflow
// verified against its TenantID search attribute and is idempotent.
type Activities interface {
	// BeginCascade reads the cascade row and its SCIM principal and records the attempt.
	BeginCascade(ctx context.Context, tenantID, cascadeID string) (Begin, error)
	// RunStepPage runs one page of step after the cursor ("" for the first page); an unknown
	// step is an error.
	RunStepPage(ctx context.Context, tenantID, cascadeID, step, after string) (Page, error)
	// CompleteCascade moves the row out of pending with outcome (completed or superseded) and
	// the evidence, once; it returns the stored state (a later completion writes nothing).
	CompleteCascade(ctx context.Context, tenantID, cascadeID, outcome string) (string, error)
	// PendingCascades lists the tenant's pending cascades the sweep runs.
	PendingCascades(ctx context.Context, tenantID string) ([]string, error)
	// ClaimSponsorKills claims the tenant's suspended agents whose grace has ended and lists every
	// claimed kill not yet engaged.
	ClaimSponsorKills(ctx context.Context, tenantID string) ([]SponsorKill, error)
	// EngageSponsorKill engages one claimed kill at agent scope and records it; a retry replays it.
	EngageSponsorKill(ctx context.Context, tenantID, agentID, cascadeID string) error
}

// CascadeInput starts one cascade. Its tenant must equal the TenantID search attribute.
type CascadeInput struct {
	TenantID  string `json:"tenant_id"`
	CascadeID string `json:"cascade_id"`
}

// WorkflowTenantID satisfies exectemporal.TenantInput.
func (i CascadeInput) WorkflowTenantID() string { return i.TenantID }

// CascadeResult is the cascade's outcome and its per-step counts (no ids).
type CascadeResult struct {
	TenantID  string         `json:"tenant_id"`
	CascadeID string         `json:"cascade_id"`
	Outcome   string         `json:"outcome"`
	Counts    map[string]int `json:"counts"`
}

// SweepInput starts one tenant's sweep. Its tenant must equal the TenantID search attribute.
type SweepInput struct {
	TenantID string `json:"tenant_id"`
}

// WorkflowTenantID satisfies exectemporal.TenantInput.
func (i SweepInput) WorkflowTenantID() string { return i.TenantID }

// SweepResult counts the sweep's cascades: listed, run to a terminal state, and failed (left
// pending for the next sweep); and its sponsor kills: engaged, failed (left pending), and
// whether the claim failed.
type SweepResult struct {
	TenantID    string `json:"tenant_id"`
	Pending     int    `json:"pending"`
	Completed   int    `json:"completed"`
	Failed      int    `json:"failed"`
	Killed      int    `json:"killed"`
	KillsFailed int    `json:"kills_failed"`
	ClaimFailed bool   `json:"claim_failed"`
}

type localActivities struct{ acts Activities }

func (l localActivities) Begin(ctx context.Context, tenantID, cascadeID string) (Begin, error) {
	return l.acts.BeginCascade(ctx, tenantID, cascadeID)
}

func (l localActivities) Step(ctx context.Context, tenantID, cascadeID, step, after string) (Page, error) {
	return l.acts.RunStepPage(ctx, tenantID, cascadeID, step, after)
}

func (l localActivities) Complete(ctx context.Context, tenantID, cascadeID, outcome string) (string, error) {
	return l.acts.CompleteCascade(ctx, tenantID, cascadeID, outcome)
}

func (l localActivities) Pending(ctx context.Context, tenantID string) ([]string, error) {
	return l.acts.PendingCascades(ctx, tenantID)
}

func (l localActivities) Claim(ctx context.Context, tenantID string) ([]SponsorKill, error) {
	return l.acts.ClaimSponsorKills(ctx, tenantID)
}

func (l localActivities) Kill(ctx context.Context, tenantID, agentID, cascadeID string) error {
	return l.acts.EngageSponsorKill(ctx, tenantID, agentID, cascadeID)
}

// Workflow is the cascade and sweep workflows bound to their activities.
type Workflow struct {
	local localActivities
}

// boundTenant refuses an input whose tenant is not the TenantID search attribute.
func boundTenant(ctx workflow.Context, tenantID string) error {
	tenant, ok := workflow.GetTypedSearchAttributes(ctx).GetKeyword(exectemporal.TenantIDKey)
	if !ok || tenant == "" || tenant != tenantID {
		return sdktemporal.NewNonRetryableApplicationError("tenant search attribute does not match input", "TenantMismatch", nil)
	}
	return nil
}

func invalidInput() error {
	return sdktemporal.NewNonRetryableApplicationError("invalid deprovision cascade input", "InvalidInput", nil)
}

// RunCascade is DeprovisionCascadeWorkflow.
func (w Workflow) RunCascade(ctx workflow.Context, in CascadeInput) (CascadeResult, error) {
	if err := boundTenant(ctx, in.TenantID); err != nil {
		return CascadeResult{}, err
	}
	if !types.Valid(types.TenantID(in.TenantID)) || !types.Valid(types.PrincipalID(in.CascadeID)) {
		return CascadeResult{}, invalidInput()
	}
	return runCascade(ctx, w.local, in.TenantID, in.CascadeID)
}

// RunSweep is DeprovisionSweepWorkflow: every pending cascade the activities list runs through
// runCascade in order; one failure does not stop the others (it stays pending for the next
// sweep). Then (behind AgentsChange) it claims and engages the sponsor kills.
func (w Workflow) RunSweep(ctx workflow.Context, in SweepInput) (SweepResult, error) {
	if err := boundTenant(ctx, in.TenantID); err != nil {
		return SweepResult{}, err
	}
	if !types.Valid(types.TenantID(in.TenantID)) {
		return SweepResult{}, invalidInput()
	}
	result := SweepResult{TenantID: in.TenantID}
	var ids []string
	if err := workflow.ExecuteLocalActivity(activityOptions(ctx), w.local.Pending, in.TenantID).Get(ctx, &ids); err != nil {
		return SweepResult{}, err
	}
	result.Pending = len(ids)
	for _, id := range ids {
		if _, err := runCascade(ctx, w.local, in.TenantID, id); err != nil {
			result.Failed++
			continue
		}
		result.Completed++
	}
	if workflow.GetVersion(ctx, AgentsChange, workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		var kills []SponsorKill
		if err := workflow.ExecuteLocalActivity(activityOptions(ctx), w.local.Claim, in.TenantID).Get(ctx, &kills); err != nil {
			result.ClaimFailed = true
			return result, nil
		}
		kctx := killActivityOptions(ctx)
		for _, k := range kills {
			if result.KillsFailed >= maxSweepKillFailures {
				break
			}
			if err := workflow.ExecuteLocalActivity(kctx, w.local.Kill, in.TenantID, k.AgentID, k.CascadeID).Get(ctx, nil); err != nil {
				result.KillsFailed++
				continue
			}
			result.Killed++
		}
	}
	return result, nil
}

// runCascade is the one cascade both workflows run.
func runCascade(ctx workflow.Context, local localActivities, tenantID, cascadeID string) (CascadeResult, error) {
	if !types.Valid(types.PrincipalID(cascadeID)) {
		return CascadeResult{}, invalidInput()
	}
	ctx = activityOptions(ctx)
	result := CascadeResult{TenantID: tenantID, CascadeID: cascadeID, Counts: map[string]int{}}
	var begin Begin
	if err := workflow.ExecuteLocalActivity(ctx, local.Begin, tenantID, cascadeID).Get(ctx, &begin); err != nil {
		return CascadeResult{}, err
	}
	switch begin.State {
	case StatePending:
	case StateCompleted, StateSuperseded, StateMissing:
		result.Outcome = begin.State
		return result, nil
	default:
		return CascadeResult{}, sdktemporal.NewNonRetryableApplicationError("unknown cascade state", "UnknownState", nil)
	}
	outcome := StateSuperseded
	if !begin.Superseded {
		outcome = StateCompleted
		for _, step := range steps(ctx) {
			after := ""
			for {
				var page Page
				if err := workflow.ExecuteLocalActivity(ctx, local.Step, tenantID, cascadeID, step, after).Get(ctx, &page); err != nil {
					return CascadeResult{}, err
				}
				result.Counts[step] += page.Count
				if page.Done {
					break
				}
				if page.Last == "" || page.Last == after {
					return CascadeResult{}, sdktemporal.NewNonRetryableApplicationError("a step page did not advance", "StalledPage", nil)
				}
				after = page.Last
			}
		}
	}
	var state string
	if err := workflow.ExecuteLocalActivity(ctx, local.Complete, tenantID, cascadeID, outcome).Get(ctx, &state); err != nil {
		return CascadeResult{}, err
	}
	result.Outcome = state
	return result, nil
}

// maxSweepKillFailures stops one sweep's sponsor kills after this many failures; the rest stay pending for the next
// sweep, so failing kills cannot hold a sweep past its 15-minute schedule (SCHEDULE_OVERLAP_POLICY_SKIP).
const maxSweepKillFailures = 5

// killActivityOptions: one sponsor kill, 1 min per attempt, 2 attempts, 3 min in all; the next sweep retries.
func killActivityOptions(ctx workflow.Context) workflow.Context {
	return workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		StartToCloseTimeout:    time.Minute,
		ScheduleToCloseTimeout: 3 * time.Minute,
		RetryPolicy: &sdktemporal.RetryPolicy{
			InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: 30 * time.Second, MaximumAttempts: 2,
		},
	})
}

// activityOptions: every activity is idempotent; five attempts, 1 s initial interval,
// coefficient 2, 30 s cap, 2 min per attempt. A cascade that still fails stays pending for the
// sweep.
func activityOptions(ctx workflow.Context) workflow.Context {
	return workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		StartToCloseTimeout:    2 * time.Minute,
		ScheduleToCloseTimeout: 11 * time.Minute,
		RetryPolicy: &sdktemporal.RetryPolicy{
			InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: 30 * time.Second, MaximumAttempts: 5,
		},
	})
}
