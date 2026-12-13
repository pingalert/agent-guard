// Package hitl is the HITL approval wait: HITLApprovalWorkflow waits in
// Temporal, never in an HTTP handler, for the approval_submitted signal or the request's
// expires_at deadline, then resumes the approved Tool Gateway call exactly once.
//
// The workflow holds no authority of its own. The signal is only a wake-up: before acting
// it reads the canonical ApprovalRequest state (internal/modules/governance/hitl, reached
// through the injected Activities because internal/exec may not import internal/modules).
// approved resumes the call (the activity mints the one-shot capability token and invokes
// the Tool Gateway, which stays the sole side-effect owner); denied ends the wait (the
// deny already emitted policy.denied in its own transaction); at the deadline the request
// is expired with a compare-and-set, so a request is never implicitly approved; an
// approval committed before the deadline whose signal was lost is still resumed when the
// deadline reconciles. Anything the workflow cannot classify fails closed (no resume).
//
// The workflow is contributed through the P1 plugin API (register.go) under the
// agp.identity pack. The P1 Supervisor registers workflows only, so the activities run as
// local activities of the workflow worker; cmd/worker-temporal is not edited.
package hitl

import (
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/types"

	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const (
	// WorkflowName is the registered workflow type.
	WorkflowName = "agp.identity.HITLApprovalWorkflow"
	// SignalApprovalSubmitted wakes the workflow after a decision was committed.
	SignalApprovalSubmitted = "approval_submitted"
	// MaxTimeoutSeconds bounds the wait (7 days); the minimum is one second.
	MaxTimeoutSeconds = int64(7 * 24 * 60 * 60)
)

// Canonical ApprovalRequest states the activities report (governance/hitl).
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
	StateExpired  = "expired"
	StateMissing  = "missing"
)

// Resume outcomes the resume activity reports.
const (
	ResumeResumed = "resumed"
	ResumeFailed  = "failed"
)

// Decisions a signal may carry (informational: the state is re-read).
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

// Workflow outcomes.
const (
	OutcomeResumed      = "resumed"
	OutcomeResumeFailed = "resume_failed"
	OutcomeDenied       = "denied"
	OutcomeExpired      = "expired"
	OutcomeMissing      = "missing"
)

// Input starts one wait. Its tenant must equal the TenantID search attribute.
type Input struct {
	TenantID       string `json:"tenant_id"`
	ApprovalID     string `json:"approval_id"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
}

// WorkflowTenantID satisfies exectemporal.TenantInput.
func (i Input) WorkflowTenantID() string { return i.TenantID }

// Submission is the approval_submitted payload.
type Submission struct {
	ApprovalID string `json:"approval_id"`
	Decision   string `json:"decision"`
}

// Result is the workflow result; it carries no token or argument material.
type Result struct {
	TenantID   string `json:"tenant_id"`
	ApprovalID string `json:"approval_id"`
	Outcome    string `json:"outcome"`
}

// Workflow is HITLApprovalWorkflow bound to its activities.
type Workflow struct {
	local localActivities
}

func (w Workflow) Run(ctx workflow.Context, in Input) (Result, error) {
	tenant, ok := workflow.GetTypedSearchAttributes(ctx).GetKeyword(exectemporal.TenantIDKey)
	if !ok || tenant == "" || tenant != in.TenantID {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("tenant search attribute does not match input", "TenantMismatch", nil)
	}
	if !types.Valid(types.TenantID(in.TenantID)) || !types.Valid(types.PrincipalID(in.ApprovalID)) ||
		in.TimeoutSeconds < 1 || in.TimeoutSeconds > MaxTimeoutSeconds {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid approval wait input", "InvalidInput", nil)
	}
	timerCtx, cancelTimer := workflow.WithCancel(ctx)
	defer cancelTimer()
	deadline := workflow.NewTimer(timerCtx, time.Duration(in.TimeoutSeconds)*time.Second)
	signals := workflow.GetSignalChannel(ctx, SignalApprovalSubmitted)
	for {
		expired, woke := false, false
		selector := workflow.NewSelector(ctx)
		selector.AddFuture(deadline, func(workflow.Future) { expired = true })
		selector.AddReceive(signals, func(c workflow.ReceiveChannel, _ bool) {
			var sub Submission
			c.Receive(ctx, &sub)
			woke = sub.ApprovalID == in.ApprovalID
		})
		selector.Select(ctx)
		var state string
		switch {
		case expired:
			if err := workflow.ExecuteLocalActivity(idempotentOptions(ctx), w.local.Expire, in.TenantID, in.ApprovalID).Get(ctx, &state); err != nil {
				return Result{}, err
			}
		case woke:
			if err := workflow.ExecuteLocalActivity(idempotentOptions(ctx), w.local.State, in.TenantID, in.ApprovalID).Get(ctx, &state); err != nil {
				return Result{}, err
			}
			if state == StatePending {
				continue
			}
		default:
			continue
		}
		cancelTimer()
		return w.settle(ctx, in, state)
	}
}

// settle acts on a terminal canonical state.
func (w Workflow) settle(ctx workflow.Context, in Input, state string) (Result, error) {
	result := Result{TenantID: in.TenantID, ApprovalID: in.ApprovalID}
	switch state {
	case StateApproved:
		var outcome string
		err := workflow.ExecuteLocalActivity(resumeOptions(ctx), w.local.Resume, in.TenantID, in.ApprovalID).Get(ctx, &outcome)
		result.Outcome = OutcomeResumeFailed
		if err == nil && outcome == ResumeResumed {
			result.Outcome = OutcomeResumed
		}
	case StateDenied:
		result.Outcome = OutcomeDenied
	case StateExpired:
		result.Outcome = OutcomeExpired
	case StateMissing:
		result.Outcome = OutcomeMissing
	default:
		return Result{}, sdktemporal.NewNonRetryableApplicationError("unknown approval state", "UnknownState", nil)
	}
	return result, nil
}

// idempotentOptions: reading and expiring are idempotent, so a bounded retry is safe.
func idempotentOptions(ctx workflow.Context) workflow.Context {
	return workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		ScheduleToCloseTimeout: time.Minute,
		RetryPolicy:            &sdktemporal.RetryPolicy{InitialInterval: time.Second, BackoffCoefficient: 2, MaximumAttempts: 3},
	})
}

// resumeOptions: the resume mints a one-shot token and invokes the gateway; it is
// attempted exactly once (governance/hitl also refuses to mint a second token).
func resumeOptions(ctx workflow.Context) workflow.Context {
	return workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		ScheduleToCloseTimeout: time.Minute,
		RetryPolicy:            &sdktemporal.RetryPolicy{MaximumAttempts: 1},
	})
}
