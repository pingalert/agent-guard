// Package sod is the maker-checker wait: MakerCheckerWorkflow waits in
// Temporal, never in an HTTP handler, for the change_decided signal or the ChangeRequest's
// decision deadline, then executes an approved change exactly once.
//
// The workflow holds no authority of its own. The signal is only a wake-up: before acting it
// reads the canonical ChangeRequest state (internal/modules/governance/sod, reached through
// the injected Activities because internal/exec may not import internal/modules). approved
// executes the change through the target's public contract; rejected ends the wait; at the
// deadline the request is expired with a compare-and-set, so a change is never implicitly
// approved. Maker-checker is not HITL: this workflow never mints a capability token and
// never executes a tool.
//
// The workflow is contributed through the P1 plugin API (register.go) under the
// agp.identity pack; the activities run as local activities of the workflow worker.
package sod

import (
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/types"

	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const (
	// WorkflowName is the registered workflow type.
	WorkflowName = "agp.identity.MakerCheckerWorkflow"
	// SignalChangeDecided wakes the workflow after a decision was committed.
	SignalChangeDecided = "change_decided"
	// MaxTimeoutSeconds bounds the wait (7 days); the minimum is one second.
	MaxTimeoutSeconds = int64(7 * 24 * 60 * 60)
)

// Canonical ChangeRequest states the activities report (governance/sod).
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
	StateExpired  = "expired"
	StateMissing  = "missing"
)

// Execution outcomes the execute activity reports.
const (
	ExecExecuted = "executed"
	ExecRecorded = "recorded"
	ExecFailed   = "failed"
)

// Decisions a signal may carry (informational: the state is re-read).
const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

// Workflow outcomes.
const (
	OutcomeExecuted      = "executed"
	OutcomeRecorded      = "recorded"
	OutcomeExecuteFailed = "execute_failed"
	OutcomeRejected      = "rejected"
	OutcomeExpired       = "expired"
	OutcomeMissing       = "missing"
)

// Input starts one wait. Its tenant must equal the TenantID search attribute.
type Input struct {
	TenantID       string `json:"tenant_id"`
	ChangeID       string `json:"change_id"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
}

// WorkflowTenantID satisfies exectemporal.TenantInput.
func (i Input) WorkflowTenantID() string { return i.TenantID }

// Decided is the change_decided payload.
type Decided struct {
	ChangeID string `json:"change_id"`
	Decision string `json:"decision"`
}

// Result is the workflow result; it carries no payload or principal material.
type Result struct {
	TenantID string `json:"tenant_id"`
	ChangeID string `json:"change_id"`
	Outcome  string `json:"outcome"`
}

// Workflow is MakerCheckerWorkflow bound to its activities.
type Workflow struct {
	local localActivities
}

func (w Workflow) Run(ctx workflow.Context, in Input) (Result, error) {
	tenant, ok := workflow.GetTypedSearchAttributes(ctx).GetKeyword(exectemporal.TenantIDKey)
	if !ok || tenant == "" || tenant != in.TenantID {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("tenant search attribute does not match input", "TenantMismatch", nil)
	}
	if !types.Valid(types.TenantID(in.TenantID)) || !types.Valid(types.PrincipalID(in.ChangeID)) ||
		in.TimeoutSeconds < 1 || in.TimeoutSeconds > MaxTimeoutSeconds {
		return Result{}, sdktemporal.NewNonRetryableApplicationError("invalid change wait input", "InvalidInput", nil)
	}
	timerCtx, cancelTimer := workflow.WithCancel(ctx)
	defer cancelTimer()
	deadline := workflow.NewTimer(timerCtx, time.Duration(in.TimeoutSeconds)*time.Second)
	signals := workflow.GetSignalChannel(ctx, SignalChangeDecided)
	for {
		expired, woke := false, false
		selector := workflow.NewSelector(ctx)
		selector.AddFuture(deadline, func(workflow.Future) { expired = true })
		selector.AddReceive(signals, func(c workflow.ReceiveChannel, _ bool) {
			var d Decided
			c.Receive(ctx, &d)
			woke = d.ChangeID == in.ChangeID
		})
		selector.Select(ctx)
		var state string
		switch {
		case expired:
			if err := workflow.ExecuteLocalActivity(idempotentOptions(ctx), w.local.Expire, in.TenantID, in.ChangeID).Get(ctx, &state); err != nil {
				return Result{}, err
			}
		case woke:
			if err := workflow.ExecuteLocalActivity(idempotentOptions(ctx), w.local.State, in.TenantID, in.ChangeID).Get(ctx, &state); err != nil {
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
	result := Result{TenantID: in.TenantID, ChangeID: in.ChangeID}
	switch state {
	case StateApproved:
		var outcome string
		err := workflow.ExecuteLocalActivity(executeOptions(ctx), w.local.Execute, in.TenantID, in.ChangeID).Get(ctx, &outcome)
		switch {
		case err == nil && outcome == ExecExecuted:
			result.Outcome = OutcomeExecuted
		case err == nil && outcome == ExecRecorded:
			result.Outcome = OutcomeRecorded
		default:
			result.Outcome = OutcomeExecuteFailed
		}
	case StateRejected:
		result.Outcome = OutcomeRejected
	case StateExpired:
		result.Outcome = OutcomeExpired
	case StateMissing:
		result.Outcome = OutcomeMissing
	default:
		return Result{}, sdktemporal.NewNonRetryableApplicationError("unknown change state", "UnknownState", nil)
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

// executeOptions: the change is executed exactly once (the activity is also a
// compare-and-set on execution_state, so a replay never applies it twice).
func executeOptions(ctx workflow.Context) workflow.Context {
	return workflow.WithLocalActivityOptions(ctx, workflow.LocalActivityOptions{
		ScheduleToCloseTimeout: 2 * time.Minute,
		RetryPolicy:            &sdktemporal.RetryPolicy{MaximumAttempts: 1},
	})
}
