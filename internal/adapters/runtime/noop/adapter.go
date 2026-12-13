// Package noop is the no-op runtime adapter (internal/adapters/runtime/noop). A
// no-op run does no work: Start records run.started, the run idles until it is
// resumed or cancelled, and nothing leaves the process. It exists so the runtime
// SPI, AgentRun persistence and cancellation can be exercised without a model.
package noop

import (
	"context"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Name is the registry name; it equals this adapter's directory name.
const Name = "noop"

type Adapter struct {
	log *runtime.EventLog
}

var _ runtime.Adapter = (*Adapter)(nil)

// New matches runtime.Factory.
func New() (runtime.Adapter, error) {
	return &Adapter{log: runtime.NewEventLog()}, nil
}

// Start is idempotent: a retried start of a known run adds nothing.
func (a *Adapter) Start(_ context.Context, run runtime.AgentRun) error {
	if !types.Valid(run.ID) {
		return runtime.ErrInvalid
	}
	if a.log.Known(run.ID) {
		return nil
	}
	if err := a.log.Open(run.ID); err != nil {
		return err
	}
	_, err := a.log.Append(run.ID, runtime.EventStarted, nil)
	return err
}

// Resume records run.resumed. Input values are never echoed into events.
func (a *Adapter) Resume(_ context.Context, run runtime.AgentRun, _ map[string]string) error {
	if last, ok := a.log.Last(run.ID); !ok || last.Terminal() {
		return runtime.ErrPrecondition
	}
	_, err := a.log.Append(run.ID, runtime.EventResumed, nil)
	return err
}

// Cancel is idempotent: unknown or already-ended runs are a no-op.
func (a *Adapter) Cancel(_ context.Context, run runtime.AgentRun) error {
	last, ok := a.log.Last(run.ID)
	if !ok || last.Terminal() {
		return nil
	}
	_, err := a.log.Append(run.ID, runtime.EventCancelled, nil)
	return err
}

func (a *Adapter) Events(ctx context.Context, runID types.AgentRunID) (<-chan runtime.RuntimeEvent, error) {
	return a.log.Subscribe(ctx, runID)
}
