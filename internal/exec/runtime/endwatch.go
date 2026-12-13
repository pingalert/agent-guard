package runtime

// End watch. At N control-api replicas a run is supervised by the replica whose adapter
// runs it, but its end can be committed on any replica: Manager.Cancel there stops only that
// replica's adapter run, and an adapter that does not know the run does nothing (the Adapter
// contract). With WithEndWatch every supervisor reads its run's stored state every interval and,
// once the run has ended (or the store no longer shows it), stops its adapter run (Adapter.Cancel,
// under the run's binding), so the run stops within about one interval of its end, wherever the
// end was committed. A run this replica's own adapter already ended is left to its event stream.
// The watch acts with the context its supervisor already has (the run's tenant and the actor the
// consumer verified), without authorizing again, as endWithRetry does. The stored state is never
// written here: the first committed terminal state stands. With a lease (WithLease, lease.go,
//) the read is the lease renewal.

import (
	"context"
	"errors"
	"time"
)

// End-watch results reported to the observer (control_api_runtime_end_watch_total{result}).
const (
	EndWatchStopped    = "stopped"
	EndWatchStopFailed = "stop_failed"
	EndWatchReadFailed = "read_failed"
)

// EndWatchResults is the closed observer result set.
var EndWatchResults = []string{EndWatchStopped, EndWatchStopFailed, EndWatchReadFailed}

// endWatchReadTimeout bounds one read of a supervised run's stored state, and one stop of its
// adapter run.
var endWatchReadTimeout = 2 * time.Second

// WithEndWatch makes every supervisor read its run's stored state every interval and stop its
// adapter run once the run has ended (0, the default: never). observe, when set, receives one
// EndWatchResults value per stop, failed stop and failed read.
func WithEndWatch(interval time.Duration, observe func(result string)) Option {
	return func(m *Manager) { m.endWatch, m.observeEnd = interval, observe }
}

// watchEnded reads the run's stored state once and reports whether the watch is done: the run
// has ended (or the store no longer shows it) and its adapter run was stopped, or this replica's
// adapter had already ended it. A failed read, a run still running and a failed or timed-out stop
// are not done: the next tick tries again.
func (m *Manager) watchEnded(ctx context.Context, run AgentRun) bool {
	rctx, cancel := context.WithTimeout(ctx, endWatchReadTimeout)
	current, err := m.watchRead(rctx, run)
	cancel()
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, errLeaseGone):
		current = run // the store no longer shows the run, or this replica no longer holds it: stop it
	case err != nil:
		m.observeEndWatch(EndWatchReadFailed)
		return false
	case Live(current.State):
		m.watchTaint(ctx, run, current.State) // retry a mark, or revive after a resume
		return false
	}
	if m.adapterOutcome(ctx, run.ID) != "" {
		return true // this replica's adapter ended the run: its terminal event closes the stream
	}
	cctx, cancel := context.WithTimeout(m.bound(ctx, run.ID), endWatchReadTimeout)
	err = m.adapter.Cancel(cctx, current)
	cancel()
	if err != nil {
		m.observeEndWatch(EndWatchStopFailed)
		return false
	}
	m.observeEndWatch(EndWatchStopped)
	return true
}

func (m *Manager) observeEndWatch(result string) {
	if m.observeEnd != nil {
		m.observeEnd(result)
	}
}
