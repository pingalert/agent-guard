package runtime

// Durable supervision (governance migration 0037). A run this Manager supervises
// holds a lease on its agent_runs row: this Manager's supervisor id (a UUIDv7 unique to the
// process), a fencing epoch that every claim increments, and an expiry on the database's clock.
// Adopt and Start claim the lease before the adapter starts the run. Every end-watch tick
// (endwatch.go) renews it in place of the plain state read. A renewal that finds another
// epoch (another replica took the run), or a supervisor whose lease would expire before its next
// tick because its renewals failed, stops the adapter run without writing the run's state; that
// decision is final for the run. Any replica's sweeper (reclaim.go) claims a run whose lease
// expired and ends it. Attached runs never hold a lease: their caller's own process runs them.

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Lease results reported to the lease observer (control_api_runtime_leases_total{result}).
const (
	LeaseClaimed = "claimed"
	LeaseRefused = "refused"
	LeaseFailed  = "failed"
	LeaseLost    = "lost"
	LeaseFenced  = "fenced"
)

// LeaseResults is the closed lease observer result set.
var LeaseResults = []string{LeaseClaimed, LeaseRefused, LeaseFailed, LeaseLost, LeaseFenced}

// ErrLeaseLost is Renew's answer for a run still live (running or taint_lost) under another
// supervisor's lease or another epoch.
var ErrLeaseLost = errors.New("run lease lost")

// errLeaseGone is the end watch's signal that this supervisor no longer holds the run (lost or
// fenced): it stops the adapter run.
var errLeaseGone = errors.New("run lease gone")

// supervisorShape is the shape of a supervisor id: a UUIDv7, like every platform id.
var supervisorShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ExpiredRun names a run whose lease expired (LeaseStore.Expired).
type ExpiredRun struct {
	TenantID types.TenantID
	RunID    types.AgentRunID
}

// LeaseStore holds the supervision leases of agent runs. Claim and Renew are bound to the tenant of
// ctx (RLS); a run the tenant cannot see is ErrNotFound.
type LeaseStore interface {
	// Claim takes the lease of a live (running or taint_lost) run that is not attached, for supervisor
	// until ttl from now, when no supervisor holds it or its lease expired, and returns the new epoch. An
	// ended or attached run, or one under a live lease, is ErrPrecondition.
	Claim(ctx context.Context, id types.AgentRunID, supervisor string, ttl time.Duration) (int64, error)
	// Renew extends the lease supervisor holds at epoch until ttl from now and returns the live
	// (running or taint_lost) run. An ended run is returned with its stored state and nothing renewed;
	// a run still live (running or taint_lost) under another supervisor or epoch is ErrLeaseLost.
	Renew(ctx context.Context, id types.AgentRunID, supervisor string, epoch int64, ttl time.Duration) (AgentRun, error)
	// Expired lists at most limit live (running or taint_lost) runs of every tenant, none attached,
	// whose lease expired, the oldest expiry first.
	Expired(ctx context.Context, limit int) ([]ExpiredRun, error)
}

// runLease is the lease this Manager holds on one run it supervises.
type runLease struct {
	epoch   int64
	renewed time.Time // when the last successful claim or renewal began
	gone    bool      // lost or fenced: the run is no longer this supervisor's
}

// WithLease makes the Manager claim and renew a supervision lease in store for every run it drives,
// as supervisor (a UUIDv7 unique to this process), each lease lasting ttl, and lets ReclaimOnce end
// runs whose lease expired. The end watch (WithEndWatch) renews the leases, so its interval must be
// well under ttl (control-api: 5 s against 30 s), and the fence margin must stay positive (ttl >
// interval + 2 × endWatchReadTimeout; below it a single failed renewal fences, the safe direction).
// observe, when set, receives one LeaseResults value per claim, lost lease and fence.
func WithLease(store LeaseStore, supervisor string, ttl time.Duration, observe func(result string)) Option {
	return func(m *Manager) {
		m.leases, m.supervisor, m.leaseTTL, m.observeLease = store, supervisor, ttl, observe
	}
}

// claim takes the run's lease before its adapter starts it; without a lease store it does nothing.
// A refused claim is ErrPrecondition (the run ended, or another supervisor holds it), a failed one
// ErrUnavailable. Neither writes the run's state: a run whose claim failed keeps its adoption
// deadline and is reclaimed once it passes.
func (m *Manager) claim(ctx context.Context, run AgentRun) error {
	if m.leases == nil {
		return nil
	}
	started := time.Now()
	cctx, cancel := context.WithTimeout(ctx, endWatchReadTimeout)
	epoch, err := m.leases.Claim(cctx, run.ID, m.supervisor, m.leaseTTL)
	cancel()
	switch {
	case err == nil:
	case errors.Is(err, ErrPrecondition), errors.Is(err, ErrNotFound):
		m.observeLeaseResult(LeaseRefused)
		return ErrPrecondition
	default:
		m.observeLeaseResult(LeaseFailed)
		return ErrUnavailable
	}
	m.leaseMu.Lock()
	if m.held == nil {
		m.held = map[types.AgentRunID]*runLease{}
	}
	m.held[run.ID] = &runLease{epoch: epoch, renewed: started}
	m.leaseMu.Unlock()
	m.observeLeaseResult(LeaseClaimed)
	return nil
}

// watchRead is the end watch's read of a supervised run (endwatch.go). Without a lease it is the
// stored run. With one it renews the lease: the running run, or the ended run as stored. A renewal
// that finds another epoch, or a failed renewal when the lease would expire before the next tick,
// is errLeaseGone, and stays so for the run.
func (m *Manager) watchRead(ctx context.Context, run AgentRun) (AgentRun, error) {
	m.leaseMu.Lock()
	lease, ok := m.held[run.ID]
	var held runLease
	if ok {
		held = *lease
	}
	m.leaseMu.Unlock()
	if m.leases == nil || !ok {
		return m.store.Get(ctx, run.ID)
	}
	if held.gone {
		return run, errLeaseGone
	}
	started := time.Now()
	current, err := m.leases.Renew(ctx, run.ID, m.supervisor, held.epoch, m.leaseTTL)
	switch {
	case err == nil:
		if Live(current.State) {
			m.setLease(run.ID, func(l *runLease) { l.renewed = started })
		}
		return current, nil
	case errors.Is(err, ErrLeaseLost):
		m.setLease(run.ID, func(l *runLease) { l.gone = true })
		m.observeLeaseResult(LeaseLost)
		return run, errLeaseGone
	case errors.Is(err, ErrNotFound):
		return run, ErrNotFound
	}
	if time.Since(held.renewed) >= m.fenceAfter() {
		m.setLease(run.ID, func(l *runLease) { l.gone = true })
		m.observeLeaseResult(LeaseFenced)
		return run, errLeaseGone
	}
	return AgentRun{}, err
}

// fenceAfter is how long after the last successful claim or renewal began a failed renewal fences:
// the lease must not run out before the next tick's renewal and the stop, each bounded by
// endWatchReadTimeout, have finished (control-api: 30 s − 5 s − 2 × 2 s = 21 s).
func (m *Manager) fenceAfter() time.Duration {
	return m.leaseTTL - m.endWatch - 2*endWatchReadTimeout
}

// setLease changes the lease this Manager holds on run id, if any.
func (m *Manager) setLease(id types.AgentRunID, change func(*runLease)) {
	m.leaseMu.Lock()
	defer m.leaseMu.Unlock()
	if l, ok := m.held[id]; ok {
		change(l)
	}
}

// dropLease forgets the lease of run id (its supervision ended). The row keeps it until it expires;
// an ended run is never reclaimed.
func (m *Manager) dropLease(id types.AgentRunID) {
	m.leaseMu.Lock()
	delete(m.held, id)
	m.leaseMu.Unlock()
}

// supervises reports whether this Manager may drive run id's adapter run: always without a lease
// store; with one, only while it holds the run's lease.
func (m *Manager) supervises(id types.AgentRunID) bool {
	if m.leases == nil {
		return true
	}
	m.leaseMu.Lock()
	defer m.leaseMu.Unlock()
	l, ok := m.held[id]
	return ok && !l.gone
}

func (m *Manager) observeLeaseResult(result string) {
	if m.observeLease != nil {
		m.observeLease(result)
	}
}
