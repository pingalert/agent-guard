package runtime

// Lost run taint (governance 0042). A run the Manager drives under a TaintWatch binding (the
// run-taint lease of cmd/control-api) is marked taint_lost when the binding reports its taint key lost: its
// earlier taint is unknown, every gateway already denies its calls (run_taint_lost), and the state now says
// so. The mark is the fixed taint-watch principal's, in the run's tenant, with an idempotency key of its own
// per loss; a mark that fails is retried at every end-watch tick. The mark's audit row and CloudEvent carry
// no cause: only the taint observer tells a key another tenant owns (marked_tenant_mismatch) from a
// lost one. The run stays supervised: its adapter run is not stopped and its lease is renewed (Live). Once a
// person resumed it (the agent registry's taint-resume route moves it back to running and stages the
// restored taint), the next end-watch read finds it running and revives the binding: TaintWatch.Revive arms
// the staged key and restarts the renewals. A definite revive failure (ErrPrecondition) is a new loss; any
// other is retried at the next tick, the run staying running. Only this supervisor marks and arms, so the two
// never race. A taint_lost run still ends when its adapter ends it, when a person ends it, or when its
// supervisor is gone (reclaim). All of it runs from the end watch: without WithEndWatch no loss is read.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Taint results reported to the taint observer (control_api_runtime_taint_total{result}).
// TaintMarkedForeign replaces TaintMarked when another tenant owns the run's key: it is operator-only and the
// only place the two causes are told apart.
const (
	TaintMarked        = "marked"
	TaintMarkedForeign = "marked_tenant_mismatch"
	TaintMarkFailed    = "mark_failed"
	TaintRevived       = "revived"
	TaintReviveFailed  = "revive_failed"
)

// TaintResults is the closed taint observer result set.
var TaintResults = []string{TaintMarked, TaintMarkedForeign, TaintMarkFailed, TaintRevived, TaintReviveFailed}

// The causes of a taint_lost mark (TaintWatch.Lost): the key was missing or not started, or another tenant
// owns it. They select the observer result only; the run store never records them.
const (
	TaintCauseLost           = "lost"
	TaintCauseTenantMismatch = "tenant_mismatch"
)

const (
	// taintWatchPrincipal is the fixed principal of a taint_lost mark's audit row and CloudEvent (beside
	// hitl's ...4171, sod's ...4172 and ...4173, the cascade's ...4174, reclaim's ...4175 and the audit
	// archive's ...4176).
	taintWatchPrincipal = "00000000-0000-7000-8000-000000004178"
	taintWatchRole      = "system"
)

// WithTaintObserver receives one TaintResults value per mark, failed mark, revive and failed revive.
func WithTaintObserver(observe func(result string)) Option {
	return func(m *Manager) { m.observeTaint = observe }
}

// lostTaint is a run whose binding was lost: its mark's cause and key, and whether the mark committed.
type lostTaint struct {
	cause, key string
	marked     bool
}

// lostSignal is the Lost channel of run id's binding; nil when it has none, it is no TaintWatch, or the end
// watch is off (mark retries and revives run from its ticks).
func (m *Manager) lostSignal(id types.AgentRunID) <-chan string {
	if m.endWatch == 0 {
		return nil // no end watch: a mark could never be retried nor the run revived
	}
	m.bindMu.Lock()
	defer m.bindMu.Unlock()
	if w, ok := m.bindings[id].(TaintWatch); ok {
		return w.Lost()
	}
	return nil
}

// taintLost records a loss of run's binding and marks the run.
func (m *Manager) taintLost(ctx context.Context, run AgentRun, cause string) {
	if cause != TaintCauseTenantMismatch {
		cause = TaintCauseLost
	}
	m.bindMu.Lock()
	if m.lost == nil {
		m.lost = map[types.AgentRunID]*lostTaint{}
	}
	m.lost[run.ID] = &lostTaint{cause: cause} // a new loss: a new mark key
	m.bindMu.Unlock()
	m.markTaintLost(ctx, run)
}

// markTaintLost marks run taint_lost as the taint-watch principal, unless its mark already committed. The
// write has the end-watch read timeout, so a hung run store never stalls the supervise loop. Only a mark that
// leaves the run taint_lost is counted.
func (m *Manager) markTaintLost(ctx context.Context, run AgentRun) {
	m.bindMu.Lock()
	lt, ok := m.lost[run.ID]
	if ok && lt.key == "" {
		if incident, err := types.NewUUIDv7(); err == nil {
			lt.key = "runtime/taint_lost/" + string(run.ID) + "/" + incident
		}
	}
	var pending lostTaint
	if ok {
		pending = *lt
	}
	m.bindMu.Unlock()
	if !ok || pending.marked {
		return
	}
	sctx, err := taintWatchContext(ctx, run.TenantID)
	if err == nil && pending.key == "" {
		err = ErrUnavailable // no key yet: the next tick makes one
	}
	var stored AgentRun
	if err == nil {
		mctx, cancel := context.WithTimeout(sctx, endWatchReadTimeout)
		stored, _, err = m.store.TaintLost(mctx, run.ID, pending.key)
		cancel()
	}
	if err != nil {
		m.observeTaintResult(TaintMarkFailed)
		return // the next end-watch tick tries again
	}
	switch {
	case stored.State == RunTaintLost:
		m.setLost(run.ID, func(l *lostTaint) { l.marked = true })
		if pending.cause == TaintCauseTenantMismatch {
			m.observeTaintResult(TaintMarkedForeign) // operator-only: the audit data shows a plain loss
		} else {
			m.observeTaintResult(TaintMarked)
		}
	case stored.State == RunRunning:
		// A replay of this loss's mark, committed earlier, and a resume since: not counted again, and the
		// next end-watch tick revives the binding.
		m.setLost(run.ID, func(l *lostTaint) { l.marked = true })
	default:
		m.bindMu.Lock()
		delete(m.lost, run.ID) // the run ended meanwhile: nothing was marked, nothing is counted
		m.bindMu.Unlock()
	}
}

// watchTaint runs at every end-watch read that finds run live, state being its stored state. It retries a
// mark that has not committed and, once a committed mark is followed by a resume (the run is running again),
// revives the binding. A definite revive failure is a new loss; any other leaves the loss marked and pending,
// so the next tick revives again. Without a loss it does nothing.
func (m *Manager) watchTaint(ctx context.Context, run AgentRun, state string) {
	m.bindMu.Lock()
	lt, lost := m.lost[run.ID]
	var pending lostTaint
	if lost {
		pending = *lt
	}
	watch, _ := m.bindings[run.ID].(TaintWatch)
	m.bindMu.Unlock()
	switch {
	case !lost:
	case !pending.marked:
		m.markTaintLost(ctx, run)
	case state == RunRunning && watch != nil:
		rctx, cancel := context.WithTimeout(ctx, endWatchReadTimeout)
		revived := watch.Revive(rctx)
		cancel()
		if revived != nil {
			m.observeTaintResult(TaintReviveFailed)
			if errors.Is(revived, ErrPrecondition) {
				m.taintLost(ctx, run, TaintCauseLost) // the restored key could not be armed: lost again
			}
			return // a transient failure: the run stays running and the next tick revives again
		}
		m.bindMu.Lock()
		delete(m.lost, run.ID)
		m.bindMu.Unlock()
		m.observeTaintResult(TaintRevived)
	}
}

// setLost changes the loss recorded for run id, if any.
func (m *Manager) setLost(id types.AgentRunID, change func(*lostTaint)) {
	m.bindMu.Lock()
	defer m.bindMu.Unlock()
	if l, ok := m.lost[id]; ok {
		change(l)
	}
}

func (m *Manager) observeTaintResult(result string) {
	if m.observeTaint != nil {
		m.observeTaint(result)
	}
}

// taintWatchContext binds ctx to the run's tenant and the taint-watch principal, with fresh request, trace
// and span ids.
func taintWatchContext(ctx context.Context, tenant types.TenantID) (context.Context, error) {
	tctx, err := tenancy.WithTenant(ctx, string(tenant))
	if err != nil {
		return nil, ErrInvalid
	}
	request, err := types.NewUUIDv7()
	if err != nil {
		return nil, ErrUnavailable
	}
	var raw [24]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return nil, ErrUnavailable
	}
	actx := WithActor(tctx, Actor{PrincipalID: taintWatchPrincipal, Role: taintWatchRole, RequestID: request,
		TraceID: hex.EncodeToString(raw[:16]), SpanID: hex.EncodeToString(raw[16:])})
	if _, ok := actorFrom(actx); !ok {
		return nil, ErrUnavailable // an all-zero trace or span id
	}
	return actx, nil
}
