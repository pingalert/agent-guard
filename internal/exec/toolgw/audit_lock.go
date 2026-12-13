package toolgw

import (
	"context"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
)

// The audit lock. Every audit row takes its tenant's hash-chain lock (audit.AppendTx:
// pg_advisory_xact_lock over the tenant id), held until its transaction commits or rolls back, so
// one tenant's audited writes run one at a time across every replica. The gateway's decision row
// is written under that lock in the audit row's transaction (PostgresRecorder.Record).
//
// toolgw_audit_lock_seconds{phase,write} measures it for the gateway's two per-call writes:
//   - phase "wait": from the lock request to its answer (granted, or refused by the lock timeout,
//     a deadlock or cancellation);
//   - phase "hold": from the grant to the end of the write as the gateway sees it (Record or
//     RecordExecuted returned, so after its commit or rollback);
//   - write "invoke": the agp.tool.invoke audit row and its decision row (Record);
//   - write "execute": the completion audit row and its outbox event (RecordExecuted).
//
// toolgw_audit_lock_refused_total{write} counts the lock requests the database refused (lock
// timeout, deadlock, cancellation); a refusal at the idempotency-key lock is not in it (that write
// never asks for the chain lock). toolgw_completion_record_failed_total counts executed calls whose
// completion row and event were lost (gateway.go). No tenant, tool or capability is a label.
const (
	lockPhaseWait    = "wait"
	lockPhaseHold    = "hold"
	lockWriteInvoke  = "invoke"
	lockWriteExecute = "execute"
)

// auditLockBuckets run from 0.1 ms to 5 s: an uncontended wait is one round trip, a hold a few
// statements and a commit; no write before execution waits past auditLockTimeout (2 s); a
// completion wait between 5 s and completionLockTimeout (10 s) falls in +Inf.
var auditLockBuckets = []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

// auditLockTimeout bounds every lock wait of a gateway write before execution (PostgresRecorder.begin
// sets it as the transaction's lock_timeout): the tenant's audit chain lock, the idempotency-key
// lock, any row or relation lock. A wait past it fails its statement (SQLSTATE 55P03), the write
// rolls back and the call answers 503 with nothing written. The verdict-refused row and the retry and
// risk emitters have the same bound.
const auditLockTimeout = 2 * time.Second

// completionLockTimeout bounds the lock waits of the completion write (RecordExecuted). The side
// effect already happened, so it waits longer; past it the completion row and its agp.tool.invoked
// event are lost (logged and counted), and the call still returns its result.
const completionLockTimeout = 10 * time.Second

// lockTimeoutSetting is a lock_timeout value: d in whole milliseconds, rounded up so it is never 0
// (0 would disable the bound); zero or negative d is fallback.
func lockTimeoutSetting(d, fallback time.Duration) string {
	if d <= 0 {
		d = fallback
	}
	ms := (d + time.Millisecond - 1) / time.Millisecond
	return strconv.FormatInt(int64(ms), 10) + "ms"
}

// auditLockTimer is the audit.LockObserver of one gateway write. A write runs on one goroutine,
// so it needs no lock of its own. A nil timer (no registry) does nothing.
type auditLockTimer struct {
	m     *metrics
	now   func() time.Time
	write string
	since time.Time // the lock request while waiting, the grant while held
	held  bool
}

func newAuditLockTimer(m *metrics, now func() time.Time, write string) *auditLockTimer {
	if m == nil {
		return nil
	}
	return &auditLockTimer{m: m, now: now, write: write}
}

// Waiting starts a wait. A hold still open is closed first: a second AppendTx of the same write
// runs in a new transaction, after the first one ended (the verdict-refused row of Record).
func (t *auditLockTimer) Waiting() {
	if t == nil {
		return
	}
	at := t.now()
	t.closeHold(at)
	t.since = at
}

// Acquired ends the wait; the hold starts only when the lock was granted, and a refusal is counted.
// err is tested for nil only.
func (t *auditLockTimer) Acquired(err error) {
	if t == nil {
		return
	}
	at := t.now()
	t.m.auditLock(lockPhaseWait, t.write, at.Sub(t.since))
	if err != nil {
		t.m.auditLockRefusal(t.write)
	}
	t.since, t.held = at, err == nil
}

// release ends the write: its transaction has committed or rolled back.
func (t *auditLockTimer) release() {
	if t == nil || !t.held {
		return
	}
	t.closeHold(t.now())
}

func (t *auditLockTimer) closeHold(at time.Time) {
	if t.held {
		t.m.auditLock(lockPhaseHold, t.write, at.Sub(t.since))
		t.held = false
	}
}

// withAuditLock runs one recorder write with an audit-lock timer in its context.
func (g *Gateway) withAuditLock(ctx context.Context, write string, run func(context.Context) error) error {
	timer := newAuditLockTimer(g.metrics, g.now, write)
	if timer != nil {
		ctx = audit.WithLockObserver(ctx, timer)
	}
	err := run(ctx)
	timer.release()
	return err
}

// auditLock records one wait or hold. A phase or write outside the closed sets is dropped.
func (m *metrics) auditLock(phase, write string, elapsed time.Duration) {
	if m == nil || (phase != lockPhaseWait && phase != lockPhaseHold) || (write != lockWriteInvoke && write != lockWriteExecute) {
		return
	}
	m.auditLockSeconds.WithLabelValues(phase, write).Observe(max(elapsed, 0).Seconds())
}

// auditLockRefusal counts one refused chain-lock request. A write outside the closed set is dropped.
func (m *metrics) auditLockRefusal(write string) {
	if m == nil || (write != lockWriteInvoke && write != lockWriteExecute) {
		return
	}
	m.auditLockRefused.WithLabelValues(write).Inc()
}

// completionRecordFailed counts one executed call whose completion row and event were not written.
func (m *metrics) completionRecordFailed() {
	if m == nil {
		return
	}
	m.completionFailed.Inc()
}
