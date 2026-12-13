package toolgw

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/prometheus/client_golang/prometheus"
)

// lockSamples reads toolgw_audit_lock_seconds: count and sum per "phase/write", failing when a
// series carries any label but phase and write.
func lockSamples(t *testing.T, reg *prometheus.Registry) (counts map[string]uint64, sums map[string]float64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts, sums = map[string]uint64{}, map[string]float64{}
	for _, f := range families {
		if f.GetName() != "toolgw_audit_lock_seconds" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if len(labels) != 2 || labels["phase"] == "" || labels["write"] == "" {
				t.Fatalf("audit lock labels = %v, want only phase and write", m.GetLabel())
			}
			key := labels["phase"] + "/" + labels["write"]
			counts[key], sums[key] = m.GetHistogram().GetSampleCount(), m.GetHistogram().GetSampleSum()
		}
	}
	return counts, sums
}

// refusals reads toolgw_audit_lock_refused_total for one write (counterValue, gateway_test.go).
func refusals(t *testing.T, reg *prometheus.Registry, write string) float64 {
	t.Helper()
	return counterValue(t, reg, "toolgw_audit_lock_refused_total", map[string]string{"write": write})
}

// completionFailures reads toolgw_completion_record_failed_total.
func completionFailures(t *testing.T, reg *prometheus.Registry) float64 {
	t.Helper()
	return counterValue(t, reg, "toolgw_completion_record_failed_total", nil)
}

func lockMetrics(t *testing.T) (*metrics, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	m, err := newMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	return m, reg
}

// TestAuditLockTimerObservesWaitAndHold: a granted lock observes one wait (request to grant) and
// one hold (grant to release), one clock step each.
func TestAuditLockTimerObservesWaitAndHold(t *testing.T) {
	m, reg := lockMetrics(t)
	timer := newAuditLockTimer(m, (&oneSecondClock{}).now, lockWriteInvoke)
	timer.Waiting()
	timer.Acquired(nil)
	timer.release()
	timer.release() // a second release observes nothing
	counts, sums := lockSamples(t, reg)
	want := map[string]uint64{"wait/invoke": 1, "hold/invoke": 1}
	if !reflect.DeepEqual(counts, want) || sums["wait/invoke"] != 1 || sums["hold/invoke"] != 1 {
		t.Fatalf("samples = %v sums %v, want %v of one second each", counts, sums, want)
	}
	if n := refusals(t, reg, lockWriteInvoke); n != 0 {
		t.Fatalf("a granted lock counted %v refusals", n)
	}
}

// TestAuditLockTimerRefusedWaitHasNoHold: a lock the database refused (timeout, deadlock) is a wait,
// never a hold, and is counted as a refusal.
func TestAuditLockTimerRefusedWaitHasNoHold(t *testing.T) {
	m, reg := lockMetrics(t)
	timer := newAuditLockTimer(m, (&oneSecondClock{}).now, lockWriteExecute)
	timer.Waiting()
	timer.Acquired(errors.New("pq: canceling statement due to lock timeout"))
	timer.release()
	counts, _ := lockSamples(t, reg)
	if want := map[string]uint64{"wait/execute": 1}; !reflect.DeepEqual(counts, want) {
		t.Fatalf("samples = %v, want %v", counts, want)
	}
	if n, other := refusals(t, reg, lockWriteExecute), refusals(t, reg, lockWriteInvoke); n != 1 || other != 0 {
		t.Fatalf("refusals execute=%v invoke=%v, want 1 and 0", n, other)
	}
}

// TestAuditLockTimerSecondAppendClosesHold: a second AppendTx in one write (a new transaction after
// the first ended) closes the first hold before its own wait, so each grant is one hold.
func TestAuditLockTimerSecondAppendClosesHold(t *testing.T) {
	m, reg := lockMetrics(t)
	timer := newAuditLockTimer(m, (&oneSecondClock{}).now, lockWriteInvoke)
	timer.Waiting()
	timer.Acquired(nil)
	timer.Waiting()
	timer.Acquired(nil)
	timer.release()
	counts, sums := lockSamples(t, reg)
	want := map[string]uint64{"wait/invoke": 2, "hold/invoke": 2}
	if !reflect.DeepEqual(counts, want) || sums["hold/invoke"] != 2 || sums["wait/invoke"] != 2 {
		t.Fatalf("samples = %v sums %v, want %v of one second each", counts, sums, want)
	}
}

// TestAuditLockTimerWithoutRegistryIsInert: with no registry there is no timer and nothing panics.
func TestAuditLockTimerWithoutRegistryIsInert(t *testing.T) {
	timer := newAuditLockTimer(nil, time.Now, lockWriteInvoke)
	if timer != nil {
		t.Fatal("a timer without metrics")
	}
	timer.Waiting()
	timer.Acquired(nil)
	timer.release()
	var m *metrics
	m.auditLock(lockPhaseWait, lockWriteInvoke, time.Second)
	m.auditLockRefusal(lockWriteInvoke)
	m.completionRecordFailed()
}

// TestAuditLockDropsUnknownLabels: the phase and write labels are closed sets.
func TestAuditLockDropsUnknownLabels(t *testing.T) {
	m, reg := lockMetrics(t)
	m.auditLock("queue", lockWriteInvoke, time.Second)
	m.auditLock(lockPhaseHold, "retry", time.Second)
	m.auditLock(lockPhaseHold, lockWriteInvoke, -time.Second)
	m.auditLockRefusal("retry")
	counts, sums := lockSamples(t, reg)
	if want := map[string]uint64{"hold/invoke": 1}; !reflect.DeepEqual(counts, want) || sums["hold/invoke"] != 0 {
		t.Fatalf("samples = %v sums %v, want only hold/invoke, clamped to 0", counts, sums)
	}
	if n := counterValue(t, reg, "toolgw_audit_lock_refused_total", map[string]string{"write": "retry"}); n != 0 {
		t.Fatalf("a refusal of an unknown write was counted: %v", n)
	}
}

// TestLockTimeoutSetting: a lock_timeout is never 0 (no bound); it defaults to 2 s for a write and
// to 10 s for the completion write.
func TestLockTimeoutSetting(t *testing.T) {
	for _, c := range []struct {
		d, fallback time.Duration
		want        string
	}{
		{0, auditLockTimeout, "2000ms"}, {-time.Second, auditLockTimeout, "2000ms"}, {0, completionLockTimeout, "10000ms"},
		{-time.Second, completionLockTimeout, "10000ms"}, {200 * time.Millisecond, auditLockTimeout, "200ms"},
		{200 * time.Millisecond, completionLockTimeout, "200ms"}, {500 * time.Microsecond, auditLockTimeout, "1ms"},
		{1500 * time.Microsecond, completionLockTimeout, "2ms"},
	} {
		if got := lockTimeoutSetting(c.d, c.fallback); got != c.want {
			t.Errorf("lockTimeoutSetting(%v, %v) = %q, want %q", c.d, c.fallback, got, c.want)
		}
	}
	if auditLockTimeout != 2*time.Second || completionLockTimeout != 10*time.Second {
		t.Fatalf("bounds = %v and %v, want 2s and 10s", auditLockTimeout, completionLockTimeout)
	}
}

// lockingRecorder stands in for PostgresRecorder's AppendTx: each write asks its context's
// observer for the lock and is granted it.
type lockingRecorder struct {
	*fakeRecorder
	observed []string
}

func (r *lockingRecorder) take(ctx context.Context, write string) {
	o := audit.LockObserverFrom(ctx)
	if o == nil {
		r.observed = append(r.observed, write+":none")
		return
	}
	r.observed = append(r.observed, write)
	o.Waiting()
	o.Acquired(nil)
}

func (r *lockingRecorder) Record(ctx context.Context, rec AuditRecord) error {
	r.take(ctx, lockWriteInvoke)
	return r.fakeRecorder.Record(ctx, rec)
}

func (r *lockingRecorder) RecordExecuted(ctx context.Context, rec AuditRecord) error {
	r.take(ctx, lockWriteExecute)
	return r.fakeRecorder.RecordExecuted(ctx, rec)
}

// TestGatewayWritesCarryTheAuditLockObserver: the pre-execute row (Record) and the completion row
// (RecordExecuted) of a live call each run with their own timer.
func TestGatewayWritesCarryTheAuditLockObserver(t *testing.T) {
	installTestHooks(t)
	listener := newSideEffectListener(t)
	if err := RegisterExecutor(&listenerExecutor{url: listener.server.URL}); err != nil {
		t.Fatal(err)
	}
	recorder := &lockingRecorder{fakeRecorder: &fakeRecorder{}}
	reg := prometheus.NewRegistry()
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)}, Capabilities: standardCaps(),
		Policy: platformPolicy(t), Recorder: recorder, PackEnabled: func(context.Context) bool { return true }, Registerer: reg,
		Logger: quietLogger(), Clock: (&oneSecondClock{}).now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := post(t, gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("live call = %d: %s", rec.Code, rec.Body.String())
	}
	if want := []string{lockWriteInvoke, lockWriteExecute}; !reflect.DeepEqual(recorder.observed, want) {
		t.Fatalf("writes = %v, want %v", recorder.observed, want)
	}
	counts, sums := lockSamples(t, reg)
	want := map[string]uint64{"wait/invoke": 1, "hold/invoke": 1, "wait/execute": 1, "hold/execute": 1}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("samples = %v, want %v", counts, want)
	}
	for key, sum := range sums {
		if sum != 1 {
			t.Errorf("%s sum = %v seconds, want 1 (one clock step)", key, sum)
		}
	}
}

// TestRecordLockOrder pins the lock order of PostgresRecorder.Record: the lock timeout is set when
// the transaction begins, the idempotency-key lock and the reservation read come before the audit
// row (whose AppendTx takes the tenant chain lock), and the decision row comes after it, under the
// same lock and commit. begin uses the 2 s bound; RecordExecuted alone uses the completion bound.
func TestRecordLockOrder(t *testing.T) {
	src, err := os.ReadFile("execute.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	begin := body[strings.Index(body, "func (p PostgresRecorder) begin("):strings.Index(body, "func (p PostgresRecorder) Record(")]
	if b, l := strings.Index(begin, "tenancy.BindTx(ctx, tx)"), strings.Index(begin, "set_config('lock_timeout'"); b < 0 || l < b {
		t.Fatalf("begin: BindTx at %d, lock_timeout at %d; want the lock timeout set after the tenant binding", b, l)
	}
	if !strings.Contains(begin, "p.beginWith(ctx, lockTimeoutSetting(p.LockTimeout, auditLockTimeout))") {
		t.Fatal("begin does not use the 2 s write bound")
	}
	executed := body[strings.Index(body, "func (p PostgresRecorder) RecordExecuted("):]
	executed = executed[:strings.Index(executed, "\n}\n")]
	if !strings.Contains(executed, "p.beginWith(ctx, lockTimeoutSetting(p.CompletionLockTimeout, completionLockTimeout))") || strings.Contains(executed, "p.begin(ctx)") {
		t.Fatal("RecordExecuted does not open its transaction with the completion bound")
	}
	record := body[strings.Index(body, "func (p PostgresRecorder) Record("):strings.Index(body, "func (p PostgresRecorder) auditVerdictRefused(")]
	order := []string{
		`scope.TenantID+":toolgw:"+rec.IdempotencyKey`,
		"tx.QueryRowContext(ctx, reservationQuery",
		"p.appendAuditEvent(ctx, tx, scope, rec, actionInvoke)",
		"appendDecision(ctx, tx, written, rec, p.Verdicts)",
		"tx.Commit()",
	}
	if n := strings.Count(record, "pg_advisory_xact_lock"); n != 1 {
		t.Fatalf("Record takes %d advisory locks itself, want 1 (the idempotency key; the chain lock is AppendTx's)", n)
	}
	last := -1
	for _, step := range order {
		at := strings.Index(record, step)
		if at < 0 || at < last || strings.Count(record, step) != 1 {
			t.Fatalf("Record: %q at %d (after %d, %d times); want the order %v, each once", step, at, last, strings.Count(record, step), order)
		}
		last = at
	}
}
