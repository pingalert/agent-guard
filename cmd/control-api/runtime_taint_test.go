package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// restoringRunStore is a fakeRunStore that can also restore (taint.RunRestorer): it records Stage, Arm and
// Renew in order, with settable Stage, Arm and Renew errors (a set Renew error is answered instead of
// recording the renewal).
type restoringRunStore struct {
	*fakeRunStore
	rmu      sync.Mutex
	calls    []string
	stageErr error
	armErr   error
	renewErr error
}

func newRestoringRunStore() *restoringRunStore {
	return &restoringRunStore{fakeRunStore: &fakeRunStore{}}
}

func (r *restoringRunStore) Stage(_ context.Context, _ string, _ taint.Run, _ taint.Taint) error {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	r.calls = append(r.calls, "stage")
	return r.stageErr
}

func (r *restoringRunStore) Arm(context.Context, string, taint.Run) error {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	r.calls = append(r.calls, "arm")
	return r.armErr
}

func (r *restoringRunStore) Renew(ctx context.Context, tenant string, run taint.Run) error {
	r.rmu.Lock()
	r.calls = append(r.calls, "renew")
	err := r.renewErr
	r.rmu.Unlock()
	if err != nil {
		return err
	}
	return r.fakeRunStore.Renew(ctx, tenant, run)
}

func (r *restoringRunStore) set(change func(*restoringRunStore)) {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	change(r)
}

func (r *restoringRunStore) count(call string) int {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	n := 0
	for _, c := range r.calls {
		if c == call {
			n++
		}
	}
	return n
}

var _ taint.RunRestorer = (*restoringRunStore)(nil)

// bindWatch binds a fresh run through the binder over rt and returns its TaintWatch; the binding is
// released when the test ends.
func bindWatch(t *testing.T, rt *invoke.RunTaint) (runtime.RunBinding, runtime.TaintWatch) {
	t.Helper()
	d := &deps{runTaint: rt}
	run := agentRun()
	run.StartedAt = time.Now()
	binding, err := d.runTaintBinder()(hookContext(t), runtime.AgentRun{ID: run.ID, TenantID: run.TenantID,
		AgentVersionID: run.AgentVersionID, Purpose: run.Purpose, Environment: run.Environment, State: run.State, StartedAt: run.StartedAt})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(binding.Release)
	watch, ok := binding.(runtime.TaintWatch)
	if !ok {
		t.Fatalf("the run-taint binding %T is not a runtime.TaintWatch", binding)
	}
	return binding, watch
}

// lostWithin reads one cause from watch within d ("" when none arrives).
func lostWithin(watch runtime.TaintWatch, d time.Duration) string {
	select {
	case cause := <-watch.Lost():
		return cause
	case <-time.After(d):
		return ""
	}
}

// TestLeaseBindingReportsLossAndRevives (F8, F9, F15): the run-taint binding reports a lost key and a key
// another tenant owns as their causes, revives by arming once and restarting the renewals, reports nothing
// once released, and maps a failed revive: a definite answer is runtime.ErrPrecondition, any other
// runtime.ErrUnavailable.
func TestLeaseBindingReportsLossAndRevives(t *testing.T) {
	ctx := context.Background()
	store := newRestoringRunStore()
	rt, err := invoke.NewRunTaint(store, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	binding, watch := bindWatch(t, rt)

	store.set(func(r *restoringRunStore) { r.renewErr = taint.ErrRunTenantMismatch })
	if cause := lostWithin(watch, 5*time.Second); cause != runtime.TaintCauseTenantMismatch {
		t.Fatalf("loss cause %q, want %q", cause, runtime.TaintCauseTenantMismatch)
	}
	store.set(func(r *restoringRunStore) { r.renewErr = nil })
	renewed := store.count("renew")
	if err = watch.Revive(ctx); err != nil {
		t.Fatal(err)
	}
	if n := store.count("arm"); n != 1 {
		t.Fatalf("Revive armed %d times, want 1", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for store.count("renew") < renewed+2 {
		if time.Now().After(deadline) {
			t.Fatalf("renewals did not resume after Revive: %d, was %d", store.count("renew"), renewed)
		}
		time.Sleep(10 * time.Millisecond)
	}

	store.set(func(r *restoringRunStore) { r.renewErr = taint.ErrRunTaintLost })
	if cause := lostWithin(watch, 5*time.Second); cause != runtime.TaintCauseLost {
		t.Fatalf("loss cause %q, want %q", cause, runtime.TaintCauseLost)
	}

	// A released binding reports nothing, even with its renewals failing.
	store.set(func(r *restoringRunStore) { r.renewErr = nil })
	if err = watch.Revive(ctx); err != nil {
		t.Fatal(err)
	}
	store.set(func(r *restoringRunStore) { r.renewErr = taint.ErrRunStoreUnavailable })
	binding.Release()
	if cause := lostWithin(watch, 400*time.Millisecond); cause != "" {
		t.Fatalf("a released binding reported %q", cause)
	}

	// A revive whose arm fails restarts no renewals.
	failing := newRestoringRunStore()
	rf, err := invoke.NewRunTaint(failing, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	_, fw := bindWatch(t, rf)
	failing.set(func(r *restoringRunStore) { r.renewErr = taint.ErrRunTaintLost })
	if cause := lostWithin(fw, 5*time.Second); cause != runtime.TaintCauseLost {
		t.Fatalf("loss cause %q", cause)
	}
	failing.set(func(r *restoringRunStore) { r.renewErr, r.armErr = nil, taint.ErrRunTaintLost })
	before := failing.count("renew")
	if err = fw.Revive(ctx); err == nil {
		t.Fatal("Revive with a failing arm succeeded")
	}
	time.Sleep(300 * time.Millisecond)
	if after := failing.count("renew"); after != before {
		t.Fatalf("renewals after a failed revive: %d -> %d", before, after)
	}

	// The mapping of a failed revive.
	for _, c := range []struct {
		armErr     error
		definite   bool
		restorable bool
	}{
		{taint.ErrRunTaintLost, true, true},
		{taint.ErrRunTenantMismatch, true, true},
		{taint.ErrInvalidTaint, true, true},
		{nil, true, false}, // no restorer: invoke.ErrRunTaintUnavailable
		{taint.ErrRunStoreUnavailable, false, true},
		{context.DeadlineExceeded, false, true},
	} {
		var store taint.RunStore = &fakeRunStore{}
		if c.restorable {
			rs := newRestoringRunStore()
			rs.armErr = c.armErr
			store = rs
		}
		r, err := invoke.NewRunTaint(store, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, w := bindWatch(t, r)
		err = w.Revive(ctx)
		if c.definite && !errors.Is(err, runtime.ErrPrecondition) {
			t.Fatalf("revive with arm error %v (restorer %v) = %v, want runtime.ErrPrecondition", c.armErr, c.restorable, err)
		}
		if !c.definite && (!errors.Is(err, runtime.ErrUnavailable) || errors.Is(err, runtime.ErrPrecondition)) {
			t.Fatalf("revive with arm error %v = %v, want runtime.ErrUnavailable only", c.armErr, err)
		}
	}
}

// TestCountingRunStoreRestoreFailsClosed (F22): the counting store passes Stage and Arm through to the
// wrapped store's restorer and fails closed without one.
func TestCountingRunStoreRestoreFailsClosed(t *testing.T) {
	ctx := context.Background()
	run := taint.Run{ID: string(agentRun().ID), LeaseUntil: time.Now().Add(time.Hour)}
	restored := taint.Taint{Classes: []taint.Classification{taint.Internal}}
	plain := countingRunStore{next: &fakeRunStore{}, starts: newRunTaintStarts()}
	if err := plain.Stage(ctx, tenantA, run, restored); !errors.Is(err, taint.ErrRunStoreUnavailable) {
		t.Fatalf("Stage without a restorer = %v", err)
	}
	if err := plain.Arm(ctx, tenantA, run); !errors.Is(err, taint.ErrRunStoreUnavailable) {
		t.Fatalf("Arm without a restorer = %v", err)
	}
	inner := newRestoringRunStore()
	counting := countingRunStore{next: inner, starts: newRunTaintStarts()}
	if err := counting.Stage(ctx, tenantA, run, restored); err != nil {
		t.Fatal(err)
	}
	if err := counting.Arm(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	inner.set(func(r *restoringRunStore) { r.stageErr, r.armErr = taint.ErrRunTenantMismatch, taint.ErrRunTaintLost })
	if err := counting.Stage(ctx, tenantA, run, restored); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("Stage passed through = %v", err)
	}
	if err := counting.Arm(ctx, tenantA, run); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("Arm passed through = %v", err)
	}
	if inner.count("stage") != 2 || inner.count("arm") != 2 {
		t.Fatalf("calls %v", inner.calls)
	}
}

// TestRuntimeTaintMetricSeries (F36): after the completion composition the registry gathers
// control_api_runtime_taint_total with exactly its five results, all 0.
func TestRuntimeTaintMetricSeries(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: db, metrics: newCompositionMetrics()}
	b := &boot{}
	if err := d.composeCompletion(b); err != nil {
		t.Fatal(err)
	}
	b.close()
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, family := range families {
		if family.GetName() != "control_api_runtime_taint_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			for _, label := range m.GetLabel() {
				if label.GetName() == "result" {
					got = append(got, label.GetValue())
				}
			}
			if v := m.GetCounter().GetValue(); v != 0 {
				t.Fatalf("control_api_runtime_taint_total = %v, want 0", v)
			}
		}
	}
	want := []string{"marked", "marked_tenant_mismatch", "mark_failed", "revived", "revive_failed"}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("control_api_runtime_taint_total series %v, want %v", got, want)
	}
}
