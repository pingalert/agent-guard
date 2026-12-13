package sod

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

const (
	tenantA = "01999999-0000-7000-8000-000000000001"
	tenantB = "01999999-0000-7000-8000-000000000002"
	change  = "01999999-0000-7000-8000-00000000c001"
	other   = "01999999-0000-7000-8000-00000000c002"
)

type fakeActivities struct {
	mu                      sync.Mutex
	state                   string
	expireReturns           string
	executeOutcome          string
	executeErr              error
	stateCalls, expireCalls int
	executeCalls            int
	scopes                  []string
}

func (f *fakeActivities) record(tenantID, changeID string) {
	f.scopes = append(f.scopes, tenantID+"/"+changeID)
}

func (f *fakeActivities) ChangeState(_ context.Context, tenantID, changeID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateCalls++
	f.record(tenantID, changeID)
	return f.state, nil
}

func (f *fakeActivities) ExpireChange(_ context.Context, tenantID, changeID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireCalls++
	f.record(tenantID, changeID)
	if f.expireReturns != "" {
		return f.expireReturns, nil
	}
	if f.state == StatePending {
		f.state = StateExpired
	}
	return f.state, nil
}

func (f *fakeActivities) ExecuteChange(_ context.Context, tenantID, changeID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.executeCalls++
	f.record(tenantID, changeID)
	if f.executeErr != nil {
		return "", f.executeErr
	}
	if f.executeOutcome != "" {
		return f.executeOutcome, nil
	}
	return ExecExecuted, nil
}

func (f *fakeActivities) set(state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = state
}

type rig struct {
	env    *testsuite.TestWorkflowEnvironment
	acts   *fakeActivities
	timers []time.Duration
}

func newRig(t *testing.T, attrs sdktemporal.SearchAttributes) *rig {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	r := &rig{env: suite.NewTestWorkflowEnvironment(), acts: &fakeActivities{state: StatePending}}
	plugin, err := NewPlugin(r.acts)
	if err != nil {
		t.Fatal(err)
	}
	defs := plugin.Workflows()
	if len(defs) != 1 || defs[0].Name != WorkflowName || defs[0].Pack != Pack {
		t.Fatalf("plugin workflows %+v", defs)
	}
	r.env.RegisterWorkflowWithOptions(defs[0].Func, workflow.RegisterOptions{Name: defs[0].Name})
	if err = r.env.SetTypedSearchAttributesOnStart(attrs); err != nil {
		t.Fatal(err)
	}
	r.env.SetOnTimerScheduledListener(func(_ string, d time.Duration) { r.timers = append(r.timers, d) })
	return r
}

func tenantAttr(tenant string) sdktemporal.SearchAttributes {
	return sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(tenant))
}

func input() Input {
	return Input{TenantID: tenantA, ChangeID: change, TimeoutSeconds: int64((72 * time.Hour) / time.Second)}
}

func (r *rig) signal(after time.Duration, d Decided, state string) {
	r.env.RegisterDelayedCallback(func() {
		if state != "" {
			r.acts.set(state)
		}
		r.env.SignalWorkflow(SignalChangeDecided, d)
	}, after)
}

func (r *rig) result(t *testing.T) Result {
	t.Helper()
	if !r.env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := r.env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var got Result
	if err := r.env.GetWorkflowResult(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestMakerCheckerWorkflowSignalWithoutSleep (plan command 3): the workflow waits for the
// change_decided signal on a selector with exactly one timer (the decision deadline) and
// never polls: no activity runs before the signal; after it the canonical state is read once
// and the approved change is executed exactly once.
func TestMakerCheckerWorkflowSignalWithoutSleep(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.signal(5*time.Hour, Decided{ChangeID: change, Decision: DecisionApprove}, StateApproved)
	r.env.ExecuteWorkflow(WorkflowName, input())
	got := r.result(t)
	if got != (Result{TenantID: tenantA, ChangeID: change, Outcome: OutcomeExecuted}) {
		t.Fatalf("result %+v", got)
	}
	if len(r.timers) != 1 || r.timers[0] != 72*time.Hour {
		t.Fatalf("timers %v, want exactly the 72h decision deadline (no polling sleeps)", r.timers)
	}
	if r.acts.stateCalls != 1 || r.acts.expireCalls != 0 || r.acts.executeCalls != 1 {
		t.Fatalf("activities state=%d expire=%d execute=%d", r.acts.stateCalls, r.acts.expireCalls, r.acts.executeCalls)
	}
	for _, scope := range r.acts.scopes {
		if scope != tenantA+"/"+change {
			t.Fatalf("activity ran for %s", scope)
		}
	}
}

// TestMakerCheckerWorkflowTimeoutExpires: without a decision the deadline expires the
// change; it is never implicitly approved or executed.
func TestMakerCheckerWorkflowTimeoutExpires(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.env.ExecuteWorkflow(WorkflowName, input())
	if got := r.result(t); got.Outcome != OutcomeExpired {
		t.Fatalf("outcome %q", got.Outcome)
	}
	if r.acts.expireCalls != 1 || r.acts.executeCalls != 0 {
		t.Fatalf("expire=%d execute=%d", r.acts.expireCalls, r.acts.executeCalls)
	}
}

// TestMakerCheckerWorkflowSignalIsOnlyAWakeUp: a signal for another change, or one claiming
// approve while the canonical state is pending, never executes; a rejection never executes;
// an approval whose signal was lost is executed when the deadline reconciles.
func TestMakerCheckerWorkflowSignalIsOnlyAWakeUp(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.signal(time.Minute, Decided{ChangeID: other, Decision: DecisionApprove}, "")
	r.signal(2*time.Minute, Decided{ChangeID: change, Decision: DecisionApprove}, "")
	r.signal(3*time.Minute, Decided{ChangeID: change, Decision: DecisionReject}, StateRejected)
	r.env.ExecuteWorkflow(WorkflowName, input())
	if got := r.result(t); got.Outcome != OutcomeRejected || r.acts.executeCalls != 0 || r.acts.stateCalls != 2 {
		t.Fatalf("result %+v execute=%d state=%d", got, r.acts.executeCalls, r.acts.stateCalls)
	}
	lost := newRig(t, tenantAttr(tenantA))
	lost.acts.expireReturns = StateApproved
	lost.acts.executeOutcome = ExecRecorded
	lost.env.ExecuteWorkflow(WorkflowName, input())
	if got := lost.result(t); got.Outcome != OutcomeRecorded || lost.acts.executeCalls != 1 {
		t.Fatalf("lost signal: %+v execute=%d", got, lost.acts.executeCalls)
	}
	failed := newRig(t, tenantAttr(tenantA))
	failed.acts.executeErr = errors.New("target unavailable")
	failed.signal(time.Minute, Decided{ChangeID: change, Decision: DecisionApprove}, StateApproved)
	failed.env.ExecuteWorkflow(WorkflowName, input())
	if got := failed.result(t); got.Outcome != OutcomeExecuteFailed || failed.acts.executeCalls != 1 {
		t.Fatalf("execute failure: %+v calls=%d (never retried)", got, failed.acts.executeCalls)
	}
}

// TestMakerCheckerWorkflowTenantBound: a tenant search attribute other than the input's, or
// an invalid input, fails non-retryably before any activity.
func TestMakerCheckerWorkflowTenantBound(t *testing.T) {
	r := newRig(t, tenantAttr(tenantB))
	r.env.ExecuteWorkflow(WorkflowName, input())
	if err := r.env.GetWorkflowError(); err == nil || !strings.Contains(err.Error(), "tenant") {
		t.Fatalf("tenant mismatch: %v", err)
	}
	bad := newRig(t, tenantAttr(tenantA))
	bad.env.ExecuteWorkflow(WorkflowName, Input{TenantID: tenantA, ChangeID: "not-a-uuid", TimeoutSeconds: 60})
	if err := bad.env.GetWorkflowError(); err == nil {
		t.Fatal("invalid input accepted")
	}
	if r.acts.stateCalls+r.acts.expireCalls+r.acts.executeCalls+bad.acts.stateCalls+bad.acts.executeCalls != 0 {
		t.Fatal("an activity ran for a rejected input")
	}
}

type recordingSignaler struct{ id, name string }

func (s *recordingSignaler) SignalWorkflow(_ context.Context, workflowID, _ string, signalName string, _ interface{}) error {
	s.id, s.name = workflowID, signalName
	return nil
}

// TestClientValidation: invalid starts and signals never reach Temporal; a signal is bound to
// the authenticated tenant.
func TestClientValidation(t *testing.T) {
	c := Client{Signaler: &recordingSignaler{}}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	for _, timeout := range []time.Duration{0, time.Second / 2, 8 * 24 * time.Hour} {
		if err := c.StartChange(ctx, tenantA, change, timeout); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("timeout %v: %v", timeout, err)
		}
	}
	if err := c.SignalChange(ctx, tenantB, change, DecisionApprove); !errors.Is(err, exectemporal.ErrTenantMismatch) {
		t.Fatalf("cross-tenant signal: %v", err)
	}
	if err := c.SignalChange(ctx, tenantA, change, "gold"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown decision: %v", err)
	}
	if err := c.SignalChange(context.Background(), tenantA, change, DecisionApprove); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("no tenant: %v", err)
	}
	sig := c.Signaler.(*recordingSignaler)
	if err := c.SignalChange(ctx, tenantA, change, DecisionApprove); err != nil || sig.id != tenantA+"/sod-change-"+change || sig.name != SignalChangeDecided {
		t.Fatalf("signal %v %+v", err, sig)
	}
	if _, err := NewPlugin(nil); !errors.Is(err, ErrNoActivities) {
		t.Fatalf("nil activities: %v", err)
	}
}
