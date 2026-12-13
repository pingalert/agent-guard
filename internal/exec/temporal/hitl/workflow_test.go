package hitl

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"go.temporal.io/sdk/client"
	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

const (
	tenantA  = "01999999-0000-7000-8000-000000000001"
	tenantB  = "01999999-0000-7000-8000-000000000002"
	approval = "01999999-0000-7000-8000-00000000a001"
	other    = "01999999-0000-7000-8000-00000000a002"
)

// fakeActivities is the canonical state the workflow reads through its activities.
type fakeActivities struct {
	mu                      sync.Mutex
	state                   string
	expireReturns           string
	resumeOutcome           string
	stateErr, resumeErr     error
	stateCalls, expireCalls int
	resumeCalls             int
	tenants                 []string
}

func (f *fakeActivities) ApprovalState(_ context.Context, tenantID, approvalID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateCalls++
	f.tenants = append(f.tenants, tenantID+"/"+approvalID)
	return f.state, f.stateErr
}

func (f *fakeActivities) ExpireApproval(_ context.Context, tenantID, approvalID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireCalls++
	f.tenants = append(f.tenants, tenantID+"/"+approvalID)
	if f.expireReturns != "" {
		return f.expireReturns, nil
	}
	if f.state == StatePending {
		f.state = StateExpired
	}
	return f.state, nil
}

func (f *fakeActivities) ResumeApproval(_ context.Context, tenantID, approvalID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumeCalls++
	f.tenants = append(f.tenants, tenantID+"/"+approvalID)
	if f.resumeErr != nil {
		return "", f.resumeErr
	}
	if f.resumeOutcome != "" {
		return f.resumeOutcome, nil
	}
	return ResumeResumed, nil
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
	return Input{TenantID: tenantA, ApprovalID: approval, TimeoutSeconds: int64((24 * time.Hour) / time.Second)}
}

func (r *rig) signal(after time.Duration, sub Submission, state string) {
	r.env.RegisterDelayedCallback(func() {
		if state != "" {
			r.acts.set(state)
		}
		r.env.SignalWorkflow(SignalApprovalSubmitted, sub)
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

// TestHITLWorkflowSignalWithoutSleep (plan command 2): the workflow waits for the
// approval_submitted signal on a selector with exactly one timer (the expires_at
// deadline) and never polls: no activity runs before the signal, and after it the
// canonical state is read once, then the approved call is resumed exactly once.
func TestHITLWorkflowSignalWithoutSleep(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.signal(3*time.Hour, Submission{ApprovalID: approval, Decision: DecisionApprove}, StateApproved)
	r.env.ExecuteWorkflow(WorkflowName, input())
	got := r.result(t)
	if got != (Result{TenantID: tenantA, ApprovalID: approval, Outcome: OutcomeResumed}) {
		t.Fatalf("result %+v", got)
	}
	if len(r.timers) != 1 || r.timers[0] != 24*time.Hour {
		t.Fatalf("timers %v, want exactly the 24h expiry deadline (no polling sleeps)", r.timers)
	}
	if r.acts.stateCalls != 1 || r.acts.expireCalls != 0 || r.acts.resumeCalls != 1 {
		t.Fatalf("activities state=%d expire=%d resume=%d", r.acts.stateCalls, r.acts.expireCalls, r.acts.resumeCalls)
	}
	for _, scope := range r.acts.tenants {
		if scope != tenantA+"/"+approval {
			t.Fatalf("activity ran for %s", scope)
		}
	}
}

// TestHITLWorkflowTimeoutExpires: with no decision the deadline expires the request; it
// is never implicitly approved and nothing is resumed.
func TestHITLWorkflowTimeoutExpires(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.env.ExecuteWorkflow(WorkflowName, input())
	if got := r.result(t); got.Outcome != OutcomeExpired {
		t.Fatalf("outcome %q, want expired", got.Outcome)
	}
	if r.acts.expireCalls != 1 || r.acts.resumeCalls != 0 || r.acts.state != StateExpired {
		t.Fatalf("expire=%d resume=%d state=%s", r.acts.expireCalls, r.acts.resumeCalls, r.acts.state)
	}
}

// TestHITLWorkflowDecisionBeforeDeadlineWins: an approval committed before the deadline
// whose signal was lost is still resumed when the timer reconciles (Expire reports the
// canonical approved state); a denial is terminal and never resumes.
func TestHITLWorkflowDecisionBeforeDeadlineWins(t *testing.T) {
	approved := newRig(t, tenantAttr(tenantA))
	approved.acts.expireReturns = StateApproved
	approved.env.ExecuteWorkflow(WorkflowName, input())
	if got := approved.result(t); got.Outcome != OutcomeResumed || approved.acts.resumeCalls != 1 {
		t.Fatalf("lost-signal approval: %+v resume=%d", got, approved.acts.resumeCalls)
	}
	denied := newRig(t, tenantAttr(tenantA))
	denied.signal(time.Minute, Submission{ApprovalID: approval, Decision: DecisionDeny}, StateDenied)
	denied.env.ExecuteWorkflow(WorkflowName, input())
	if got := denied.result(t); got.Outcome != OutcomeDenied || denied.acts.resumeCalls != 0 {
		t.Fatalf("deny: %+v resume=%d", got, denied.acts.resumeCalls)
	}
}

// TestHITLWorkflowSignalIsOnlyAWakeUp: a signal for another approval is ignored, and a
// signal claiming approve while the canonical state is still pending keeps waiting; only
// the canonical approved state resumes.
func TestHITLWorkflowSignalIsOnlyAWakeUp(t *testing.T) {
	r := newRig(t, tenantAttr(tenantA))
	r.signal(time.Minute, Submission{ApprovalID: other, Decision: DecisionApprove}, "")
	r.signal(2*time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, "")
	r.signal(3*time.Minute, Submission{ApprovalID: approval, Decision: "gold"}, "")
	r.signal(4*time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, StateApproved)
	r.env.ExecuteWorkflow(WorkflowName, input())
	if got := r.result(t); got.Outcome != OutcomeResumed {
		t.Fatalf("outcome %q", got.Outcome)
	}
	if r.acts.stateCalls != 3 || r.acts.resumeCalls != 1 {
		t.Fatalf("state=%d resume=%d (foreign signal must not read state)", r.acts.stateCalls, r.acts.resumeCalls)
	}
}

// TestHITLWorkflowFailsClosed: a missing or foreign TenantID search attribute, malformed
// input, an unreadable state or an unknown state never resumes; a resume failure is
// reported once and not retried (the resume is not idempotent).
func TestHITLWorkflowFailsClosed(t *testing.T) {
	cases := map[string]struct {
		attrs sdktemporal.SearchAttributes
		in    Input
		want  string
	}{
		"missing tenant attribute": {sdktemporal.NewSearchAttributes(), input(), "TenantMismatch"},
		"foreign tenant attribute": {tenantAttr(tenantB), input(), "TenantMismatch"},
		"bad approval id":          {tenantAttr(tenantA), Input{TenantID: tenantA, ApprovalID: "x", TimeoutSeconds: 60}, "InvalidInput"},
		"timeout too short":        {tenantAttr(tenantA), Input{TenantID: tenantA, ApprovalID: approval, TimeoutSeconds: 0}, "InvalidInput"},
		"timeout too long":         {tenantAttr(tenantA), Input{TenantID: tenantA, ApprovalID: approval, TimeoutSeconds: MaxTimeoutSeconds + 1}, "InvalidInput"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, tc.attrs)
			r.env.ExecuteWorkflow(WorkflowName, tc.in)
			err := r.env.GetWorkflowError()
			if err == nil || !strings.Contains(err.Error(), tc.want) || r.acts.resumeCalls != 0 {
				t.Fatalf("err=%v resume=%d, want %s", err, r.acts.resumeCalls, tc.want)
			}
		})
	}
	t.Run("unknown state", func(t *testing.T) {
		r := newRig(t, tenantAttr(tenantA))
		r.signal(time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, "approved-ish")
		r.env.ExecuteWorkflow(WorkflowName, input())
		err := r.env.GetWorkflowError()
		if err == nil || !strings.Contains(err.Error(), "UnknownState") || r.acts.resumeCalls != 0 {
			t.Fatalf("err=%v resume=%d", err, r.acts.resumeCalls)
		}
	})
	t.Run("state unreadable", func(t *testing.T) {
		r := newRig(t, tenantAttr(tenantA))
		r.acts.stateErr = errors.New("postgres down")
		r.signal(time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, StateApproved)
		r.env.ExecuteWorkflow(WorkflowName, input())
		if err := r.env.GetWorkflowError(); err == nil || r.acts.resumeCalls != 0 {
			t.Fatalf("err=%v resume=%d", err, r.acts.resumeCalls)
		}
	})
	t.Run("resume failure is not retried", func(t *testing.T) {
		r := newRig(t, tenantAttr(tenantA))
		r.acts.resumeErr = errors.New("gateway unreachable")
		r.signal(time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, StateApproved)
		r.env.ExecuteWorkflow(WorkflowName, input())
		if got := r.result(t); got.Outcome != OutcomeResumeFailed || r.acts.resumeCalls != 1 {
			t.Fatalf("result %+v resume=%d", got, r.acts.resumeCalls)
		}
	})
	t.Run("gateway refused the resumed call", func(t *testing.T) {
		r := newRig(t, tenantAttr(tenantA))
		r.acts.resumeOutcome = ResumeFailed
		r.signal(time.Minute, Submission{ApprovalID: approval, Decision: DecisionApprove}, StateApproved)
		r.env.ExecuteWorkflow(WorkflowName, input())
		if got := r.result(t); got.Outcome != OutcomeResumeFailed {
			t.Fatalf("result %+v", got)
		}
	})
	t.Run("missing request", func(t *testing.T) {
		r := newRig(t, tenantAttr(tenantA))
		r.acts.state = StateMissing
		r.env.ExecuteWorkflow(WorkflowName, input())
		if got := r.result(t); got.Outcome != OutcomeMissing || r.acts.resumeCalls != 0 {
			t.Fatalf("result %+v resume=%d", got, r.acts.resumeCalls)
		}
	})
}

// TestHITLPluginRegistersThroughP1Registry: the workflow is contributed through the P1
// plugin API under agp.identity; with agp.identity or exec.temporal off it is not
// entitled and DesiredWorkloads is zero.
func TestHITLPluginRegistersThroughP1Registry(t *testing.T) {
	if _, err := NewPlugin(nil); err == nil {
		t.Fatal("nil activities accepted")
	}
	plugin, err := NewPlugin(&fakeActivities{})
	if err != nil {
		t.Fatal(err)
	}
	r := exectemporal.NewRegistry()
	if err = r.RegisterPlugin(plugin); err != nil {
		t.Fatal(err)
	}
	if names := r.Names(); len(names) != 1 || names[0] != WorkflowName || WorkflowName != "agp.identity.HITLApprovalWorkflow" {
		t.Fatalf("names %v", names)
	}
	on := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackEnabled}
	if plan, err := r.Entitled(on, nil); err != nil || len(plan) != 1 || exectemporal.DesiredWorkloads(on, r) != 1 {
		t.Fatalf("entitled plan %v %v", plan, err)
	}
	for name, ents := range map[string]kernel.Entitlements{
		"agp.identity off":  {exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackOff},
		"exec.temporal off": {exectemporal.PackID: kernel.PackOff, Pack: kernel.PackEnabled},
		"licensed only":     {exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackLicensed},
	} {
		if plan, err := r.Entitled(ents, nil); err != nil || len(plan) != 0 || exectemporal.DesiredWorkloads(ents, r) != 0 {
			t.Fatalf("%s: plan %v %v", name, plan, err)
		}
	}
	if (Input{TenantID: tenantA}).WorkflowTenantID() != tenantA {
		t.Fatal("Input must expose its tenant for the P1 starter check")
	}
}

type recordingExecutor struct {
	opts client.StartWorkflowOptions
	args []interface{}
	err  error
}

func (r *recordingExecutor) ExecuteWorkflow(_ context.Context, opts client.StartWorkflowOptions, _ interface{}, args ...interface{}) (client.WorkflowRun, error) {
	r.opts, r.args = opts, args
	return nil, r.err
}

type recordingSignaler struct {
	workflowID, runID, name string
	arg                     interface{}
	calls                   int
}

func (r *recordingSignaler) SignalWorkflow(_ context.Context, workflowID, runID, name string, arg interface{}) error {
	r.calls++
	r.workflowID, r.runID, r.name, r.arg = workflowID, runID, name, arg
	return nil
}

// TestHITLClientStartsAndSignalsInTenant: StartApproval goes through the P1 Starter (the
// tenant comes from the authenticated context and becomes the TenantID search attribute;
// the workflow must be entitled), SignalApproval addresses the tenant-prefixed workflow
// id, and malformed ids or decisions never reach Temporal.
func TestHITLClientStartsAndSignalsInTenant(t *testing.T) {
	plugin, _ := NewPlugin(&fakeActivities{})
	registry := exectemporal.NewRegistry()
	if err := registry.RegisterPlugin(plugin); err != nil {
		t.Fatal(err)
	}
	executor, signaler := &recordingExecutor{}, &recordingSignaler{}
	ents := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackEnabled}
	c := Client{
		Starter: exectemporal.Starter{Executor: executor, TaskQueue: "platform-workflows", Registry: registry,
			Entitlements: func(context.Context) (kernel.Entitlements, error) { return ents, nil }},
		Signaler: signaler,
	}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.StartApproval(ctx, tenantA, approval, 90*time.Minute); err != nil {
		t.Fatal(err)
	}
	if executor.opts.ID != tenantA+"/hitl-approval-"+approval || len(executor.args) != 1 ||
		executor.args[0] != (Input{TenantID: tenantA, ApprovalID: approval, TimeoutSeconds: 5400}) {
		t.Fatalf("start %+v %+v", executor.opts, executor.args)
	}
	if got, ok := executor.opts.TypedSearchAttributes.GetKeyword(exectemporal.TenantIDKey); !ok || got != tenantA {
		t.Fatalf("TenantID search attribute %q", got)
	}
	if err = c.StartApproval(ctx, tenantB, approval, time.Hour); !errors.Is(err, exectemporal.ErrTenantMismatch) {
		t.Fatalf("foreign tenant start: %v", err)
	}
	for name, timeout := range map[string]time.Duration{"zero": 0, "sub-second": time.Millisecond, "too long": 8 * 24 * time.Hour} {
		if err = c.StartApproval(ctx, tenantA, approval, timeout); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s timeout: %v", name, err)
		}
	}
	ents = kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackOff}
	if err = c.StartApproval(ctx, tenantA, approval, time.Hour); !errors.Is(err, exectemporal.ErrWorkflowNotEntitled) {
		t.Fatalf("pack off start: %v", err)
	}
	if err = c.SignalApproval(ctx, tenantA, approval, DecisionDeny); err != nil {
		t.Fatal(err)
	}
	if signaler.workflowID != tenantA+"/hitl-approval-"+approval || signaler.runID != "" || signaler.name != SignalApprovalSubmitted ||
		signaler.arg != (Submission{ApprovalID: approval, Decision: DecisionDeny}) {
		t.Fatalf("signal %+v", signaler)
	}
	calls := signaler.calls
	for name, args := range map[string][3]string{
		"foreign tenant":   {tenantB, approval, DecisionApprove},
		"bad approval":     {tenantA, "../x", DecisionApprove},
		"unknown decision": {tenantA, approval, "gold"},
	} {
		if err = c.SignalApproval(ctx, args[0], args[1], args[2]); err == nil {
			t.Fatalf("%s signal accepted", name)
		}
	}
	if err = c.SignalApproval(context.Background(), tenantA, approval, DecisionApprove); err == nil {
		t.Fatal("signal without an authenticated tenant accepted")
	}
	if signaler.calls != calls {
		t.Fatal("a rejected signal reached Temporal")
	}
}
