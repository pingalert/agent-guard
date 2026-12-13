package deprovision

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

const (
	tenantA  = "01999999-0000-7000-8000-0000000000a1"
	tenantB  = "01999999-0000-7000-8000-0000000000a2"
	cascadeA = "01999999-0000-7000-8000-0000000000e1"
	cascadeB = "01999999-0000-7000-8000-0000000000e2"
	pageX    = "01999999-0000-7000-8000-0000000000f1"
)

// fakeActivities journals every call; pages are scripted per (cascade, step) and consumed in
// order; a step may fail every attempt.
type fakeActivities struct {
	mu         sync.Mutex
	journal    []string
	begin      map[string]Begin
	pages      map[string][]Page
	failStep   map[string]bool
	pending    []string
	pendingErr error
	completed  map[string]string
	// the sweep's claimed kills, a failing claim, and kills that fail every attempt.
	kills    []SponsorKill
	claimErr error
	failKill map[string]bool
}

func newFake() *fakeActivities {
	return &fakeActivities{begin: map[string]Begin{}, pages: map[string][]Page{}, failStep: map[string]bool{}, completed: map[string]string{},
		failKill: map[string]bool{}}
}

func (f *fakeActivities) log(entry string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.journal = append(f.journal, entry)
}

func (f *fakeActivities) entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.journal...)
}

func (f *fakeActivities) BeginCascade(_ context.Context, tenantID, cascadeID string) (Begin, error) {
	f.log("begin")
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, ok := f.begin[cascadeID]; ok {
		return b, nil
	}
	return Begin{State: StatePending}, nil
}

func (f *fakeActivities) RunStepPage(_ context.Context, tenantID, cascadeID, step, after string) (Page, error) {
	f.log("step:" + step + ":" + after)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failStep[cascadeID] {
		return Page{}, errors.New("database unavailable")
	}
	key := cascadeID + "/" + step
	if len(f.pages[key]) == 0 {
		return Page{Done: true}, nil
	}
	p := f.pages[key][0]
	f.pages[key] = f.pages[key][1:]
	return p, nil
}

func (f *fakeActivities) CompleteCascade(_ context.Context, tenantID, cascadeID, outcome string) (string, error) {
	f.log("complete:" + outcome)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completed[cascadeID] = outcome
	return outcome, nil
}

func (f *fakeActivities) PendingCascades(_ context.Context, tenantID string) ([]string, error) {
	f.log("pending")
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.pending...), f.pendingErr
}

func (f *fakeActivities) ClaimSponsorKills(_ context.Context, tenantID string) ([]SponsorKill, error) {
	f.log("claim")
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]SponsorKill(nil), f.kills...), f.claimErr
}

func (f *fakeActivities) EngageSponsorKill(_ context.Context, tenantID, agentID, cascadeID string) error {
	f.log("kill:" + agentID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failKill[agentID] {
		return errors.New("kill service unavailable")
	}
	return nil
}

func tenantAttr(tenant string) sdktemporal.SearchAttributes {
	return sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(tenant))
}

// run executes one workflow of the plugin over acts with the tenant search attribute.
func run(t *testing.T, acts *fakeActivities, name, attr string, input any) *testsuite.TestWorkflowEnvironment {
	t.Helper()
	return runIn(t, nil, acts, name, attr, input)
}

// runIn is run with a hook on the environment before the workflow starts (nil: none).
func runIn(t *testing.T, setup func(*testsuite.TestWorkflowEnvironment), acts *fakeActivities, name, attr string, input any) *testsuite.TestWorkflowEnvironment {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	plugin, err := NewPlugin(acts)
	if err != nil {
		t.Fatal(err)
	}
	defs := plugin.Workflows()
	if len(defs) != 2 || defs[0].Name != CascadeWorkflowName || defs[1].Name != SweeperWorkflowName || defs[0].Pack != Pack || defs[1].Pack != Pack {
		t.Fatalf("plugin workflows %+v", defs)
	}
	for _, d := range defs {
		env.RegisterWorkflowWithOptions(d.Func, workflow.RegisterOptions{Name: d.Name})
	}
	if setup != nil {
		setup(env)
	}
	if err = env.SetTypedSearchAttributesOnStart(tenantAttr(attr)); err != nil {
		t.Fatal(err)
	}
	env.ExecuteWorkflow(name, input)
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	return env
}

func cascadeResult(t *testing.T, env *testsuite.TestWorkflowEnvironment) CascadeResult {
	t.Helper()
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var got CascadeResult
	if err := env.GetWorkflowResult(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestCascadeWorkflowRunsEveryStep (F26): every CascadeSteps entry runs, each until a
// page reports done, with the last cursor passed; the result counts are the page sums. A new history
// runs the agents step.
func TestCascadeWorkflowRunsEveryStep(t *testing.T) {
	acts := newFake()
	acts.pages[cascadeA+"/"+StepDelegations] = []Page{{Count: 500, Last: pageX}, {Count: 3, Last: "01999999-0000-7000-8000-0000000000f9", Done: true}}
	acts.pages[cascadeA+"/"+StepApprovals] = []Page{{Count: 2, Last: "01999999-0000-7000-8000-0000000000f8", Done: true}}
	acts.pages[cascadeA+"/"+StepAgents] = []Page{{Count: 500, Last: pageX}, {Count: 4, Last: "01999999-0000-7000-8000-0000000000f7", Done: true}}
	env := run(t, acts, CascadeWorkflowName, tenantA, CascadeInput{TenantID: tenantA, CascadeID: cascadeA})
	got := cascadeResult(t, env)
	want := []string{"begin", "step:delegations:", "step:delegations:" + pageX, "step:approvals:", "step:agents:", "step:agents:" + pageX, "complete:completed"}
	if !reflect.DeepEqual(acts.entries(), want) {
		t.Fatalf("journal %v, want %v", acts.entries(), want)
	}
	if got.Outcome != StateCompleted || got.Counts[StepDelegations] != 503 || got.Counts[StepApprovals] != 2 || got.Counts[StepAgents] != 504 ||
		got.TenantID != tenantA || got.CascadeID != cascadeA {
		t.Fatalf("result %+v", got)
	}
	if !reflect.DeepEqual(CascadeSteps, []string{StepDelegations, StepApprovals, StepAgents}) || AgentsChange != "ar-001b-sponsorless-agents" {
		t.Fatalf("CascadeSteps %v change %s", CascadeSteps, AgentsChange)
	}
}

// oldHistory makes every workflow.GetVersion of AgentsChange return DefaultVersion, as a history
// recorded before replays.
func oldHistory(env *testsuite.TestWorkflowEnvironment) {
	env.OnGetVersion(AgentsChange, workflow.DefaultVersion, 1).Return(workflow.DefaultVersion)
}

// TestCascadeWorkflowOldHistory (F18): a history recorded before replays with the two
// steps it recorded, and its sweep claims no kill.
func TestCascadeWorkflowOldHistory(t *testing.T) {
	acts := newFake()
	got := cascadeResult(t, runIn(t, oldHistory, acts, CascadeWorkflowName, tenantA, CascadeInput{TenantID: tenantA, CascadeID: cascadeA}))
	if want := []string{"begin", "step:delegations:", "step:approvals:", "complete:completed"}; !reflect.DeepEqual(acts.entries(), want) {
		t.Fatalf("journal %v, want %v", acts.entries(), want)
	}
	if _, ok := got.Counts[StepAgents]; ok {
		t.Fatalf("old history counted the agents step: %+v", got)
	}
	acts = newFake()
	acts.pending = []string{cascadeA}
	acts.kills = []SponsorKill{{AgentID: "01999999-0000-7000-8000-0000000000d1", CascadeID: cascadeB}}
	sweep := sweepResult(t, runIn(t, oldHistory, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	if want := []string{"pending", "begin", "step:delegations:", "step:approvals:", "complete:completed"}; !reflect.DeepEqual(acts.entries(), want) {
		t.Fatalf("old sweep journal %v, want %v", acts.entries(), want)
	}
	if sweep.Killed != 0 || sweep.KillsFailed != 0 || sweep.ClaimFailed {
		t.Fatalf("old sweep %+v", sweep)
	}
}

// TestSweepEngagesSponsorKills (F19): every claimed kill is engaged; one that fails counts
// KillsFailed and the next still runs; a failing claim is ClaimFailed and engages nothing.
func TestSweepEngagesSponsorKills(t *testing.T) {
	k1, k2, k3 := "01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000d2", "01999999-0000-7000-8000-0000000000d3"
	acts := newFake()
	acts.kills = []SponsorKill{{AgentID: k1, CascadeID: cascadeA}, {AgentID: k2, CascadeID: cascadeA}, {AgentID: k3, CascadeID: cascadeB}}
	acts.failKill[k2] = true
	got := sweepResult(t, run(t, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	if got.Killed != 2 || got.KillsFailed != 1 || got.ClaimFailed || got.Pending != 0 {
		t.Fatalf("sweep %+v", got)
	}
	want := []string{"pending", "claim", "kill:" + k1, "kill:" + k2, "kill:" + k2, "kill:" + k3}
	if !reflect.DeepEqual(acts.entries(), want) {
		t.Fatalf("journal %v, want %v", acts.entries(), want)
	}
	acts = newFake()
	acts.kills = []SponsorKill{{AgentID: k1, CascadeID: cascadeA}}
	acts.claimErr = errors.New("database unavailable")
	got = sweepResult(t, run(t, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	if !got.ClaimFailed || got.Killed != 0 || got.KillsFailed != 0 {
		t.Fatalf("failed claim %+v", got)
	}
	for _, e := range acts.entries() {
		if strings.HasPrefix(e, "kill:") {
			t.Fatalf("a failed claim engaged %s", e)
		}
	}
}

// TestSweepStopsAfterKillFailures (F36): eight claimed kills that all fail: kills of five agents
// are attempted, each exactly twice (killActivityOptions), the other three never, and KillsFailed
// is 5.
func TestSweepStopsAfterKillFailures(t *testing.T) {
	acts := newFake()
	for i := range 8 {
		id := fmt.Sprintf("01999999-0000-7000-8000-0000000000d%d", i)
		acts.kills = append(acts.kills, SponsorKill{AgentID: id, CascadeID: cascadeA})
		acts.failKill[id] = true
	}
	got := sweepResult(t, run(t, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	if got.KillsFailed != 5 || got.Killed != 0 || maxSweepKillFailures != 5 {
		t.Fatalf("sweep %+v", got)
	}
	attempts := map[string]int{}
	for _, e := range acts.entries() {
		if id, ok := strings.CutPrefix(e, "kill:"); ok {
			attempts[id]++
		}
	}
	for i, k := range acts.kills {
		want := 0
		if i < 5 {
			want = 2
		}
		if attempts[k.AgentID] != want {
			t.Fatalf("kill %d attempted %d times, want %d: %v", i, attempts[k.AgentID], want, acts.entries())
		}
	}
}

// TestCascadeWorkflowSuperseded: a reactivated (or missing) principal runs no step.
func TestCascadeWorkflowSuperseded(t *testing.T) {
	acts := newFake()
	acts.begin[cascadeA] = Begin{State: StatePending, Superseded: true}
	got := cascadeResult(t, run(t, acts, CascadeWorkflowName, tenantA, CascadeInput{TenantID: tenantA, CascadeID: cascadeA}))
	if want := []string{"begin", "complete:superseded"}; !reflect.DeepEqual(acts.entries(), want) || got.Outcome != StateSuperseded {
		t.Fatalf("journal %v result %+v", acts.entries(), got)
	}
}

// TestCascadeWorkflowAlreadyCompleted: a cascade already out of pending (or missing) runs
// nothing more and reports that state.
func TestCascadeWorkflowAlreadyCompleted(t *testing.T) {
	for _, state := range []string{StateCompleted, StateSuperseded, StateMissing} {
		acts := newFake()
		acts.begin[cascadeA] = Begin{State: state}
		got := cascadeResult(t, run(t, acts, CascadeWorkflowName, tenantA, CascadeInput{TenantID: tenantA, CascadeID: cascadeA}))
		if !reflect.DeepEqual(acts.entries(), []string{"begin"}) || got.Outcome != state {
			t.Fatalf("%s: journal %v result %+v", state, acts.entries(), got)
		}
	}
}

func appErrorType(t *testing.T, err error) string {
	t.Helper()
	var app *sdktemporal.ApplicationError
	if !errors.As(err, &app) {
		t.Fatalf("error %v is not an application error", err)
	}
	if !app.NonRetryable() {
		t.Fatalf("error %v is retryable", err)
	}
	return app.Type()
}

// TestCascadeWorkflowTenantBound (F25): an input of tenant A under tenant B's search attribute
// is a non-retryable TenantMismatch with nothing run, for both workflows; malformed ids are
// InvalidInput.
func TestCascadeWorkflowTenantBound(t *testing.T) {
	acts := newFake()
	env := run(t, acts, CascadeWorkflowName, tenantB, CascadeInput{TenantID: tenantA, CascadeID: cascadeA})
	if got := appErrorType(t, env.GetWorkflowError()); got != "TenantMismatch" || len(acts.entries()) != 0 {
		t.Fatalf("cascade: error type %s journal %v", got, acts.entries())
	}
	acts = newFake()
	env = run(t, acts, SweeperWorkflowName, tenantB, SweepInput{TenantID: tenantA})
	if got := appErrorType(t, env.GetWorkflowError()); got != "TenantMismatch" || len(acts.entries()) != 0 {
		t.Fatalf("sweep: error type %s journal %v", got, acts.entries())
	}
	for _, in := range []CascadeInput{{TenantID: tenantA, CascadeID: "nope"}, {TenantID: tenantA, CascadeID: ""}} {
		acts = newFake()
		env = run(t, acts, CascadeWorkflowName, tenantA, in)
		if got := appErrorType(t, env.GetWorkflowError()); got != "InvalidInput" || len(acts.entries()) != 0 {
			t.Fatalf("malformed %+v: error type %s journal %v", in, got, acts.entries())
		}
	}
	acts = newFake()
	env = run(t, acts, SweeperWorkflowName, "not-a-tenant", SweepInput{TenantID: "not-a-tenant"})
	if got := appErrorType(t, env.GetWorkflowError()); got != "InvalidInput" || len(acts.entries()) != 0 {
		t.Fatalf("malformed sweep: error type %s journal %v", got, acts.entries())
	}
}

func sweepResult(t *testing.T, env *testsuite.TestWorkflowEnvironment) SweepResult {
	t.Helper()
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("sweep error: %v", err)
	}
	var got SweepResult
	if err := env.GetWorkflowResult(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestSweepRunsPendingCascades: every pending id runs in order through the same cascade.
func TestSweepRunsPendingCascades(t *testing.T) {
	acts := newFake()
	acts.pending = []string{cascadeA, cascadeB}
	acts.begin[cascadeB] = Begin{State: StatePending, Superseded: true}
	got := sweepResult(t, run(t, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	want := []string{"pending", "begin", "step:delegations:", "step:approvals:", "step:agents:", "complete:completed", "begin", "complete:superseded", "claim"}
	if !reflect.DeepEqual(acts.entries(), want) {
		t.Fatalf("journal %v, want %v", acts.entries(), want)
	}
	if got.Pending != 2 || got.Completed != 2 || got.Failed != 0 || got.TenantID != tenantA {
		t.Fatalf("sweep result %+v", got)
	}
}

// TestSweepContinuesAfterFailure (F27): a cascade whose step fails every attempt does not stop
// the sweep; the next one still runs and completes.
func TestSweepContinuesAfterFailure(t *testing.T) {
	acts := newFake()
	acts.pending = []string{cascadeA, cascadeB}
	acts.failStep[cascadeA] = true
	got := sweepResult(t, run(t, acts, SweeperWorkflowName, tenantA, SweepInput{TenantID: tenantA}))
	if got.Failed != 1 || got.Completed != 1 || got.Pending != 2 {
		t.Fatalf("sweep result %+v", got)
	}
	acts.mu.Lock()
	defer acts.mu.Unlock()
	if acts.completed[cascadeB] != StateCompleted || acts.completed[cascadeA] != "" {
		t.Fatalf("completions %v", acts.completed)
	}
	attempts := 0
	for _, e := range acts.journal {
		if e == "step:delegations:" {
			attempts++
		}
	}
	// Five attempts of cascade a's failing step, one of b's.
	if attempts != 6 {
		t.Fatalf("step attempts %d, want 6 (5 retries of a, 1 of b): %v", attempts, acts.journal)
	}
}

// fakeSchedules records Create calls.
type fakeSchedules struct {
	opts []client.ScheduleOptions
	err  error
}

func (f *fakeSchedules) Create(_ context.Context, o client.ScheduleOptions) (client.ScheduleHandle, error) {
	f.opts = append(f.opts, o)
	return nil, f.err
}

// TestEnsureSweepSchedule (F28): the tenant's schedule options; an existing schedule is
// success; another error is returned; malformed input never reaches the client.
func TestEnsureSweepSchedule(t *testing.T) {
	sc := &fakeSchedules{}
	if err := Ensure(context.Background(), sc, tenantA, ScheduleConfig{TaskQueue: "platform-workflows"}); err != nil {
		t.Fatal(err)
	}
	if len(sc.opts) != 1 {
		t.Fatalf("creates %d", len(sc.opts))
	}
	o := sc.opts[0]
	action, ok := o.Action.(*client.ScheduleWorkflowAction)
	if !ok {
		t.Fatalf("action %T", o.Action)
	}
	if o.ID != "agp-identity.deprovision-sweep."+tenantA || o.ID != ScheduleID(tenantA) || len(o.Spec.Intervals) != 1 ||
		o.Spec.Intervals[0].Every != 15*time.Minute || SweepInterval != 15*time.Minute || o.Overlap != enumspb.SCHEDULE_OVERLAP_POLICY_SKIP {
		t.Fatalf("schedule options %+v", o)
	}
	if action.ID != "deprovision-sweep."+tenantA || action.ID != SweepWorkflowID(tenantA) || action.Workflow != SweeperWorkflowName ||
		action.TaskQueue != "platform-workflows" || !reflect.DeepEqual(action.Args, []any{SweepInput{TenantID: tenantA}}) {
		t.Fatalf("schedule action %+v", action)
	}
	if v, ok := action.TypedSearchAttributes.GetKeyword(exectemporal.TenantIDKey); !ok || v != tenantA {
		t.Fatalf("tenant search attribute %q %v", v, ok)
	}
	sc.err = fmt.Errorf("wrapped: %w", sdktemporal.ErrScheduleAlreadyRunning)
	if err := Ensure(context.Background(), sc, tenantA, ScheduleConfig{TaskQueue: "platform-workflows"}); err != nil {
		t.Fatalf("existing schedule = %v, want nil", err)
	}
	sc.err = errors.New("temporal unavailable")
	if err := Ensure(context.Background(), sc, tenantA, ScheduleConfig{TaskQueue: "platform-workflows"}); err == nil {
		t.Fatal("a failed create was swallowed")
	}
	calls := len(sc.opts)
	for _, bad := range []struct{ tenant, queue string }{{"nope", "platform-workflows"}, {tenantA, ""}, {tenantA, "Bad Queue"}} {
		if err := Ensure(context.Background(), sc, bad.tenant, ScheduleConfig{TaskQueue: bad.queue}); err == nil {
			t.Fatalf("malformed %+v accepted", bad)
		}
	}
	if err := Ensure(context.Background(), nil, tenantA, ScheduleConfig{TaskQueue: "platform-workflows"}); err == nil {
		t.Fatal("nil schedule client accepted")
	}
	if len(sc.opts) != calls {
		t.Fatal("malformed input reached the schedule client")
	}
}

// fakeExecutor records starts.
type fakeExecutor struct {
	ids   []string
	names []string
	args  []any
}

func (f *fakeExecutor) ExecuteWorkflow(_ context.Context, o client.StartWorkflowOptions, wf interface{}, args ...interface{}) (client.WorkflowRun, error) {
	f.ids = append(f.ids, o.ID)
	f.names = append(f.names, fmt.Sprint(wf))
	f.args = append(f.args, args...)
	return nil, nil
}

// TestClientStartCascade: the Starter gets <tenant>/deprovision-cascade-<id>, the name and the
// input; a malformed cascade id never reaches it.
func TestClientStartCascade(t *testing.T) {
	exec := &fakeExecutor{}
	reg := exectemporal.NewRegistry()
	plugin, err := NewPlugin(newFake())
	if err != nil {
		t.Fatal(err)
	}
	if err = reg.RegisterPlugin(plugin); err != nil {
		t.Fatal(err)
	}
	c := Client{Starter: exectemporal.Starter{Executor: exec, TaskQueue: "platform-workflows", Registry: reg,
		Entitlements: func(context.Context) (kernel.Entitlements, error) {
			return kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackEnabled}, nil
		}}}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.StartCascade(ctx, tenantA, cascadeA); err != nil {
		t.Fatal(err)
	}
	if len(exec.ids) != 1 || exec.ids[0] != tenantA+"/deprovision-cascade-"+cascadeA || CascadeWorkflowID(cascadeA) != "deprovision-cascade-"+cascadeA ||
		exec.names[0] != CascadeWorkflowName || !reflect.DeepEqual(exec.args, []any{CascadeInput{TenantID: tenantA, CascadeID: cascadeA}}) {
		t.Fatalf("start ids %v names %v args %v", exec.ids, exec.names, exec.args)
	}
	for _, bad := range []string{"", "nope", strings.ToUpper(cascadeA)} {
		if err = c.StartCascade(ctx, tenantA, bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("malformed cascade %q = %v", bad, err)
		}
	}
	if len(exec.ids) != 1 {
		t.Fatal("a malformed cascade id reached the executor")
	}
	if _, err := NewPlugin(nil); !errors.Is(err, ErrNoActivities) {
		t.Fatalf("nil activities = %v", err)
	}
}
