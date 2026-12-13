package hybridretention

import (
	"context"
	"errors"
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
	tenantA = "01900000-0000-7000-8000-0000000000a1"
	tenantB = "01900000-0000-7000-8000-0000000000b1"
	planeA  = "edge-eu-1"
)

// fakePruner records each call; writes counts the rows it "deleted" (only on success).
type fakePruner struct {
	mu     sync.Mutex
	calls  []Input
	nows   []time.Time
	errs   []error
	writes int
}

func (f *fakePruner) Prune(ctx context.Context, tenantID, dataplaneID string, now time.Time) (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, Input{TenantID: tenantID, DataplaneID: dataplaneID})
	f.nows = append(f.nows, now)
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != tenantID {
		return 0, 0, errors.New("ctx not bound to the tenant")
	}
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		if err != nil {
			return 0, 0, err
		}
	}
	f.writes += 5
	return 3, 2, nil
}

func runRetention(t *testing.T, p Pruner, in Input, attrTenant string) (Result, error) {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	defs := Plugin{Pruner: p}.Workflows()
	if len(defs) != 1 || defs[0].Name != WorkflowName || defs[0].Pack != Pack {
		t.Fatalf("plugin = %+v", defs)
	}
	env.RegisterWorkflowWithOptions(defs[0].Func, workflow.RegisterOptions{Name: WorkflowName})
	if err := env.SetTypedSearchAttributesOnStart(sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(attrTenant))); err != nil {
		t.Fatal(err)
	}
	env.ExecuteWorkflow(WorkflowName, in)
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	var res Result
	if err := env.GetWorkflowError(); err != nil {
		return res, err
	}
	return res, env.GetWorkflowResult(&res)
}

func appErrType(err error) string {
	var app *sdktemporal.ApplicationError
	if errors.As(err, &app) {
		return app.Type()
	}
	return ""
}

// TestRetentionWorkflow (spec §6): the workflow calls the Pruner port once per run with the
// schedule's input, bound to that tenant; pack off (ErrPackOff) is final and writes nothing;
// invalid input or a tenant search-attribute mismatch never reaches the port; transient
// failures retry within the bounded policy. The schedule is per data plane, interval-bounded,
// overlap Skip, and Ensure is idempotent.
func TestRetentionWorkflow(t *testing.T) {
	in := Input{TenantID: tenantA, DataplaneID: planeA}
	t.Run("one prune per run with the schedule input", func(t *testing.T) {
		p := &fakePruner{}
		res, err := runRetention(t, p, in, tenantA)
		if err != nil || len(p.calls) != 1 || p.calls[0] != in || res != (Result{TenantID: tenantA, DataplaneID: planeA, Items: 3, Requests: 2}) {
			t.Fatalf("res=%+v err=%v calls=%+v", res, err, p.calls)
		}
		if p.nows[0].IsZero() {
			t.Fatal("prune got no time")
		}
	})
	t.Run("pack off is final and writes nothing", func(t *testing.T) {
		p := &fakePruner{errs: []error{ErrPackOff, ErrPackOff}}
		if _, err := runRetention(t, p, in, tenantA); appErrType(err) != CodeNotFound || len(p.calls) != 1 || p.writes != 0 {
			t.Fatalf("err=%v calls=%d writes=%d", err, len(p.calls), p.writes)
		}
	})
	t.Run("invalid input never reaches the port", func(t *testing.T) {
		for _, bad := range []Input{{TenantID: "tenant", DataplaneID: planeA}, {TenantID: tenantA, DataplaneID: ""},
			{TenantID: tenantA, DataplaneID: ".."}, {TenantID: tenantA, DataplaneID: "a/b"}, {TenantID: tenantA, DataplaneID: "a:b"}} {
			p := &fakePruner{}
			if _, err := runRetention(t, p, bad, bad.TenantID); appErrType(err) != CodeInvalidArgument || len(p.calls) != 0 {
				t.Fatalf("%+v: err=%v calls=%d", bad, err, len(p.calls))
			}
		}
	})
	t.Run("tenant search attribute mismatch never touches storage", func(t *testing.T) {
		p := &fakePruner{}
		if _, err := runRetention(t, p, in, tenantB); appErrType(err) != "TenantMismatch" || len(p.calls) != 0 {
			t.Fatalf("err=%v calls=%d", err, len(p.calls))
		}
	})
	t.Run("transient failures retry within the bound", func(t *testing.T) {
		p := &fakePruner{errs: []error{errors.New("db down"), nil}}
		if res, err := runRetention(t, p, in, tenantA); err != nil || len(p.calls) != 2 || res.Items != 3 {
			t.Fatalf("res=%+v err=%v calls=%d", res, err, len(p.calls))
		}
		p = &fakePruner{errs: []error{errors.New("x"), errors.New("x"), errors.New("x"), errors.New("x")}}
		if _, err := runRetention(t, p, in, tenantA); appErrType(err) != CodeUnavailable || len(p.calls) != maxAttempts || p.writes != 0 {
			t.Fatalf("err=%v calls=%d", err, len(p.calls))
		}
	})
	t.Run("plugin without a pruner contributes nothing; registry gates on agp.hybrid", func(t *testing.T) {
		if defs := (Plugin{}).Workflows(); len(defs) != 0 {
			t.Fatalf("defs = %+v", defs)
		}
		reg := exectemporal.NewRegistry()
		if err := reg.RegisterPlugin(Plugin{Pruner: &fakePruner{}}); err != nil {
			t.Fatal(err)
		}
		on := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackEnabled}
		off := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, Pack: kernel.PackLicensed}
		if plan, err := reg.Entitled(on, nil); err != nil || len(plan) != 1 || plan[0].Name != WorkflowName {
			t.Fatalf("entitled plan = %v %v", plan, err)
		}
		if plan, err := reg.Entitled(off, nil); err != nil || len(plan) != 0 {
			t.Fatalf("pack-off plan = %v %v", plan, err)
		}
	})
	t.Run("schedule options", func(t *testing.T) {
		opts, err := ScheduleOptions(tenantA, planeA, ScheduleConfig{TaskQueue: "platform-workflows"})
		if err != nil {
			t.Fatal(err)
		}
		action, ok := opts.Action.(*client.ScheduleWorkflowAction)
		if !ok || opts.ID != "agp-hybrid.retention."+tenantA+"."+planeA || opts.ID != ScheduleID(tenantA, planeA) ||
			opts.Overlap != enumspb.SCHEDULE_OVERLAP_POLICY_SKIP || len(opts.Spec.Intervals) != 1 || opts.Spec.Intervals[0].Every != time.Hour ||
			action.Workflow != WorkflowName || action.TaskQueue != "platform-workflows" || len(action.Args) != 1 || action.Args[0] != in {
			t.Fatalf("opts = %+v action = %+v", opts, action)
		}
		if got, ok := action.TypedSearchAttributes.GetKeyword(exectemporal.TenantIDKey); !ok || got != tenantA {
			t.Fatalf("tenant search attribute %q %v", got, ok)
		}
		for _, bad := range []struct {
			tenant, plane string
			cfg           ScheduleConfig
		}{
			{"tenant", planeA, ScheduleConfig{TaskQueue: "q"}},
			{tenantA, "", ScheduleConfig{TaskQueue: "q"}},
			{tenantA, planeA, ScheduleConfig{TaskQueue: ""}},
			{tenantA, planeA, ScheduleConfig{TaskQueue: "q", Interval: 4 * time.Minute}},
			{tenantA, planeA, ScheduleConfig{TaskQueue: "q", Interval: 25 * time.Hour}},
		} {
			if _, err := ScheduleOptions(bad.tenant, bad.plane, bad.cfg); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%+v accepted", bad)
			}
		}
		if opts, err := ScheduleOptions(tenantA, planeA, ScheduleConfig{TaskQueue: "q", Interval: 5 * time.Minute}); err != nil || opts.Spec.Intervals[0].Every != 5*time.Minute {
			t.Fatalf("5m bound: %v", err)
		}
	})
	t.Run("ensure is idempotent", func(t *testing.T) {
		sc := &fakeSchedules{}
		cfg := ScheduleConfig{TaskQueue: "q"}
		if err := Ensure(context.Background(), sc, tenantA, planeA, cfg); err != nil || len(sc.created) != 1 || sc.created[0].ID != ScheduleID(tenantA, planeA) {
			t.Fatalf("create: %v %+v", err, sc.created)
		}
		sc.createErr = sdktemporal.ErrScheduleAlreadyRunning
		if err := Ensure(context.Background(), sc, tenantA, planeA, cfg); err != nil {
			t.Fatalf("already running: %v", err)
		}
		sc.createErr = errors.New("frontend down")
		if err := Ensure(context.Background(), sc, tenantA, planeA, cfg); err == nil {
			t.Fatal("create failure swallowed")
		}
		if err := Ensure(context.Background(), nil, tenantA, planeA, cfg); !errors.Is(err, ErrInvalid) {
			t.Fatal("nil client accepted")
		}
		sc = &fakeSchedules{}
		if err := Ensure(context.Background(), sc, tenantA, "../x", cfg); !errors.Is(err, ErrInvalid) || len(sc.created) != 0 {
			t.Fatal("invalid data plane reached the client")
		}
	})
}

type fakeSchedules struct {
	created   []client.ScheduleOptions
	createErr error
}

func (f *fakeSchedules) Create(_ context.Context, o client.ScheduleOptions) (client.ScheduleHandle, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.created = append(f.created, o)
	return nil, nil
}
