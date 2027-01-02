package main

// control-api's deprovision cascade starter, its start registry entry,
// its counter and the SCIM login resolver.

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kernel"

	"go.temporal.io/sdk/client"
)

const (
	cascadeTenant    = "01999999-0000-7000-8000-0000000000a1"
	cascadePrincipal = "01999999-0000-7000-8000-0000000000c1"
	cascadeOne       = "01999999-0000-7000-8000-0000000000e1"
	cascadeTwo       = "01999999-0000-7000-8000-0000000000e2"
)

// cascadeExecutor records workflow starts; failAt fails the n-th start (1-based); block waits
// for the start's context to end.
type cascadeExecutor struct {
	mu     sync.Mutex
	ids    []string
	failAt int
	block  bool
}

func (e *cascadeExecutor) ExecuteWorkflow(ctx context.Context, o client.StartWorkflowOptions, _ interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	if e.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ids = append(e.ids, o.ID)
	if e.failAt == len(e.ids) {
		return nil, errors.New("temporal unavailable")
	}
	return nil, nil
}

type cascadeSchedules struct {
	fail  bool
	calls int
}

func (s *cascadeSchedules) Create(context.Context, client.ScheduleOptions) (client.ScheduleHandle, error) {
	s.calls++
	if s.fail {
		return nil, errors.New("temporal unavailable")
	}
	return nil, nil
}

// counterValue reads one series of control_api_deprovision_cascade_starts_total from m.
func counterValue(t *testing.T, m *compositionMetrics, label string) float64 {
	t.Helper()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "control_api_deprovision_cascade_starts_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			if metric.GetLabel()[0].GetValue() == label {
				return metric.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("no series %s", label)
	return 0
}

func newTestStarter(t *testing.T, exec *cascadeExecutor, sched *cascadeSchedules, pending func(context.Context, string, string) ([]string, error), entitled bool) (cascadeStarter, *compositionMetrics) {
	t.Helper()
	reg, err := workflowRegistry()
	if err != nil {
		t.Fatal(err)
	}
	ents := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackEnabled}
	if !entitled {
		ents["agp.identity"] = kernel.PackOff
	}
	m := newCompositionMetrics()
	return cascadeStarter{
		client: deprovisionwf.Client{Starter: exectemporal.Starter{Executor: exec, TaskQueue: "platform-workflows", Registry: reg,
			Entitlements: func(context.Context) (kernel.Entitlements, error) { return ents, nil }}},
		schedules: sched, taskQueue: "platform-workflows", pending: pending, starts: m.deprovisionCascadeStarts,
	}, m
}

// TestCascadeStarterResults (F6, F7, F34): the error rule and the counter, case by case.
func TestCascadeStarterResults(t *testing.T) {
	two := func(context.Context, string, string) ([]string, error) { return []string{cascadeOne, cascadeTwo}, nil }
	one := func(context.Context, string, string) ([]string, error) { return []string{cascadeOne}, nil }
	none := func(context.Context, string, string) ([]string, error) { return nil, nil }
	failing := func(context.Context, string, string) ([]string, error) {
		return nil, errors.New("database unavailable")
	}
	cases := []struct {
		name          string
		scheduleFails bool
		pending       func(context.Context, string, string) ([]string, error)
		failAt        int
		notEntitled   bool
		wantErr       bool
		counted       map[string]float64
	}{
		{"schedule ok, starts ok", false, two, 0, false, false, map[string]float64{cascadeStarted: 2, cascadeStartFailed: 0, cascadeScheduleFailed: 0}},
		{"schedule ok, one start fails", false, two, 2, false, false, map[string]float64{cascadeStarted: 1, cascadeStartFailed: 1, cascadeScheduleFailed: 0}},
		{"schedule fails, starts ok", true, two, 0, false, true, map[string]float64{cascadeScheduleFailed: 1, cascadeStarted: 2}},
		{"schedule fails, one start fails", true, two, 1, false, true, map[string]float64{cascadeScheduleFailed: 1, cascadeStarted: 1, cascadeStartFailed: 1}},
		{"schedule fails, read fails", true, failing, 0, false, true, map[string]float64{cascadeScheduleFailed: 1, cascadeStarted: 0}},
		{"schedule ok, read fails", false, failing, 0, false, false, map[string]float64{cascadeStartFailed: 1, cascadeScheduleFailed: 0}},
		{"schedule fails, none pending", true, none, 0, false, false, map[string]float64{cascadeStarted: 0}},
		{"schedule ok, not entitled", false, one, 0, true, false, map[string]float64{cascadeNotEntitled: 1, cascadeStarted: 0, cascadeStartFailed: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := &cascadeExecutor{failAt: tc.failAt}
			sched := &cascadeSchedules{fail: tc.scheduleFails}
			s, m := newTestStarter(t, exec, sched, tc.pending, !tc.notEntitled)
			err := s.StartCascade(context.Background(), cascadeTenant, cascadePrincipal)
			if (err != nil) != tc.wantErr {
				t.Fatalf("StartCascade = %v, want error %v", err, tc.wantErr)
			}
			if sched.calls != 1 {
				t.Fatalf("schedule ensured %d times", sched.calls)
			}
			for label, want := range tc.counted {
				if got := counterValue(t, m, label); got != want {
					t.Fatalf("%s = %v, want %v", label, got, want)
				}
			}
			if tc.pending != nil && tc.failAt == 0 && !tc.notEntitled && !tc.wantErr && len(exec.ids) > 0 {
				for _, id := range exec.ids {
					if !strings.HasPrefix(id, cascadeTenant+"/deprovision-cascade-") {
						t.Fatalf("workflow id %s", id)
					}
				}
			}
		})
	}
	// Every series exists at 0 after composition.
	m := newCompositionMetrics()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, f := range families {
		if f.GetName() != "control_api_deprovision_cascade_starts_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			if metric.GetCounter().GetValue() != 0 {
				t.Fatalf("series %v is not 0", metric.GetLabel())
			}
			labels = append(labels, metric.GetLabel()[0].GetValue())
		}
	}
	sort.Strings(labels)
	if strings.Join(labels, ",") != "not_entitled,schedule_failed,start_failed,started" {
		t.Fatalf("series %v", labels)
	}
}

// TestCascadeStarterTimeout (F8): a hung Temporal call does not hang the SCIM request.
func TestCascadeStarterTimeout(t *testing.T) {
	prev := cascadeStartTimeout
	cascadeStartTimeout = 50 * time.Millisecond
	t.Cleanup(func() { cascadeStartTimeout = prev })
	s, _ := newTestStarter(t, &cascadeExecutor{block: true}, &cascadeSchedules{},
		func(context.Context, string, string) ([]string, error) { return []string{cascadeOne}, nil }, true)
	done := make(chan error, 1)
	go func() { done <- s.StartCascade(context.Background(), cascadeTenant, cascadePrincipal) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("StartCascade did not return within 5 s of a blocking Temporal call")
	}
}

// TestWorkflowRegistryListsDeprovision (F10): control-api may start both workflows, under
// agp.identity, next to the HITL and maker-checker waits.
func TestWorkflowRegistryListsDeprovision(t *testing.T) {
	reg, err := workflowRegistry()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := reg.Entitled(kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackEnabled}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range plan {
		got[d.Name] = string(d.Pack)
	}
	for _, name := range []string{deprovisionwf.CascadeWorkflowName, deprovisionwf.SweeperWorkflowName, hitlwf.WorkflowName, sodwf.WorkflowName} {
		if got[name] != "agp.identity" {
			t.Fatalf("registry %v lacks %s under agp.identity", got, name)
		}
	}
}

// opaqueStore is a SessionStore holding opaque keys only.
type opaqueStore struct {
	identity.SessionStore
	values map[string]string
}

func (s opaqueStore) GetOpaque(_ context.Context, key string) (string, error) {
	v, ok := s.values[key]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

// noRevoker finds no session, so only the login gate refuses them.
type noRevoker struct{}

func (noRevoker) Find(context.Context, string, func(scim.LiveSession) bool) ([]scim.LiveSession, error) {
	return nil, nil
}
func (noRevoker) End(context.Context, string, []scim.LiveSession) (int, error) { return 0, nil }

// TestLoginResolverTrimsIssuer (F2): an issuer configured with a trailing "/" resolves the id the
// login path minted under the claims issuer (trimmed); without an issuer there is no resolver.
func TestLoginResolverTrimsIssuer(t *testing.T) {
	const minted = "01999999-0000-7000-8000-0000000000d1"
	d := &deps{cfg: config{oidcIssuer: "https://idp.example/"}, scimRevoker: noRevoker{},
		sessions: opaqueStore{values: map[string]string{identity.LoginPrincipalKey("https://idp.example", "00u1subject01"): minted}}}
	sd, err := d.scimHandlerDeps()
	if err != nil {
		t.Fatal(err)
	}
	if sd.Logins == nil {
		t.Fatal("no login resolver with an issuer configured")
	}
	if got, err := sd.Logins.LoginPrincipal(context.Background(), cascadeTenant, "00u1subject01"); err != nil || got != minted {
		t.Fatalf("resolved %q %v, want %s", got, err, minted)
	}
	if sd.Cascade != nil {
		t.Fatal("a cascade starter without Temporal or a database")
	}
	d.cfg.oidcIssuer = ""
	if sd, err = d.scimHandlerDeps(); err != nil || sd.Logins != nil {
		t.Fatalf("no issuer: resolver %v %v", sd.Logins, err)
	}
}
