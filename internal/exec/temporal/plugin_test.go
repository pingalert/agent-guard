package temporal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/workflow"
)

const testTenant = "01890a5d-ac96-7b7c-8a3e-0123456789ab"

type fakeInspector struct {
	version    string
	versionErr error
	namespaces map[string]bool
	nsErr      error
	attrs      map[string]enumspb.IndexedValueType
	attrsErr   error
}

func healthyInspector() *fakeInspector {
	return &fakeInspector{
		version:    ServerVersion,
		namespaces: map[string]bool{"platform-local": true},
		attrs:      map[string]enumspb.IndexedValueType{SearchAttributeTenantID: enumspb.INDEXED_VALUE_TYPE_KEYWORD},
	}
}

func (f *fakeInspector) ServerVersion(context.Context) (string, error) {
	return f.version, f.versionErr
}
func (f *fakeInspector) NamespaceRegistered(_ context.Context, ns string) (bool, error) {
	return f.namespaces[ns], f.nsErr
}
func (f *fakeInspector) SearchAttributes(context.Context, string) (map[string]enumspb.IndexedValueType, error) {
	return f.attrs, f.attrsErr
}

// fakePoller records the calls the supervisor makes; it has no way to terminate or delete
// workflows, which is the point: disabling a pack only stops polling.
type fakePoller struct {
	mu         sync.Mutex
	registered []string
	started    bool
	stopped    bool
	startErr   error
	events     *[]string
}

func (p *fakePoller) RegisterWorkflowWithOptions(_ interface{}, opts workflow.RegisterOptions) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.registered = append(p.registered, opts.Name)
}
func (p *fakePoller) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.started = true
	*p.events = append(*p.events, "start")
	return p.startErr
}
func (p *fakePoller) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	*p.events = append(*p.events, "stop")
}

type harness struct {
	ents    kernel.Entitlements
	entsErr error
	pollers []*fakePoller
	events  []string
	sup     *Supervisor
	insp    *fakeInspector
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{ents: kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled, "dep.core": kernel.PackOff}, insp: healthyInspector()}
	h.sup = &Supervisor{
		Registry:  testRegistry(t),
		Namespace: "platform-local",
		Inspector: h.insp,
		Entitlements: func(context.Context) (kernel.Entitlements, error) {
			return h.ents, h.entsErr
		},
		NewPoller: func() (Poller, error) {
			p := &fakePoller{events: &h.events}
			h.pollers = append(h.pollers, p)
			return p, nil
		},
	}
	return h
}

func TestNamespaceForEnvironmentIsIsolated(t *testing.T) {
	for env, want := range map[string]string{"local": "platform-local", "ci": "platform-ci", "staging": "platform-staging", "prod-saas": "platform-prod-saas"} {
		if got, err := NamespaceFor(env); err != nil || got != want {
			t.Fatalf("NamespaceFor(%q) = %q, %v; want %q", env, got, err, want)
		}
	}
	for _, env := range []string{"", "prod", "Local", "airgap", "../local", "local ", "platform-local"} {
		if _, err := NamespaceFor(env); !errors.Is(err, ErrNamespaceMissing) {
			t.Fatalf("NamespaceFor(%q) error = %v, want ErrNamespaceMissing", env, err)
		}
	}
}

func TestPreflightFailsClosed(t *testing.T) {
	ctx := context.Background()
	if err := Preflight(ctx, healthyInspector(), "platform-local", ServerVersion); err != nil {
		t.Fatalf("healthy preflight: %v", err)
	}
	cases := map[string]struct {
		mutate func(*fakeInspector)
		ns     string
		want   error
	}{
		"server version mismatch":       {func(f *fakeInspector) { f.version = "1.31.2" }, "platform-local", ErrVersionMismatch},
		"server version lookup failure": {func(f *fakeInspector) { f.versionErr = errors.New("unavailable") }, "platform-local", ErrVersionMismatch},
		"missing namespace":             {func(f *fakeInspector) { f.namespaces = nil }, "platform-local", ErrNamespaceMissing},
		"namespace lookup failure":      {func(f *fakeInspector) { f.nsErr = errors.New("unavailable") }, "platform-local", ErrNamespaceMissing},
		"other environment namespace":   {func(*fakeInspector) {}, "platform-staging", ErrNamespaceMissing},
		"missing search attribute":      {func(f *fakeInspector) { f.attrs = map[string]enumspb.IndexedValueType{} }, "platform-local", ErrSearchAttributeMissing},
		"search attribute wrong type": {func(f *fakeInspector) {
			f.attrs = map[string]enumspb.IndexedValueType{SearchAttributeTenantID: enumspb.INDEXED_VALUE_TYPE_TEXT}
		}, "platform-local", ErrSearchAttributeMissing},
		"search attribute lookup failure": {func(f *fakeInspector) { f.attrsErr = errors.New("unavailable") }, "platform-local", ErrSearchAttributeMissing},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			insp := healthyInspector()
			tc.mutate(insp)
			if err := Preflight(ctx, insp, tc.ns, ServerVersion); !errors.Is(err, tc.want) {
				t.Fatalf("Preflight error = %v, want %v", err, tc.want)
			}
		})
	}
	if err := Preflight(ctx, nil, "platform-local", ServerVersion); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("nil inspector error = %v", err)
	}
}

func TestSupervisorRegistersOnlyEntitledWorkflows(t *testing.T) {
	h := newHarness(t)
	if err := h.sup.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !h.sup.Ready() || len(h.pollers) != 1 || !h.pollers[0].started {
		t.Fatalf("worker not ready/polling: ready=%v pollers=%d", h.sup.Ready(), len(h.pollers))
	}
	if got := strings.Join(h.pollers[0].registered, ","); got != "dep.studio.Review" {
		t.Fatalf("registered %q, want only the entitled dep.studio.Review", got)
	}
	// Unchanged entitlements do not restart polling.
	if err := h.sup.Reconcile(context.Background()); err != nil || len(h.pollers) != 1 || h.pollers[0].stopped {
		t.Fatalf("steady-state reconcile restarted worker: %v pollers=%d", err, len(h.pollers))
	}
	// A newly enabled pack re-registers into a fresh worker (the SDK cannot unregister).
	h.ents["dep.core"] = kernel.PackEnabled
	if err := h.sup.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(h.pollers) != 2 || !h.pollers[0].stopped || strings.Join(h.pollers[1].registered, ",") != "dep.core.Publish,dep.studio.Review" {
		t.Fatalf("plan change not applied: pollers=%d", len(h.pollers))
	}
	if strings.Join(h.events, ",") != "start,stop,start" {
		t.Fatalf("old worker must stop polling before the new one starts: %v", h.events)
	}
}

func TestSupervisorUnreadyOnNamedFailures(t *testing.T) {
	cases := map[string]struct {
		mutate func(*harness)
		want   error
	}{
		"entitlement lookup failure": {func(h *harness) { h.entsErr = errors.New("configmap unreadable") }, ErrEntitlementLookup},
		"entitlement invalid state":  {func(h *harness) { h.ents = kernel.Entitlements{PackID: "maybe"} }, ErrEntitlementLookup},
		"unknown workflow":           {func(h *harness) { h.sup.Workflows = []string{"dep.studio.Nope"} }, ErrUnknownWorkflow},
		"missing namespace":          {func(h *harness) { h.insp.namespaces = nil }, ErrNamespaceMissing},
		"missing search attribute":   {func(h *harness) { h.insp.attrs = nil }, ErrSearchAttributeMissing},
		"server version mismatch":    {func(h *harness) { h.insp.version = "1.33.0" }, ErrVersionMismatch},
		"worker start failure": {func(h *harness) {
			h.sup.NewPoller = func() (Poller, error) {
				p := &fakePoller{events: &h.events, startErr: errors.New("poll failed")}
				h.pollers = append(h.pollers, p)
				return p, nil
			}
		}, ErrNotReady},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			tc.mutate(h)
			err := h.sup.Reconcile(context.Background())
			if !errors.Is(err, tc.want) {
				t.Fatalf("Reconcile error = %v, want %v", err, tc.want)
			}
			if h.sup.Ready() {
				t.Fatal("worker reported ready after a failure")
			}
			for _, p := range h.pollers {
				if p.started && !p.stopped {
					t.Fatal("worker left polling after a failure")
				}
			}
		})
	}
	// Every named failure after a healthy start stops the running worker and drops readiness.
	after := map[string]struct {
		mutate func(*harness)
		want   error
	}{
		"entitlement lookup failure": {func(h *harness) { h.entsErr = errors.New("configmap unreadable") }, ErrEntitlementLookup},
		"entitlement invalid state":  {func(h *harness) { h.ents = kernel.Entitlements{PackID: "maybe"} }, ErrEntitlementLookup},
		"unknown workflow":           {func(h *harness) { h.sup.Workflows = []string{"dep.studio.Nope"} }, ErrUnknownWorkflow},
		"pack revoked": {func(h *harness) {
			h.ents = kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackOff}
		}, nil},
		"missing namespace":        {func(h *harness) { h.insp.namespaces = nil }, ErrNamespaceMissing},
		"missing search attribute": {func(h *harness) { h.insp.attrs = nil }, ErrSearchAttributeMissing},
		"server version mismatch":  {func(h *harness) { h.insp.version = "1.33.0" }, ErrVersionMismatch},
	}
	for name, tc := range after {
		t.Run("after healthy start/"+name, func(t *testing.T) {
			h := newHarness(t)
			if err := h.sup.Reconcile(context.Background()); err != nil || !h.sup.Ready() {
				t.Fatalf("healthy reconcile: %v", err)
			}
			tc.mutate(h)
			err := h.sup.Reconcile(context.Background())
			if (tc.want == nil && err != nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("Reconcile error = %v, want %v", err, tc.want)
			}
			if h.sup.Ready() || len(h.pollers) != 1 || !h.pollers[0].stopped {
				t.Fatalf("running worker must stop polling: ready=%v pollers=%d", h.sup.Ready(), len(h.pollers))
			}
		})
	}
}

func TestPackDisableStopsPollingBeforeScaleDown(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.sup.Reconcile(ctx); err != nil || !h.sup.Ready() {
		t.Fatalf("enabled reconcile: %v", err)
	}
	for _, off := range []kernel.Entitlements{
		{PackID: kernel.PackEnabled, "dep.studio": kernel.PackOff, "dep.core": kernel.PackOff},
		{PackID: kernel.PackOff, "dep.studio": kernel.PackEnabled},
	} {
		h.ents = off
		if err := h.sup.Reconcile(ctx); err != nil {
			t.Fatalf("pack-off reconcile is a clean idle state, got %v", err)
		}
		last := h.pollers[len(h.pollers)-1]
		if !last.stopped || h.sup.Ready() {
			t.Fatalf("pack off: stopped=%v ready=%v; polling must stop and readiness drop", last.stopped, h.sup.Ready())
		}
		if DesiredWorkloads(off, h.sup.Registry) != 0 {
			t.Fatal("desired workloads not zero with pack off")
		}
		// Re-enable starts a new worker against the same namespace; histories were never touched.
		h.ents = kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}
		if err := h.sup.Reconcile(ctx); err != nil || !h.sup.Ready() {
			t.Fatalf("re-enable: %v", err)
		}
	}
	if strings.Join(h.events, ",") != "start,stop,start,stop,start" {
		t.Fatalf("event order %v", h.events)
	}
}

func TestSupervisorRunStopsPollingOnShutdown(t *testing.T) {
	h := newHarness(t)
	ticks := make(chan struct{})
	results := make(chan error)
	h.sup.Ticks, h.sup.Reconciled = ticks, results
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.sup.Run(ctx) }()
	// Each receive from results proves that reconcile finished and Run is parked in select,
	// so the entitlement changes below never race a reconcile (no sleeps).
	if err := <-results; err != nil || !h.sup.Ready() {
		t.Fatalf("initial reconcile: %v", err)
	}
	h.ents = kernel.Entitlements{PackID: kernel.PackOff}
	ticks <- struct{}{}
	if err := <-results; err != nil || h.sup.Ready() || !h.pollers[0].stopped {
		t.Fatalf("pack-off tick: err=%v ready=%v", err, h.sup.Ready())
	}
	h.ents = kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}
	ticks <- struct{}{}
	if err := <-results; err != nil || !h.sup.Ready() {
		t.Fatalf("re-enable tick: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if h.sup.Ready() || len(h.pollers) != 2 || !h.pollers[1].stopped {
		t.Fatalf("shutdown must stop polling: ready=%v pollers=%d", h.sup.Ready(), len(h.pollers))
	}
}

type recordingExecutor struct {
	opts client.StartWorkflowOptions
	name interface{}
	n    int
}

func (r *recordingExecutor) ExecuteWorkflow(_ context.Context, opts client.StartWorkflowOptions, name interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	r.opts, r.name = opts, name
	r.n++
	return nil, nil
}

type tenantInput string

func (t tenantInput) WorkflowTenantID() string { return string(t) }

func TestStarterSetsTenantSearchAttributeOnEveryStart(t *testing.T) {
	exec := &recordingExecutor{}
	ents := kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}
	s := Starter{Executor: exec, TaskQueue: "platform-workflows", Registry: testRegistry(t), Entitlements: func(context.Context) (kernel.Entitlements, error) { return ents, nil }}
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(ctx, "dep.studio.Review", "review-1", tenantInput(testTenant)); err != nil {
		t.Fatalf("start: %v", err)
	}
	if exec.name != "dep.studio.Review" || exec.opts.TaskQueue != "platform-workflows" || exec.opts.ID != testTenant+"/review-1" {
		t.Fatalf("unexpected start options: %+v name=%v", exec.opts, exec.name)
	}
	got, ok := exec.opts.TypedSearchAttributes.GetKeyword(TenantIDKey)
	if !ok || got != testTenant || exec.opts.TypedSearchAttributes.Size() != 1 {
		t.Fatalf("TenantID search attribute = %q, %v", got, ok)
	}
}

func TestStarterFailsClosed(t *testing.T) {
	tenantCtx, _ := tenancy.WithTenant(context.Background(), testTenant)
	on := kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackEnabled}
	cases := map[string]struct {
		ctx      context.Context
		ents     kernel.Entitlements
		entsErr  error
		workflow string
		id       string
		input    TenantInput
		want     error
	}{
		"no tenant context":          {context.Background(), on, nil, "dep.studio.Review", "r", tenantInput(testTenant), tenancy.ErrTenantContextRequired},
		"input tenant mismatch":      {tenantCtx, on, nil, "dep.studio.Review", "r", tenantInput("01890a5d-ac96-7b7c-8a3e-000000000000"), ErrTenantMismatch},
		"nil input":                  {tenantCtx, on, nil, "dep.studio.Review", "r", nil, ErrTenantMismatch},
		"pack off":                   {tenantCtx, kernel.Entitlements{PackID: kernel.PackEnabled, "dep.studio": kernel.PackOff}, nil, "dep.studio.Review", "r", tenantInput(testTenant), ErrWorkflowNotEntitled},
		"temporal off":               {tenantCtx, kernel.Entitlements{PackID: kernel.PackOff, "dep.studio": kernel.PackEnabled}, nil, "dep.studio.Review", "r", tenantInput(testTenant), ErrWorkflowNotEntitled},
		"unknown workflow":           {tenantCtx, on, nil, "dep.studio.Nope", "r", tenantInput(testTenant), ErrUnknownWorkflow},
		"entitlement lookup failure": {tenantCtx, nil, errors.New("down"), "dep.studio.Review", "r", tenantInput(testTenant), ErrEntitlementLookup},
		"empty workflow id":          {tenantCtx, on, nil, "dep.studio.Review", "", tenantInput(testTenant), ErrInvalidWorkflowID},
		"traversal workflow id":      {tenantCtx, on, nil, "dep.studio.Review", "../x", tenantInput(testTenant), ErrInvalidWorkflowID},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			exec := &recordingExecutor{}
			s := Starter{Executor: exec, TaskQueue: "q", Registry: testRegistry(t), Entitlements: func(context.Context) (kernel.Entitlements, error) { return tc.ents, tc.entsErr }}
			if _, err := s.Start(tc.ctx, tc.workflow, tc.id, tc.input); !errors.Is(err, tc.want) {
				t.Fatalf("Start error = %v, want %v", err, tc.want)
			}
			if exec.n != 0 {
				t.Fatal("workflow started despite failure")
			}
		})
	}
}

func TestEntitlementFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", `{"exec.temporal":"enabled","dep.studio":"off"}`)
	ents, err := EntitlementFile(good)(context.Background())
	if err != nil || ents[PackID] != kernel.PackEnabled || ents["dep.studio"] != kernel.PackOff || len(ents) != 2 {
		t.Fatalf("good file: %v, %v", ents, err)
	}
	for name, path := range map[string]string{
		"missing":        filepath.Join(dir, "missing.json"),
		"malformed":      write("bad.json", `{"exec.temporal":`),
		"not an object":  write("arr.json", `["exec.temporal"]`),
		"unknown state":  write("state.json", `{"exec.temporal":"on"}`),
		"non-string":     write("num.json", `{"exec.temporal":true}`),
		"empty pack id":  write("empty.json", `{"":"enabled"}`),
		"trailing data":  write("trail.json", `{"exec.temporal":"enabled"} {}`),
		"duplicate pack": write("dup.json", `{"exec.temporal":"off","exec.temporal":"enabled"}`),
	} {
		if _, err := EntitlementFile(path)(context.Background()); !errors.Is(err, ErrEntitlementLookup) {
			t.Fatalf("%s: error = %v, want ErrEntitlementLookup", name, err)
		}
	}
}
