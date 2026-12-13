package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"

	"go.temporal.io/sdk/client"
)

// hybridSchedules is a fake Temporal ScheduleClient (qualify.ScheduleClient shape).
type hybridSchedules struct {
	created   []client.ScheduleOptions
	createErr error
}

func (f *hybridSchedules) Create(_ context.Context, o client.ScheduleOptions) (client.ScheduleHandle, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.created = append(f.created, o)
	return nil, nil
}

func (f *hybridSchedules) GetHandle(context.Context, string) client.ScheduleHandle { return nil }

// forgetHybridOnCleanup drops d from the process-wide per-deps hybrid map (hybridByDeps) when
// t ends, so a test's composition does not outlive it and no entry is shared with a later test
//.
func forgetHybridOnCleanup(t *testing.T, d *deps) {
	t.Helper()
	t.Cleanup(func() { hybridByDeps.Delete(d) })
}

// TestForgetHybridOnCleanup: the helper empties the per-deps map at cleanup.
func TestForgetHybridOnCleanup(t *testing.T) {
	d := &deps{}
	t.Run("populate", func(t *testing.T) {
		forgetHybridOnCleanup(t, d)
		hybridByDeps.Store(d, &hybridComposition{})
	})
	if _, ok := hybridByDeps.Load(d); ok {
		t.Fatal("hybridByDeps entry survived cleanup")
	}
}

func hybridComposed(t *testing.T, sc *hybridSchedules) (*composition, *deps, *entDriver) {
	t.Helper()
	return testComposition(t, func(d *deps) {
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "admins"))
		if sc != nil {
			d.temporal = &temporalDeps{schedules: sc, taskQueue: "platform-workflows"}
		}
	})
}

// TestRetentionEnsuredOnRegistration (control-api side): the registry is mounted with the
// post-commit adapter over the Temporal ScheduleClient, and the adapter ensures exactly one
// schedule with the data plane's id on the worker queue. Registry error responses (pack off,
// invalid body) ensure nothing. The registration path itself (201 ensures, errors do not) is
// pinned in internal/modules/governance/hybrid (same test name).
func TestRetentionEnsuredOnRegistration(t *testing.T) {
	sc := &hybridSchedules{}
	comp, d, ents := hybridComposed(t, sc)
	hc, err := d.hybrid()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := d.hybrid(); again != hc {
		t.Fatal("registry and data-plane routes must share one hybrid service")
	}
	if hc.retention.schedules != sc {
		t.Fatalf("retention adapter not wired to the Temporal schedule client: %T", hc.retention.schedules)
	}
	if h := comp.mounted["modules/governance/hybrid.NewRegistryHandler"]; h == nil {
		t.Fatal("hybrid registry not mounted")
	}
	// Error responses ensure nothing: pack off (404), then pack on with an invalid body (400).
	post := func(body string) int {
		r := sessionRequest(http.MethodPost, "/v1/hybrid/dataplanes", body, csrfA)
		r.Header.Set("Idempotency-Key", "reg-1")
		return do(comp.handler, r).Code
	}
	if code := post(`{"dataplane_id":"edge-eu-1","display_name":"EU"}`); code != http.StatusNotFound {
		t.Fatalf("pack off = %d", code)
	}
	ents.set(tenantA, string(packAgpHybrid), "enabled")
	if code := post(`{"dataplane_id":"a/b","display_name":"EU"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid body = %d", code)
	}
	if len(sc.created) != 0 {
		t.Fatalf("error responses ensured %+v", sc.created)
	}
	if err := hc.retention.Ensure(context.Background(), tenantA, "edge-eu-1"); err != nil {
		t.Fatal(err)
	}
	if len(sc.created) != 1 || sc.created[0].ID != hybridretention.ScheduleID(tenantA, "edge-eu-1") {
		t.Fatalf("created %+v", sc.created)
	}
	action, ok := sc.created[0].Action.(*client.ScheduleWorkflowAction)
	if !ok || action.Workflow != hybridretention.WorkflowName || action.TaskQueue != "platform-workflows" ||
		action.Args[0] != (hybridretention.Input{TenantID: tenantA, DataplaneID: "edge-eu-1"}) || sc.created[0].Spec.Intervals[0].Every != time.Hour {
		t.Fatalf("schedule %+v", sc.created[0])
	}
	if got := metricValue(t, d.metrics, "hybrid_retention_ensure_failures_total", "", ""); got != 0 {
		t.Fatalf("failures = %v", got)
	}
	if !metricPresent(t, d.metrics, "hybrid_dataplanes_stale") {
		t.Fatal("hybrid_dataplanes_stale not registered")
	}
}

// TestRetentionEnsureFailureSelfHeals (control-api side): a failed ensure (Temporal error or no
// schedule client) returns the error to the module, which leaves the response unchanged and
// retention_ensured_at NULL, and increments hybrid_retention_ensure_failures_total; the next
// ensure for that data plane succeeds without another increment.
func TestRetentionEnsureFailureSelfHeals(t *testing.T) {
	sc := &hybridSchedules{createErr: errors.New("frontend unavailable")}
	_, d, _ := hybridComposed(t, sc)
	hc, err := d.hybrid()
	if err != nil {
		t.Fatal(err)
	}
	if err := hc.retention.Ensure(context.Background(), tenantA, "edge-eu-1"); err == nil {
		t.Fatal("ensure failure swallowed")
	}
	if got := metricValue(t, d.metrics, "hybrid_retention_ensure_failures_total", "", ""); got != 1 {
		t.Fatalf("failures = %v", got)
	}
	sc.createErr = nil
	if err := hc.retention.Ensure(context.Background(), tenantA, "edge-eu-1"); err != nil || len(sc.created) != 1 {
		t.Fatalf("retry: %v %+v", err, sc.created)
	}
	if got := metricValue(t, d.metrics, "hybrid_retention_ensure_failures_total", "", ""); got != 1 {
		t.Fatalf("failures after success = %v", got)
	}
	// Without Temporal the adapter fails closed and counts.
	_, d2, _ := hybridComposed(t, nil)
	hc2, err := d2.hybrid()
	if err != nil {
		t.Fatal(err)
	}
	if err := hc2.retention.Ensure(context.Background(), tenantA, "edge-eu-1"); !errors.Is(err, errNoHybridSchedules) {
		t.Fatalf("no temporal: %v", err)
	}
	if got := metricValue(t, d2.metrics, "hybrid_retention_ensure_failures_total", "", ""); got != 1 {
		t.Fatalf("failures without temporal = %v", got)
	}
}

// TestHybridCompositionSettings: invalid HYBRID_* settings are start errors; the retention
// queue follows HYBRID_RETENTION_TASK_QUEUE, else TEMPORAL_TASK_QUEUE; the data-plane group
// mounts the hybrid handler on the shared service.
func TestHybridCompositionSettings(t *testing.T) {
	_, d, _ := hybridComposed(t, &hybridSchedules{})
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, bad := range []map[string]string{
		{"HYBRID_RETENTION_INTERVAL": "1m"}, {"HYBRID_RETENTION_INTERVAL": "48h"}, {"HYBRID_RETENTION_INTERVAL": "x"},
		{"HYBRID_RETENTION_TASK_QUEUE": "Bad Queue"}, {"HYBRID_HEARTBEAT_MIN_INTERVAL": "0s"}, {"HYBRID_STALE_AFTER": "5s"},
	} {
		if _, err := newHybridComposition(d, env(bad)); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	hc, err := newHybridComposition(d, env(map[string]string{"HYBRID_RETENTION_TASK_QUEUE": "hybrid-retention", "HYBRID_RETENTION_INTERVAL": "30m"}))
	if err != nil || hc.retention.cfg.TaskQueue != "hybrid-retention" || hc.retention.cfg.Interval != 30*time.Minute {
		t.Fatalf("override: %v %+v", err, hc.retention.cfg)
	}
	hc, err = newHybridComposition(d, env(nil))
	if err != nil || hc.retention.cfg.TaskQueue != "platform-workflows" {
		t.Fatalf("default queue: %v %+v", err, hc.retention.cfg)
	}
	keyFile := filepath.Join(t.TempDir(), "cursor-key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newHybridComposition(d, env(map[string]string{"CONTROL_API_HYBRID_CURSOR_KEY_FILE": keyFile})); err != nil {
		t.Fatal(err)
	}
	handlers := map[string]http.Handler{}
	if err := mountDataplane(d, handlers); err != nil {
		t.Fatal(err)
	}
	if handlers["modules/governance/hybrid.NewDataplaneHandler"] == nil {
		t.Fatal("data-plane hybrid handler not mounted")
	}
	if handlers["modules/governance/hybrid.NewResultHandler"] == nil {
		t.Fatal("data-plane hybrid result handler not mounted")
	}
	// appends the bundle fetch and kill snapshot entries after N1's, and
	// the work-result route after those.
	if len(dataplaneInventory) != 4 || dataplaneInventory[3].Routes[0] != "POST /v1/hybrid/work-results" || len(dataplaneInventory[0].Routes) != 2 ||
		dataplaneInventory[0].Routes[0] != "POST /v1/hybrid/work-pull" || dataplaneInventory[0].Routes[1] != "POST /v1/hybrid/heartbeat" {
		t.Fatalf("data-plane inventory %+v", dataplaneInventory)
	}
}
