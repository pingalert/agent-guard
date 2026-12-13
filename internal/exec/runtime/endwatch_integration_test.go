//go:build integration

package runtime_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
)

// endWatchRun is the run this file starts; its row is removed again when the test ends, so the
// package's later tests (which count every agent_runs row) see the database as before.
const endWatchRun = "01999999-0000-7000-8000-0000000000e7"

// TestEndWatchStopsRunCancelledByAnotherManager: two Managers, each over its own
// noop adapter, share one Postgres run store. A run started (and so supervised) by A and
// cancelled through B is stopped by A's end watch; tenant B's Cancel through B is ErrNotFound and
// stops nothing.
func TestEndWatchStopsRunCancelledByAnotherManager(t *testing.T) {
	fx := mustFixture(t)
	start, _ := loadFixture(t)
	tenantA := string(start.Start.TenantID)
	seedAgentVersion(t, fx.app, tenantA, string(start.Start.AgentVersionID))
	t.Cleanup(func() {
		if _, err := fx.admin.Exec("DELETE FROM agent_runs WHERE id = $1", endWatchRun); err != nil {
			t.Errorf("remove the end-watch run: %v", err)
		}
	})

	var mu sync.Mutex
	var observed []string
	observe := func(result string) {
		mu.Lock()
		defer mu.Unlock()
		observed = append(observed, result)
	}
	results := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), observed...)
	}
	const tick = 50 * time.Millisecond
	newManager := func(store runtime.RunStore, opts ...runtime.Option) *runtime.Manager {
		registry := runtime.NewRegistry()
		if err := registry.Register(noop.Name, noop.New); err != nil {
			t.Fatal(err)
		}
		m, err := registry.NewManager(noop.Name, store, append([]runtime.Option{runtime.WithPack(packOn)}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a := newManager(runtime.NewPostgresRunStore(fx.app, runtime.WithStoreIDs(sequence(endWatchRun))), runtime.WithEndWatch(tick, observe))
	b := newManager(runtime.NewPostgresRunStore(fx.app))

	ctxA := actorContext(t, tenantA)
	req := start.Start
	req.IdempotencyKey = "runtime-endwatch-start"
	run, err := a.Start(ctxA, req)
	if err != nil {
		t.Fatal(err)
	}
	if run.ID != endWatchRun {
		t.Fatalf("run = %+v", run)
	}
	events, err := a.Events(ctxA, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	stillRunning := func(when string) {
		t.Helper()
		if got := results(); len(got) != 0 {
			t.Fatalf("%s: observer = %v, want nothing", when, got)
		}
		current, err := a.Get(ctxA, run.ID)
		if err != nil || current.State != runtime.RunRunning {
			t.Fatalf("%s: run = %+v, %v", when, current, err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	stillRunning("before any cancel")

	// Another tenant cannot commit the end, so the supervisor stops nothing.
	foreign := runtime.CancelRequest{TenantID: tenantB, RunID: run.ID, Reason: "operator", IdempotencyKey: "runtime-endwatch-foreign"}
	if err = b.Cancel(actorContext(t, tenantB), foreign); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("foreign cancel = %v", err)
	}
	time.Sleep(5 * tick)
	stillRunning("after the foreign cancel")

	// The run's own tenant cancels it through B: B's adapter does not know the run; A stops it.
	if err = b.Cancel(ctxA, runtime.CancelRequest{TenantID: run.TenantID, RunID: run.ID, Reason: "operator", IdempotencyKey: "runtime-endwatch-cancel"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { a.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("A's supervisor did not return: the run cancelled through B kept running on A")
	}
	var rest []string
	for event := range events {
		rest = append(rest, string(event.Type))
	}
	if len(rest) == 0 || rest[len(rest)-1] != string(runtime.EventCancelled) {
		t.Fatalf("A's stream = %v, want it to end with run.cancelled", rest)
	}
	if got := results(); len(got) != 1 || got[0] != runtime.EndWatchStopped {
		t.Fatalf("observer = %v, want [stopped]", got)
	}
	ended, err := a.Get(ctxA, run.ID)
	if err != nil || ended.State != runtime.RunCancelled {
		t.Fatalf("stored run = %+v, %v", ended, err)
	}
	if err = assertPersisted(fx.app, tenantA, ended, runtime.RunCancelled, "runtime-endwatch-cancel", start.Expect.CancelEventType, "agp.agent.run.end"); err != nil {
		t.Fatal(err)
	}
}
