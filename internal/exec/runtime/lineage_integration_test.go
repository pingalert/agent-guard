//go:build integration

package runtime_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/noop"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// recordingAdapter is the noop adapter that keeps every run its Start is handed.
type recordingAdapter struct {
	runtime.Adapter
	mu   sync.Mutex
	runs []runtime.AgentRun
}

func (r *recordingAdapter) Start(ctx context.Context, run runtime.AgentRun) error {
	r.mu.Lock()
	r.runs = append(r.runs, run)
	r.mu.Unlock()
	return r.Adapter.Start(ctx, run)
}

func (r *recordingAdapter) started() []runtime.AgentRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]runtime.AgentRun(nil), r.runs...)
}

func lineageOf(run runtime.AgentRun) [4]string {
	var out [4]string
	if run.ParentRunID != nil {
		out[0] = string(*run.ParentRunID)
	}
	if run.RootRunID != nil {
		out[1] = string(*run.RootRunID)
	}
	if run.PeerCallID != nil {
		out[2] = *run.PeerCallID
	}
	if run.HopTokenID != nil {
		out[3] = *run.HopTokenID
	}
	return out
}

// TestRunStoreReadsLineage: the runtime store reads a child's lineage through
// Get, Settle and the lease renewal, and an adopted child reaches its adapter with it.
func TestRunStoreReadsLineage(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustTenant(t)
	agent, version := mustUUID(t), mustUUID(t)
	seedAgentVersionOf(t, fx.app, tenant, agent, version)
	peerCall := mustUUID(t)
	if _, err := fx.admin.Exec(`INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability, environment,
		trust_tier, chain_depth, state, created_at, expires_at, idempotency_key, source_kind, source_id)
		VALUES ($1,$2,$3,$4,$5,'support.lookup','local','internal',2,'active',now(),now() + interval '1 hour',$6,'delegation',$7)`,
		peerCall, tenant, mustUUID(t), agent, principal, "peer-"+peerCall, mustUUID(t)); err != nil {
		t.Fatal(err)
	}
	root := insertRun(t, fx, tenant, version, "lineage-root", "")
	child := insertRun(t, fx, tenant, version, "lineage-child", "parent_run_id, peer_call_id", string(root), peerCall)
	want := [4]string{string(root), string(root), peerCall, ""}

	store := runtime.NewPostgresRunStore(fx.app)
	ctx := actorContext(t, tenant)
	for name, read := range map[string]func(types.AgentRunID) (runtime.AgentRun, error){
		"Get":    func(id types.AgentRunID) (runtime.AgentRun, error) { return store.Get(ctx, id) },
		"Settle": func(id types.AgentRunID) (runtime.AgentRun, error) { return store.Settle(ctx, id) },
	} {
		got, err := read(child)
		if err != nil {
			t.Fatalf("%s child: %v", name, err)
		}
		if lineageOf(got) != want || got.HopTokenID != nil {
			t.Fatalf("%s child lineage = %v, want %v", name, lineageOf(got), want)
		}
		got, err = read(root)
		if err != nil {
			t.Fatalf("%s root: %v", name, err)
		}
		if got.ParentRunID != nil || got.RootRunID != nil || got.PeerCallID != nil || got.HopTokenID != nil {
			t.Fatalf("%s root lineage = %v", name, lineageOf(got))
		}
	}

	leases := runtime.NewPostgresLeaseStore(fx.app)
	epoch, err := leases.Claim(ctx, child, leaseSupA, time.Minute)
	if err != nil {
		t.Fatalf("claim child: %v", err)
	}
	renewed, err := leases.Renew(ctx, child, leaseSupA, epoch, time.Minute)
	if err != nil {
		t.Fatalf("renew child: %v", err)
	}
	if lineageOf(renewed) != want {
		t.Fatalf("renewed child lineage = %v, want %v", lineageOf(renewed), want)
	}

	// Adopt: the adapter is handed the run Settle read, with its lineage.
	adopted := insertRun(t, fx, tenant, version, "lineage-adopted", "parent_run_id", string(root))
	recorder := &recordingAdapter{}
	registry := runtime.NewRegistry()
	if err = registry.Register("recording", func() (runtime.Adapter, error) {
		inner, err := noop.New()
		recorder.Adapter = inner
		return recorder, err
	}); err != nil {
		t.Fatal(err)
	}
	m, err := registry.NewManager("recording", store, runtime.WithPack(packOn))
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Adopt(ctx, runtime.AgentRun{ID: adopted, TenantID: types.TenantID(tenant), State: runtime.RunRunning}); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	runs := recorder.started()
	if len(runs) != 1 || runs[0].ID != adopted || lineageOf(runs[0]) != [4]string{string(root), string(root), "", ""} {
		t.Fatalf("adapter was handed %+v", runs)
	}
	if err = m.Cancel(ctx, runtime.CancelRequest{TenantID: types.TenantID(tenant), RunID: adopted, IdempotencyKey: "lineage-adopted-cancel"}); err != nil {
		t.Fatalf("cancel adopted: %v", err)
	}
	m.Wait()
}

func mustUUID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustTenant(t *testing.T) string { return mustUUID(t) }
