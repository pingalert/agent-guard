//go:build integration

package sod

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestExecuteDoesNotBlockTheRecoveryItRuns: executing an approved kill_recovery
// calls the recovery target, which, while answering, locks that same change row in a
// transaction of its own (SELECT ... FOR UPDATE) and commits. Execute must not hold a lock on
// the change row across the executor call: the target's lock completes while execute waits for
// its answer, the change is executed exactly once, and a concurrent second execute of the same
// change neither re-runs the executor nor deadlocks.
func TestExecuteDoesNotBlockTheRecoveryItRuns(t *testing.T) {
	fx := mustFixture(t)
	tenant := "01900000-0000-7000-8000-0000000000a9"
	killID, agentID := "01900000-0000-7000-8000-0000000000e4", "01900000-0000-7000-8000-0000000000e5"
	var mu sync.Mutex
	var lockErrs []error
	var acks, reenables int
	var changeID string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/reenable") {
			mu.Lock()
			reenables++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		acks++
		id := changeID
		mu.Unlock()
		// The target locks the change row in its own transaction, with a bound far below the
		// 2-minute timeout a self-block would wait for.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := func() error {
			bound, err := tenancy.WithTenant(ctx, tenant)
			if err != nil {
				return err
			}
			tx, err := fx.app.BeginTx(bound, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if err = tenancy.BindTx(bound, tx); err != nil {
				return err
			}
			var got string
			if err = tx.QueryRowContext(bound, `SELECT id::text FROM sod_change_requests WHERE id = $1::uuid FOR UPDATE`, id).Scan(&got); err != nil {
				return err
			}
			return tx.Commit()
		}()
		mu.Lock()
		lockErrs = append(lockErrs, err)
		mu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	exec, err := NewHTTPExecutor(KindKillRecovery, target.URL, target.Client(), func(r *http.Request) error {
		r.Header.Set("Authorization", "Bearer workload")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, fx, WithExecutor(KindKillRecovery, exec))
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": killID, "scope": "agent", "scope_id": agentID}, "")
	mu.Lock()
	changeID = id
	mu.Unlock()
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, id, "approve"); code != http.StatusOK {
		t.Fatalf("change-approver approve = %d", code)
	}
	acts := WorkflowActivities{Service: h.svc}
	type result struct {
		outcome string
		err     error
	}
	results := make(chan result, 2)
	start := time.Now()
	for i := 0; i < 2; i++ {
		go func() {
			outcome, err := acts.ExecuteChange(context.Background(), tenant, id)
			results <- result{outcome, err}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case r := <-results:
			if r.err != nil || r.outcome != ExecExecuted {
				t.Fatalf("execute = %q %v", r.outcome, r.err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("execute blocked on the recovery it runs")
		}
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("execute took %v (waited on a lock)", elapsed)
	}
	mu.Lock()
	defer mu.Unlock()
	if acks != 1 || reenables != 1 || len(lockErrs) != 1 || lockErrs[0] != nil {
		t.Fatalf("acks %d reenables %d lock errors %v, want the target called once and its row lock taken", acks, reenables, lockErrs)
	}
	var state string
	if err := fx.admin.QueryRow(`SELECT execution_state FROM sod_change_requests WHERE id = $1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != ExecExecuted {
		t.Fatalf("change execution_state %q", state)
	}
}
