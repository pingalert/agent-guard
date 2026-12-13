//go:build integration

package tenancy_test

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/metering"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestLifecycleNotifyAfterCommit: a lifecycle with WithLifecycleNotify calls it once per state
// transition, its replay included, with the tenant's id and after the commit (the state another connection
// reads then is the new one); a refused transition, a forbidden caller and a legal-hold change notify
// nothing. LifecycleStateTx reads the committed state and change time of the bound tenant and does not find
// another tenant's row.
func TestLifecycleNotifyAfterCommit(t *testing.T) {
	fx := mustLifecycleFixture(t)
	tenant := onboard(t, fx, "notify-tenant")
	other := onboard(t, fx, "notify-other")
	type note struct{ id, state string }
	var mu sync.Mutex
	var notes []note
	store, err := tenancy.NewPostgres(fx.app, tenancy.TopologyPooled)
	if err != nil {
		t.Fatal(err)
	}
	h := tenancy.NewLifecycleHandler(tenancy.NewLifecycle(fx.app, store, metering.Journal{}, tenancy.WithLifecycleNotify(func(_ context.Context, id string) {
		var state string
		if err := fx.admin.QueryRow("SELECT state FROM tenants WHERE id=$1", id).Scan(&state); err != nil {
			state = "unread: " + err.Error()
		}
		mu.Lock()
		defer mu.Unlock()
		notes = append(notes, note{id, state})
	})))
	call := func(role, key, path, body string, want int) {
		t.Helper()
		rec := serve(t, h, actorCtx(t, tenant.ID, role, key), http.MethodPost, "/api/v1/tenants/"+tenant.ID+path, body)
		if rec.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", path, key, rec.Code, rec.Body.String(), want)
		}
	}
	expect := func(step string, want ...note) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(notes) != len(want) {
			t.Fatalf("%s: notes = %+v, want %+v", step, notes, want)
		}
		for i := range want {
			if notes[i] != want[i] {
				t.Fatalf("%s: notes = %+v, want %+v", step, notes, want)
			}
		}
	}
	stateOf := func(bound, id string) (tenancy.TenantLifecycleState, time.Time, bool) {
		t.Helper()
		var state tenancy.TenantLifecycleState
		var at time.Time
		var found bool
		if err := withTenantTx(fx.app, bound, func(tx *sql.Tx) error {
			var err error
			state, at, found, err = tenancy.LifecycleStateTx(context.Background(), tx, id, true)
			return err
		}); err != nil {
			t.Fatalf("LifecycleStateTx: %v", err)
		}
		return state, at, found
	}

	suspend := nextKey("notify-suspend")
	call("admin", suspend, "/suspend", "", http.StatusOK)
	expect("suspend", note{tenant.ID, "suspended"})
	call("admin", suspend, "/suspend", "", http.StatusOK)
	expect("replayed suspend", note{tenant.ID, "suspended"}, note{tenant.ID, "suspended"})
	call("admin", nextKey("notify-suspend-again"), "/suspend", "", http.StatusPreconditionFailed)
	call("operator", nextKey("notify-forbidden"), "/resume", "", http.StatusForbidden)
	call("admin", nextKey("notify-hold"), "/legal-hold", `{"held":true,"reason":"notify test hold"}`, http.StatusOK)
	expect("refused, forbidden and legal hold", note{tenant.ID, "suspended"}, note{tenant.ID, "suspended"})

	var changed time.Time
	if err := fx.admin.QueryRow("SELECT state_changed_at FROM tenants WHERE id=$1", tenant.ID).Scan(&changed); err != nil {
		t.Fatal(err)
	}
	if state, at, found := stateOf(tenant.ID, tenant.ID); state != tenancy.LifecycleSuspended || !found || !at.Equal(changed) || at.Location() != time.UTC {
		t.Fatalf("LifecycleStateTx = %s %v %v, want suspended at %v", state, at, found, changed)
	}
	if state, _, found := stateOf(tenant.ID, other.ID); found || state != "" {
		t.Fatalf("another tenant's row read: %s %v", state, found)
	}

	call("admin", nextKey("notify-resume"), "/resume", "", http.StatusOK)
	expect("resume", note{tenant.ID, "suspended"}, note{tenant.ID, "suspended"}, note{tenant.ID, "active"})
	if state, _, found := stateOf(tenant.ID, tenant.ID); state != tenancy.LifecycleActive || !found {
		t.Fatalf("after resume LifecycleStateTx = %s %v", state, found)
	}
}
