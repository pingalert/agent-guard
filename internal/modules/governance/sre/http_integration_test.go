//go:build integration

package sre

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestCostRollupStore: Store.Rollup against PostgreSQL 18.6 as the
// non-BYPASSRLS application role: the run's ledger rows are summed for its one agent, another
// tenant's run is ErrNotFound under RLS, and a run whose rows name two agents fails closed.
func TestCostRollupStore(t *testing.T) {
	fx := mustFixture(t)
	store := Store{DB: fx.app}
	// Own tenants: the package fixture database is shared, and TestSyntheticRunawayTriggersKillRecommendation sums the
	// whole org of the package's first tenant.
	const (
		ownTenant   = "01999999-0000-7000-8000-0000000005a1"
		otherTenant = "01999999-0000-7000-8000-0000000005b1"
		agent       = "01999999-0000-7000-8000-00000000c501"
		otherAgent  = "01999999-0000-7000-8000-00000000c502"
		run         = "01999999-0000-7000-8000-00000000e501"
		ambiguous   = "01999999-0000-7000-8000-00000000e502"
		unknown     = "01999999-0000-7000-8000-00000000e5ff"
	)
	base := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	recordEvents(t, store, ownTenant, agent, run, []costEventFixture{{Micros: 1200}, {Micros: 34, OffsetSeconds: 5}}, base, "rollup-sum")
	recordEvents(t, store, ownTenant, agent, ambiguous, []costEventFixture{{Micros: 10}}, base, "rollup-amb-1")
	recordEvents(t, store, ownTenant, otherAgent, ambiguous, []costEventFixture{{Micros: 20}}, base, "rollup-amb-2")
	ctx := context.Background()
	t.Run("sum", func(t *testing.T) {
		got, err := store.Rollup(ctx, fx.app, ownTenant, run)
		if err != nil {
			t.Fatal(err)
		}
		if got != (CostRollup{OrgID: ownTenant, AgentID: agent, RunID: run, Micros: 1234}) {
			t.Fatalf("rollup %+v", got)
		}
	})
	t.Run("foreign", func(t *testing.T) {
		if _, err := store.Rollup(ctx, fx.app, otherTenant, run); !errors.Is(err, ErrNotFound) {
			t.Fatalf("another tenant's run = %v, want ErrNotFound", err)
		}
		if _, err := store.Rollup(ctx, fx.app, ownTenant, unknown); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown run = %v, want ErrNotFound", err)
		}
		if _, err := store.Rollup(ctx, fx.app, ownTenant, "not-a-run"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("malformed run = %v, want ErrNotFound", err)
		}
	})
	t.Run("ambiguous", func(t *testing.T) {
		if got, err := store.Rollup(ctx, fx.app, ownTenant, ambiguous); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("two agents for one run = %+v %v, want ErrUnavailable", got, err)
		}
	})
}
