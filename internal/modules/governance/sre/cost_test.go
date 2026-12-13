package sre

import (
	"errors"
	"math"
	"testing"
)

const (
	orgA   = "01999999-0000-7000-8000-0000000000b1"
	orgB   = "01999999-0000-7000-8000-0000000000b2"
	agentA = "01999999-0000-7000-8000-0000000000c1"
	agentB = "01999999-0000-7000-8000-0000000000c2"
	runA1  = "01999999-0000-7000-8000-0000000000d1"
	runA2  = "01999999-0000-7000-8000-0000000000d2"
)

// TestCostHierarchySumsExact proves org->agent->run sums are exact integer aggregations
// with no double counting, and that tenant (org) boundaries are respected within the same
// in-memory slice (the Postgres RLS boundary is proven separately by the integration test).
func TestCostHierarchySumsExact(t *testing.T) {
	rollups := []CostRollup{
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: 1_000_000},
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: 500_000}, // a second ledger entry for the same run
		{OrgID: orgA, AgentID: agentA, RunID: runA2, Micros: 2_000_000},
		{OrgID: orgA, AgentID: agentB, RunID: runA1, Micros: 3_000_000},
		{OrgID: orgB, AgentID: agentA, RunID: runA1, Micros: 999_000_000}, // must never leak into org A's sums
	}

	run, err := SumRun(rollups, orgA, agentA, runA1)
	if err != nil || run != 1_500_000 {
		t.Fatalf("SumRun = %d, %v, want 1500000", run, err)
	}
	agent, err := SumAgent(rollups, orgA, agentA)
	if err != nil || agent != 3_500_000 {
		t.Fatalf("SumAgent = %d, %v, want 3500000 (1500000 run1 + 2000000 run2)", agent, err)
	}
	org, err := SumOrg(rollups, orgA)
	if err != nil || org != 6_500_000 {
		t.Fatalf("SumOrg = %d, %v, want 6500000 (agentA 3500000 + agentB 3000000)", org, err)
	}
	if orgBTotal, err := SumOrg(rollups, orgB); err != nil || orgBTotal != 999_000_000 {
		t.Fatalf("SumOrg(orgB) = %d, %v, want 999000000 isolated from orgA", orgBTotal, err)
	}
}

// TestCostSumFailsClosedOnNegativeMicros proves a negative ledger value is never silently
// under/over-counted: the sum is either exact or an error.
func TestCostSumFailsClosedOnNegativeMicros(t *testing.T) {
	rollups := []CostRollup{{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: -1}}
	if _, err := SumOrg(rollups, orgA); !errors.Is(err, ErrInvalidCost) {
		t.Fatalf("negative micros accepted: %v", err)
	}
}

// TestCostSumFailsClosedOnOverflow proves the overflow fix holds: a
// running total that would overflow int64 (previously wrapping to a negative number with a
// nil error, silently corrupting the hierarchy sum) is instead reported as ErrInvalidCost.
func TestCostSumFailsClosedOnOverflow(t *testing.T) {
	rollups := []CostRollup{
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: math.MaxInt64},
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: 1},
	}
	if total, err := SumOrg(rollups, orgA); !errors.Is(err, ErrInvalidCost) {
		t.Fatalf("SumOrg(MaxInt64, 1) = %d, %v, want ErrInvalidCost (overflow) not a silently wrapped negative total", total, err)
	}
	if total, err := SumAgent(rollups, orgA, agentA); !errors.Is(err, ErrInvalidCost) {
		t.Fatalf("SumAgent(MaxInt64, 1) = %d, %v, want ErrInvalidCost", total, err)
	}
	if total, err := SumRun(rollups, orgA, agentA, runA1); !errors.Is(err, ErrInvalidCost) {
		t.Fatalf("SumRun(MaxInt64, 1) = %d, %v, want ErrInvalidCost", total, err)
	}
	// The exact boundary (a total that fits exactly at MaxInt64) must still succeed.
	exact := []CostRollup{
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: math.MaxInt64 - 1},
		{OrgID: orgA, AgentID: agentA, RunID: runA1, Micros: 1},
	}
	if total, err := SumOrg(exact, orgA); err != nil || total != math.MaxInt64 {
		t.Fatalf("SumOrg at the exact MaxInt64 boundary = %d, %v, want %d, nil", total, err, int64(math.MaxInt64))
	}
}

func TestHashOrgIDIsBoundedAndDeterministic(t *testing.T) {
	a := HashOrgID(orgA)
	b := HashOrgID(orgA)
	c := HashOrgID(orgB)
	if a != b {
		t.Fatalf("HashOrgID not deterministic: %s != %s", a, b)
	}
	if a == c {
		t.Fatalf("HashOrgID collided across distinct orgs")
	}
	if len(a) != 16 {
		t.Fatalf("HashOrgID length = %d, want a bounded 16 hex chars", len(a))
	}
	if a == orgA {
		t.Fatal("HashOrgID leaked the raw org id")
	}
}
