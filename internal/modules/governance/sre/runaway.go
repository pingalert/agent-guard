// Package sre is the agp.sre agent SRE pack: SLOs, a runaway detector
// (loop count, cost spike) that only RECOMMENDS a kill, and the org->agent->run cost
// hierarchy. It never engages a kill itself: internal/shared/kill remains
// the sole fabric-resident kill switch, reached only through an operator's POST /v1/kill.
// This package consumes kill's Scope/ValidScopeID types by reference (a recommendation
// names the kill scope an operator would act on) and never calls the kill HTTP route or
// kill.Service.
package sre

import (
	"errors"
	"math"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// ErrInvalidStats reports RunStats this package cannot classify (spec "fail closed on
// malformed stats"): a missing agent_run_id, a negative counter, or a non-positive window.
// The detector never treats malformed telemetry as "no runaway" (that would fail open);
// Recommend (recommend.go) turns this error into a recommendation instead of a silent skip.
var ErrInvalidStats = errors.New("sre: invalid run stats")

// LoopCountThreshold is the exact spec boundary: loop_count >= 50 recommends a kill.
const LoopCountThreshold = 50

// CostSpikeMultiplier is the exact spec boundary: in-window cost >= 3x the prior window
// recommends a kill.
const CostSpikeMultiplier = 3

// RunStats is one agent run's telemetry snapshot for one evaluation window. LoopCount and
// CostMicros (the in-window cost) are the spec's literal RunStats fields
// (`RunStats{loop_count,cost_micros,window_s}`); PriorWindowCostMicros is additive to that
// field list (like KillRecord.ID is additive to its spec list in internal/shared/kill) —
// the spec's own comparison rule ("in-window cost is >=3x the prior window") is otherwise
// unrepresentable from a single window's cost alone.
type RunStats struct {
	AgentRunID            string `json:"agent_run_id"`
	LoopCount             int64  `json:"loop_count"`
	CostMicros            int64  `json:"cost_micros"`
	PriorWindowCostMicros int64  `json:"prior_window_cost_micros"`
	WindowSeconds         int64  `json:"window_s"`
}

// Trigger reports which of the two independent runaway signals fired.
type Trigger struct {
	LoopCount bool
	CostSpike bool
}

// Any reports whether either signal fired.
func (t Trigger) Any() bool { return t.LoopCount || t.CostSpike }

// valid reports whether stats can be classified at all: agent_run_id is a canonical
// UUIDv7 (matching the OpenAPI fragment's `format: uuid` and the P0 AgentRunID contract,
// not merely non-empty), no negative counter, and a positive window. Presence is checked
// explicitly (never a silent zero-valued pass) per the recurring "fail closed" and
// "presence-checked decoding" rulings.
func (s RunStats) valid() bool {
	return types.Valid(types.AgentRunID(s.AgentRunID)) && s.LoopCount >= 0 && s.CostMicros >= 0 &&
		s.PriorWindowCostMicros >= 0 && s.WindowSeconds > 0
}

// Evaluate classifies one RunStats snapshot against the two exact spec thresholds:
//
//   - loop_count >= 50 (LoopCountThreshold) triggers Trigger.LoopCount.
//   - in-window cost >= 3x the prior window (CostSpikeMultiplier) triggers Trigger.CostSpike.
//     A prior window of exactly zero cost is itself a spike once the current window has any
//     cost at all (there is no "prior" to divide by, and the spec's ratio is otherwise
//     undefined at that boundary) — a run that spent nothing and now spends anything has
//     also multiplied its spend by an unbounded factor. This zero-prior reading is this
//     task's own resolved decision, not a literal spec requirement: a literal "cost >=
//     3*prior" is also satisfied at 0 >= 3*0, which would make an idle run its own spike;
//     that reading is rejected here as certainly not the intended one.
//
// Comparisons use only integer arithmetic (spec "cost hierarchy sums must be exact"): no
// float division or rounding is involved in either boundary, and the cost-spike comparison
// is deliberately never computed as `cost >= CostSpikeMultiplier*prior` — for
// prior > MaxInt64/CostSpikeMultiplier that multiplication overflows int64 and wraps,
// which previously produced false positives and false negatives at extreme values.
// Instead: whenever 3x the prior window would itself exceed the largest
// representable cost, no real cost can ever reach it, so the branch is decided without
// multiplying.
//
// Malformed stats (see valid) fail closed: Evaluate returns ErrInvalidStats and a zero
// Trigger rather than guessing; callers must not treat that error as "no runaway".
func Evaluate(stats RunStats) (Trigger, error) {
	if !stats.valid() {
		return Trigger{}, ErrInvalidStats
	}
	var t Trigger
	if stats.LoopCount >= LoopCountThreshold {
		t.LoopCount = true
	}
	switch {
	case stats.PriorWindowCostMicros == 0:
		t.CostSpike = stats.CostMicros > 0
	case stats.PriorWindowCostMicros > math.MaxInt64/CostSpikeMultiplier:
		// CostSpikeMultiplier*PriorWindowCostMicros would exceed math.MaxInt64: no
		// representable CostMicros can ever reach it, so this can never be a spike.
		t.CostSpike = false
	default:
		t.CostSpike = stats.CostMicros >= CostSpikeMultiplier*stats.PriorWindowCostMicros
	}
	return t, nil
}
