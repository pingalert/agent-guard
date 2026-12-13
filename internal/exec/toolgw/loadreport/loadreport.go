// Package loadreport holds the numbers and the arithmetic of the tool-gateway overhead load scenario
//: the p99 budget, each stage's share of it, the percentile and the printed table.
// The scenario itself is internal/exec/toolgw/overhead_load_test.go (build tag loadbench). The budget is a
// target measured in process with fake backends, report-only; it gates nothing and is no production claim.
package loadreport

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// BudgetP99 is the target for the gateway's own time per call: the wall time of one invoke with the
// executor stubbed to a no-op, so every stage but the upstream call.
const BudgetP99 = 25 * time.Millisecond

// ExecuteStage is the upstream call, the one stage with no share.
const ExecuteStage = "execute"

// StageBudgets split BudgetP99 over the stages (mean time per call). The five stages that talk to a network
// service in production (limiter, capability, kill, run_taint, audit) get the larger shares; the in-process
// scenario backs them with fakes, so their measured time says nothing about the real services.
var StageBudgets = map[string]time.Duration{
	"authn": 500 * time.Microsecond, "pack": 500 * time.Microsecond, "envelope": time.Millisecond,
	"limiter": 2 * time.Millisecond, "identity": 500 * time.Microsecond, "capability": 3 * time.Millisecond,
	"arguments": time.Millisecond, "kill": 2 * time.Millisecond, "run_token": 500 * time.Microsecond, "run_taint": 2 * time.Millisecond,
	"policy": 4 * time.Millisecond, "p4": 500 * time.Microsecond, "p6": 500 * time.Microsecond,
	"hybrid": 500 * time.Microsecond, "observe": 500 * time.Microsecond, "audit": 4 * time.Millisecond,
	"sanitize": 500 * time.Microsecond, "completion": time.Millisecond,
}

// Percentile is the nearest-rank q-th percentile (0 < q <= 100) of the samples; it sorts a copy.
func Percentile(samples []time.Duration, q float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	rank := int(float64(len(sorted))*q/100 + 0.999999999)
	return sorted[min(max(rank, 1), len(sorted))-1]
}

// Verdict names where a measured p99 sits against the budget.
func Verdict(p99 time.Duration) string {
	if p99 <= BudgetP99 {
		return "within budget"
	}
	return "OVER BUDGET"
}

// Report is the table the scenario prints: each stage (in the given order, those with a share) with its mean
// against its share, then the end-to-end percentiles against the budget.
func Report(stages []string, calls, workers int, stageMean map[string]time.Duration, samples []time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "gateway overhead (in-process, fake backends, executor stubbed): %d calls, %d workers\n", calls, workers)
	fmt.Fprintf(&b, "%-12s %12s %12s\n", "stage", "mean", "budget")
	for _, stage := range stages {
		share, ok := StageBudgets[stage]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%-12s %12s %12s\n", stage, stageMean[stage], share)
	}
	p99 := Percentile(samples, 99)
	fmt.Fprintf(&b, "p50 %s  p99 %s  max %s  budget p99 %s: %s\n", Percentile(samples, 50), p99, Percentile(samples, 100), BudgetP99, Verdict(p99))
	return b.String()
}
