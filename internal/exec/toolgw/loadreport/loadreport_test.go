package loadreport

import (
	"strings"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	samples := make([]time.Duration, 100)
	for i := range samples {
		samples[i] = ms(100 - i) // unsorted, 1..100 ms
	}
	for _, tc := range []struct {
		q    float64
		want time.Duration
	}{{50, ms(50)}, {99, ms(99)}, {100, ms(100)}, {1, ms(1)}} {
		if got := Percentile(samples, tc.q); got != tc.want {
			t.Errorf("Percentile(%v) = %v, want %v", tc.q, got, tc.want)
		}
	}
	if samples[0] != ms(100) {
		t.Fatal("Percentile sorted its input")
	}
	ten := []time.Duration{ms(3), ms(1), ms(2), ms(10), ms(9), ms(8), ms(7), ms(6), ms(5), ms(4)}
	if got := Percentile(ten, 99); got != ms(10) {
		t.Errorf("Percentile(ten, 99) = %v, want 10ms (nearest rank rounds up)", got)
	}
	for _, q := range []float64{0, 150} { // out of range: clamped to the first and the last sample
		want := ms(1)
		if q > 100 {
			want = ms(10)
		}
		if got := Percentile(ten, q); got != want {
			t.Errorf("Percentile(ten, %v) = %v, want %v", q, got, want)
		}
	}
	if got := Percentile(nil, 99); got != 0 {
		t.Fatalf("Percentile of nothing = %v, want 0", got)
	}
	if got := Percentile([]time.Duration{ms(7)}, 99); got != ms(7) {
		t.Fatalf("Percentile of one sample = %v, want 7ms", got)
	}
}

func TestVerdict(t *testing.T) {
	if got := Verdict(BudgetP99); got != "within budget" {
		t.Errorf("at the budget: %q", got)
	}
	if got := Verdict(BudgetP99 + time.Nanosecond); got != "OVER BUDGET" {
		t.Errorf("past the budget: %q", got)
	}
}

// TestStageBudgetsFitTheTotal: no stage has a zero share, the executor has none, and the shares add up to no
// more than the p99 budget.
func TestStageBudgetsFitTheTotal(t *testing.T) {
	var sum time.Duration
	for stage, share := range StageBudgets {
		if share <= 0 {
			t.Errorf("stage %s has share %v", stage, share)
		}
		sum += share
	}
	if _, ok := StageBudgets[ExecuteStage]; ok {
		t.Errorf("%s has a budget share", ExecuteStage)
	}
	if sum > BudgetP99 {
		t.Errorf("stage shares add up to %v, over the %v budget", sum, BudgetP99)
	}
}

func TestReportRows(t *testing.T) {
	stages := []string{"policy", ExecuteStage, "audit"}
	out := Report(stages, 10, 2, map[string]time.Duration{"policy": 3 * time.Millisecond}, []time.Duration{time.Millisecond, 30 * time.Millisecond})
	for _, want := range []string{"10 calls, 2 workers", "policy", "3ms", "p99 30ms", "OVER BUDGET", "budget p99 25ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, ExecuteStage+" ") {
		t.Errorf("report lists the executor stage:\n%s", out)
	}
	if got := strings.Count(out, "\n"); got != 1+1+2+1 {
		t.Errorf("report has %d lines, want 5:\n%s", got, out)
	}
}
