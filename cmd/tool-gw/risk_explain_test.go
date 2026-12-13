package main

import (
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
)

// TestRiskExplainerMatchesTheScorer: for every input the breakdown the gateway
// would show adds up (clamped as the scorer clamps) to the score the gate acts on, line for
// line what risk.Score reports, with names the approval API accepts. The local demo's
// billing.lookup call is 79.
func TestRiskExplainerMatchesTheScorer(t *testing.T) {
	billing := toolgw.RiskFactors{ToolName: "billing.lookup", BaseRisk: 3, Labels: []string{"billing", "lookup"}, Environment: "local",
		BlastRadius: 3, Reversible: true, TrustScore: 85, ChainDepth: 2}
	if got := riskScorer(billing); got != 79 {
		t.Fatalf("billing.lookup scores %d, want 79", got)
	}
	want := []toolgw.RiskPoint{{Factor: "base_risk", Points: 36}, {Factor: "environment", Points: 0}, {Factor: "blast_radius", Points: 24},
		{Factor: "reversibility", Points: 0}, {Factor: "trust", Points: 3}, {Factor: "chain_depth", Points: 16}, {Factor: "labels", Points: 0}}
	got := riskExplainer(billing)
	if len(got) != len(want) {
		t.Fatalf("billing.lookup breakdown = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("billing.lookup line %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	checked := 0
	for _, env := range []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"} {
		for base := 0; base <= risk.MaxBaseRisk; base++ {
			for blast := 0; blast <= risk.MaxBlastRadius; blast++ {
				for _, trust := range []int{0, 1, 50, 85, 99, 100} {
					for depth := 0; depth <= 6; depth++ {
						for _, reversible := range []bool{true, false} {
							for _, labels := range [][]string{nil, {"payments"}, {"kb", "search"}} {
								f := toolgw.RiskFactors{ToolName: "t.x", BaseRisk: base, Labels: labels, Environment: env, BlastRadius: blast,
									Reversible: reversible, TrustScore: trust, ChainDepth: depth}
								total := 0
								for _, p := range riskExplainer(f) {
									total += p.Points
								}
								if clamped := min(max(total, 0), risk.MaxScore); clamped != riskScorer(f) {
									t.Fatalf("%+v: lines add up to %d (clamped %d), score %d", f, total, clamped, riskScorer(f))
								}
								checked++
							}
						}
					}
				}
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d inputs checked", checked)
	}
	// An input the scorer cannot classify is one invalid_input line at the maximum.
	invalid := riskExplainer(toolgw.RiskFactors{ToolName: "t.x", BaseRisk: 9, Environment: "local"})
	if len(invalid) != 1 || invalid[0] != (toolgw.RiskPoint{Factor: "invalid_input", Points: risk.MaxScore}) {
		t.Fatalf("invalid input breakdown = %+v", invalid)
	}
}
