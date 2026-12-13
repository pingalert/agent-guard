package main

import (
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
)

// riskExplainer is risk.Score's breakdown adapted to toolgw.RiskExplainer: the
// lines a 412 hitl_required shows next to the score. It scores the same input riskScorer
// does, with the same pure function, so the lines always add up to that score; the gateway
// drops them if they ever do not. It lives in its own file so gates.go keeps its line
// numbers (ci/sec/gosec-triage.md lists two of them).
func riskExplainer(f toolgw.RiskFactors) []toolgw.RiskPoint {
	result := risk.Score(risk.RiskInput{ToolName: f.ToolName, BaseRisk: f.BaseRisk, Labels: f.Labels, Environment: f.Environment,
		BlastRadius: f.BlastRadius, Reversible: f.Reversible, TrustScore: f.TrustScore, ChainDepth: f.ChainDepth})
	points := make([]toolgw.RiskPoint, 0, len(result.Breakdown))
	for _, factor := range result.Breakdown {
		points = append(points, toolgw.RiskPoint{Factor: factor.Name, Points: factor.Points})
	}
	return points
}
