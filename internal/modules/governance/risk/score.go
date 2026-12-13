package risk

// Score computes the deterministic risk score for one tool call. It is a pure function of
// its input: no clock, randomness, I/O, model or policy call. Every factor only raises the
// score (TestMonotonicityNeverDecreasesScore). An input outside the documented domain
// scores MaxScore with a single invalid_input factor, so an unclassifiable call always
// lands in the deny band rather than a low one.
func Score(in RiskInput) RiskResult {
	if field := invalidField(in); field != "" {
		return RiskResult{Score: MaxScore, Breakdown: []Factor{{Name: "invalid_input", Points: MaxScore}}, Invalid: field}
	}
	reversible := 0
	if !in.Reversible {
		reversible = IrreversiblePenalty
	}
	breakdown := []Factor{
		{Name: "base_risk", Points: in.BaseRisk * BaseRiskWeight},
		{Name: "environment", Points: EnvironmentWeights[in.Environment]},
		{Name: "blast_radius", Points: in.BlastRadius * BlastRadiusWeight},
		{Name: "reversibility", Points: reversible},
		{Name: "trust", Points: (MaxTrustScore - in.TrustScore) * TrustWeight / MaxTrustScore},
		{Name: "chain_depth", Points: in.ChainDepth * ChainDepthWeight},
		{Name: "labels", Points: labelWeight(in.Labels)},
	}
	total := 0
	for _, factor := range breakdown {
		total += factor.Points
	}
	return RiskResult{Score: min(max(total, 0), MaxScore), Breakdown: breakdown}
}
