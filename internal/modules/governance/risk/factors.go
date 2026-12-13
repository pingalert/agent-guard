// Package risk is the deterministic risk score. It is pure Go: no model,
// network, database or gateway import (TestScoreIsNotAnLLMCall enforces an import
// allowlist). policies/governance/risk_map.rego maps the score to allow / step_up /
// approve / deny; the Tool Gateway (internal/exec/toolgw risk_register.go) is the only
// caller that acts on the decision and remains the sole side-effect owner.
package risk

import (
	"slices"
	"strings"
)

// RiskInput is the tool-call metadata that is scored. base_risk is the ToolVersion risk on
// the 0-5 scale, blast_radius 0-5, trust_score 0-100, chain_depth the delegation hop count
// (Alice->agent->tool = 2).
type RiskInput struct {
	ToolName    string   `json:"tool_name"`
	BaseRisk    int      `json:"base_risk"`
	Labels      []string `json:"labels"`
	Environment string   `json:"environment"`
	BlastRadius int      `json:"blast_radius"`
	Reversible  bool     `json:"reversible"`
	TrustScore  int      `json:"trust_score"`
	ChainDepth  int      `json:"chain_depth"`
}

// Factor is one line of the score breakdown. Points are this factor's contribution before
// the final clamp to MaxScore.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
}

// RiskResult is the score and its breakdown. Invalid names the first input field that
// could not be classified; such an input fails closed to MaxScore (the deny band).
type RiskResult struct {
	Score     int      `json:"score"`
	Breakdown []Factor `json:"breakdown"`
	Invalid   string   `json:"invalid,omitempty"`
}

// Weights from the spec formula:
// score = clamp(0,100, base_risk*12 + env_weight[environment] + blast_radius*8 +
// reversible_penalty + (100-trust_score)*20/100 + chain_depth*8 + label_weight).
const (
	MaxScore            = 100
	MaxBaseRisk         = 5
	MaxBlastRadius      = 5
	MaxTrustScore       = 100
	BaseRiskWeight      = 12
	BlastRadiusWeight   = 8
	ChainDepthWeight    = 8
	IrreversiblePenalty = 25
	TrustWeight         = 20
	SensitiveLabelScore = 15
)

// EnvironmentWeights is env_weight over the canonical environments. Matching is exact: a
// legacy alias ("prod") or any other value is not classified and fails closed.
var EnvironmentWeights = map[string]int{
	"local": 0, "ci": 5, "staging": 15, "prod-saas": 30, "dedicated": 30, "hybrid-control": 25, "hybrid-dp": 20,
}

// SensitiveLabels add SensitiveLabelScore once when any label matches (trimmed,
// case-insensitive), so a label can only raise the score.
var SensitiveLabels = []string{"payments", "exfil"}

func labelWeight(labels []string) int {
	for _, label := range labels {
		if slices.Contains(SensitiveLabels, strings.ToLower(strings.TrimSpace(label))) {
			return SensitiveLabelScore
		}
	}
	return 0
}

// invalidField returns the first field outside its documented domain, or "".
func invalidField(in RiskInput) string {
	switch {
	case strings.TrimSpace(in.ToolName) == "":
		return "tool_name"
	case in.BaseRisk < 0 || in.BaseRisk > MaxBaseRisk:
		return "base_risk"
	case !knownEnvironment(in.Environment):
		return "environment"
	case in.BlastRadius < 0 || in.BlastRadius > MaxBlastRadius:
		return "blast_radius"
	case in.TrustScore < 0 || in.TrustScore > MaxTrustScore:
		return "trust_score"
	case in.ChainDepth < 0:
		return "chain_depth"
	}
	return ""
}

func knownEnvironment(env string) bool {
	_, ok := EnvironmentWeights[env]
	return ok
}
