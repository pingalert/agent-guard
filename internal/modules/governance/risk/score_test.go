package risk

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// unit tests. The golden and monotonicity fixtures live in testdata/; the
// gateway integration fixture (internal/exec/toolgw/testdata/refund-execute-approve.json)
// is read here as data so its recorded scores are bound to this Score.

type goldenCase struct {
	Name             string    `json:"name"`
	Input            RiskInput `json:"input"`
	ExpectedScore    int       `json:"expected_score"`
	ExpectedDecision string    `json:"expected_decision"`
	ExpectedInvalid  string    `json:"expected_invalid"`
}

func loadJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// band is the documented risk_map.rego mapping, used only to keep the fixture's
// expected_decision honest; the rego itself is exercised by opa test and by the gateway
// parity test (internal/exec/toolgw TestRiskMapRegoParity).
func band(score int) string {
	switch {
	case score < 0 || score > MaxScore:
		return "deny"
	case score < 40:
		return "allow"
	case score < 70:
		return "step_up"
	case score < 90:
		return "approve"
	default:
		return "deny"
	}
}

// TestGoldenRiskFixtures: every golden case scores exactly as recorded, the breakdown
// sums to the unclamped score, and the spec case (payments.refund.execute / prod-saas /
// irreversible / blast 5 / depth 2 / trust 40) is >= 70.
func TestGoldenRiskFixtures(t *testing.T) {
	var golden struct {
		Cases []goldenCase `json:"cases"`
	}
	loadJSON(t, filepath.Join("testdata", "golden-risk.json"), &golden)
	if len(golden.Cases) < 10 {
		t.Fatalf("golden fixture has %d cases", len(golden.Cases))
	}
	sawSpec := false
	for _, tc := range golden.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := Score(tc.Input)
			if got.Score != tc.ExpectedScore {
				t.Fatalf("Score = %d, want %d (breakdown %+v)", got.Score, tc.ExpectedScore, got.Breakdown)
			}
			if band(got.Score) != tc.ExpectedDecision {
				t.Fatalf("fixture decision %q disagrees with band %q", tc.ExpectedDecision, band(got.Score))
			}
			if got.Invalid != tc.ExpectedInvalid {
				t.Fatalf("Invalid = %q, want %q", got.Invalid, tc.ExpectedInvalid)
			}
			sum := 0
			for _, factor := range got.Breakdown {
				sum += factor.Points
			}
			if want := min(sum, MaxScore); want != got.Score || len(got.Breakdown) == 0 {
				t.Fatalf("breakdown %+v sums to %d, score %d", got.Breakdown, sum, got.Score)
			}
			if tc.ExpectedInvalid == "" && len(got.Breakdown) != 7 {
				t.Fatalf("valid breakdown must name all seven factors: %+v", got.Breakdown)
			}
		})
		in := tc.Input
		if in.ToolName == "payments.refund.execute" && in.Environment == "prod-saas" && !in.Reversible && in.BlastRadius == 5 && in.ChainDepth == 2 && in.TrustScore == 40 {
			sawSpec = true
			if tc.ExpectedScore < 70 {
				t.Fatalf("the reference refund case scored %d, want >= 70", tc.ExpectedScore)
			}
		}
	}
	if !sawSpec {
		t.Fatal("golden fixture lacks the reference payments.refund.execute prod-saas case")
	}
}

// monotonicityViolations steps each factor of in through seq and returns every step that
// lowered score. It is shared by the fixture test, the full-grid sweep and the negative
// control, so a non-monotonic scorer is proven to be detected.
func monotonicityViolations(score func(RiskInput) int, base RiskInput, seq sequences) []string {
	var out []string
	check := func(factor string, variants []RiskInput) {
		prev := -1
		for i, v := range variants {
			s := score(v)
			if i > 0 && s < prev {
				out = append(out, fmt.Sprintf("%s step %d: %d -> %d", factor, i, prev, s))
			}
			prev = s
		}
	}
	vary := func(apply func(*RiskInput, int), n int) []RiskInput {
		out := make([]RiskInput, n)
		for i := range n {
			v := base
			v.Labels = slices.Clone(base.Labels)
			apply(&v, i)
			out[i] = v
		}
		return out
	}
	check("base_risk", vary(func(v *RiskInput, i int) { v.BaseRisk = seq.BaseRisk[i] }, len(seq.BaseRisk)))
	check("blast_radius", vary(func(v *RiskInput, i int) { v.BlastRadius = seq.BlastRadius[i] }, len(seq.BlastRadius)))
	check("chain_depth", vary(func(v *RiskInput, i int) { v.ChainDepth = seq.ChainDepth[i] }, len(seq.ChainDepth)))
	check("environment", vary(func(v *RiskInput, i int) { v.Environment = seq.Environment[i] }, len(seq.Environment)))
	check("labels", vary(func(v *RiskInput, i int) { v.Labels = seq.Labels[i] }, len(seq.Labels)))
	check("reversible", vary(func(v *RiskInput, i int) { v.Reversible = seq.Reversible[i] }, len(seq.Reversible)))
	check("trust_score", vary(func(v *RiskInput, i int) { v.TrustScore = seq.TrustScore[i] }, len(seq.TrustScore)))
	return out
}

type sequences struct {
	BaseRisk    []int      `json:"base_risk"`
	BlastRadius []int      `json:"blast_radius"`
	ChainDepth  []int      `json:"chain_depth"`
	Environment []string   `json:"environment"`
	Labels      [][]string `json:"labels"`
	Reversible  []bool     `json:"reversible"`
	TrustScore  []int      `json:"trust_score"`
}

type monotonicityFixture struct {
	Bases []struct {
		Name  string    `json:"name"`
		Input RiskInput `json:"input"`
	} `json:"bases"`
	Sequences sequences `json:"sequences"`
}

func scoreOf(in RiskInput) int { return Score(in).Score }

// TestMonotonicityNeverDecreasesScore: raising base_risk, blast_radius, chain_depth,
// env_weight or label_weight, setting reversible=false, or lowering trust_score never
// lowers Score — for the recorded fixture sequences and across the full valid grid. The
// fixture's environment order must itself be non-decreasing in env_weight, and the checker
// must flag a deliberately non-monotonic scorer (negative control).
func TestMonotonicityNeverDecreasesScore(t *testing.T) {
	var fx monotonicityFixture
	loadJSON(t, filepath.Join("testdata", "monotonicity.json"), &fx)
	if len(fx.Bases) == 0 || len(fx.Sequences.Environment) != len(EnvironmentWeights) {
		t.Fatalf("fixture must cover every environment: %v", fx.Sequences.Environment)
	}
	for i := 1; i < len(fx.Sequences.Environment); i++ {
		a, okA := EnvironmentWeights[fx.Sequences.Environment[i-1]]
		b, okB := EnvironmentWeights[fx.Sequences.Environment[i]]
		if !okA || !okB || b < a {
			t.Fatalf("environment sequence not ordered by env_weight at %d", i)
		}
	}
	for _, base := range fx.Bases {
		if v := monotonicityViolations(scoreOf, base.Input, fx.Sequences); len(v) > 0 {
			t.Fatalf("%s: non-monotonic: %v", base.Name, v)
		}
	}

	// Full valid grid: every neighbor step in every factor.
	envs := slices.Clone(fx.Sequences.Environment)
	grid := sequences{BaseRisk: []int{0, 1, 2, 3, 4, 5}, BlastRadius: []int{0, 1, 2, 3, 4, 5}, ChainDepth: []int{0, 1, 2, 3, 4},
		Environment: envs, Labels: [][]string{{}, {"payments"}}, Reversible: []bool{true, false}}
	for trust := MaxTrustScore; trust >= 0; trust-- {
		grid.TrustScore = append(grid.TrustScore, trust)
	}
	checked := 0
	for _, b := range grid.BaseRisk {
		for _, blast := range grid.BlastRadius {
			for _, depth := range grid.ChainDepth {
				for _, env := range envs {
					for _, labels := range grid.Labels {
						for _, rev := range grid.Reversible {
							for _, trust := range []int{100, 73, 50, 21, 0} {
								base := RiskInput{ToolName: "grid.tool", BaseRisk: b, BlastRadius: blast, ChainDepth: depth, Environment: env,
									Labels: labels, Reversible: rev, TrustScore: trust}
								if v := monotonicityViolations(scoreOf, base, grid); len(v) > 0 {
									t.Fatalf("grid %+v non-monotonic: %v", base, v[0])
								}
								checked++
							}
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("grid sweep checked nothing")
	}

	// Negative control: a scorer that rewards low trust must be caught.
	broken := func(in RiskInput) int { return Score(in).Score - (100-in.TrustScore)*20/100*2 }
	if v := monotonicityViolations(broken, fx.Bases[0].Input, fx.Sequences); len(v) == 0 {
		t.Fatal("monotonicity checker missed a non-monotonic scorer")
	}
}

// TestInvalidInputFailsClosed: anything Score cannot classify scores 100 (the deny band)
// with a single invalid_input factor naming the field, never a low score.
func TestInvalidInputFailsClosed(t *testing.T) {
	ok := RiskInput{ToolName: "dataset.read", BaseRisk: 0, Environment: "local", TrustScore: 100, Reversible: true}
	if got := Score(ok); got.Score != 0 || got.Invalid != "" {
		t.Fatalf("baseline = %+v", got)
	}
	cases := map[string]func(*RiskInput){
		"tool_name":    func(in *RiskInput) { in.ToolName = "" },
		"base_risk":    func(in *RiskInput) { in.BaseRisk = -1 },
		"environment":  func(in *RiskInput) { in.Environment = "PROD-SAAS" },
		"blast_radius": func(in *RiskInput) { in.BlastRadius = 6 },
		"trust_score":  func(in *RiskInput) { in.TrustScore = -5 },
		"chain_depth":  func(in *RiskInput) { in.ChainDepth = -2 },
	}
	for field, mutate := range cases {
		in := ok
		mutate(&in)
		got := Score(in)
		if got.Score != MaxScore || got.Invalid != field || len(got.Breakdown) != 1 || got.Breakdown[0].Name != "invalid_input" {
			t.Fatalf("%s: %+v", field, got)
		}
	}
	// Environment is matched exactly; the empty string and legacy "prod" are not canonical.
	for _, env := range []string{"", "prod", " staging"} {
		if got := Score(RiskInput{ToolName: "x.y", Environment: env, TrustScore: 100, Reversible: true}); got.Score != MaxScore {
			t.Fatalf("environment %q scored %d", env, got.Score)
		}
	}
}

// TestScoreIsNotAnLLMCall (DoD "Risk not an LLM call"): the risk package's production
// files import only a small pure-stdlib allowlist, so neither Score nor anything it calls
// can reach net/http, a model client, internal/exec/modelgw or any other platform package
// (and it cannot perform a side effect: no database, network, or gateway import).
func TestScoreIsNotAnLLMCall(t *testing.T) {
	allowed := map[string]bool{"slices": true, "strings": true}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files++
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if !allowed[path] {
				t.Fatalf("%s imports %q: Score must stay pure Go (no net/http, model client, modelgw, database or gateway)", name, path)
			}
		}
	}
	if files < 2 {
		t.Fatalf("expected score.go and factors.go, found %d production files", files)
	}
}

// TestGatewayRefundFixtureMatchesScore binds the gateway integration fixture to this
// Score: every recorded factors -> score pair in
// internal/exec/toolgw/testdata/refund-execute-approve.json is exactly Score(factors), so
// the gateway test (which cannot import internal/modules) exercises real scores.
func TestGatewayRefundFixtureMatchesScore(t *testing.T) {
	var fx struct {
		Cases []struct {
			Name     string    `json:"name"`
			Factors  RiskInput `json:"factors"`
			Score    int       `json:"score"`
			Decision string    `json:"decision"`
		} `json:"cases"`
	}
	loadJSON(t, filepath.Join("..", "..", "..", "exec", "toolgw", "testdata", "refund-execute-approve.json"), &fx)
	approve := false
	for _, tc := range fx.Cases {
		got := Score(tc.Factors)
		if got.Score != tc.Score || band(got.Score) != tc.Decision {
			t.Fatalf("%s: Score = %d (%s), fixture records %d (%s)", tc.Name, got.Score, band(got.Score), tc.Score, tc.Decision)
		}
		if tc.Factors.ToolName == "payments.refund.execute" && tc.Decision == "approve" {
			approve = true
		}
	}
	if !approve {
		t.Fatal("gateway fixture lacks a refund.execute approve case")
	}
}
