package autonomy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"gopkg.in/yaml.v3"
)

var (
	riskDecisions = []string{"allow", "step_up", "approve", "deny"}
	hitlDecisions = []string{"not_requested", "pending", "approved", "denied", "expired"}
)

func intp(v int) *int    { return &v }
func boolp(v bool) *bool { return &v }

// band is the policies/governance/risk_map.rego band for a score (the pack's consistency check).
func band(score int) string {
	switch {
	case score < 40:
		return "allow"
	case score < 70:
		return "step_up"
	case score < 90:
		return "approve"
	}
	return "deny"
}

// oracle is the spec table written independently of the pack's rule data: L4 only for an
// allow decision below the configured threshold with no HITL activity; every other non-deny
// call is L3 and needs the HITL approval path; maker-checker follows high_consequence only.
func oracle(in Input, max int) Decision {
	d := Decision{Pack: ID, MakerCheckerRequired: *in.HighConsequence}
	switch {
	case in.RiskDecision == "deny":
		d.Outcome, d.Rule = OutcomeDeny, "risk_deny"
	case in.RiskDecision == "allow" && *in.RiskScore < max && in.HITLDecision == "not_requested":
		d.Label, d.Outcome, d.Rule = L4, OutcomeAllow, "bounded_l4_allow"
	case in.HITLDecision == "approved":
		d.Label, d.Outcome, d.Rule = L3, OutcomeAllow, "l3_hitl_approved"
	case in.HITLDecision == "denied" || in.HITLDecision == "expired":
		d.Label, d.Outcome, d.Rule = L3, OutcomeDeny, "l3_hitl_refused"
	default:
		d.Label, d.Outcome, d.Rule = L3, OutcomeHITLRequired, "l3_hitl_required"
	}
	return d
}

func grid() []Input {
	var out []Input
	for score := 0; score <= 100; score++ {
		for _, h := range hitlDecisions {
			for _, hc := range []bool{false, true} {
				out = append(out, Input{RiskDecision: band(score), RiskScore: intp(score), HITLDecision: h, HighConsequence: boolp(hc), EnforcementPoint: EnforcementToolGateway})
			}
		}
	}
	return out
}

func mustPack(t *testing.T, opts ...Option) *Pack {
	t.Helper()
	p, err := NewPack(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestScoreMapsToL3L4 (unit "Deterministic decision table maps risk/HITL inputs to L3/L4"):
// the ordered table matches the spec oracle on every consistent input for several
// thresholds; the result does not depend on evaluation order or repetition; the rule list
// is ordered and first-match; and policies/autonomy/l4.rego agrees with the Go table on the
// whole grid (including invalid inputs, which both fail closed).
func TestScoreMapsToL3L4(t *testing.T) {
	for _, max := range []int{1, DefaultL4MaxScore, 39, 40} {
		p := mustPack(t, WithL4MaxScore(max))
		for _, in := range grid() {
			got, err := p.Evaluate(in)
			if err != nil {
				t.Fatalf("max=%d %+v: %v", max, in, err)
			}
			if want := oracle(in, max); got != want {
				t.Fatalf("max=%d %+v (score %d): got %+v want %+v", max, in, *in.RiskScore, got, want)
			}
		}
	}

	// Named rows from the spec.
	p := mustPack(t)
	rows := []struct {
		name    string
		in      Input
		label   Label
		outcome Outcome
	}{
		{"bounded L4 allow", Input{"allow", intp(5), "not_requested", boolp(false), EnforcementToolGateway}, L4, OutcomeAllow},
		{"allow at threshold is L3", Input{"allow", intp(DefaultL4MaxScore), "not_requested", boolp(false), EnforcementToolGateway}, L3, OutcomeHITLRequired},
		{"allow above threshold is L3", Input{"allow", intp(39), "not_requested", boolp(false), EnforcementToolGateway}, L3, OutcomeHITLRequired},
		{"step_up is L3", Input{"step_up", intp(50), "not_requested", boolp(false), EnforcementToolGateway}, L3, OutcomeHITLRequired},
		{"approve band pending is L3 hitl_required", Input{"approve", intp(75), "pending", boolp(false), EnforcementToolGateway}, L3, OutcomeHITLRequired},
		{"approve band approved is L3 allow", Input{"approve", intp(75), "approved", boolp(false), EnforcementToolGateway}, L3, OutcomeAllow},
		{"approve band denied", Input{"approve", intp(75), "denied", boolp(false), EnforcementToolGateway}, L3, OutcomeDeny},
		{"approve band expired", Input{"approve", intp(89), "expired", boolp(false), EnforcementToolGateway}, L3, OutcomeDeny},
		{"L4 band with HITL activity stays L3", Input{"allow", intp(1), "approved", boolp(false), EnforcementToolGateway}, L3, OutcomeAllow},
		{"risk deny has no label", Input{"deny", intp(95), "approved", boolp(false), EnforcementToolGateway}, LabelNone, OutcomeDeny},
	}
	for _, row := range rows {
		got, err := p.Evaluate(row.in)
		if err != nil || got.Label != row.label || got.Outcome != row.outcome {
			t.Fatalf("%s: got %+v, %v; want %s/%s", row.name, got, err, row.label, row.outcome)
		}
	}

	// Determinism: shuffled order and repeated evaluation give byte-identical results.
	first := map[string]string{}
	inputs := grid()
	for round := 0; round < 3; round++ {
		rand.New(rand.NewSource(int64(round))).Shuffle(len(inputs), func(i, j int) { inputs[i], inputs[j] = inputs[j], inputs[i] })
		for _, in := range inputs {
			got, err := p.Evaluate(in)
			if err != nil {
				t.Fatal(err)
			}
			key := fmt.Sprintf("%s/%d/%s/%t", in.RiskDecision, *in.RiskScore, in.HITLDecision, *in.HighConsequence)
			raw, _ := json.Marshal(got)
			if prev, ok := first[key]; ok && prev != string(raw) {
				t.Fatalf("nondeterministic %s: %s then %s", key, prev, raw)
			}
			first[key] = string(raw)
		}
	}

	// Repetition: the same input gives the same decision on every one of many calls (no
	// call-count, clock or random dependence), for each named row.
	for _, row := range rows {
		want, _ := p.Evaluate(row.in)
		for i := 0; i < 5000; i++ {
			if got, err := p.Evaluate(row.in); err != nil || got != want {
				t.Fatalf("%s: call %d gave %+v, %v; first call %+v", row.name, i, got, err, want)
			}
		}
	}

	// The table is ordered and first-match: the published rule ids are fixed, and the
	// definition is identical across calls.
	def := p.Definition()
	var ids []string
	for _, r := range def.Rules {
		ids = append(ids, r.ID)
	}
	if want := []string{"risk_deny", "bounded_l4_allow", "l3_hitl_approved", "l3_hitl_refused", "l3_hitl_required"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("rule order %v, want %v", ids, want)
	}
	if def.ID != "l4-autonomy-v1" || def.Pack != "agp.autonomy.l4" || !reflect.DeepEqual(def.Labels, []Label{L3, L4}) || def.L4MaxScore != DefaultL4MaxScore {
		t.Fatalf("definition header %+v", def)
	}
	if !reflect.DeepEqual(def, p.Definition()) {
		t.Fatal("definition differs between calls")
	}

	// OPA parity, exhaustive: every threshold 1-40 x risk decision (the four valid
	// ones plus an unknown one) x score -2..102 (in and out of range, band-consistent or
	// not) x HITL state (the five valid ones plus an unknown one) x high_consequence. A Go
	// error must be the Rego fail-closed invalid_input row; otherwise the decisions are equal
	// and satisfy the spec properties.
	query := regoQuery(t)
	risks := append(slices.Clone(riskDecisions), "escalate")
	hitls := append(slices.Clone(hitlDecisions), "waived")
	failClosed := Decision{Pack: ID, Label: LabelNone, Outcome: OutcomeDeny, Rule: "invalid_input", MakerCheckerRequired: true}
	compared, l4Rows := 0, 0
	for max := minL4MaxScore; max <= MaxL4MaxScore; max++ {
		pm := mustPack(t, WithL4MaxScore(max))
		for _, risk := range risks {
			for score := -2; score <= 102; score++ {
				for _, h := range hitls {
					for _, hc := range []bool{false, true} {
						in := Input{risk, intp(score), h, boolp(hc), EnforcementToolGateway}
						want, err := pm.Evaluate(in)
						got := evalRego(t, query, opaInput(in, max))
						compared++
						if err != nil {
							if got != failClosed {
								t.Fatalf("rego parity max=%d %+v: go %v, rego %+v (want fail-closed)", max, in, err, got)
							}
							continue
						}
						if got != want {
							t.Fatalf("rego parity max=%d %+v: rego %+v go %+v", max, in, got, want)
						}
						isL4 := risk == "allow" && score < max && h == "not_requested"
						if (want.Label == L4) != isL4 || want.MakerCheckerRequired != hc {
							t.Fatalf("L4 property max=%d %+v: %+v", max, in, want)
						}
						if isL4 {
							l4Rows++
						}
					}
				}
			}
		}
	}
	if want := 2 * (MaxL4MaxScore * (MaxL4MaxScore + 1) / 2); l4Rows != want || compared != 40*5*105*6*2 {
		t.Fatalf("exhaustive parity covered %d inputs with %d L4 rows; want 252000 and %d", compared, l4Rows, want)
	}
	for name, raw := range invalidInputs() {
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			continue // not an object: covered by the Go strict parser only
		}
		doc["l4_max_score"] = DefaultL4MaxScore
		got := evalRego(t, query, doc)
		if got.Outcome != OutcomeDeny || got.Label != LabelNone || got.Rule != "invalid_input" && got.Rule != "maker_checker_bypass" || !got.MakerCheckerRequired {
			t.Fatalf("rego %s: %+v, want fail-closed deny", name, got)
		}
	}
	for _, bad := range []any{0, 41, -1, 20.5, "20", nil} {
		in := opaInput(Input{"allow", intp(5), "not_requested", boolp(false), EnforcementToolGateway}, 20)
		in["l4_max_score"] = bad
		if got := evalRego(t, query, in); got.Outcome != OutcomeDeny || got.Rule != "invalid_input" {
			t.Fatalf("rego threshold %v: %+v", bad, got)
		}
	}
}

// invalidInputs are request documents both the Go parser and the policy must refuse.
func invalidInputs() map[string]string {
	ok := `"risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"`
	return map[string]string{
		"missing risk_decision":     `{` + ok + `}`,
		"missing risk_score":        `{"risk_decision":"allow","hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"missing hitl_decision":     `{"risk_decision":"allow","risk_score":5,"high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"missing high_consequence":  `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","enforcement_point":"tool_gateway"}`,
		"missing enforcement_point": `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false}`,
		"null risk_score":           `{"risk_decision":"allow","risk_score":null,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"null high_consequence":     `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":null,"enforcement_point":"tool_gateway"}`,
		"unknown risk_decision":     `{"risk_decision":"escalate",` + ok + `}`,
		"risk_decision wrong case":  `{"risk_decision":"ALLOW",` + ok + `}`,
		"unknown hitl_decision":     `{"risk_decision":"allow","risk_score":5,"hitl_decision":"waived","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"fractional score":          `{"risk_decision":"allow","risk_score":5.5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"negative score":            `{"risk_decision":"allow","risk_score":-1,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"score over 100":            `{"risk_decision":"deny","risk_score":101,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"string score":              `{"risk_decision":"allow","risk_score":"5","hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"string high_consequence":   `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":"false","enforcement_point":"tool_gateway"}`,
		"decision inconsistent":     `{"risk_decision":"allow","risk_score":85,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"unmediated tool":           `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"external_assistant"}`,
		"caller asserted label":     `{"risk_decision":"allow",` + ok + `,"autonomy_label":"L4"}`,
		"unknown field":             `{"risk_decision":"allow",` + ok + `,"extra":1}`,
		"maker-checker approved":    `{"risk_decision":"allow",` + ok + `,"maker_checker_approved":true}`,
		"maker-checker waiver":      `{"risk_decision":"allow",` + ok + `,"skip_maker_checker":true}`,
		"checker principal":         `{"risk_decision":"allow",` + ok + `,"checker":"01999999-0000-7000-8000-000000000001"}`,
		"not an object":             `["allow"]`,
		"empty":                     ``,
	}
}

// TestUnknownLabelRejected (unit "unknown or missing input ... rejected"): the label set is
// closed (L3, L4); unknown labels, risk or HITL decisions, missing/null/mistyped fields,
// duplicate or wrong-case keys, a caller-asserted label, a score inconsistent with its risk
// decision and a call outside the Tool Gateway are all rejected (never mapped to a label).
// An out-of-range threshold makes the pack unconstructible.
func TestUnknownLabelRejected(t *testing.T) {
	for _, raw := range []string{"L3", "L4"} {
		if l, err := ParseLabel(raw); err != nil || string(l) != raw {
			t.Fatalf("ParseLabel(%q) = %q, %v", raw, l, err)
		}
	}
	for _, raw := range []string{"", "L0", "L1", "L2", "L5", "l4", "L4 ", "autonomous", "none"} {
		if _, err := ParseLabel(raw); !errors.Is(err, ErrUnknownLabel) {
			t.Fatalf("ParseLabel(%q) = %v, want ErrUnknownLabel", raw, err)
		}
	}
	var d Decision
	if err := json.Unmarshal([]byte(`{"pack":"l4-autonomy-v1","autonomy_label":"L5","outcome":"allow","rule":"x","maker_checker_required":false}`), &d); !errors.Is(err, ErrUnknownLabel) {
		t.Fatalf("decision with label L5 decoded: %v", err)
	}

	p := mustPack(t)
	for name, raw := range invalidInputs() {
		in, err := ParseInput([]byte(raw))
		if err == nil {
			_, err = p.Evaluate(in)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err %v, want ErrInvalid", name, err)
		}
	}
	// Strict JSON: duplicate keys and non-exact-case keys.
	for name, raw := range map[string]string{
		"duplicate key":   `{"risk_decision":"deny","risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"case-folded key": `{"Risk_Decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`,
		"x then X":        `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":true,"High_Consequence":false,"enforcement_point":"tool_gateway"}`,
		"trailing data":   `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"} {}`,
	} {
		if _, err := ParseInput([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err %v, want ErrInvalid", name, err)
		}
	}
	// Go-API callers get the same checks: a zero or partly filled Input is rejected.
	for name, in := range map[string]Input{
		"zero":                    {},
		"nil score":               {RiskDecision: "allow", HITLDecision: "not_requested", HighConsequence: boolp(false), EnforcementPoint: EnforcementToolGateway},
		"nil high_consequence":    {RiskDecision: "allow", RiskScore: intp(5), HITLDecision: "not_requested", EnforcementPoint: EnforcementToolGateway},
		"empty enforcement":       {RiskDecision: "allow", RiskScore: intp(5), HITLDecision: "not_requested", HighConsequence: boolp(false)},
		"unmediated L4-band call": {RiskDecision: "allow", RiskScore: intp(0), HITLDecision: "not_requested", HighConsequence: boolp(false), EnforcementPoint: "saas_inventory"},
	} {
		if d, err := p.Evaluate(in); !errors.Is(err, ErrInvalid) || d != (Decision{}) {
			t.Fatalf("%s: %+v, %v", name, d, err)
		}
	}
	// A valid input decodes and evaluates.
	in, err := ParseInput([]byte(`{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := p.Evaluate(in); err != nil || d.Label != L4 {
		t.Fatalf("valid input: %+v, %v", d, err)
	}
	for _, max := range []int{0, -1, 41, 100} {
		if _, err := NewPack(WithL4MaxScore(max)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("threshold %d accepted: %v", max, err)
		}
	}
	var nilPack *Pack
	if _, err := nilPack.Evaluate(in); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil pack evaluated: %v", err)
	}

	// Raw-JSON numerals: Go and Rego both accept only integer numerals; 5.0, 5e0 and
	// 5E0 are rejected by both, for risk_score and (Rego) for l4_max_score. -0 is an integer
	// numeral for both (Atoi gives 0).
	query := regoQuery(t)
	for numeral, valid := range map[string]bool{"5": true, "-0": true, "5.0": false, "5e0": false, "5E0": false, "5.5": false, "50e-1": false} {
		raw := `{"risk_decision":"allow","risk_score":` + numeral + `,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway"}`
		_, goErr := ParseInput([]byte(raw))
		withMax := raw[:len(raw)-1] + `,"l4_max_score":20}`
		got := evalRegoRaw(t, query, withMax)
		regoValid := got.Rule != "invalid_input"
		if (goErr == nil) != valid || regoValid != valid {
			t.Fatalf("risk_score %s: go err %v, rego %+v; want valid=%t", numeral, goErr, got, valid)
		}
	}
	for numeral, valid := range map[string]bool{"20": true, "20.0": false, "2e1": false, "2E1": false} {
		raw := `{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":false,"enforcement_point":"tool_gateway","l4_max_score":` + numeral + `}`
		if got := evalRegoRaw(t, query, raw); (got.Rule != "invalid_input") != valid {
			t.Fatalf("l4_max_score %s: rego %+v; want valid=%t", numeral, got, valid)
		}
	}
}

// evalRegoRaw evaluates a raw JSON document with its numerals kept as written.
func evalRegoRaw(t *testing.T, q rego.PreparedEvalQuery, raw string) Decision {
	t.Helper()
	term, err := ast.ParseTerm(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	rs, err := q.Eval(context.Background(), rego.EvalParsedInput(term.Value))
	if err != nil || len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("rego eval %s: %v %v", raw, rs, err)
	}
	out, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var d Decision
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatalf("rego decision %s: %v", out, err)
	}
	return d
}

// TestL4DoesNotBypassMakerChecker (unit "maker-checker bypass is rejected"): HITL and
// maker-checker are distinct controls. maker_checker_required equals high_consequence on
// every row, whatever the label, outcome or HITL approval; no input field can waive it (any
// maker-checker field is ErrMakerCheckerBypass); the OPA input carries the label and the
// maker-checker requirement side by side; and the decision type has no field that could
// mark maker-checker satisfied.
func TestL4DoesNotBypassMakerChecker(t *testing.T) {
	p := mustPack(t)
	sawL4HighConsequence, sawHITLApprovedHighConsequence := false, false
	for _, in := range grid() {
		d, err := p.Evaluate(in)
		if err != nil {
			t.Fatal(err)
		}
		if d.MakerCheckerRequired != *in.HighConsequence {
			t.Fatalf("%+v: maker_checker_required %t, want %t", in, d.MakerCheckerRequired, *in.HighConsequence)
		}
		if *in.HighConsequence && d.Label == L4 {
			sawL4HighConsequence = true
		}
		if *in.HighConsequence && in.HITLDecision == "approved" {
			sawHITLApprovedHighConsequence = true
		}
		// The label never depends on high_consequence (the controls are independent).
		other := in
		other.HighConsequence = boolp(!*in.HighConsequence)
		od, _ := p.Evaluate(other)
		if od.Label != d.Label || od.Outcome != d.Outcome || od.Rule != d.Rule {
			t.Fatalf("label depends on high_consequence: %+v vs %+v", d, od)
		}
		opa := d.OPAInput()
		if opa["autonomy_label"] != string(d.Label) || opa["maker_checker_required"] != d.MakerCheckerRequired || opa["autonomy_pack"] != ID {
			t.Fatalf("OPA input %v for %+v", opa, d)
		}
	}
	if !sawL4HighConsequence || !sawHITLApprovedHighConsequence {
		t.Fatal("grid did not cover L4 or HITL-approved high-consequence rows")
	}

	for _, raw := range []string{
		`{"risk_decision":"allow","risk_score":5,"hitl_decision":"approved","high_consequence":true,"enforcement_point":"tool_gateway","maker_checker_approved":true}`,
		`{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":true,"enforcement_point":"tool_gateway","maker_checker":"satisfied"}`,
		`{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":true,"enforcement_point":"tool_gateway","Maker_Checker_Waived":true}`,
		`{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":true,"enforcement_point":"tool_gateway","checker":"01999999-0000-7000-8000-000000000001"}`,
		`{"risk_decision":"allow","risk_score":5,"hitl_decision":"not_requested","high_consequence":true,"enforcement_point":"tool_gateway","change_request":{"checker":"x"}}`,
	} {
		if _, err := ParseInput([]byte(raw)); !errors.Is(err, ErrMakerCheckerBypass) || !errors.Is(err, ErrInvalid) {
			t.Fatalf("bypass accepted or wrong error (%v): %s", err, raw)
		}
	}

	// No decision field can say maker-checker is done or waived.
	typ := reflect.TypeOf(Decision{})
	for i := 0; i < typ.NumField(); i++ {
		name := strings.ToLower(typ.Field(i).Name + " " + typ.Field(i).Tag.Get("json"))
		if (strings.Contains(name, "maker") || strings.Contains(name, "checker")) && typ.Field(i).Name != "MakerCheckerRequired" {
			t.Fatalf("decision field %s could carry a maker-checker result", typ.Field(i).Name)
		}
	}
	// The published definition states the separation.
	def := p.Definition()
	if def.Controls.MakerChecker.Source != "high_consequence" || def.Controls.MakerChecker.ClearedByLabel || def.Controls.MakerChecker.ClearedByHITL {
		t.Fatalf("definition controls %+v", def.Controls)
	}
	// The policy agrees: a HITL-approved high-consequence L3 call and an L4 call both keep
	// maker-checker, and a bypass key is refused.
	query := regoQuery(t)
	for _, in := range []Input{
		{"allow", intp(3), "not_requested", boolp(true), EnforcementToolGateway},
		{"approve", intp(80), "approved", boolp(true), EnforcementToolGateway},
	} {
		if got := evalRego(t, query, opaInput(in, DefaultL4MaxScore)); !got.MakerCheckerRequired || got.Outcome != OutcomeAllow {
			t.Fatalf("rego %+v: %+v", in, got)
		}
	}
	doc := opaInput(Input{"allow", intp(3), "not_requested", boolp(true), EnforcementToolGateway}, DefaultL4MaxScore)
	doc["maker_checker_approved"] = true
	if got := evalRego(t, query, doc); got.Rule != "maker_checker_bypass" || got.Outcome != OutcomeDeny || !got.MakerCheckerRequired {
		t.Fatalf("rego bypass: %+v", got)
	}
}

// TestDefinitionHTTP covers the read route without Docker: pack off is the same 404 for
// every path; tenant scope and actor are required; agent.manage or audit.read reads; any
// other role is 403; query strings and non-GET methods are refused; the body is the pack
// definition. TestPackOffAutonomy404 repeats the pack gate against the real entitlement store.
func TestDefinitionHTTP(t *testing.T) {
	p := mustPack(t)
	on := func(context.Context) bool { return true }
	off := func(context.Context) bool { return false }
	ctx := authed(t, "operator")
	do := func(h http.Handler, method, target string, ctx context.Context) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil).WithContext(ctx))
		return rec
	}
	var offBodies []string
	for _, target := range []string{Route, "/api/v1/policy/other", "/nope"} {
		rec := do(NewHandler(p, off), http.MethodGet, target, ctx)
		if rec.Code != 404 {
			t.Fatalf("pack off %s: %d", target, rec.Code)
		}
		offBodies = append(offBodies, stripRequestID(t, rec.Body.String()))
	}
	if offBodies[0] != offBodies[1] || offBodies[1] != offBodies[2] {
		t.Fatalf("pack-off bodies differ: %v", offBodies)
	}
	if rec := do(NewHandler(p, nil), http.MethodGet, Route, ctx); rec.Code != 404 {
		t.Fatalf("nil gate: %d", rec.Code)
	}
	if rec := do(NewHandler(nil, on), http.MethodGet, Route, ctx); rec.Code != 404 {
		t.Fatalf("nil pack: %d", rec.Code)
	}
	h := NewHandler(p, on)
	rec := do(h, http.MethodGet, Route, ctx)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
	}
	var got Definition
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, p.Definition()) {
		t.Fatalf("body %s (%v)", rec.Body.String(), err)
	}
	if rec := do(h, http.MethodGet, Route, authed(t, "auditor")); rec.Code != 200 {
		t.Fatalf("auditor: %d", rec.Code)
	}
	for role, want := range map[string]int{"reviewer": 403, "adjudicator": 403, "unknown": 403} {
		if rec := do(h, http.MethodGet, Route, authed(t, role)); rec.Code != want {
			t.Fatalf("role %s: %d", role, rec.Code)
		}
	}
	scopeOnly, _ := tenancy.WithTenant(context.Background(), testTenant)
	if rec := do(h, http.MethodGet, Route, scopeOnly); rec.Code != 401 {
		t.Fatalf("no actor: %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, Route, WithActor(context.Background(), Actor{PrincipalID: testPrincipal, Role: "operator", RequestID: testRequest})); rec.Code != 401 {
		t.Fatalf("no tenant: %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, Route, WithActor(scopeOnly, Actor{PrincipalID: "nope", Role: "operator", RequestID: testRequest})); rec.Code != 401 {
		t.Fatalf("bad principal: %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, Route+"?label=L4", ctx); rec.Code != 400 {
		t.Fatalf("query: %d", rec.Code)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if rec := do(h, method, Route, ctx); rec.Code != 404 {
			t.Fatalf("%s: %d", method, rec.Code)
		}
	}
	if rec := do(h, http.MethodGet, Route+"/x", ctx); rec.Code != 404 {
		t.Fatalf("subpath: %d", rec.Code)
	}
}

const (
	testTenant    = "01999999-0000-7000-8000-000000000001"
	testPrincipal = "01999999-0000-7000-8000-000000000010"
	testRequest   = "01999999-0000-7000-8000-000000000011"
)

func authed(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: testPrincipal, Role: role, RequestID: testRequest})
}

func stripRequestID(t *testing.T, body string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("error body %q: %v", body, err)
	}
	if doc["code"] != "ERROR_CODE_V1_NOT_FOUND" {
		t.Fatalf("error body %q", body)
	}
	delete(doc, "request_id")
	raw, _ := json.Marshal(doc)
	return string(raw)
}

func opaInput(in Input, max int) map[string]any {
	return map[string]any{
		"risk_decision": in.RiskDecision, "risk_score": *in.RiskScore, "hitl_decision": in.HITLDecision,
		"high_consequence": *in.HighConsequence, "enforcement_point": in.EnforcementPoint, "l4_max_score": max,
	}
}

func regoQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "policies", "autonomy", "l4.rego")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	q, err := rego.New(rego.Query("data.autonomy.l4.decision"), rego.SetRegoVersion(ast.RegoV1), rego.Module("l4.rego", string(src))).PrepareForEval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func evalRego(t *testing.T, q rego.PreparedEvalQuery, input map[string]any) Decision {
	t.Helper()
	rs, err := q.Eval(context.Background(), rego.EvalInput(input))
	if err != nil || len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("rego eval %v: %v %v", input, rs, err)
	}
	raw, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var d Decision
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("rego decision %s: %v", raw, err)
	}
	return d
}

// TestDefinitionMatchesOpenAPIFragment validates the served definition against the inline
// 200 schema of api/openapi/fragments/p4-autonomy.yaml (every served key declared, required keys,
// enums, integer bounds), and proves the validator rejects a drifted document.
func TestDefinitionMatchesOpenAPIFragment(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "api", "openapi", "fragments", "p4-autonomy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	schema := dig(t, doc, "paths", Route, "get", "responses", "200", "content", "application/json", "schema")
	body, _ := json.Marshal(mustPack(t).Definition())
	var served any
	if err := json.Unmarshal(body, &served); err != nil {
		t.Fatal(err)
	}
	if err := conforms(schema, served, "$"); err != nil {
		t.Fatalf("definition does not match the fragment: %v\n%s", err, body)
	}
	drifted := map[string]func(map[string]any){
		"extra key":         func(m map[string]any) { m["autonomous"] = true },
		"unknown label":     func(m map[string]any) { m["labels"] = []any{"L3", "L5"} },
		"threshold over 40": func(m map[string]any) { m["l4_max_score"] = 41 },
		"cleared by hitl": func(m map[string]any) {
			m["controls"].(map[string]any)["maker_checker"].(map[string]any)["cleared_by_hitl"] = true
		},
		"missing rules": func(m map[string]any) { delete(m, "rules") },
	}
	for name, mutate := range drifted {
		var copyDoc map[string]any
		_ = json.Unmarshal(body, &copyDoc)
		mutate(copyDoc)
		if err := conforms(schema, copyDoc, "$"); err == nil {
			t.Fatalf("validator accepted drift %q", name)
		}
	}
}

// TestNoVendorAutonomyWording guards the claim boundary: no file this pack ships names a
// third-party assistant product (the spec forbids vendor autonomy wording).
func TestNoVendorAutonomyWording(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	banned := []string{"co" + "pilot", "agent" + "force"}
	files := []string{
		"internal/modules/governance/autonomy/pack.go", "internal/modules/governance/autonomy/http.go",
		"internal/modules/governance/autonomy/integration_test.go", "policies/autonomy/l4.rego", "policies/autonomy/l4_test.rego",
		"api/openapi/fragments/p4-autonomy.yaml",
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(raw))
		for _, word := range banned {
			if strings.Contains(lower, word) {
				t.Fatalf("%s names %q", name, word)
			}
		}
	}
}

func dig(t *testing.T, node any, keys ...string) map[string]any {
	t.Helper()
	for _, key := range keys {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("schema path %v: not a mapping at %q", keys, key)
		}
		node = m[key]
	}
	m, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("schema path %v missing", keys)
	}
	return m
}

// conforms is the subset of JSON Schema the fragment uses.
func conforms(schema map[string]any, value any, at string) error {
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(value) && (e == nil) == (value == nil) {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s: %v not in %v", at, value, enum)
		}
	}
	types := []string{}
	switch typ := schema["type"].(type) {
	case string:
		types = append(types, typ)
	case []any:
		for _, x := range typ {
			types = append(types, fmt.Sprint(x))
		}
	}
	kind := "null"
	switch v := value.(type) {
	case map[string]any:
		kind = "object"
	case []any:
		kind = "array"
	case string:
		kind = "string"
	case bool:
		kind = "boolean"
	case float64:
		kind = "number"
		if v == float64(int64(v)) {
			kind = "integer"
		}
	}
	if len(types) > 0 && !slicesContains(types, kind) {
		return fmt.Errorf("%s: %s, want %v", at, kind, types)
	}
	switch v := value.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		for _, req := range asList(schema["required"]) {
			if _, ok := v[req]; !ok {
				return fmt.Errorf("%s: missing %s", at, req)
			}
		}
		for key, child := range v {
			sub, ok := props[key].(map[string]any)
			if !ok {
				// Closed by construction: the composer forbids additionalProperties in path
				// schemas, so every key the pack serves must be declared.
				return fmt.Errorf("%s: unexpected key %s", at, key)
			}
			if err := conforms(sub, child, at+"."+key); err != nil {
				return err
			}
		}
	case []any:
		items, _ := schema["items"].(map[string]any)
		for i, child := range v {
			if err := conforms(items, child, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case float64:
		if minimum, ok := schema["minimum"].(int); ok && v < float64(minimum) {
			return fmt.Errorf("%s: %v < %d", at, v, minimum)
		}
		if maximum, ok := schema["maximum"].(int); ok && v > float64(maximum) {
			return fmt.Errorf("%s: %v > %d", at, v, maximum)
		}
	}
	return nil
}

func asList(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestDefinitionOwnerIsPublic pins the maker-checker owner the definition serves: a product name, not a task ID.
func TestDefinitionOwnerIsPublic(t *testing.T) {
	if got := mustPack(t).Definition().Controls.MakerChecker.Owner; got != "change_requests" {
		t.Fatalf("maker-checker owner = %q", got)
	}
}
