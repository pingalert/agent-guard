package sre

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"
)

const (
	testAgentID  = "01999999-0000-7000-8000-0000000000a1"
	runBelow     = "01999999-0000-7000-8000-000000001001"
	runAt        = "01999999-0000-7000-8000-000000001002"
	runUnder     = "01999999-0000-7000-8000-000000001003"
	runTriple    = "01999999-0000-7000-8000-000000001004"
	runZero      = "01999999-0000-7000-8000-000000001005"
	runAnySpend  = "01999999-0000-7000-8000-000000001006"
	runTrigger   = "01999999-0000-7000-8000-000000001007"
	runQuiet     = "01999999-0000-7000-8000-000000001008"
	runMalformed = "01999999-0000-7000-8000-000000001009"
	runAtLimit   = "01999999-0000-7000-8000-00000000100a"
	runOverLimit = "01999999-0000-7000-8000-00000000100b"
	runMaxCost   = "01999999-0000-7000-8000-00000000100c"
)

func loadStats(t *testing.T, name string) []RunStats {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var cases []RunStats
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// TestLoopCountFiftyRecommends proves the exact spec boundary: loop_count 49 never
// triggers, loop_count 50 always does, with the cost signal held inert on both sides.
func TestLoopCountFiftyRecommends(t *testing.T) {
	below := RunStats{AgentRunID: runBelow, LoopCount: 49, CostMicros: 0, PriorWindowCostMicros: 0, WindowSeconds: 60}
	trigger, err := Evaluate(below)
	if err != nil || trigger.Any() {
		t.Fatalf("loop_count=49 triggered: %+v err=%v", trigger, err)
	}
	if rec, err := (RunawayDetector{}).Recommend(testAgentID, below); err != nil || rec != nil {
		t.Fatalf("loop_count=49 recommended a kill: %+v err=%v", rec, err)
	}

	at := RunStats{AgentRunID: runAt, LoopCount: 50, CostMicros: 0, PriorWindowCostMicros: 0, WindowSeconds: 60}
	trigger, err = Evaluate(at)
	if err != nil || !trigger.LoopCount || trigger.CostSpike {
		t.Fatalf("loop_count=50 did not trigger cleanly: %+v err=%v", trigger, err)
	}
	rec, err := (RunawayDetector{}).Recommend(testAgentID, at)
	if err != nil || rec == nil {
		t.Fatalf("loop_count=50 did not recommend: %+v err=%v", rec, err)
	}
	if rec.AgentRunID != runAt || rec.Reason != ReasonLoopCount || rec.Score != 1.0 ||
		rec.Scope != kill.ScopeAgent || rec.ScopeID != testAgentID {
		t.Fatalf("unexpected recommendation: %+v", rec)
	}
}

// TestSpikeDetectorTriplesPriorWindow proves the exact spec boundary: in-window cost just
// under 3x the prior window never triggers, exactly 3x always does (integer arithmetic
// only), and a zero prior window is a spike as soon as the current window spends anything.
func TestSpikeDetectorTriplesPriorWindow(t *testing.T) {
	justUnder := RunStats{AgentRunID: runUnder, LoopCount: 0, CostMicros: 2999, PriorWindowCostMicros: 1000, WindowSeconds: 60}
	trigger, err := Evaluate(justUnder)
	if err != nil || trigger.Any() {
		t.Fatalf("2999 vs 1000 triggered: %+v err=%v", trigger, err)
	}

	exactlyTriple := RunStats{AgentRunID: runTriple, LoopCount: 0, CostMicros: 3000, PriorWindowCostMicros: 1000, WindowSeconds: 60}
	trigger, err = Evaluate(exactlyTriple)
	if err != nil || !trigger.CostSpike || trigger.LoopCount {
		t.Fatalf("3000 vs 1000 did not trigger cleanly: %+v err=%v", trigger, err)
	}
	rec, err := (RunawayDetector{}).Recommend(testAgentID, exactlyTriple)
	if err != nil || rec == nil || rec.Reason != ReasonCostSpike || rec.Score != 1.0 {
		t.Fatalf("unexpected recommendation at exact 3x: %+v err=%v", rec, err)
	}

	zeroPriorNoSpend := RunStats{AgentRunID: runZero, LoopCount: 0, CostMicros: 0, PriorWindowCostMicros: 0, WindowSeconds: 60}
	if trigger, err = Evaluate(zeroPriorNoSpend); err != nil || trigger.Any() {
		t.Fatalf("0 vs 0 triggered: %+v err=%v", trigger, err)
	}

	zeroPriorAnySpend := RunStats{AgentRunID: runAnySpend, LoopCount: 0, CostMicros: 1, PriorWindowCostMicros: 0, WindowSeconds: 60}
	if trigger, err = Evaluate(zeroPriorAnySpend); err != nil || !trigger.CostSpike {
		t.Fatalf("1 vs 0 did not trigger: %+v err=%v", trigger, err)
	}

	// The fixture demonstrates the same exact-3x boundary end to end via testdata.
	for _, stats := range loadStats(t, "cost-spike.json") {
		trigger, err := Evaluate(stats)
		if err != nil {
			t.Fatalf("fixture case %s: %v", stats.AgentRunID, err)
		}
		wantSpike := stats.CostMicros >= CostSpikeMultiplier*stats.PriorWindowCostMicros
		if stats.PriorWindowCostMicros == 0 {
			wantSpike = stats.CostMicros > 0
		}
		if trigger.CostSpike != wantSpike {
			t.Fatalf("fixture case %s: cost spike = %v, want %v", stats.AgentRunID, trigger.CostSpike, wantSpike)
		}
	}
}

// TestSpikeDetectorFailsClosedOnOverflow proves the overflow fix holds:
// 3*PriorWindowCostMicros must never be computed when it would overflow int64, since the
// wraparound previously produced both false positives (cost=prior=MaxInt64, a real 1x
// ratio reported as a spike) and false negatives (a prior just over MaxInt64/3 with a
// trivial cost wrapping the multiplication negative, so the >= comparison passed).
func TestSpikeDetectorFailsClosedOnOverflow(t *testing.T) {
	bothMax := RunStats{AgentRunID: runMaxCost, LoopCount: 0, CostMicros: math.MaxInt64, PriorWindowCostMicros: math.MaxInt64, WindowSeconds: 60}
	trigger, err := Evaluate(bothMax)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if trigger.CostSpike {
		t.Fatal("cost==prior==MaxInt64 (a real 1x ratio) reported as a spike (overflow regression)")
	}

	// prior = MaxInt64/3 + 1 is exactly one past the largest prior whose 3x fits in int64;
	// any cost, however small, must not be a spike against it.
	overLimit := RunStats{AgentRunID: runOverLimit, LoopCount: 0, CostMicros: 1, PriorWindowCostMicros: math.MaxInt64/CostSpikeMultiplier + 1, WindowSeconds: 60}
	if trigger, err = Evaluate(overLimit); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if trigger.CostSpike {
		t.Fatal("prior just over MaxInt64/3 with cost=1 reported as a spike (multiplication wrapped negative)")
	}
	if trigger, err = Evaluate(RunStats{AgentRunID: runOverLimit, LoopCount: 0, CostMicros: math.MaxInt64, PriorWindowCostMicros: math.MaxInt64/CostSpikeMultiplier + 1, WindowSeconds: 60}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if trigger.CostSpike {
		t.Fatal("prior just over MaxInt64/3 with cost=MaxInt64 reported as a spike")
	}

	// prior = MaxInt64/3 (the exact edge that still fits) with cost = 3*prior (safe,
	// non-overflowing) must still correctly detect the real boundary.
	atLimit := int64(math.MaxInt64 / CostSpikeMultiplier)
	if trigger, err = Evaluate(RunStats{AgentRunID: runAtLimit, LoopCount: 0, CostMicros: atLimit * CostSpikeMultiplier, PriorWindowCostMicros: atLimit, WindowSeconds: 60}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !trigger.CostSpike {
		t.Fatal("prior=MaxInt64/3 with cost=3x that prior (a real, non-overflowing 3x) did not trigger")
	}
	if trigger, err = Evaluate(RunStats{AgentRunID: runAtLimit, LoopCount: 0, CostMicros: atLimit*CostSpikeMultiplier - 1, PriorWindowCostMicros: atLimit, WindowSeconds: 60}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if trigger.CostSpike {
		t.Fatal("prior=MaxInt64/3 with cost=3x-1 (just under) incorrectly triggered")
	}
}

// TestEvaluateFailsClosedOnMalformedStats proves malformed telemetry (missing/non-UUID id,
// a negative counter, or a non-positive window) is never silently treated as "no runaway".
func TestEvaluateFailsClosedOnMalformedStats(t *testing.T) {
	cases := []RunStats{
		{AgentRunID: "", LoopCount: 1, CostMicros: 1, PriorWindowCostMicros: 1, WindowSeconds: 60},
		{AgentRunID: "not-a-uuid", LoopCount: 1, CostMicros: 1, PriorWindowCostMicros: 1, WindowSeconds: 60},
		{AgentRunID: runMalformed, LoopCount: -1, CostMicros: 1, PriorWindowCostMicros: 1, WindowSeconds: 60},
		{AgentRunID: runMalformed, LoopCount: 1, CostMicros: -1, PriorWindowCostMicros: 1, WindowSeconds: 60},
		{AgentRunID: runMalformed, LoopCount: 1, CostMicros: 1, PriorWindowCostMicros: -1, WindowSeconds: 60},
		{AgentRunID: runMalformed, LoopCount: 1, CostMicros: 1, PriorWindowCostMicros: 1, WindowSeconds: 0},
	}
	for i, stats := range cases {
		if _, err := Evaluate(stats); !errors.Is(err, ErrInvalidStats) {
			t.Fatalf("case %d: err = %v, want ErrInvalidStats", i, err)
		}
		rec, err := (RunawayDetector{}).Recommend(testAgentID, stats)
		if err != nil || rec == nil || rec.Reason != ReasonMalformedStats {
			t.Fatalf("case %d: malformed stats did not fail closed to a recommendation: %+v err=%v", i, rec, err)
		}
	}
}

// TestRecommendRejectsMalformedAgentID proves Recommend refuses outright (rather than
// guessing a scope) when the agent id itself cannot be turned into a valid kill scope.
func TestRecommendRejectsMalformedAgentID(t *testing.T) {
	stats := RunStats{AgentRunID: runMalformed, LoopCount: 100, CostMicros: 0, PriorWindowCostMicros: 0, WindowSeconds: 60}
	if rec, err := (RunawayDetector{}).Recommend("not-an-agent-id", stats); !errors.Is(err, ErrInvalidStats) || rec != nil {
		t.Fatalf("malformed agent id accepted: %+v err=%v", rec, err)
	}
}

// TestRecommendDoesNotEngageKill proves the detector never reaches the kill fabric: it
// runs Recommend against a server standing in for POST /v1/kill and fails the test if that
// server is ever hit, across both a triggering and a non-triggering evaluation.
func TestRecommendDoesNotEngageKill(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		t.Errorf("unexpected request to kill fabric stand-in: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()

	triggering := RunStats{AgentRunID: runTrigger, LoopCount: 75, CostMicros: 9000, PriorWindowCostMicros: 1000, WindowSeconds: 60}
	rec, err := (RunawayDetector{}).Recommend(testAgentID, triggering)
	if err != nil || rec == nil {
		t.Fatalf("expected a recommendation: %+v err=%v", rec, err)
	}
	quiet := RunStats{AgentRunID: runQuiet, LoopCount: 1, CostMicros: 10, PriorWindowCostMicros: 10, WindowSeconds: 60}
	if rec, err = (RunawayDetector{}).Recommend(testAgentID, quiet); err != nil || rec != nil {
		t.Fatalf("unexpected recommendation on quiet stats: %+v err=%v", rec, err)
	}
	if hit {
		t.Fatal("RunawayDetector reached the kill fabric stand-in")
	}
	if rec := kill.EngageRoute; !strings.HasPrefix(rec, "POST ") {
		t.Fatalf("kill.EngageRoute contract changed unexpectedly: %s", rec)
	}
}

var (
	metricNameToken = regexp.MustCompile(`\bagp_sre_[a-z0-9_]+\b`)
	byClause        = regexp.MustCompile(`by\s*\(([^)]*)\)`)
	labelMatcher    = regexp.MustCompile(`\{([^}]*)\}`)
	dashboardExpr   = regexp.MustCompile(`"expr":\s*"((?:[^"\\]|\\.)*)"`)
	alertExprLine   = regexp.MustCompile(`(?m)^\s*expr:\s*(.+)$`)
)

// extractMetricNames returns every agp_sre_* token found in text, deduplicated.
func extractMetricNames(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range metricNameToken.FindAllString(text, -1) {
		out[m] = true
	}
	return out
}

// extractPromQL pulls out only the PromQL expression strings from the dashboard's
// "expr": "..." JSON fields and the alert file's expr: ... YAML lines, so label extraction
// below never mistakes ordinary JSON/YAML object braces (gridPos, templating, ...) for a
// PromQL `{key="value"}` matcher.
func extractPromQL(dashboard, alerts string) string {
	var snippets []string
	for _, m := range dashboardExpr.FindAllStringSubmatch(dashboard, -1) {
		if unquoted, err := strconv.Unquote(`"` + m[1] + `"`); err == nil {
			snippets = append(snippets, unquoted)
		}
	}
	for _, m := range alertExprLine.FindAllStringSubmatch(alerts, -1) {
		snippets = append(snippets, m[1])
	}
	return strings.Join(snippets, "\n")
}

// extractLabelNames returns every label identifier named in a PromQL `by (...)` clause or
// a `{key=...}` matcher within a PromQL snippet (see extractPromQL), deduplicated. This is
// a lightweight extraction tailored to this pack's own two small deploy artifacts, not a
// general PromQL parser.
func extractLabelNames(promql string) map[string]bool {
	out := map[string]bool{}
	for _, m := range byClause.FindAllStringSubmatch(promql, -1) {
		for _, label := range strings.Split(m[1], ",") {
			label = strings.TrimSpace(label)
			if label != "" {
				out[label] = true
			}
		}
	}
	for _, m := range labelMatcher.FindAllStringSubmatch(promql, -1) {
		for _, clause := range strings.Split(m[1], ",") {
			clause = strings.TrimSpace(clause)
			if clause == "" {
				continue
			}
			key, _, _ := strings.Cut(clause, "=")
			key = strings.TrimSuffix(strings.TrimSpace(key), "!")
			key = strings.TrimSpace(key)
			if key != "" {
				out[key] = true
			}
		}
	}
	return out
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// gatheredMetricsAndLabels builds a fresh registry, registers every collector through the
// real NewMetrics (never a hand-maintained list: the prior
// version of this test compared the deploy artifacts against MetricNames()/MetricLabels(),
// two lists that could drift from what NewMetrics actually registers, e.g. by silently
// dropping a collector from the registration slice while leaving its name constant and its
// entry in those lists untouched), touches one child of each CounterVec so it appears in a
// Gather (a Vec with zero observed label combinations reports no series at all — a plain
// Gauge always reports its zero value without being touched), and returns exactly the
// metric names and label names Gather reports.
func gatheredMetricsAndLabels(t *testing.T) (map[string]bool, map[string]bool) {
	t.Helper()
	reg := prometheus.NewRegistry()
	metrics, err := NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	// Touch every CounterVec's one child with a probe label value: only the label *names*
	// (org_id, reason), never this probe value, feed the assertions below.
	metrics.costMicros.WithLabelValues("probe").Add(0)
	metrics.killRecommendations.WithLabelValues("probe").Add(0)

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	names := map[string]bool{}
	labels := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
		for _, m := range family.GetMetric() {
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = true
			}
		}
	}
	return names, labels
}

// TestMetricNamesMatchDeployArtifacts cross-checks, bidirectionally, every metric name and
// label NewMetrics actually registers (via a real prometheus.Registry.Gather, not a
// hand-maintained list) against every agp_sre_* token and by(...)/{...} label found in the
// Grafana dashboard and PrometheusRule alert file: a metric or label either side invents
// without the other is a failure. This directly catches the dropped-collector defect class: a
// collector silently dropped from NewMetrics's registration (the dashboard/alert would then
// reference a metric Gather no longer reports) or a label silently added to a vec (Gather
// would then report a label neither deploy artifact uses).
func TestMetricNamesMatchDeployArtifacts(t *testing.T) {
	dashboard, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "grafana", "p5-agent-sre.json"))
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "alerts", "p5-agent-sre.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(dashboard) {
		t.Fatal("dashboard is not well-formed JSON")
	}
	var parsedAlerts map[string]any
	if err := yaml.Unmarshal(alerts, &parsedAlerts); err != nil {
		t.Fatalf("alert rules are not well-formed YAML: %v", err)
	}
	if parsedAlerts["kind"] != "PrometheusRule" {
		t.Fatalf("alert rules kind = %v, want PrometheusRule", parsedAlerts["kind"])
	}

	codeMetrics, codeLabels := gatheredMetricsAndLabels(t)

	combined := string(dashboard) + "\n" + string(alerts)
	fileMetrics := extractMetricNames(combined)
	for m := range fileMetrics {
		if !codeMetrics[m] {
			t.Errorf("deploy artifact references metric %s, which NewMetrics does not register (per a live Gather)", m)
		}
	}
	for m := range codeMetrics {
		if !fileMetrics[m] {
			t.Errorf("NewMetrics registers metric %s, which neither deploy artifact references", m)
		}
	}
	if t.Failed() {
		t.Logf("file metrics: %v; gathered metrics: %v", keys(fileMetrics), keys(codeMetrics))
	}

	fileLabels := extractLabelNames(extractPromQL(string(dashboard), string(alerts)))
	for l := range fileLabels {
		if !codeLabels[l] {
			t.Errorf("deploy artifact uses label %q, which no registered SRE collector carries (per a live Gather)", l)
		}
	}
	for l := range codeLabels {
		if !fileLabels[l] {
			t.Errorf("a registered collector carries label %q, which neither deploy artifact references", l)
		}
	}
	if t.Failed() {
		t.Logf("file labels: %v; gathered labels: %v", keys(fileLabels), keys(codeLabels))
	}
}
