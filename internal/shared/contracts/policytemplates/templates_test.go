package policytemplates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

var updateEmbedded = flag.Bool("update-embedded", false, "rewrite files/ from policies/templates/")

var (
	repoRoot      = filepath.Join("..", "..", "..", "..")
	canonicalRoot = filepath.Join(repoRoot, "policies", "templates")
	demoPolicy    = filepath.Join(repoRoot, "deploy", "local", "policy", "authz_demo.rego")
)

// DemoOverlay is the overlay equivalent to the local demo policy
// (deploy/local/policy/authz_demo.rego): TestDemoOverlayDecidesLikeTheDemoPolicy proves it.
const demoOverlay = `{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "repo.read_file", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "billing.lookup", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "coding.exec", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "coding.shell", "principal_types": ["agent", "user"], "max_risk": "medium"}
  ],
  "deny_capabilities": ["crm.export"]
}`

func toolAccess(t *testing.T) Template {
	t.Helper()
	tpl, err := Get("tool-access")
	if err != nil {
		t.Fatal(err)
	}
	return tpl
}

func templateFiles() []string {
	return []string{ModuleName, TestModuleName, schemaFile, manifestFile}
}

// TestEmbeddedCopiesEqualTheCanonicalFiles: files/<id>/ is byte-identical to
// policies/templates/<id>/, in both directions, with exactly the four files per template.
func TestEmbeddedCopiesEqualTheCanonicalFiles(t *testing.T) {
	canonical, err := os.ReadDir(canonicalRoot)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, entry := range canonical {
		if !entry.IsDir() {
			t.Fatalf("%s is not a template directory", entry.Name())
		}
		ids = append(ids, entry.Name())
		files, err := os.ReadDir(filepath.Join(canonicalRoot, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range files {
			names = append(names, f.Name())
		}
		want := templateFiles()
		slices.Sort(want)
		if !slices.Equal(names, want) {
			t.Fatalf("policies/templates/%s holds %v, want exactly %v", entry.Name(), names, want)
		}
		for _, name := range names {
			source, err := os.ReadFile(filepath.Join(canonicalRoot, entry.Name(), name))
			if err != nil {
				t.Fatal(err)
			}
			copyPath := filepath.Join("files", entry.Name(), name)
			if *updateEmbedded {
				if err = os.MkdirAll(filepath.Dir(copyPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(copyPath, source, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			embeddedCopy, err := os.ReadFile(copyPath)
			if err != nil || !bytes.Equal(embeddedCopy, source) {
				t.Fatalf("%s differs from policies/templates/%s/%s (run with -update-embedded): %v", copyPath, entry.Name(), name, err)
			}
		}
	}
	copies, err := os.ReadDir("files")
	if err != nil {
		t.Fatal(err)
	}
	var copied []string
	for _, entry := range copies {
		copied = append(copied, entry.Name())
		files, _ := os.ReadDir(filepath.Join("files", entry.Name()))
		if len(files) != len(templateFiles()) {
			t.Fatalf("files/%s holds %d files, want %d", entry.Name(), len(files), len(templateFiles()))
		}
	}
	if !slices.Equal(copied, ids) {
		t.Fatalf("embedded templates %v, canonical templates %v", copied, ids)
	}
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	var loaded []string
	for _, tpl := range all {
		loaded = append(loaded, tpl.ID)
	}
	if !slices.Equal(loaded, ids) {
		t.Fatalf("catalogue %v, canonical templates %v", loaded, ids)
	}
}

func TestToolAccessTemplate(t *testing.T) {
	tpl := toolAccess(t)
	if tpl.Title == "" || tpl.Description == "" || tpl.Version != 1 || tpl.Entrypoint != "data.templates.tool_access.decision" {
		t.Fatalf("template %+v", tpl)
	}
	if tpl.Digest != policyversion.SourceDigest([]byte(tpl.Source)) || !policyversion.ValidDigest(tpl.Digest) {
		t.Fatalf("digest %s is not the SHA-256 of policy.rego", tpl.Digest)
	}
	if !strings.Contains(tpl.Source, "package templates.tool_access\n") || !strings.Contains(tpl.Tests, "package templates.tool_access_test\n") {
		t.Fatal("the template's packages are not templates.tool_access and templates.tool_access_test")
	}
	if strings.Contains(tpl.Source, "\npackage platform.") {
		t.Fatal("a template may not be a second module of platform.authz")
	}
	if string(tpl.DefaultOverlay) != `{"capabilities":[]}` {
		t.Fatalf("default overlay %s", tpl.DefaultOverlay)
	}
	want := map[string][]string{"capabilities": {"capability"}, "deny_agent_capabilities": {"agent_id", "capability"}, "pre_approvals": {"agent_id", "capability"}}
	if !reflect.DeepEqual(tpl.ListKeys, want) {
		t.Fatalf("list keys %v", tpl.ListKeys)
	}
	if _, err := Get("no-such-template"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown template: %v", err)
	}
	// The policy's first three checks are the platform policy's, verbatim.
	platform, err := os.ReadFile(filepath.Join(repoRoot, "policies", "platform", "authz.rego"))
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(platform), "decision := ")
	end := strings.Index(string(platform), `} else := {"outcome": "allow"`)
	if start < 0 || end < start {
		t.Fatal("the platform policy's first checks were not found")
	}
	if first := string(platform)[start:end]; strings.Count(first, "else :=") != 7 || !strings.Contains(tpl.Source, first) {
		t.Fatal("the template does not carry the platform policy's first three checks verbatim")
	}
}

func TestValidateOverlay(t *testing.T) {
	tpl := toolAccess(t)
	canonical, violations, err := tpl.Validate([]byte(demoOverlay))
	if err != nil || len(violations) != 0 {
		t.Fatalf("the demo overlay: %v %v", violations, err)
	}
	want := `{"capabilities":[{"capability":"kb.search","max_risk":"medium","principal_types":["agent","user"]},{"capability":"repo.read_file","max_risk":"medium","principal_types":["agent","user"]},{"capability":"billing.lookup","max_risk":"medium","principal_types":["agent","user"]},{"capability":"coding.exec","max_risk":"medium","principal_types":["agent","user"]},{"capability":"coding.shell","max_risk":"medium","principal_types":["agent","user"]}],"deny_capabilities":["crm.export"]}`
	if string(canonical) != want {
		t.Fatalf("canonical overlay\n%s\nwant\n%s", canonical, want)
	}
	full := `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low","environments":["local","prod-saas"]}],
		"deny_capabilities":["crm.export"],
		"deny_agent_capabilities":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"kb.search"}],
		"pre_approvals":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"billing.lookup","max_per_day":20}]}`
	if _, violations, err := tpl.Validate([]byte(full)); err != nil {
		t.Fatalf("an overlay using every field: %v %v", violations, err)
	}
	rule := `{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}`
	for _, tc := range []struct {
		name, overlay string
		pointers      []string
	}{
		{"not an object", `[]`, []string{"/"}},
		{"capabilities missing", `{}`, []string{"/"}},
		{"unknown property", `{"capabilities":[],"allow_everything":true}`, []string{"/"}},
		{"risk level high is not a choice", `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"high"}]}`, []string{"/capabilities/0/max_risk"}},
		{"unknown principal type", `{"capabilities":[{"capability":"kb.search","principal_types":["robot"],"max_risk":"low"}]}`, []string{"/capabilities/0/principal_types/0"}},
		{"no principal type", `{"capabilities":[{"capability":"kb.search","principal_types":[],"max_risk":"low"}]}`, []string{"/capabilities/0/principal_types"}},
		{"empty environments", `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low","environments":[]}]}`, []string{"/capabilities/0/environments"}},
		{"unknown environment", `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low","environments":["prod"]}]}`, []string{"/capabilities/0/environments/0"}},
		{"capability not a tool name", `{"capabilities":[{"capability":"KB Search","principal_types":["agent"],"max_risk":"low"}]}`, []string{"/capabilities/0/capability"}},
		{"unknown rule field", `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low","note":"x"}]}`, []string{"/capabilities/0"}},
		{"two violations", `{"capabilities":[` + rule + `,{"capability":"x","principal_types":["agent"],"max_risk":"none"}]}`, []string{"/capabilities/1/capability", "/capabilities/1/max_risk"}},
		{"two rules for one capability", `{"capabilities":[` + rule + `,` + rule + `]}`, []string{"/capabilities/1"}},
		{"deny not a tool name", `{"capabilities":[],"deny_capabilities":["*"]}`, []string{"/deny_capabilities/0"}},
		{"duplicate deny", `{"capabilities":[],"deny_capabilities":["a.b","a.b"]}`, []string{"/deny_capabilities"}},
		{"agent id not a uuid", `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"agent-7","capability":"a.b"}]}`, []string{"/deny_agent_capabilities/0/agent_id"}},
		{"duplicate agent deny", `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b"},{"capability":"a.b","agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001"}]}`, []string{"/deny_agent_capabilities/1"}},
		{"cap zero", `{"capabilities":[],"pre_approvals":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b","max_per_day":0}]}`, []string{"/pre_approvals/0/max_per_day"}},
		{"cap too large", `{"capabilities":[],"pre_approvals":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b","max_per_day":10001}]}`, []string{"/pre_approvals/0/max_per_day"}},
		{"two caps for one agent and capability", `{"capabilities":[],"pre_approvals":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b","max_per_day":1},{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b","max_per_day":2}]}`, []string{"/pre_approvals/1"}},
	} {
		canonical, violations, err := tpl.Validate([]byte(tc.overlay))
		if !errors.Is(err, ErrOverlay) || canonical != nil || !slices.Equal(violations, tc.pointers) {
			t.Errorf("%s: %s, %v, %v; want ErrOverlay at %v", tc.name, canonical, violations, err, tc.pointers)
		}
	}
	// Not canonicalisable or too large: refused with no pointer.
	for name, overlay := range map[string]string{
		"empty": "", "not json": "{", "duplicate key": `{"capabilities":[],"capabilities":[]}`, "a fraction": `{"capabilities":[],"pre_approvals":[{"agent_id":"018f6b2a-7c3e-7a11-8b4d-000000000001","capability":"a.b","max_per_day":1.5}]}`,
		"too large": `{"capabilities":[],"deny_capabilities":["` + strings.Repeat("a", MaxOverlayBytes) + `"]}`,
	} {
		if canonical, violations, err := tpl.Validate([]byte(overlay)); !errors.Is(err, ErrOverlay) || canonical != nil || violations != nil {
			t.Errorf("%s: %s, %v, %v", name, canonical, violations, err)
		}
	}
	// A property name the schema does not define is never echoed.
	if _, violations, _ := tpl.Validate([]byte(`{"capabilities":[],"deny_capabilities":{"S3cret Name!":1}}`)); !slices.Equal(violations, []string{"/deny_capabilities"}) {
		t.Errorf("violations %v", violations)
	}
	// Many violations are bounded.
	var many []string
	for range 40 {
		many = append(many, `{"capability":"X","principal_types":["agent"],"max_risk":"low"}`)
	}
	if _, violations, _ := tpl.Validate([]byte(`{"capabilities":[` + strings.Join(many, ",") + `]}`)); len(violations) != MaxViolations {
		t.Errorf("%d violations reported, want %d", len(violations), MaxViolations)
	}
}

// TestPoliciesTreeRegoTestsPass runs every Rego test under policies/ in one compilation, which
// is what `opa test ./policies` does (the Makefile's command needs the network to resolve the
// opa command; this is the same loader and runner, from the pinned module).
func TestPoliciesTreeRegoTestsPass(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	results, err := policy.RunRegoTests(ctx, filepath.Join(repoRoot, "policies"))
	if err != nil {
		t.Fatalf("policies/ does not compile as one tree: %v", err)
	}
	seen := 0
	for _, r := range results {
		if !r.Pass {
			t.Errorf("%s failed", r.Name)
		}
		if strings.HasPrefix(r.Name, "test_overlay_") || strings.HasPrefix(r.Name, "test_demo_overlay_") {
			seen++
		}
	}
	if len(results) < 50 || seen < 8 {
		t.Fatalf("%d tests ran, %d of them the template's; the tree was not loaded", len(results), seen)
	}
}

func decoded(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// templateSettleWindow is how long a run whose only non-pass outcomes are timeouts keeps being repeated
//: the gate's parallel go test starves this package's CPU for minutes, not for three attempts.
// templateSettlePause separates the attempts. templateSettleReserve is how long before the go test
// deadline the window must end, so the last attempt (a fully starved one is at most 18 x 5 s = 90 s plus
// compile time) and the work after the loop still finish by assertion, not by a package timeout.
const (
	templateSettleWindow  = 4 * time.Minute
	templateSettlePause   = 10 * time.Second
	templateSettleReserve = 150 * time.Second
)

// templateBudget is the per-test budget of the production sandbox, the hard cap (a longer one is
// refused), so a loaded lane can only be answered with a retry, never a longer budget.
const templateBudget = policy.MaxSandboxTimeout

// settleWindow is templateSettleWindow, shortened so the window ends at least templateSettleReserve
// before the go test deadline (when there is one) and never below zero (zero: one attempt, no retry).
func settleWindow(deadline time.Time, ok bool, now time.Time) time.Duration {
	w := templateSettleWindow
	if ok {
		w = min(w, deadline.Sub(now)-templateSettleReserve)
	}
	return max(w, 0)
}

// runTemplateTests runs the template's Rego tests in the sandbox with the production budget,
// templateBudget.: the gate lanes are shared and loaded, and a test can
// come back "timeout" on a tree where it passes. When every non-pass outcome of a run is a timeout
// (and there is at least one), only the tests that timed out run again (settlingRun) after a pause, for as long as the settle window
// (settleWindow) allows, and the last run's results are returned. Timeouts that outlast the window, or
// any fail or error, still fail. The budget is unchanged.
func runTemplateTests(t *testing.T, tpl Template, data map[string]any) []policy.SandboxTestResult {
	t.Helper()
	modules := map[string]string{ModuleName: tpl.Source, TestModuleName: tpl.Tests}
	d, ok := t.Deadline()
	window := settleWindow(d, ok, time.Now())
	results, err := runUntilSettled(settlingRun(func() ([]policy.SandboxTestResult, error) {
		return policy.RunSandboxedRegoTests(context.Background(), modules, data, templateBudget)
	}, func(names []string) ([]policy.SandboxTestResult, error) {
		return policy.RunSandboxedRegoTestsOnly(context.Background(), modules, data, templateBudget, names)
	}), window, templateSettlePause, time.Now, time.Sleep)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

// runUntilSettled calls run, and calls it again after one pause only when the last results are
// retryable timeouts and the next attempt is expected to end inside the window: elapsed + pause + d <=
// window, d being the last attempt's duration. It returns the last attempt's results, and an error from
// a run at once. A window of 0 gives exactly one call.
func runUntilSettled(run func() ([]policy.SandboxTestResult, error), window, pause time.Duration, now func() time.Time, sleep func(time.Duration)) ([]policy.SandboxTestResult, error) {
	start := now()
	for i := 1; ; i++ {
		began := now()
		results, err := run()
		if err != nil {
			return nil, err
		}
		d := now().Sub(began)
		n, retry := retryableTimeouts(results)
		elapsed := now().Sub(start)
		if !retry || elapsed+pause+d > window {
			return results, nil
		}
		fmt.Fprintf(os.Stderr, "retrying after %d sandbox timeout(s) under load (attempt %d, %v elapsed of %v window)\n", n, i, elapsed.Round(time.Second), window)
		sleep(pause)
	}
}

// TestTemplateBudgetIsTheProductionBudget: the tests are not run under a shorter or longer budget
// than production's.
func TestTemplateBudgetIsTheProductionBudget(t *testing.T) {
	if templateBudget != policy.MaxSandboxTimeout {
		t.Fatalf("templateBudget = %v, want policy.MaxSandboxTimeout %v", templateBudget, policy.MaxSandboxTimeout)
	}
}

// TestRunUntilSettled: the retry runs inside a settle window on a fake clock (no real sleep), pauses
// between attempts, is typed to timeouts, stops by the next-attempt rule elapsed + pause + d <= window,
// and returns the last attempt. A loop that does not stop ends by assertion (run called more often than
// scripted).
func TestRunUntilSettled(t *testing.T) {
	r := func(o string) policy.SandboxTestResult { return policy.SandboxTestResult{Name: "t", Outcome: o} }
	pass, to, fail := r(policy.TestPass), r(policy.TestTimeout), r(policy.TestFail)
	boom := errors.New("boom")
	type step struct {
		results []policy.SandboxTestResult
		err     error
	}
	res := func(rs ...policy.SandboxTestResult) step { return step{results: rs} }
	const (
		pause   = 10 * time.Second
		attempt = 30 * time.Second
	)
	// spec worked example: six all-timeout attempts of 30 s with 10 s pauses.
	sixTimeouts := []step{res(to), res(to), res(to), res(to), res(to), res(pass, to, to)}
	for _, c := range []struct {
		name       string
		window     time.Duration
		steps      []step
		wantCalls  int
		wantSleeps int
		want       []policy.SandboxTestResult
		wantErr    error
	}{
		{"pass first", 240 * time.Second, []step{res(pass)}, 1, 0, []policy.SandboxTestResult{pass}, nil},
		{"timeouts then pass", 240 * time.Second, []step{res(to), res(to, pass), res(pass)}, 3, 2, []policy.SandboxTestResult{pass}, nil},
		{"timeouts past the window", 240 * time.Second, sixTimeouts, 6, 5, []policy.SandboxTestResult{pass, to, to}, nil},
		{"boundary, allowed", 230 * time.Second, sixTimeouts, 6, 5, []policy.SandboxTestResult{pass, to, to}, nil},
		{"boundary, refused", 230*time.Second - time.Nanosecond, sixTimeouts, 5, 4, []policy.SandboxTestResult{to}, nil},
		{"timeout and fail together", 240 * time.Second, []step{res(to, fail), res(pass)}, 1, 0, []policy.SandboxTestResult{to, fail}, nil},
		{"fail alone", 240 * time.Second, []step{res(pass, fail), res(pass)}, 1, 0, []policy.SandboxTestResult{pass, fail}, nil},
		{"error on a later attempt", 240 * time.Second, []step{res(to), {err: boom}, res(pass)}, 2, 1, nil, boom},
		{"zero window", 0, []step{res(to), res(pass)}, 1, 0, []policy.SandboxTestResult{to}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
			now := func() time.Time { return clock }
			var sleeps []time.Duration
			sleep := func(d time.Duration) { sleeps = append(sleeps, d); clock = clock.Add(d) }
			calls := 0
			run := func() ([]policy.SandboxTestResult, error) {
				if calls >= len(c.steps) {
					t.Fatalf("run called %d times, more than scripted", calls+1)
				}
				s := c.steps[calls]
				calls++
				clock = clock.Add(attempt)
				return s.results, s.err
			}
			got, err := runUntilSettled(run, c.window, pause, now, sleep)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("err = %v, want %v", err, c.wantErr)
			}
			if calls != c.wantCalls {
				t.Fatalf("run called %d times, want %d", calls, c.wantCalls)
			}
			if len(sleeps) != c.wantSleeps {
				t.Fatalf("slept %d times, want %d", len(sleeps), c.wantSleeps)
			}
			for i, d := range sleeps {
				if d != pause {
					t.Fatalf("sleep %d = %v, want the pause %v", i, d, pause)
				}
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("results = %v, want %v", got, c.want)
			}
		})
	}
}

// TestSettleWindow: the window ends at least templateSettleReserve before the go test deadline and is
// never negative (fake deadlines, no real wait).
func TestSettleWindow(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	const w, reserve = 4 * time.Minute, 150 * time.Second
	for _, c := range []struct {
		name     string
		deadline time.Time
		ok       bool
		want     time.Duration
	}{
		{"no deadline", time.Time{}, false, w},
		{"deadline 10 min away", now.Add(10 * time.Minute), true, w},
		{"exactly reserve + window away", now.Add(reserve + w), true, w},
		{"reserve + window minus 1ns", now.Add(reserve + w - time.Nanosecond), true, w - time.Nanosecond},
		{"reserve + 1 min", now.Add(reserve + time.Minute), true, time.Minute},
		{"exactly the reserve", now.Add(reserve), true, 0},
		{"30 s away", now.Add(30 * time.Second), true, 0},
		{"deadline in the past", now.Add(-time.Hour), true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := settleWindow(c.deadline, c.ok, now); got != c.want {
				t.Fatalf("settleWindow = %v, want %v", got, c.want)
			}
		})
	}
}

// TestSettleConstants pins the window, the pause and the reserve, and that window + reserve fits the
// default go test limit.
func TestSettleConstants(t *testing.T) {
	if templateSettleWindow != 4*time.Minute {
		t.Fatalf("templateSettleWindow = %v, want 4m", templateSettleWindow)
	}
	if templateSettlePause != 10*time.Second {
		t.Fatalf("templateSettlePause = %v, want 10s", templateSettlePause)
	}
	if templateSettleReserve != 150*time.Second {
		t.Fatalf("templateSettleReserve = %v, want 150s", templateSettleReserve)
	}
	if templateSettleWindow+templateSettleReserve >= 10*time.Minute {
		t.Fatalf("window + reserve = %v, want under the default go test limit of 10m", templateSettleWindow+templateSettleReserve)
	}
}

// retryableTimeouts counts the timeouts in a run and says whether to retry it: only when there is
// at least one timeout and no other non-pass outcome.
func retryableTimeouts(results []policy.SandboxTestResult) (n int, retry bool) {
	for _, r := range results {
		switch r.Outcome {
		case policy.TestPass:
		case policy.TestTimeout:
			n++
		default:
			return n, false
		}
	}
	return n, n > 0
}

// TestRetryableTimeoutsOnlyForTimeouts: a run is retried only when every non-pass outcome is a timeout.
func TestRetryableTimeoutsOnlyForTimeouts(t *testing.T) {
	r := func(o string) policy.SandboxTestResult { return policy.SandboxTestResult{Name: "t", Outcome: o} }
	for _, c := range []struct {
		name      string
		results   []policy.SandboxTestResult
		n         int
		wantRetry bool
	}{
		{"all pass", []policy.SandboxTestResult{r(policy.TestPass), r(policy.TestPass)}, 0, false},
		{"one timeout, rest pass", []policy.SandboxTestResult{r(policy.TestPass), r(policy.TestTimeout), r(policy.TestPass)}, 1, true},
		{"two timeouts", []policy.SandboxTestResult{r(policy.TestTimeout), r(policy.TestTimeout)}, 2, true},
		{"timeout and fail", []policy.SandboxTestResult{r(policy.TestTimeout), r(policy.TestFail)}, 1, false},
		{"timeout and error", []policy.SandboxTestResult{r(policy.TestTimeout), r(policy.TestError)}, 1, false},
		{"fail alone", []policy.SandboxTestResult{r(policy.TestPass), r(policy.TestFail)}, 0, false},
		{"empty", nil, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, retry := retryableTimeouts(c.results)
			if retry != c.wantRetry || n != c.n {
				t.Fatalf("retryableTimeouts = (%d, %v), want (%d, %v)", n, retry, c.n, c.wantRetry)
			}
		})
	}
}

// TestTemplateRegoTestsPassOverAnyValidOverlay: in the sandbox, the template's own tests pass
// whatever valid overlay is loaded (the overlay tests then check that overlay).
func TestTemplateRegoTestsPassOverAnyValidOverlay(t *testing.T) {
	tpl := toolAccess(t)
	var rules, denies, agentDenies, caps []string
	for i := range 200 {
		rules = append(rules, fmt.Sprintf(`{"capability":"t%d.c","principal_types":["agent","user"],"max_risk":"medium","environments":["local"]}`, i))
		denies = append(denies, fmt.Sprintf(`"t%d.c"`, i*2))
		agentDenies = append(agentDenies, fmt.Sprintf(`{"agent_id":"018f6b2a-7c3e-7a11-8b4d-%012d","capability":"t%d.c"}`, i, i))
		caps = append(caps, fmt.Sprintf(`{"agent_id":"018f6b2a-7c3e-7a11-8b4d-%012d","capability":"t%d.c","max_per_day":%d}`, i, i, i+1))
	}
	largest := `{"capabilities":[` + strings.Join(rules, ",") + `],"deny_capabilities":[` + strings.Join(denies, ",") + `],"deny_agent_capabilities":[` +
		strings.Join(agentDenies, ",") + `],"pre_approvals":[` + strings.Join(caps, ",") + `]}`
	for name, overlay := range map[string]string{
		"default": string(tpl.DefaultOverlay), "demo": demoOverlay, "largest the schema allows": largest,
		"deny and allow the same": `{"capabilities":[{"capability":"a.b","principal_types":["user"],"max_risk":"low"}],"deny_capabilities":["a.b"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			canonical, violations, err := tpl.Validate([]byte(overlay))
			if err != nil {
				t.Fatalf("overlay invalid: %v %v", violations, err)
			}
			started := time.Now()
			results := runTemplateTests(t, tpl, map[string]any{DataKey: decoded(t, string(canonical))})
			if len(results) < 18 {
				t.Fatalf("%d tests ran", len(results))
			}
			for _, r := range results {
				if r.Outcome != policy.TestPass {
					t.Errorf("%s: %s", r.Name, r.Outcome)
				}
			}
			t.Logf("%d tests in %s", len(results), time.Since(started))
		})
	}
	// With no overlay at all (what `opa test ./policies` loads) they pass as well.
	results, err := policy.RunSandboxedRegoTests(context.Background(), map[string]string{ModuleName: tpl.Source, TestModuleName: tpl.Tests}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Outcome != policy.TestPass {
			t.Errorf("no overlay: %s: %s", r.Name, r.Outcome)
		}
	}
}

// ---- equivalence with the local demo policy ----------------------------------------------------

const (
	agentType   = "PRINCIPAL_TYPE_V1_AGENT"
	userType    = "PRINCIPAL_TYPE_V1_USER"
	serviceType = "PRINCIPAL_TYPE_V1_SERVICE"
)

var (
	capabilities = []string{"kb.search", "repo.read_file", "billing.lookup", "coding.exec", "coding.shell", "crm.export", "payments.refund.execute", "repo.post_review_comment",
		"dataset.read", "dataset.write", "kb.search.admin", "KB.SEARCH", "kb", "kb.search ", ""}
	principalTypes = []string{agentType, userType, serviceType, "PRINCIPAL_TYPE_V1_UNSPECIFIED", "agent", "user", ""}
	riskLevels     = []string{"RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_HIGH", "RISK_LEVEL_V1_UNSPECIFIED", "RISK_LEVEL_V1_CRITICAL",
		"risk_level_v1_low", "low", "medium", "RISK_LEVEL_V1_LOW ", ""}
	environments = []string{"local", "staging", "prod-saas", "prod", "LOCAL", ""}
	principalIDs = []string{"018f6b2a-7c3e-7a11-8b4d-000000000001", "018f6b2a-7c3e-7a11-8b4d-000000000009", ""}
)

func demoEvaluators(t *testing.T) (demo, template *policy.Evaluator) {
	t.Helper()
	source, err := os.ReadFile(demoPolicy)
	if err != nil {
		t.Fatal(err)
	}
	tpl := toolAccess(t)
	canonical, _, err := tpl.Validate([]byte(demoOverlay))
	if err != nil {
		t.Fatal(err)
	}
	template, err = policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: map[string]string{ModuleName: tpl.Source},
		Data: map[string]any{DataKey: decoded(t, string(canonical))}})
	if err != nil {
		t.Fatal(err)
	}
	// Exactly as cmd/tool-gw loads the demo policy today.
	return policy.New("demo-authz-v1", map[string]string{"authz.rego": string(source)}), template
}

// TestDemoOverlayDecidesLikeTheDemoPolicy: through the evaluator the Tool Gateway uses, the
// template with the demo overlay gives the demo policy's decision for every policy input of
// the table (every combination of capability, principal type and id, risk level, environment,
// and each label, classification, delegation and missing-field variant).
func TestDemoOverlayDecidesLikeTheDemoPolicy(t *testing.T) {
	demo, template := demoEvaluators(t)
	variants := map[string]func(*policy.Input){
		"plain": func(*policy.Input) {},
		"label": func(in *policy.Input) {
			in.Labels = map[string]string{"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"}
		},
		"label naming a tok": func(in *policy.Input) { in.Labels = map[string]string{"note": "a tok" + "en here"} },
		"label secret value": func(in *policy.Input) { in.Labels = map[string]string{"note": "pass" + "word"} },
		"delegated": func(in *policy.Input) {
			in.DelegationChain = []policy.Principal{{ID: "018f6b2a-7c3e-7a11-8b4d-000000000002", Type: userType}}
		},
		"no purpose":          func(in *policy.Input) { in.Purpose = "" },
		"no resource type":    func(in *policy.Input) { in.Resource.Type = "" },
		"no classification":   func(in *policy.Input) { in.Classification = nil },
		"empty classificaton": func(in *policy.Input) { in.Classification = []string{""} },
		"risk score":          func(in *policy.Input) { in.Risk.Score = 95 },
	}
	compared, allowed := 0, 0
	compare := func(name string, mutate func(*policy.Input), capability, kind, level, environment, id string) {
		in := policy.Input{Principal: policy.Principal{ID: id, Type: kind}, Purpose: "support.agent", Capability: capability,
			Resource: policy.Resource{Type: "tool", ID: "018f6b2a-7c3e-7a11-8b4d-000000000003"}, Environment: environment,
			Classification: []string{"internal"}, Risk: policy.Risk{Level: level}}
		mutate(&in)
		want, got := demo.Decide(context.Background(), in), template.Decide(context.Background(), in)
		if want.Outcome != got.Outcome || !slices.Equal(want.Reasons, got.Reasons) || !slices.Equal(want.Obligations, got.Obligations) {
			t.Fatalf("%s %+v:\n demo     %s %v %v\n template %s %v %v", name, in, want.Outcome, want.Reasons, want.Obligations, got.Outcome, got.Reasons, got.Obligations)
		}
		compared++
		if got.Outcome == "allow" {
			allowed++
		}
	}
	for _, capability := range capabilities {
		for _, kind := range principalTypes {
			for _, level := range riskLevels {
				// The full product for the plain input...
				for _, environment := range environments {
					for _, id := range principalIDs {
						compare("plain", variants["plain"], capability, kind, level, environment, id)
					}
				}
				// ...and every variant for each capability, principal type and risk level.
				for name, mutate := range variants {
					compare(name, mutate, capability, kind, level, "local", principalIDs[0])
				}
			}
		}
	}
	cells := len(capabilities) * len(principalTypes) * len(riskLevels)
	if want := cells * (len(environments)*len(principalIDs) + len(variants)); compared != want || allowed < 100 {
		t.Fatalf("%d inputs compared (want %d), %d allowed", compared, want, allowed)
	}
	t.Logf("%d inputs compared, %d allowed", compared, allowed)
}

// TestDemoOverlayDecidesLikeTheDemoPolicyOnRawDocuments compares the two policies on raw input
// documents the Go evaluator never builds (envelope fields outside the authorization subset,
// missing objects, values of the wrong type), with the same evaluation options for both.
func TestDemoOverlayDecidesLikeTheDemoPolicyOnRawDocuments(t *testing.T) {
	source, err := os.ReadFile(demoPolicy)
	if err != nil {
		t.Fatal(err)
	}
	tpl := toolAccess(t)
	canonical, _, err := tpl.Validate([]byte(demoOverlay))
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(query, name, module string, data map[string]any) rego.PreparedEvalQuery {
		t.Helper()
		prepared, err := rego.New(rego.Query(query), rego.SetRegoVersion(ast.RegoV1), rego.Module(name, module), rego.Store(inmem.NewFromObject(data))).
			PrepareForEval(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	demo := prepare("data.platform.authz.decision", "authz.rego", string(source), map[string]any{})
	template := prepare(tpl.Entrypoint, ModuleName, tpl.Source, map[string]any{DataKey: decoded(t, string(canonical))})
	base := func() map[string]any {
		return map[string]any{"capability": "kb.search", "principal": map[string]any{"id": principalIDs[0], "type": agentType},
			"purpose": "support.agent", "resource": map[string]any{"type": "tool"}, "environment": "local",
			"classification": []any{"internal"}, "risk": map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0}}
	}
	var documents []map[string]any
	add := func(mutate func(map[string]any)) {
		for _, capability := range []any{"kb.search", "billing.lookup", "crm.export", "payments.refund.execute", 7, nil, true, []any{"kb.search"}} {
			doc := base()
			doc["capability"] = capability
			mutate(doc)
			documents = append(documents, doc)
		}
	}
	add(func(map[string]any) {})
	for field, value := range map[string]any{"tenant_id": "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d", "action_id": "018f6b2a-7c3e-7a11-8b4d-000000000005",
		"idempotency_key": "demo-1", "occurred_at": "2026-10-11T00:00:00Z", "trace": map[string]any{"trace_id": "0af7651916cd43dd8448eb211c80319c"},
		"policy": map[string]any{"bundle_id": "demo"}, "autonomy": map[string]any{"enabled": true}, "labels": map[string]any{"note": "my Tok" + "en here"}} {
		add(func(doc map[string]any) { doc[field] = value })
	}
	for _, field := range []string{"capability", "principal", "risk", "environment", "labels", "resource"} {
		add(func(doc map[string]any) { delete(doc, field) })
	}
	for _, principal := range []any{map[string]any{}, map[string]any{"type": userType}, map[string]any{"type": 3}, map[string]any{"type": nil}, map[string]any{"id": principalIDs[0]}} {
		add(func(doc map[string]any) { doc["principal"] = principal })
	}
	for _, risk := range []any{map[string]any{}, map[string]any{"score": 0}, map[string]any{"level": 3}, map[string]any{"level": nil}, map[string]any{"level": "RISK_LEVEL_V1_HIGH"},
		map[string]any{"level": "RISK_LEVEL_V1_MEDIUM"}} {
		add(func(doc map[string]any) { doc["risk"] = risk })
	}
	for _, environment := range []any{"", "prod-saas", 4, nil, []any{"local"}} {
		add(func(doc map[string]any) { doc["environment"] = environment })
	}
	eval := func(prepared rego.PreparedEvalQuery, doc map[string]any) any {
		t.Helper()
		results, err := prepared.Eval(context.Background(), rego.EvalInput(doc))
		if err != nil || len(results) != 1 || len(results[0].Expressions) != 1 {
			t.Fatalf("eval %v: %v %v", doc, results, err)
		}
		return results[0].Expressions[0].Value
	}
	outcomes := map[string]int{}
	for _, doc := range documents {
		want, got := eval(demo, doc), eval(template, doc)
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("%v:\n demo     %v\n template %v", doc, want, got)
		}
		outcomes[fmt.Sprint(got)]++
	}
	if len(documents) < 200 || len(outcomes) < 5 {
		t.Fatalf("%d documents, outcomes %v", len(documents), outcomes)
	}
	t.Logf("%d raw documents compared: %v", len(documents), outcomes)
}
