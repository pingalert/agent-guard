package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

const sandboxTestQuery = "data.sandbox.test.decision"

func TestRunSandboxedRegoTestsOnlyRunsTheNamedTests(t *testing.T) {
	modules := map[string]string{
		"ab_test.rego":  "package a.b\n\nimport rego.v1\n\ntest_t if true\n\ntest_tx if true\n\ntest_u if true\n",
		"axb_test.rego": "package aXb\n\nimport rego.v1\n\ntest_t if true\n",
	}
	for _, c := range []struct {
		name        string
		names, want []string
	}{
		{"one test, whole and literal", []string{"data.a.b.test_t"}, []string{"data.a.b.test_t"}},
		{"two tests of two packages", []string{"data.a.b.test_u", "data.aXb.test_t"}, []string{"data.a.b.test_u", "data.aXb.test_t"}},
		{"a name that matches nothing", []string{"data.a.b.test_nope"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			results, err := RunSandboxedRegoTestsOnly(context.Background(), modules, nil, 0, c.names)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range results {
				if r.Outcome != TestPass {
					t.Errorf("%s.%s: %s", r.Package, r.Name, r.Outcome)
				}
				got = append(got, r.Package+"."+r.Name)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Fatalf("ran %v, want %v", got, c.want)
			}
		})
	}
	if _, err := RunSandboxedRegoTestsOnly(context.Background(), modules, nil, 0, nil); !errors.Is(err, ErrSandboxConfig) {
		t.Fatalf("no names: error %v, want ErrSandboxConfig", err)
	}
	all, err := RunSandboxedRegoTests(context.Background(), modules, nil, 0)
	if err != nil || len(all) != 4 {
		t.Fatalf("RunSandboxedRegoTests ran %d tests (error %v), want all 4", len(all), err)
	}
}

func sandboxInput(capability string) Input {
	return Input{
		Principal:      Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: "PRINCIPAL_TYPE_V1_AGENT"},
		Purpose:        "support.agent",
		Capability:     capability,
		Resource:       Resource{Type: "tool", ID: "018f6b2a-7c3e-7a11-8b4d-000000000003"},
		Environment:    "local",
		Classification: []string{"internal"},
		Risk:           Risk{Level: "RISK_LEVEL_V1_LOW"},
	}
}

func sandboxModule(body string) map[string]string {
	return map[string]string{"policy.rego": "package sandbox.test\n\nimport rego.v1\n\n" + body + "\n"}
}

const allowDecision = `{"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}`

// unsafeCalls is one well-typed call of every refused built-in: without the sandbox each
// module compiles, so the sandbox's refusal is the only reason it does not.
var unsafeCalls = map[string]string{
	"http.send":              `http.send({"method": "get", "url": "http://127.0.0.1:1/"}).status_code == 200`,
	"net.lookup_ip_addr":     `count(net.lookup_ip_addr("localhost")) > 0`,
	"net.cidr_expand":        `count(net.cidr_expand("10.0.0.0/30")) > 0`,
	"opa.runtime":            `opa.runtime() != {}`,
	"time.now_ns":            `time.now_ns() > 0`,
	"rand.intn":              `rand.intn("seed", 10) >= 0`,
	"uuid.rfc4122":           `uuid.rfc4122("seed") != ""`,
	"trace":                  `trace("note")`,
	"print":                  `print("note")`,
	"io.jwt.encode_sign":     `io.jwt.encode_sign({"alg": "HS256"}, {"sub": "a"}, {"kty": "oct", "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}) != ""`,
	"io.jwt.encode_sign_raw": `io.jwt.encode_sign_raw("{}", "{}", "{}") != ""`,
	"io.jwt.decode_verify":   `io.jwt.decode_verify("a.b.c", {"secret": "x"})[0]`,
}

func TestSandboxRefusesEveryUnsafeBuiltinAtCompileTime(t *testing.T) {
	names := SandboxUnsafeBuiltins()
	if len(names) != len(unsafeCalls) {
		t.Fatalf("refused built-ins %v, calls for %d", names, len(unsafeCalls))
	}
	for _, name := range names {
		call, ok := unsafeCalls[name]
		if !ok {
			t.Fatalf("no call for refused built-in %s", name)
		}
		t.Run(name, func(t *testing.T) {
			modules := sandboxModule("decision := " + allowDecision + " if {\n\t" + call + "\n}")
			// Outside the sandbox the module is valid Rego...
			options := []func(*rego.Rego){rego.Query(sandboxTestQuery), rego.SetRegoVersion(ast.RegoV1), rego.Module("policy.rego", modules["policy.rego"])}
			if _, err := rego.New(options...).PrepareForEval(context.Background()); err != nil {
				t.Fatalf("the call does not compile even without the sandbox: %v", err)
			}
			// ...and in the sandbox it is a compile error, for the evaluator and the test runner.
			eval, err := NewSandboxed(SandboxConfig{Query: sandboxTestQuery, Modules: modules})
			if !errors.Is(err, ErrSandboxCompile) || eval != nil {
				t.Fatalf("NewSandboxed = %v, %v; want ErrSandboxCompile", eval, err)
			}
			tests := map[string]string{"policy.rego": modules["policy.rego"], "policy_test.rego": "package sandbox.test_test\n\nimport rego.v1\n\ntest_x if data.sandbox.test.decision.outcome == \"allow\"\n"}
			if _, err := RunSandboxedRegoTests(context.Background(), tests, nil, 0); !errors.Is(err, ErrSandboxCompile) {
				t.Fatalf("RunSandboxedRegoTests = %v; want ErrSandboxCompile", err)
			}
		})
	}
}

// A refused built-in cannot be reached through `with` either: put in the place of a user
// function it is a compile error in the sandbox, and valid Rego outside it.
func TestSandboxRefusesAnUnsafeBuiltinAsAWithReplacement(t *testing.T) {
	for name, body := range map[string]string{
		"uuid.rfc4122 for a user function":   "label(x) := x\n\ndecision := " + allowDecision + " if {\n\tid := label(\"a\") with label as uuid.rfc4122\n\tid != \"\"\n}",
		"uuid.rfc4122 for a built-in":        "decision := " + allowDecision + " if {\n\tid := upper(\"a\") with upper as uuid.rfc4122\n\tid != \"\"\n}",
		"http.send for a user function":      "fetch(request) := {}\n\ndecision := " + allowDecision + " if {\n\tresponse := fetch({\"method\": \"get\", \"url\": \"http://127.0.0.1:1/\"}) with fetch as http.send\n\tresponse.status_code == 200\n}",
		"net.lookup_ip_addr for a user rule": "resolve(name) := []\n\ndecision := " + allowDecision + " if {\n\taddresses := resolve(\"localhost\") with resolve as net.lookup_ip_addr\n\tcount(addresses) > 0\n}",
	} {
		modules := sandboxModule(body)
		options := []func(*rego.Rego){rego.Query(sandboxTestQuery), rego.SetRegoVersion(ast.RegoV1), rego.Module("policy.rego", modules["policy.rego"])}
		if _, err := rego.New(options...).PrepareForEval(context.Background()); err != nil {
			t.Fatalf("%s: the replacement does not compile even without the sandbox: %v", name, err)
		}
		if eval, err := NewSandboxed(SandboxConfig{Query: sandboxTestQuery, Modules: modules}); !errors.Is(err, ErrSandboxCompile) || eval != nil {
			t.Fatalf("%s as a with replacement: %v, %v; want ErrSandboxCompile", name, eval, err)
		}
	}
}

// TestSandboxUnsafeBuiltinsCoverTheBundleLoaderList: the sandbox refuses at least what the
// hybrid bundle loader refuses, and every built-in the pinned OPA flags non-deterministic.
func TestSandboxUnsafeBuiltinsCoverTheBundleLoaderList(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "exec", "toolgw", "bundle_archive.go"))
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`(?s)var bundleUnsafeBuiltins = map\[string\]struct\{\}\{(.*?)\n\}`).FindSubmatch(raw)
	if literal == nil {
		t.Fatal("bundleUnsafeBuiltins not found in internal/exec/toolgw/bundle_archive.go")
	}
	loader := regexp.MustCompile(`"([a-z0-9_.]+)": \{\}`).FindAllSubmatch(literal[1], -1)
	if len(loader) != 9 {
		t.Fatalf("bundle loader list has %d names, want the 9 this test was written against", len(loader))
	}
	for _, m := range loader {
		if _, ok := sandboxUnsafeBuiltins[string(m[1])]; !ok {
			t.Errorf("the bundle loader refuses %s and the sandbox does not", m[1])
		}
	}
	for _, b := range ast.Builtins {
		if _, ok := sandboxUnsafeBuiltins[b.Name]; b.Nondeterministic && !ok {
			t.Errorf("OPA flags %s non-deterministic and the sandbox does not refuse it", b.Name)
		}
	}
	for name := range sandboxUnsafeBuiltins {
		if !slices.ContainsFunc(ast.Builtins, func(b *ast.Builtin) bool { return b.Name == name }) {
			t.Errorf("%s is not a built-in of the pinned OPA", name)
		}
	}
}

func TestSandboxDecidesOverDataWithTheGatewayChecks(t *testing.T) {
	modules := sandboxModule(`decision := ` + allowDecision + ` if {
	input.capability in data.overlay.allowed
} else := {"outcome": "deny", "reasons": ["made_up_reason"], "obligations": ["human_approval", "other"]} if {
	input.capability == "odd.reason"
} else := {"outcome": "maybe", "reasons": ["unmatched"], "obligations": []} if {
	input.capability == "odd.outcome"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}`)
	bundle := Bundle{Version: "draft", Digest: "sha256:" + strings.Repeat("ab", 32)}
	build := func(allowed ...any) *Evaluator {
		t.Helper()
		eval, err := NewSandboxed(SandboxConfig{Bundle: bundle, Query: sandboxTestQuery, Modules: modules, Data: map[string]any{"overlay": map[string]any{"allowed": allowed}}})
		if err != nil {
			t.Fatal(err)
		}
		return eval
	}
	one, other := build("kb.search"), build("billing.lookup")
	for _, tc := range []struct {
		name            string
		eval            *Evaluator
		input           Input
		outcome, reason string
	}{
		{"allowed by this data", one, sandboxInput("kb.search"), "allow", "capability_allowed"},
		{"not allowed by other data", other, sandboxInput("kb.search"), "deny", "unmatched"},
		{"allowed by other data", other, sandboxInput("billing.lookup"), "allow", "capability_allowed"},
		{"a reason outside the allowlist is dropped", one, sandboxInput("odd.reason"), "deny", "sanitized"},
		{"an unknown outcome is a deny", one, sandboxInput("odd.outcome"), "deny", "unknown_outcome"},
		{"the Go pre-check for empty fields", one, func() Input { in := sandboxInput("kb.search"); in.Purpose = ""; return in }(), "deny", "invalid_input"},
		{"the Go pre-check for secrets", one, func() Input {
			in := sandboxInput("kb.search")
			in.Labels = map[string]string{"note": "password"}
			return in
		}(), "deny", "secret_in_input"},
	} {
		got := tc.eval.Decide(context.Background(), tc.input)
		if got.Outcome != tc.outcome || len(got.Reasons) != 1 || got.Reasons[0] != tc.reason || got.Bundle != bundle {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.outcome, tc.reason)
		}
	}
	if got := one.Decide(context.Background(), sandboxInput("odd.reason")); len(got.Obligations) != 1 || got.Obligations[0] != "human_approval" {
		t.Errorf("obligations %v, want the allowlisted one only", got.Obligations)
	}
}

// A failing built-in is an evaluation error in the sandbox, where the gateway's evaluator
// (New) treats it as undefined and falls through to the next rule.
func TestSandboxStrictBuiltinErrors(t *testing.T) {
	modules := sandboxModule(`decision := {"outcome": "deny", "reasons": ["risk_high"], "obligations": []} if {
	to_number(input.capability) > 1
} else := ` + allowDecision)
	sandboxed, err := NewSandboxed(SandboxConfig{Query: sandboxTestQuery, Modules: modules})
	if err != nil {
		t.Fatal(err)
	}
	if got := sandboxed.Decide(context.Background(), sandboxInput("kb.search")); got.Outcome != "deny" || got.Reasons[0] != "evaluator_error" {
		t.Fatalf("sandboxed decision %+v, want deny evaluator_error", got)
	}
	if got := sandboxed.Decide(context.Background(), sandboxInput("7")); got.Outcome != "deny" || got.Reasons[0] != "risk_high" {
		t.Fatalf("sandboxed decision on a number %+v, want deny risk_high", got)
	}
}

func TestSandboxEndlessRuleHitsTheTimeout(t *testing.T) {
	modules := sandboxModule(`decision := ` + allowDecision + ` if {
	count([1 |
		some a in numbers.range(1, 2000)
		some b in numbers.range(1, 2000)
		some c in numbers.range(1, 2000)
		a + b + c < 0
	]) == 0
}`)
	eval, err := NewSandboxed(SandboxConfig{Query: sandboxTestQuery, Modules: modules, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	got := eval.Decide(context.Background(), sandboxInput("kb.search"))
	if got.Outcome != "deny" || got.Reasons[0] != "evaluator_error" {
		t.Fatalf("decision %+v, want deny evaluator_error", got)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("an endless rule ran for %s with a 100ms timeout", elapsed)
	}
	// The same rule as a Rego test is a timeout, not a hang, and the tests after it still run.
	tests := map[string]string{"policy.rego": modules["policy.rego"], "policy_test.rego": `package sandbox.test_test

import rego.v1

test_a_endless if data.sandbox.test.decision.outcome == "allow"

test_b_quick if 1 == 1
`}
	started = time.Now()
	results, err := RunSandboxedRegoTests(context.Background(), tests, nil, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Name != "test_a_endless" || results[0].Outcome != TestTimeout || results[1].Outcome != TestPass {
		t.Fatalf("results %+v, want a timeout then a pass", results)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("an endless test ran for %s with a 100ms timeout", elapsed)
	}
}

func TestSandboxedRegoTestsRunOverData(t *testing.T) {
	modules := map[string]string{
		"policy.rego": sandboxModule(`decision := ` + allowDecision + ` if input.capability in data.overlay.allowed`)["policy.rego"],
		"policy_test.rego": `package sandbox.test_test

import rego.v1

test_loaded_overlay_allows_kb if data.sandbox.test.decision.outcome == "allow" with input as {"capability": "kb.search"}

test_fixture_overlay if {
	data.sandbox.test.decision.outcome == "allow" with input as {"capability": "x.y"} with data.overlay as {"allowed": ["x.y"]}
}

test_strict_builtin_error if to_number("not a number") > 0

todo_test_skipped if false
`}
	run := func(allowed ...any) map[string]string {
		t.Helper()
		results, err := RunSandboxedRegoTests(context.Background(), modules, map[string]any{"overlay": map[string]any{"allowed": allowed}}, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range results {
			if r.Package != "data.sandbox.test_test" {
				t.Fatalf("package %q", r.Package)
			}
			out[r.Name] = r.Outcome
		}
		return out
	}
	want := map[string]string{"test_loaded_overlay_allows_kb": TestPass, "test_fixture_overlay": TestPass, "test_strict_builtin_error": TestError}
	if got := run("kb.search"); len(got) != 3 || got["test_loaded_overlay_allows_kb"] != want["test_loaded_overlay_allows_kb"] ||
		got["test_fixture_overlay"] != TestPass || got["test_strict_builtin_error"] != TestError {
		t.Fatalf("with kb.search loaded: %v, want %v", got, want)
	}
	if got := run("other.thing"); got["test_loaded_overlay_allows_kb"] != TestFail || got["test_fixture_overlay"] != TestPass {
		t.Fatalf("with another overlay loaded: %v", got)
	}
}

func TestSandboxConfigErrors(t *testing.T) {
	good := sandboxModule(`decision := ` + allowDecision)
	for name, cfg := range map[string]SandboxConfig{
		"no modules":        {Query: sandboxTestQuery},
		"query not a rule":  {Query: "data", Modules: good},
		"query with a call": {Query: `data.sandbox.test.decision; http.send({})`, Modules: good},
		"negative timeout":  {Query: sandboxTestQuery, Modules: good, Timeout: -time.Second},
		"timeout too long":  {Query: sandboxTestQuery, Modules: good, Timeout: MaxSandboxTimeout + time.Second},
		"data not JSON":     {Query: sandboxTestQuery, Modules: good, Data: map[string]any{"overlay": make(chan int)}},
	} {
		if eval, err := NewSandboxed(cfg); !errors.Is(err, ErrSandboxConfig) || eval != nil {
			t.Errorf("%s: %v, %v; want ErrSandboxConfig", name, eval, err)
		}
	}
	if _, err := NewSandboxed(SandboxConfig{Query: sandboxTestQuery, Modules: sandboxModule("decision := ")}); !errors.Is(err, ErrSandboxCompile) {
		t.Errorf("a syntax error: %v, want ErrSandboxCompile", err)
	}
	if _, err := RunSandboxedRegoTests(context.Background(), nil, nil, 0); !errors.Is(err, ErrSandboxConfig) {
		t.Errorf("no modules: %v, want ErrSandboxConfig", err)
	}
	if _, err := RunSandboxedRegoTests(context.Background(), map[string]string{"x.rego": "package"}, nil, 0); !errors.Is(err, ErrSandboxCompile) {
		t.Errorf("a syntax error in a test module: %v, want ErrSandboxCompile", err)
	}
}

// New is unchanged: no restriction, the fixed query, the one-second timeout.
func TestNewIsNotSandboxed(t *testing.T) {
	eval := New("v1", map[string]string{"authz.rego": `package platform.authz

import rego.v1

decision := {"outcome": "deny", "reasons": ["risk_high"], "obligations": []} if {
	time.now_ns() < 0
} else := {"outcome": "deny", "reasons": ["risk_medium"], "obligations": []} if {
	to_number(input.capability) > 1
} else := ` + allowDecision + "\n"})
	if !eval.ready || eval.fault != "" || eval.timeout != 0 {
		t.Fatalf("New: ready=%v fault=%q timeout=%s", eval.ready, eval.fault, eval.timeout)
	}
	if got := eval.Decide(context.Background(), sandboxInput("kb.search")); got.Outcome != "allow" {
		t.Fatalf("New's evaluator: %+v, want the built-in error to fall through to allow", got)
	}
}

// TestTemplateSandbox: the adapter the Policy Studio is composed with answers through the same
// sandbox, in built-in types only.
func TestTemplateSandbox(t *testing.T) {
	var sandbox TemplateSandbox
	outcomes, reasons := sandbox.Vocabulary()
	if !slices.Equal(outcomes, []string{"allow", "deny", "require_approval"}) || !slices.Contains(reasons, "capability_allowed") ||
		!slices.Contains(reasons, "unmatched") || slices.Contains(reasons, "made_up_reason") || !slices.IsSorted(reasons) {
		t.Fatalf("vocabulary %v %v", outcomes, reasons)
	}
	valid := `{"principal":{"id":"018f6b2a-7c3e-7a11-8b4d-000000000001","type":"PRINCIPAL_TYPE_V1_AGENT"},"delegation_chain":[{"id":"x","type":"y"}],
		"purpose":"support.agent","capability":"kb.search","resource":{"type":"tool","id":"r"},"environment":"local","classification":["internal"],
		"labels":{"k":"v"},"risk":{"level":"RISK_LEVEL_V1_LOW","score":3}}`
	if !sandbox.ValidInput([]byte(valid)) || !sandbox.ValidInput([]byte(`{}`)) {
		t.Fatal("a policy input was refused")
	}
	for name, raw := range map[string]string{
		"empty": "", "not json": "{", "an array": "[]", "null": "null", "a string": `"x"`, "trailing data": `{} {}`,
		"an envelope field":    `{"capability":"kb.search","tenant_id":"t"}`,
		"autonomy":             `{"capability":"kb.search","autonomy":{"enabled":true}}`,
		"a wrong type":         `{"capability":7}`,
		"a negative score":     `{"risk":{"score":-1}}`,
		"a fractional score":   `{"risk":{"score":1.5}}`,
		"an unknown sub-field": `{"principal":{"id":"x","role":"admin"}}`,
	} {
		if sandbox.ValidInput([]byte(raw)) {
			t.Errorf("%s was accepted as a policy input", name)
		}
	}
	modules := map[string]string{
		"policy.rego": sandboxModule(`decision := ` + allowDecision + ` if input.capability in data.overlay.allowed else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}`)["policy.rego"],
		"policy_test.rego": "package sandbox.test_test\n\nimport rego.v1\n\ntest_b_allowed if data.sandbox.test.decision.outcome == \"allow\" with input as {\"capability\": \"kb.search\"}\n\n" +
			"test_a_denied if data.sandbox.test.decision.outcome == \"allow\" with input as {\"capability\": \"crm.export\"}\n",
	}
	data := map[string]any{"overlay": map[string]any{"allowed": []any{"kb.search"}}}
	names, results, err := sandbox.RegoTests(context.Background(), modules, data, 0)
	if err != nil || !slices.Equal(names, []string{"test_a_denied", "test_b_allowed"}) || !slices.Equal(results, []string{TestFail, TestPass}) {
		t.Fatalf("RegoTests = %v %v %v", names, results, err)
	}
	if _, _, err = sandbox.RegoTests(context.Background(), sandboxModule("decision := "+allowDecision+" if time.now_ns() > 0"), nil, 0); !errors.Is(err, ErrSandboxCompile) {
		t.Fatalf("RegoTests with a refused built-in: %v", err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	decide, err := sandbox.Decider(digest, sandboxTestQuery, map[string]string{"policy.rego": modules["policy.rego"]}, data, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	outcome, why, obligations, err := decide(context.Background(), []byte(valid))
	if err != nil || outcome != "allow" || !slices.Equal(why, []string{"capability_allowed"}) || len(obligations) != 0 {
		t.Fatalf("decision %s %v %v %v", outcome, why, obligations, err)
	}
	// The Go pre-checks of the gateway apply: this input has no purpose.
	if outcome, why, _, err = decide(context.Background(), []byte(`{"capability":"kb.search"}`)); err != nil || outcome != "deny" || !slices.Equal(why, []string{"invalid_input"}) {
		t.Fatalf("pre-check decision %s %v %v", outcome, why, err)
	}
	if _, _, _, err = decide(context.Background(), []byte(`{"tenant_id":"t"}`)); !errors.Is(err, ErrSandboxConfig) {
		t.Fatalf("an input that is not a policy input: %v", err)
	}
	if _, err = sandbox.Decider(digest, sandboxTestQuery, sandboxModule("decision := "+allowDecision+" if opa.runtime() != {}"), nil, 0); !errors.Is(err, ErrSandboxCompile) {
		t.Fatalf("Decider with a refused built-in: %v", err)
	}
	if _, err = sandbox.Decider(digest, "data", map[string]string{"policy.rego": modules["policy.rego"]}, nil, 0); !errors.Is(err, ErrSandboxConfig) {
		t.Fatalf("Decider with a bad query: %v", err)
	}
}
