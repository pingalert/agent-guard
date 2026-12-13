package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/open-policy-agent/opa/v1/tester"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// The sandbox (Policy Studio) evaluates a platform-owned policy
// template over a data document a tenant supplied (its overlay). The template is trusted code;
// the data and the input are not. A sandboxed evaluator therefore differs from New in three
// ways, and New itself is unchanged:
//
//   - the network, runtime, time and randomness built-ins are refused when the modules are
//     compiled (sandboxUnsafeBuiltins), so a template can decide on its input and data alone;
//   - a built-in that fails (a type error, for instance) is an evaluation error, which Decide
//     turns into deny "evaluator_error", instead of an undefined value that silently falls
//     through to a later rule;
//   - the query and a base data document are supplied by the caller.
//
// The Go pre-checks, the outcome check and the reason and obligation allowlists of Decide are
// the same code for both, so a sandboxed decision is exactly what the Tool Gateway's first gate
// would record for the same policy and input.

// MaxSandboxTimeout bounds one sandboxed decision or one sandboxed Rego test.
const MaxSandboxTimeout = 5 * time.Second

// sandboxUnsafeBuiltins are refused at compile time. The first nine are the hybrid bundle
// loader's list (internal/exec/toolgw/bundle_archive.go bundleUnsafeBuiltins; TestSandbox
// UnsafeBuiltinsCoverTheBundleLoaderList reads that file). The last three are added here:
// the two signing built-ins are randomised (OPA flags them non-deterministic) and
// io.jwt.decode_verify compares a token's times with the evaluation's wall clock.
var sandboxUnsafeBuiltins = map[string]struct{}{
	"http.send": {}, "net.lookup_ip_addr": {}, "net.cidr_expand": {}, "opa.runtime": {},
	"time.now_ns": {}, "rand.intn": {}, "uuid.rfc4122": {}, "trace": {}, "print": {},
	"io.jwt.encode_sign": {}, "io.jwt.encode_sign_raw": {}, "io.jwt.decode_verify": {},
}

// SandboxUnsafeBuiltins returns the names of the built-ins a sandboxed evaluation refuses,
// sorted.
func SandboxUnsafeBuiltins() []string {
	return slices.Sorted(maps.Keys(sandboxUnsafeBuiltins))
}

var (
	// ErrSandboxConfig: the configuration itself is unusable (no module, a bad query, a
	// timeout out of range, data that is not JSON-shaped).
	ErrSandboxConfig = errors.New("policy: invalid sandbox configuration")
	// ErrSandboxCompile: the modules do not compile in the sandbox (a syntax or type error, or
	// a refused built-in).
	ErrSandboxCompile = errors.New("policy: modules do not compile in the sandbox")

	sandboxQuery = regexp.MustCompile(`^data(\.[a-z_][a-z0-9_]*){2,8}$`)
)

// SandboxConfig describes one sandboxed evaluator.
type SandboxConfig struct {
	// Bundle is reported on every decision (the caller's version label and content digest).
	Bundle Bundle
	// Query is the decision entrypoint, e.g. data.templates.tool_access.decision.
	Query string
	// Modules are the Rego v1 sources by module name.
	Modules map[string]string
	// Data is the base document (JSON-shaped values only), e.g. {"overlay": {...}}.
	Data map[string]any
	// Timeout bounds one decision; zero is the gateway's one second.
	Timeout time.Duration
}

func (c SandboxConfig) valid() bool {
	return len(c.Modules) > 0 && sandboxQuery.MatchString(c.Query) && c.Timeout >= 0 && c.Timeout <= MaxSandboxTimeout
}

// NewSandboxed compiles cfg.Modules once with the sandbox restrictions and returns an
// evaluator whose Decide answers cfg.Query over cfg.Data. An error is ErrSandboxConfig or
// ErrSandboxCompile; neither carries source text.
func NewSandboxed(cfg SandboxConfig) (*Evaluator, error) {
	if !cfg.valid() {
		return nil, ErrSandboxConfig
	}
	if _, err := parseSandboxed(cfg.Modules); err != nil {
		return nil, err
	}
	store, err := sandboxStore(cfg.Data)
	if err != nil {
		return nil, err
	}
	options := []func(*rego.Rego){
		rego.Query(cfg.Query),
		rego.SetRegoVersion(ast.RegoV1),
		rego.UnsafeBuiltins(sandboxUnsafeBuiltins),
		rego.StrictBuiltinErrors(true),
		rego.Store(store),
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Modules)) {
		options = append(options, rego.Module(name, cfg.Modules[name]))
	}
	prepared, err := rego.New(options...).PrepareForEval(context.Background())
	if err != nil {
		return nil, ErrSandboxCompile
	}
	return &Evaluator{bundle: cfg.Bundle, prepared: prepared, ready: true, timeout: cfg.Timeout}, nil
}

// sandboxStore holds the base document. OPA's in-memory store panics on a value that is not
// JSON-shaped; that is a configuration error here.
func sandboxStore(data map[string]any) (store storage.Store, err error) {
	defer func() {
		if recover() != nil {
			store, err = nil, ErrSandboxConfig
		}
	}()
	if data == nil {
		data = map[string]any{}
	}
	return inmem.NewFromObject(data), nil
}

// parseSandboxed parses the modules and refuses every call of a sandbox-unsafe built-in, and
// every `with` that puts one in the place of another function. OPA's
// own check (rego.UnsafeBuiltins, ast.Compiler.WithUnsafeBuiltins) is applied as well, but it
// runs after print calls have been erased from the module, so it never sees print; this walk
// refuses all of them the same way.
func parseSandboxed(modules map[string]string) (map[string]*ast.Module, error) {
	parsed := make(map[string]*ast.Module, len(modules))
	for name, source := range modules {
		module, err := ast.ParseModuleWithOpts(name, source, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil || module == nil {
			return nil, ErrSandboxCompile
		}
		refused := false
		unsafe := func(operator string) {
			if _, ok := sandboxUnsafeBuiltins[operator]; ok {
				refused = true
			}
		}
		ast.WalkExprs(module, func(expr *ast.Expr) bool {
			if expr.IsCall() {
				unsafe(expr.Operator().String())
			}
			// `f() with f as http.send` names the built-in without calling it.
			for _, with := range expr.With {
				if with != nil && with.Value != nil {
					unsafe(with.Value.String())
				}
			}
			return false
		})
		ast.WalkTerms(module, func(term *ast.Term) bool {
			if call, ok := term.Value.(ast.Call); ok && len(call) > 0 {
				unsafe(call[0].String())
			}
			return false
		})
		if refused {
			return nil, ErrSandboxCompile
		}
		parsed[name] = module
	}
	return parsed, nil
}

// SandboxTestResult is the outcome of one Rego test rule run in the sandbox.
type SandboxTestResult struct {
	Package string
	Name    string
	// Outcome is "pass", "fail" (the rule was not true), "error" (the rule could not be
	// evaluated) or "timeout".
	Outcome string
}

// Sandboxed Rego test outcomes.
const (
	TestPass    = "pass"
	TestFail    = "fail"
	TestError   = "error"
	TestTimeout = "timeout"
)

// RunSandboxedRegoTests compiles modules (templates and their tests) with the sandbox
// restrictions and runs every test_ rule over data, one at a time, each bounded by timeout
// (zero: one second). Results are sorted by package and name. It reads no file.
func RunSandboxedRegoTests(ctx context.Context, modules map[string]string, data map[string]any, timeout time.Duration) ([]SandboxTestResult, error) {
	return runSandboxedRegoTests(ctx, modules, data, timeout, "")
}

// RunSandboxedRegoTestsOnly runs only the named Package.Name tests with the same sandbox budget.
// At least one name is required; names matching no test are allowed.
func RunSandboxedRegoTestsOnly(ctx context.Context, modules map[string]string, data map[string]any, timeout time.Duration, names []string) ([]SandboxTestResult, error) {
	if len(names) == 0 {
		return nil, ErrSandboxConfig
	}
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return runSandboxedRegoTests(ctx, modules, data, timeout, "^(?:"+strings.Join(quoted, "|")+")$")
}

func runSandboxedRegoTests(ctx context.Context, modules map[string]string, data map[string]any, timeout time.Duration, filter string) ([]SandboxTestResult, error) {
	if len(modules) == 0 || timeout < 0 || timeout > MaxSandboxTimeout {
		return nil, ErrSandboxConfig
	}
	if timeout == 0 {
		timeout = evalTimeout
	}
	parsed, err := parseSandboxed(modules)
	if err != nil {
		return nil, err
	}
	store, err := sandboxStore(data)
	if err != nil {
		return nil, err
	}
	compiler := ast.NewCompiler().WithDefaultRegoVersion(ast.RegoV1).WithUnsafeBuiltins(sandboxUnsafeBuiltins)
	runner := tester.NewRunner().SetCompiler(compiler).SetStore(store).SetModules(parsed).
		SetTimeout(timeout).SetParallel(1).RaiseBuiltinErrors(true)
	if filter != "" {
		runner = runner.Filter(filter)
	}
	ch, rerr := runner.RunTests(ctx, nil)
	if rerr != nil {
		return nil, ErrSandboxCompile
	}
	var results []SandboxTestResult
	for r := range ch {
		if r == nil || r.Skip {
			continue
		}
		outcome := TestPass
		switch {
		case r.Error != nil && (topdown.IsCancel(r.Error) || errors.Is(r.Error, context.DeadlineExceeded) || errors.Is(r.Error, context.Canceled)):
			outcome = TestTimeout
		case r.Error != nil:
			outcome = TestError
		case r.Fail:
			outcome = TestFail
		}
		results = append(results, SandboxTestResult{Package: r.Package, Name: r.Name, Outcome: outcome})
	}
	slices.SortFunc(results, func(a, b SandboxTestResult) int {
		if a.Package != b.Package {
			if a.Package < b.Package {
				return -1
			}
			return 1
		}
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return results, nil
}

// AllowedReasons returns the reasons Decide keeps on a decision, sorted. A policy that returns
// any other reason has it dropped (and "sanitized" recorded if none is left).
func AllowedReasons() []string {
	return slices.Sorted(maps.Keys(allowedReasons))
}

// Outcomes returns the outcomes Decide accepts from a policy and a Policy Studio test case may
// expect; anything else is a deny "unknown_outcome". A policy may also answer "steer" (
// steer.go), but a steer stands only with the Tool Gateway's entitlement answer
// (Input.SteerTarget), which a sandboxed run has not got: there it is a deny
// steer_target_not_allowed, so it is not offered as an expectation.
func Outcomes() []string {
	return []string{"allow", "deny", "require_approval"}
}

// TemplateSandbox is the sandbox behind an interface of built-in types only, for a caller that
// must not import this package: the Policy Studio (internal/modules/governance/sod/policystudio)
// is also compiled into the process that only publishes versions, which has no use for an
// evaluator. Its method set is policystudio.Sandbox; the composition root passes it in.
type TemplateSandbox struct{}

// Vocabulary returns the outcomes and the reasons a decision can carry.
func (TemplateSandbox) Vocabulary() (outcomes, reasons []string) { return Outcomes(), AllowedReasons() }

// ValidInput reports whether raw is one JSON object in the first gate's policy input shape:
// the fields of Input and no other. autonomy is refused: InputFromEnvelope never fills it, so
// the first gate never sees it. history is accepted, in the gateway's shape and at most
// MaxHistory entries, so a test case can stand for a call late in a run.
func (TemplateSandbox) ValidInput(raw []byte) bool {
	_, ok := decodeSandboxInput(raw)
	return ok
}

func decodeSandboxInput(raw []byte) (Input, bool) {
	var in Input
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return Input{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Input{}, false
	}
	if trimmed := bytes.TrimSpace(raw); in.Autonomy != nil || len(in.History) > MaxHistory || len(trimmed) == 0 || trimmed[0] != '{' {
		return Input{}, false
	}
	return in, true
}

// ReplaySteer is the steer a replayed decision answered: its alternative tool, replacement
// arguments (a JSON object, nil when none) and reason text. The zero value is any other outcome.
type ReplaySteer struct {
	Tool   string
	Args   json.RawMessage
	Reason string
}

// ReplayDecider is Decider for the replay of a recorded decision: the decision of one input
// with a SteerTarget that accepts exactly steerTool, the alternative the signed decision row
// recorded (none when steerTool is ""), since the entitlement was checked when the decision was
// made and the signature binds the tool. It returns the alternative tool of a steer ("" for any
// other outcome), with the steer's replacement arguments and reason text.
func (TemplateSandbox) ReplayDecider(digest, query string, modules map[string]string, data map[string]any, timeout time.Duration) (func(ctx context.Context, raw []byte, steerTool string) (outcome string, reasons []string, steer ReplaySteer, err error), error) {
	eval, err := NewSandboxed(SandboxConfig{Bundle: Bundle{Version: "draft", Digest: digest}, Query: query, Modules: modules, Data: data, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, raw []byte, steerTool string) (string, []string, ReplaySteer, error) {
		in, ok := decodeSandboxInput(raw)
		if !ok {
			return "", nil, ReplaySteer{}, ErrSandboxConfig
		}
		in.SteerTarget = func(_ context.Context, tool string) (bool, error) { return steerTool != "" && tool == steerTool, nil }
		decision := eval.Decide(ctx, in)
		var steer ReplaySteer
		if decision.Outcome == OutcomeSteer && decision.Alternative != nil {
			steer = ReplaySteer{Tool: decision.Alternative.Tool, Args: decision.Alternative.Args, Reason: decision.Reason}
		}
		return decision.Outcome, decision.Reasons, steer, nil
	}, nil
}

// RegoTests is RunSandboxedRegoTests with its results as two parallel lists.
func (TemplateSandbox) RegoTests(ctx context.Context, modules map[string]string, data map[string]any, timeout time.Duration) (names, outcomes []string, err error) {
	results, err := RunSandboxedRegoTests(ctx, modules, data, timeout)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range results {
		names, outcomes = append(names, r.Name), append(outcomes, r.Outcome)
	}
	return names, outcomes, nil
}

// Decider compiles modules once (NewSandboxed) and returns the decision of one input: exactly
// Evaluator.Decide, so with the gateway's Go pre-checks and allowlists. An input that is not a
// policy input is an error.
func (TemplateSandbox) Decider(digest, query string, modules map[string]string, data map[string]any, timeout time.Duration) (func(context.Context, []byte) (string, []string, []string, error), error) {
	eval, err := NewSandboxed(SandboxConfig{Bundle: Bundle{Version: "draft", Digest: digest}, Query: query, Modules: modules, Data: data, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, raw []byte) (string, []string, []string, error) {
		in, ok := decodeSandboxInput(raw)
		if !ok {
			return "", nil, nil, ErrSandboxConfig
		}
		decision := eval.Decide(ctx, in)
		return decision.Outcome, decision.Reasons, decision.Obligations, nil
	}, nil
}
