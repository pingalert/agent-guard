package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/tester"
)

const (
	decisionQuery = "data.platform.authz.decision"
	evalTimeout   = time.Second
)

type Evaluator struct {
	bundle   Bundle
	prepared rego.PreparedEvalQuery
	ready    bool
	fault    string
	// timeout bounds one decision of a sandboxed evaluator (sandbox.go); zero, which is what
	// New leaves, is evalTimeout.
	timeout time.Duration
}

func New(version string, modules map[string]string) *Evaluator {
	files := map[string]string{}
	for name, source := range modules {
		files[name] = source
	}
	eval := &Evaluator{bundle: Bundle{Version: version, Digest: digestFiles(files)}}
	if len(files) == 0 {
		eval.fault = "bundle_missing"
		return eval
	}
	options := []func(*rego.Rego){
		rego.Query(decisionQuery),
		rego.SetRegoVersion(ast.RegoV1),
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		options = append(options, rego.Module(name, files[name]))
	}
	prepared, err := rego.New(options...).PrepareForEval(context.Background())
	if err != nil {
		eval.fault = "evaluator_error"
		return eval
	}
	eval.prepared = prepared
	eval.ready = true
	return eval
}

func (e *Evaluator) Decide(ctx context.Context, input Input) Decision {
	if e == nil {
		return denied(Bundle{}, "bundle_missing")
	}
	if input.sensitiveDropped || sensitivePolicyInput(input) {
		return annotate(ctx, denied(e.bundle, "secret_in_input"))
	}
	if input.Purpose == "" || input.Capability == "" || input.Resource.Type == "" || input.Environment == "" || len(input.Classification) == 0 ||
		len(input.History) > MaxHistory {
		return annotate(ctx, denied(e.bundle, "invalid_input"))
	}
	for _, classification := range input.Classification {
		if classification == "" {
			return annotate(ctx, denied(e.bundle, "invalid_input"))
		}
	}
	if !input.instructionValid() {
		return annotate(ctx, denied(e.bundle, "invalid_input"))
	}
	if e.fault != "" || !e.ready {
		return annotate(ctx, denied(e.bundle, orFault(e.fault)))
	}
	timeout := e.timeout
	if timeout <= 0 {
		timeout = evalTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return annotate(ctx, denied(e.bundle, "evaluator_error"))
	}
	document, err := input.document()
	if err != nil {
		return annotate(ctx, denied(e.bundle, "evaluator_error"))
	}
	results, err := e.prepared.Eval(ctx, rego.EvalInput(document))
	if err != nil || len(results) == 0 || len(results[0].Expressions) == 0 {
		return annotate(ctx, denied(e.bundle, "evaluator_error"))
	}
	raw, _ := results[0].Expressions[0].Value.(map[string]any)
	outcome, _ := raw["outcome"].(string)
	if outcome != "allow" && outcome != "deny" && outcome != "require_approval" && outcome != OutcomeSteer {
		return annotate(ctx, denied(e.bundle, "unknown_outcome"))
	}
	if outcome == OutcomeSteer {
		return annotate(ctx, steerDecision(ctx, e.bundle, raw["steer"], input))
	}
	decision := Decision{
		DecisionID:  newDecisionID(),
		Outcome:     outcome,
		Reasons:     safeList(stringList(raw["reasons"])),
		Obligations: safeObligations(stringList(raw["obligations"])),
		Bundle:      e.bundle,
	}
	if len(decision.Reasons) == 0 {
		decision.Reasons = []string{"sanitized"}
	}
	return annotate(ctx, decision)
}

func sensitivePolicyInput(input Input) bool {
	for _, value := range []string{
		input.Purpose, input.Capability, input.Resource.Type, input.Resource.ID,
		input.Environment, input.Principal.ID, input.Principal.Type, input.Risk.Level,
	} {
		if sensitiveInput.MatchString(value) {
			return true
		}
	}
	if input.Intent != nil && sensitiveInput.MatchString(input.Intent.Tool) {
		return true
	}
	for _, principal := range input.DelegationChain {
		if sensitiveInput.MatchString(principal.ID) || sensitiveInput.MatchString(principal.Type) {
			return true
		}
	}
	for _, classification := range input.Classification {
		if sensitiveInput.MatchString(classification) {
			return true
		}
	}
	for key, value := range input.Labels {
		if sensitiveInput.MatchString(key) || sensitiveInput.MatchString(value) {
			return true
		}
	}
	return false
}

func digestFiles(files map[string]string) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	hash := sha256.New()
	for _, name := range names {
		_, _ = hash.Write([]byte(name))
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write([]byte(files[name]))
		_, _ = hash.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func (input Input) document() (map[string]any, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	return document, nil
}

type RegoTestResult struct {
	Name string
	Pass bool
}

func RunRegoTests(ctx context.Context, paths ...string) ([]RegoTestResult, error) {
	results, err := tester.Run(ctx, paths...)
	if err != nil {
		return nil, err
	}
	out := make([]RegoTestResult, 0, len(results))
	for _, result := range results {
		if result == nil {
			continue
		}
		out = append(out, RegoTestResult{Name: result.Name, Pass: result.Pass()})
	}
	return out, nil
}

func orFault(fault string) string {
	if fault == "" {
		return "evaluator_error"
	}
	return fault
}
