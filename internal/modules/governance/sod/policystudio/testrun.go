package policystudio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
)

// normalizeCases validates a tenant's test cases and returns them with canonical inputs, their
// canonical JSON (what is stored) and its digest. A violation is ErrInvalid with the JSON
// pointer of the case or field ("/test_cases/2/input").
func normalizeCases(sandbox Sandbox, cases []Case) ([]Case, []byte, string, error) {
	invalid := func(pointer string) ([]Case, []byte, string, error) {
		return nil, nil, "", reasonErr(ErrInvalid, ReasonCasesInvalid, pointer)
	}
	if sandbox == nil {
		return nil, nil, "", reasonErr(ErrUnavailable, ReasonNoSandbox)
	}
	if len(cases) > MaxCases {
		return invalid("/test_cases")
	}
	outcomes, reasons := sandbox.Vocabulary()
	out := make([]Case, 0, len(cases))
	names := map[string]bool{}
	for i, c := range cases {
		at := "/test_cases/" + itoa(i)
		if !caseName.MatchString(c.Name) || names[c.Name] {
			return invalid(at + "/name")
		}
		names[c.Name] = true
		if !slices.Contains(outcomes, c.ExpectedOutcome) {
			return invalid(at + "/expected_outcome")
		}
		if c.ExpectedReason != "" && !slices.Contains(reasons, c.ExpectedReason) {
			return invalid(at + "/expected_reason")
		}
		if len(c.Input) == 0 || len(c.Input) > MaxCaseInputBytes {
			return invalid(at + "/input")
		}
		canonical, err := policyversion.CanonicalJSON(c.Input)
		if err != nil || len(canonical) > MaxCaseInputBytes {
			return invalid(at + "/input")
		}
		if !sandbox.ValidInput(canonical) {
			return invalid(at + "/input")
		}
		out = append(out, Case{Name: c.Name, Input: canonical, ExpectedOutcome: c.ExpectedOutcome, ExpectedReason: c.ExpectedReason})
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return invalid("/test_cases")
	}
	canonical, err := policyversion.CanonicalJSON(raw)
	if err != nil {
		return invalid("/test_cases")
	}
	return out, canonical, policyversion.SourceDigest(canonical), nil
}

// runTests evaluates, in memory and in the sandbox, the template's own Rego tests over the
// overlay and each tenant case through the evaluator the gateway's first gate uses. Every
// step is bounded: one Rego test by RegoTestTimeout, one case by CaseTimeout, the whole run by
// TestRunBudget. overlay and the case inputs are canonical. An error means the run could not
// be evaluated at all (the template does not compile: a platform fault).
func runTests(ctx context.Context, sandbox Sandbox, tpl policytemplates.Template, overlay []byte, contentDigest string, cases []Case) (TestRun, error) {
	if sandbox == nil {
		return TestRun{}, reasonErr(ErrUnavailable, ReasonNoSandbox)
	}
	ctx, cancel := context.WithTimeout(ctx, TestRunBudget)
	defer cancel()
	var document map[string]any
	dec := json.NewDecoder(bytes.NewReader(overlay))
	dec.UseNumber()
	if err := dec.Decode(&document); err != nil {
		return TestRun{}, err
	}
	data := map[string]any{policytemplates.DataKey: document}
	run := TestRun{ContentDigest: contentDigest, TemplateTests: []TemplateTestResult{}, Cases: []CaseResult{}, Source: SourceCases}

	names, outcomes, err := sandbox.RegoTests(ctx, tpl.TestModules(), data, RegoTestTimeout)
	if err != nil || len(names) != len(outcomes) {
		return TestRun{}, errors.New("the template's tests could not be run")
	}
	for i, name := range names {
		run.TemplateTests = append(run.TemplateTests, TemplateTestResult{Name: name, Outcome: outcomes[i]})
		if outcomes[i] != TemplateTestPass {
			run.TemplateFailed++
		}
	}
	if len(names) == 0 {
		// A template without a single test result proves nothing.
		run.TemplateFailed++
	}
	decide, err := sandbox.Decider(contentDigest, tpl.Entrypoint, tpl.Modules(), data, CaseTimeout)
	if err != nil {
		return TestRun{}, err
	}
	for _, c := range cases {
		result := CaseResult{Name: c.Name, Status: CaseNotRun, ExpectedOutcome: c.ExpectedOutcome, ExpectedReason: c.ExpectedReason}
		if ctx.Err() != nil {
			run.TimedOut = true
			run.CasesFailed++
			run.Cases = append(run.Cases, result)
			continue
		}
		outcome, reasons, obligations, derr := decide(ctx, c.Input)
		if derr != nil {
			return TestRun{}, derr
		}
		result.Actual = &Actual{Outcome: outcome, Reasons: reasons, Obligations: obligations}
		if result.Actual.Reasons == nil {
			result.Actual.Reasons = []string{}
		}
		if result.Actual.Obligations == nil {
			result.Actual.Obligations = []string{}
		}
		result.Status = CaseFailed
		if outcome == c.ExpectedOutcome && (c.ExpectedReason == "" || slices.Contains(reasons, c.ExpectedReason)) {
			result.Status = CasePassed
		} else {
			run.CasesFailed++
		}
		run.Cases = append(run.Cases, result)
	}
	if ctx.Err() != nil {
		run.TimedOut = true
	}
	run.Passed = run.TemplateFailed == 0 && run.CasesFailed == 0 && !run.TimedOut
	return run, nil
}

func itoa(i int) string {
	raw, _ := json.Marshal(i)
	return string(raw)
}

// formatTime is the one form a version's published_at is shown and signed in.
func formatTime(t time.Time) string { return t.UTC().Format(policyversion.TimeLayout) }

func trimDigest(d string) string { return strings.TrimPrefix(d, "sha256:") }
