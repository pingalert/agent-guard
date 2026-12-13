package policy_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// echoPolicy allows and names the highest untrusted injection score it saw, so a test can see
// what reached the policy.
const echoPolicy = `package platform.authz
import rego.v1
scores := [s.injection_score | some s in input.instruction_source.segments; s.authority == "untrusted"]
decision := {"outcome": "deny", "reasons": ["prompt_injection"], "obligations": []} if {
	some s in scores
	s >= 70
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}
`

func instructionInput(src *policy.InstructionSource, intent *policy.Intent) policy.Input {
	in := steerInput(nil)
	in.InstructionSource, in.Intent = src, intent
	return in
}

func segment(origin, authority string, score int, signals ...string) policy.InstructionSegment {
	if signals == nil {
		signals = []string{}
	}
	return policy.InstructionSegment{Origin: origin, Authority: authority, InjectionScore: score, Signals: signals}
}

// TestInstructionSourceReachesThePolicy: a well-formed instruction source is part of the input
// document, and the new reasons survive the evaluator's allowlist.
func TestInstructionSourceReachesThePolicy(t *testing.T) {
	eval := policy.New("s3", map[string]string{"authz.rego": echoPolicy})
	src := &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{
		segment(policy.OriginUser, policy.AuthorityTrusted, 92, "ignore_instructions"),
		segment(policy.OriginToolOutput, policy.AuthorityUntrusted, 10),
	}}
	if got := eval.Decide(context.Background(), instructionInput(src, nil)); got.Outcome != "allow" {
		t.Fatalf("a trusted high score is not an injection: %+v", got)
	}
	src.Segments[1].InjectionScore = 85
	got := eval.Decide(context.Background(), instructionInput(src, nil))
	if got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{policy.ReasonPromptInjection}) {
		t.Fatalf("untrusted 85: %+v", got)
	}
	for _, reason := range []string{policy.ReasonPromptInjection, policy.ReasonInstructionAuthorityViolated, policy.ReasonInstructionAuthorityNotCheckable, policy.ReasonTaskMisaligned} {
		if !slices.Contains(policy.AllowedReasons(), reason) {
			t.Errorf("reason %s is not allowed", reason)
		}
	}
	// No instruction source at all: the input has none (the policy sees an absent member).
	raw, _ := json.Marshal(instructionInput(nil, nil))
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	if _, present := doc["instruction_source"]; present {
		t.Fatalf("absent source marshalled: %s", raw)
	}
}

// TestInstructionSourceShapeIsEnforced: an authority that its origin does not give, an unknown
// origin or method, a score outside 0..100, a malformed signal, too many segments, or an intent
// that is not a tool name is invalid_input before any policy runs.
func TestInstructionSourceShapeIsEnforced(t *testing.T) {
	eval := policy.New("s3", map[string]string{"authz.rego": echoPolicy})
	many := make([]policy.InstructionSegment, policy.MaxInstructionSegments+1)
	for i := range many {
		many[i] = segment(policy.OriginUser, policy.AuthorityTrusted, 0)
	}
	tooManySignals := make([]string, policy.MaxSegmentSignals+1)
	for i := range tooManySignals {
		tooManySignals[i] = "s"
	}
	for name, tc := range map[string]struct {
		src    *policy.InstructionSource
		intent *policy.Intent
	}{
		"tool output claims trust": {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginToolOutput, policy.AuthorityTrusted, 90)}}},
		"user marked untrusted":    {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginUser, policy.AuthorityUntrusted, 0)}}},
		"unknown origin":           {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment("email", policy.AuthorityUntrusted, 0)}}},
		"unknown method":           {src: &policy.InstructionSource{Method: "model", Segments: []policy.InstructionSegment{}}},
		"score above 100":          {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginWeb, policy.AuthorityUntrusted, 101)}}},
		"negative score":           {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginWeb, policy.AuthorityUntrusted, -1)}}},
		"bad signal":               {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginFile, policy.AuthorityUntrusted, 5, "Ignore Me")}}},
		"too many signals":         {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: []policy.InstructionSegment{segment(policy.OriginFile, policy.AuthorityUntrusted, 5, tooManySignals...)}}},
		"too many segments":        {src: &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: many}},
		"intent not a tool":        {intent: &policy.Intent{Tool: "export everything"}},
	} {
		if got := eval.Decide(context.Background(), instructionInput(tc.src, tc.intent)); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{"invalid_input"}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// An intent naming a credential-looking tool is refused like any sensitive input, and never stored.
	in := instructionInput(nil, &policy.Intent{Tool: "auth.token_refresh"})
	if got := eval.Decide(context.Background(), in); !slices.Equal(got.Reasons, []string{"secret_in_input"}) || in.Storable() {
		t.Fatalf("sensitive intent: %+v", got)
	}
}

// TestSandboxAndReplayAcceptTheInstructionSource: the studio sandbox and the replay decode the
// stored input with unknown fields refused; instruction_source and intent are policy input fields
// and replay to the same decision.
func TestSandboxAndReplayAcceptTheInstructionSource(t *testing.T) {
	match := true
	in := instructionInput(&policy.InstructionSource{Method: policy.MethodHeuristicModel, Segments: []policy.InstructionSegment{
		segment(policy.OriginWeb, policy.AuthorityUntrusted, 88, "ignore_instructions", "homoglyph_mix"),
	}}, &policy.Intent{Tool: "crm.export", ArgumentsMatch: &match})
	if !in.Storable() {
		t.Fatal("an input with an instruction source is not storable")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	sandbox := policy.TemplateSandbox{}
	if !sandbox.ValidInput(raw) {
		t.Fatalf("sandbox refused %s", raw)
	}
	replay, err := sandbox.ReplayDecider("sha256:test", "data.platform.authz.decision", map[string]string{"authz.rego": echoPolicy}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	outcome, reasons, _, err := replay(context.Background(), raw, "")
	if err != nil || outcome != "deny" || !slices.Equal(reasons, []string{policy.ReasonPromptInjection}) {
		t.Fatalf("replay = %s %v %v", outcome, reasons, err)
	}
}
