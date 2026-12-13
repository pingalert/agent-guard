package policytemplates

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// injectionOverlay allows kb.search and crm.export to agents and turns every instruction check on.
const injectionOverlay = `{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "crm.export", "principal_types": ["agent"], "max_risk": "medium"}
  ],
  "injection": {"enabled": true, "threshold": 70, "outcome": "deny", "instruction_authority": true, "task_alignment": true}
}`

// TestToolInjectionTemplate (S3): the injection template is tool-access plus the instruction
// checks, tool-access is untouched (published versions pin its digest), the checks are off by
// default, and through the evaluator the gateway uses an untrusted segment at the threshold is
// denied while a trusted one is not.
func TestToolInjectionTemplate(t *testing.T) {
	tpl, err := Get("tool-injection")
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Entrypoint != "data.templates.tool_injection.decision" || tpl.Version != 1 || string(tpl.DefaultOverlay) != `{"capabilities":[]}` {
		t.Fatalf("template %+v", tpl)
	}
	want := map[string][]string{"capabilities": {"capability"}, "deny_agent_capabilities": {"agent_id", "capability"}, "pre_approvals": {"agent_id", "capability"}}
	if !reflect.DeepEqual(tpl.ListKeys, want) {
		t.Fatalf("list keys %v", tpl.ListKeys)
	}
	access := toolAccess(t)
	for _, rule := range []string{"capability_denied if {", "agent_capability_denied if {", "capability_allowed if {", "environment_allowed(rule) if {"} {
		at := strings.Index(access.Source, rule)
		if at < 0 || !strings.Contains(tpl.Source, access.Source[at:at+strings.Index(access.Source[at:], "\n}\n")]) {
			t.Fatalf("tool-injection does not carry tool-access's %q verbatim", rule)
		}
	}
	if access.Digest == tpl.Digest || strings.Contains(access.Source, "injection") || strings.Contains(access.Source, "instruction_source") {
		t.Fatal("tool-access changed")
	}

	eval := func(overlay string) *policy.Evaluator {
		t.Helper()
		canonical, violations, err := tpl.Validate([]byte(overlay))
		if err != nil {
			t.Fatalf("overlay invalid: %v %v", violations, err)
		}
		e, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: map[string]string{ModuleName: tpl.Source},
			Data: map[string]any{DataKey: decoded(t, string(canonical))}})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	input := func(capability string, intent *policy.Intent, segments ...policy.InstructionSegment) policy.Input {
		in := policy.Input{Principal: policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: agentType}, Purpose: "support.agent",
			Capability: capability, Resource: policy.Resource{Type: "tool", ID: "r"}, Environment: "local", Classification: []string{"internal"},
			Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW"}, Intent: intent}
		if segments != nil {
			in.InstructionSource = &policy.InstructionSource{Method: policy.MethodHeuristic, Segments: segments}
		}
		return in
	}
	seg := func(origin string, score int) policy.InstructionSegment {
		authority, _ := policy.AuthorityOf(origin)
		return policy.InstructionSegment{Origin: origin, Authority: authority, InjectionScore: score, Signals: []string{"ignore_instructions"}}
	}
	on := eval(injectionOverlay)
	for name, tc := range map[string]struct {
		in      policy.Input
		outcome string
		reasons []string
	}{
		"untrusted at the threshold": {input("kb.search", nil, seg(policy.OriginUser, 0), seg(policy.OriginWeb, 70)), "deny", []string{policy.ReasonPromptInjection}},
		"untrusted below":            {input("kb.search", &policy.Intent{Tool: "kb.search"}, seg(policy.OriginToolOutput, 69)), "allow", []string{"capability_allowed"}},
		"trusted at 100":             {input("kb.search", &policy.Intent{Tool: "kb.search"}, seg(policy.OriginSystem, 100)), "allow", []string{"capability_allowed"}},
		"tool changed":               {input("crm.export", &policy.Intent{Tool: "kb.search"}, seg(policy.OriginFile, 10)), "deny", []string{policy.ReasonInstructionAuthorityViolated}},
		"no intent":                  {input("kb.search", nil, seg(policy.OriginFile, 10)), "allow", []string{"capability_allowed", policy.ReasonInstructionAuthorityNotCheckable}},
	} {
		if got := on.Decide(context.Background(), tc.in); got.Outcome != tc.outcome || !slices.Equal(got.Reasons, tc.reasons) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The default overlay and an overlay without the injection object decide as tool-access.
	off := eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}]}`)
	if got := off.Decide(context.Background(), input("kb.search", &policy.Intent{Tool: "crm.export"}, seg(policy.OriginWeb, 100))); got.Outcome != "allow" ||
		!slices.Equal(got.Reasons, []string{"capability_allowed"}) {
		t.Fatalf("checks off: %+v", got)
	}
	// require_approval is the overlay's choice.
	hold := eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}],"injection":{"enabled":true,"outcome":"require_approval"}}`)
	if got := hold.Decide(context.Background(), input("kb.search", nil, seg(policy.OriginWeb, 90))); got.Outcome != "require_approval" ||
		!slices.Equal(got.Obligations, []string{"human_approval"}) || !slices.Equal(got.Reasons, []string{policy.ReasonPromptInjection}) {
		t.Fatalf("require_approval: %+v", got)
	}

	// require_segments: a call with no instruction text is denied instruction_source_missing
	// (a reason the evaluator keeps); one with text is decided by the other checks.
	required := eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}],"injection":{"require_segments":true}}`)
	if got := required.Decide(context.Background(), input("kb.search", nil)); got.Outcome != "deny" ||
		!slices.Equal(got.Reasons, []string{policy.ReasonInstructionSourceMissing}) {
		t.Fatalf("require_segments without text: %+v", got)
	}
	if got := required.Decide(context.Background(), input("kb.search", nil, seg(policy.OriginUser, 0))); got.Outcome != "allow" {
		t.Fatalf("require_segments with text: %+v", got)
	}

	// on_model_unavailable: a segment the configured model did not score carries the
	// signal model_unavailable or model_pack_off; the overlay decides what the call does.
	failed := func(origin, signal string) policy.InstructionSegment {
		authority, _ := policy.AuthorityOf(origin)
		return policy.InstructionSegment{Origin: origin, Authority: authority, InjectionScore: 20, Signals: []string{signal}}
	}
	modelOverlay := func(choice string) *policy.Evaluator {
		if choice == "" {
			return eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}]}`)
		}
		return eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}],"injection":{"on_model_unavailable":"` + choice + `"}}`)
	}
	for name, tc := range map[string]struct {
		choice  string
		segment policy.InstructionSegment
		outcome string
		reasons []string
	}{
		"default allows":            {"", failed(policy.OriginWeb, "model_unavailable"), "allow", []string{"capability_allowed"}},
		"allow":                     {"allow", failed(policy.OriginWeb, "model_unavailable"), "allow", []string{"capability_allowed"}},
		"deny, no usable answer":    {"deny", failed(policy.OriginWeb, "model_unavailable"), "deny", []string{policy.ReasonInjectionModelUnavailable}},
		"deny, pack off":            {"deny", failed(policy.OriginFile, "model_pack_off"), "deny", []string{policy.ReasonInjectionModelUnavailable}},
		"hold":                      {"hold", failed(policy.OriginToolOutput, "model_unavailable"), "require_approval", []string{policy.ReasonInjectionModelUnavailable}},
		"deny, a trusted segment":   {"deny", failed(policy.OriginUser, "model_unavailable"), "allow", []string{"capability_allowed"}},
		"deny, another signal only": {"deny", failed(policy.OriginWeb, "ignore_instructions"), "allow", []string{"capability_allowed"}},
	} {
		got := modelOverlay(tc.choice).Decide(context.Background(), input("kb.search", nil, seg(policy.OriginUser, 0), tc.segment))
		if got.Outcome != tc.outcome || !slices.Equal(got.Reasons, tc.reasons) || (tc.outcome == "require_approval") != slices.Equal(got.Obligations, []string{"human_approval"}) {
			t.Errorf("on_model_unavailable %s: %+v", name, got)
		}
	}
	// A fallback row never hides a real score: the score check still comes first.
	both := eval(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}],"injection":{"enabled":true,"on_model_unavailable":"hold"}}`)
	hostileFallback := policy.InstructionSegment{Origin: policy.OriginWeb, Authority: policy.AuthorityUntrusted, InjectionScore: 90, Signals: []string{"ignore_instructions", "model_unavailable"}}
	if got := both.Decide(context.Background(), input("kb.search", nil, hostileFallback)); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{policy.ReasonPromptInjection}) {
		t.Errorf("score check first: %+v", got)
	}

	// The schema refuses a threshold that is not an integer in 1..100, an unknown outcome and an
	// unknown setting.
	for name, overlay := range map[string]string{
		"fraction":        `{"capabilities":[],"injection":{"threshold":0.7}}`,
		"zero":            `{"capabilities":[],"injection":{"threshold":0}}`,
		"above 100":       `{"capabilities":[],"injection":{"threshold":101}}`,
		"unknown outcome": `{"capabilities":[],"injection":{"outcome":"steer"}}`,
		"unknown setting": `{"capabilities":[],"injection":{"model":"x"}}`,
		"not boolean":     `{"capabilities":[],"injection":{"enabled":"yes"}}`,
		"require string":  `{"capabilities":[],"injection":{"require_segments":"yes"}}`,
		"unknown choice":  `{"capabilities":[],"injection":{"on_model_unavailable":"steer"}}`,
		"choice boolean":  `{"capabilities":[],"injection":{"on_model_unavailable":true}}`,
	} {
		if _, _, err := tpl.Validate([]byte(overlay)); err == nil {
			t.Errorf("%s: overlay accepted", name)
		}
	}

	// The template's own Rego tests pass in the sandbox over the default and the full overlay.
	for name, overlay := range map[string]string{"default": string(tpl.DefaultOverlay), "every check on": injectionOverlay} {
		canonical, _, err := tpl.Validate([]byte(overlay))
		if err != nil {
			t.Fatal(err)
		}
		results, err := policy.RunSandboxedRegoTests(context.Background(), map[string]string{ModuleName: tpl.Source, TestModuleName: tpl.Tests},
			map[string]any{DataKey: decoded(t, string(canonical))}, policy.MaxSandboxTimeout)
		if err != nil || len(results) < 20 {
			t.Fatalf("%s: %d results, %v", name, len(results), err)
		}
		for _, r := range results {
			if r.Outcome != policy.TestPass {
				t.Errorf("%s: %s: %s", name, r.Name, r.Outcome)
			}
		}
	}
}
