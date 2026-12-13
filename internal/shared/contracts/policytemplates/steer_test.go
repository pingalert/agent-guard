package policytemplates

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// steerOverlay steers crm.export to crm.export_summary and allows both.
const steerOverlay = `{
  "capabilities": [
    {"capability": "crm.export", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "crm.export_summary", "principal_types": ["agent"], "max_risk": "medium"}
  ],
  "steers": [
    {"capability": "crm.export", "tool": "crm.export_summary", "reason": "Export the summary, not the raw records.", "args": {"limit": 100}}
  ]
}`

// TestToolSteerTemplate: the steering template is tool-access plus the steer, tool-access is
// untouched (published versions pin its digest), and through the evaluator the gateway uses a
// steer stands only for an entitled alternative.
func TestToolSteerTemplate(t *testing.T) {
	tpl, err := Get("tool-steer")
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Entrypoint != "data.templates.tool_steer.decision" || tpl.Version != 1 || string(tpl.DefaultOverlay) != `{"capabilities":[]}` {
		t.Fatalf("template %+v", tpl)
	}
	want := map[string][]string{"capabilities": {"capability"}, "deny_agent_capabilities": {"agent_id", "capability"}, "pre_approvals": {"agent_id", "capability"}, "steers": {"capability"}}
	if !reflect.DeepEqual(tpl.ListKeys, want) {
		t.Fatalf("list keys %v", tpl.ListKeys)
	}
	// Every rule of tool-access is in tool-steer verbatim (the steer is the only addition).
	access := toolAccess(t)
	for _, rule := range []string{"capability_denied if {", "agent_capability_denied if {", "capability_allowed if {", "environment_allowed(rule) if {"} {
		at := strings.Index(access.Source, rule)
		if at < 0 || !strings.Contains(tpl.Source, access.Source[at:at+strings.Index(access.Source[at:], "\n}\n")]) {
			t.Fatalf("tool-steer does not carry tool-access's %q verbatim", rule)
		}
	}
	if access.Digest == tpl.Digest || strings.Contains(access.Source, "steer") {
		t.Fatal("tool-access changed")
	}

	canonical, violations, err := tpl.Validate([]byte(steerOverlay))
	if err != nil {
		t.Fatalf("overlay invalid: %v %v", violations, err)
	}
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: map[string]string{ModuleName: tpl.Source},
		Data: map[string]any{DataKey: decoded(t, string(canonical))}})
	if err != nil {
		t.Fatal(err)
	}
	input := func(capability string, entitled ...string) policy.Input {
		return policy.Input{Principal: policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: agentType}, Purpose: "support.agent",
			Capability: capability, Resource: policy.Resource{Type: "tool", ID: "r"}, Environment: "local", Classification: []string{"internal"},
			Risk:        policy.Risk{Level: "RISK_LEVEL_V1_LOW"},
			SteerTarget: func(_ context.Context, tool string) (bool, error) { return slices.Contains(entitled, tool), nil }}
	}
	got := eval.Decide(context.Background(), input("crm.export", "crm.export_summary"))
	if got.Outcome != policy.OutcomeSteer || got.Alternative == nil || got.Alternative.Tool != "crm.export_summary" ||
		string(got.Alternative.Args) != `{"limit":100}` || got.Reason != "Export the summary, not the raw records." {
		t.Fatalf("steer %+v", got)
	}
	if got = eval.Decide(context.Background(), input("crm.export")); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{policy.ReasonSteerTargetNotAllowed}) {
		t.Fatalf("steer to a tool the agent is not entitled to: %+v", got)
	}
	if got = eval.Decide(context.Background(), input("crm.export_summary")); got.Outcome != "allow" {
		t.Fatalf("the alternative itself: %+v", got)
	}

	// The schema refuses a steer without a reason, a second steer of one capability and args
	// that are not an object.
	for name, overlay := range map[string]string{
		"no reason":       `{"capabilities":[],"steers":[{"capability":"a.b","tool":"c.d"}]}`,
		"duplicate":       `{"capabilities":[],"steers":[{"capability":"a.b","tool":"c.d","reason":"r"},{"capability":"a.b","tool":"e.f","reason":"r"}]}`,
		"args not object": `{"capabilities":[],"steers":[{"capability":"a.b","tool":"c.d","reason":"r","args":[1]}]}`,
		"bad tool":        `{"capabilities":[],"steers":[{"capability":"a.b","tool":"C D","reason":"r"}]}`,
	} {
		if _, _, err := tpl.Validate([]byte(overlay)); err == nil {
			t.Errorf("%s: overlay accepted", name)
		}
	}

	// The template's own Rego tests pass in the sandbox over the default and the steering overlay.
	for name, overlay := range map[string]string{"default": string(tpl.DefaultOverlay), "steering": steerOverlay} {
		canonical, _, err := tpl.Validate([]byte(overlay))
		if err != nil {
			t.Fatal(err)
		}
		results, err := policy.RunSandboxedRegoTests(context.Background(), map[string]string{ModuleName: tpl.Source, TestModuleName: tpl.Tests},
			map[string]any{DataKey: decoded(t, string(canonical))}, policy.MaxSandboxTimeout)
		if err != nil || len(results) < 8 {
			t.Fatalf("%s: %d results, %v", name, len(results), err)
		}
		for _, r := range results {
			if r.Outcome != policy.TestPass {
				t.Errorf("%s: %s: %s", name, r.Name, r.Outcome)
			}
		}
	}
}
