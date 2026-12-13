package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// steerPolicy answers a fixed decision object for every input.
func steerPolicy(decision string) *policy.Evaluator {
	return policy.New("steer-test-v1", map[string]string{"authz.rego": "package platform.authz\nimport rego.v1\ndecision := " + decision + "\n"})
}

func steerInput(target func(context.Context, string) (bool, error)) policy.Input {
	return policy.Input{
		Principal: policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: "PRINCIPAL_TYPE_V1_AGENT"},
		Purpose:   "support.agent", Capability: "crm.export", Resource: policy.Resource{Type: "tool", ID: "r"},
		Environment: "local", Classification: []string{"internal"}, Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW", Score: 3},
		SteerTarget: target,
	}
}

// entitledTo answers true for the listed tools only and records what it was asked.
func entitledTo(asked *[]string, tools ...string) func(context.Context, string) (bool, error) {
	return func(_ context.Context, tool string) (bool, error) {
		*asked = append(*asked, tool)
		return slices.Contains(tools, tool), nil
	}
}

const steerToSummary = `{"outcome": "steer", "reasons": [], "obligations": [],
	"steer": {"tool": "crm.export_summary", "reason": "Export the summary, not the raw records.", "args": {"fields": ["name", "region"], "limit": 100}}}`

func TestSteerToAnEntitledToolCarriesTheAlternative(t *testing.T) {
	var asked []string
	decision := steerPolicy(steerToSummary).Decide(context.Background(), steerInput(entitledTo(&asked, "crm.export_summary")))
	if decision.Outcome != policy.OutcomeSteer || !slices.Equal(decision.Reasons, []string{policy.ReasonSteer}) || decision.Obligations == nil {
		t.Fatalf("decision %+v, want steer [steer]", decision)
	}
	if decision.Alternative == nil || decision.Alternative.Tool != "crm.export_summary" ||
		string(decision.Alternative.Args) != `{"fields":["name","region"],"limit":100}` {
		t.Fatalf("alternative %+v", decision.Alternative)
	}
	if decision.Reason != "Export the summary, not the raw records." || decision.DecisionID == "" || decision.Bundle.Version != "steer-test-v1" {
		t.Fatalf("decision %+v", decision)
	}
	if !slices.Equal(asked, []string{"crm.export_summary"}) {
		t.Fatalf("entitlement asked for %v", asked)
	}
	// The Decision JSON: outcome "steer" and alternative {tool, args}; reason the policy's text.
	raw, err := json.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	alternative, _ := doc["alternative"].(map[string]any)
	if doc["outcome"] != "steer" || alternative["tool"] != "crm.export_summary" || alternative["args"] == nil || doc["reason"] == nil {
		t.Fatalf("decision JSON %s", raw)
	}
}

// TestSteerWithOrdinaryArgs: args without a sensitive word or credential shape pass the
// screening unchanged.
func TestSteerWithOrdinaryArgs(t *testing.T) {
	var asked []string
	decision := steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "kb.search", "reason": "Search the knowledge base first.", "args": {"query": "refund policy", "limit": 5, "max_results": 10}}}`).
		Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
	if decision.Outcome != policy.OutcomeSteer || decision.Alternative == nil ||
		string(decision.Alternative.Args) != `{"limit":5,"max_results":10,"query":"refund policy"}` || decision.Reason != "Search the knowledge base first." {
		t.Fatalf("decision %+v", decision)
	}
}

// TestSteerToARegistryMemberWithASensitiveName: the tool id is checked by registry
// membership, not screened as text, so an entitled tool such as auth.token_refresh is a steer
// target; args keys in policy.SteerArgKeys (max_tokens, ...) pass at any depth, their values
// still screened.
func TestSteerToARegistryMemberWithASensitiveName(t *testing.T) {
	var asked []string
	decision := steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "auth.token_refresh", "args": {"max_tokens": 100, "options": {"max_output_tokens": 5}}}}`).
		Decide(context.Background(), steerInput(entitledTo(&asked, "auth.token_refresh")))
	if decision.Outcome != policy.OutcomeSteer || decision.Alternative == nil || decision.Alternative.Tool != "auth.token_refresh" ||
		string(decision.Alternative.Args) != `{"max_tokens":100,"options":{"max_output_tokens":5}}` {
		t.Fatalf("decision %+v", decision)
	}
	if !slices.Equal(asked, []string{"auth.token_refresh"}) {
		t.Fatalf("entitlement asked for %v", asked)
	}
	for _, key := range policy.SteerArgKeys {
		decision := steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "kb.search", "args": {"`+key+`": 1}}}`).
			Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
		if decision.Outcome != policy.OutcomeSteer {
			t.Fatalf("allow-listed key %q refused: %+v", key, decision)
		}
	}
	// An allow-listed key does not clear its value.
	decision = steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "kb.search", "args": {"max_tokens": "sk_live_0123456789abcdef"}}}`).
		Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{policy.ReasonSteerInvalid}) {
		t.Fatalf("credential under an allow-listed key: %+v", decision)
	}
}

func TestSteerWithoutArgsHasNone(t *testing.T) {
	var asked []string
	decision := steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary"}}`).
		Decide(context.Background(), steerInput(entitledTo(&asked, "crm.export_summary")))
	if decision.Outcome != policy.OutcomeSteer || decision.Alternative == nil || decision.Alternative.Args != nil || decision.Reason != "" {
		t.Fatalf("decision %+v", decision)
	}
	raw, _ := json.Marshal(decision)
	if strings.Contains(string(raw), `"args"`) || strings.Contains(string(raw), `"reason"`) {
		t.Fatalf("decision JSON %s carries an absent args or reason", raw)
	}
	// Other outcomes carry neither field.
	allow := steerPolicy(`{"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}`).Decide(context.Background(), steerInput(nil))
	raw, _ = json.Marshal(allow)
	if allow.Outcome != "allow" || allow.Alternative != nil || strings.Contains(string(raw), "alternative") {
		t.Fatalf("allow %s", raw)
	}
}

// TestSteerFailsClosed: every steer the evaluator cannot stand behind is a deny.
func TestSteerFailsClosed(t *testing.T) {
	failing := func(context.Context, string) (bool, error) { return false, errors.New("registry unavailable") }
	cases := []struct {
		name     string
		decision string
		target   []string
		nilCheck bool
		fail     bool
		reason   string
		asks     bool
	}{
		{name: "a tool the agent is not entitled to", decision: steerToSummary, target: []string{"kb.search"}, reason: policy.ReasonSteerTargetNotAllowed, asks: true},
		{name: "no entitlement source", decision: steerToSummary, nilCheck: true, reason: policy.ReasonSteerTargetNotAllowed},
		{name: "the entitlement cannot be read", decision: steerToSummary, fail: true, reason: "evaluator_error", asks: true},
		{name: "no tool", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"reason": "use something else"}}`, reason: policy.ReasonSteerInvalid},
		{name: "an empty tool", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": ""}}`, reason: policy.ReasonSteerInvalid},
		{name: "a tool that is not a string", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": 7}}`, reason: policy.ReasonSteerInvalid},
		{name: "no steer object", decision: `{"outcome": "steer", "reasons": [], "obligations": []}`, reason: policy.ReasonSteerInvalid},
		{name: "a steer that is not an object", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": "crm.export_summary"}`, reason: policy.ReasonSteerInvalid},
		{name: "args that are not an object", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": ["a"]}}`, reason: policy.ReasonSteerInvalid},
		{name: "args too large", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"x": "` + strings.Repeat("a", policy.MaxSteerArgsBytes) + `"}}}`, reason: policy.ReasonSteerInvalid},
		{name: "a tool that is not a capability name", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "CRM.Export"}}`, target: []string{"CRM.Export"}, reason: policy.ReasonSteerTargetNotAllowed},
		{name: "a tool name too long", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "a.` + strings.Repeat("b", policy.MaxSteerToolBytes) + `"}}`, reason: policy.ReasonSteerTargetNotAllowed},
		// Screening: a credential in args or the reason refuses the steer before the
		// registry is asked.
		{name: "a secret in args", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"api_key": "sk_live_0123456789abcdef"}}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
		{name: "a credential value in args", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"note": "AKIAABCDEFGHIJKLMNOP"}}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
		// an args key that looks sensitive and is not one of policy.SteerArgKeys, and a
		// sensitive value at any depth, still refuse the steer; a sensitive-looking tool that is
		// not a registry member the caller is entitled to is not a target.
		{name: "an arg named with a sensitive word that is not allow-listed", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"access_token": 1}}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
		{name: "a credential nested in args", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"filter": {"terms": ["x", "ghp_abcdefghijklmnop1234"]}}}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
		{name: "a sensitive key nested in args", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "args": {"auth": {"password": "x"}}}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
		{name: "a sensitive-looking tool the caller is not entitled to", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "auth.token_refresh"}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerTargetNotAllowed, asks: true},
		{name: "a reason that looks like a credential", decision: `{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "crm.export_summary", "reason": "use token sk_live_abc"}}`, target: []string{"crm.export_summary"}, reason: policy.ReasonSteerInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			target := entitledTo(&asked, tc.target...)
			if tc.nilCheck {
				target = nil
			}
			if tc.fail {
				target = func(ctx context.Context, tool string) (bool, error) {
					asked = append(asked, tool)
					return failing(ctx, tool)
				}
			}
			decision := steerPolicy(tc.decision).Decide(context.Background(), steerInput(target))
			if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{tc.reason}) || decision.Alternative != nil || decision.Reason != "" {
				t.Fatalf("decision %+v, want deny [%s]", decision, tc.reason)
			}
			if (len(asked) > 0) != tc.asks {
				t.Fatalf("entitlement asked for %v", asked)
			}
		})
	}
}

// TestSteerReasonIsPlainBoundedText: a reason that is not plain text is dropped; a long one is
// cut. The steer stands either way. (A reason that looks like a credential refuses the steer:
// TestSteerFailsClosed.)
func TestSteerReasonIsPlainBoundedText(t *testing.T) {
	for name, tc := range map[string]struct{ reason, want string }{
		"plain":           {`"  Use the read-only export.  "`, "Use the read-only export."},
		"a control char":  {`"line\nbreak"`, ""},
		"not a string":    {`7`, ""},
		"too long is cut": {`"` + strings.Repeat("é", policy.MaxSteerReasonRunes+10) + `"`, strings.Repeat("é", policy.MaxSteerReasonRunes)},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string
			decision := steerPolicy(`{"outcome": "steer", "reasons": [], "obligations": [], "steer": {"tool": "kb.search", "reason": `+tc.reason+`}}`).
				Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
			if decision.Outcome != policy.OutcomeSteer || decision.Reason != tc.want {
				t.Fatalf("decision %+v, want reason %q", decision, tc.want)
			}
		})
	}
}

// TestOutcomeSet: allow, deny, require_approval and steer are the outcomes a policy may answer;
// anything else is a deny unknown_outcome. The entitlement check is never part of the policy
// document a policy sees.
func TestOutcomeSet(t *testing.T) {
	var asked []string
	for _, tc := range []struct{ outcome, want string }{
		{"allow", "allow"}, {"deny", "deny"}, {"require_approval", "require_approval"}, {"steer", "steer"},
		{"steered", "deny"}, {"STEER", "deny"}, {"", "deny"},
	} {
		decision := steerPolicy(`{"outcome": "`+tc.outcome+`", "reasons": ["capability_allowed"], "obligations": [], "steer": {"tool": "kb.search"}}`).
			Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
		if decision.Outcome != tc.want {
			t.Errorf("outcome %q decided %+v, want %s", tc.outcome, decision, tc.want)
		}
		if tc.want == "deny" && tc.outcome != "deny" && !slices.Equal(decision.Reasons, []string{"unknown_outcome"}) {
			t.Errorf("outcome %q reasons %v", tc.outcome, decision.Reasons)
		}
	}
	// A policy that looks for the entitlement in its input finds nothing there.
	decision := steerPolicy(`{"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if { count(object.keys(input)) > 0; not input.steer_target; not input.SteerTarget }
else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}`).Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search")))
	if decision.Outcome != "allow" {
		t.Fatalf("the entitlement reached the policy document: %+v", decision)
	}
}

// TestSandboxedSteer: a template evaluated in the sandbox steers through the same code.
func TestSandboxedSteer(t *testing.T) {
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Query: "data.templates.steer_probe.decision", Modules: map[string]string{
		"policy.rego": "package templates.steer_probe\nimport rego.v1\ndecision := {\"outcome\": \"steer\", \"reasons\": [], \"obligations\": [], \"steer\": data.overlay.steer}\n",
	}, Data: map[string]any{"overlay": map[string]any{"steer": map[string]any{"tool": "kb.search", "reason": "search first"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	if got := eval.Decide(context.Background(), steerInput(entitledTo(&asked, "kb.search"))); got.Outcome != policy.OutcomeSteer || got.Alternative.Tool != "kb.search" {
		t.Fatalf("sandboxed steer %+v", got)
	}
	if got := eval.Decide(context.Background(), steerInput(nil)); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{policy.ReasonSteerTargetNotAllowed}) {
		t.Fatalf("sandboxed steer without entitlement %+v", got)
	}
}
