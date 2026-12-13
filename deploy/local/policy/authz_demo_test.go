// Package demopolicy_test tests the local demo policy (authz_demo.rego) through the real
// evaluator the Tool Gateway uses (internal/shared/policy), exactly as cmd/tool-gw loads it: one
// module named "authz.rego", query data.platform.authz.decision.
package demopolicy_test

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

const (
	demoPolicyFile = "authz_demo.rego"
	demoTestFile   = "authz_demo_test.rego"
	agent          = "PRINCIPAL_TYPE_V1_AGENT"
	user           = "PRINCIPAL_TYPE_V1_USER"
	low            = "RISK_LEVEL_V1_LOW"
	medium         = "RISK_LEVEL_V1_MEDIUM"
	high           = "RISK_LEVEL_V1_HIGH"
)

var repoRoot = filepath.Join("..", "..", "..")

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func demoEvaluator(t *testing.T) *policy.Evaluator {
	t.Helper()
	return policy.New("demo-authz-v1", map[string]string{"authz.rego": read(t, demoPolicyFile)})
}

// call is the authorization input of one gateway call: what policy.InputFromEnvelope builds.
func call(capability, principalType, level string) policy.Input {
	return policy.Input{
		Principal:       policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: principalType},
		DelegationChain: []policy.Principal{{ID: "018f6b2a-7c3e-7a11-8b4d-000000000002", Type: user}},
		Purpose:         "support.agent",
		Capability:      capability,
		Resource:        policy.Resource{Type: "tool", ID: "018f6b2a-7c3e-7a11-8b4d-000000000003"},
		Environment:     "local",
		Classification:  []string{"internal"},
		Labels:          map[string]string{"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004"},
		Risk:            policy.Risk{Level: level},
	}
}

func TestDemoPolicyDecisions(t *testing.T) {
	eval := demoEvaluator(t)
	cases := []struct {
		name, capability, principal, level, outcome, reason string
	}{
		{"kb.search agent low", "kb.search", agent, low, "allow", "capability_allowed"},
		{"repo.read_file agent low", "repo.read_file", agent, low, "allow", "capability_allowed"},
		{"billing.lookup agent medium", "billing.lookup", agent, medium, "allow", "capability_allowed"},
		{"billing.lookup agent low", "billing.lookup", agent, low, "allow", "capability_allowed"},
		{"kb.search user low", "kb.search", user, low, "allow", "capability_allowed"},
		{"crm.export agent low", "crm.export", agent, low, "deny", "unmatched"},
		{"crm.export agent medium", "crm.export", agent, medium, "deny", "unmatched"},
		{"crm.export agent high", "crm.export", agent, high, "deny", "risk_high"},
		{"unlisted capability", "payments.refund.execute", agent, low, "deny", "unmatched"},
		{"platform capability", "dataset.read", user, low, "deny", "unmatched"},
		{"platform approval capability", "dataset.write", user, medium, "deny", "unmatched"},
		{"listed capability high", "kb.search", agent, high, "deny", "risk_high"},
		{"service principal", "kb.search", "PRINCIPAL_TYPE_V1_SERVICE", low, "deny", "unmatched"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := eval.Decide(context.Background(), call(tc.capability, tc.principal, tc.level))
			if decision.Outcome != tc.outcome || !slices.Equal(decision.Reasons, []string{tc.reason}) {
				t.Fatalf("outcome=%s reasons=%v, want %s [%s]", decision.Outcome, decision.Reasons, tc.outcome, tc.reason)
			}
			if len(decision.Obligations) != 0 {
				t.Fatalf("obligations=%v, want none (the approval hold is the risk gate's)", decision.Obligations)
			}
			if decision.Bundle.Version != "demo-authz-v1" || !strings.HasPrefix(decision.Bundle.Digest, "sha256:") {
				t.Fatalf("bundle=%+v", decision.Bundle)
			}
		})
	}
}

// The allow rule matches the level exactly: any other level (empty, other spelling, UNSPECIFIED,
// padding, unknown enum) is denied unmatched, for every allowed capability, agent and user. (A
// missing risk object and a numeric level cannot be built from policy.Input; the Rego tests do.)
func TestDemoPolicyDeniesUnrecognisedRiskLevelsUnmatched(t *testing.T) {
	eval := demoEvaluator(t)
	levels := []string{"", "risk_level_v1_low", "risk_level_v1_medium", "RISK_LEVEL_V1_UNSPECIFIED", "RISK_LEVEL_V1_LOW ",
		" RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_CRITICAL", "7", "3"}
	for _, capability := range []string{"kb.search", "repo.read_file", "billing.lookup"} {
		for _, principal := range []string{agent, user} {
			for _, level := range levels {
				decision := eval.Decide(context.Background(), call(capability, principal, level))
				if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"unmatched"}) {
					t.Errorf("%s %s level %q: %+v, want deny [unmatched]", capability, principal, level, decision)
				}
			}
		}
	}
}

// The gateway's own path: an agent envelope through policy.InputFromEnvelope.
func TestDemoPolicyAllowsAnAgentEnvelope(t *testing.T) {
	envelope := &platformv1.ActionEnvelopeV1{
		Principal:       &platformv1.PrincipalRefV1{Id: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
		DelegationChain: []*platformv1.PrincipalRefV1{{Id: "018f6b2a-7c3e-7a11-8b4d-000000000002", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}},
		Purpose:         "support.agent",
		Capability:      "kb.search",
		Resource:        &platformv1.ResourceRefV1{Type: "tool", Id: "018f6b2a-7c3e-7a11-8b4d-000000000003"},
		Environment:     "local",
		Classification:  []string{"internal"},
		Labels:          map[string]string{"agent_run_id": "018f6b2a-7c3e-7a11-8b4d-000000000004", "agent_version_id": "018f6b2a-7c3e-7a11-8b4d-000000000005"},
		Risk:            &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW},
	}
	eval := demoEvaluator(t)
	decision := eval.Decide(context.Background(), policy.InputFromEnvelope(envelope))
	if decision.Outcome != "allow" || !slices.Equal(decision.Reasons, []string{"capability_allowed"}) {
		t.Fatalf("agent kb.search envelope: %+v", decision)
	}
	envelope.Capability = "crm.export"
	decision = eval.Decide(context.Background(), policy.InputFromEnvelope(envelope))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"unmatched"}) {
		t.Fatalf("agent crm.export envelope: %+v", decision)
	}
}

var (
	reasonLists = regexp.MustCompile(`"reasons":\s*\[([^\]]*)\]`)
	outcomes    = regexp.MustCompile(`"outcome":\s*"([^"]*)"`)
	obligations = regexp.MustCompile(`"obligations":\s*\[([^\]]*)\]`)
	quoted      = regexp.MustCompile(`"([^"]*)"`)
	authzPkg    = regexp.MustCompile(`(?m)^package platform\.authz$`)
	// allowlistBlock is the body of the allowedReasons map literal in evaluator.go.
	allowlistBlock = regexp.MustCompile(`(?s)var allowedReasons = map\[string\]struct\{\}\{\n(.*?)\n\}\n`)
)

// Every reason the file can emit is in the real evaluator's allowlist (a reason outside it is
// dropped and recorded as "sanitized"). The allowlist is unexported, so it is read from the
// evaluator's source, and the reasons of this file's own rules are also put through the
// evaluator in a one-rule probe policy and must come back unchanged.
func TestDemoPolicyEmitsOnlyAllowlistedReasons(t *testing.T) {
	source := read(t, demoPolicyFile)
	emitted := map[string]bool{}
	for _, list := range reasonLists.FindAllStringSubmatch(source, -1) {
		names := quoted.FindAllStringSubmatch(list[1], -1)
		if len(names) != 1 {
			t.Fatalf("a decision must carry exactly one reason: %q", list[0])
		}
		emitted[names[0][1]] = true
	}
	want := []string{"capability_allowed", "input_not_authorization_subset", "risk_high", "secret_in_input", "unmatched"}
	got := make([]string, 0, len(emitted))
	for reason := range emitted {
		got = append(got, reason)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("reasons in the file = %v, want %v", got, want)
	}
	block := allowlistBlock.FindStringSubmatch(read(t, filepath.Join(repoRoot, "internal", "shared", "policy", "evaluator.go")))
	if block == nil {
		t.Fatal("internal/shared/policy/evaluator.go no longer declares allowedReasons as a map literal: review this test")
	}
	allowlist := map[string]bool{}
	for _, name := range quoted.FindAllStringSubmatch(block[1], -1) {
		allowlist[name[1]] = true
	}
	if len(allowlist) < len(want) {
		t.Fatalf("allowlist read from the evaluator source = %v", allowlist)
	}
	for _, reason := range got {
		if !allowlist[reason] {
			t.Fatalf("reason %q is not in the evaluator's allowlist %v", reason, allowlist)
		}
	}
	probe := func(reason string) []string {
		module := "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"deny\", \"reasons\": [\"" + reason + "\"], \"obligations\": []}\n"
		return policy.New("probe", map[string]string{"authz.rego": module}).Decide(context.Background(), call("kb.search", agent, low)).Reasons
	}
	// The reasons of the rules a gateway call can reach come back from the evaluator unchanged.
	for _, reason := range []string{"capability_allowed", "risk_high", "unmatched"} {
		if back := probe(reason); !slices.Equal(back, []string{reason}) {
			t.Fatalf("reason %q came back from the evaluator as %v", reason, back)
		}
	}
	// The probe does tell the two apart: a reason outside the allowlist is sanitized.
	if back := probe("demo_denied"); !slices.Equal(back, []string{"sanitized"}) {
		t.Fatalf("an unlisted reason came back as %v, want [sanitized]", back)
	}
	// The other two are the platform policy's verbatim checks. Both names are in the allowlist,
	// but the evaluator's text filter (safeText) rewrites a reason that contains "authorization"
	// or "secret", so each is recorded as "sanitized", for this file exactly as for the platform
	// policy. This pins that behaviour as found on main; neither rule is reachable from a gateway
	// call (the Go input has no such field, and Decide refuses a token-bearing label itself).
	for _, reason := range []string{"input_not_authorization_subset", "secret_in_input"} {
		if back := probe(reason); !slices.Equal(back, []string{"sanitized"}) {
			t.Fatalf("reason %q came back as %v; the evaluator's filter changed: review the demo policy's reasons", reason, back)
		}
	}
	// No require_approval outcome and no obligation: the gateway answers require_approval 403.
	for _, match := range outcomes.FindAllStringSubmatch(source, -1) {
		if match[1] != "allow" && match[1] != "deny" {
			t.Fatalf("outcome %q in the demo policy", match[1])
		}
	}
	for _, match := range obligations.FindAllStringSubmatch(source, -1) {
		if strings.TrimSpace(match[1]) != "" {
			t.Fatalf("obligation %q in the demo policy", match[1])
		}
	}
}

// The first three checks are the platform policy's text, byte for byte, and the package is the
// one the gateway queries. The header says what the file is.
func TestDemoPolicyKeepsThePlatformChecksVerbatim(t *testing.T) {
	demo := read(t, demoPolicyFile)
	platform := read(t, filepath.Join(repoRoot, "policies", "platform", "authz.rego"))
	const first, last = "decision := {", "\"RISK_LEVEL_V1_HIGH\"\n} else := "
	segment := func(source string) string {
		start, end := strings.Index(source, first), strings.Index(source, last)
		if start < 0 || end < start {
			t.Fatalf("no decision rule up to the risk-high check in:\n%s", source)
		}
		return source[start : end+len(last)]
	}
	if segment(demo) != segment(platform) {
		t.Fatalf("the demo policy's first three checks differ from policies/platform/authz.rego:\n%s\n---\n%s", segment(demo), segment(platform))
	}
	if n := strings.Count(segment(platform), "} else := "); n != 8 {
		t.Fatalf("the platform policy's leading checks changed shape (%d clauses): review the demo policy", n)
	}
	if !authzPkg.MatchString(demo) {
		t.Fatal("the demo policy must be package platform.authz (the gateway queries data.platform.authz.decision)")
	}
	header := demo[:strings.Index(demo, "\npackage ")]
	for _, line := range strings.Split(header, "\n") {
		if !strings.HasPrefix(line, "#") {
			t.Fatalf("header line is not a comment: %q", line)
		}
	}
	for _, needle := range []string{"LOCAL DEMO ONLY", "never shipped by the", "chart"} {
		if !strings.Contains(header, needle) {
			t.Fatalf("header does not say %q", needle)
		}
	}
	// It is not the chart's policy and the chart does not carry it.
	chart := read(t, filepath.Join(repoRoot, "deploy", "helm", "platform", "files", "authz.rego"))
	if chart != platform || chart == demo {
		t.Fatal("the chart must ship the platform policy, never the demo policy")
	}
	err := filepath.WalkDir(filepath.Join(repoRoot, "deploy", "helm"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if strings.Contains(entry.Name(), "authz_demo") {
			t.Errorf("%s: the chart carries the demo policy", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The Rego tests beside the policy, run the way internal/shared/policy runs the platform fixtures.
func TestDemoPolicyRegoTests(t *testing.T) {
	results, err := policy.RunRegoTests(context.Background(), demoPolicyFile, demoTestFile)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, result := range results {
		if !result.Pass {
			t.Fatalf("rego test failed: %s", result.Name)
		}
		got[result.Name] = true
	}
	for _, name := range []string{
		"test_demo_capabilities_allowed_for_an_agent", "test_demo_capabilities_allowed_for_a_user", "test_unrecognised_risk_levels_unmatched",
		"test_other_principal_types_unmatched", "test_crm_export_unmatched", "test_unlisted_capabilities_unmatched",
		"test_risk_high_denied_before_the_allow", "test_envelope_fields_outside_the_authorization_subset_denied",
		"test_label_naming_a_token_denied", "test_never_requires_approval",
	} {
		if !got[name] {
			t.Fatalf("missing rego test %s in %v", name, got)
		}
	}
	if len(got) != 10 {
		t.Fatalf("rego tests = %v, want exactly the ten named", got)
	}
}

// Why the file is here and not under policies/: `opa test ./policies` (make test-opa and the CI
// policy job) loads every module under that tree at once, and a second definition of
// data.platform.authz.decision there conflicts with the platform policy's.
func TestDemoPolicyStaysOutOfThePoliciesTree(t *testing.T) {
	err := filepath.WalkDir(filepath.Join(repoRoot, "policies"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".rego") {
			return err
		}
		if authzPkg.MatchString(read(t, path)) && filepath.ToSlash(path) != filepath.ToSlash(filepath.Join(repoRoot, "policies", "platform", "authz.rego")) {
			t.Errorf("%s is a second module of package platform.authz under policies/", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
