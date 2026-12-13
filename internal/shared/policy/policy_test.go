package policy_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

func TestDecisionIncludesBundle(t *testing.T) {
	source := policySource(t)
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	wantDigest := bundleDigest(map[string]string{"authz.rego": source})
	cases := []struct {
		name       string
		capability string
		level      string
		score      int
		outcome    string
		reason     string
	}{
		{"allow", "dataset.read", "RISK_LEVEL_V1_LOW", 10, "allow", "capability_allowed"},
		{"deny", "dataset.read", "RISK_LEVEL_V1_HIGH", 90, "deny", "risk_high"},
		{"require_approval", "dataset.write", "RISK_LEVEL_V1_MEDIUM", 40, "require_approval", "risk_medium"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			envelope := envelopeWith(t, tc.capability, tc.level, tc.score)
			decision := eval.Decide(context.Background(), policy.InputFromEnvelope(envelope))
			if decision.Outcome != tc.outcome || !slices.Equal(decision.Reasons, []string{tc.reason}) {
				t.Fatalf("outcome=%s reasons=%v, want %s [%s]", decision.Outcome, decision.Reasons, tc.outcome, tc.reason)
			}
			if decision.Bundle.Version != "platform-authz-v1" || decision.Bundle.Digest != wantDigest {
				t.Fatalf("bundle=%+v, want version platform-authz-v1 digest %s", decision.Bundle, wantDigest)
			}
			if decision.Bundle.Version == envelope.GetPolicy().GetVersion() || decision.Bundle.Digest == envelope.GetPolicy().GetDigest() {
				t.Fatal("decision reused the caller bundle instead of the evaluated bundle")
			}
			if decision.DecisionID == "" || decision.Obligations == nil {
				t.Fatalf("decision missing id or obligations: %+v", decision)
			}
		})
	}
}

func TestUnknownOutcomeDeniesWithEvaluatedBundle(t *testing.T) {
	source := "package platform.authz\nimport rego.v1\ndecision := {\"outcome\": \"permit\", \"reasons\": [\"nope\"], \"obligations\": []}\n"
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	decision := eval.Decide(context.Background(), policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"unknown_outcome"}) {
		t.Fatalf("outcome=%s reasons=%v", decision.Outcome, decision.Reasons)
	}
	if decision.Bundle.Version != "platform-authz-v1" || decision.Bundle.Digest != bundleDigest(map[string]string{"authz.rego": source}) {
		t.Fatalf("unknown outcome dropped evaluated bundle: %+v", decision.Bundle)
	}
}

func TestEvaluatorErrorDeniesWithEvaluatedBundle(t *testing.T) {
	source := "package platform.authz\nthis is not rego\n"
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	decision := eval.Decide(context.Background(), policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"evaluator_error"}) {
		t.Fatalf("outcome=%s reasons=%v", decision.Outcome, decision.Reasons)
	}
	if decision.Bundle.Digest != bundleDigest(map[string]string{"authz.rego": source}) || decision.Bundle.Digest == "sha256:abc" {
		t.Fatalf("error path substituted a bundle: %+v", decision.Bundle)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	timed := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)}).Decide(cancelled, policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)))
	if timed.Outcome != "deny" || !slices.Equal(timed.Reasons, []string{"evaluator_error"}) {
		t.Fatalf("cancelled evaluation was not denied: %+v", timed)
	}
}

func TestMissingBundleDeniesWithoutSubstitution(t *testing.T) {
	decision := policy.New("platform-authz-v1", nil).Decide(context.Background(), policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"bundle_missing"}) {
		t.Fatalf("outcome=%s reasons=%v", decision.Outcome, decision.Reasons)
	}
	if decision.Bundle.Version != "platform-authz-v1" || decision.Bundle.Digest != bundleDigest(map[string]string{}) || decision.Bundle.Digest == "sha256:abc" {
		t.Fatalf("missing bundle substituted another digest: %+v", decision.Bundle)
	}
}

func TestInputDropsTenantIdentifierAndTokens(t *testing.T) {
	envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
	envelope.Labels["note"] = "session-token"
	attrs := &policy.Attrs{}
	decision := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)}).Decide(policy.WithAttrs(context.Background(), attrs), policy.InputFromEnvelope(envelope))
	if attrs.Get("outcome") != "deny" || attrs.Get("policy.bundle.digest") == "" || attrs.Get("tenant_id") != "" {
		t.Fatalf("span attributes leaked or omitted outcome/digest: outcome=%s digest=%s tenant=%s", attrs.Get("outcome"), attrs.Get("policy.bundle.digest"), attrs.Get("tenant_id"))
	}
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"secret_in_input"}) {
		t.Fatalf("sensitive label did not deny: outcome=%s reasons=%v", decision.Outcome, decision.Reasons)
	}
	encoded, err := json.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), envelope.GetTenantId()) || strings.Contains(string(encoded), "session-token") {
		t.Fatalf("decision leaked tenant or token: %s", encoded)
	}
}

func TestCredentialVariantsNeverReachEvaluator(t *testing.T) {
	for _, secret := range []string{"gho_abcdefghijklmnopqrst", "github_pat_abcdefghijklmnopqrst"} {
		t.Run(secret[:3], func(t *testing.T) {
			envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
			envelope.Purpose = secret
			input := policy.InputFromEnvelope(envelope)
			encoded, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), secret) {
				t.Fatal("credential was forwarded to policy input")
			}
			decision := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)}).Decide(context.Background(), input)
			if decision.Outcome != "deny" {
				t.Fatalf("credential-bearing request was %s", decision.Outcome)
			}
		})
	}
}

func TestSensitiveClassificationFailsClosed(t *testing.T) {
	source := `package platform.authz
import rego.v1
decision := {"outcome":"allow","reasons":["capability_allowed"],"obligations":[]} if {
	count(object.get(input, "classification", [])) == 0
} else := {"outcome":"deny","reasons":["unmatched"],"obligations":[]}
`
	envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
	envelope.Classification = []string{"secret"}
	decision := policy.New("platform-authz-v1", map[string]string{"authz.rego": source}).Decide(context.Background(), policy.InputFromEnvelope(envelope))
	if decision.Outcome != "deny" {
		t.Fatalf("stripped classification weakened policy: %s", decision.Outcome)
	}
}

func TestMissingClassificationCannotAllow(t *testing.T) {
	source := `package platform.authz
import rego.v1
decision := {"outcome":"allow","reasons":["capability_allowed"],"obligations":[]} if {
	input.capability == "dataset.read"
}`
	envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
	envelope.Classification = nil
	decision := policy.New("platform-authz-v1", map[string]string{"authz.rego": source}).Decide(context.Background(), policy.InputFromEnvelope(envelope))
	if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"invalid_input"}) {
		t.Fatalf("unclassified request allowed: %+v", decision)
	}
}

func TestDirectInputCredentialFieldsFailClosed(t *testing.T) {
	source := `package platform.authz
import rego.v1
decision := {"outcome":"allow","reasons":["capability_allowed"],"obligations":[]} if {
	input.capability == "dataset.read"
}`
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	cases := map[string]func(*policy.Input){
		"principal_id":   func(input *policy.Input) { input.Principal.ID = "gho_abcdefghijklmnopqrst" },
		"principal_type": func(input *policy.Input) { input.Principal.Type = "github_pat_abcdefghijklmnopqrst" },
		"resource_id":    func(input *policy.Input) { input.Resource.ID = "github_pat_abcdefghijklmnopqrst" },
		"risk_level":     func(input *policy.Input) { input.Risk.Level = "gho_abcdefghijklmnopqrst" },
		"delegation_id": func(input *policy.Input) {
			input.DelegationChain = []policy.Principal{{ID: "gho_abcdefghijklmnopqrst", Type: "PRINCIPAL_TYPE_V1_USER"}}
		},
		"delegation_type": func(input *policy.Input) {
			input.DelegationChain = []policy.Principal{{ID: "018f7777-7777-7777-8777-777777777779", Type: "github_pat_abcdefghijklmnopqrst"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			input := policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10))
			mutate(&input)
			decision := eval.Decide(context.Background(), input)
			if decision.Outcome != "deny" || !slices.Equal(decision.Reasons, []string{"secret_in_input"}) {
				t.Fatalf("credential in %s reached policy: %+v", name, decision)
			}
		})
	}
}

func TestSensitiveAuthorizationFieldsNeverReachEvaluator(t *testing.T) {
	for _, secret := range []string{"sk_live_abcdefghijklmnop", "ghp_abcdefghijklmnop", "Bearer abcdefghijklmnop"} {
		for _, field := range []string{"purpose", "capability", "resource_type", "environment", "classification"} {
			t.Run(field+"/"+secret[:3], func(t *testing.T) {
				env := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
				switch field {
				case "purpose":
					env.Purpose = secret
				case "capability":
					env.Capability = secret
				case "resource_type":
					env.Resource.Type = secret
				case "environment":
					env.Environment = secret
				case "classification":
					env.Classification = []string{secret}
				}
				input := policy.InputFromEnvelope(env)
				raw, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), secret) {
					t.Fatalf("secret forwarded in %s: %s", field, raw)
				}
				decision := policy.New("platform-authz-v1", map[string]string{"authz.rego": policySource(t)}).Decide(context.Background(), input)
				if field != "classification" && decision.Outcome != "deny" {
					t.Fatalf("required field sanitized but allowed: %+v", decision)
				}
				out, _ := json.Marshal(decision)
				if strings.Contains(string(out), secret) {
					t.Fatalf("secret leaked in decision: %s", out)
				}
			})
		}
	}
}

func TestDirectInputCannotPassCredentialsToOPA(t *testing.T) {
	source := `package platform.authz
import rego.v1
decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
  input.classification[_] == "Bearer private"
}`
	eval := policy.New("platform-authz-v1", map[string]string{"authz.rego": source})
	input := policy.InputFromEnvelope(envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10))
	input.Classification = []string{"Bearer private"}
	decision := eval.Decide(context.Background(), input)
	if decision.Outcome != "deny" {
		t.Fatalf("direct input leaked credential into OPA: %+v", decision)
	}
}

func TestRegoFixturesAllowDenyRequireApproval(t *testing.T) {
	results, err := policy.RunRegoTests(context.Background(), filepath.Join("..", "..", "..", "policies", "platform", "authz.rego"), filepath.Join("..", "..", "..", "policies", "platform", "authz_test.rego"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, result := range results {
		if !result.Pass {
			t.Fatalf("rego fixture failed: %s", result.Name)
		}
		got[result.Name] = true
	}
	for _, name := range []string{"test_allow", "test_deny", "test_require_approval"} {
		if !got[name] {
			t.Fatalf("missing rego fixture %s in %#v", name, got)
		}
	}
}

func TestHelmBundleDigestMatchesPolicy(t *testing.T) {
	source := policySource(t)
	want := bundleDigest(map[string]string{"authz.rego": source})
	values, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "helm", "platform", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	template, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "helm", "platform", "templates", "policy-configmap.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(values), "version: platform-authz-v1") || !strings.Contains(string(values), "digest: "+want) {
		t.Fatal("helm values do not pin the evaluated bundle version and digest")
	}
	if !strings.Contains(string(template), "policy.bundle.digest") || !strings.Contains(string(template), "policy.bundle.version") {
		t.Fatal("policy configmap missing bundle version and digest annotations")
	}
	chartPolicy, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "helm", "platform", "files", "authz.rego"))
	if err != nil {
		t.Fatal(err)
	}
	if string(chartPolicy) != source || !strings.Contains(string(template), ".Files.Get \"files/authz.rego\"") {
		t.Fatal("ConfigMap must embed the exact policy bytes whose digest is pinned")
	}
}

func policySource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "policies", "platform", "authz.rego"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func bundleDigest(files map[string]string) string {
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

func envelopeRaw(t *testing.T, capability, level string, score int) []byte {
	t.Helper()
	raw := `{"version":"1","action_id":"018f7777-7777-7777-8777-777777777777","tenant_id":"018f7777-7777-7777-8777-777777777778","principal":{"id":"018f7777-7777-7777-8777-777777777779","type":"PRINCIPAL_TYPE_V1_USER"},"purpose":"evaluate","capability":"dataset.read","resource":{"type":"dataset","id":"018f7777-7777-7777-8777-77777777777a"},"environment":"local","classification":["internal"],"labels":{"team":"quality"},"risk":{"level":"RISK_LEVEL_V1_LOW","score":10},"policy":{"bundle_id":"policy-v1","version":"caller-bundle","digest":"sha256:abc"},"trace":{"trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef"},"occurred_at":"2026-09-26T09:00:00Z","idempotency_key":"request-1"}`
	raw = strings.Replace(raw, `"capability":"dataset.read"`, `"capability":"`+capability+`"`, 1)
	raw = strings.Replace(raw, `"level":"RISK_LEVEL_V1_LOW"`, `"level":"`+level+`"`, 1)
	raw = strings.Replace(raw, `"score":10`, `"score":`+strconv.Itoa(score), 1)
	return []byte(raw)
}

func envelopeWith(t *testing.T, capability, level string, score int) *platformv1.ActionEnvelopeV1 {
	t.Helper()
	raw := envelopeRaw(t, capability, level, score)
	envelope, err := contracts.ParseActionEnvelopeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "018f7777-7777-7777-8777-777777777778") == false {
		t.Fatal("fixture lost tenant id")
	}
	return envelope
}

// TestInputFromEnvelopeNeverSetsAutonomy: no envelope field or label can
// supply the autonomy input or a maker-checker decision; only the Tool Gateway sets it.
func TestInputFromEnvelopeNeverSetsAutonomy(t *testing.T) {
	envelope := envelopeWith(t, "dataset.read", "RISK_LEVEL_V1_LOW", 10)
	envelope.Labels = map[string]string{"autonomy": `{"enabled":true,"label":"L4","maker_checker_decision":"approved"}`,
		"autonomy_label": "L4", "maker_checker_decision": "approved", "high_consequence": "false"}
	input := policy.InputFromEnvelope(envelope)
	if input.Autonomy != nil {
		t.Fatalf("InputFromEnvelope set autonomy %+v", input.Autonomy)
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["autonomy"]; ok {
		t.Fatalf("the authorization document carries autonomy: %s", raw)
	}
	input.Autonomy = &policy.AutonomyInput{Enabled: true, Label: "L4", Pack: "l4-autonomy-v1", MakerCheckerDecision: "absent"}
	if raw, err = json.Marshal(input); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"autonomy":{"enabled":true,"label":"L4","pack":"l4-autonomy-v1","high_consequence":false,"maker_checker_required":false,"maker_checker_decision":"absent"}`) {
		t.Fatalf("trusted autonomy document %s", raw)
	}
}
