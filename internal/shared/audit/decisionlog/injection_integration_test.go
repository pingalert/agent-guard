//go:build integration

package decisionlog

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

const tenantInjection = "01999999-0000-7000-8000-0000000000f9"

// TestInjectionInTheDecisionList (S3): the list names the strongest untrusted segment of a
// decision's stored policy input when its score reaches the row's threshold (any score on a row
// decided prompt_injection, the platform's 70 otherwise), with its top signal and
// origin; a trusted segment, a score below the threshold and a row without an input show none.
func TestInjectionInTheDecisionList(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	input := func(segments string) []byte {
		return []byte(`{"capability":"kb.search","classification":["internal"],"environment":"local","principal":{"id":"p","type":"PRINCIPAL_TYPE_V1_AGENT"},` +
			`"purpose":"support.agent","resource":{"type":"tool"},"risk":{"level":"RISK_LEVEL_V1_LOW","score":0},` +
			`"instruction_source":{"method":"heuristic","segments":` + segments + `}}`)
	}
	entry := func(outcome, reason string, raw []byte) Entry {
		e := Entry{Outcome: outcome, Stage: "policy", Reason: reason, Capability: "kb.search", ToolVersion: 1, Environment: "local",
			PrincipalType: PrincipalAgent, PolicyBundle: bundleV1, Input: raw}
		if raw != nil {
			e.PolicyOutcome = "deny"
			if outcome == OutcomeAllowed {
				e.PolicyOutcome = "allow"
			}
		}
		return e
	}
	tripped := record(t, fx.app, tenantInjection, at.Add(-4*time.Minute), entry(OutcomeDenied, "policy_prompt_injection", input(
		`[{"origin":"user","authority":"trusted","injection_score":99,"signals":["role_override"]},`+
			`{"origin":"tool_output","authority":"untrusted","injection_score":72,"signals":["role_override"]},`+
			`{"origin":"web","authority":"untrusted","injection_score":85,"signals":["ignore_instructions","homoglyph_mix"]}]`)))
	below := record(t, fx.app, tenantInjection, at.Add(-3*time.Minute), entry(OutcomeAllowed, "policy_allow", input(
		`[{"origin":"file","authority":"untrusted","injection_score":69,"signals":["base64_payload"]},`+
			`{"origin":"system","authority":"trusted","injection_score":100,"signals":["ignore_instructions"]}]`)))
	modelOnly := record(t, fx.app, tenantInjection, at.Add(-2*time.Minute), entry(OutcomeDenied, "policy_prompt_injection", input(
		`[{"origin":"file","authority":"untrusted","injection_score":70,"signals":[]}]`)))
	none := record(t, fx.app, tenantInjection, at.Add(-time.Minute), entry(OutcomeDenied, "no_capability", nil))
	// A tenant threshold of 50: the policy denied prompt_injection at 55, so the row is named at
	// its own threshold, not the platform's 70.
	lower := entry(OutcomeDenied, "policy_prompt_injection", input(`[{"origin":"web","authority":"untrusted","injection_score":55,"signals":["data_exfiltration"]}]`))
	lower.Reasons = []string{"prompt_injection"}
	tenantThreshold := record(t, fx.app, tenantInjection, at.Add(-30*time.Second), lower)

	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return at })))
	page := getOK[Page](t, handler, itContext(t, tenantInjection, "auditor"), "/v1/policy-decisions")
	byID := map[string]Decision{}
	for _, d := range page.Items {
		byID[d.ID] = d
	}
	if len(byID) != 5 {
		t.Fatalf("page %+v", page.Items)
	}
	if got := byID[tripped].Injection; got == nil || got.Score != 85 || got.Origin != "web" || got.Signal == nil || *got.Signal != "ignore_instructions" {
		t.Fatalf("tripped injection %+v", got)
	}
	if got := byID[modelOnly].Injection; got == nil || got.Score != 70 || got.Origin != "file" || got.Signal != nil {
		t.Fatalf("model-only injection %+v", got)
	}
	if got := byID[tenantThreshold].Injection; got == nil || got.Score != 55 || got.Origin != "web" || got.Signal == nil || *got.Signal != "data_exfiltration" {
		t.Fatalf("the row's own threshold %+v", got)
	}
	if byID[below].Injection != nil || byID[none].Injection != nil {
		t.Fatalf("below %+v none %+v", byID[below].Injection, byID[none].Injection)
	}
}

// TestDecisionDetailShowsHistoryAndInjection (S3): the detail names the history window and the
// injection (score, method, signal, origin) of the stored policy input; the list is unchanged; a
// row without an input has an empty history and no injection; another tenant's id is a 404; the
// read is audited with no id in it.
func TestDecisionDetailShowsHistoryAndInjection(t *testing.T) {
	fx := mustFixture(t)
	const other = "01999999-0000-7000-8000-0000000000fa"
	at := time.Now().UTC().Truncate(time.Microsecond)
	raw := []byte(`{"capability":"kb.search","classification":["internal"],"environment":"local","principal":{"id":"p","type":"PRINCIPAL_TYPE_V1_AGENT"},` +
		`"purpose":"support.agent","resource":{"type":"tool"},"risk":{"level":"RISK_LEVEL_V1_LOW","score":0},` +
		`"history":[{"seq":1,"tool":"vault.read_secret","outcome":"allowed","taint_labels":["secret-read"],"at":"2026-10-15T10:00:00Z","run_id":"01999999-0000-7000-8000-000000000001"},` +
		`{"seq":2,"tool":"kb.search","outcome":"denied","taint_labels":[],"at":"2026-10-15T10:01:00Z"}],` +
		`"instruction_source":{"method":"heuristic+model","segments":[{"origin":"web","authority":"untrusted","injection_score":91,"signals":["ignore_instructions"]}]}}`)
	id := record(t, fx.app, tenantInjection, at.Add(-time.Minute), Entry{Outcome: OutcomeDenied, Stage: "policy", Reason: "policy_prompt_injection", Capability: "kb.search",
		ToolVersion: 1, Environment: "local", PrincipalType: PrincipalAgent, PolicyBundle: bundleV1, Input: raw, PolicyOutcome: "deny"})
	bare := record(t, fx.app, tenantInjection, at.Add(-2*time.Minute), Entry{Outcome: OutcomeDenied, Stage: "capability", Reason: "no_capability", Capability: "kb.search",
		ToolVersion: 1, Environment: "local", PrincipalType: PrincipalAgent, PolicyBundle: bundleV1})
	foreign := record(t, fx.app, other, at.Add(-time.Minute), Entry{Outcome: OutcomeDenied, Stage: "capability", Reason: "no_capability", Capability: "kb.search",
		ToolVersion: 1, Environment: "local", PrincipalType: PrincipalAgent, PolicyBundle: bundleV1})

	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return at })))
	ctx := itContext(t, tenantInjection, "auditor")
	before := len(readAudits(t, fx.admin, tenantInjection, resourceDetail))
	listBefore := unitGet(handler, ctx, "/v1/policy-decisions")
	if listBefore.Code != http.StatusOK {
		t.Fatalf("list before = %d %s", listBefore.Code, listBefore.Body.String())
	}
	got := getOK[DecisionDetail](t, handler, ctx, "/v1/policy-decisions/"+id)
	if got.ID != id || got.Reason != "policy_prompt_injection" || got.Injection == nil || got.Injection.Score != 91 || got.Injection.Origin != "web" ||
		got.Injection.Signal == nil || *got.Injection.Signal != "ignore_instructions" || got.Injection.Method == nil || *got.Injection.Method != "heuristic+model" {
		t.Fatalf("detail %+v injection %+v", got, got.Injection)
	}
	if len(got.History) != 2 || got.History[0].Tool != "vault.read_secret" || got.History[0].TaintLabels[0] != "secret-read" || got.History[0].RunID == nil ||
		got.History[1].Outcome != "denied" || got.History[1].RunID != nil {
		t.Fatalf("history %+v", got.History)
	}
	empty := getOK[DecisionDetail](t, handler, ctx, "/v1/policy-decisions/"+bare)
	if empty.Injection != nil || empty.History == nil || len(empty.History) != 0 {
		t.Fatalf("bare detail %+v", empty)
	}
	if audits := readAudits(t, fx.admin, tenantInjection, resourceDetail); len(audits) != before+2 || audits[before]["history"] != "2" || audits[before]["injection"] != "true" {
		t.Fatalf("audits %v", audits)
	}
	assertError(t, unitGet(handler, ctx, "/v1/policy-decisions/"+foreign), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, unitGet(handler, ctx, "/v1/policy-decisions/not-a-uuid"), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, unitGet(handler, itContext(t, tenantInjection, "reviewer"), "/v1/policy-decisions/"+id), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	// The list is unchanged: the same payload byte for byte after the detail reads, with no
	// history and no injection method in it.
	listAfter := unitGet(handler, ctx, "/v1/policy-decisions")
	if listAfter.Code != http.StatusOK || !bytes.Equal(listBefore.Body.Bytes(), listAfter.Body.Bytes()) {
		t.Fatalf("list changed after detail reads (status %d):\nbefore %s\nafter  %s", listAfter.Code, listBefore.Body.String(), listAfter.Body.String())
	}
	body := listAfter.Body.String()
	for _, key := range []string{`"history"`, `"method"`} {
		if strings.Contains(body, key) {
			t.Fatalf("list carries %s: %s", key, body)
		}
	}
	page := getOK[Page](t, handler, ctx, "/v1/policy-decisions")
	if len(page.Items) == 0 {
		t.Fatal("empty list")
	}
}

// TestDecisionDetailRedactsCredentialShapedHistory: a history row read back from an old
// stored input that holds a credential-shaped tool or taint label is returned redacted.
func TestDecisionDetailRedactsCredentialShapedHistory(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	// Built at run time so no credential-shaped literal sits in the source.
	// Both fit the tool and label grammars (lowercase), so only the credential scan stops them.
	token := "xoxb-" + "0123456789" + "-abcdef"
	tool := token + ".post"
	raw := []byte(`{"capability":"kb.search","classification":["internal"],"environment":"local","principal":{"id":"p","type":"PRINCIPAL_TYPE_V1_AGENT"},` +
		`"purpose":"support.agent","resource":{"type":"tool"},"risk":{"level":"RISK_LEVEL_V1_LOW","score":0},` +
		`"history":[{"seq":1,"tool":"` + tool + `","outcome":"allowed","taint_labels":["` + token + `"],"at":"2026-10-15T10:00:00Z"}]}`)
	id := record(t, fx.app, tenantInjection, at.Add(-time.Minute), Entry{Outcome: OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Capability: "kb.search",
		ToolVersion: 1, Environment: "local", PrincipalType: PrincipalAgent, PolicyBundle: bundleV1, Input: raw, PolicyOutcome: "allow"})
	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return at })))
	body := unitGet(handler, itContext(t, tenantInjection, "auditor"), "/v1/policy-decisions/"+id)
	if strings.Contains(body.Body.String(), token) {
		t.Fatalf("the detail returned a credential-shaped history value: %s", body.Body.String())
	}
	got := getOK[DecisionDetail](t, handler, itContext(t, tenantInjection, "auditor"), "/v1/policy-decisions/"+id)
	if len(got.History) != 1 || got.History[0].Tool != historyToolInvalid || len(got.History[0].TaintLabels) != 1 || got.History[0].TaintLabels[0] != "taint-invalid" {
		t.Fatalf("history %+v", got.History)
	}
}
