//go:build integration

package policystudio

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// against Postgres: a draft from a document through the template matcher and through a
// fake model gateway, the size limit, tenant isolation and the stored provenance record.

const fromDocumentPath = "/v1/policy/drafts/from-document"

// fakeDraftModel is the model gateway as the studio sees it: it records what it was asked, under
// which tenant, and answers a fixed text or fails.
type fakeDraftModel struct {
	mu      sync.Mutex
	answer  string
	err     error
	prompts []string
	tenants []string
	keys    []string
}

func (f *fakeDraftModel) Draft(ctx context.Context, prompt []byte, key string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	f.prompts, f.tenants, f.keys = append(f.prompts, string(prompt)), append(f.tenants, scope.TenantID), append(f.keys, key)
	if f.err != nil {
		return "", "", f.err
	}
	return "fake-model", f.answer, nil
}

func (f *fakeDraftModel) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.prompts)
}

// modelHandler is the studio of h with a drafting model.
func (h *harness) modelHandler(model DraftModel) http.Handler {
	return NewHandler(NewService(h.fx.app, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(h.changes),
		WithVerifier(h.verifier), WithClock(h.clock.Now), WithDraftModel(model)))
}

func docBody(t *testing.T, title, text, source string) string {
	t.Helper()
	body := map[string]any{"title": title, "text": text}
	if source != "" {
		body["source_name"] = source
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func obj(t *testing.T, v any, what string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object: %v", what, v)
	}
	return m
}

func errorCodes(doc map[string]any) []string {
	var out []string
	list, _ := doc["errors"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		code, _ := m["code"].(string)
		pointer, _ := m["pointer"].(string)
		out = append(out, code+pointer)
	}
	return out
}

func (h *harness) draftCount(t *testing.T, tenant string) int {
	t.Helper()
	return h.count(t, `SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, tenant)
}

// TestDraftFromDocumentTemplate: without a model, the template matcher drafts the overlay end to
// end: a new draft in state 'draft' whose overlay denies the never-allowed capability, its deny
// case as the draft's test case, the server's run of them stored as its first test run, the
// sentences it cannot express reported, one audit row and one event; a replay answers the same
// draft.
func TestDraftFromDocumentTemplate(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	text := "Support policy.\n- Never allow crm.export.\n- Deny billing.refund when the amount is over 500.\n- Require approval for repo.push.\n"
	spec := operator(tenant)
	spec.key = "doc-template-" + tenant[len(tenant)-8:]
	out := call200(t, h.handler, spec, http.StatusCreated, docBody(t, "Support policy", text, "support.md"))

	if out["state"] != StateDraft || out["template_id"] != "tool-access" || out["created_by"] != operator1 ||
		overlayText(t, out) != `{"capabilities":[],"deny_capabilities":["crm.export"]}` {
		t.Fatalf("draft %v", out)
	}
	doc := obj(t, out["document"], "document")
	prov := obj(t, doc["provenance"], "provenance")
	answer, _ := doc["answer"].(string)
	if prov["method"] != MethodTemplate || prov["prompt_version"] != TemplateMatcherVersion || prov["model_id"] != nil ||
		prov["prompt_sha256"] != sha256Hex([]byte(text)) || prov["response_sha256"] != sha256Hex([]byte(answer)) || answer == "" || prov["created_by"] != operator1 {
		t.Fatalf("provenance %v", prov)
	}
	// Two sentences cannot be put in the overlay, so the record needs review although the drafted
	// overlay passes its tests.
	if doc["title"] != "Support policy" || doc["source_name"] != "support.md" || doc["status"] != DocumentNeedsReview || doc["prompt"] != text ||
		doc["overlay_from"] != OverlayFromDocument || doc["rego"] != nil ||
		strings.Join(errorCodes(doc), " ") != ErrCodeNotExpressible+"/sentences/3 "+ErrCodeNotExpressible+"/sentences/4" ||
		!strings.Contains(doc["notes"].(string), "Sentence 2 (\"Never allow crm.export\"): deny_capabilities += crm.export.") {
		t.Fatalf("document %v", doc)
	}
	cases, _ := out["test_cases"].([]any)
	if len(cases) != 1 || obj(t, cases[0], "case")["name"] != "never allow crm.export" || obj(t, cases[0], "case")["expected_outcome"] != "deny" {
		t.Fatalf("cases %v", cases)
	}
	if run := obj(t, out["test_run"], "test run"); run["passed"] != true || run["current"] != true || out["can_propose"] != true {
		t.Fatalf("first test run %v, can_propose %v", run, out["can_propose"])
	}
	id := out["id"].(string)

	// The single read has the whole record; a list leaves the long texts out.
	read := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, "")
	if d := obj(t, read["document"], "document"); d["prompt"] != text || d["answer"] != answer {
		t.Fatalf("read %v", d)
	}
	listed := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts", "")
	items, _ := listed["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("list %v", listed)
	}
	if d := obj(t, obj(t, items[0], "item")["document"], "listed document"); d["prompt"] != nil || d["rego"] != nil || d["answer"] != nil ||
		d["status"] != DocumentNeedsReview || obj(t, d["provenance"], "listed provenance")["method"] != MethodTemplate {
		t.Fatalf("listed document %v", d)
	}

	audits := h.audits(t, tenant)[ActionDraftFromDocument]
	if len(audits) != 1 || audits[0]["_outcome"] != "success" || audits[0]["method"] != MethodTemplate || audits[0]["status"] != DocumentNeedsReview ||
		audits[0]["prompt_sha256"] != prov["prompt_sha256"] || audits[0]["response_sha256"] != prov["response_sha256"] || audits[0]["errors"] != "2" ||
		audits[0]["overlay_from"] != OverlayFromDocument || audits[0]["test_run_passed"] != "true" {
		t.Fatalf("audit %v", audits)
	}
	if events := h.events(t, tenant); strings.Join(events, ",") != EventDraftCreated {
		t.Fatalf("events %v", events)
	}

	// An ordinary draft: its tests run on the server like any other, and pass.
	tested := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", "")
	run := obj(t, tested["test_run"], "test run")
	if runCases, _ := run["cases"].([]any); len(runCases) != 1 || run["passed"] != true || tested["can_propose"] != true {
		t.Fatalf("run %v", run)
	}
	if obj(t, tested["document"], "document after a test run")["provenance"] == nil {
		t.Fatal("the record was lost by a test run")
	}

	// The same key and body answer the same draft; the same key with another body is 409.
	again := call200(t, h.handler, spec, http.StatusCreated, docBody(t, "Support policy", text, "support.md"))
	if again["id"] != id || h.draftCount(t, tenant) != 1 || len(h.audits(t, tenant)[ActionDraftFromDocument]) != 1 {
		t.Fatalf("replay %v", again["id"])
	}
	code, refused := call(t, h.handler, as(t, spec), "POST", fromDocumentPath, docBody(t, "Other", text, ""))
	if code != http.StatusConflict || !strings.Contains(details(refused), ReasonKeyReuse) {
		t.Fatalf("key reuse = %d %v", code, refused)
	}
	audits = h.audits(t, tenant)[ActionDraftFromDocument]
	if len(audits) != 2 || audits[1]["_outcome"] != "refused" || audits[1]["reason"] != ReasonKeyReuse {
		t.Fatalf("refusal audit %v", audits)
	}
}

// TestDraftFromDocumentOverAnAllowingVersion: the tenant's current version allows crm.export,
// so a default overlay cannot make the document's case pass by accident. "Never allow
// crm.export" puts crm.export into deny_capabilities over that version (the allow rule stays; a
// deny wins), the record is validated, and the draft's server test run passes.
func TestDraftFromDocumentOverAnAllowingVersion(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	h.publish(t, tenant, overlayAllowing("crm.export", "kb.search"))

	out := call200(t, h.handler, operator(tenant), http.StatusCreated, docBody(t, "CRM", "Never allow crm.export.", ""))
	want := `{"capabilities":[{"capability":"crm.export","max_risk":"medium","principal_types":["agent","user"]},` +
		`{"capability":"kb.search","max_risk":"medium","principal_types":["agent","user"]}],"deny_capabilities":["crm.export"]}`
	if overlayText(t, out) != want || out["base_version"] != float64(1) {
		t.Fatalf("overlay %s, base %v", overlayText(t, out), out["base_version"])
	}
	doc := obj(t, out["document"], "document")
	if doc["status"] != DocumentValidated || doc["overlay_from"] != OverlayFromDocument || len(errorCodes(doc)) != 0 {
		t.Fatalf("document %v", doc)
	}
	tested := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+out["id"].(string)+"/test", "")
	run := obj(t, tested["test_run"], "test run")
	runCases, _ := run["cases"].([]any)
	if run["passed"] != true || len(runCases) != 1 || obj(t, runCases[0], "case")["status"] != CasePassed || tested["can_propose"] != true {
		t.Fatalf("run %v", run)
	}
}

func call200(t *testing.T, handler http.Handler, spec actorSpec, want int, body string) map[string]any {
	t.Helper()
	code, out := call(t, handler, as(t, spec), "POST", fromDocumentPath, body)
	if code != want {
		t.Fatalf("POST %s = %d %v, want %d", fromDocumentPath, code, out, want)
	}
	return out
}

func modelAnswer(t *testing.T, body map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestDraftFromDocumentModel: with a model, the prompt (with the template catalogue) goes through
// the gateway under the caller's tenant; the answer's overlay is what the draft stores and its
// tests pass on it ("validated"); a schema-invalid overlay, an unknown template or an outcome the
// template cannot produce is saved as "needs_review" over the base; a failed call is 503 with
// nothing saved and the refusal audited. A replay does not call the model again.
func TestDraftFromDocumentModel(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	text := "Agents may search the knowledge base. Exports of CRM data are never allowed. Pushing to a repository needs approval."
	overlay := map[string]any{"capabilities": []any{map[string]any{"capability": "kb.search", "principal_types": []string{"agent"}, "max_risk": "low"}},
		"deny_capabilities": []string{"crm.export"}}
	valid := modelAnswer(t, map[string]any{"template_id": "tool-access", "overlay": overlay, "notes": "repo.push approval: not expressible", "rego": sketchRego,
		"tests": []any{docTest("crm.export is denied", "crm.export", "deny"), docTest("kb.search is allowed", "kb.search", "allow")}})
	model := &fakeDraftModel{answer: valid}
	handler := h.modelHandler(model)

	spec := operator(tenant)
	spec.key = "doc-model-" + tenant[len(tenant)-8:]
	out := call200(t, handler, spec, http.StatusCreated, docBody(t, "CRM policy", text, ""))
	doc := obj(t, out["document"], "document")
	prov := obj(t, doc["provenance"], "provenance")
	templates, err := policytemplates.All()
	if err != nil || len(templates) == 0 {
		t.Fatal(err)
	}
	promptBase, err := derive(templates[0].ID, templates[0].DefaultOverlay) // the tenant has no published version
	if err != nil {
		t.Fatal(err)
	}
	prompt, err := buildPrompt("CRM policy", text, promptBase)
	if err != nil {
		t.Fatal(err)
	}
	if model.calls() != 1 || model.prompts[0] != string(prompt) || model.tenants[0] != tenant || !strings.HasPrefix(model.keys[0], "policy-draft:") ||
		!strings.Contains(model.prompts[0], `Template "tool-access"`) {
		t.Fatalf("model saw %d calls, tenant %v, key %v", model.calls(), model.tenants, model.keys)
	}
	if prov["method"] != MethodModel || prov["model_id"] != "fake-model" || prov["prompt_version"] != DraftPromptVersion ||
		prov["prompt_sha256"] != sha256Hex(prompt) || prov["response_sha256"] != sha256Hex([]byte(valid)) || prov["created_by"] != operator1 {
		t.Fatalf("provenance %v", prov)
	}
	if doc["status"] != DocumentValidated || doc["overlay_from"] != OverlayFromDocument || len(errorCodes(doc)) != 0 || doc["prompt"] != string(prompt) ||
		doc["answer"] != valid || doc["rego"] != sketchRego || doc["notes"] != "repo.push approval: not expressible" || doc["source_name"] != nil {
		t.Fatalf("document %v", doc)
	}
	// The stored overlay is the drafted one, exactly.
	if want := toolAccess(t, `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["crm.export"]}`); overlayText(t, out) != string(want.Overlay) ||
		out["content_digest"] != want.ContentDigest {
		t.Fatalf("overlay %s", overlayText(t, out))
	}
	if cases, _ := out["test_cases"].([]any); len(cases) != 2 || out["state"] != StateDraft || out["can_propose"] != true {
		t.Fatalf("draft %v", out)
	}
	id := out["id"].(string)
	if tested := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", ""); obj(t, tested["test_run"], "test run")["passed"] != true {
		t.Fatalf("POST /test %v", tested["test_run"])
	}
	if audits := h.audits(t, tenant)[ActionDraftFromDocument]; len(audits) != 1 || audits[0]["model_id"] != "fake-model" || audits[0]["method"] != MethodModel ||
		audits[0]["status"] != DocumentValidated {
		t.Fatalf("audit %v", audits)
	}
	if again := call200(t, handler, spec, http.StatusCreated, docBody(t, "CRM policy", text, "")); again["id"] != out["id"] || model.calls() != 1 {
		t.Fatalf("replay called the model again (%d) or answered %v", model.calls(), again["id"])
	}

	// Answers that cannot be used as they are: still drafts, for review, over the base.
	base := `{"capabilities":[]}`
	for _, tc := range []struct {
		name, answer, errors, overlay string
		cases                         int
	}{
		{"schema-invalid overlay", modelAnswer(t, map[string]any{"template_id": "tool-access", "notes": "",
			"overlay": map[string]any{"capabilities": []any{map[string]any{"capability": "kb.search", "principal_types": []string{"agent"}, "max_risk": "high"}}},
			"tests":   []any{docTest("crm.export is denied", "crm.export", "deny")}}),
			ErrCodeOverlayInvalid + "/overlay/capabilities/0/max_risk", base, 1},
		{"unknown template", modelAnswer(t, map[string]any{"template_id": "custom-rego", "overlay": overlay, "notes": "",
			"tests": []any{docTest("crm.export is denied", "crm.export", "deny")}}),
			ErrCodeTemplateUnknown + "/template_id", base, 1},
		{"approval expected", modelAnswer(t, map[string]any{"template_id": "tool-access", "overlay": overlay, "notes": "",
			"tests": []any{docTest("crm.export is denied", "crm.export", "deny"), docTest("repo.push needs approval", "repo.push", "require_approval")}}),
			ErrCodeTestExpect + "/tests/1/expect", string(toolAccess(t, `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["crm.export"]}`).Overlay), 1},
		{"invalid test", `{"template_id": "tool-access", "overlay": {"capabilities": []}, "tests": [{"name": "bad", "input": {"tenant": "x"}, "expect": "deny"}], "notes": "oops"}`,
			ErrCodeTestInvalid + "/tests/0/input " + ErrCodeTestsMissing + "/tests", base, 0},
		{"prose answer", "I cannot help with that.", ErrCodeAnswerNotJSON, base, 0},
	} {
		model.answer = tc.answer
		out = call200(t, handler, operator(tenant), http.StatusCreated, docBody(t, tc.name, text, ""))
		doc = obj(t, out["document"], "document")
		cases, _ := out["test_cases"].([]any)
		if doc["status"] != DocumentNeedsReview || strings.Join(errorCodes(doc), " ") != tc.errors || doc["answer"] != tc.answer || out["state"] != StateDraft ||
			overlayText(t, out) != tc.overlay || len(cases) != tc.cases {
			t.Fatalf("%s: %v, overlay %s, %d cases", tc.name, doc, overlayText(t, out), len(cases))
		}
	}

	// The gateway failed: nothing is saved, the refusal is audited.
	model.err = errors.New("budget exceeded")
	before := h.draftCount(t, tenant)
	code, refused := call(t, handler, as(t, operator(tenant)), "POST", fromDocumentPath, docBody(t, "No model", text, ""))
	if code != http.StatusServiceUnavailable || !strings.Contains(details(refused), ReasonModelUnavailable) || h.draftCount(t, tenant) != before {
		t.Fatalf("model failure = %d %v", code, refused)
	}
	audits := h.audits(t, tenant)[ActionDraftFromDocument]
	if last := audits[len(audits)-1]; last["_outcome"] != "refused" || last["reason"] != ReasonModelUnavailable || last["method"] != MethodModel {
		t.Fatalf("refusal audit %v", last)
	}
}

// TestDraftFromDocumentSizeLimit: 64 KiB of text is accepted; one byte more is 400
// document_too_large before any model call, with nothing saved and the refusal audited.
func TestDraftFromDocumentSizeLimit(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	model := &fakeDraftModel{err: errors.New("unused")}
	handler := h.modelHandler(model)
	big := strings.Repeat("Never allow crm.export. ", MaxDocumentBytes/24+1)[:MaxDocumentBytes+1]
	code, out := call(t, handler, as(t, operator(tenant)), "POST", fromDocumentPath, docBody(t, "Big", big, ""))
	if code != http.StatusBadRequest || !strings.Contains(details(out), ReasonDocumentTooLarge) || model.calls() != 0 || h.draftCount(t, tenant) != 0 {
		t.Fatalf("too large = %d %v, %d model calls", code, out, model.calls())
	}
	audits := h.audits(t, tenant)[ActionDraftFromDocument]
	if len(audits) != 1 || audits[0]["_outcome"] != "refused" || audits[0]["reason"] != ReasonDocumentTooLarge {
		t.Fatalf("audit %v", audits)
	}
	// Exactly 64 KiB, through the template matcher.
	created := call200(t, h.handler, operator(tenant), http.StatusCreated, docBody(t, "Limit", big[:MaxDocumentBytes], ""))
	if obj(t, created["document"], "document")["prompt"] != big[:MaxDocumentBytes] {
		t.Fatal("the 64 KiB document was not stored as sent")
	}
}

// TestDraftFromDocumentTenantIsolation: a draft from a document, its record and the model call
// belong to the caller's tenant only.
func TestDraftFromDocumentTenantIsolation(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	a, b := newTenant(t), newTenant(t)
	model := &fakeDraftModel{answer: `{"template_id": "tool-access", "overlay": {"capabilities": []}, "tests": [], "notes": ""}`}
	handler := h.modelHandler(model)
	out := call200(t, handler, operator(a), http.StatusCreated, docBody(t, "Tenant a", "Deny everything.", ""))
	id := out["id"].(string)
	if model.tenants[0] != a {
		t.Fatalf("the model ran under %v", model.tenants)
	}
	if code, _ := h.do(t, operator(b), "GET", "/v1/policy/drafts/"+id, ""); code != http.StatusNotFound {
		t.Fatalf("tenant b reads tenant a's draft: %d", code)
	}
	if listed := h.must(t, operator(b), http.StatusOK, "GET", "/v1/policy/drafts", ""); len(listed["items"].([]any)) != 0 {
		t.Fatalf("tenant b lists %v", listed)
	}
	var seen int
	if err := h.appTx(b, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM policy_drafts WHERE document IS NOT NULL`).Scan(&seen)
	}); err != nil || seen != 0 {
		t.Fatalf("tenant b sees %d records (%v)", seen, err)
	}
	if len(h.audits(t, b)[ActionDraftFromDocument]) != 0 || len(h.audits(t, a)[ActionDraftFromDocument]) != 1 {
		t.Fatal("the audit row is not tenant a's alone")
	}
}

// TestDraftFromDocumentProvenanceStored: the record is in the draft's row as the answer said,
// and it can never be changed: the application role has no grant on it and the guard refuses
// any change, even by the table owner.
func TestDraftFromDocumentProvenanceStored(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	out := call200(t, h.handler, operator(tenant), http.StatusCreated, docBody(t, "Stored", "Never allow crm.export.", "policy.txt"))
	id := out["id"].(string)
	want := obj(t, obj(t, out["document"], "document")["provenance"], "provenance")

	var raw string
	if err := h.fx.admin.QueryRow(`SELECT document->'provenance' FROM policy_drafts WHERE id = $1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"method", "prompt_version", "prompt_sha256", "response_sha256", "created_by"} {
		if stored[k] != want[k] || stored[k] == nil {
			t.Fatalf("stored %s = %v, answered %v", k, stored[k], want[k])
		}
	}
	err := h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET document = '{}'::jsonb, revision = revision + 1 WHERE id = $1`, id)
		return err
	})
	if sqlState(err) != "42501" {
		t.Fatalf("the application role changed the record: %v", err)
	}
	_, err = h.fx.admin.Exec(`UPDATE policy_drafts SET document = jsonb_set(document, '{title}', '"changed"'), revision = revision + 1 WHERE id = $1`, id)
	if sqlState(err) != "40001" {
		t.Fatalf("the owner changed the record: %v", err)
	}
	// Ordinary edits keep it.
	if _, err = h.fx.admin.Exec(`UPDATE policy_drafts SET updated_at = updated_at, revision = revision + 1 WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	read := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, "")
	if obj(t, obj(t, read["document"], "document")["provenance"], "provenance")["prompt_sha256"] != want["prompt_sha256"] {
		t.Fatal("the record changed")
	}
}
