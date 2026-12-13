package policystudio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// draftedOverlay is a small, complete drafted overlay: kb.search is allowed for agents at low
// risk, crm.export is denied for everyone, everything else is denied.
const draftedOverlay = `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["crm.export"]}`

// sketchRego is a model's optional Rego sketch: kept for the reviewer, never compiled as a gate.
const sketchRego = "package drafts.document\n\n# not even valid Rego {"

func answerJSON(t *testing.T, templateID any, overlay any, tests any, notes any, rego any) []byte {
	t.Helper()
	body := map[string]any{"tests": tests}
	for k, v := range map[string]any{"template_id": templateID, "overlay": overlay, "notes": notes, "rego": rego} {
		if v != nil {
			body[k] = v
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func docTest(name, capability, expect string) map[string]any {
	return map[string]any{"name": name, "expect": expect, "input": json.RawMessage(caseInputJSON(capability, "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"))}
}

func codes(errs []DocumentError) []string {
	out := []string{}
	for _, e := range errs {
		out = append(out, e.Code+e.Pointer)
	}
	return out
}

func sandboxService() *Service { return NewService(nil, WithSandbox(policy.TemplateSandbox{})) }

// defaultBase is what a tenant without a version starts from: tool-access's default overlay.
func defaultBase(t *testing.T) content { return toolAccess(t, `{"capabilities":[]}`) }

// TestValidateAnswerValid: a valid answer's overlay is what the draft stores, its tests become
// canonical cases in answer order, and the template's tests and every case pass on exactly that
// content. The Rego sketch is kept for the reviewer and is never a gate.
func TestValidateAnswerValid(t *testing.T) {
	answer := answerJSON(t, "tool-access", json.RawMessage(draftedOverlay), []any{
		docTest("crm.export is denied", "crm.export", "deny"),
		docTest("kb.search is allowed", "kb.search", "allow"),
	}, "two rules", sketchRego)
	base := defaultBase(t)
	got := sandboxService().validateAnswer(context.Background(), answer, base)
	if len(got.errors) != 0 {
		t.Fatalf("errors %v", codes(got.errors))
	}
	want := toolAccess(t, draftedOverlay)
	if got.overlayFrom != OverlayFromDocument || got.content.ContentDigest != want.ContentDigest || string(got.content.Overlay) != string(want.Overlay) {
		t.Fatalf("content %s from %s", got.content.Overlay, got.overlayFrom)
	}
	if got.rego != sketchRego || got.notes != "two rules" || len(got.cases) != 2 || got.cases[1].ExpectedOutcome != "allow" {
		t.Fatalf("drafted %+v", got)
	}
	if got.run == nil || !got.run.Passed || got.run.ContentDigest != want.ContentDigest || len(got.run.Cases) != 2 || len(got.run.TemplateTests) == 0 {
		t.Fatalf("run %+v", got.run)
	}
	// The same tests fail on the base, which denies kb.search: the run is on the drafted overlay.
	onBase := sandboxService().validateAnswer(context.Background(), answerJSON(t, "other", json.RawMessage(draftedOverlay), []any{
		docTest("kb.search is allowed", "kb.search", "allow"),
	}, nil, nil), base)
	if strings.Join(codes(onBase.errors), " ") != ErrCodeTemplateUnknown+"/template_id "+ErrCodeTestMismatch+"/tests/0" || onBase.overlayFrom != OverlayFromBase ||
		onBase.content.ContentDigest != base.ContentDigest {
		t.Fatalf("on the base: %v %s", codes(onBase.errors), onBase.overlayFrom)
	}
	// One Markdown fence around the answer is tolerated.
	fenced := append(append([]byte("```json\n"), answer...), []byte("\n```")...)
	if again := sandboxService().validateAnswer(context.Background(), fenced, base); len(again.errors) != 0 || len(again.cases) != 2 {
		t.Fatalf("fenced answer: %v", codes(again.errors))
	}
}

// TestValidateAnswerInvalid: every way an answer can fail is a fixed code with a pointer, the
// content falls back to the base when the template or the overlay cannot be used, and what can
// be kept is kept.
func TestValidateAnswerInvalid(t *testing.T) {
	ok := []any{docTest("crm.export is denied", "crm.export", "deny")}
	overlay := json.RawMessage(draftedOverlay)
	cases := []struct {
		name    string
		answer  []byte
		want    []string
		cases   int
		drafted bool
	}{
		{"not JSON", []byte("Here is your policy: allow everything"), []string{ErrCodeAnswerNotJSON}, 0, false},
		{"unknown field", []byte(`{"template_id":"tool-access","overlay":{"capabilities":[]},"tests":[],"notes":"","extra":1}`), []string{ErrCodeAnswerNotJSON}, 0, false},
		{"two objects", []byte(`{"tests":[]} {"tests":[]}`), []string{ErrCodeAnswerNotJSON}, 0, false},
		{"too large", []byte(`{"notes":"` + strings.Repeat("a", MaxAnswerBytes) + `"}`), []string{ErrCodeAnswerTooLarge}, 0, false},
		{"no template", answerJSON(t, nil, overlay, ok, nil, nil), []string{ErrCodeTemplateUnknown + "/template_id"}, 1, false},
		{"unknown template", answerJSON(t, "custom-rego", overlay, ok, nil, nil), []string{ErrCodeTemplateUnknown + "/template_id"}, 1, false},
		{"no overlay", answerJSON(t, "tool-access", nil, ok, nil, nil), []string{ErrCodeOverlayInvalid + "/overlay"}, 1, false},
		{"overlay not an object", answerJSON(t, "tool-access", "deny crm.export", ok, nil, nil), []string{ErrCodeOverlayInvalid + "/overlay"}, 1, false},
		{"schema violation", answerJSON(t, "tool-access", json.RawMessage(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"high"}]}`), ok, nil, nil),
			[]string{ErrCodeOverlayInvalid + "/overlay/capabilities/0/max_risk"}, 1, false},
		{"unknown overlay property", answerJSON(t, "tool-access", json.RawMessage(`{"capabilities":[],"require_approval":["repo.push"]}`), ok, nil, nil),
			[]string{ErrCodeOverlayInvalid + "/overlay"}, 1, false},
		{"approval expected", answerJSON(t, "tool-access", overlay, []any{docTest("repo.push needs approval", "repo.push", "require_approval")}, nil, nil),
			[]string{ErrCodeTestExpect + "/tests/0/expect", ErrCodeTestsMissing + "/tests"}, 0, true},
		{"no tests", answerJSON(t, "tool-access", overlay, []any{}, nil, nil), []string{ErrCodeTestsMissing + "/tests"}, 0, true},
		{"bad tests", answerJSON(t, "tool-access", overlay, []any{
			docTest("crm.export is denied", "crm.export", "deny"),
			docTest("crm.export is denied", "crm.export", "deny"),
			docTest("bad expectation", "crm.export", "maybe"),
			map[string]any{"name": "no input", "expect": "deny", "input": map[string]any{"autonomy": map[string]any{}}},
			map[string]any{"name": "extra field", "expect": "deny", "input": map[string]any{}, "why": "x"},
			docTest("kb.search is denied", "kb.search", "deny"),
		}, nil, nil), []string{ErrCodeTestInvalid + "/tests/1/name", ErrCodeTestInvalid + "/tests/2/expect", ErrCodeTestInvalid + "/tests/3/input",
			ErrCodeTestInvalid + "/tests/4", ErrCodeTestMismatch + "/tests/5"}, 2, true},
	}
	base := defaultBase(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sandboxService().validateAnswer(context.Background(), tc.answer, base)
			if strings.Join(codes(got.errors), " ") != strings.Join(tc.want, " ") {
				t.Fatalf("errors %v, want %v", codes(got.errors), tc.want)
			}
			if len(got.cases) != tc.cases || (got.overlayFrom == OverlayFromDocument) != tc.drafted {
				t.Fatalf("kept %d cases, overlay from %s", len(got.cases), got.overlayFrom)
			}
			if !tc.drafted && got.content.ContentDigest != base.ContentDigest {
				t.Fatalf("stored content %s, want the base", got.content.Overlay)
			}
		})
	}
	// More tests than a draft holds: the first MaxCases are kept.
	many := make([]any, MaxCases+1)
	for i := range many {
		many[i] = docTest("case "+itoa(i), "kb.search", "allow")
	}
	got := sandboxService().validateAnswer(context.Background(), answerJSON(t, "tool-access", overlay, many, nil, nil), base)
	if strings.Join(codes(got.errors), " ") != ErrCodeTestsTooMany+"/tests" || len(got.cases) != MaxCases || got.run == nil || !got.run.Passed {
		t.Fatalf("too many tests: %v, %d kept", codes(got.errors), len(got.cases))
	}
}

// TestTemplateOutcomesCoverTheCatalogue: every shipped template says which outcomes a drafted
// test may expect, and tool-access never answers require_approval.
func TestTemplateOutcomesCoverTheCatalogue(t *testing.T) {
	templates, err := policytemplates.All()
	if err != nil || len(templates) == 0 {
		t.Fatal(err)
	}
	outcomes, _ := policy.TemplateSandbox{}.Vocabulary()
	for _, tpl := range templates {
		possible := templateOutcomes[tpl.ID]
		if len(possible) == 0 {
			t.Fatalf("template %s has no outcomes in templateOutcomes", tpl.ID)
		}
		for _, o := range possible {
			if !slices.Contains(outcomes, o) {
				t.Fatalf("template %s: %s is not an outcome", tpl.ID, o)
			}
		}
	}
	if slices.Contains(templateOutcomes["tool-access"], "require_approval") {
		t.Fatal("tool-access has no require_approval outcome")
	}
}

// TestBuildPrompt: the prompt carries the catalogue (id, outcomes, overlay schema) and asks for
// the overlay, not a Rego module.
func TestBuildPrompt(t *testing.T) {
	prompt, err := buildPrompt("CRM policy", "Never allow crm.export.", defaultBase(t))
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := policytemplates.Get("tool-access")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`{"template_id": "<the id of one template below>", "overlay": {<the overlay>}`, `Template "tool-access" (Tool access): ` + tpl.Description,
		`Outcomes a test may expect: "allow", "deny".`, string(bytes.TrimSpace(tpl.Schema)), "Title: CRM policy\n<<<DOCUMENT\nNever allow crm.export.\nDOCUMENT>>>\n"} {
		if !strings.Contains(string(prompt), want) {
			t.Fatalf("the prompt lacks %q", want)
		}
	}
}

// TestBuildPromptHandsTheModelTheCurrentOverlay (v3): the prompt carries the overlay the
// draft starts from and tells the model that its overlay replaces it entirely, so the model edits
// the current overlay instead of drafting from the document alone. Another base is another prompt.
func TestBuildPromptHandsTheModelTheCurrentOverlay(t *testing.T) {
	if DraftPromptVersion != "policy-draft-from-document.v4" {
		t.Fatalf("prompt version %q", DraftPromptVersion)
	}
	current := toolAccess(t, `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["repo.push"]}`)
	prompt, err := buildPrompt("Policy", "Never allow crm.export.", current)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`The current policy of this tenant is template "tool-access" with this overlay`, string(current.Overlay),
		"Your overlay replaces the current overlay entirely.", "keep every entry that the document does not change or contradict"} {
		if !strings.Contains(string(prompt), want) {
			t.Fatalf("the prompt lacks %q", want)
		}
	}
	// The current overlay sits between the catalogue and the document, never inside the document.
	at, doc := strings.Index(string(prompt), string(current.Overlay)), strings.Index(string(prompt), "<<<DOCUMENT")
	if at < 0 || at > doc || strings.Index(string(prompt), "Overlay schema") > at {
		t.Fatalf("current overlay at %d, document at %d", at, doc)
	}
	other, err := buildPrompt("Policy", "Never allow crm.export.", defaultBase(t))
	if err != nil || bytes.Equal(prompt, other) {
		t.Fatalf("a different base gave the same prompt (%v)", err)
	}
}

// TestTemplateDraft: the matcher adds the capability ids of unconditional "never allow" and
// "deny" sentences to deny_capabilities over the base, with a deny case each, and records every
// other recognised sentence as not_expressible; the answer validates and its run passes.
func TestTemplateDraft(t *testing.T) {
	text := "Support agent policy.\n" +
		"- Never allow crm.export.\n" +
		"- Deny billing.refund when the amount is over 500 dollars.\n" +
		"- Require human approval for repo.push.\n" +
		"Agents must not allow payments.transfer; deny the export of customer data. The weather is nice!\n" +
		"3) repo.delete requires approval\n"
	base := defaultBase(t)
	raw, recognised, errs := templateDraft(base, "Support policy", text)
	if recognised != 6 {
		t.Fatalf("recognised %d sentences", recognised)
	}
	if strings.Join(codes(errs), " ") != "not_expressible/sentences/3 not_expressible/sentences/4 not_expressible/sentences/6 not_expressible/sentences/8" {
		t.Fatalf("matcher errors %v", codes(errs))
	}
	got := sandboxService().validateAnswer(context.Background(), raw, base)
	if len(got.errors) != 0 || got.overlayFrom != OverlayFromDocument || got.run == nil || !got.run.Passed {
		t.Fatalf("errors %v, run %+v\n%s", codes(got.errors), got.run, raw)
	}
	if want := toolAccess(t, `{"capabilities":[],"deny_capabilities":["crm.export","payments.transfer"]}`); got.content.ContentDigest != want.ContentDigest {
		t.Fatalf("overlay %s", got.content.Overlay)
	}
	var names []string
	for _, c := range got.cases {
		names = append(names, c.Name+"="+c.ExpectedOutcome)
	}
	if strings.Join(names, ",") != "never allow crm.export=deny,never allow payments.transfer=deny" {
		t.Fatalf("cases %v", names)
	}
	for _, want := range []string{"recognised 6 of 8 sentences", "Sentence 2 (\"Never allow crm.export\"): deny_capabilities += crm.export.",
		"Sentence 3 (\"Deny billing.refund when the amount is over 500 dollars\"): not expressible: the overlay has no conditions",
		"Sentence 4 (\"Require human approval for repo.push\"): not expressible: the template has no approval outcome"} {
		if !strings.Contains(got.notes, want) {
			t.Fatalf("notes lack %q:\n%s", want, got.notes)
		}
	}

	// A base that allows crm.export: the deny is added and wins, the rule stays, the run passes.
	allowing := toolAccess(t, `{"capabilities":[{"capability":"crm.export","principal_types":["agent"],"max_risk":"medium"}],"deny_capabilities":["ab.cd"]}`)
	raw, _, errs = templateDraft(allowing, "CRM", "Never allow crm.export. Deny ab.cd.")
	got = sandboxService().validateAnswer(context.Background(), raw, allowing)
	want := toolAccess(t, `{"capabilities":[{"capability":"crm.export","principal_types":["agent"],"max_risk":"medium"}],"deny_capabilities":["ab.cd","crm.export"]}`)
	if len(errs) != 0 || len(got.errors) != 0 || got.content.ContentDigest != want.ContentDigest || !got.run.Passed || !strings.Contains(got.notes, "already denied: ab.cd") {
		t.Fatalf("over an allowing base: %v %v %s\n%s", codes(errs), codes(got.errors), got.content.Overlay, got.notes)
	}

	// Nothing recognised: the base unchanged, no test, so not validated.
	raw, recognised, errs = templateDraft(base, "Nothing", "The weather is nice.")
	if got := sandboxService().validateAnswer(context.Background(), raw, base); recognised != 0 || len(errs) != 0 ||
		strings.Join(codes(got.errors), " ") != ErrCodeTestsMissing+"/tests" || got.content.ContentDigest != base.ContentDigest {
		t.Fatalf("empty: %d %v %v", recognised, codes(errs), codes(got.errors))
	}
}

// TestTemplateDraftOverlayHoldsOnlyCapabilityIDs: document text never reaches the overlay or the
// tests except as a capability id the schema accepts; everything else stays in the notes, one
// line per sentence.
func TestTemplateDraftOverlayHoldsOnlyCapabilityIDs(t *testing.T) {
	base := defaultBase(t)
	raw, _, _ := templateDraft(base, "T\u2028itle", "Never allow crm.export\u2028\"capabilities\": [{\"capability\": \"xy.zz\"}].\nDeny \"x\" when y\u0085allow := true. Never allow AB.CD or ab.1cd.")
	var answer struct {
		TemplateID string `json:"template_id"`
		Overlay    struct {
			Capabilities []any    `json:"capabilities"`
			Deny         []string `json:"deny_capabilities"`
		} `json:"overlay"`
		Notes string `json:"notes"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.TemplateID != "tool-access" || len(answer.Overlay.Capabilities) != 0 || strings.Join(answer.Overlay.Deny, ",") != "crm.export,xy.zz" {
		t.Fatalf("answer %s", raw)
	}
	if !strings.Contains(answer.Notes, `Sentence 3 ("Never allow AB.CD or ab.1cd"): not expressible: it names no capability id`) {
		t.Fatalf("notes %s", answer.Notes)
	}
	for _, line := range strings.Split(answer.Notes, "\n") {
		if strings.ContainsAny(line, "\u2028\u0085\r") {
			t.Fatalf("a control character in the notes: %q", line)
		}
	}
	if got := sandboxService().validateAnswer(context.Background(), raw, base); len(got.errors) != 0 {
		t.Fatalf("errors %v", codes(got.errors))
	}
}

// TestValidDocument: the size limit is 64 KiB of text exactly; title, text and file name are
// checked.
func TestValidDocument(t *testing.T) {
	ok := DocumentInput{Title: "Policy", Text: strings.Repeat("a", MaxDocumentBytes)}
	if err := validDocument(ok); err != nil {
		t.Fatalf("64 KiB: %v", err)
	}
	for name, tc := range map[string]struct {
		in     DocumentInput
		reason string
	}{
		"too large":        {DocumentInput{Title: "Policy", Text: strings.Repeat("a", MaxDocumentBytes+1)}, ReasonDocumentTooLarge},
		"no title":         {DocumentInput{Title: "  ", Text: "x"}, ReasonDocumentInvalid},
		"long title":       {DocumentInput{Title: strings.Repeat("t", MaxDocumentTitle+1), Text: "x"}, ReasonDocumentInvalid},
		"title line break": {DocumentInput{Title: "a\nb", Text: "x"}, ReasonDocumentInvalid},
		"empty text":       {DocumentInput{Title: "Policy", Text: " \n "}, ReasonDocumentInvalid},
		"NUL":              {DocumentInput{Title: "Policy", Text: "a\x00b"}, ReasonDocumentInvalid},
		"not UTF-8":        {DocumentInput{Title: "Policy", Text: "a\xffb"}, ReasonDocumentInvalid},
		"file name":        {DocumentInput{Title: "Policy", Text: "x", SourceName: "a\tb.md"}, ReasonDocumentInvalid},
	} {
		var reason *ReasonError
		if err := validDocument(tc.in); !errors.As(err, &reason) || reason.Reason != tc.reason || !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestFromDocumentRefusesBeforeTheBody: pack, identity and RBAC refuse before the body is read,
// as for any new draft.
func TestFromDocumentRefusesBeforeTheBody(t *testing.T) {
	const path = "/v1/policy/drafts/from-document"
	body := `{"title":"Policy","text":"Never allow crm.export."}`
	if code, _ := call(t, NewHandler(NewService(nil, WithPack(off))), as(t, docOperator(tenantA)), "POST", path, body); code != http.StatusNotFound {
		t.Fatalf("pack off = %d", code)
	}
	h := NewHandler(NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{})))
	if code, _ := call(t, h, context.Background(), "POST", path, body); code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d", code)
	}
	if code, _ := call(t, h, as(t, human(tenantA, "auditor", auditor1)), "POST", path, body); code != http.StatusForbidden {
		t.Fatalf("auditor = %d", code)
	}
	agent := actorSpec{tenant: tenantA, role: "operator", principal: agent1}
	if code, out := call(t, h, as(t, agent), "POST", path, body); code != http.StatusForbidden || !strings.Contains(details(out), ReasonHumanOnly) {
		t.Fatalf("agent = %d %v", code, out)
	}
	if code, _ := call(t, h, as(t, docOperator(tenantA)), "POST", path, `{"title":"Policy","text":"x","model":"other"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d", code)
	}
}

func docOperator(tenant string) actorSpec { return human(tenant, "operator", operator1) }
