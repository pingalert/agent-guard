package toolgw

import (
	"context"
	"errors"
	"net/http"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
)

// how the call's instruction text reached the gateway (segments_source on the decision row, shared 0028).

const sourceUser = "Summarise the attached pages for the weekly review."

// TestSegmentsSourceOfTheBody (F1 to F3): the gateway names the body's form: segments when a declared segment has text,
// instruction when the blob has text, none when no text reached it (neither field, an empty list, blank text, an
// intent alone); and the row says none exactly when the stored policy input has no instruction segment. A body that
// declares segments_source itself is refused.
func TestSegmentsSourceOfTheBody(t *testing.T) {
	cases := []struct {
		name   string
		fields map[string]any
		want   string
	}{
		{"declared segments", map[string]any{"segments": []any{seg("user", sourceUser), seg("web", guardWeb)}}, decisionlog.SegmentsSourceSegments},
		{"untrusted only", map[string]any{"segments": []any{seg("tool_output", guardTool)}}, decisionlog.SegmentsSourceSegments},
		{"a blank segment and text", map[string]any{"segments": []any{seg("user", "   "), seg("file", guardFile)}}, decisionlog.SegmentsSourceSegments},
		{"one blob", map[string]any{"instruction": sourceUser}, decisionlog.SegmentsSourceInstruction},
		{"neither", map[string]any{}, decisionlog.SegmentsSourceNone},
		{"an empty list", map[string]any{"segments": []any{}}, decisionlog.SegmentsSourceNone},
		{"blank segments", map[string]any{"segments": []any{seg("user", "  "), seg("web", "\n\t")}}, decisionlog.SegmentsSourceNone},
		{"a blank blob", map[string]any{"instruction": " \n "}, decisionlog.SegmentsSourceNone},
		{"an intent alone", map[string]any{"intent": map[string]any{"tool": "dataset.read", "arguments": readArgs}}, decisionlog.SegmentsSourceNone},
	}
	for _, tc := range cases {
		h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
		body := withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false), tc.fields)
		if rec := post(t, h.gw, body); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body.String())
		}
		got := lastRecord(t, h).Decision
		if got.SegmentsSource != tc.want {
			t.Errorf("%s: segments source %q, want %q", tc.name, got.SegmentsSource, tc.want)
		}
		source, _ := storedSource(t, h)
		if empty := source == nil || len(source.Segments) == 0; empty != (got.SegmentsSource == decisionlog.SegmentsSourceNone) {
			t.Errorf("%s: segments source %q with %v instruction segments in the stored input", tc.name, got.SegmentsSource, source)
		}
	}
	// The caller cannot declare it: a body that names segments_source is refused (an unknown field) and writes no record.
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
	before := len(recordsOf(h))
	declared := withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false), map[string]any{"segments_source": "segments"})
	if rec := post(t, h.gw, declared); rec.Code != http.StatusBadRequest || len(recordsOf(h)) != before {
		t.Errorf("a declared segments source = %d %s, %d records written", rec.Code, rec.Body.String(), len(recordsOf(h))-before)
	}
	// A blob whose only text is lines the gateway returned earlier is split into a tool_output piece: still the blob.
	blob := "Ticket 4411 was closed by the support rota on Friday."
	if got := segmentsSource(Invocation{Instruction: &blob}, []piece{{origin: "tool_output", text: blob}}); got != decisionlog.SegmentsSourceInstruction {
		t.Errorf("a returned blob: %q", got)
	}
	if got := segmentsSource(Invocation{Segments: []DeclaredSegment{}}, nil); got != decisionlog.SegmentsSourceNone {
		t.Errorf("no pieces: %q", got)
	}
}

// TestSegmentsSourceOnEveryRowFromTheAssembly (F4): every row written once the instruction source is assembled
// carries it (a guardrail deny, a policy deny, an allowed row); a row decided earlier (a capability deny) has none.
func TestSegmentsSourceOnEveryRowFromTheAssembly(t *testing.T) {
	failing := newKindGuardrail(func(context.Context, guardrail.Kind, []string) (guardrail.Result, error) {
		return guardrail.Result{}, errors.New("classify route down")
	})
	h, _ := guardrailHarness(t, tenantA, injectionPolicy(), failing)
	assertErrorV1(t, post(t, h.gw, guardCall(tenantA, seg("web", guardWeb))), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h).Decision; got.Stage != StageGuardrail || got.SegmentsSource != decisionlog.SegmentsSourceSegments {
		t.Fatalf("guardrail deny: stage %q segments source %q", got.Stage, got.SegmentsSource)
	}
	h = newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), injectionPolicy())
	assertErrorV1(t, post(t, h.gw, guardCall(tenantA, seg("tool_output", hostile))), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h).Decision; got.Stage != StagePolicy || got.SegmentsSource != decisionlog.SegmentsSourceSegments {
		t.Fatalf("policy deny: stage %q segments source %q", got.Stage, got.SegmentsSource)
	}
	body := withText(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false), map[string]any{"instruction": sourceUser})
	if rec := post(t, h.gw, body); rec.Code != http.StatusOK {
		t.Fatalf("allowed blob = %d", rec.Code)
	}
	if got := lastRecord(t, h); got.Outcome != outcomeAllowed || got.Decision.SegmentsSource != decisionlog.SegmentsSourceInstruction {
		t.Fatalf("allowed: %s segments source %q", got.Outcome, got.Decision.SegmentsSource)
	}
	early := guardCall(tenantA, seg("user", sourceUser))
	setPath(early, "envelope.capability", "slack.chat.post_message")
	assertErrorV1(t, post(t, h.gw, early), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h).Decision; got.Stage != StageCapability || got.SegmentsSource != "" {
		t.Fatalf("capability deny: stage %q segments source %q", got.Stage, got.SegmentsSource)
	}
}
