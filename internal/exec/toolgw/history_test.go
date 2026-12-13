package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	historyAgent = "01999999-0000-7000-8000-0000000000a8"
	historyRun   = "01999999-0000-7000-8000-0000000000e8"
)

// fakeHistory answers a fixed history and records every read with the tenant bound to ctx and
// the window's start.
type fakeHistory struct {
	mu      sync.Mutex
	entries []policy.HistoryEntry
	err     error
	reads   []string // tenant/agent/limit
	since   []time.Time
}

func (f *fakeHistory) AgentHistory(ctx context.Context, agentID string, since time.Time, limit int) ([]policy.HistoryEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	scope, _ := tenancy.FromContext(ctx)
	f.reads = append(f.reads, scope.TenantID+"/"+agentID+"/"+itoaTest(limit))
	f.since = append(f.since, since)
	return slices.Clone(f.entries), f.err
}

func (f *fakeHistory) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reads)
}

func itoaTest(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func historyEntries(n int) []policy.HistoryEntry {
	at := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	out := make([]policy.HistoryEntry, n)
	for i := range out {
		out[i] = policy.HistoryEntry{Seq: i + 1, Tool: "dataset.read", Outcome: "allowed", TaintLabels: []string{}, At: at.Add(time.Duration(i) * time.Second), RunID: historyRun}
	}
	return out
}

// renumbered is entries as the policy sees them: seq is the position in the window.
func renumbered(entries []policy.HistoryEntry) []policy.HistoryEntry {
	out := slices.Clone(entries)
	for i := range out {
		out[i].Seq = i + 1
	}
	return out
}

// expectingPolicy allows a call only when input.history is exactly want (absent when want is
// nil, [] when it is empty) and, when label is set, input.labels.history is that label:
// anything else is unmatched.
func expectingPolicy(t *testing.T, want []policy.HistoryEntry, label string) *policy.Evaluator {
	t.Helper()
	expected := "null"
	if want != nil {
		raw, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		expected = string(raw)
	}
	labelRule := ""
	if label != "" {
		labelRule = "\n\tinput.labels.history == " + itoaString(label)
	}
	return policy.New("history-expect-v1", map[string]string{"authz.rego": `package platform.authz
import rego.v1
expected := ` + expected + `
decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	object.get(input, "history", null) == expected` + labelRule + `
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`})
}

func itoaString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func historyHarness(t *testing.T, trusted *policy.TrustedContext, eval *policy.Evaluator, source HistorySource, limit int) *harness {
	t.Helper()
	h := newHarness(t, trusted, eval)
	h.gw.history, h.gw.historyLimit, h.gw.historyWindow = source, policy.HistoryLimit(limit), policy.HistoryWindow(0)
	return h
}

// agentRunCall is a dry-run dataset.read of historyAgent in historyRun, with extra labels.
func agentRunCall(labels map[string]any) map[string]any {
	env := agentEnvelope(historyAgent, "")
	env["labels"] = map[string]any{AgentRunLabel: historyRun}
	for k, v := range labels {
		env["labels"].(map[string]any)[k] = v
	}
	return invocation(env, 1, readArgs, true)
}

// TestHistoryIsReadForTheAgentServerSide: an agent's call is decided with input.history
// exactly as the gateway's source answered it for the authenticated agent, the bound tenant, the
// default limit of 32 and the default window of 24 hours. A label named history stays a label.
func TestHistoryIsReadForTheAgentServerSide(t *testing.T) {
	entries := historyEntries(2)
	entries[1].Outcome, entries[1].TaintLabels = "denied", []string{"pii"}
	source := &fakeHistory{entries: entries}
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, entries, "forged"), source, 0)
	before := time.Now()
	rec := post(t, h.gw, agentRunCall(map[string]any{"history": "forged"}))
	if rec.Code != 200 {
		t.Fatalf("status %d %s: the policy did not see the server's history", rec.Code, rec.Body.String())
	}
	if got := source.calls(); !slices.Equal(got, []string{tenantA + "/" + historyAgent + "/32"}) {
		t.Fatalf("reads %v", got)
	}
	if since := source.since[0]; since.Before(before.Add(-24*time.Hour-time.Second)) || since.After(time.Now().Add(-24*time.Hour)) {
		t.Fatalf("window start %v, want 24h before the call", since)
	}
}

// TestHistoryIgnoresTheRunLabel: the history is the authenticated agent's, whatever
// run label the call carries: without one, with another run or with a malformed one, the same
// read is made and the policy sees the same history.
func TestHistoryIgnoresTheRunLabel(t *testing.T) {
	entries := historyEntries(2)
	entries[0].Tool = "vault.read_secret"
	noRun := agentRunCall(nil)
	noRun["envelope"].(map[string]any)["labels"] = map[string]any{"team": "support"}
	for name, body := range map[string]map[string]any{
		"the run":       agentRunCall(nil),
		"no run label":  noRun,
		"another run":   agentRunCall(map[string]any{AgentRunLabel: "01999999-0000-7000-8000-0000000000e9"}),
		"malformed run": agentRunCall(map[string]any{AgentRunLabel: "run-1"}),
	} {
		t.Run(name, func(t *testing.T) {
			source := &fakeHistory{entries: entries}
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, entries, ""), source, 0)
			if rec := post(t, h.gw, body); rec.Code != 200 {
				t.Fatalf("status %d %s", rec.Code, rec.Body.String())
			}
			if got := source.calls(); !slices.Equal(got, []string{tenantA + "/" + historyAgent + "/32"}) {
				t.Fatalf("reads %v", got)
			}
		})
	}
}

// TestHistoryCannotComeFromTheRequest: a body or an envelope carrying a history is refused
// before anything is read, decided or recorded.
func TestHistoryCannotComeFromTheRequest(t *testing.T) {
	forged := []any{map[string]any{"seq": 1, "tool": "dataset.read", "outcome": "allowed", "taint_labels": []any{}, "at": "2026-10-15T10:00:00Z"}}
	inBody := agentRunCall(nil)
	inBody["history"] = forged
	inEnvelope := agentRunCall(nil)
	inEnvelope["envelope"].(map[string]any)["history"] = forged
	for name, body := range map[string]map[string]any{"body": inBody, "envelope": inEnvelope} {
		t.Run(name, func(t *testing.T) {
			source := &fakeHistory{}
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, nil, ""), source, 0)
			assertErrorV1(t, post(t, h.gw, body), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
			if len(source.calls()) != 0 || len(h.recorder.records) != 0 || h.sideEffects() != 0 {
				t.Fatalf("reads %v, records %d", source.calls(), len(h.recorder.records))
			}
		})
	}
}

// TestHistoryOnlyForAProvenAgent: a user or service caller has no history (input.history
// absent) and nothing is read; neither has an agent without a history source. A proven agent
// with no action in the window has an empty history ([]), not none.
func TestHistoryOnlyForAProvenAgent(t *testing.T) {
	user := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)
	user["envelope"].(map[string]any)["labels"] = map[string]any{AgentRunLabel: historyRun}
	source := &fakeHistory{entries: historyEntries(3)}
	h := historyHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), expectingPolicy(t, nil, ""), source, 0)
	if rec := post(t, h.gw, user); rec.Code != 200 {
		t.Fatalf("user: status %d %s", rec.Code, rec.Body.String())
	}
	if len(source.calls()) != 0 {
		t.Fatalf("user: reads %v", source.calls())
	}
	// An agent without an earlier decision in the window has an empty history.
	h = historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, []policy.HistoryEntry{}, ""), &fakeHistory{}, 0)
	if rec := post(t, h.gw, agentRunCall(nil)); rec.Code != 200 {
		t.Fatalf("empty window: status %d %s", rec.Code, rec.Body.String())
	}
	// Without a source there is no history.
	h = historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, nil, ""), nil, 0)
	if rec := post(t, h.gw, agentRunCall(nil)); rec.Code != 200 {
		t.Fatalf("no source: status %d", rec.Code)
	}
}

// TestHistoryIsBounded: the limit asked for is 32 by default, the configured value, and
// never more than 128; a source that answers more is cut to the newest entries of the limit,
// numbered by their position in the window. The window is 24 hours by default, the configured
// value within one minute and 31 days.
func TestHistoryIsBounded(t *testing.T) {
	if policy.MaxHistory != 128 || policy.DefaultHistory != 32 {
		t.Fatalf("bounds %d %d", policy.DefaultHistory, policy.MaxHistory)
	}
	for _, tc := range []struct{ configured, asked int }{{0, 32}, {-4, 32}, {1, 1}, {5, 5}, {128, 128}, {129, 128}, {100000, 128}} {
		entries := historyEntries(tc.asked + 3)
		source := &fakeHistory{entries: entries}
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, renumbered(entries[3:]), ""), source, tc.configured)
		if rec := post(t, h.gw, agentRunCall(nil)); rec.Code != 200 {
			t.Fatalf("configured %d: status %d: the policy did not see the newest %d entries", tc.configured, rec.Code, tc.asked)
		}
		if got := source.calls(); len(got) != 1 || got[0] != tenantA+"/"+historyAgent+"/"+itoaTest(tc.asked) {
			t.Fatalf("configured %d: reads %v", tc.configured, got)
		}
	}
	for configured, want := range map[time.Duration]time.Duration{0: 24 * time.Hour, 2 * time.Hour: 2 * time.Hour, time.Second: time.Minute, 90 * 24 * time.Hour: 31 * 24 * time.Hour} {
		source := &fakeHistory{}
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, []policy.HistoryEntry{}, ""), source, 0)
		h.gw.historyWindow = policy.HistoryWindow(configured)
		before := time.Now()
		if rec := post(t, h.gw, agentRunCall(nil)); rec.Code != 200 {
			t.Fatalf("window %v: status %d", configured, rec.Code)
		}
		if since := source.since[0]; since.Before(before.Add(-want)) || since.After(time.Now().Add(-want)) {
			t.Fatalf("window %v: start %v, want %v before the call", configured, since, want)
		}
	}
	// The gateway's New applies the same bounds to Options.HistoryLimit and HistoryWindow.
	gw, err := New(Options{Authenticator: fakeAuth{}, Capabilities: &fakeCaps{}, Policy: platformPolicy(t), Recorder: &fakeRecorder{}, HistoryLimit: 1000,
		HistoryWindow: 365 * 24 * time.Hour})
	if err != nil || gw.historyLimit != policy.MaxHistory || gw.historyWindow != policy.MaxHistoryWindow {
		t.Fatalf("New: limit %d window %v %v", gw.historyLimit, gw.historyWindow, err)
	}
	if gw, err = New(Options{Authenticator: fakeAuth{}, Capabilities: &fakeCaps{}, Policy: platformPolicy(t), Recorder: &fakeRecorder{}}); err != nil ||
		gw.historyWindow != policy.DefaultHistoryWindow {
		t.Fatalf("New: default window %v %v", gw.historyWindow, err)
	}
}

// worstEntries is a full window of entries at the per-entry bound: a 128-byte
// capability, 32 taint labels of 32 characters (cut to 16), the longest outcome and a run id.
func worstEntries() []policy.HistoryEntry {
	labels := make([]string, decisionlogMaxTaint)
	for i := range labels {
		labels[i] = "t" + strings.Repeat("a", 29) + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	entries := make([]policy.HistoryEntry, policy.MaxHistory)
	at := time.Date(2026, 10, 15, 10, 0, 0, 123456789, time.UTC)
	for i := range entries {
		entries[i] = policy.HistoryEntry{Seq: i + 1, Tool: "a." + strings.Repeat("b", policy.MaxHistoryTool-2), Outcome: "flagged",
			TaintLabels: slices.Clone(labels), At: at.Add(time.Duration(i) * time.Second), RunID: historyRun}
	}
	return entries
}

const decisionlogMaxTaint = 32

// TestHistoryEntriesAreBoundedAndAlwaysStored: the gateway bounds every entry before
// the policy sees it, and a full window of entries at the bound is decided with its input stored
// (never dropped): the call's decision row carries the input and the policy outcome.
func TestHistoryEntriesAreBoundedAndAlwaysStored(t *testing.T) {
	raw := worstEntries()
	raw[0].Tool = "Not A Capability \u0000" + strings.Repeat("x", 300)
	raw[1].TaintLabels = []string{"pii", "NOT A LABEL"}
	want := make([]policy.HistoryEntry, len(raw))
	for i, e := range raw {
		want[i] = policy.BoundHistoryEntry(e)
	}
	if want[0].Tool != policy.HistoryToolInvalid || !slices.Equal(want[1].TaintLabels, []string{policy.HistoryTaintInvalid}) ||
		len(want[2].TaintLabels) != policy.MaxHistoryTaintLabels || want[2].TaintLabels[policy.MaxHistoryTaintLabels-1] != policy.HistoryTaintTruncated {
		t.Fatalf("bounded entries %+v %+v %+v", want[0], want[1], want[2])
	}
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), expectingPolicy(t, want, ""), &fakeHistory{entries: raw}, policy.MaxHistory)
	if rec := post(t, h.gw, agentRunCall(nil)); rec.Code != 200 {
		t.Fatalf("status %d %s %v: the policy did not see the bounded entries", rec.Code, rec.Body.String(), h.recorder.outcomes())
	}
	row := lastRecord(t, h)
	if row.Decision.PolicyOutcome != "allow" || len(row.Decision.Input) == 0 {
		t.Fatalf("a full window was not stored: outcome %q, input %d bytes", row.Decision.PolicyOutcome, len(row.Decision.Input))
	}
	canonical, ok := decisionlog.CanonicalInput(row.Decision.Input)
	if !ok {
		t.Fatalf("stored input of %d bytes is over decisionlog.MaxInputBytes", len(row.Decision.Input))
	}
	// The headroom the bound leaves for the rest of the input is at least the old 16 KiB.
	if headroom := decisionlog.MaxInputBytes - len(canonical); headroom < 16<<10 {
		t.Fatalf("a full window leaves %d bytes for the rest of the input", headroom)
	}
}

// TestOverCapInputIsDeniedInputTooLarge: an input the decision log cannot store whole
// is denied input_too_large before the policy is asked (an allowing policy notwithstanding), and
// the row records that reason with no input and no policy outcome, never an allow without its
// input.
func TestOverCapInputIsDeniedInputTooLarge(t *testing.T) {
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{entries: worstEntries()}, policy.MaxHistory)
	body := agentRunCall(nil)
	body["envelope"].(map[string]any)["purpose"] = "support." + strings.Repeat("triage", 5000)
	assertErrorV1(t, post(t, h.gw, body), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := h.recorder.outcomes(); !slices.Equal(got, []string{"denied:policy_input_too_large"}) {
		t.Fatalf("rows %v", got)
	}
	if row := lastRecord(t, h); row.Decision.Input != nil || row.Decision.PolicyOutcome != "" || row.Decision.Stage != StagePolicy || h.sideEffects() != 0 {
		t.Fatalf("row %+v", row.Decision)
	}
}

// TestHistoryUnavailable503: a history that cannot be read is a 503 with no decision row:
// the policy is never asked without it.
func TestHistoryUnavailable503(t *testing.T) {
	source := &fakeHistory{err: errors.New("db down")}
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), source, 0)
	assertErrorV1(t, post(t, h.gw, agentRunCall(nil)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if len(h.recorder.records) != 0 || h.sideEffects() != 0 {
		t.Fatalf("records %d, side effects %d", len(h.recorder.records), h.sideEffects())
	}
}

// TestDecisionRowsRecordTheEnvelopeTaint: the decision rows of a call carry the envelope's
// taint labels, the history of later calls; taint that does not parse is recorded as
// taint-invalid, and a call without taint records an empty set.
func TestDecisionRowsRecordTheEnvelopeTaint(t *testing.T) {
	for _, tc := range []struct {
		name  string
		taint any
		want  []string
	}{
		{"labels", "pii,retrieved", []string{"pii", "retrieved"}},
		{"none", nil, []string{}},
		{"not canonical", "retrieved,pii", []string{taintInvalid}},
		{"malformed", "PII,,x", []string{taintInvalid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("deny", "unmatched"), &fakeHistory{}, 0)
			labels := map[string]any{}
			if tc.taint != nil {
				labels["taint"] = tc.taint
			}
			assertErrorV1(t, post(t, h.gw, agentRunCall(labels)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			if got := lastRecord(t, h).TaintLabels; !slices.Equal(got, tc.want) || got == nil {
				t.Fatalf("taint %#v, want %v", got, tc.want)
			}
		})
	}
}

// TestHistoryTemplateThroughTheGateway: the tool-history template, evaluated as the
// gateway's first gate, denies an egress after a sensitive read in the agent's history (in any
// run), denies an agent's egress the gateway has no history for (no source:, fail
// closed) and allows it otherwise.
func TestHistoryTemplateThroughTheGateway(t *testing.T) {
	tpl, err := policytemplates.Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	overlay := `{"capabilities":[{"capability":"dataset.read","principal_types":["agent"],"max_risk":"medium"},
		{"capability":"dataset.write","principal_types":["agent"],"max_risk":"medium"}],
		"sensitive_read_tools":["vault.read_secret"],"egress_tools":["dataset.write"]}`
	canonical, _, err := tpl.Validate([]byte(overlay))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = json.Unmarshal(canonical, &document); err != nil {
		t.Fatal(err)
	}
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: tpl.Modules(), Data: map[string]any{policytemplates.DataKey: document}})
	if err != nil {
		t.Fatal(err)
	}
	write := func() map[string]any {
		body := agentRunCall(nil)
		body["envelope"].(map[string]any)["capability"] = "dataset.write"
		body["arguments"] = map[string]any{"dataset": "support-tickets", "rows": []any{}}
		return body
	}
	read := historyEntries(1)
	sensitive := historyEntries(2)
	sensitive[1].Tool, sensitive[1].Outcome = "vault.read_secret", "denied"
	otherRun := historyEntries(1)
	otherRun[0].Tool, otherRun[0].RunID = "vault.read_secret", "01999999-0000-7000-8000-0000000000e9"
	for _, tc := range []struct {
		name    string
		source  HistorySource
		history []policy.HistoryEntry
		status  int
		row     string
	}{
		{"an empty history", &fakeHistory{}, nil, 200, "allowed:policy_allow"},
		{"a read only", &fakeHistory{}, read, 200, "allowed:policy_allow"},
		{"after a sensitive read", &fakeHistory{}, sensitive, 403, "denied:policy_egress_after_sensitive_read"},
		{"after a sensitive read in another run", &fakeHistory{}, otherRun, 403, "denied:policy_egress_after_sensitive_read"},
		{"no history source", nil, nil, 403, "denied:policy_egress_without_history"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if f, ok := tc.source.(*fakeHistory); ok {
				f.entries = tc.history
			}
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), eval, tc.source, 0)
			if rec := post(t, h.gw, write()); rec.Code != tc.status {
				t.Fatalf("status %d %s", rec.Code, rec.Body.String())
			}
			if got := h.recorder.outcomes(); !slices.Equal(got, []string{tc.row}) {
				t.Fatalf("rows %v, want %s", got, tc.row)
			}
		})
	}
}
