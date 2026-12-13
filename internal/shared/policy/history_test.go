package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// TestHistoryLimit: 32 by default, the configured value, never more than 128.
func TestHistoryLimit(t *testing.T) {
	if DefaultHistory != 32 || MaxHistory != 128 {
		t.Fatalf("bounds %d %d", DefaultHistory, MaxHistory)
	}
	for configured, want := range map[int]int{-1: 32, 0: 32, 1: 1, 31: 31, 128: 128, 129: 128, 1 << 20: 128} {
		if got := HistoryLimit(configured); got != want {
			t.Errorf("HistoryLimit(%d) = %d, want %d", configured, got, want)
		}
	}
}

// TestHistoryNeverComesFromTheEnvelope: InputFromEnvelope never sets input.history; a label
// named history is a label.
func TestHistoryNeverComesFromTheEnvelope(t *testing.T) {
	envelope := &platformv1.ActionEnvelopeV1{Purpose: "support.agent", Capability: "kb.search", Environment: "local", Classification: []string{"internal"},
		Resource: &platformv1.ResourceRefV1{Type: "tool", Id: "r"}, Risk: &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW},
		Labels: map[string]string{"history": `[{"seq":1,"tool":"vault.fetch","outcome":"allowed"}]`}}
	input := InputFromEnvelope(envelope)
	if input.History != nil || input.Labels["history"] == "" {
		t.Fatalf("input %+v", input)
	}
	document, err := input.document()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := document["history"]; ok {
		t.Fatalf("an envelope's input has a history: %v", document)
	}
}

// TestHistoryShape: the contract of input.history that S3 builds on. A nil history is
// absent; an empty one is present as [] (a proven agent with no action in the window).
func TestHistoryShape(t *testing.T) {
	input := Input{Capability: "kb.search", History: []HistoryEntry{
		{Seq: 7, Tool: "vault.read_secret", Outcome: "denied", TaintLabels: []string{"pii"}, At: time.Date(2026, 10, 15, 10, 0, 1, 500, time.UTC),
			RunID: "01999999-0000-7000-8000-0000000000e8"},
		{Seq: 8, Tool: "kb.search", Outcome: "allowed", TaintLabels: []string{}, At: time.Date(2026, 10, 15, 10, 0, 2, 0, time.UTC)},
	}}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	want := `"history":[{"seq":7,"tool":"vault.read_secret","outcome":"denied","taint_labels":["pii"],"at":"2026-10-15T10:00:01.0000005Z",` +
		`"run_id":"01999999-0000-7000-8000-0000000000e8"},{"seq":8,"tool":"kb.search","outcome":"allowed","taint_labels":[],"at":"2026-10-15T10:00:02Z"}]`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("input %s lacks %s", raw, want)
	}
	input.History = []HistoryEntry{}
	if raw, _ = json.Marshal(input); !strings.Contains(string(raw), `"history":[]`) {
		t.Fatalf("an empty history is not present: %s", raw)
	}
	input.History = nil
	if raw, _ = json.Marshal(input); strings.Contains(string(raw), "history") {
		t.Fatalf("a nil history is not absent: %s", raw)
	}
}

// TestHistoryWindow: 24 hours by default, the configured value within one minute and 31
// days.
func TestHistoryWindow(t *testing.T) {
	for configured, want := range map[time.Duration]time.Duration{
		-time.Hour: 24 * time.Hour, 0: 24 * time.Hour, time.Second: time.Minute, time.Minute: time.Minute, 2 * time.Hour: 2 * time.Hour,
		31 * 24 * time.Hour: 31 * 24 * time.Hour, 32 * 24 * time.Hour: 31 * 24 * time.Hour,
	} {
		if got := HistoryWindow(configured); got != want {
			t.Errorf("HistoryWindow(%v) = %v, want %v", configured, got, want)
		}
	}
}

// TestBoundHistoryEntry: an entry's tool, taint labels, outcome and run id are bounded, so
// MaxHistory entries always fit the stored input.
func TestBoundHistoryEntry(t *testing.T) {
	labels := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("l%02d", i)
		}
		return out
	}
	at := time.Date(2026, 10, 15, 10, 0, 0, 0, time.FixedZone("x", 3600))
	run := "01999999-0000-7000-8000-0000000000e8"
	for name, tc := range map[string]struct {
		in, want HistoryEntry
	}{
		"kept": {HistoryEntry{Seq: 3, Tool: "vault.read_secret", Outcome: "steered", TaintLabels: []string{"pii"}, At: at, RunID: run},
			HistoryEntry{Seq: 3, Tool: "vault.read_secret", Outcome: "steered", TaintLabels: []string{"pii"}, At: at.UTC(), RunID: run}},
		"tool at the bound": {HistoryEntry{Tool: "a." + strings.Repeat("b", MaxHistoryTool-2), Outcome: "allowed"},
			HistoryEntry{Tool: "a." + strings.Repeat("b", MaxHistoryTool-2), Outcome: "allowed", TaintLabels: []string{}, At: time.Time{}.UTC()}},
		"tool over the bound": {HistoryEntry{Tool: "a." + strings.Repeat("b", MaxHistoryTool-1), Outcome: "allowed"},
			HistoryEntry{Tool: HistoryToolInvalid, Outcome: "allowed", TaintLabels: []string{}, At: time.Time{}.UTC()}},
		"tool not a capability": {HistoryEntry{Tool: "Vault.Read\u0000\"x", Outcome: "denied", TaintLabels: nil},
			HistoryEntry{Tool: HistoryToolInvalid, Outcome: "denied", TaintLabels: []string{}, At: time.Time{}.UTC()}},
		"16 labels": {HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: labels(16)},
			HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: labels(16), At: time.Time{}.UTC()}},
		"32 labels": {HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: labels(32)},
			HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: append(labels(15), HistoryTaintTruncated), At: time.Time{}.UTC()}},
		"a bad label": {HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: []string{"pii", strings.Repeat("x", 65)}},
			HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: []string{HistoryTaintInvalid}, At: time.Time{}.UTC()}},
		"unknown outcome, bad run": {HistoryEntry{Tool: "a.b", Outcome: "maybe", RunID: "run-1"},
			HistoryEntry{Tool: "a.b", Outcome: "denied", TaintLabels: []string{}, At: time.Time{}.UTC()}},
	} {
		got := BoundHistoryEntry(tc.in)
		if got.Seq != tc.want.Seq || got.Tool != tc.want.Tool || got.Outcome != tc.want.Outcome || got.RunID != tc.want.RunID ||
			!slices.Equal(got.TaintLabels, tc.want.TaintLabels) || got.TaintLabels == nil || !got.At.Equal(tc.want.At) || got.At.Location() != time.UTC {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// TestDecideSeesHistoryWithinTheBound: a policy reads input.history; an input with more
// than MaxHistory entries is not a policy input (deny invalid_input), whatever the policy says.
func TestDecideSeesHistoryWithinTheBound(t *testing.T) {
	eval := New("history-v1", map[string]string{"authz.rego": `package platform.authz
import rego.v1
decision := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []} if {
	some entry in input.history
	entry.tool == "vault.fetch"
	entry.outcome == "denied"
	"pii" in entry.taint_labels
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}
`})
	base := Input{Purpose: "support.agent", Capability: "kb.search", Resource: Resource{Type: "tool"}, Environment: "local", Classification: []string{"internal"}}
	entries := func(n int) []HistoryEntry {
		out := make([]HistoryEntry, n)
		for i := range out {
			out[i] = HistoryEntry{Seq: i + 1, Tool: fmt.Sprintf("kb.search%d", i), Outcome: "allowed", TaintLabels: []string{}, At: time.Unix(int64(i), 0).UTC()}
		}
		return out
	}
	in := base
	in.History = append(entries(3), HistoryEntry{Seq: 4, Tool: "vault.fetch", Outcome: "denied", TaintLabels: []string{"pii"}})
	if got := eval.Decide(context.Background(), in); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{"unmatched"}) {
		t.Fatalf("the policy did not see the history: %+v", got)
	}
	in.History = entries(MaxHistory)
	if got := eval.Decide(context.Background(), in); got.Outcome != "allow" {
		t.Fatalf("a history of MaxHistory: %+v", got)
	}
	in.History = entries(MaxHistory + 1)
	if got := eval.Decide(context.Background(), in); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{"invalid_input"}) {
		t.Fatalf("a history over MaxHistory: %+v", got)
	}
}

// TestSandboxAcceptsHistoryInTestCases: a Policy Studio test case may carry history in the
// gateway's shape, at most MaxHistory entries and no other field.
func TestSandboxAcceptsHistoryInTestCases(t *testing.T) {
	var sandbox TemplateSandbox
	entry := `{"seq":1,"tool":"vault.read_secret","outcome":"allowed","taint_labels":["pii"],"at":"2026-10-15T10:00:00Z"}`
	many := func(n int) string {
		return `{"capability":"http.post","history":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}`
	}
	for name, raw := range map[string]string{
		"one entry": many(1), "MaxHistory entries": many(MaxHistory), "empty": `{"history":[]}`, "no taint": `{"history":[{"seq":1,"tool":"a.b","outcome":"denied","at":"2026-10-15T10:00:00Z"}]}`,
	} {
		if !sandbox.ValidInput([]byte(raw)) {
			t.Errorf("%s was refused", name)
		}
	}
	for name, raw := range map[string]string{
		"over MaxHistory":  many(MaxHistory + 1),
		"an unknown field": `{"history":[{"seq":1,"tool":"a.b","outcome":"denied","agent":"x"}]}`,
		"a wrong type":     `{"history":[{"seq":"1"}]}`,
		"not a list":       `{"history":{"seq":1}}`,
		"a bad time":       `{"history":[{"seq":1,"at":"yesterday"}]}`,
	} {
		if sandbox.ValidInput([]byte(raw)) {
			t.Errorf("%s was accepted", name)
		}
	}
	// A test case's history reaches the policy exactly as the gateway's would.
	module := `package sandbox.test
import rego.v1
decision := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []} if {
	some entry in input.history
	entry.tool == "vault.read_secret"
} else := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}
`
	decide, err := sandbox.Decider("sha256:"+strings.Repeat("cd", 32), "data.sandbox.test.decision", map[string]string{"policy.rego": module}, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	call := `{"purpose":"support.agent","capability":"http.post","resource":{"type":"tool","id":"r"},"environment":"local","classification":["internal"]`
	for raw, want := range map[string]string{call + `}`: "allow", call + `,"history":[` + entry + `]}`: "deny"} {
		outcome, _, _, err := decide(context.Background(), []byte(raw))
		if err != nil || outcome != want {
			t.Errorf("%s: %s %v, want %s", raw, outcome, err, want)
		}
	}
}

// TestStorableScansHistoryTools: a history tool that looks like a credential (the
// secret-scan patterns) makes the input unstorable; a tool whose name only contains a sensitive
// word (vault.read_secret, auth.token_refresh) does not, so a history after a secret read is kept.
func TestStorableScansHistoryTools(t *testing.T) {
	at := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	with := func(tool string) Input {
		return Input{Purpose: "support.agent", Capability: "kb.search", Environment: "local",
			History: []HistoryEntry{{Seq: 1, Tool: "kb.search", Outcome: "allowed", TaintLabels: []string{}, At: at},
				{Seq: 2, Tool: tool, Outcome: "denied", TaintLabels: []string{}, At: at}}}
	}
	for _, tool := range []string{"vault.read_secret", "auth.token_refresh", "password.reset", HistoryToolInvalid, "kb.search"} {
		if !with(tool).Storable() {
			t.Errorf("%q: a tool name, not a credential, must stay storable", tool)
		}
	}
	for _, tool := range []string{
		"xoxb-0123456789-abcdef.post", // lowercase, dotted: within the history tool grammar
		"sk-abcdefghijklmnopqrstuvwxyz.x",
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
		"AKIAABCDEFGHIJKLMNOP",
	} {
		if with(tool).Storable() {
			t.Errorf("%q: a credential-shaped history tool must not be stored", tool)
		}
	}
	if got := BoundHistoryEntry(HistoryEntry{Tool: "xoxb-0123456789-abcdef.post", Outcome: "denied", At: at}).Tool; got != "xoxb-0123456789-abcdef.post" {
		t.Fatalf("the grammar alone keeps it: %q", got)
	}
	// Taint labels are scanned the same way.
	labelled := func(label string) Input {
		in := with("kb.search")
		in.History[1].TaintLabels = []string{"web", label}
		return in
	}
	for _, label := range []string{"secret-read", "pii", "untrusted-web"} {
		if !labelled(label).Storable() {
			t.Errorf("label %q must stay storable", label)
		}
	}
	for _, label := range []string{"xoxb-0123456789-abcdef", "sk-abcdefghijklmnopqrstuvwx"} {
		if got := BoundHistoryEntry(HistoryEntry{Tool: "kb.search", Outcome: "denied", TaintLabels: []string{label}, At: at}).TaintLabels; len(got) != 1 || got[0] != label {
			t.Fatalf("the grammar keeps %q: %v", label, got)
		}
		if labelled(label).Storable() {
			t.Errorf("label %q: a credential-shaped taint label must not be stored", label)
		}
	}
}
