package policytemplates

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

func attrs(tool string, ordinal int, state, class string, reads, egress bool) ToolVersionAttributes {
	return ToolVersionAttributes{Tool: tool, Ordinal: ordinal, State: state, OutputClassification: class, ReadsPrivateData: reads, ExternalEgress: egress}
}

// TestTrifectaLevelsAreTaintLevels: the generator's levels are the four levels of internal/shared/taint, lowest
// first, and sensitive starts at confidential.
func TestTrifectaLevelsAreTaintLevels(t *testing.T) {
	if len(trifectaLevels) != 4 {
		t.Fatalf("levels %v", trifectaLevels)
	}
	for i, name := range trifectaLevels {
		c, err := taint.ParseClassification(name)
		if err != nil || c.Rank() != i {
			t.Fatalf("level %q at %d: %v rank %d", name, i, err, c.Rank())
		}
	}
	if trifectaLevels[sensitiveFromLevel] != "confidential" {
		t.Fatalf("sensitive starts at %q", trifectaLevels[sensitiveFromLevel])
	}
}

// TestTrifectaListsFromApprovedAttributes: each approved attribute puts a tool in its own list only.
func TestTrifectaListsFromApprovedAttributes(t *testing.T) {
	for _, tc := range []struct {
		name              string
		in                ToolVersionAttributes
		sensitive, egress bool
	}{
		{"public, no flags", attrs("kb.search", 1, "approved", "public", false, false), false, false},
		{"internal, no flags", attrs("kb.search", 1, "approved", "internal", false, false), false, false},
		{"confidential output", attrs("kb.search", 1, "approved", "confidential", false, false), true, false},
		{"secret output", attrs("kb.search", 1, "approved", "secret", false, false), true, false},
		{"reads private data", attrs("kb.search", 1, "approved", "public", true, false), true, false},
		{"external egress", attrs("kb.search", 1, "approved", "public", false, true), false, true},
		{"secret and egress", attrs("kb.search", 1, "approved", "secret", false, true), true, true},
	} {
		got, err := GenerateTrifectaLists([]ToolVersionAttributes{tc.in})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if has := slices.Contains(got.SensitiveReadTools, "kb.search"); has != tc.sensitive {
			t.Errorf("%s: sensitive %v, want %v", tc.name, has, tc.sensitive)
		}
		if has := slices.Contains(got.EgressTools, "kb.search"); has != tc.egress {
			t.Errorf("%s: egress %v, want %v", tc.name, has, tc.egress)
		}
	}
}

// TestTrifectaUnreadAttributesAreTheWorstCase: a version that is unset, in an unknown state or with an unknown
// classification is in both lists whatever its values say (fail closed).
func TestTrifectaUnreadAttributesAreTheWorstCase(t *testing.T) {
	for name, in := range map[string]ToolVersionAttributes{
		"unset":                attrs("kb.search", 1, "unset", "public", false, false),
		"empty state":          attrs("kb.search", 1, "", "public", false, false),
		"state in upper case":  attrs("kb.search", 1, "APPROVED", "public", false, false),
		"unknown state":        attrs("kb.search", 1, "pending", "public", false, false),
		"unknown level":        attrs("kb.search", 1, "approved", "top-secret", false, false),
		"empty level":          attrs("kb.search", 1, "approved", "", false, false),
		"level in upper case":  attrs("kb.search", 1, "approved", "PUBLIC", false, false),
		"zero value of a read": {Tool: "kb.search", Ordinal: 1},
	} {
		got, err := GenerateTrifectaLists([]ToolVersionAttributes{in})
		if err != nil || !slices.Equal(got.SensitiveReadTools, []string{"kb.search"}) || !slices.Equal(got.EgressTools, []string{"kb.search"}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// TestTrifectaAnyVersionCounts: the caller names the version it runs, so one risky version lists the tool, and an
// unset version lists it in both.
func TestTrifectaAnyVersionCounts(t *testing.T) {
	got, err := GenerateTrifectaLists([]ToolVersionAttributes{
		attrs("http.post", 1, "approved", "public", false, false),
		attrs("http.post", 2, "approved", "public", false, true),
		attrs("kb.search", 1, "approved", "public", false, false),
		attrs("kb.search", 2, "unset", "public", false, false),
		attrs("vault.read_secret", 1, "approved", "secret", true, false),
		attrs("vault.read_secret", 2, "approved", "public", false, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"kb.search", "vault.read_secret"}; !slices.Equal(got.SensitiveReadTools, want) {
		t.Errorf("sensitive %v, want %v", got.SensitiveReadTools, want)
	}
	if want := []string{"http.post", "kb.search"}; !slices.Equal(got.EgressTools, want) {
		t.Errorf("egress %v, want %v", got.EgressTools, want)
	}
}

// TestTrifectaListsAreSortedAndUnique: the order of the input does not matter, and a tool is listed once.
func TestTrifectaListsAreSortedAndUnique(t *testing.T) {
	in := []ToolVersionAttributes{
		attrs("z.tool", 1, "unset", "", false, false), attrs("a.tool", 2, "unset", "", false, false),
		attrs("z.tool", 2, "unset", "", false, false), attrs("m.tool", 1, "unset", "", false, false),
	}
	want := []string{"a.tool", "m.tool", "z.tool"}
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
		shuffled := make([]ToolVersionAttributes, 0, len(in))
		for _, i := range order {
			shuffled = append(shuffled, in[i])
		}
		got, err := GenerateTrifectaLists(shuffled)
		if err != nil || !slices.Equal(got.SensitiveReadTools, want) || !slices.Equal(got.EgressTools, want) {
			t.Fatalf("order %v: %+v, %v", order, got, err)
		}
	}
	empty, err := GenerateTrifectaLists([]ToolVersionAttributes{attrs("kb.search", 1, "approved", "public", false, false)})
	if err != nil || empty.SensitiveReadTools == nil || empty.EgressTools == nil || len(empty.SensitiveReadTools)+len(empty.EgressTools) != 0 {
		t.Fatalf("a tool in neither list: %+v, %v", empty, err)
	}
}

// TestTrifectaRefusesWhatItCannotList: no versions, a bad name or ordinal, and a list past the overlay's 200 items
// are errors, never a shorter list.
func TestTrifectaRefusesWhatItCannotList(t *testing.T) {
	ok := attrs("kb.search", 1, "approved", "public", false, false)
	many := func(n int) []ToolVersionAttributes {
		var out []ToolVersionAttributes
		for i := 0; i < n; i++ {
			out = append(out, attrs(fmt.Sprintf("tool.t%03d", i), 1, "unset", "", false, false))
		}
		return out
	}
	manyEgress := func(n int) []ToolVersionAttributes {
		var out []ToolVersionAttributes
		for i := 0; i < n; i++ {
			out = append(out, attrs(fmt.Sprintf("tool.t%03d", i), 1, "approved", "public", false, true))
		}
		return out
	}
	for name, in := range map[string][]ToolVersionAttributes{
		"nil":               nil,
		"empty":             {},
		"no dot":            {ok, attrs("kbsearch", 1, "approved", "public", false, false)},
		"upper case":        {ok, attrs("Kb.search", 1, "approved", "public", false, false)},
		"empty name":        {ok, attrs("", 1, "approved", "public", false, false)},
		"name too long":     {ok, attrs("a."+strings.Repeat("b", 127), 1, "approved", "public", false, false)},
		"ordinal 0":         {ok, attrs("kb.search", 0, "approved", "public", false, false)},
		"ordinal negative":  {ok, attrs("kb.search", -1, "approved", "public", false, false)},
		"201 unset tools":   many(201),
		"201 egress tools":  manyEgress(201),
		"one bad among 200": append(many(200), attrs("BAD", 1, "approved", "public", false, false)),
	} {
		if got, err := GenerateTrifectaLists(in); !errors.Is(err, ErrTrifecta) || got.SensitiveReadTools != nil || got.EgressTools != nil {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if got, err := GenerateTrifectaLists(many(200)); err != nil || len(got.EgressTools) != 200 {
		t.Fatalf("exactly 200: %d, %v", len(got.EgressTools), err)
	}
	if _, err := GenerateTrifectaLists([]ToolVersionAttributes{attrs("a."+strings.Repeat("b", 126), 1, "approved", "public", false, false)}); err != nil {
		t.Fatalf("a name of exactly 128 characters: %v", err)
	}
}

const trifectaBase = `{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "vault.read_secret", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "http.post", "principal_types": ["agent"], "max_risk": "medium"}
  ],
  "deny_egress_without_history": false,
  "pre_approvals": [{"agent_id": "018f6b2a-7c3e-7a11-8b4d-000000000001", "capability": "kb.search", "max_per_day": 5}]
}`

func toStrings(v any) []string {
	var out []string
	items, _ := v.([]any)
	for _, item := range items {
		out = append(out, item.(string))
	}
	return out
}

// TestApplyTrifectaLists: the lists are added, a hand-listed tool stays, every other property is carried over,
// the result is canonical and valid, and applying twice is applying once.
func TestApplyTrifectaLists(t *testing.T) {
	tpl, err := Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	lists := TrifectaLists{SensitiveReadTools: []string{"vault.read_secret"}, EgressTools: []string{"http.post"}}
	got, err := ApplyTrifectaLists([]byte(trifectaBase), lists)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = tpl.Validate(got); err != nil {
		t.Fatal(err)
	}
	doc := decoded(t, string(got))
	if !slices.Equal(toStrings(doc["sensitive_read_tools"]), []string{"vault.read_secret"}) || !slices.Equal(toStrings(doc["egress_tools"]), []string{"http.post"}) {
		t.Fatalf("lists %v %v", doc["sensitive_read_tools"], doc["egress_tools"])
	}
	if doc["deny_egress_without_history"] != false || len(doc["capabilities"].([]any)) != 3 || len(doc["pre_approvals"].([]any)) != 1 {
		t.Fatalf("other properties not carried over: %s", got)
	}
	again, err := ApplyTrifectaLists(got, lists)
	if err != nil || string(again) != string(got) {
		t.Fatalf("not idempotent: %v\n%s\n%s", err, got, again)
	}
	// A hand-listed tool stays, and a tool in both sources is listed once.
	hand := `{"capabilities":[],"sensitive_read_tools":["db.dump","vault.read_secret"],"egress_tools":["mail.send"]}`
	merged, err := ApplyTrifectaLists([]byte(hand), lists)
	if err != nil {
		t.Fatal(err)
	}
	doc = decoded(t, string(merged))
	if !slices.Equal(toStrings(doc["sensitive_read_tools"]), []string{"db.dump", "vault.read_secret"}) || !slices.Equal(toStrings(doc["egress_tools"]), []string{"http.post", "mail.send"}) {
		t.Fatalf("merged %s", merged)
	}
	// Both properties are always written, so a generated overlay has one shape.
	fresh, err := ApplyTrifectaLists([]byte(`{"capabilities":[]}`), TrifectaLists{SensitiveReadTools: []string{"db.dump"}})
	if err != nil || string(fresh) != `{"capabilities":[],"egress_tools":[],"sensitive_read_tools":["db.dump"]}` {
		t.Fatalf("fresh %s, %v", fresh, err)
	}
}

// TestApplyTrifectaListsRefusesWhatIsNotAnOverlay: an invalid overlay (before or after), trailing data and a list
// that would pass 200 items are ErrOverlay, and the lists are never truncated.
func TestApplyTrifectaListsRefusesWhatIsNotAnOverlay(t *testing.T) {
	var full []string
	for i := 0; i < 200; i++ {
		full = append(full, fmt.Sprintf(`"tool.t%03d"`, i))
	}
	atLimit := `{"capabilities":[],"egress_tools":[` + strings.Join(full, ",") + `]}`
	if _, err := ApplyTrifectaLists([]byte(atLimit), TrifectaLists{}); err != nil {
		t.Fatalf("200 listed and none added: %v", err)
	}
	lists := TrifectaLists{SensitiveReadTools: []string{"vault.read_secret"}}
	for name, tc := range map[string]struct {
		overlay string
		lists   TrifectaLists
	}{
		"not an object":        {`[]`, lists},
		"no capabilities":      {`{}`, lists},
		"duplicate key":        {`{"capabilities":[],"capabilities":[]}`, lists},
		"unknown property":     {`{"capabilities":[],"extra":1}`, lists},
		"list of numbers":      {`{"capabilities":[],"egress_tools":[1]}`, lists},
		"trailing data":        {`{"capabilities":[]} {"capabilities":[]}`, lists},
		"201st egress tool":    {atLimit, TrifectaLists{EgressTools: []string{"tool.extra"}}},
		"bad generated name":   {`{"capabilities":[]}`, TrifectaLists{EgressTools: []string{"Bad Name"}}},
		"empty generated name": {`{"capabilities":[]}`, TrifectaLists{SensitiveReadTools: []string{""}}},
	} {
		if got, err := ApplyTrifectaLists([]byte(tc.overlay), tc.lists); !errors.Is(err, ErrOverlay) || got != nil {
			t.Errorf("%s: %s, %v", name, got, err)
		}
	}
}

func unsetAll() []ToolVersionAttributes {
	return []ToolVersionAttributes{
		attrs("kb.search", 1, "unset", "secret", true, true),
		attrs("vault.read_secret", 1, "unset", "secret", true, true),
		attrs("http.post", 1, "unset", "secret", true, true),
	}
}

// TestGeneratedListsDecideThroughTheSandbox: an overlay with generated lists, evaluated by the template's own
// policy, denies an egress after a sensitive read and only then; with every attribute unset the first call is
// allowed and the next egress is denied.
func TestGeneratedListsDecideThroughTheSandbox(t *testing.T) {
	tpl, err := Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	decide := func(versions []ToolVersionAttributes, capability string, history []policy.HistoryEntry) policy.Decision {
		t.Helper()
		lists, err := GenerateTrifectaLists(versions)
		if err != nil {
			t.Fatal(err)
		}
		overlay, err := ApplyTrifectaLists([]byte(`{"capabilities":[`+
			`{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"},`+
			`{"capability":"vault.read_secret","principal_types":["agent"],"max_risk":"medium"},`+
			`{"capability":"http.post","principal_types":["agent"],"max_risk":"medium"}]}`), lists)
		if err != nil {
			t.Fatal(err)
		}
		eval, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: tpl.Modules(), Data: map[string]any{DataKey: decoded(t, string(overlay))}})
		if err != nil {
			t.Fatal(err)
		}
		return eval.Decide(context.Background(), policy.Input{Principal: policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: agentType},
			Purpose: "support.agent", Capability: capability, Resource: policy.Resource{Type: "tool", ID: "r"}, Environment: "local",
			Classification: []string{"internal"}, Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW"}, History: history})
	}
	entry := func(tool string) policy.HistoryEntry {
		return policy.HistoryEntry{Seq: 1, Tool: tool, Outcome: "allowed", TaintLabels: []string{}, At: at}
	}
	approved := []ToolVersionAttributes{
		attrs("kb.search", 1, "approved", "internal", false, false),
		attrs("vault.read_secret", 1, "approved", "secret", true, false),
		attrs("http.post", 1, "approved", "public", false, true),
	}
	for _, tc := range []struct {
		name       string
		versions   []ToolVersionAttributes
		capability string
		history    []policy.HistoryEntry
		outcome    string
		reason     string
	}{
		{"egress after the secret read", approved, "http.post", []policy.HistoryEntry{entry("vault.read_secret")}, "deny", "egress_after_sensitive_read"},
		{"egress after an ordinary read", approved, "http.post", []policy.HistoryEntry{entry("kb.search")}, "allow", "capability_allowed"},
		{"an ordinary read after the secret read", approved, "kb.search", []policy.HistoryEntry{entry("vault.read_secret")}, "allow", "capability_allowed"},
		{"egress with an empty history", approved, "http.post", []policy.HistoryEntry{}, "allow", "capability_allowed"},
		{"unset: the first call", unsetAll(), "kb.search", []policy.HistoryEntry{}, "allow", "capability_allowed"},
		{"unset: any call after any call", unsetAll(), "kb.search", []policy.HistoryEntry{entry("http.post")}, "deny", "egress_after_sensitive_read"},
	} {
		got := decide(tc.versions, tc.capability, tc.history)
		if got.Outcome != tc.outcome || !slices.Equal(got.Reasons, []string{tc.reason}) {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.outcome, tc.reason)
		}
	}
}
