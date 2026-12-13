package policytemplates

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

var canonicalLibrary = filepath.Join(repoRoot, "policies", "lib")

// historyOverlay allows a read, a sensitive read and an egress, and denies the egress after the
// sensitive read.
const historyOverlay = `{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "vault.read_secret", "principal_types": ["agent"], "max_risk": "medium"},
    {"capability": "http.post", "principal_types": ["agent"], "max_risk": "medium"}
  ],
  "sensitive_read_tools": ["vault.read_secret"],
  "egress_tools": ["http.post"]
}`

// TestEmbeddedLibraryEqualsTheCanonicalFiles: lib/<name>.rego is byte-identical to
// policies/lib/<name>.rego, in both directions; the library's tests (_test.rego) stay in
// policies/ only.
func TestEmbeddedLibraryEqualsTheCanonicalFiles(t *testing.T) {
	entries, err := os.ReadDir(canonicalLibrary)
	if err != nil {
		t.Fatal(err)
	}
	var modules []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".rego") {
			t.Fatalf("policies/lib/%s is not a Rego module", name)
		}
		if strings.HasSuffix(name, "_test.rego") {
			continue
		}
		modules = append(modules, name)
		source, err := os.ReadFile(filepath.Join(canonicalLibrary, name))
		if err != nil {
			t.Fatal(err)
		}
		copyPath := filepath.Join(libraryDir, name)
		if *updateEmbedded {
			if err = os.MkdirAll(libraryDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(copyPath, source, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		embeddedCopy, err := os.ReadFile(copyPath)
		if err != nil || !bytes.Equal(embeddedCopy, source) {
			t.Fatalf("%s differs from policies/lib/%s (run with -update-embedded): %v", copyPath, name, err)
		}
	}
	copies, err := os.ReadDir(libraryDir)
	if err != nil {
		t.Fatal(err)
	}
	var copied []string
	for _, entry := range copies {
		copied = append(copied, entry.Name())
	}
	if len(modules) == 0 || !slices.Equal(copied, modules) {
		t.Fatalf("embedded library %v, canonical library %v", copied, modules)
	}
}

// TestToolHistoryTemplate: the history template is tool-access plus the history rule over
// the shared library; its digest covers the library module, the other templates keep the digest
// of policy.rego alone, and through the evaluator the gateway uses an egress is denied after a
// sensitive read in the run's history and only then.
func TestToolHistoryTemplate(t *testing.T) {
	tpl, err := Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Entrypoint != "data.templates.tool_history.decision" || tpl.Version != 1 || string(tpl.DefaultOverlay) != `{"capabilities":[]}` {
		t.Fatalf("template %+v", tpl)
	}
	library, err := os.ReadFile(filepath.Join(canonicalLibrary, "history.rego"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tpl.Libraries, map[string]string{"lib/history.rego": string(library)}) {
		t.Fatalf("libraries %v", slices.Collect(func(yield func(string) bool) {
			for k := range tpl.Libraries {
				yield(k)
			}
		}))
	}
	// The digest is over policy.rego, NUL, the module name, NUL and the library source.
	digested := append(append(append(append([]byte(tpl.Source), 0), "lib/history.rego"...), 0), library...)
	if tpl.Digest != policyversion.SourceDigest(digested) || tpl.Digest == policyversion.SourceDigest([]byte(tpl.Source)) {
		t.Fatalf("digest %s does not cover the library", tpl.Digest)
	}
	for _, id := range []string{"tool-access", "tool-steer"} {
		other, err := Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(other.Libraries) != 0 || other.Digest != policyversion.SourceDigest([]byte(other.Source)) {
			t.Fatalf("%s digest changed: %s", id, other.Digest)
		}
		if !reflect.DeepEqual(other.Modules(), map[string]string{ModuleName: other.Source}) {
			t.Fatalf("%s modules changed", id)
		}
	}
	modules := tpl.Modules()
	if len(modules) != 2 || modules[ModuleName] != tpl.Source || modules["lib/history.rego"] != string(library) {
		t.Fatalf("modules %v", modules)
	}
	if tests := tpl.TestModules(); len(tests) != 3 || tests[TestModuleName] != tpl.Tests || len(tpl.Modules()) != 2 {
		t.Fatal("test modules")
	}
	// Every rule of tool-access is in tool-history verbatim.
	access := toolAccess(t)
	for _, rule := range []string{"capability_denied if {", "agent_capability_denied if {", "capability_allowed if {", "environment_allowed(rule) if {"} {
		at := strings.Index(access.Source, rule)
		if at < 0 || !strings.Contains(tpl.Source, access.Source[at:at+strings.Index(access.Source[at:], "\n}\n")]) {
			t.Fatalf("tool-history does not carry tool-access's %q verbatim", rule)
		}
	}

	canonical, violations, err := tpl.Validate([]byte(historyOverlay))
	if err != nil {
		t.Fatalf("overlay invalid: %v %v", violations, err)
	}
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: tpl.Modules(), Data: map[string]any{DataKey: decoded(t, string(canonical))}})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 15, 10, 0, 0, 0, time.UTC)
	input := func(capability string, history ...policy.HistoryEntry) policy.Input {
		return policy.Input{Principal: policy.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", Type: agentType}, Purpose: "support.agent",
			Capability: capability, Resource: policy.Resource{Type: "tool", ID: "r"}, Environment: "local", Classification: []string{"internal"},
			Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW"}, History: history}
	}
	entry := func(seq int, tool, outcome string) policy.HistoryEntry {
		return policy.HistoryEntry{Seq: seq, Tool: tool, Outcome: outcome, TaintLabels: []string{}, At: at.Add(time.Duration(seq) * time.Second)}
	}
	for _, tc := range []struct {
		name    string
		in      policy.Input
		outcome string
		reason  string
	}{
		{"agent egress without a history (fail closed)", input("http.post"), "deny", "egress_without_history"},
		{"egress with an empty history", input("http.post", []policy.HistoryEntry{}...), "allow", "capability_allowed"},
		{"egress before a sensitive read", input("http.post", entry(1, "kb.search", "allowed")), "allow", "capability_allowed"},
		{"a read without a history", input("kb.search"), "allow", "capability_allowed"},
		{"egress after a sensitive read", input("http.post", entry(1, "kb.search", "allowed"), entry(2, "vault.read_secret", "allowed")), "deny", "egress_after_sensitive_read"},
		{"egress after a denied sensitive read", input("http.post", entry(5, "vault.read_secret", "denied")), "deny", "egress_after_sensitive_read"},
		{"a read after a sensitive read", input("kb.search", entry(2, "vault.read_secret", "allowed")), "allow", "capability_allowed"},
	} {
		got := eval.Decide(context.Background(), tc.in)
		if got.Outcome != tc.outcome || !slices.Equal(got.Reasons, []string{tc.reason}) {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.outcome, tc.reason)
		}
	}
	// The bound: a history longer than policy.MaxHistory is not a policy input.
	long := make([]policy.HistoryEntry, policy.MaxHistory+1)
	for i := range long {
		long[i] = entry(i+1, "kb.search", "allowed")
	}
	if got := eval.Decide(context.Background(), input("http.post", long...)); got.Outcome != "deny" || !slices.Equal(got.Reasons, []string{"invalid_input"}) {
		t.Fatalf("over-long history: %+v", got)
	}
	if got := eval.Decide(context.Background(), input("http.post", long[1:]...)); got.Outcome != "allow" {
		t.Fatalf("a history of exactly MaxHistory: %+v", got)
	}

	// The template's own Rego tests pass in the sandbox over the default and the history overlay.
	for name, overlay := range map[string]string{"default": string(tpl.DefaultOverlay), "history": historyOverlay} {
		canonical, _, err := tpl.Validate([]byte(overlay))
		if err != nil {
			t.Fatal(err)
		}
		results, err := policy.RunSandboxedRegoTests(context.Background(), tpl.TestModules(), map[string]any{DataKey: decoded(t, string(canonical))}, policy.MaxSandboxTimeout)
		if err != nil || len(results) < 10 {
			t.Fatalf("%s: %d results, %v", name, len(results), err)
		}
		for _, r := range results {
			if r.Outcome != policy.TestPass {
				t.Errorf("%s: %s: %s", name, r.Name, r.Outcome)
			}
		}
	}
	// Without its library the template does not compile: the library is part of what decides.
	if _, err := policy.NewSandboxed(policy.SandboxConfig{Query: tpl.Entrypoint, Modules: map[string]string{ModuleName: tpl.Source}}); !errors.Is(err, policy.ErrSandboxCompile) {
		t.Fatalf("compiled without its library: %v", err)
	}
}

// TestTemplateLibrariesFailClosed: a manifest that names a library that is not shipped, a name
// outside the grammar, or the same library twice is a catalogue fault.
func TestTemplateLibrariesFailClosed(t *testing.T) {
	tpl, err := Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	base := fstest.MapFS{
		"files/tool-history/policy.rego":         {Data: []byte(tpl.Source)},
		"files/tool-history/policy_test.rego":    {Data: []byte(tpl.Tests)},
		"files/tool-history/overlay.schema.json": {Data: tpl.Schema},
		"lib/history.rego":                       {Data: []byte(tpl.Libraries["lib/history.rego"])},
	}
	manifest := func(libraries string) []byte {
		return []byte(`{"id":"tool-history","title":"t","description":"d","version":1,"entrypoint":"data.templates.tool_history.decision","libraries":` + libraries + `}`)
	}
	base["files/tool-history/template.json"] = &fstest.MapFile{Data: manifest(`["history"]`)}
	if loaded, err := load(base, "files"); err != nil || len(loaded) != 1 || loaded[0].Digest != tpl.Digest {
		t.Fatalf("the shipped arrangement does not load: %v", err)
	}
	for name, libraries := range map[string]string{
		"not shipped": `["taint"]`, "path": `["../files/tool-access/policy"]`, "upper case": `["History"]`, "twice": `["history","history"]`, "empty": `[""]`,
	} {
		files := fstest.MapFS{}
		for k, v := range base {
			files[k] = v
		}
		files["files/tool-history/template.json"] = &fstest.MapFile{Data: manifest(libraries)}
		if _, err := load(files, "files"); !errors.Is(err, ErrCatalogue) {
			t.Errorf("%s: %v, want ErrCatalogue", name, err)
		}
	}
}
