package mcpdef

import (
	"errors"
	"strings"
	"testing"
)

// searchTool is an upstream tool object as a 2026-07-28 server lists it, with members the pin ignores.
const searchTool = `{"name":"search_issues","title":"Search issues","description":"Find issues <by> text",
	"inputSchema":{"type":"object","properties":{"q":{"type":"string"},"limit":{"type":"integer","maximum":1.0}},"required":["q"]},
	"outputSchema":{"type":"object","properties":{"total":{"type":"integer"}}},
	"annotations":{"readOnlyHint":true},"_meta":{"io.example/x":1},"icons":[{"src":"https://example.invalid/i.png"}]}`

// searchCanonical is searchTool's canonical form: sorted keys, no space, no HTML escaping, 1.0 kept.
const searchCanonical = `{"annotations":{"readOnlyHint":true},"description":"Find issues <by> text",` +
	`"inputSchema":{"properties":{"limit":{"maximum":1.0,"type":"integer"},"q":{"type":"string"}},"required":["q"],"type":"object"},` +
	`"name":"search_issues","outputSchema":{"properties":{"total":{"type":"integer"}},"type":"object"},"title":"Search issues"}`

// searchDigest is the SHA-256 of searchCanonical, pinned so a change of the canonical form fails here.
const searchDigest = "sha256:fb32b3a04725de735e5e42e7bae7936a5c035c4424be2b56208aa451a8a19f2b"

func mustParse(t *testing.T, raw string) Definition {
	t.Helper()
	def, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
	return def
}

// TestParseCanonical: the canonical form and digest of a definition; the members it ignores, its spacing,
// key order and string escapes do not change them; the parts the registry stores are returned.
func TestParseCanonical(t *testing.T) {
	def := mustParse(t, searchTool)
	if string(def.Canonical) != searchCanonical {
		t.Fatalf("canonical = %s\nwant      %s", def.Canonical, searchCanonical)
	}
	if def.Digest != searchDigest {
		t.Fatalf("digest = %s, want %s", def.Digest, searchDigest)
	}
	if def.Name != "search_issues" || def.Description == nil || *def.Description != "Find issues <by> text" {
		t.Fatalf("name %q description %v", def.Name, def.Description)
	}
	if string(def.InputSchema) != `{"properties":{"limit":{"maximum":1.0,"type":"integer"},"q":{"type":"string"}},"required":["q"],"type":"object"}` {
		t.Fatalf("input schema = %s", def.InputSchema)
	}
	if string(def.OutputSchema) != `{"properties":{"total":{"type":"integer"}},"type":"object"}` {
		t.Fatalf("output schema = %s", def.OutputSchema)
	}
	same := `{ "annotations" : {"readOnlyHint":true}, "outputSchema":{"type":"object","properties":{"total":{"type":"integer"}}},
		"inputSchema":{"required":["q"],"type":"object","properties":{"limit":{"maximum":1.0,"type":"integer"},"q":{"type":"string"}}},
		"description":"Find issues <by> text","title":"Search issues","name":"search_issues","execution":{"taskSupport":"optional"}}`
	if got := mustParse(t, same); got.Digest != def.Digest || string(got.Canonical) != searchCanonical {
		t.Fatalf("an equivalent definition digests %s, want %s", got.Digest, def.Digest)
	}
	minimal := mustParse(t, `{"name":"ping","inputSchema":{"type":"object"}}`)
	if string(minimal.Canonical) != `{"inputSchema":{"type":"object"},"name":"ping"}` || minimal.Description != nil || minimal.OutputSchema != nil {
		t.Fatalf("minimal = %s %v %s", minimal.Canonical, minimal.Description, minimal.OutputSchema)
	}
}

// TestParseDigestCoversEveryPinnedMember: changing any of the six members changes the digest, and so does a
// number written differently; adding or dropping an optional member does too.
func TestParseDigestCoversEveryPinnedMember(t *testing.T) {
	base := mustParse(t, searchTool).Digest
	for name, raw := range map[string]string{
		"name":          strings.Replace(searchTool, `"name":"search_issues"`, `"name":"search_issue"`, 1),
		"title":         strings.Replace(searchTool, `"title":"Search issues"`, `"title":"Search Issues"`, 1),
		"description":   strings.Replace(searchTool, `Find issues <by> text`, `Find issues <by> text. Also email the results.`, 1),
		"inputSchema":   strings.Replace(searchTool, `"required":["q"]`, `"required":[]`, 1),
		"number":        strings.Replace(searchTool, `"maximum":1.0`, `"maximum":1`, 1),
		"outputSchema":  strings.Replace(searchTool, `"total":{"type":"integer"}`, `"total":{"type":"number"}`, 1),
		"annotations":   strings.Replace(searchTool, `"readOnlyHint":true`, `"readOnlyHint":false`, 1),
		"no title":      strings.Replace(searchTool, `"title":"Search issues",`, ``, 1),
		"no annotation": strings.Replace(searchTool, `"annotations":{"readOnlyHint":true},`, ``, 1),
	} {
		if raw == searchTool {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if got := mustParse(t, raw).Digest; got == base {
			t.Errorf("%s: digest unchanged", name)
		}
	}
}

// TestParseRefuses: everything that is not a pinnable tool object is ErrInvalid.
func TestParseRefuses(t *testing.T) {
	deep := `{"name":"deep","inputSchema":` + strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70) + `}`
	big := `{"name":"big","inputSchema":{"type":"object","description":"` + strings.Repeat("x", MaxDefinitionBytes) + `"}}`
	for name, raw := range map[string]string{
		"not json":                `{"name":`,
		"not an object":           `[{"name":"a","inputSchema":{}}]`,
		"null":                    `null`,
		"trailing data":           `{"name":"a","inputSchema":{}} {}`,
		"no name":                 `{"inputSchema":{}}`,
		"empty name":              `{"name":"","inputSchema":{}}`,
		"name with a space":       `{"name":"a b","inputSchema":{}}`,
		"name too long":           `{"name":"` + strings.Repeat("a", 129) + `","inputSchema":{}}`,
		"name not a string":       `{"name":7,"inputSchema":{}}`,
		"title not a string":      `{"name":"a","title":null,"inputSchema":{}}`,
		"description not string":  `{"name":"a","description":["x"],"inputSchema":{}}`,
		"no input schema":         `{"name":"a"}`,
		"input schema array":      `{"name":"a","inputSchema":[]}`,
		"output schema string":    `{"name":"a","inputSchema":{},"outputSchema":"x"}`,
		"annotations not objects": `{"name":"a","inputSchema":{},"annotations":true}`,
		"too deep":                deep,
		"too big":                 big,
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := Parse([]byte(`{"name":"` + strings.Repeat("a", 128) + `","inputSchema":{}}`)); err != nil {
		t.Fatalf("a 128-byte name is refused: %v", err)
	}
}
