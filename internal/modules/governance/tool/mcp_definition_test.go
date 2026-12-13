package tool

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
)

// issueSearch is the tool object an upstream MCP server lists for search_issues (its _meta is ignored).
const issueSearch = `{"name":"search_issues","description":"Find issues by text",
	"inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]},
	"outputSchema":{"type":"object","properties":{"total":{"type":"integer"}}},"annotations":{"readOnlyHint":true},"_meta":{"x":1}}`

// TestPinDefinition: a version with an mcp_definition takes its schema and description from it and names
// neither itself; a definition mcpdef refuses, or whose outputSchema is not an argument-style object schema, is 400;
// without one nothing changes; the idempotency hash binds the definition.
func TestPinDefinition(t *testing.T) {
	base := VersionInput{BaseRisk: RiskHigh, Reversibility: Irreversible, Environments: []string{"local"}, MCPDefinition: json.RawMessage(issueSearch)}
	got, pinned, err := pinDefinition(base)
	if err != nil || pinned == nil {
		t.Fatalf("pinDefinition = %v %v", pinned, err)
	}
	want, _ := mcpdef.Parse([]byte(issueSearch))
	if pinned.Digest != want.Digest || pinned.Name != "search_issues" {
		t.Fatalf("pinned %s %s, want %s", pinned.Name, pinned.Digest, want.Digest)
	}
	if string(got.JSONSchema) != `{"properties":{"q":{"type":"string"}},"required":["q"],"type":"object"}` ||
		got.Description == nil || *got.Description != "Find issues by text" {
		t.Fatalf("version takes schema %s description %v", got.JSONSchema, got.Description)
	}
	if err = validateVersionInput(got); err != nil {
		t.Fatalf("the pinned version input is invalid: %v", err)
	}
	plain := VersionInput{JSONSchema: json.RawMessage(`{"type":"object"}`), BaseRisk: RiskLow, Reversibility: Reversible, Environments: []string{"local"}}
	if same, none, err := pinDefinition(plain); err != nil || none != nil || string(same.JSONSchema) != `{"type":"object"}` {
		t.Fatalf("a version without a definition changed: %v %v %s", none, err, same.JSONSchema)
	}
	description := "mine"
	withSchema, withDescription := base, base
	withSchema.JSONSchema = json.RawMessage(`{"type":"object"}`)
	withDescription.Description = &description
	for name, in := range map[string]VersionInput{
		"json_schema given":     withSchema,
		"description given":     withDescription,
		"not a tool object":     {MCPDefinition: json.RawMessage(`null`)},
		"no input schema":       {MCPDefinition: json.RawMessage(`{"name":"a"}`)},
		"output schema not obj": {MCPDefinition: json.RawMessage(`{"name":"a","inputSchema":{"type":"object"},"outputSchema":{"type":"array"}}`)},
	} {
		if _, pinned, err := pinDefinition(in); !errors.Is(err, ErrInvalid) || pinned != nil {
			t.Errorf("%s: err = %v pinned %v, want ErrInvalid", name, err, pinned)
		}
	}
	other := base
	other.MCPDefinition = json.RawMessage(`{"name":"search_issues","description":"Find issues by text","inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}}`)
	pinnedOther, _, _ := pinDefinition(other)
	if h1, h2, h3 := versionHash("github.issues.search", got), versionHash("github.issues.search", pinnedOther), versionHash("github.issues.search", plain); h1 == h2 || h1 == h3 {
		t.Fatalf("the version hash does not bind the definition: %s %s %s", h1, h2, h3)
	}
}
