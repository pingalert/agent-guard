//go:build integration

package tool

// a version of a tool bound to an MCP server pins the server's definition of the tool
// (governance 0047). The version takes its schema and description from the definition, reports the pin and,
// once the gateway quarantined it, the quarantine; governance 0047's guard and immutability hold whatever
// writes the rows, and RLS keeps another tenant out.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
)

const observedDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func jsonBody(t *testing.T, value any) *strings.Reader {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReader(string(raw))
}

func pinBody(t *testing.T, risk, rev, definition string, extra map[string]any) *strings.Reader {
	t.Helper()
	in := map[string]any{"base_risk": risk, "reversibility": rev, "environments": []string{"local"}, "mcp_definition": json.RawMessage(definition)}
	for key, value := range extra {
		in[key] = value
	}
	return jsonBody(t, in)
}

func countVersions(t *testing.T, fx *pgFixture, name string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM tool_versions v JOIN tools t ON t.id = v.tool_id WHERE t.name = $1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestVersionPinsMCPDefinition: pinning, reading, refusing and the database rules of governance 0047.
func TestVersionPinsMCPDefinition(t *testing.T) {
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, nil)
	if rec := call(t, handler, http.MethodPost, "/v1/mcp-servers", tenantA, "admin", "mcp-gh", "", jsonBody(t, map[string]any{
		"name": "github.mcp", "endpoint_ref": "vault:github-mcp", "declared_tools": []string{"github.issues.search"}})); rec.Code != 201 {
		t.Fatalf("register server = %d %s", rec.Code, rec.Body.String())
	}
	for _, tool := range []map[string]any{
		{"name": "github.issues.search", "description": "Search issues", "mcp_server_ref": "github.mcp"},
		{"name": "plain.tool", "description": "Not on a server"},
	} {
		if rec := call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "tool-"+tool["name"].(string), "", jsonBody(t, tool)); rec.Code != 201 {
			t.Fatalf("create %v = %d %s", tool["name"], rec.Code, rec.Body.String())
		}
	}
	want, err := mcpdef.Parse([]byte(issueSearch))
	if err != nil {
		t.Fatal(err)
	}

	rec := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "pin-v1", "", pinBody(t, RiskHigh, Irreversible, issueSearch, nil))
	if rec.Code != 201 {
		t.Fatalf("pin v1 = %d %s", rec.Code, rec.Body.String())
	}
	v1 := decode(t, rec.Body.Bytes())
	pin, _ := v1["mcp_definition"].(map[string]any)
	if pin == nil || pin["server"] != "github.mcp" || pin["name"] != "search_issues" || pin["digest"] != want.Digest || pin["quarantine"] != nil {
		t.Fatalf("v1 mcp_definition = %v, want server github.mcp, name search_issues, digest %s, no quarantine", v1["mcp_definition"], want.Digest)
	}
	var canonicalWant any
	if err = json.Unmarshal(want.Canonical, &canonicalWant); err != nil {
		t.Fatal(err)
	}
	if canonical(t, pin["definition"]) != canonical(t, canonicalWant) {
		t.Fatalf("stored definition %s, want %s", canonical(t, pin["definition"]), want.Canonical)
	}
	var inputWant any
	if err = json.Unmarshal(want.InputSchema, &inputWant); err != nil {
		t.Fatal(err)
	}
	if canonical(t, v1["json_schema"]) != canonical(t, inputWant) || v1["description"] != "Find issues by text" || v1["classification"] != StatePending {
		t.Fatalf("v1 schema %v description %v classification %v", v1["json_schema"], v1["description"], v1["classification"])
	}
	if got := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.issues.search/versions/1", tenantA, "admin", "", "", nil).Body.Bytes()); canonical(t, got) != canonical(t, v1) {
		t.Fatalf("read %s\nwant %s", canonical(t, got), canonical(t, v1))
	}
	var data map[string]any
	var raw []byte
	if err = fx.admin.QueryRow(`SELECT payload->'data' FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'pin-v1'`, tenantA).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &data); err != nil || data["mcp_definition_sha256"] != want.Digest || data["mcp_server"] != "github.mcp" {
		t.Fatalf("version event data %s, want the definition digest and server", raw)
	}
	// A replay returns the same version; the same key with another definition is a conflict.
	if replay := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "pin-v1", "", pinBody(t, RiskHigh, Irreversible, issueSearch, nil)); replay.Code != 201 {
		t.Fatalf("replay = %d %s", replay.Code, replay.Body.String())
	}
	other := strings.Replace(issueSearch, `"readOnlyHint":true`, `"readOnlyHint":false`, 1)
	if conflict := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "pin-v1", "", pinBody(t, RiskHigh, Irreversible, other, nil)); conflict.Code != 409 {
		t.Fatalf("same key, another definition = %d %s", conflict.Code, conflict.Body.String())
	}

	// A plain version of the bound tool pins nothing; a definition on an unbound tool, or with its own schema or
	// description, is 400 and writes nothing.
	plain := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "plain-v2", "", versionBody(RiskHigh, Irreversible, nil))
	if plain.Code != 201 || decode(t, plain.Body.Bytes())["mcp_definition"] != nil {
		t.Fatalf("plain v2 = %d %s", plain.Code, plain.Body.String())
	}
	before := countVersions(t, fx, "github.issues.search") + countVersions(t, fx, "plain.tool")
	for name, refused := range map[string]*http.Request{
		"unbound tool": httptestRequest("/v1/tools/plain.tool/versions", pinBody(t, RiskHigh, Irreversible, issueSearch, nil)),
		"own schema":   httptestRequest("/v1/tools/github.issues.search/versions", pinBody(t, RiskHigh, Irreversible, issueSearch, map[string]any{"json_schema": map[string]any{"type": "object"}})),
		"own text":     httptestRequest("/v1/tools/github.issues.search/versions", pinBody(t, RiskHigh, Irreversible, issueSearch, map[string]any{"description": "x"})),
		"bad pin":      httptestRequest("/v1/tools/github.issues.search/versions", pinBody(t, RiskHigh, Irreversible, `{"name":"has space","inputSchema":{"type":"object"}}`, nil)),
		// About 180 KB canonical (under mcpdef's 192 KiB) but 270 KB as jsonb text (over 0047's CHECK): 400, not 503.
		"unstorable": httptestRequest("/v1/tools/github.issues.search/versions", pinBody(t, RiskHigh, Irreversible,
			`{"name":"search_issues","inputSchema":{"type":"object"},"annotations":{"n":[`+strings.TrimSuffix(strings.Repeat("0,", 90000), ",")+`]}}`, nil)),
	} {
		if got := call(t, handler, http.MethodPost, refused.URL.Path, tenantA, "operator", "refused-"+strings.ReplaceAll(name, " ", "-"), "", refused.Body); got.Code != 400 {
			t.Errorf("%s = %d %s, want 400", name, got.Code, got.Body.String())
		}
	}
	if after := countVersions(t, fx, "github.issues.search") + countVersions(t, fx, "plain.tool"); after != before {
		t.Fatalf("refused pins wrote versions: %d -> %d", before, after)
	}

	// Governance 0047, as tenancy_app: the guard refuses a definition whose schema is not the version's, the rows are
	// immutable, and another tenant reads none of them.
	var toolID string
	if err = fx.admin.QueryRow(`SELECT id::text FROM tools WHERE name = 'github.issues.search'`).Scan(&toolID); err != nil {
		t.Fatal(err)
	}
	insertPin := func(ordinal int, server, definition, digest string) error {
		return inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
				definition_sha256, created_at) VALUES ($1, $2, $3, $4, 'search_issues', $5::jsonb, $6, now())`, tenantA, toolID, ordinal, server, definition, digest)
			return err
		})
	}
	for name, definition := range map[string]string{
		"schema":      `{"name":"search_issues","inputSchema":{"type":"object","required":["q"]}}`,
		"description": `{"name":"search_issues","description":"Another text","inputSchema":{"type":"object"}}`,
	} {
		if err = insertPin(2, "github.mcp", definition, want.Digest); err == nil {
			t.Fatalf("a definition whose %s is not the version's was pinned", name)
		} else if pe, ok := pqCode(err); !ok || pe.Code != "42501" {
			t.Fatalf("%s mismatch: %v, want 42501", name, err)
		}
	}
	if rec := call(t, handler, http.MethodPost, "/v1/mcp-servers", tenantA, "admin", "mcp-other", "", jsonBody(t, map[string]any{
		"name": "other.mcp", "endpoint_ref": "vault:other-mcp", "declared_tools": []string{}})); rec.Code != 201 {
		t.Fatalf("register other server = %d %s", rec.Code, rec.Body.String())
	}
	if err = insertPin(2, "other.mcp", `{"name":"search_issues","inputSchema":{"type":"object"}}`, want.Digest); err == nil {
		t.Fatal("a definition on a server the tool is not bound to was pinned")
	} else if pe, ok := pqCode(err); !ok || pe.Code != "42501" {
		t.Fatalf("server mismatch: %v, want 42501", err)
	}
	if err = insertPin(2, "github.mcp", `{"name":"other_name","inputSchema":{"type":"object"}}`, want.Digest); err == nil {
		t.Fatal("a definition named other than its upstream_name was pinned")
	} else if pe, ok := pqCode(err); !ok || pe.Code != "23514" {
		t.Fatalf("name mismatch: %v, want 23514", err)
	}
	if err = insertPin(2, "github.mcp", `{"name":"search_issues","inputSchema":{"type":"object"}}`, want.Digest); err != nil {
		t.Fatalf("a definition matching version 2 was refused: %v", err)
	}
	for _, statement := range []string{
		`UPDATE tool_version_mcp_definitions SET definition_sha256 = '` + observedDigest + `' WHERE ordinal = 1`,
		`DELETE FROM tool_version_mcp_definitions WHERE ordinal = 1`,
	} {
		err := inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, statement)
			return err
		})
		if err == nil {
			t.Fatalf("%s succeeded", statement)
		}
	}
	if err = inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO mcp_tool_quarantines (tenant_id, tool_id, ordinal, observed_sha256, request_id, quarantined_at)
			VALUES ($1, $2, 1, $3, $4, now())`, tenantA, toolID, observedDigest, requestID)
		return err
	}); err != nil {
		t.Fatalf("quarantine v1: %v", err)
	}
	got := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.issues.search/versions/1", tenantA, "admin", "", "", nil).Body.Bytes())
	quarantine, _ := got["mcp_definition"].(map[string]any)["quarantine"].(map[string]any)
	if quarantine == nil || quarantine["observed_digest"] != observedDigest || quarantine["quarantined_at"] == nil {
		t.Fatalf("v1 after quarantine = %v", got["mcp_definition"])
	}
	var foreign int
	if err = inAppTenant(fx, tenantB, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tool_version_mcp_definitions) + (SELECT count(*) FROM mcp_tool_quarantines)`).Scan(&foreign)
	}); err != nil || foreign != 0 {
		t.Fatalf("tenant B reads %d pinned or quarantined rows of tenant A (%v)", foreign, err)
	}
}

// httptestRequest carries a refused case's path and body.
func httptestRequest(path string, body *strings.Reader) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, path, body)
	return req
}
