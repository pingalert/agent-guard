//go:build integration

package tool

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"gopkg.in/yaml.v3"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	mcpRowID  = "01999999-0000-7000-8000-0000000000d1"
	toolRowID = "01999999-0000-7000-8000-0000000000a1"
	v1RowID   = "01999999-0000-7000-8000-0000000000c1"
	principal = "01999999-0000-7000-8000-0000000000aa"
	requestID = "01999999-0000-7000-8000-0000000000b1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
)

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

// TestCapabilityCRUDGithubPrMergeFixture drives CRUD of the github.pr.merge capability
// fixture over the real HTTP handler against Postgres built by the per-module runner, and
// asserts every named failure case: unknown environment 400, invalid schema/args 400,
// If-Match 412/409, idempotency replay vs. mismatch 409, cross-tenant 404 without
// disclosure on every verb, pack-off 404, audit/outbox atomicity and redaction, immutable
// versions, and forced RLS on every new table.
func TestCapabilityCRUDGithubPrMergeFixture(t *testing.T) {
	fixture := loadCapabilityFixture(t)
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, []string{mcpRowID, toolRowID, v1RowID})
	body := func(v any) io.Reader {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(raw)
	}
	examples := openAPIExamples(t)
	// Steps build on each other, so the first failing step stops the test.
	step := func(name string, fn func(t *testing.T)) {
		if !t.Run(name, fn) {
			t.FailNow()
		}
	}

	step("runner_registers_agp_tools_with_forced_rls", func(t *testing.T) {
		versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		governance := 0
		for _, v := range versions {
			if v.Module == "governance" {
				governance = v.Version
			}
		}
		// Later governance migrations (0003_marketplace) apply on top of 0002.
		if governance < 2 {
			t.Fatalf("governance version = %d, want >= 2 (0002_agp_tools)", governance)
		}
		for _, table := range []string{"mcp_servers", "tools", "tool_versions"} {
			var enabled, forced bool
			var nullable string
			if err := fx.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
				JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id'
				WHERE c.relname = $1`, table).Scan(&enabled, &forced, &nullable); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			if !enabled || !forced || nullable != "NO" {
				t.Fatalf("%s rls=%t forced=%t tenant nullable=%s", table, enabled, forced, nullable)
			}
		}
	})

	// Create: MCP inventory stub, then the tool, then version 1. Bodies match the OpenAPI examples.
	var mcpCreated, toolCreated, versionCreated *httptest.ResponseRecorder
	step("create", func(t *testing.T) {
		mcpCreated = call(t, handler, http.MethodPost, "/v1/mcp-servers", tenantA, "admin", "mcp-create", "", body(fixture.MCPServer))
		assertJSON(t, mcpCreated, 201, examples["POST /v1/mcp-servers"])
		toolCreated = call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "tool-create", "", body(fixture.Tool))
		assertJSON(t, toolCreated, 201, examples["POST /v1/tools"])
		versionCreated = call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "operator", "version-create", "", body(fixture.Version))
		assertJSON(t, versionCreated, 201, examples["POST /v1/tools/{name}/versions"])
		assertAtomic(t, fx.app, tenantA, "mcp_servers", mcpRowID, "agp.mcp-server.register", "mcp-create")
		assertAtomic(t, fx.app, tenantA, "tools", toolRowID, "agp.tool.create", "tool-create")
		assertAtomic(t, fx.app, tenantA, "tool_versions", v1RowID, "agp.tool.version.create", "version-create")
	})

	step("idempotent_replay_and_mismatch", func(t *testing.T) {
		replay := call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "tool-create", "", body(fixture.Tool))
		assertJSON(t, replay, 201, decode(t, toolCreated.Body.Bytes()))
		replayVersion := call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "operator", "version-create", "", body(fixture.Version))
		assertJSON(t, replayVersion, 201, decode(t, versionCreated.Body.Bytes()))
		// Same key, different body: 409, never the original.
		other := fixture.Tool
		other.Description = "Merge with a different description"
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "tool-create", "", body(other)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		otherVersion := fixture.Version
		otherVersion.BaseRisk = RiskLow
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "operator", "version-create", "", body(otherVersion)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		// Same key reused for another operation: 409.
		assertError(t, call(t, handler, http.MethodPost, "/v1/mcp-servers", tenantA, "admin", "tool-create", "", body(fixture.MCPServer)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		// The same name under a new key is a conflict, not a second tool.
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "tool-create-dup", "", body(fixture.Tool)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		var events int
		if err := fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE tenant_id = $1", tenantA).Scan(&events); err != nil || events != 3 {
			t.Fatalf("outbox rows after replays = %d %v, want 3", events, err)
		}
	})

	step("read", func(t *testing.T) {
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge", tenantA, "agent-owner", "", "", nil), 200, decode(t, toolCreated.Body.Bytes()))
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/tools", tenantA, "agent-owner", "", "", nil), 200,
			map[string]any{"items": []any{decode(t, toolCreated.Body.Bytes())}})
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge/versions/1", tenantA, "agent-owner", "", "", nil), 200, decode(t, versionCreated.Body.Bytes()))
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/mcp-servers/github.mcp", tenantA, "agent-owner", "", "", nil), 200, decode(t, mcpCreated.Body.Bytes()))
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/mcp-servers", tenantA, "agent-owner", "", "", nil), 200,
			map[string]any{"items": []any{decode(t, mcpCreated.Body.Bytes())}})
		for _, path := range []string{"/v1/tools/github.pr.merge/versions/2", "/v1/tools/github.pr.merge/versions/0", "/v1/tools/github.pr.merge/versions/01",
			"/v1/tools/github.pr.merge/versions/x", "/v1/tools/github.pr.close", "/v1/tools/GitHub", "/v1/mcp-servers/gitlab.mcp"} {
			assertError(t, call(t, handler, http.MethodGet, path, tenantA, "admin", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		}
		assertError(t, call(t, handler, http.MethodGet, "/v1/tools?name=x", tenantA, "admin", "", "", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		assertError(t, call(t, handler, http.MethodGet, "/v1/tools", tenantA, "reviewer", "", "", nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	})

	step("unknown_environment_and_invalid_schema_write_nothing", func(t *testing.T) {
		before := counts(t, fx.admin, tenantA)
		for name, envs := range fixture.UnknownEnvironments {
			in := fixture.Version
			in.Environments = envs
			rec := call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "admin", "env-"+strings.ReplaceAll(name, "_", "-"), "", body(in))
			assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "unknown environment")
		}
		for name, schema := range fixture.InvalidSchemas {
			in := fixture.Version
			in.JSONSchema = schema
			rec := call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "admin", "schema-"+strings.ReplaceAll(name, "_", "-"), "", body(in))
			assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid json schema")
		}
		for _, raw := range []string{`{"json_schema":{"type":"object"},"base_risk":"critical","reversibility":"reversible","environments":["ci"]}`,
			`{"json_schema":{"type":"object"},"base_risk":"low","reversibility":"reversible","environments":["ci"],"id":"x"}`} {
			assertError(t, call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "admin", "bad-version", "", strings.NewReader(raw)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		}
		for _, name := range fixture.Names.Invalid {
			in := fixture.Tool
			in.Name = name
			assertError(t, call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "bad-name", "", body(in)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		}
		if after := counts(t, fx.admin, tenantA); after != before {
			t.Fatalf("rejected requests wrote state: %v -> %v", before, after)
		}
		// The database backs the environment contract even if a future code path skipped it.
		if _, err := fx.admin.Exec(`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
			VALUES ('01999999-0000-7000-8000-0000000000e9', $1, $2, 9, '{"type":"object"}', 'low', 'reversible', ARRAY['prod'], now(), 'db-env', 'legacy')`, tenantA, toolRowID); err == nil {
			t.Fatal("schema accepted the legacy prod environment")
		}
	})

	step("validate_args", func(t *testing.T) {
		before := counts(t, fx.admin, tenantA)
		for i, args := range fixture.ValidArgs {
			rec := call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions/1/validate-args", tenantA, "operator", "", "", body(map[string]json.RawMessage{"args": args}))
			if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"valid":true}` {
				t.Fatalf("valid args %d = %d %s", i, rec.Code, rec.Body.String())
			}
		}
		for name, args := range fixture.InvalidArgs {
			rec := call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions/1/validate-args", tenantA, "operator", "", "", body(map[string]json.RawMessage{"args": args}))
			assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid arguments")
			if strings.Contains(rec.Body.String(), "acme") {
				t.Fatalf("%s: args echoed: %s", name, rec.Body.String())
			}
		}
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions/7/validate-args", tenantA, "operator", "", "",
			body(map[string]json.RawMessage{"args": fixture.ValidArgs[0]})), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if after := counts(t, fx.admin, tenantA); after != before {
			t.Fatal("validate-args wrote state")
		}
	})

	step("patch_presence_and_concurrency", func(t *testing.T) {
		// the description is immutable; a PATCH naming it is 400 and changes nothing.
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-desc", "1", strings.NewReader(`{"description":"Merge a pull request"}`)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		if kept := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge", tenantA, "admin", "", "", nil).Body.Bytes()); kept["description"] != "Merge an open pull request" || kept["version"] != float64(1) {
			t.Fatalf("description PATCH changed the tool: %v", kept)
		}
		// Omitted description is preserved.
		rec := call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-ref", "1", strings.NewReader(`{"mcp_server_ref":"github.mcp"}`))
		got := decode(t, rec.Body.Bytes())
		if rec.Code != 200 || got["description"] != "Merge an open pull request" || got["mcp_server_ref"] != "github.mcp" || got["version"] != float64(2) {
			t.Fatalf("patch mcp_server_ref = %d %s", rec.Code, rec.Body.String())
		}
		assertAtomic(t, fx.app, tenantA, "tools", toolRowID, "agp.tool.update", "patch-ref")
		// Same key and body replays; same key, other body conflicts.
		assertJSON(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-ref", "1", strings.NewReader(`{"mcp_server_ref":"github.mcp"}`)), 200, got)
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-ref", "1", strings.NewReader(`{"mcp_server_ref":null}`)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-stale", "1", strings.NewReader(`{"mcp_server_ref":null}`)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-nomatch", "", strings.NewReader(`{"mcp_server_ref":null}`)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "if-match required")
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-name", "2", strings.NewReader(`{"name":"github.pr.close"}`)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-missing-mcp", "2", strings.NewReader(`{"mcp_server_ref":"gitlab.mcp"}`)), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		// Explicit null clears the reference; omitted description is preserved.
		rec = call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge", tenantA, "admin", "patch-clear", "2", strings.NewReader(`{"mcp_server_ref":null}`))
		got = decode(t, rec.Body.Bytes())
		if rec.Code != 200 || got["mcp_server_ref"] != nil || got["description"] != "Merge an open pull request" || got["version"] != float64(3) {
			t.Fatalf("patch clear = %d %s", rec.Code, rec.Body.String())
		}
		// Immutable versions have no edit route and cannot be changed in the database.
		assertError(t, call(t, handler, http.MethodPatch, "/v1/tools/github.pr.merge/versions/1", tenantA, "admin", "version-edit", "1", strings.NewReader(`{"base_risk":"low"}`)), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if _, err := fx.admin.Exec("UPDATE tool_versions SET base_risk = 'low' WHERE id = $1", v1RowID); err == nil {
			t.Fatal("tool version mutated")
		}
		second := fixture.Version
		second.Environments = []string{"local", "ci"}
		second.BaseRisk = RiskMedium
		rec = call(t, handler, http.MethodPost, "/v1/tools/github.pr.merge/versions", tenantA, "admin", "version-two", "", body(second))
		// medium lowers version 1's high, so version 2 is held.
		if got := decode(t, rec.Body.Bytes()); rec.Code != 201 || got["ordinal"] != float64(2) || got["base_risk"] != "medium" || got["classification"] != "pending_classification" {
			t.Fatalf("second version = %d %s", rec.Code, rec.Body.String())
		}
		list := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge/versions", tenantA, "admin", "", "", nil).Body.Bytes())
		if items, _ := list["items"].([]any); len(items) != 2 || items[0].(map[string]any)["ordinal"] != float64(1) || items[1].(map[string]any)["ordinal"] != float64(2) {
			t.Fatalf("versions = %v", list)
		}
	})

	step("cross_tenant_every_verb_is_nondisclosing_404", func(t *testing.T) {
		before := counts(t, fx.admin, tenantA)
		for _, tc := range []struct{ method, path, match, body string }{
			{http.MethodGet, "/v1/tools/%s", "", ""},
			{http.MethodPatch, "/v1/tools/%s", "3", `{"mcp_server_ref":null}`},
			{http.MethodDelete, "/v1/tools/%s", "3", ""},
			{http.MethodGet, "/v1/tools/%s/versions", "", ""},
			{http.MethodGet, "/v1/tools/%s/versions/1", "", ""},
			{http.MethodPost, "/v1/tools/%s/versions", "", `{"json_schema":{"type":"object"},"base_risk":"low","reversibility":"reversible","environments":["ci"]}`},
			{http.MethodPost, "/v1/tools/%s/versions/1/validate-args", "", `{"args":{"owner":"acme","repo":"platform","pull_number":42}}`},
			{http.MethodGet, "/v1/mcp-servers/%s", "", ""},
		} {
			target := "github.pr.merge"
			missing := "github.pr.missing"
			if strings.HasPrefix(tc.path, "/v1/mcp-servers") {
				target, missing = "github.mcp", "gitlab.mcp"
			}
			var rb, mb io.Reader
			if tc.body != "" {
				rb, mb = strings.NewReader(tc.body), strings.NewReader(tc.body)
			}
			foreign := call(t, handler, tc.method, strings.Replace(tc.path, "%s", target, 1), tenantB, "admin", "foreign-"+strings.ToLower(tc.method), tc.match, rb)
			absent := call(t, handler, tc.method, strings.Replace(tc.path, "%s", missing, 1), tenantA, "admin", "absent-"+strings.ToLower(tc.method), tc.match, mb)
			assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
			assertError(t, absent, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
			if foreign.Body.String() != absent.Body.String() {
				t.Fatalf("%s %s: foreign and missing differ: %s vs %s", tc.method, tc.path, foreign.Body.String(), absent.Body.String())
			}
			if strings.Contains(foreign.Body.String(), tenantA) || strings.Contains(foreign.Body.String(), "github") {
				t.Fatalf("%s %s: foreign 404 disclosed tenant data", tc.method, tc.path)
			}
		}
		if after := counts(t, fx.admin, tenantA); after != before {
			t.Fatalf("cross-tenant requests changed tenant A: %v -> %v", before, after)
		}
		// Tenant B cannot reference tenant A's MCP server, and sees neither tools nor servers.
		foreignTool := fixture.Tool
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools", tenantB, "admin", "foreign-ref", "", body(foreignTool)), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		for _, path := range []string{"/v1/tools", "/v1/mcp-servers"} {
			assertJSON(t, call(t, handler, http.MethodGet, path, tenantB, "admin", "", "", nil), 200, map[string]any{"items": []any{}})
		}
		// Capability names are tenant-scoped: tenant B registers its own github.pr.merge.
		foreignTool.MCPServerRef = nil
		rec := call(t, handler, http.MethodPost, "/v1/tools", tenantB, "admin", "foreign-own", "", body(foreignTool))
		if got := decode(t, rec.Body.Bytes()); rec.Code != 201 || got["tenant_id"] != tenantB || got["version"] != float64(1) {
			t.Fatalf("tenant B own tool = %d %s", rec.Code, rec.Body.String())
		}
		var visible int
		if err := fx.app.QueryRow("SELECT count(*) FROM tools").Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unbound tenant sees %d tools: %v", visible, err)
		}
	})

	step("delete_retains_versions_and_never_reuses_name", func(t *testing.T) {
		assertError(t, call(t, handler, http.MethodDelete, "/v1/tools/github.pr.merge", tenantA, "admin", "delete-nomatch", "", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "if-match required")
		assertError(t, call(t, handler, http.MethodDelete, "/v1/tools/github.pr.merge", tenantA, "admin", "delete-stale", "1", nil), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		for i := 0; i < 2; i++ { // the second call is an idempotent replay
			rec := call(t, handler, http.MethodDelete, "/v1/tools/github.pr.merge", tenantA, "admin", "delete-tool", "3", nil)
			if rec.Code != 204 || rec.Body.Len() != 0 {
				t.Fatalf("delete %d = %d %q", i, rec.Code, rec.Body.String())
			}
		}
		assertAtomic(t, fx.app, tenantA, "tools", toolRowID, "agp.tool.delete", "delete-tool")
		assertError(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge", tenantA, "admin", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		assertError(t, call(t, handler, http.MethodGet, "/v1/tools/github.pr.merge/versions/1", tenantA, "admin", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		assertJSON(t, call(t, handler, http.MethodGet, "/v1/tools", tenantA, "admin", "", "", nil), 200, map[string]any{"items": []any{}})
		assertError(t, call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "recreate", "", body(fixture.Tool)), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
		var retained int
		if err := fx.admin.QueryRow("SELECT count(*) FROM tool_versions WHERE tool_id = $1", toolRowID).Scan(&retained); err != nil || retained != 2 {
			t.Fatalf("soft delete lost immutable versions: %d %v", retained, err)
		}
	})

	step("pack_off_is_404_everywhere", func(t *testing.T) {
		disabled := newHandler(t, fx.app, false, nil)
		for _, tc := range []struct{ method, path string }{
			{http.MethodGet, "/v1/tools"}, {http.MethodPost, "/v1/tools"}, {http.MethodGet, "/v1/tools/github.pr.merge"},
			{http.MethodPost, "/v1/tools/github.pr.merge/versions/1/validate-args"}, {http.MethodGet, "/v1/mcp-servers"},
		} {
			assertError(t, call(t, disabled, tc.method, tc.path, tenantB, "admin", "pack-off", "", strings.NewReader(`{}`)), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		}
	})
}

type rowCounts [5]int

func counts(t *testing.T, db *sql.DB, tenant string) rowCounts {
	t.Helper()
	var out rowCounts
	for i, table := range []string{"mcp_servers", "tools", "tool_versions", "audit_events", "outbox_events"} {
		if err := db.QueryRow("SELECT count(*) FROM "+table+" WHERE tenant_id = $1", tenant).Scan(&out[i]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// assertAtomic proves the row, its audit record and its single outbox event were written by
// one transaction, and that the audit payload is redacted and bound to its envelope.
func assertAtomic(t *testing.T, db *sql.DB, tenant, table, id, action, key string) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var rowXmin, auditXmin, outboxXmin, payload, eventType string
	var events int
	err = tx.QueryRowContext(ctx, `SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text, o.event_type,
		(SELECT count(*) FROM outbox_events WHERE idempotency_key = $3)
		FROM `+table+` r
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
		WHERE r.id = $1 ORDER BY a.sequence DESC LIMIT 1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload, &eventType, &events)
	if err != nil {
		t.Fatalf("%s atomicity lookup: %v", action, err)
	}
	if rowXmin == "" || rowXmin != auditXmin || rowXmin != outboxXmin {
		t.Fatalf("%s transaction split row=%s audit=%s outbox=%s", action, rowXmin, auditXmin, outboxXmin)
	}
	if events != 1 || !strings.HasPrefix(eventType, "agp.") {
		t.Fatalf("%s outbox rows = %d type %s", action, events, eventType)
	}
	for _, leak := range []string{principal, tenant, "Merge an open pull request", "mcp:github-cloud", `"owner"`} {
		if strings.Contains(payload, leak) {
			t.Fatalf("%s audit payload leaks %q: %s", action, leak, payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") {
		t.Fatalf("%s audit payload not bound to envelope/request: %s", action, payload)
	}
}

func newHandler(t *testing.T, db *sql.DB, enabled bool, ids []string) http.Handler {
	t.Helper()
	var n, ticks int
	clock := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	svc := NewService(db, WithClock(func() time.Time {
		current := clock.Add(time.Duration(ticks) * time.Second)
		ticks++
		return current
	}), WithIDs(func() (string, error) {
		// Fixed row ids for the rows the test inspects; failed creates may draw more.
		if n >= len(ids) {
			return types.NewUUIDv7()
		}
		id := ids[n]
		n++
		return id, nil
	}), WithPack(func(context.Context) bool { return enabled }))
	return NewHandler(svc)
}

func call(t *testing.T, handler http.Handler, method, path, tenant, role, key, match string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	ctx, err := tenancy.WithTenant(req.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
	req = req.WithContext(ctx)
	if match != "" {
		req.Header.Set("If-Match", match)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return value
}

func canonical(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var generic any
	if err = json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(generic)
	return string(out)
}

func assertJSON(t *testing.T, rec *httptest.ResponseRecorder, status int, want any) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body = %s", rec.Code, status, rec.Body.String())
	}
	if want == nil {
		t.Fatal("expected body missing")
	}
	var got any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if canonical(t, got) != canonical(t, want) {
		t.Fatalf("body = %s\nwant %s", canonical(t, got), canonical(t, want))
	}
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body = %s", rec.Code, status, rec.Body.String())
	}
	var body struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != code || body.Message != message || len(body.RequestID) != 36 {
		t.Fatalf("error = %+v, want %s %s", body, code, message)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("error response is cacheable")
	}
}

// openAPIExamples returns the published 201 examples of the composed contract, so the HTTP
// responses above are bound to what platform-v1.yaml promises.
func openAPIExamples(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "api", "openapi", "platform-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	paths, _ := doc["paths"].(map[string]any)
	out := map[string]any{}
	for _, path := range []string{"/v1/mcp-servers", "/v1/tools", "/v1/tools/{name}/versions"} {
		item, _ := paths[path].(map[string]any)
		op, _ := item["post"].(map[string]any)
		responses, _ := op["responses"].(map[string]any)
		response, _ := responses["201"].(map[string]any)
		content, _ := response["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		if media["example"] == nil {
			t.Fatalf("composed OpenAPI lacks the 201 example for POST %s", path)
		}
		out["POST "+path] = media["example"]
	}
	return out
}

// startFixture builds the schema with the real embedded per-module runner, exactly as the
// migration Job would, then connects as the non-superuser, non-BYPASSRLS application role.
// The container name is unique because other agents share the Docker daemon.
func startFixture(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-tool-registry-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "tools"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	fx := &pgFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "tools"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.admin.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE tools TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "tools"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.app.Close() })
	if err = fx.app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}
