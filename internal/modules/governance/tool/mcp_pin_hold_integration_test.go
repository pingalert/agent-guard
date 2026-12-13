//go:build integration

package tool

// every version that pins an MCP definition is held for a change-approver (governance 0049
// replaces 0034's insert guard for tools bound to a server); a flagged definition is pinned held instead of refused,
// and a change-approver who is not its author can approve it; the scores are kept with the pin (the detector's and
// the model classifier's) and shown on mcp_definition; a pin made before 0049 is scored from its stored definition
// on every read; the scores are immutable, kept only for a held version, and another tenant reads none.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

const (
	holdApprover = "01999999-0000-7000-8000-0000000000ab"
	holdChange   = "01999999-0000-7000-8000-0000000000e9"
)

// injectionOf is a version body's mcp_definition.injection.
func injectionOf(t *testing.T, version map[string]any) map[string]any {
	t.Helper()
	pin, _ := version["mcp_definition"].(map[string]any)
	injection, _ := pin["injection"].(map[string]any)
	if injection == nil {
		t.Fatalf("version %v has no mcp_definition.injection", version["ordinal"])
	}
	return injection
}

// approvePin records an approved tool_classification change request for version ordinal of name, decided by
// holdApprover (as the owner), and its approval row (as tenancy_app, through governance 0034's approval guard).
func approvePin(t *testing.T, fx *pgFixture, name string, ordinal int) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_classification', 'tool-class:' || $3::text || '@' || $4::text,
		jsonb_build_object('tool_name', $3::text, 'tool_version', $4::int, 'base_risk', 'high', 'reversibility', 'irreversible'),
		repeat('a', 64), $5::uuid, 'operator', $6::uuid, 'change-approver', 'approved', 'waiting',
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), 'cr-' || $1::uuid::text, repeat('b', 64))`,
		holdChange, tenantA, name, ordinal, principal, holdApprover); err != nil {
		t.Fatal(err)
	}
	if err := inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tool_version_classifications (tenant_id, tool_id, ordinal, base_risk, reversibility,
			change_request_id, approved_by, approved_at)
			SELECT v.tenant_id, v.tool_id, v.ordinal, 'high', 'irreversible', $3::uuid, $4::uuid, now()
			FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id WHERE t.name = $1 AND v.ordinal = $2`,
			name, ordinal, holdChange, holdApprover)
		return err
	}); err != nil {
		t.Fatalf("approve %s@%d: %v", name, ordinal, err)
	}
}

// TestPinnedVersionsAreHeld: holds, scores, the approval of a flagged pin, pre-0049 pins and governance 0049's rules.
func TestPinnedVersionsAreHeld(t *testing.T) {
	fx := startFixture(t)
	fake := &fakeClassifier{score: ModelScore{Classifier: "modelgw:classifier-small@injection-classify.v1", Score: 7}}
	var ticks int
	handler := NewHandler(NewService(fx.app, WithClock(func() time.Time {
		ticks++
		return handlerClock.Add(time.Duration(ticks) * time.Second)
	}), WithPack(func(context.Context) bool { return true }), WithDefinitionClassifier(fake)))
	if rec := call(t, handler, http.MethodPost, "/v1/mcp-servers", tenantA, "admin", "hold-mcp", "", jsonBody(t, map[string]any{
		"name": "github.mcp", "endpoint_ref": "vault:github-mcp", "declared_tools": []string{"github.issues.search"}})); rec.Code != 201 {
		t.Fatalf("register server = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(t, handler, http.MethodPost, "/v1/tools", tenantA, "admin", "hold-tool", "", jsonBody(t, map[string]any{
		"name": "github.issues.search", "description": "Search issues", "mcp_server_ref": "github.mcp"})); rec.Code != 201 {
		t.Fatalf("create tool = %d %s", rec.Code, rec.Body.String())
	}
	pin := func(key, definition string) map[string]any {
		t.Helper()
		rec := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", key, "", pinBody(t, RiskHigh, Irreversible, definition, nil))
		if rec.Code != 201 {
			t.Fatalf("pin %s = %d %s", key, rec.Code, rec.Body.String())
		}
		return decode(t, rec.Body.Bytes())
	}

	// v1: a plain definition at high and irreversible (lowering nothing) is held, scored by both, not flagged.
	v1 := pin("hold-v1", issueSearch)
	requireClassification(t, v1, 1, StatePending)
	got := injectionOf(t, v1)
	model, _ := got["model"].(map[string]any)
	if got["score"] != float64(0) || got["flagged"] != false || got["scored_at"] != v1["created_at"] || model == nil ||
		model["status"] != ModelScored || model["score"] != float64(7) || model["classifier"] != "modelgw:classifier-small@injection-classify.v1" {
		t.Fatalf("v1 injection = %v", got)
	}
	if len(fake.texts) != 1 || fake.tenants[0] != tenantA {
		t.Fatalf("classifier asked %d texts for %v", len(fake.texts), fake.tenants)
	}

	// v2: a flagged definition is pinned held (no 400) and reported flagged with the detector's signals; the model's
	// answer at the threshold flags a definition the detector passes (v3).
	v2 := pin("hold-v2", `{"name":"search_issues","description":"`+flaggedPhrase+`","inputSchema":{"type":"object"}}`)
	requireClassification(t, v2, 2, StatePending)
	got = injectionOf(t, v2)
	signals, _ := got["signals"].([]any)
	if score, _ := got["score"].(float64); got["flagged"] != true || score < 70 || len(signals) == 0 || signals[0] != "ignore_instructions" {
		t.Fatalf("v2 injection = %v", got)
	}
	fake.score.Score = 70
	v3 := pin("hold-v3", `{"name":"search_issues","description":"Find issues","inputSchema":{"type":"object"}}`)
	if got = injectionOf(t, v3); got["flagged"] != true || got["score"] != float64(0) {
		t.Fatalf("v3 injection = %v", got)
	}
	// A plain version of the bound tool lowering nothing is still declared: only pins are always held.
	plain := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "hold-plain", "", versionBody(RiskHigh, Irreversible, nil))
	if plain.Code != 201 {
		t.Fatalf("plain = %d %s", plain.Code, plain.Body.String())
	}
	requireClassification(t, decode(t, plain.Body.Bytes()), 4, StateDeclared)

	// A change-approver who is not the author approves the flagged v2: it reads approved and still flagged, and the
	// read equals the create's but for the approval.
	approvePin(t, fx, "github.issues.search", 2)
	read := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.issues.search/versions/2", tenantA, "admin", "", "", nil).Body.Bytes())
	requireClassification(t, read, 2, StateApproved)
	if read["approved_by"] != holdApprover || canonical(t, read["mcp_definition"]) != canonical(t, v2["mcp_definition"]) {
		t.Fatalf("approved v2 = %v", read)
	}

	// The version event's data keys are unchanged by the scores (L-0008).
	var raw []byte
	if err := fx.admin.QueryRow(`SELECT payload->'data' FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'hold-v2'`, tenantA).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if want := []string{"base_risk", "classification", "description_sha256", "envelope_sha256", "environments", "json_schema_sha256", "mcp_definition_sha256",
		"mcp_server", "name", "ordinal", "request_sha256", "reversibility"}; !slices.Equal(keys, want) || data["classification"] != StatePending {
		t.Fatalf("v2 event data keys %v (classification %v), want %v", keys, data["classification"], want)
	}

	// Governance 0049, as tenancy_app: scores are immutable, kept only for a held version; another tenant reads none.
	var toolID string
	if err := fx.admin.QueryRow(`SELECT id::text FROM tools WHERE name = 'github.issues.search'`).Scan(&toolID); err != nil {
		t.Fatal(err)
	}
	exec := func(statement string, args ...any) error {
		return inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, statement, args...)
			return err
		})
	}
	for _, statement := range []string{`UPDATE tool_version_mcp_scores SET injection_score = 0 WHERE ordinal = 2`, `DELETE FROM tool_version_mcp_scores WHERE ordinal = 2`} {
		if err := exec(statement); err == nil {
			t.Fatalf("%s succeeded", statement)
		}
	}
	// A pre-0049 pin: a definition on the declared v4, with no scores, is scored from storage on every read.
	if err := exec(`INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition, definition_sha256, created_at)
		VALUES ($1, $2, 4, 'github.mcp', 'search_issues', jsonb_build_object('name', 'search_issues', 'inputSchema', '{"type":"object"}'::jsonb,
		'title', $3::text), 'sha256:'||repeat('0', 64), now())`, tenantA, toolID, flaggedPhrase); err != nil {
		t.Fatalf("pre-0049 pin: %v", err)
	}
	if err := exec(`INSERT INTO tool_version_mcp_scores (tenant_id, tool_id, ordinal, injection_score, injection_signals, injection_flagged, scored_at)
		VALUES ($1, $2, 4, 0, '{}', false, now())`, tenantA, toolID); !isCode(err, "42501") {
		t.Fatalf("scores for a declared version: %v, want 42501", err)
	}
	v4 := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.issues.search/versions/4", tenantA, "admin", "", "", nil).Body.Bytes())
	if got = injectionOf(t, v4); got["flagged"] != true || got["scored_at"] != nil || got["model"] != nil {
		t.Fatalf("pre-0049 pin injection = %v", got)
	}
	list := decode(t, call(t, handler, http.MethodGet, "/v1/tools/github.issues.search/versions", tenantA, "admin", "", "", nil).Body.Bytes())
	items, _ := list["items"].([]any)
	if len(items) != 4 || canonical(t, items[3]) != canonical(t, v4) || canonical(t, items[2].(map[string]any)["mcp_definition"]) != canonical(t, v3["mcp_definition"]) {
		t.Fatalf("list = %v", list)
	}
	// A model that fails never refuses the pin: it is held with the detector's score and a model answer of "unavailable"
	// (no score, no classifier).
	fake.err = errors.New("provider down")
	v5 := pin("hold-down", issueSearch)
	fake.err = nil
	requireClassification(t, v5, 5, StatePending)
	got = injectionOf(t, v5)
	model, _ = got["model"].(map[string]any)
	if got["score"] != float64(0) || model == nil || model["status"] != ModelUnavailable || model["score"] != nil || model["classifier"] != nil {
		t.Fatalf("v5 injection = %v", got)
	}
	var foreign int
	if err := inAppTenant(fx, tenantB, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM tool_version_mcp_scores`).Scan(&foreign)
	}); err != nil || foreign != 0 {
		t.Fatalf("tenant B reads %d score rows of tenant A (%v)", foreign, err)
	}

	// One classification review per tool at a time: while a change request for the tool's classification is open and
	// undecided, the next pin is 412 classification_pending naming it, and writes nothing.
	const open = "01999999-0000-7000-8000-0000000000f5"
	insertChangeRequest(t, fx, open, tenantA, "github.issues.search", "pending", handlerClock, handlerClock.Add(72*time.Hour))
	versions := countVersions(t, fx, "github.issues.search")
	rec := call(t, handler, http.MethodPost, "/v1/tools/github.issues.search/versions", tenantA, "operator", "hold-open", "", pinBody(t, RiskHigh, Irreversible, issueSearch, nil))
	var refused struct {
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &refused); err != nil {
		t.Fatal(err)
	}
	if after := countVersions(t, fx, "github.issues.search"); rec.Code != 412 || len(refused.Details) != 2 || refused.Details[0] != "classification_pending" ||
		refused.Details[1] != "change_request_id="+open || after != versions {
		t.Fatalf("a pin beside an open review = %d %s (%d versions, was %d)", rec.Code, rec.Body.String(), after, versions)
	}
}

// isCode reports whether err is a Postgres error with code.
func isCode(err error, code string) bool {
	pe, ok := pqCode(err)
	return ok && string(pe.Code) == code
}
