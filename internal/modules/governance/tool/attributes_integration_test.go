//go:build integration

package tool

// every tool version reports its effective output attributes. A version without an
// approved tool_attributes row reads as the worst case; a version with one reads its values, revision,
// change request and approver; the join is per tenant, tool and ordinal; a version-create replay re-reads
// the version, so it reports the current attributes.

import (
	"net/http"
	"testing"
	"time"
)

const (
	attrsChange  = "01999999-0000-7000-8000-0000000000e1"
	attrsChecker = "01999999-0000-7000-8000-0000000000ab"
)

// requireAttributes checks one decoded version's output_attributes against want (canonical JSON).
func requireAttributes(t *testing.T, what string, version map[string]any, want OutputAttributes) {
	t.Helper()
	if got, wantJSON := canonical(t, version["output_attributes"]), canonical(t, want); got != wantJSON {
		t.Fatalf("%s output_attributes = %s\nwant %s", what, got, wantJSON)
	}
}

func TestVersionOutputAttributesRead(t *testing.T) {
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, nil)
	const name = "attrs.read.t"
	createTool(t, handler, tenantA, name, "Tool with attributes")
	v1 := postVersion(t, handler, tenantA, name, "attrs-v1", RiskHigh, Irreversible, nil)
	postVersion(t, handler, tenantA, name, "attrs-v2", RiskHigh, Irreversible, nil)
	worst := WorstCaseAttributes()
	requireAttributes(t, "created v1", v1, worst)

	get := func(tenant string, ordinal string) map[string]any {
		t.Helper()
		rec := call(t, handler, http.MethodGet, "/v1/tools/"+name+"/versions/"+ordinal, tenant, "admin", "", "", nil)
		if rec.Code != 200 {
			t.Fatalf("GET %s v%s = %d %s", tenant, ordinal, rec.Code, rec.Body.String())
		}
		return decode(t, rec.Body.Bytes())
	}
	list := func() []any {
		t.Helper()
		items, _ := decode(t, call(t, handler, http.MethodGet, "/v1/tools/"+name+"/versions", tenantA, "admin", "", "", nil).Body.Bytes())["items"].([]any)
		if len(items) != 2 {
			t.Fatalf("list = %v, want 2 versions", items)
		}
		return items
	}
	for _, ordinal := range []string{"1", "2"} {
		requireAttributes(t, "GET v"+ordinal+" before approval", get(tenantA, ordinal), worst)
	}
	for _, item := range list() {
		requireAttributes(t, "LIST item before approval", item.(map[string]any), worst)
	}

	// As the owner: an approved, waiting tool_attributes request for version 1, checked by a principal
	// other than the version's author, and the row it authorizes.
	var toolID string
	if err := fx.admin.QueryRow(`SELECT id::text FROM tools WHERE tenant_id = $1 AND name = $2`, tenantA, name).Scan(&toolID); err != nil {
		t.Fatal(err)
	}
	payload := `{"tool_name":"` + name + `","tool_version":1,"output_classification":"confidential","reads_private_data":false,` +
		`"ingests_untrusted_content":true,"external_egress":false,"output_schema":{"type":"object"},"base_revision":0}`
	now := handlerClock
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref, evidence_sha256,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_attributes', $3, $4::jsonb, repeat('a', 64), $5::uuid, 'operator', $6::uuid, 'change-approver',
		'approved', 'waiting', $7, $8, $7, 'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json',
		repeat('e', 64), 'cr-' || $1::uuid::text, repeat('b', 64))`,
		attrsChange, tenantA, "tool-attrs:"+name+"@1", payload, principal, attrsChecker, now, now.Add(72*time.Hour)); err != nil {
		t.Fatalf("change request: %v", err)
	}
	approvedAt := now.Add(time.Hour)
	if _, err := fx.admin.Exec(`INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification, reads_private_data,
		ingests_untrusted_content, external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
		VALUES ($1, $2, 1, 'confidential', false, true, false, '{"type":"object"}', 1, $3, $4, $5)`,
		tenantA, toolID, attrsChange, attrsChecker, approvedAt); err != nil {
		t.Fatalf("attributes row: %v", err)
	}
	change, checker := attrsChange, attrsChecker
	approved := OutputAttributes{State: AttributesApproved, OutputClassification: "confidential", ReadsPrivateData: false,
		IngestsUntrustedContent: true, ExternalEgress: false, OutputSchema: []byte(`{"type":"object"}`), Revision: 1,
		ChangeRequestID: &change, ApprovedBy: &checker, ApprovedAt: &approvedAt}

	requireAttributes(t, "GET v1 after approval", get(tenantA, "1"), approved)
	requireAttributes(t, "GET v2 after v1's approval", get(tenantA, "2"), worst)
	items := list()
	requireAttributes(t, "LIST v1 after approval", items[0].(map[string]any), approved)
	requireAttributes(t, "LIST v2 after v1's approval", items[1].(map[string]any), worst)

	// Tenant B's own tool of the same name and ordinal reads unset.
	createTool(t, handler, tenantB, name, "Tenant B's tool")
	postVersion(t, handler, tenantB, name, "attrs-b-v1", RiskHigh, Irreversible, nil)
	requireAttributes(t, "tenant B's v1", get(tenantB, "1"), worst)

	// The replay of the v1 create re-reads the version: it reports the current, approved attributes.
	replay := call(t, handler, http.MethodPost, "/v1/tools/"+name+"/versions", tenantA, "agent-owner", "attrs-v1", "", versionBody(RiskHigh, Irreversible, nil))
	if replay.Code != 201 {
		t.Fatalf("replay = %d %s", replay.Code, replay.Body.String())
	}
	requireAttributes(t, "replayed v1 create", decode(t, replay.Body.Bytes()), approved)
}
