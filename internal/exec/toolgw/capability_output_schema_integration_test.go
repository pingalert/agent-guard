//go:build integration

package toolgw

// integration test: the registry read of a version's approved output_schema on Postgres 18.6 (governance 0043).

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// attrChangeB is tenant B's approved change request of the test below.
const attrChangeB = "01980000-0000-7000-8000-0000000000f5"

// approveAttributesWithSchema is approveAttributes with an output_schema in the change request and in the row.
func approveAttributesWithSchema(t *testing.T, fx *pgFixture, tenant, changeID, toolID, name, schema string) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_attributes', 'tool-attrs:' || $3::text || '@1',
		jsonb_build_object('tool_name', $3::text, 'tool_version', 1, 'output_classification', 'internal', 'reads_private_data', false,
			'ingests_untrusted_content', false, 'external_egress', false, 'output_schema', $6::jsonb, 'base_revision', 0),
		repeat('a', 64), $4::uuid, 'operator', $5::uuid, 'change-approver', 'approved', 'waiting',
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), 'cr-' || $1::uuid::text, repeat('b', 64))`,
		changeID, tenant, name, classMaker, attrApprover, schema); err != nil {
		t.Fatal(err)
	}
	inTenant(t, fx.app, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification, reads_private_data,
			ingests_untrusted_content, external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
			VALUES ($1, $2, 1, 'internal', false, false, false, $3::jsonb, 1, $4, $5, now())`, tenant, toolID, schema, changeID, attrApprover); err != nil {
			t.Fatal(err)
		}
	})
}

// TestCapabilityReadsOutputSchema (F-OS1): the registry read gives a version without an attributes row no schema; a
// version approved with a schema reads that schema (as the database stores it, equal as JSON) for its own version
// only, with the attributes it decides on unchanged; a version approved with a null schema reads none; another
// tenant's tool of the same name reads its own (none).
func TestCapabilityReadsOutputSchema(t *testing.T) {
	fx := startPostgres(t)
	const schema = `{"type":"object","required":["count"],"properties":{"count":{"type":"integer"}}}`
	seedClassified(t, fx.app, classTenantA, attrTool, "repo.fetch_url", "legacy", "low", "reversible")
	seedVersion2(t, fx.app, classTenantA, attrTool)
	seedClassified(t, fx.app, classTenantB, attrToolB, "repo.fetch_url", "legacy", "low", "reversible")
	if got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", 1); got.OutputSchema != nil {
		t.Fatalf("an unset version reads the schema %s", got.OutputSchema)
	}
	approveAttributesWithSchema(t, fx, classTenantA, attrChange, attrTool, "repo.fetch_url", schema)
	got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", 1)
	if !jsonEqual(t, schema, got.OutputSchema) {
		t.Fatalf("an approved version reads the schema %s, want %s", got.OutputSchema, schema)
	}
	if !got.Output.Approved || got.Output.Classification != taint.Internal {
		t.Fatalf("the approved attributes read %+v", got.Output)
	}
	if got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", 2); got.OutputSchema != nil {
		t.Fatalf("version 2 reads %s: another version's schema", got.OutputSchema)
	}
	approveAttributes(t, fx, classTenantB, attrChangeB, attrToolB, "repo.fetch_url",
		OutputAttributes{Approved: true, Classification: taint.Confidential, IngestsUntrustedContent: true})
	if got := lookupVersion(t, fx, classTenantB, "repo.fetch_url", 1); got.OutputSchema != nil || !got.Output.Approved {
		t.Fatalf("tenant B, approved with a null schema, reads %q (approved %t): tenant A's schema or none", got.OutputSchema, got.Output.Approved)
	}
}

// jsonEqual reports whether a and b decode to the same value.
func jsonEqual(t *testing.T, a string, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return bytes.Equal(xa, yb)
}
