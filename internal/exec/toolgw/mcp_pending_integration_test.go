//go:build integration

package toolgw

// against the real registry tables (governance 0034, 0047, 0049) as tenancy_app, the capability
// lookup reads a held version without an approval as pending, and the gateway refuses a call of a pending pinned
// version 409 tool_definition_pending_approval, with a denied audit row and nothing sent to the executor, until its
// tool_classification change request is approved; then the same call is made.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

const (
	pendTool     = "01980000-0000-7000-8000-0000000002d1"
	pendUnbound  = "01980000-0000-7000-8000-0000000002d2"
	pendChange   = "01980000-0000-7000-8000-0000000002e1"
	pendDigest   = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	pendUpstream = "read_dataset"
)

// seedPendingPin registers server datasets.mcp and dataset.read bound to it, with version 1 held (low and
// reversible, lowering the floor) pinning read_dataset, and version 2 declared (high and irreversible) pinning it
// too, as tenancy_app in tenant; the schema is the gateway tests' readSchema, so readArgs validate.
func seedPendingPin(t *testing.T, db *sql.DB, tenant string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		for _, step := range []struct {
			statement string
			args      []any
		}{
			{`INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
				VALUES (gen_random_uuid(), $1, 'datasets.mcp', 'vault:datasets', ARRAY[]::text[], now(), 'mcp-datasets')`, []any{tenant}},
			{`INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
				VALUES ($2, $1, 'dataset.read', 'seeded', 'datasets.mcp', 1, now(), now(), 'tool-dataset.read')`, []any{tenant, pendTool}},
			{`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility, environments,
				classification, classified_by, created_at, idempotency_key)
				VALUES (gen_random_uuid(), $1, $2, 1, 'd', $3::jsonb, 'low', 'reversible', ARRAY['local', 'staging'], 'held', $4, now(), 'version-pend-1'),
				(gen_random_uuid(), $1, $2, 2, 'd', $3::jsonb, 'high', 'irreversible', ARRAY['local', 'staging'], 'declared', $4, now(), 'version-pend-2')`,
				[]any{tenant, pendTool, string(readSchema), classAuthor}},
			{`INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition, definition_sha256, created_at)
				SELECT $1, $2, o, 'datasets.mcp', $3, jsonb_build_object('name', $3::text, 'description', 'd', 'inputSchema', $4::jsonb), $5, now()
				FROM generate_series(1, 2) o`, []any{tenant, pendTool, pendUpstream, string(readSchema), pendDigest}},
		} {
			if _, err := tx.ExecContext(ctx, step.statement, step.args...); err != nil {
				t.Fatalf("seed: %v\n%s", err, step.statement)
			}
		}
	})
}

// TestPendingPinnedVersionCallableOnceApproved: Lookup reads the held pinned version 1 and a held unbound version as
// pending (high and irreversible), the declared pinned version 2 as not; a live call of version 1 is 409 with one
// denied audit row tool_definition_pending_approval and no executor call; once its tool_classification change
// request is approved, version 1 is not pending, reads its approved class, and the same call is made once.
func TestPendingPinnedVersionCallableOnceApproved(t *testing.T) {
	fx := startPostgres(t)
	seedPendingPin(t, fx.app, tenantA)
	seedClassified(t, fx.app, tenantA, pendUnbound, "kb.search", "held", "low", "reversible")

	pinned := pinLookup(t, fx, tenantA, "dataset.read", 1)
	if !pinned.Pending || !pinned.Upstream.Bound() || pinned.BaseRisk != "high" || pinned.Reversibility != "irreversible" {
		t.Fatalf("held pinned v1 reads pending %t upstream %+v %s/%s, want pending, bound, high/irreversible",
			pinned.Pending, pinned.Upstream, pinned.BaseRisk, pinned.Reversibility)
	}
	if declared := pinLookup(t, fx, tenantA, "dataset.read", 2); declared.Pending || !declared.Upstream.Bound() {
		t.Fatalf("declared pinned v2 reads pending %t upstream %+v", declared.Pending, declared.Upstream)
	}
	if unbound := pinLookup(t, fx, tenantA, "kb.search", 1); !unbound.Pending || unbound.Upstream.Bound() {
		t.Fatalf("held unbound kb.search reads pending %t upstream %+v, want pending and unbound", unbound.Pending, unbound.Upstream)
	}

	installTestHooks(t)
	exec := &upstreamExecutor{}
	if err := RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	refused := post(t, ig.gw, invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "pend-1"), 1, readArgs, false))
	assertErrorV1(t, refused, http.StatusConflict, "ERROR_CODE_V1_FAILED_PRECONDITION")
	var body map[string]any
	if err := json.Unmarshal(refused.Body.Bytes(), &body); err != nil || body["message"] != "tool definition pending approval" {
		t.Fatalf("refusal body = %s", refused.Body.String())
	}
	if exec.calls.Load() != 0 {
		t.Fatalf("a pending pinned version reached the executor %d times", exec.calls.Load())
	}
	if audits := auditRows(t, fx.admin, tenantA); len(audits) != 1 || audits[0].Action != "agp.tool.invoke" || audits[0].Outcome != "denied" ||
		audits[0].Reason != ReasonDefinitionPending {
		t.Fatalf("audit rows = %+v, want one denied agp.tool.invoke %s", audits, ReasonDefinitionPending)
	}

	approveClassification(t, fx, tenantA, pendChange, pendTool, "dataset.read")
	approved := pinLookup(t, fx, tenantA, "dataset.read", 1)
	if approved.Pending || approved.BaseRisk != "low" || approved.Reversibility != "reversible" {
		t.Fatalf("approved v1 reads pending %t %s/%s, want not pending, low/reversible", approved.Pending, approved.BaseRisk, approved.Reversibility)
	}
	if rec := post(t, ig.gw, invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "pend-2"), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("the approved pinned version = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if exec.calls.Load() != 1 {
		t.Fatalf("the approved version reached the executor %d times, want 1", exec.calls.Load())
	}
	if seen, _ := exec.seen.Load().(Call); seen.Upstream.Server != "datasets.mcp" || seen.Upstream.Name != pendUpstream || seen.Upstream.Digest != pendDigest {
		t.Fatalf("the executor saw upstream %+v", seen.Upstream)
	}
}
