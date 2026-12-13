//go:build integration

package toolgw

// the MCP endpoint's listing leaves out a tool whose newest version is quarantined (governance 0047), against
// the real migrations, as tenancy_app under RLS.

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	quarantineAgent = "01980000-0000-7000-8000-0000000002c1"
	quarantineUser  = "01980000-0000-7000-8000-0000000002c2"
)

// TestMCPToolsHidesQuarantinedVersion: a granted tool whose newest version pins an upstream definition is listed at
// that version until the version is quarantined; then it is not listed, Latest still resolves the quarantined version
// (so a call is refused 409, never moved to the older version), and another tenant's tool of the same name stays
// listed. A newer version that re-pins the definition is listed again, though the older one stays quarantined.
func TestMCPToolsHidesQuarantinedVersion(t *testing.T) {
	fx := startPostgres(t)
	seedPinned(t, fx.app, pinTenantA, pinToolA, "datasets.read", "read_dataset", pinDigestA)
	seedPinned(t, fx.app, pinTenantB, pinToolB, "datasets.read", "read_dataset", pinDigestB)
	now := time.Now().UTC()
	for i, tenant := range []string{pinTenantA, pinTenantB} {
		seedGrant(t, fx.app, tenant, fmt.Sprintf("01980000-0000-7000-8000-0000000002d%d", i), quarantineUser, quarantineAgent, "", quarantineUser, 1,
			[]string{"datasets.read"}, []string{"local"}, now.Add(-time.Hour), now.Add(time.Hour))
	}
	listed := func(tenant string) string {
		t.Helper()
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		tools, err := PostgresMCPTools{DB: fx.app}.List(ctx, quarantineAgent, "local")
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		out := ""
		for _, tool := range tools {
			out += fmt.Sprintf("%s@%d;", tool.Name, tool.ToolVersion)
		}
		return out
	}
	if got := listed(pinTenantA); got != "datasets.read@2;" {
		t.Fatalf("before the quarantine List = %q, want datasets.read@2", got)
	}
	ctxA, err := tenancy.WithTenant(context.Background(), pinTenantA)
	if err != nil {
		t.Fatal(err)
	}
	call := Call{TenantID: pinTenantA, Capability: "datasets.read", ToolVersion: 2, RequestID: pinRequest,
		Upstream: UpstreamTool{Server: "datasets.mcp", Name: "read_dataset", Digest: pinDigestA}}
	if err = (PostgresRecorder{DB: fx.app}).Quarantine(ctxA, call, pinFound); err != nil {
		t.Fatal(err)
	}
	if got := listed(pinTenantA); got != "" {
		t.Fatalf("after the quarantine List = %q, want nothing", got)
	}
	if version, found, err := (PostgresMCPTools{DB: fx.app}).Latest(ctxA, "datasets.read", "local"); err != nil || !found || version != 2 {
		t.Fatalf("Latest = %d %t %v, want the quarantined version 2", version, found, err)
	}
	if got := listed(pinTenantB); got != "datasets.read@2;" {
		t.Fatalf("tenant B's List = %q, want datasets.read@2", got)
	}
	inTenant(t, fx.app, pinTenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key) VALUES (gen_random_uuid(), $1, $2, 3, 'd', '{"type":"object"}', 'high',
			'irreversible', ARRAY['local'], 'declared', $3, now(), 'version-repin-listed')`, pinTenantA, pinToolA, classAuthor); err != nil {
			t.Fatalf("version 3: %v", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
			definition_sha256, created_at) VALUES ($1, $2, 3, 'datasets.mcp', 'read_dataset', jsonb_build_object('name', 'read_dataset', 'inputSchema',
			'{"type":"object"}'::jsonb), $3, now())`, pinTenantA, pinToolA, pinDigestA); err != nil {
			t.Fatalf("re-pin: %v", err)
		}
	})
	if got := listed(pinTenantA); got != "datasets.read@3;" {
		t.Fatalf("after the re-pin List = %q, want datasets.read@3", got)
	}
}
