//go:build integration

package toolgw

// the capability lookup reads a version's pinned upstream MCP definition and its quarantine
// (governance 0047) under RLS, and PostgresRecorder quarantines exactly the pinned version a call ran, once.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	pinTenantA = "01980000-0000-7000-8000-0000000001a1"
	pinTenantB = "01980000-0000-7000-8000-0000000001b1"
	pinToolA   = "01980000-0000-7000-8000-0000000001d1"
	pinToolB   = "01980000-0000-7000-8000-0000000001d2"
	pinRequest = "01980000-0000-7000-8000-0000000001e1"
	pinDigestA = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	pinDigestB = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	pinFound   = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// seedPinned registers server datasets.mcp, a tool bound to it with a plain version 1 and a version 2 pinning
// upstream name upstream with digest, as tenancy_app in tenant.
func seedPinned(t *testing.T, db *sql.DB, tenant, toolID, name, upstream, digest string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		for _, step := range []struct {
			statement string
			args      []any
		}{
			{`INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
				VALUES (gen_random_uuid(), $1, 'datasets.mcp', 'vault:datasets', ARRAY[]::text[], now(), 'mcp-datasets')`, []any{tenant}},
			{`INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
				VALUES ($2, $1, $3, 'seeded', 'datasets.mcp', 1, now(), now(), 'tool-' || $3)`, []any{tenant, toolID, name}},
			{`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility, environments,
				classification, classified_by, created_at, idempotency_key)
				SELECT gen_random_uuid(), $1, $2, o, 'd', '{"type":"object"}', 'high', 'irreversible', ARRAY['local'], 'declared', $3, now(),
				'version-' || gen_random_uuid()::text FROM generate_series(1, 2) o`, []any{tenant, toolID, classAuthor}},
			{`INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition, definition_sha256, created_at)
				VALUES ($1, $2, 2, 'datasets.mcp', $3, jsonb_build_object('name', $3::text, 'inputSchema', '{"type":"object"}'::jsonb), $4, now())`,
				[]any{tenant, toolID, upstream, digest}},
		} {
			if _, err := tx.ExecContext(ctx, step.statement, step.args...); err != nil {
				t.Fatalf("seed: %v\n%s", err, step.statement)
			}
		}
	})
}

func pinLookup(t *testing.T, fx *pgFixture, tenant, name string, version int) Capability {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PostgresCapabilities{DB: fx.app}.Lookup(ctx, name, version)
	if err != nil {
		t.Fatalf("Lookup(%s, %d): %v", name, version, err)
	}
	return got
}

func quarantineRows(t *testing.T, fx *pgFixture) map[string]sql.NullString {
	t.Helper()
	rows, err := fx.admin.Query(`SELECT q.tenant_id::text || '/' || t.name || '@' || q.ordinal, q.observed_sha256 FROM mcp_tool_quarantines q JOIN tools t ON t.id = q.tool_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]sql.NullString{}
	for rows.Next() {
		var key string
		var observed sql.NullString
		if err = rows.Scan(&key, &observed); err != nil {
			t.Fatal(err)
		}
		out[key] = observed
	}
	return out
}

// TestPinnedCapabilityAndQuarantine: Lookup reads the pin and the quarantine; Quarantine writes one row for the
// pinned version the call ran (the first finding stands, NULL for no digest), none for a digest that is not the
// pinned one or another tenant's tool, and refuses a call of another tenant than the context's; a new version
// re-pinning the definition is not quarantined.
func TestPinnedCapabilityAndQuarantine(t *testing.T) {
	fx := startPostgres(t)
	seedPinned(t, fx.app, pinTenantA, pinToolA, "datasets.read", "read_dataset", pinDigestA)
	seedPinned(t, fx.app, pinTenantB, pinToolB, "datasets.read", "read_dataset", pinDigestB)

	if got := pinLookup(t, fx, pinTenantA, "datasets.read", 1); got.Upstream.Bound() || got.Quarantined {
		t.Fatalf("the plain version reads %+v quarantined %t", got.Upstream, got.Quarantined)
	}
	want := UpstreamTool{Server: "datasets.mcp", Name: "read_dataset", Digest: pinDigestA}
	if got := pinLookup(t, fx, pinTenantA, "datasets.read", 2); got.Upstream != want || got.Quarantined {
		t.Fatalf("the pinned version reads %+v quarantined %t, want %+v", got.Upstream, got.Quarantined, want)
	}
	ctxA, err := tenancy.WithTenant(context.Background(), pinTenantA)
	if err != nil {
		t.Fatal(err)
	}
	recorder := PostgresRecorder{DB: fx.app}
	call := Call{TenantID: pinTenantA, Capability: "datasets.read", ToolVersion: 2, RequestID: pinRequest, Upstream: want}

	stale := call
	stale.Upstream.Digest = pinDigestB
	if err = recorder.Quarantine(ctxA, stale, pinFound); err != nil {
		t.Fatalf("a stale digest: %v", err)
	}
	foreign := call
	foreign.TenantID = pinTenantB
	if err = recorder.Quarantine(ctxA, foreign, pinFound); !errors.Is(err, ErrDependency) {
		t.Fatalf("another tenant's call = %v, want ErrDependency", err)
	}
	if rows := quarantineRows(t, fx); len(rows) != 0 {
		t.Fatalf("quarantined %v for a stale digest or a foreign call", rows)
	}
	if err = recorder.Quarantine(ctxA, call, pinFound); err != nil {
		t.Fatal(err)
	}
	if err = recorder.Quarantine(ctxA, call, ""); err != nil {
		t.Fatalf("a second finding: %v", err)
	}
	rows := quarantineRows(t, fx)
	if len(rows) != 1 || rows[pinTenantA+"/datasets.read@2"].String != pinFound {
		t.Fatalf("quarantines %v, want datasets.read@2 = %s once", rows, pinFound)
	}
	if got := pinLookup(t, fx, pinTenantA, "datasets.read", 2); !got.Quarantined || got.Upstream != want {
		t.Fatalf("after the quarantine the version reads %+v quarantined %t", got.Upstream, got.Quarantined)
	}
	// The re-approval: a new version re-pins the definition; it is not quarantined, and version 2 stays so.
	inTenant(t, fx.app, pinTenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key) VALUES (gen_random_uuid(), $1, $2, 3, 'd', '{"type":"object"}', 'high',
			'irreversible', ARRAY['local'], 'declared', $3, now(), 'version-repin')`, pinTenantA, pinToolA, classAuthor); err != nil {
			t.Fatalf("version 3: %v", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
			definition_sha256, created_at) VALUES ($1, $2, 3, 'datasets.mcp', 'read_dataset', jsonb_build_object('name', 'read_dataset', 'inputSchema',
			'{"type":"object"}'::jsonb), $3, now())`, pinTenantA, pinToolA, pinDigestA); err != nil {
			t.Fatalf("re-pin: %v", err)
		}
	})
	if got := pinLookup(t, fx, pinTenantA, "datasets.read", 3); got.Quarantined || got.Upstream != want {
		t.Fatalf("the re-pinned version 3 reads %+v quarantined %t", got.Upstream, got.Quarantined)
	}
	if got := pinLookup(t, fx, pinTenantA, "datasets.read", 2); !got.Quarantined {
		t.Fatal("version 2 left quarantine when version 3 re-pinned its definition")
	}
	if got := pinLookup(t, fx, pinTenantB, "datasets.read", 2); got.Quarantined || got.Upstream.Digest != pinDigestB {
		t.Fatalf("tenant B's version reads %+v quarantined %t", got.Upstream, got.Quarantined)
	}
	ctxB, err := tenancy.WithTenant(context.Background(), pinTenantB)
	if err != nil {
		t.Fatal(err)
	}
	callB := call
	callB.TenantID, callB.Upstream.Digest = pinTenantB, pinDigestB
	if err = recorder.Quarantine(ctxB, callB, ""); err != nil {
		t.Fatal(err)
	}
	if rows = quarantineRows(t, fx); len(rows) != 2 {
		t.Fatalf("quarantines %v, want tenant B's too", rows)
	}
	var nulls int
	if err = fx.admin.QueryRow(`SELECT count(*) FROM mcp_tool_quarantines WHERE tenant_id = $1 AND observed_sha256 IS NULL`, pinTenantB).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("tenant B's quarantine observed NULL rows = %d (%v), want 1", nulls, err)
	}
}
