//go:build integration

package toolgw

// the MCP endpoint's registry view against the real migrations, as tenancy_app under RLS.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Placeholder identifiers only (L-0002).
const (
	mcpTenant = "01980000-0000-7000-8000-00000000f0a1"
	mcpOther  = "01980000-0000-7000-8000-00000000f0b1"
	mcpAgent  = "01980000-0000-7000-8000-00000000f0c1"
	mcpAgent2 = "01980000-0000-7000-8000-00000000f0c3"
	mcpAgent3 = "01980000-0000-7000-8000-00000000f0c4"
	mcpUser   = "01980000-0000-7000-8000-00000000f0c2"
	mcpHeld   = "01980000-0000-7000-8000-00000000f0e1"
	mcpPassed = "01980000-0000-7000-8000-00000000f0e2"
)

// addVersion adds a declared version of a seeded tool in its tenant.
func addVersion(t *testing.T, db *sql.DB, tenant, name string, ordinal int, description, environment string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key)
			SELECT gen_random_uuid(), $1, t.id, $3, $4, '{"type":"object","required":["q"]}', 'low', 'reversible', ARRAY[$5], 'declared', $6, now(),
			'version-' || gen_random_uuid()::text FROM tools t WHERE t.name = $2`, tenant, name, ordinal, description, environment, mcpUser); err != nil {
			t.Fatal(err)
		}
	})
}

func mcpTools(t *testing.T, fx *pgFixture, tenant string) (context.Context, PostgresMCPTools) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, PostgresMCPTools{DB: fx.app}
}

// TestMCPToolsListsGrantedTools: List returns the live tools an active, open delegation to the agent names in the
// environment, each at its newest version allowed there and not held without an approval (its own description over
// the tool's), by name; a revoked, expired, not yet valid, other-environment or other-agent grant, a deleted tool, a
// tool with no version in the environment, a version held without an approval and another tenant's rows (also rows
// that cross tenants by name) are left out. Latest resolves the newest such version and reports a tool with none.
// Grants returns the chain of each active, open direct grant of the capability in the environment to the agent,
// root first, at most two.
func TestMCPToolsListsGrantedTools(t *testing.T) {
	fx := startPostgres(t)
	schema := json.RawMessage(`{"type":"object"}`)
	tool := func(name string, environments ...string) toolFixture {
		return toolFixture{Name: name, Description: "about " + name, JSONSchema: schema, BaseRisk: "low", Reversibility: "reversible", Environments: environments}
	}
	seedTools(t, fx.app, mcpTenant, []toolFixture{tool("kb.search", "staging"), tool("kb.alpha", "staging"), tool("kb.ci_only", "ci"),
		tool("kb.revoked", "staging"), tool("kb.expired", "staging"), tool("kb.future", "staging"), tool("kb.other_env", "staging"),
		tool("kb.other_agent", "staging"), tool("kb.deleted", "staging")})
	seedTools(t, fx.app, mcpOther, []toolFixture{tool("kb.foreign", "staging"), tool("kb.unregistered", "staging")})
	seedClassified(t, fx.app, mcpTenant, mcpHeld, "kb.held", "held", "low", "reversible")
	seedClassified(t, fx.app, mcpTenant, mcpPassed, "kb.approved", "held", "low", "reversible")
	approveClassification(t, fx, mcpTenant, "01980000-0000-7000-8000-00000000f0e3", mcpPassed, "kb.approved")
	addVersion(t, fx.app, mcpTenant, "kb.search", 2, "Search the knowledge base", "staging")
	addVersion(t, fx.app, mcpTenant, "kb.search", 3, "Search, ci build", "ci")
	now := time.Now().UTC()
	grant := func(tenant, id, grantee string, caps, envs []string, from, to time.Time) {
		seedGrant(t, fx.app, tenant, id, mcpUser, grantee, "", mcpUser, 1, caps, envs, from, to)
	}
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d1", mcpAgent, []string{"kb.search", "kb.alpha", "kb.ci_only", "kb.deleted", "kb.unregistered"},
		[]string{"staging", "ci"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d2", mcpAgent, []string{"kb.revoked"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d3", mcpAgent, []string{"kb.expired"}, []string{"staging"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d4", mcpAgent, []string{"kb.future"}, []string{"staging"}, now.Add(time.Hour), now.Add(2*time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d5", mcpAgent, []string{"kb.other_env"}, []string{"ci"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d6", mcpAgent2, []string{"kb.other_agent"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpOther, "01980000-0000-7000-8000-00000000f0d7", mcpAgent, []string{"kb.foreign"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpOther, "01980000-0000-7000-8000-00000000f0d8", mcpAgent, []string{"kb.other_agent"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0d9", mcpAgent, []string{"kb.alpha"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0da", mcpAgent, []string{"kb.held", "kb.approved"}, []string{"local"}, now.Add(-time.Hour), now.Add(time.Hour))
	grant(mcpTenant, "01980000-0000-7000-8000-00000000f0db", mcpAgent2, []string{"kb.chain"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	seedGrant(t, fx.app, mcpTenant, "01980000-0000-7000-8000-00000000f0dc", mcpAgent2, mcpAgent, "01980000-0000-7000-8000-00000000f0db", mcpUser, 2,
		[]string{"kb.chain"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	seedGrant(t, fx.app, mcpTenant, "01980000-0000-7000-8000-00000000f0dd", mcpAgent, mcpAgent3, "01980000-0000-7000-8000-00000000f0dc", mcpUser, 3,
		[]string{"kb.chain"}, []string{"staging"}, now.Add(-time.Hour), now.Add(time.Hour))
	inTenant(t, fx.app, mcpTenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, "UPDATE delegations SET state = 'revoked', revoked_at = now() WHERE id = '01980000-0000-7000-8000-00000000f0d2'"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE tools SET deleted_at = now() WHERE name = 'kb.deleted'"); err != nil {
			t.Fatal(err)
		}
	})

	ctx, tools := mcpTools(t, fx, mcpTenant)
	listed, err := tools.List(ctx, mcpAgent, "staging")
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, l := range listed {
		got += fmt.Sprintf("%s@%d=%s;", l.Name, l.ToolVersion, l.Description)
	}
	if want := "kb.alpha@1=about kb.alpha;kb.search@2=Search the knowledge base;"; got != want {
		t.Fatalf("List(staging) = %s, want %s", got, want)
	}
	if string(listed[1].InputSchema) != `{"type": "object", "required": ["q"]}` {
		t.Fatalf("kb.search@2 schema = %s", listed[1].InputSchema)
	}
	if listed, err = tools.List(ctx, mcpAgent, "ci"); err != nil || len(listed) != 2 || listed[0].Name != "kb.ci_only" || listed[1].Name != "kb.search" || listed[1].ToolVersion != 3 {
		t.Fatalf("List(ci) = %+v %v", listed, err)
	}
	if listed, err = tools.List(ctx, mcpAgent2, "staging"); err != nil || len(listed) != 1 || listed[0].Name != "kb.other_agent" {
		t.Fatalf("List(agent 2) = %+v %v", listed, err)
	}
	if listed, err = tools.List(ctx, mcpAgent, "local"); err != nil || len(listed) != 1 || listed[0].Name != "kb.approved" || listed[0].ToolVersion != 1 {
		t.Fatalf("List(local) = %+v %v, want only the approved held version", listed, err)
	}
	if _, err = tools.List(ctx, "not-a-uuid", "staging"); err == nil {
		t.Fatal("List accepted an agent id that is not a UUID")
	}
	for _, tc := range []struct {
		name, environment string
		want              int
		found             bool
	}{{"kb.search", "staging", 2, true}, {"kb.search", "ci", 3, true}, {"kb.ci_only", "staging", 0, false}, {"kb.deleted", "staging", 0, false},
		{"kb.foreign", "staging", 0, false}, {"kb.unregistered", "staging", 0, false}, {"kb.held", "local", 0, false}, {"kb.approved", "local", 1, true}} {
		if version, found, err := tools.Latest(ctx, tc.name, tc.environment); err != nil || version != tc.want || found != tc.found {
			t.Fatalf("Latest(%s, %s) = %d %v %v, want %d %v", tc.name, tc.environment, version, found, err, tc.want, tc.found)
		}
	}
	for _, tc := range []struct{ agent, capability, environment, want string }{
		{mcpAgent, "kb.search", "staging", "[[" + mcpUser + "]]"},
		{mcpAgent, "kb.alpha", "staging", "[[" + mcpUser + "] [" + mcpUser + "]]"},
		{mcpAgent, "kb.chain", "staging", "[[" + mcpUser + " " + mcpAgent2 + "]]"},
		{mcpAgent2, "kb.chain", "staging", "[[" + mcpUser + "]]"},
		{mcpAgent3, "kb.chain", "staging", "[[" + mcpUser + " " + mcpAgent2 + " " + mcpAgent + "]]"},
		{mcpAgent, "kb.revoked", "staging", "[]"},
		{mcpAgent, "kb.expired", "staging", "[]"},
		{mcpAgent, "kb.future", "staging", "[]"},
		{mcpAgent, "kb.other_env", "staging", "[]"},
		{mcpAgent, "kb.other_agent", "staging", "[]"},
		{mcpAgent, "kb.foreign", "staging", "[]"},
		{mcpAgent, "kb.search", "prod-saas", "[]"},
	} {
		if chains, err := tools.Grants(ctx, tc.agent, tc.capability, tc.environment); err != nil || fmt.Sprint(chains) != tc.want {
			t.Fatalf("Grants(%s, %s, %s) = %v %v, want %s", tc.agent[len(tc.agent)-4:], tc.capability, tc.environment, chains, err, tc.want)
		}
	}
	if _, err = tools.Grants(context.Background(), mcpAgent, "kb.search", "staging"); err == nil {
		t.Fatal("Grants without a tenant answered")
	}
	otherCtx, _ := mcpTools(t, fx, mcpOther)
	if listed, err = tools.List(otherCtx, mcpAgent, "staging"); err != nil || len(listed) != 1 || listed[0].Name != "kb.foreign" {
		t.Fatalf("List(other tenant) = %+v %v", listed, err)
	}
	if _, err = tools.List(context.Background(), mcpAgent, "staging"); err == nil {
		t.Fatal("List without a tenant answered")
	}
	if _, _, err = tools.Latest(context.Background(), "kb.search", "staging"); err == nil {
		t.Fatal("Latest without a tenant answered")
	}
	if _, err = (PostgresMCPTools{}).List(ctx, mcpAgent, "staging"); err == nil {
		t.Fatal("List without a database answered")
	}
}
