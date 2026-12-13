//go:build integration

package kill

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// seedAgentVersions inserts (as the migration superuser) one agent of tenant with the given
// versions, ordinals from 1.
func seedAgentVersions(t *testing.T, f *fabric, tenant, agent string, versions ...string) {
	t.Helper()
	if _, err := f.pg.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode,
		observation_traces, sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'version-owner','hosted','hosted','enforce','off',$3,false,now(),now(),$4)`,
		agent, tenant, operatorID, "seed-agent-"+agent); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	for i, version := range versions {
		if _, err := f.pg.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest,
			config_digest, created_at, idempotency_key) VALUES ($1,$2,$3,$4,$5,$5,now(),$6)`,
			version, tenant, agent, i+1, digest, "seed-version-"+version); err != nil {
			t.Fatal(err)
		}
	}
}

func mustID(t *testing.T) string {
	t.Helper()
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestKillEngageVersionRecordsAgent: POST /v1/kill on an agent_version records the
// agent of the version in the tenant, returns it, stores it and publishes it, so a gateway denies
// the agent's other versions (version_unproven); a version unknown in the tenant (missing, or
// another tenant's) is 404 and a failed owner lookup 503, each with nothing recorded, audited or
// published; another scope records no agent; a replay of an unowned kill's key returns it unowned
// and a new key records the owner.
func TestKillEngageVersionRecordsAgent(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	agentOfA, va1, va2 := mustID(t), mustID(t), mustID(t)
	agentOfB, vb := mustID(t), mustID(t)
	seedAgentVersions(t, f, tenantA, agentOfA, va1, va2)
	seedAgentVersions(t, f, tenantB, agentOfB, vb)
	ctx := context.Background()

	versionBody := func(version string) string {
		return `{"scope":"agent_version","scope_id":"` + version + `","reason":"bad release"}`
	}
	decode := func(step string, raw []byte) KillRecord {
		t.Helper()
		var r KillRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("%s: body %s: %v", step, raw, err)
		}
		return r
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := f.pg.admin.QueryRow(`SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, tenantA).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	type state struct{ kills, audits, events int }
	snapshotVersion := func() int64 {
		t.Helper()
		snap, err := f.publisher.Current(ctx, tenantA)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Version
	}
	now := func() (state, int64) {
		return state{count("kill_records"), count("audit_events"), count("outbox_events")}, snapshotVersion()
	}
	columnAgent := func(id string) *string {
		t.Helper()
		var agent *string
		if err := f.pg.admin.QueryRow(`SELECT agent_id::text FROM kill_records WHERE id = $1`, id).Scan(&agent); err != nil {
			t.Fatal(err)
		}
		return agent
	}

	// 1. A version of agentOfA: 201 with agent_id, stored, published, enforced on another version.
	first := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-1"), versionBody(va1))
	if first.Code != 201 {
		t.Fatalf("1: %d %s", first.Code, first.Body.String())
	}
	k1 := decode("1", first.Body.Bytes())
	if k1.AgentID != agentOfA {
		t.Fatalf("1: body agent_id = %q, want %q", k1.AgentID, agentOfA)
	}
	if got := columnAgent(k1.ID); got == nil || *got != agentOfA {
		t.Fatalf("1: kill_records.agent_id = %v, want %s", got, agentOfA)
	}
	snap, err := f.publisher.Current(ctx, tenantA)
	if err != nil || len(snap.Entries) != 1 || snap.Entries[0].ID != k1.ID || snap.Entries[0].AgentID != agentOfA {
		t.Fatalf("1: published = %+v %v", snap.Entries, err)
	}
	d, err := f.gatewayPoller(t, t.TempDir()).Check(ctx, Subject{TenantID: tenantA, AgentID: agentOfA, AgentVersionID: va2})
	if err != nil || !d.Denied || !d.Unproven || d.KillID != k1.ID {
		t.Fatalf("1: gateway decision for another version = %+v %v", d, err)
	}

	// 2. The same request and key: the stored record, with its agent.
	replay := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-1"), versionBody(va1))
	if replay.Code != 200 || decode("2", replay.Body.Bytes()).AgentID != agentOfA {
		t.Fatalf("2: %d %s", replay.Code, replay.Body.String())
	}

	// 3. Another tenant's version, and an unknown one: 404, nothing recorded, audited or published.
	before, version := now()
	for i, unknown := range []string{vb, mustID(t)} {
		w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-3"+string(rune('a'+i))), versionBody(unknown))
		assertError(t, w, 404, "ERROR_CODE_V1_NOT_FOUND")
	}
	if after, v := now(); after != before || v != version {
		t.Fatalf("3: after the 404s %+v v%d, want %+v v%d", after, v, before, version)
	}

	// 4. Another scope records no agent.
	agentKill := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-4"),
		`{"scope":"agent","scope_id":"`+agentOfA+`","reason":"runaway"}`)
	if agentKill.Code != 201 || strings.Contains(agentKill.Body.String(), `"agent_id"`) {
		t.Fatalf("4: %d %s", agentKill.Code, agentKill.Body.String())
	}
	if got := columnAgent(decode("4", agentKill.Body.Bytes()).ID); got != nil {
		t.Fatalf("4: agent kill stored agent_id %s", *got)
	}

	// 5. An unowned kill (engaged before shared 0021) replays unowned; a new key records the owner.
	const legacyKey = "version-owner-5-legacy"
	reason := "bad release"
	scope, scopeID := string(ScopeAgentVersion), va2
	req, err := validateEngage(tenantA, EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pg.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id,
		created_at, idempotency_key, request_sha256) VALUES ($1,$2,'agent_version',$3,$4,$5,now(),$6,$7)`,
		KillID(tenantA, legacyKey), tenantA, va2, reason, operatorID, legacyKey, req.digest); err != nil {
		t.Fatal(err)
	}
	old := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", legacyKey), versionBody(va2))
	if old.Code != 200 || strings.Contains(old.Body.String(), `"agent_id"`) {
		t.Fatalf("5: replay of the unowned kill = %d %s", old.Code, old.Body.String())
	}
	again := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-5-new"), versionBody(va2))
	if again.Code != 201 || decode("5", again.Body.Bytes()).AgentID != agentOfA {
		t.Fatalf("5: new key = %d %s", again.Code, again.Body.String())
	}

	// 6. The owner lookup fails: 503, nothing recorded, audited or published.
	grant := func() {
		if _, err := f.pg.admin.Exec(`GRANT SELECT ON agent_versions TO tenancy_app`); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(grant)
	if _, err = f.pg.admin.Exec(`REVOKE SELECT ON agent_versions FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	before, version = now()
	failed := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-owner-6"), versionBody(va1))
	assertError(t, failed, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if after, v := now(); after != before || v != version {
		t.Fatalf("6: after the failed lookup %+v v%d, want %+v v%d", after, v, before, version)
	}
	grant()
}
