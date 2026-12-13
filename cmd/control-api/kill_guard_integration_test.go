//go:build integration

// control-api's kill guards over the tenant's live kill_records, through the composed
// control API against PostgreSQL and Valkey (Testcontainers).

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// kgInsertKill inserts a live kill into kill_records as the migration superuser and returns its id.
func kgInsertKill(t *testing.T, admin *sql.DB, tenant, scope, scopeID string) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,'kill guard test',$5,$6,$7,$8)`, id, tenant, scope, scopeID, principalA, time.Now().Add(-time.Minute).UTC(),
		"kg-"+id, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("insert kill: %v", err)
	}
	return id
}

func kgTenantCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// TestKillGuardAtControlAPIPoints: over the real kill reader, another tenant's kill
// refuses nothing; an agent kill refuses the agent's run starts (session and its own bearer) with no
// row and no audit row, and its attributed completions (403, kill_switch on the audit row, nothing
// spent), while unattributed completions go on; a tenant kill refuses unattributed completions too.
func TestKillGuardAtControlAPIPoints(t *testing.T) {
	keys := newAgentKeys(t)
	bearer := func(d *deps) { d.agents, d.cfg.plaintextBearer = keys.verifier(t), true }
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.gatewayMock = true }), bearer)
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenantA, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
		t.Fatal(err)
	}
	v := fx.version(t, "kill-guard", nil)
	const path = "/api/v1/model-gateway/completions"
	idem := 0
	complete := func(trace, extra string) itResp {
		idem++
		body := fmt.Sprintf(`{"purpose":"evaluate","classification":["internal"],"model":"%s","prompt_ref":"prompts/demo.txt","idempotency_key":"kg-%d","trace_id":"%s"%s}`,
			mockModelName, idem, trace, extra)
		return fx.call(t, http.MethodPost, path, body, sessionA, csrfA, "")
	}
	attributedTo := func(run string) string { return `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + run + `"` }
	reasonOf := func(trace string) (outcome, reason string) {
		t.Helper()
		if err := fx.admin.QueryRow(`SELECT outcome, payload_redacted->>'reason' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.model.complete'
			AND trace_id = $2`, tenantA, trace).Scan(&outcome, &reason); err != nil {
			t.Fatalf("audit row of %s: %v", trace, err)
		}
		return outcome, reason
	}
	budgetKey := modelgw.BudgetKey("", tenantA)
	spent := func() string { return fmt.Sprint(valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "GET", budgetKey)) }
	selfStart := func(key string) (int, map[string]any) {
		t.Helper()
		token := keys.mint(t, "control-api", tenantA, fx.agentID, 5*time.Minute)
		r, err := http.NewRequest(http.MethodPost, fx.srv.URL+"/v1/agents/"+fx.agentID+"/runs",
			strings.NewReader(`{"agent_version_id":"`+v.id+`","purpose":"`+aePurpose+`","environment":"`+aeEnv+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		return resp.StatusCode, body
	}

	// 1. A tenant kill of tenant B refuses nothing in tenant A.
	kgInsertKill(t, fx.admin, tenantB, "tenant", tenantB)
	run := fx.startAttached(t, v.id, "kg-start-1")
	if got := complete("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", attributedTo(run)); got.code != http.StatusOK {
		t.Fatalf("attributed completion under tenant B's kill = %d %s", got.code, got.body)
	}
	if code, body := selfStart("kg-self-1"); code != http.StatusCreated {
		t.Fatalf("the agent's own start under tenant B's kill = %d %v", code, body)
	}

	// 2. An agent kill on the agent in tenant A.
	kgInsertKill(t, fx.admin, tenantA, "agent", fx.agentID)
	runs, starts := fx.runs(t, v.id), fx.audits(t, "agp.agent.run.start")
	got := fx.start(t, v.id, "kg-start-2")
	if got.code != http.StatusForbidden || !strings.Contains(got.body, `"ERROR_CODE_V1_PERMISSION_DENIED"`) {
		t.Fatalf("killed agent's run start = %d %s", got.code, got.body)
	}
	if fx.runs(t, v.id) != runs || fx.audits(t, "agp.agent.run.start") != starts {
		t.Fatalf("refused start wrote runs %d -> %d, audit rows %d -> %d", runs, fx.runs(t, v.id), starts, fx.audits(t, "agp.agent.run.start"))
	}
	if code, body := selfStart("kg-self-2"); code != http.StatusForbidden || body["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" || fx.runs(t, v.id) != runs {
		t.Fatalf("killed agent's own start = %d %v, runs %d -> %d", code, body, runs, fx.runs(t, v.id))
	}
	budget := spent()
	const killedTrace = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
	if got = complete(killedTrace, attributedTo(run)); got.code != http.StatusForbidden {
		t.Fatalf("killed agent's completion = %d %s", got.code, got.body)
	}
	if outcome, reason := reasonOf(killedTrace); outcome != "failed" || reason != kill.ReasonKillSwitch {
		t.Fatalf("killed completion audit outcome=%s reason=%s", outcome, reason)
	}
	if spent() != budget {
		t.Fatalf("killed completion spent: budget %s -> %s", budget, spent())
	}
	if got = complete("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3", ""); got.code != http.StatusOK {
		t.Fatalf("unattributed completion under an agent kill = %d %s", got.code, got.body)
	}

	// 3. A tenant kill of tenant A refuses unattributed completions.
	kgInsertKill(t, fx.admin, tenantA, "tenant", tenantA)
	const tenantTrace = "a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4"
	if got = complete(tenantTrace, ""); got.code != http.StatusForbidden {
		t.Fatalf("unattributed completion under a tenant kill = %d %s", got.code, got.body)
	}
	if outcome, reason := reasonOf(tenantTrace); outcome != "failed" || reason != kill.ReasonKillSwitch {
		t.Fatalf("tenant-killed completion audit outcome=%s reason=%s", outcome, reason)
	}
}

// TestAgentOfVersionTenantBound: the runtime's production agent lookup reads the version's
// agent under tenant RLS: the tenant's own version answers its agent, another tenant's version is
// runtime.ErrNotFound, and no tenant or no database is runtime.ErrUnavailable.
func TestAgentOfVersionTenantBound(t *testing.T) {
	fx := newRunTaintFx(t, false)
	v := fx.version(t, "agent-of", nil)
	fx.d.killAgentOf = nil
	agentOf := fx.d.agentOfVersion()
	otherAgent, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	otherVersion, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fx.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
		qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1,$2,'kg_other_agent','hosted','hosted','enforce','required',$3,true,now(),now(),'kg-other-agent')`,
		otherAgent, tenantB, itAdminB); err != nil {
		t.Fatal(err)
	}
	if _, err = fx.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,1,$4,$4,now(),'kg-other-version')`, otherVersion, tenantB, otherAgent, "sha256:"+strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	ctxA := kgTenantCtx(t, tenantA)
	if got, err := agentOf(ctxA, types.AgentVersionID(v.id)); err != nil || string(got) != fx.agentID {
		t.Fatalf("(a) own version = %q, %v; want %s", got, err, fx.agentID)
	}
	if got, err := agentOf(ctxA, types.AgentVersionID(otherVersion)); !errors.Is(err, runtime.ErrNotFound) || got != "" {
		t.Fatalf("(b) tenant B's version under tenant A = %q, %v; want runtime.ErrNotFound", got, err)
	}
	if _, err := agentOf(context.Background(), types.AgentVersionID(v.id)); !errors.Is(err, runtime.ErrUnavailable) {
		t.Fatalf("(c) no tenant = %v; want runtime.ErrUnavailable", err)
	}
	if _, err := (&deps{}).agentOfVersion()(ctxA, types.AgentVersionID(v.id)); !errors.Is(err, runtime.ErrUnavailable) {
		t.Fatalf("(d) no database = %v; want runtime.ErrUnavailable", err)
	}
}

// TestKillStartGuardReadsOnStartTx: the run-start guard reads the kills on the start's own
// transaction: over a one-connection pool whose connection that transaction holds, it decides (nil, then
// agent.ErrForbidden under an agent kill) instead of waiting for, or failing to get, a second connection.
func TestKillStartGuardReadsOnStartTx(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	one := openAppPool(t, appDSN)
	one.SetMaxOpenConns(1)
	d := &deps{db: one}
	ctxA := kgTenantCtx(t, tenantA)
	subjectAgent, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	in := agent.StartGuardInput{TenantID: tenantA, AgentID: types.AgentID(subjectAgent), AgentVersionID: "01900000-0000-7000-8000-0000000a9e21",
		Purpose: "evaluate", Environment: "ci"}
	check := func(step string) error {
		t.Helper()
		tx, err := one.BeginTx(ctxA, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctxA, tx); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- d.killStartGuard()(ctxA, tx, in) }()
		select {
		case err = <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the run-start guard blocked on the held one-connection pool past the test's 5 s deadline", step)
			return nil
		}
	}
	if err = check("no kill"); err != nil {
		t.Fatalf("no kill = %v, want nil", err)
	}
	kgInsertKill(t, admin, tenantA, "agent", subjectAgent)
	if err = check("agent kill"); !errors.Is(err, agent.ErrForbidden) {
		t.Fatalf("agent kill = %v, want agent.ErrForbidden", err)
	}
}
