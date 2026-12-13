//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// TestRunTokenIssuedAtRunStart (F27, F39): end to end on the real control-api composition
// (PostgreSQL 18.6, every migration, RLS as tenancy_app), local configuration, run taint off: the agent's
// own start answer carries a run token that the gateways' verifier accepts for exactly that tenant, agent,
// version and run, bound to the agent's SVID; a person's start answer carries none.
func TestRunTokenIssuedAtRunStart(t *testing.T) {
	admin, _, app := cxPostgres(t)
	keys := newAgentKeys(t)
	const sponsor = "01900000-0000-7000-8000-0000000000d3"
	agentA, versionA := e2eID(t), e2eID(t)
	e2eInTenant(t, app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		digest := "sha256:" + strings.Repeat("a", 64)
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'attached','attached','enforce','optional',$4,true,$5,$5,$6)`, agentA, tenantA, "run-token-"+agentA, sponsor, now, "rt-agent-"+agentA); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, versionA, tenantA, agentA, digest, now, "rt-version-"+agentA); err != nil {
			t.Fatal(err)
		}
	})
	enablePacks(t, admin, tenantA, composedPackIDs()...)
	policies, err := loadPolicies(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := keys.config()
	cfg.local, cfg.runLease = true, 20*time.Minute
	_, keyFile, ringFile := runTokenFiles(t, runtoken.KeyActive, false)
	if err = loadRunTokenConfig(&cfg, func(k string) string {
		return map[string]string{envRunKeyFile: keyFile, envRunKeyringFile: ringFile, envRunTrustDomain: agentTD}[k]
	}); err != nil {
		t.Fatal(err)
	}
	d := &deps{cfg: cfg, db: app, objects: &tenantObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}},
		ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved, policies: policies, risk: policies.riskMap,
		tele: tele, agents: keys.verifier(t), metrics: newCompositionMetrics(), inflight: &atomic.Int64{}}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(comp.handler)
	t.Cleanup(control.Close)
	raw, err := os.ReadFile(ringFile)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := runtoken.NewVerifier(ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	runsA := "/v1/agents/" + agentA + "/runs"
	body := `{"agent_version_id":"` + versionA + `","purpose":"coding.agent","environment":"local"}`
	type answer struct {
		ID                string     `json:"id"`
		StartedAt         time.Time  `json:"started_at"`
		RunToken          string     `json:"run_token"`
		RunTokenExpiresAt *time.Time `json:"run_token_expires_at"`
	}
	start := func(headers map[string]string) (answer, http.Header) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, control.URL+runsA, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var a answer
		if resp.StatusCode != http.StatusCreated || json.NewDecoder(resp.Body).Decode(&a) != nil {
			t.Fatalf("start = %d", resp.StatusCode)
		}
		return a, resp.Header
	}
	check := func(name string, a answer) runtoken.Claims {
		t.Helper()
		claims, err := verifier.Verify(a.RunToken)
		if err != nil {
			t.Fatalf("%s: the run token does not verify: %v", name, err)
		}
		want := runtoken.Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: versionA, RunID: a.ID}
		if claims.Subject != want || claims.SPIFFEID != "spiffe://"+agentTD+"/tenant/"+tenantA+"/agent/"+agentA {
			t.Fatalf("%s: claims %+v", name, claims)
		}
		if exp := a.StartedAt.Add(20 * time.Minute).Truncate(time.Second); a.RunTokenExpiresAt == nil || !a.RunTokenExpiresAt.Equal(exp) || !claims.ExpiresAt.Equal(exp) {
			t.Fatalf("%s: expires %v (claims %v), want %v", name, a.RunTokenExpiresAt, claims.ExpiresAt, exp)
		}
		return claims
	}

	// 1. The agent's own run: a token for exactly this run, never cached.
	tokenA := keys.mint(t, "control-api", tenantA, agentA, 5*time.Minute)
	first, headers := start(agentHeaders(tokenA, "rt.run.1"))
	firstClaims := check("agent start", first)
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", headers.Get("Cache-Control"))
	}
	// 2. The idempotent replay: the same run, a fresh token with the same expiry.
	replay, _ := start(agentHeaders(tokenA, "rt.run.1"))
	if replay.ID != first.ID || check("replay", replay).ID == firstClaims.ID {
		t.Fatalf("replay %s token id %s", replay.ID, firstClaims.ID)
	}
	// 3. A person's start of the same agent gets none: the person could never present it.
	if person, _ := start(humanHeaders(tenantA, sponsor, "operator", "rt.person.1")); person.RunToken != "" || person.RunTokenExpiresAt != nil {
		t.Fatalf("a person's start answer carries a token")
	}
	// 4. Reading the run never shows a token.
	got := arDo(t, control.URL, http.MethodGet, runsA+"/"+first.ID, "", humanHeaders(tenantA, sponsor, "operator", ""))
	if got.code != http.StatusOK || strings.Contains(got.body, "run_token") {
		t.Fatalf("read = %d %s", got.code, got.body)
	}
	// 5. Once the run has ended, its replay answers without a token.
	if got = arDo(t, control.URL, http.MethodPost, runsA+"/"+first.ID+"/end", `{"state":"succeeded"}`, agentHeaders(tokenA, "rt.end.1")); got.code != http.StatusOK {
		t.Fatalf("end = %d %s", got.code, got.body)
	}
	if ended, _ := start(agentHeaders(tokenA, "rt.run.1")); ended.RunToken != "" || ended.RunTokenExpiresAt != nil {
		t.Fatalf("an ended run's replay carries a token")
	}
	if n := metricValue(t, d.metrics, "control_api_run_tokens_total", "result", "issued"); n != 2 {
		t.Fatalf("issued = %v, want 2 (the start and its replay)", n)
	}
}
