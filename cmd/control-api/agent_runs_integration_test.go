//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// end to end: the real control-api composition in a local configuration, with run
// taint on over a real Valkey and PostgreSQL 18.6 (every migration, RLS as tenancy_app). An agent's
// control-api bearer starts its own attached run, and the run's taint key is the one the Tool
// Gateway's run-taint stage reads (taint.ValkeyRunStore.Get).

type arResp struct {
	code int
	body string
}

func arDo(t *testing.T, base, method, path, body string, headers map[string]string) arResp {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return arResp{resp.StatusCode, string(raw)}
}

func arErrorV1(t *testing.T, name string, got arResp, status int, code, message string) {
	t.Helper()
	var body map[string]any
	if got.code != status || json.Unmarshal([]byte(got.body), &body) != nil || body["code"] != code || body["message"] != message {
		t.Fatalf("%s = %d %s, want %d %s %q", name, got.code, got.body, status, code, message)
	}
	for _, field := range []string{"id", "agent_version_id", "started_at", "state", "lease_until"} {
		if _, ok := body[field]; ok {
			t.Fatalf("%s refusal carries run field %s: %s", name, field, got.body)
		}
	}
}

// TestAgentStartedRunPassesTheRunTaintStage (F1, F10, F27, F29).
func TestAgentStartedRunPassesTheRunTaintStage(t *testing.T) {
	admin, _, app := cxPostgres(t)
	addr, password := startValkey(t)
	keys := newAgentKeys(t)
	const sponsor = "01900000-0000-7000-8000-0000000000d3"
	agentA, agentB, versionA, versionB := e2eID(t), e2eID(t), e2eID(t), e2eID(t)
	e2eInTenant(t, app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		digest := "sha256:" + strings.Repeat("a", 64)
		for _, a := range [][2]string{{agentA, versionA}, {agentB, versionB}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
				sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
				VALUES ($1,$2,$3,'attached','attached','enforce','optional',$4,true,$5,$5,$6)`, a[0], tenantA, "self-run-"+a[0], sponsor, now, "ar-agent-"+a[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
				VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, a[1], tenantA, a[0], digest, now, "ar-version-"+a[0]); err != nil {
				t.Fatal(err)
			}
		}
	})
	enablePacks(t, admin, tenantA, composedPackIDs()...)
	enablePacks(t, admin, tenantB, composedPackIDs()...)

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
	cfg.local = true
	cfg.runTaint, cfg.runLease = true, 30*time.Minute
	cfg.valkeyAddr, cfg.valkeyPassword = addr, password
	d := &deps{cfg: cfg, db: app, objects: &tenantObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}},
		ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved, policies: policies, risk: policies.riskMap,
		tele: tele, agents: keys.verifier(t), metrics: newCompositionMetrics(), inflight: &atomic.Int64{}}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(comp.handler)
	t.Cleanup(control.Close)
	store, err := taint.NewValkeyRunStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tokenA := keys.mint(t, "control-api", tenantA, agentA, 5*time.Minute)
	tokenB := keys.mint(t, "control-api", tenantA, agentB, 5*time.Minute)
	tokenOtherTenant := keys.mint(t, "control-api", tenantB, agentA, 5*time.Minute)
	runsA := "/v1/agents/" + agentA + "/runs"
	body := func(version string) string {
		return `{"agent_version_id":"` + version + `","purpose":"coding.agent","environment":"local"}`
	}
	runRows := func(tenant string) int {
		t.Helper()
		var n int
		if err := admin.QueryRow(`SELECT count(*) FROM agent_runs WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// 1. Agent A's own run: attached, with its lease, and its taint key started for the gateway.
	got := arDo(t, control.URL, http.MethodPost, runsA, body(versionA), agentHeaders(tokenA, "agent-guard-hook.run.1"))
	var run struct {
		ID         string     `json:"id"`
		Attached   bool       `json:"attached"`
		State      string     `json:"state"`
		StartedAt  time.Time  `json:"started_at"`
		LeaseUntil *time.Time `json:"lease_until"`
	}
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &run) != nil || !run.Attached || run.State != "running" ||
		run.LeaseUntil == nil || !run.LeaseUntil.Equal(run.StartedAt.Add(30*time.Minute)) {
		t.Fatalf("agent start = %d %s", got.code, got.body)
	}
	if current, err := store.Get(ctx, tenantA, run.ID); err != nil || len(current.Classes) != 0 || len(current.Labels) != 0 {
		t.Fatalf("run taint of the agent's run = %+v (%v), want a started empty taint", current, err)
	}
	var attached bool
	if err := admin.QueryRow(`SELECT attached FROM agent_runs WHERE id = $1`, run.ID).Scan(&attached); err != nil || !attached {
		t.Fatalf("run row attached = %v (%v)", attached, err)
	}
	var startedBy string
	if err := admin.QueryRow(`SELECT payload_redacted->>'started_by' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.start'`,
		tenantA).Scan(&startedBy); err != nil || startedBy != "agent" {
		t.Fatalf("start audit started_by = %q (%v)", startedBy, err)
	}

	// 2. Control: a run never started is lost to the gateway.
	if _, err := store.Get(ctx, tenantA, e2eID(t)); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("a run never started = %v, want ErrRunTaintLost", err)
	}

	// 3. Agent B's token on A's path: start and end are 404, and nothing is written.
	before := runRows(tenantA)
	arErrorV1(t, "B starts on A's path", arDo(t, control.URL, http.MethodPost, runsA, body(versionA), agentHeaders(tokenB, "agent-guard-hook.run.b")),
		404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	arErrorV1(t, "B ends A's run", arDo(t, control.URL, http.MethodPost, runsA+"/"+run.ID+"/end", `{"state":"succeeded"}`, agentHeaders(tokenB, "agent-guard-hook.end.b")),
		404, "ERROR_CODE_V1_NOT_FOUND", "not found")

	// 4. A token of tenant B naming agent A (the local issuer mints any pair): 404 for both, nothing written
	// in either tenant, A's run still running, and tenant B gets no run taint of A's run.
	arErrorV1(t, "tenant B starts on A's path", arDo(t, control.URL, http.MethodPost, runsA, body(versionA), agentHeaders(tokenOtherTenant, "agent-guard-hook.run.t2")),
		404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	arErrorV1(t, "tenant B ends A's run", arDo(t, control.URL, http.MethodPost, runsA+"/"+run.ID+"/end", `{"state":"succeeded"}`,
		agentHeaders(tokenOtherTenant, "agent-guard-hook.end.t2")), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if after := runRows(tenantA); after != before {
		t.Fatalf("refused starts wrote %d runs in tenant A", after-before)
	}
	if n := runRows(tenantB); n != 0 {
		t.Fatalf("refused starts wrote %d runs in tenant B", n)
	}
	var state string
	if err := admin.QueryRow(`SELECT state::text FROM agent_runs WHERE id = $1`, run.ID).Scan(&state); err != nil || state != "running" {
		t.Fatalf("agent A's run is %q after the refusals (%v)", state, err)
	}
	if _, err := store.Get(ctx, tenantB, run.ID); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("tenant B reading A's run taint = %v, want ErrRunTenantMismatch", err)
	}

	// 5. Agent A ends its run; reading it is still not an agent route.
	got = arDo(t, control.URL, http.MethodPost, runsA+"/"+run.ID+"/end", `{"state":"succeeded"}`, agentHeaders(tokenA, "agent-guard-hook.end.1"))
	if got.code != http.StatusOK || !strings.Contains(got.body, `"state":"succeeded"`) {
		t.Fatalf("agent end = %d %s", got.code, got.body)
	}
	arErrorV1(t, "agent reads its run", arDo(t, control.URL, http.MethodGet, runsA+"/"+run.ID, "", agentHeaders(tokenA, "")),
		403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")

	// 6. A person (local mock headers) still starts and ends a run of agent A.
	got = arDo(t, control.URL, http.MethodPost, runsA, `{"agent_version_id":"`+versionA+`","purpose":"coding.agent","environment":"local","attached":true}`,
		humanHeaders(tenantA, sponsor, "operator", "ar-person-start"))
	var personRun struct {
		ID string `json:"id"`
	}
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &personRun) != nil {
		t.Fatalf("person start = %d %s", got.code, got.body)
	}
	if got = arDo(t, control.URL, http.MethodPost, runsA+"/"+personRun.ID+"/end", `{"state":"succeeded"}`,
		humanHeaders(tenantA, sponsor, "operator", "ar-person-end")); got.code != http.StatusOK {
		t.Fatalf("person end = %d %s", got.code, got.body)
	}
}
