//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// end to end: the run relay's control-api half over real mutual TLS 1.3 (test SVIDs), the real
// composition with run taint on over Valkey and PostgreSQL (every migration, RLS as tenancy_app). tool-gw's
// SVID relays agent A's start and end; the relay row is the record of the attempt and the module row the
// record of the effect, and another agent's or tenant's run is never reached.

// relayCounts is what one tenant holds of the relay's and the module's writes.
type relayCounts struct {
	runs, moduleRows, relayRows, outbox int
}

func relayCountsOf(t *testing.T, admin *sql.DB, tenant string) relayCounts {
	t.Helper()
	var c relayCounts
	for _, q := range []struct {
		dst *int
		sql string
	}{
		{&c.runs, `SELECT count(*) FROM agent_runs WHERE tenant_id = $1`},
		{&c.moduleRows, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.agent.run.%'`},
		{&c.relayRows, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'control_api.agent_run_relay' AND outcome = 'attempted'`},
		{&c.outbox, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1`},
	} {
		if err := admin.QueryRow(q.sql, tenant).Scan(q.dst); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

type relayResp struct {
	code int
	body string
}

func relayCall(t *testing.T, f *svcFixture, c *http.Client, path, body string, header http.Header) relayResp {
	t.Helper()
	method := http.MethodPost
	if body == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return relayResp{resp.StatusCode, string(raw)}
}

// relayRefusal asserts an ErrorV1 refusal that carries no run field.
func relayRefusal(t *testing.T, name string, got relayResp, status int, code string) {
	t.Helper()
	var body map[string]any
	if got.code != status || json.Unmarshal([]byte(got.body), &body) != nil || body["code"] != code {
		t.Fatalf("%s = %d %s, want %d %s", name, got.code, got.body, status, code)
	}
	for _, field := range []string{"id", "agent_version_id", "started_at", "state", "lease_until"} {
		if _, ok := body[field]; ok {
			t.Fatalf("%s refusal carries run field %s: %s", name, field, got.body)
		}
	}
}

// TestRelayStartsTheAgentsOwnRun (F19, F20, F21, F39).
func TestRelayStartsTheAgentsOwnRun(t *testing.T) {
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
				VALUES ($1,$2,$3,'attached','attached','enforce','optional',$4,true,$5,$5,$6)`, a[0], tenantA, "relay-run-"+a[0], sponsor, now, "rr-agent-"+a[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
				VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, a[1], tenantA, a[0], digest, now, "rr-version-"+a[0]); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, tenant := range []string{tenantA, tenantB} {
		enablePacks(t, admin, tenant, composedPackIDs()...) // agp.core, agp.tools and agp.identity among them
	}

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
	allowlist := relayAllowlist(t)
	f := newSvcFixture(t, svcOptions{allowlist: allowlist, compose: func() (*composition, *deps, *entDriver) {
		cfg := keys.config()
		cfg.local = true
		cfg.runTaint, cfg.runLease = true, 30*time.Minute
		cfg.valkeyAddr, cfg.valkeyPassword = addr, password
		cfg.services = mustAllowlist(t, allowlist)
		d := &deps{cfg: cfg, db: app, objects: &tenantObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}},
			ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved, policies: policies, risk: policies.riskMap,
			tele: tele, agents: keys.verifier(t), metrics: newCompositionMetrics(), inflight: &atomic.Int64{}}
		comp, err := compose(d)
		if err != nil {
			t.Fatal(err)
		}
		return comp, d, nil
	}})
	store, err := taint.NewValkeyRunStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vk.Close() })
	ctx := context.Background()
	taintKeys := func() int {
		t.Helper()
		v, err := vk.Do(ctx, "KEYS", "taint:run:*")
		if err != nil {
			t.Fatal(err)
		}
		return len(v.Items)
	}
	tool := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: toolGwID}), nil)
	worker := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	relayed := func(tenant, agent, key string) http.Header {
		h := relayHeaders(tenant, agent)
		h.Set("Idempotency-Key", key)
		return h
	}
	body := func(version string) string {
		return `{"agent_version_id":"` + version + `","purpose":"coding.agent","environment":"local","attached":true}`
	}
	runsA, runsB := "/v1/agents/"+agentA+"/runs", "/v1/agents/"+agentB+"/runs"
	digest := sha256.Sum256([]byte(toolGwID))
	actor := "service:" + hex.EncodeToString(digest[:])
	// exactlyOneRelayRow asserts that a refused call left one relay row in tenant and nothing else anywhere.
	exactlyOneRelayRow := func(name, tenant string, beforeA, beforeB relayCounts, keysBefore int) {
		t.Helper()
		want := map[string]relayCounts{tenantA: beforeA, tenantB: beforeB}
		w := want[tenant]
		w.relayRows++
		want[tenant] = w
		for _, tn := range []string{tenantA, tenantB} {
			if got := relayCountsOf(t, admin, tn); got != want[tn] {
				t.Fatalf("%s: tenant %s holds %+v, want %+v", name, tn, got, want[tn])
			}
		}
		if n := taintKeys(); n != keysBefore {
			t.Fatalf("%s: taint keys %d -> %d", name, keysBefore, n)
		}
	}

	// 1. tool-gw relays A's start: 201 attached with the 30 m lease, the taint key started in T1, the relay
	// row (the attempt) and the module row (the effect) with one request id.
	got := relayCall(t, f, tool, runsA, body(versionA), relayed(tenantA, agentA, "agent-guard-hook.run.1"))
	var run struct {
		ID         string     `json:"id"`
		Attached   bool       `json:"attached"`
		State      string     `json:"state"`
		StartedAt  time.Time  `json:"started_at"`
		LeaseUntil *time.Time `json:"lease_until"`
	}
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &run) != nil || !run.Attached || run.State != "running" ||
		run.LeaseUntil == nil || !run.LeaseUntil.Equal(run.StartedAt.Add(30*time.Minute)) {
		t.Fatalf("relayed start = %d %s", got.code, got.body)
	}
	if current, err := store.Get(ctx, tenantA, run.ID); err != nil || len(current.Classes) != 0 {
		t.Fatalf("run taint of the relayed run = %+v (%v)", current, err)
	}
	var relayActor, outcome, group, agentID, relayRequest string
	if err := admin.QueryRow(`SELECT actor, outcome, payload_redacted->>'group', payload_redacted->>'agent_id', request_id FROM audit_events
		WHERE tenant_id = $1 AND action = 'control_api.agent_run_relay'`, tenantA).Scan(&relayActor, &outcome, &group, &agentID, &relayRequest); err != nil {
		t.Fatal(err)
	}
	// The audit writer redacts every UUID value of a payload (audit.Redact), so agent_id is present and
	// redacted; the row is bound to A's run by the request id it shares with the module row below.
	if relayActor != actor || outcome != "attempted" || group != agentRunRelayGroup || agentID != "[REDACTED]" {
		t.Fatalf("relay row = %s %s %s %s", relayActor, outcome, group, agentID)
	}
	var startedBy, moduleRequest string
	if err := admin.QueryRow(`SELECT payload_redacted->>'started_by', request_id FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.start'`,
		tenantA).Scan(&startedBy, &moduleRequest); err != nil || startedBy != "agent" || moduleRequest != relayRequest {
		t.Fatalf("module row started_by %q request %q, relay request %q (%v)", startedBy, moduleRequest, relayRequest, err)
	}

	// 2. The same key again: the same run, no new run or module row, one more relay row.
	beforeA, beforeB, keysBefore := relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB), taintKeys()
	got = relayCall(t, f, tool, runsA, body(versionA), relayed(tenantA, agentA, "agent-guard-hook.run.1"))
	var again struct {
		ID string `json:"id"`
	}
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &again) != nil || again.ID != run.ID {
		t.Fatalf("replayed start = %d %s", got.code, got.body)
	}
	exactlyOneRelayRow("replayed start", tenantA, beforeA, beforeB, keysBefore)

	// 3. Agent header B on A's path: 404, one relay row in T1, nothing else.
	beforeA, beforeB = relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "B on A's path", relayCall(t, f, tool, runsA, body(versionA), relayed(tenantA, agentB, "agent-guard-hook.run.b")), 404, "ERROR_CODE_V1_NOT_FOUND")
	exactlyOneRelayRow("B on A's path", tenantA, beforeA, beforeB, keysBefore)

	// 4. Tenant header T2 with agent A: 404 for start and end, one relay row in T2 for each.
	beforeA, beforeB = relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "T2 start", relayCall(t, f, tool, runsA, body(versionA), relayed(tenantB, agentA, "agent-guard-hook.run.t2")), 404, "ERROR_CODE_V1_NOT_FOUND")
	exactlyOneRelayRow("T2 start", tenantB, beforeA, beforeB, keysBefore)
	beforeB = relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "T2 end", relayCall(t, f, tool, runsA+"/"+run.ID+"/end", `{"state":"succeeded"}`, relayed(tenantB, agentA, "agent-guard-hook.end.t2")),
		404, "ERROR_CODE_V1_NOT_FOUND")
	exactlyOneRelayRow("T2 end", tenantB, beforeA, beforeB, keysBefore)
	runState := func() string {
		t.Helper()
		var state string
		if err := admin.QueryRow(`SELECT state::text FROM agent_runs WHERE id = $1`, run.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	if s := runState(); s != "running" {
		t.Fatalf("A's run is %q after the T2 calls", s)
	}
	if _, err := store.Get(ctx, tenantB, run.ID); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("T2 reading A's run taint = %v, want ErrRunTenantMismatch", err)
	}

	// 5. Agent B with A's key on B's own path: 409 with no run fields, one relay row in T1, nothing else.
	beforeA, beforeB = relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "B with A's key", relayCall(t, f, tool, runsB, body(versionB), relayed(tenantA, agentB, "agent-guard-hook.run.1")), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	exactlyOneRelayRow("B with A's key", tenantA, beforeA, beforeB, keysBefore)

	// 6. B ends A's run on B's path: 404, one relay row in T1, nothing else; A's run still running.
	beforeA, beforeB = relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "B ends A's run", relayCall(t, f, tool, runsB+"/"+run.ID+"/end", `{"state":"succeeded"}`, relayed(tenantA, agentB, "agent-guard-hook.end.b")),
		404, "ERROR_CODE_V1_NOT_FOUND")
	exactlyOneRelayRow("B ends A's run", tenantA, beforeA, beforeB, keysBefore)
	if s := runState(); s != "running" {
		t.Fatalf("A's run is %q after B's end", s)
	}

	// 7. A ends its run: 200 succeeded, ended_by agent, and a relay row.
	beforeA = relayCountsOf(t, admin, tenantA)
	got = relayCall(t, f, tool, runsA+"/"+run.ID+"/end", `{"state":"succeeded"}`, relayed(tenantA, agentA, "agent-guard-hook.end.1"))
	if got.code != http.StatusOK || !strings.Contains(got.body, `"state":"succeeded"`) {
		t.Fatalf("relayed end = %d %s", got.code, got.body)
	}
	var endedBy string
	if err := admin.QueryRow(`SELECT payload_redacted->>'ended_by' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.end'`,
		tenantA).Scan(&endedBy); err != nil || endedBy != "agent" {
		t.Fatalf("end row ended_by = %q (%v)", endedBy, err)
	}
	if after := relayCountsOf(t, admin, tenantA); after.relayRows != beforeA.relayRows+1 {
		t.Fatalf("relayed end wrote %d relay rows", after.relayRows-beforeA.relayRows)
	}

	// 8. The worker (no relay group) on the run route: 403, with no row at all.
	beforeA, beforeB = relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB)
	relayRefusal(t, "worker relays", relayCall(t, f, worker, runsA, body(versionA), relayed(tenantA, agentA, "agent-guard-hook.run.w")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if a, b := relayCountsOf(t, admin, tenantA), relayCountsOf(t, admin, tenantB); a != beforeA || b != beforeB {
		t.Fatalf("the refused worker wrote rows: %+v %+v", a, b)
	}

	// 9. tool-gw's agent header on a service route: 401.
	if got := relayCall(t, f, tool, goldPolicyOf, "", relayHeaders(tenantA, agentA)); got.code != http.StatusUnauthorized {
		t.Fatalf("tool-gw agent header on GET /v1/agents = %d %s", got.code, got.body)
	}
}
