//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// TestChatCompletionsEndToEnd: on the real composition (PostgreSQL with RLS as tenancy_app,
// Valkey for the run taint, the spend cache and the replay cache, the local mock model), an agent starts
// its own run, takes the run token from the start answer, and completes a chat request with its bearer and
// that token: the audit row is linked to the run and its cost is on the run's ledger. The same
// Idempotency-Key answers the same body without a second ledger entry, byte for byte except created (the
// time of each answer, on control-api's real clock), and once the run has ended the token no longer
// completes anything.: a streamed request through control-api's whole chain (its writers flush and
// move deadlines) answers server-sent events ending in data: [DONE], is audited completed with one more ledger
// entry, and its keyed replay is the same events without a further entry.
func TestChatCompletionsEndToEnd(t *testing.T) {
	admin, _, app := cxPostgres(t)
	addr, password := startValkey(t)
	keys := newAgentKeys(t)
	const sponsor = "01900000-0000-7000-8000-0000000000d3"
	agent, version := e2eID(t), e2eID(t)
	e2eInTenant(t, app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		digest := "sha256:" + strings.Repeat("a", 64)
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'attached','attached','enforce','optional',$4,true,$5,$5,$6)`, agent, tenantA, "chat-"+agent, sponsor, now, "chat-agent-"+agent); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, version, tenantA, agent, digest, now, "chat-version-"+agent); err != nil {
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
	cfg.local = true
	cfg.runTaint, cfg.runLease = true, 30*time.Minute
	cfg.valkeyAddr, cfg.valkeyPassword = addr, password
	cfg.completion.gatewayMock = true
	_, keyFile, ringFile := runTokenFiles(t, runtoken.KeyActive, false)
	if err = loadRunTokenConfig(&cfg, func(k string) string {
		return map[string]string{envRunKeyFile: keyFile, envRunKeyringFile: ringFile, envRunTrustDomain: agentTD}[k]
	}); err != nil {
		t.Fatal(err)
	}
	d := &deps{cfg: cfg, db: app, objects: &tenantObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}},
		ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved, policies: policies, risk: policies.riskMap,
		tele: tele, agents: keys.verifier(t), metrics: newCompositionMetrics(), inflight: &atomic.Int64{}}
	b := &boot{}
	t.Cleanup(b.close)
	if err = d.composeCompletion(b); err != nil {
		t.Fatal(err)
	}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(comp.handler)
	t.Cleanup(control.Close)

	bearer := keys.mint(t, "control-api", tenantA, agent, 5*time.Minute)
	runs := "/v1/agents/" + agent + "/runs"
	started := arDo(t, control.URL, http.MethodPost, runs, `{"agent_version_id":"`+version+`","purpose":"coding.agent","environment":"local"}`,
		agentHeaders(bearer, "chat.run.1"))
	var run struct {
		ID       string `json:"id"`
		RunToken string `json:"run_token"`
	}
	if started.code != http.StatusCreated || json.Unmarshal([]byte(started.body), &run) != nil || run.RunToken == "" {
		t.Fatalf("agent start = %d %s", started.code, started.body)
	}
	send := func(key, body string) arResp {
		headers := map[string]string{"Authorization": "Bearer " + bearer, runtoken.Header: run.RunToken}
		if key != "" {
			headers[openai.IdempotencyHeader] = key
		}
		return arDo(t, control.URL, http.MethodPost, "/v1/chat/completions", body, headers)
	}
	chat := func(key string) arResp {
		return send(key, `{"model":"mock-echo","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hello"}]}`)
	}
	stream := func(key string) arResp {
		return send(key, `{"model":"mock-echo","messages":[{"role":"user","content":"hello"}],"stream":true,"stream_options":{"include_usage":true}}`)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := admin.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	linked := func(reason string) int {
		return count(`SELECT count(*) FROM agent_trail_events l JOIN audit_events e ON e.id = l.audit_event_id
			WHERE e.tenant_id = $1 AND e.action = 'agp.model.complete' AND e.payload_redacted->>'reason' = $2 AND l.agent_run_id = $3`, tenantA, reason, run.ID)
	}
	costs := func() int { return count(`SELECT count(*) FROM agp_sre_cost_events WHERE run_id = $1`, run.ID) }
	// withoutCreated is an answer with created zeroed, so two answers compare byte for byte otherwise.
	withoutCreated := func(r arResp) string {
		t.Helper()
		var answer openai.ChatCompletion
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &answer) != nil {
			t.Fatalf("answer = %d %s", r.code, r.body)
		}
		answer.Created = 0
		raw, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// 1. The agent's chat completion in its run.
	got := chat("")
	var answer openai.ChatCompletion
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &answer) != nil || answer.Model != "mock-echo" || len(answer.Choices) != 1 ||
		!strings.Contains(string(answer.Choices[0].Message), `"role":"assistant"`) || answer.Usage.TotalTokens == 0 {
		t.Fatalf("chat = %d %s", got.code, got.body)
	}
	if linked("completed") != 1 || costs() != 1 {
		t.Fatalf("audit rows linked to the run %d, cost entries %d", linked("completed"), costs())
	}
	// 2. The replay: the same answer, audited as replayed, no second ledger entry.
	first, second := chat("chat-retry-0123456789abcdef"), chat("chat-retry-0123456789abcdef")
	if withoutCreated(first) != withoutCreated(second) {
		t.Fatalf("replay:\n%d %s\n%d %s", first.code, first.body, second.code, second.body)
	}
	if linked("completed") != 2 || linked("replayed") != 1 || costs() != 2 {
		t.Fatalf("after the replay: completed %d, replayed %d, cost entries %d", linked("completed"), linked("replayed"), costs())
	}
	// 2b.: a streamed answer, then a keyed one and its replay.
	streamed := stream("")
	if streamed.code != http.StatusOK || !strings.HasPrefix(streamed.body, `data: {"id":"chatcmpl-`) ||
		!strings.Contains(streamed.body, `"object":"chat.completion.chunk"`) || !strings.Contains(streamed.body, `"finish_reason":"stop"`) ||
		!strings.Contains(streamed.body, `"choices":[],"usage":{"prompt_tokens":`) || !strings.HasSuffix(streamed.body, "data: [DONE]\n\n") {
		t.Fatalf("stream = %d %s", streamed.code, streamed.body)
	}
	if linked("completed") != 3 || costs() != 3 {
		t.Fatalf("after the stream: completed %d, cost entries %d", linked("completed"), costs())
	}
	keyed, again := stream("stream-retry-0123456789abcdef"), stream("stream-retry-0123456789abcdef")
	if keyed.code != http.StatusOK || dropCreated(keyed.body) != dropCreated(again.body) {
		t.Fatalf("stream replay:\n%s\n%s", keyed.body, again.body)
	}
	if linked("completed") != 4 || linked("replayed") != 2 || costs() != 4 {
		t.Fatalf("after the stream replay: completed %d, replayed %d, cost entries %d", linked("completed"), linked("replayed"), costs())
	}
	// 3. The run ends: its token completes nothing more.
	if ended := arDo(t, control.URL, http.MethodPost, runs+"/"+run.ID+"/end", `{"state":"succeeded"}`, agentHeaders(bearer, "chat.end.1")); ended.code != http.StatusOK {
		t.Fatalf("end = %d %s", ended.code, ended.body)
	}
	if got := chat(""); got.code != http.StatusNotFound {
		t.Fatalf("chat after the run ended = %d %s", got.code, got.body)
	}
}

// dropCreated is a streamed answer with every created member zeroed (each answer's own time).
func dropCreated(body string) string {
	return createdMember.ReplaceAllString(body, `"created":0`)
}

var createdMember = regexp.MustCompile(`"created":[0-9]+`)
