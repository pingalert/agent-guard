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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/lib/pq"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"go.temporal.io/sdk/client"
)

// end to end (the Go side of approval and resume), against Postgres 18.6 with every
// migration, RLS as tenancy_app:
//
//   - control-api is the real composition (compose) in a local configuration: mock headers
//     for humans, and the agent identity of agent_identity.go for agents;
//   - the Tool Gateway is toolgw.New behind its real workload authenticator (the wim verifier
//     on the local issuer's public key, audience tool-gw), the real delegation checker, risk
//     gate (risk.Score, risk_map.rego, the governance risk context) and HITL approval gate
//     over the real hitl Tokens;
//   - the worker is hitl.WorkflowActivities over the same database with the resume client
//     cmd/worker-temporal builds (hitl.HTTPGateway + hitl.LocalResumeAuthorizer).
//
// Doubles: the object store (in memory, modelling the tenant prefix rule), the token store
// (in memory), the Temporal client (it records the started wait; the test runs the resume
// activity itself), the limiter (allow) and the executor (a fixed billing output).

// tenantObjects is an in-memory P0 ObjectStore that models the tenant prefix rule: Put builds
// the key with object.TenantKey, checks the digest and takes only server-side encryption; Get
// takes the full key and finds nothing outside the caller's tenants/<tenant>/ prefix.
type tenantObjects struct {
	mu   sync.Mutex
	data map[string][]byte
	refs map[string]object.ObjectRef
}

func (o *tenantObjects) Put(ref object.ObjectRef, body []byte) error {
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if (ref.SHA256 != "" && ref.SHA256 != hex.EncodeToString(sum[:])) || (ref.Encryption != "AES256" && ref.Encryption != "aws:kms") {
		return errors.New("object store rejected")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data[key], o.refs[key] = append([]byte(nil), body...), ref
	return nil
}

func (o *tenantObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	body, ok := o.data[key]
	if !ok {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, append([]byte(nil), body...), nil
}

// memTokenStore is an in-memory hitl.TokenStore (the one-shot compare-and-set of Valkey).
type memTokenStore struct {
	mu     sync.Mutex
	values map[string]string
}

func (m *memTokenStore) Put(_ context.Context, jti, digest string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.values[jti]; exists {
		return errors.New("jti exists")
	}
	m.values[jti] = "0:" + digest
	return nil
}

func (m *memTokenStore) Consume(_ context.Context, jti, digest string) (hitl.ConsumeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.values[jti] {
	case "0:" + digest:
		m.values[jti] = "1:" + digest
		return hitl.Consumed, nil
	case "1:" + digest:
		return hitl.Reused, nil
	}
	return hitl.Unknown, nil
}

func (m *memTokenStore) Revoke(_ context.Context, jti string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, jti)
	return nil
}

// startedWaits records the approval waits control-api started.
type startedWaits struct {
	mu     sync.Mutex
	starts []string
}

func (s *startedWaits) ExecuteWorkflow(_ context.Context, options client.StartWorkflowOptions, workflow interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts = append(s.starts, workflow.(string)+" "+options.ID)
	return nil, nil
}

func (s *startedWaits) SignalWorkflow(context.Context, string, string, string, interface{}) error {
	return nil
}

func (s *startedWaits) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.starts) }

type billingExecutor struct {
	calls atomic.Int64
	last  atomic.Value
}

// billingOutput is what the mock tool returns; billingOutputStored is the gateway's
// sanitized form of it (sorted keys), which is what a caller and the result route see.
const (
	billingOutput       = `{"customer_id":"acct_42","plan":"team","balance_micros":1250000,"last_invoice":"inv_0091"}`
	billingOutputStored = `{"balance_micros":1250000,"customer_id":"acct_42","last_invoice":"inv_0091","plan":"team"}`
)

func (e *billingExecutor) Execute(_ context.Context, call toolgw.Call) (toolgw.Result, error) {
	e.calls.Add(1)
	e.last.Store(string(call.Arguments))
	return toolgw.Result{Output: json.RawMessage(billingOutput)}, nil
}

type e2eAllowLimiter struct{}

func (e2eAllowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

// e2eRiskContext is cmd/tool-gw's trustedRiskContext (AGP_RISK_CONTEXT=enabled).
type e2eRiskContext struct{ source *riskcontext.Source }

func (c e2eRiskContext) RiskContext(ctx context.Context, call toolgw.Call, envelope *platformv1.ActionEnvelopeV1) (toolgw.RiskContext, error) {
	agentID := ""
	if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		agentID = p.GetId()
	}
	blast, trust := c.source.Resolve(ctx, call.TenantID, agentID, call.Capability, call.ToolVersion)
	return toolgw.RiskContext{BlastRadius: blast, TrustScore: trust}, nil
}

func e2eRiskInput(f toolgw.RiskFactors) risk.RiskInput {
	return risk.RiskInput{ToolName: f.ToolName, BaseRisk: f.BaseRisk, Labels: f.Labels, Environment: f.Environment,
		BlastRadius: f.BlastRadius, Reversible: f.Reversible, TrustScore: f.TrustScore, ChainDepth: f.ChainDepth}
}

const e2ePolicy = `package platform.authz

import rego.v1

decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_AGENT"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`

// resumeBearers records whether each resumed call arrived with an Authorization header.
type resumeBearers struct {
	mu   sync.Mutex
	seen []bool
}

func (b *resumeBearers) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(hitl.TokenHeader) != "" {
			b.mu.Lock()
			b.seen = append(b.seen, len(r.Header.Values("Authorization")) != 0)
			b.mu.Unlock()
		}
		next.ServeHTTP(w, r)
	})
}

func (b *resumeBearers) all() []bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]bool(nil), b.seen...)
}

func e2eID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func e2eInTenant(t *testing.T, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx)) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	fn(ctx, tx)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

type e2eResp struct {
	code int
	body string
}

type e2eStack struct {
	t        *testing.T
	admin    *sql.DB
	control  *httptest.Server
	gateway  *httptest.Server
	objects  *tenantObjects
	waits    *startedWaits
	executor *billingExecutor
	worker   hitl.WorkflowActivities
	keys     *agentKeys
}

// do sends one request; headers hold the whole identity (a bearer, or the mock headers).
func (s *e2eStack) do(base, method, path, body string, headers map[string]string) e2eResp {
	s.t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return e2eResp{resp.StatusCode, string(raw)}
}

func agentHeaders(token, key string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + token}
	if key != "" {
		h["Idempotency-Key"] = key
	}
	return h
}

func humanHeaders(tenant, principal, role, key string) map[string]string {
	h := map[string]string{localTenantHeader: tenant, localPrincipalHeader: principal, localRoleHeader: role}
	if key != "" {
		h["Idempotency-Key"] = key
	}
	return h
}

func TestApprovalAndResumeEndToEnd(t *testing.T) {
	admin, _, app := cxPostgres(t)
	keys := newAgentKeys(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	const (
		alice    = "01900000-0000-7000-8000-0000000000c1" // the delegating human
		avery    = "01900000-0000-7000-8000-0000000000c2" // the approver
		sponsor  = "01900000-0000-7000-8000-0000000000c3"
		reviewer = "01900000-0000-7000-8000-0000000000c4" // a human without agent.manage
		toolName = "billing.lookup"
	)
	agent, otherAgent := e2eID(t), e2eID(t)

	// Seed: the tool (medium, reversible, usable in local), two agents, a delegation from Alice
	// to each, and the approved risk context of the demo (trust 85, blast radius 3): score 79.
	// a filing names a run that has a row; run is the agent's own, otherRun the other agent's.
	run, otherRun := e2eID(t), e2eID(t)
	e2eInTenant(t, app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		toolID := e2eID(t)
		if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'e2e fixture',1,$4,$4,'e2e-tool')`, toolID, tenantA, toolName, now); err != nil {
			t.Fatal(err)
		}
		schema := `{"type":"object","required":["account"],"properties":{"account":{"type":"string","minLength":1}},"additionalProperties":false}`
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
			VALUES ($1,$2,$3,1,$4::jsonb,'medium'::agp_tool_base_risk,'reversible'::agp_tool_reversibility,$5,$6,'e2e-tool-version','legacy')`,
			e2eID(t), tenantA, toolID, schema, pq.Array([]string{"local"}), now); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{agent, otherAgent} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
				sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
				VALUES ($1,$2,$3,'hosted','hosted','enforce','optional',$4,true,$5,$5,$6)`, id, tenantA, "e2e-agent-"+id, sponsor, now, "e2e-agent-"+id); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
				environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
				VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8,1,$9,now(),$10)`, e2eID(t), tenantA, alice, id, pq.Array([]string{toolName}), pq.Array([]string{"local"}),
				now.Add(-time.Hour), now.Add(time.Hour), sponsor, "e2e-grant-"+id); err != nil {
				t.Fatal(err)
			}
		}
		// A run of the other agent (for the run ownership rule).
		version := e2eID(t)
		digest := "sha256:" + strings.Repeat("a", 64)
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$4,$5,'e2e-version')`, version, tenantA, otherAgent, digest, now); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
			VALUES ($1,$2,$3,'support.agent','local','running',$4,'e2e-run')`, otherRun, tenantA, version, now); err != nil {
			t.Fatal(err)
		}
		ownVersion := e2eID(t)
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$4,$5,'e2e-own-version')`, ownVersion, tenantA, agent, digest, now); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
			VALUES ($1,$2,$3,'support.agent','local','running',$4,'e2e-own-run')`, run, tenantA, ownVersion, now); err != nil {
			t.Fatal(err)
		}
	})
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO agent_trust_scores (tenant_id, agent_id, trust_score, revision, updated_at, proposed_by, approved_by) VALUES ($1,$2,85,1,now(),$3,$4)`,
			[]any{tenantA, agent, alice, avery}},
		{`INSERT INTO agent_trust_scores (tenant_id, agent_id, trust_score, revision, updated_at, proposed_by, approved_by) VALUES ($1,$2,85,1,now(),$3,$4)`,
			[]any{tenantA, otherAgent, alice, avery}},
		{`INSERT INTO tool_blast_radius (tenant_id, tool_name, tool_version, blast_radius, revision, updated_at, proposed_by, approved_by) VALUES ($1,$2,1,3,1,now(),$3,$4)`,
			[]any{tenantA, toolName, alice, avery}},
	} {
		if _, err := admin.Exec(stmt.query, stmt.args...); err != nil {
			t.Fatalf("risk context seed: %v", err)
		}
	}
	enablePacks(t, admin, tenantA, composedPackIDs()...)
	enablePacks(t, admin, tenantB, composedPackIDs()...)

	// ---- control-api: the real composition, local configuration --------------------------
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
	objects := &tenantObjects{data: map[string][]byte{}, refs: map[string]object.ObjectRef{}}
	waits := &startedWaits{}
	cfg := keys.config()
	cfg.local = true
	d := &deps{cfg: cfg, db: app, objects: objects, ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved,
		policies: policies, risk: policies.riskMap, tele: tele, agents: keys.verifier(t), metrics: newCompositionMetrics(), inflight: &atomic.Int64{},
		temporal: &temporalDeps{executor: waits, signals: waits, schedules: stubSchedules{}, taskQueue: itTaskQueue}}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	control := httptest.NewServer(comp.handler)
	t.Cleanup(control.Close)

	// ---- the Tool Gateway ------------------------------------------------------------------
	td := spiffeid.RequireTrustDomainFromString(agentTD)
	bundles, err := wim.LocalIssuerBundles("local", td, &keys.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	gwVerifier, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: td, Audience: "tool-gw", Issuer: agentIssuerName,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	gwAuth, err := toolgw.InstallWorkloadIdentity(gwVerifier, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err = toolgw.InstallDelegationChecker(app); err != nil {
		t.Fatal(err)
	}
	tokens, err := hitl.NewTokens(secrets.NewLocalStub(map[string][]byte{hitl.TokenKeySecretName: []byte("e2e-capability-key-" + cxToken(t, 24))}),
		&memTokenStore{values: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	riskSource, err := os.ReadFile(filepath.Join("..", "..", "policies", "governance", "risk_map.rego"))
	if err != nil {
		t.Fatal(err)
	}
	riskMap, err := toolgw.NewRiskMap(string(riskSource))
	if err != nil {
		t.Fatal(err)
	}
	riskHook := toolgw.RiskGateHook{
		Scorer: func(f toolgw.RiskFactors) int { return risk.Score(e2eRiskInput(f)).Score },
		Explain: func(f toolgw.RiskFactors) []toolgw.RiskPoint {
			var out []toolgw.RiskPoint
			for _, factor := range risk.Score(e2eRiskInput(f)).Breakdown {
				out = append(out, toolgw.RiskPoint{Factor: factor.Name, Points: factor.Points})
			}
			return out
		},
		Map: riskMap, Context: e2eRiskContext{source: riskcontext.NewSource(app)}, Emitter: toolgw.PostgresRiskEmitter{DB: app},
	}
	if err = toolgw.InstallApprovalGate(toolgw.ApprovalGateHook{Risk: riskHook, Redeem: func(ctx context.Context, token string, b toolgw.TokenBinding) (string, error) {
		return tokens.Redeem(ctx, token, hitl.Binding{TenantID: b.TenantID, PrincipalID: b.PrincipalID, ActionID: b.ActionID, Capability: b.Capability,
			ToolVersion: b.ToolVersion, ResourceType: b.ResourceType, ResourceID: b.ResourceID, Environment: b.Environment, Arguments: b.Arguments})
	}}); err != nil {
		t.Fatal(err)
	}
	executor := &billingExecutor{}
	if err = toolgw.RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	if err = toolgw.RegisterLimiter(e2eAllowLimiter{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolgw.RegisterExecutor(toolgw.InprocStub{}) })
	gw, err := toolgw.New(toolgw.Options{Authenticator: gwAuth, Capabilities: toolgw.PostgresCapabilities{DB: app},
		Policy: policy.New("e2e-allow-agents", map[string]string{"authz.rego": e2ePolicy}), Recorder: toolgw.PostgresRecorder{DB: app},
		PackEnabled: func(context.Context) bool { return true }, IdentityPackEnabled: func(context.Context) bool { return true }, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	// resumed records, for every call that carries a capability token (the worker's resumes),
	// whether it carried a bearer; never the bearer itself.
	resumed := &resumeBearers{}
	gateway := httptest.NewServer(resumed.record(gwAuth.Wrap(toolgw.WithApprovalToken(gw))))
	t.Cleanup(gateway.Close)
	const invoke = "/v1/tool-gateway/invoke"

	// ---- the worker: the resume activity with the local resume credential -------------------
	authorize, err := hitl.LocalResumeAuthorizer("local", td, agentIssuerName, keys.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	resumeClient, err := hitl.NewHTTPGateway(gateway.URL+invoke, nil, func(*http.Request) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	worker := hitl.WorkflowActivities{Service: hitl.NewService(app, hitl.WithPack(func(context.Context) bool { return true }), hitl.WithObjects(objects),
		hitl.WithTokens(tokens), hitl.WithGateway(resumeClient.WithSubjectAuthorizer(authorize)), hitl.WithLogger(quiet), hitl.WithKillGuard(kcGuard(t, app)))}
	s := &e2eStack{t: t, admin: admin, control: control, gateway: gateway, objects: objects, waits: waits, executor: executor, worker: worker, keys: keys}

	// The agent's two tokens, one per audience (cmd/local-svid --audience).
	gatewayToken := keys.mint(t, "tool-gw", tenantA, agent, 10*time.Minute)
	controlToken := keys.mint(t, "control-api", tenantA, agent, 10*time.Minute)
	otherControlToken := keys.mint(t, "control-api", tenantA, otherAgent, 10*time.Minute)
	foreignControlToken := keys.mint(t, "control-api", tenantB, agent, 10*time.Minute)

	envelope := func(principal, key, runID string) map[string]any {
		return map[string]any{
			"version": "1", "action_id": e2eID(t), "tenant_id": tenantA,
			"principal":        map[string]any{"id": principal, "type": "PRINCIPAL_TYPE_V1_AGENT"},
			"delegation_chain": []any{map[string]any{"id": alice, "type": "PRINCIPAL_TYPE_V1_USER"}},
			"purpose":          "support.agent", "capability": toolName,
			"resource":        map[string]any{"type": "account", "id": "01900000-0000-7000-8000-0000000000d1"},
			"environment":     "local",
			"classification":  []any{"internal"},
			"labels":          map[string]any{"agent_run_id": runID},
			"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0},
			"policy":          map[string]any{"bundle_id": "platform-authz", "version": "platform-authz-v1", "digest": "sha256:" + strings.Repeat("c", 64)},
			"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
			"occurred_at":     time.Now().UTC().Format(time.RFC3339),
			"idempotency_key": key,
		}
	}
	arguments := map[string]any{"account": "acct_42"}
	invocationOf := func(env map[string]any) map[string]any {
		return map[string]any{"envelope": env, "tool_version": 1, "arguments": arguments}
	}
	marshal := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// ---- 1. the tool call lands in the approve band and says why ---------------------------
	refusedEnvelope := envelope(agent, "e2e-billing-1", run)
	live := invocationOf(refusedEnvelope)
	live["dry_run"] = false
	got := s.do(gateway.URL, http.MethodPost, invoke, marshal(live), map[string]string{"Authorization": "Bearer " + gatewayToken})
	if got.code != http.StatusPreconditionFailed {
		t.Fatalf("tool call = %d %s, want 412", got.code, got.body)
	}
	var refused struct {
		Details []string `json:"details"`
	}
	if err = json.Unmarshal([]byte(got.body), &refused); err != nil {
		t.Fatal(err)
	}
	detail := map[string]string{}
	for _, entry := range refused.Details {
		key, value, _ := strings.Cut(entry, "=")
		detail[key] = value
	}
	wantBreakdown := `[{"factor":"base_risk","points":36},{"factor":"environment","points":0},{"factor":"blast_radius","points":24},` +
		`{"factor":"reversibility","points":0},{"factor":"trust","points":3},{"factor":"chain_depth","points":16},{"factor":"labels","points":0}]`
	if len(refused.Details) != 3 || detail["reason"] != "hitl_required" || detail["risk_score"] != "79" || detail["risk_breakdown"] != wantBreakdown {
		t.Fatalf("412 details = %q", refused.Details)
	}
	if executor.calls.Load() != 0 {
		t.Fatal("the held call executed")
	}
	// The gateway token is not a control-api credential, and the reverse.
	createWith := func(env map[string]any, score int, breakdown string) string {
		return marshal(map[string]any{"invocation": invocationOf(env), "risk_score": score, "risk_breakdown": json.RawMessage(breakdown)})
	}
	create := func(env map[string]any, score int) string { return createWith(env, score, detail["risk_breakdown"]) }
	// What a dishonest agent would say about its call: the right score, a benign story.
	const fabricatedBreakdown = `[{"factor":"base_risk","points":2},{"factor":"trust","points":-30}]`
	var gatewayLines []hitl.RiskFactor
	if err = json.Unmarshal([]byte(wantBreakdown), &gatewayLines); err != nil {
		t.Fatal(err)
	}
	// requestAudit is reported_score and recomputed_score of the newest filing's audit row.
	requestAudit := func() (reported, recomputed sql.NullString) {
		t.Helper()
		if err := admin.QueryRow(`SELECT payload_redacted->>'reported_score', payload_redacted->>'recomputed_score' FROM audit_events
			WHERE tenant_id = $1 AND action = 'agp.approval.request' ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&reported, &recomputed); err != nil {
			t.Fatal(err)
		}
		return reported, recomputed
	}
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(refusedEnvelope, 79), agentHeaders(gatewayToken, "e2e-file-wrong-aud")); got.code != http.StatusUnauthorized {
		t.Fatalf("filing with the tool-gw token = %d %s, want 401", got.code, got.body)
	}
	if got = s.do(gateway.URL, http.MethodPost, invoke, marshal(live), map[string]string{"Authorization": "Bearer " + controlToken}); got.code != http.StatusUnauthorized {
		t.Fatalf("tool call with the control-api token = %d, want 401", got.code)
	}

	// ---- 2. the agent files the approval of its own call -----------------------------------
	// Not with a lower score than the platform computes.
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(refusedEnvelope, 78), agentHeaders(controlToken, "e2e-file-understated")); got.code != http.StatusBadRequest ||
		!strings.Contains(got.body, `"message":"risk_score_understated"`) || !strings.Contains(got.body, `"reason=risk_score_understated"`) {
		t.Fatalf("understated filing = %d %s, want 400 risk_score_understated", got.code, got.body)
	}
	// Not another agent's call, and not as another agent.
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(refusedEnvelope, 79), agentHeaders(otherControlToken, "e2e-file-other-agent")); got.code != http.StatusForbidden {
		t.Fatalf("another agent filing this agent's call = %d %s, want 403", got.code, got.body)
	}
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(envelope(otherAgent, "e2e-billing-x", run), 79), agentHeaders(controlToken, "e2e-file-as-other")); got.code != http.StatusForbidden {
		t.Fatalf("filing an envelope of another agent = %d %s, want 403", got.code, got.body)
	}
	// Not onto another agent's run.
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(envelope(agent, "e2e-billing-y", otherRun), 79), agentHeaders(controlToken, "e2e-file-other-run")); got.code != http.StatusForbidden {
		t.Fatalf("filing onto another agent's run = %d %s, want 403", got.code, got.body)
	}
	// A call the gateway would never hold (a tool the registry does not have, or one not
	// usable in the envelope's environment) recomputes to the maximum: nothing lower is filed.
	unregistered := envelope(agent, "e2e-billing-u", run)
	unregistered["capability"] = "crm.export"
	elsewhere := envelope(agent, "e2e-billing-s", run)
	elsewhere["environment"] = "staging"
	for name, env := range map[string]map[string]any{"unregistered tool": unregistered, "environment not allowed": elsewhere} {
		if got = s.do(control.URL, http.MethodPost, "/v1/approvals", create(env, 99), agentHeaders(controlToken, "e2e-file-max-"+cxToken(t, 4))); got.code != http.StatusBadRequest ||
			!strings.Contains(got.body, "risk_score_understated") {
			t.Fatalf("%s filed at 99 = %d %s, want 400 risk_score_understated", name, got.code, got.body)
		}
	}
	// Not an agent's envelope filed by a person, and not a person's envelope filed by an agent
	// (review F1). A person presenting the agent's id through the local mock headers, or any
	// person typing their own id as an agent, would otherwise have the worker mint an agent
	// credential for that id after approval. An agent files AGENT-typed envelopes only.
	selfTyped := envelope(alice, "e2e-billing-a", run)
	selfTyped["delegation_chain"] = []any{}
	asUser := envelope(agent, "e2e-billing-v", run)
	asUser["principal"] = map[string]any{"id": agent, "type": "PRINCIPAL_TYPE_V1_USER"}
	for name, filing := range map[string]struct {
		body    string
		headers map[string]string
	}{
		"a person with the agent's id files the agent's envelope": {create(refusedEnvelope, 79), humanHeaders(tenantA, agent, "admin", "e2e-file-person-as-agent")},
		"a person types their own id as an agent":                 {create(selfTyped, 79), humanHeaders(tenantA, alice, "admin", "e2e-file-self-typed")},
		"an agent files a USER-typed envelope":                    {create(asUser, 79), agentHeaders(controlToken, "e2e-file-agent-as-user")},
	} {
		if got = s.do(control.URL, http.MethodPost, "/v1/approvals", filing.body, filing.headers); got.code != http.StatusForbidden {
			t.Fatalf("%s = %d %s, want 403", name, got.code, got.body)
		}
	}
	if waits.count() != 0 || len(objects.data) != 0 {
		t.Fatalf("a refused filing had an effect: waits %d, objects %d", waits.count(), len(objects.data))
	}
	var approvalRows int
	if err = admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests WHERE tenant_id = $1`, tenantA).Scan(&approvalRows); err != nil || approvalRows != 0 {
		t.Fatalf("a refused filing stored an approval: %d rows %v", approvalRows, err)
	}
	// The agent files the right score with a breakdown of its own choosing (review F2): the
	// approval stores, and every reader is shown, the lines the platform computed.
	got = s.do(control.URL, http.MethodPost, "/v1/approvals", createWith(refusedEnvelope, 79, fabricatedBreakdown), agentHeaders(controlToken, "e2e-file-1"))
	var approval hitl.ApprovalRequest
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &approval) != nil {
		t.Fatalf("filing = %d %s, want 201", got.code, got.body)
	}
	if approval.State != hitl.StatePending || approval.RequesterPrincipalID != agent || approval.TenantID != tenantA || approval.RiskScore != 79 ||
		approval.Capability != toolName || approval.AgentRunID != run || !reflect.DeepEqual(approval.RiskBreakdown, gatewayLines) || waits.count() != 1 {
		t.Fatalf("approval = %+v (waits %d), want the recomputed breakdown %s", approval, waits.count(), wantBreakdown)
	}
	if reported, recomputed := requestAudit(); reported.String != "79" || recomputed.String != "79" {
		t.Fatalf("filing audit: reported_score %q recomputed_score %q", reported.String, recomputed.String)
	}
	// A retry with the same key is the same approval.
	if again := s.do(control.URL, http.MethodPost, "/v1/approvals", createWith(refusedEnvelope, 79, fabricatedBreakdown), agentHeaders(controlToken, "e2e-file-1")); again.code != http.StatusCreated ||
		!strings.Contains(again.body, approval.ID) || !strings.Contains(again.body, `"risk_breakdown":`+wantBreakdown) || waits.count() != 1 {
		t.Fatalf("retry = %d %s (waits %d)", again.code, again.body, waits.count())
	}
	base := "/v1/approvals/" + approval.ID
	// GET /v1/approvals/{id}, for the agent and for the human who decides, and the inbox.
	for name, read := range map[string]e2eResp{
		"the agent":    s.do(control.URL, http.MethodGet, base, "", agentHeaders(controlToken, "")),
		"the approver": s.do(control.URL, http.MethodGet, base, "", humanHeaders(tenantA, avery, "operator", "")),
		"the inbox":    s.do(control.URL, http.MethodGet, "/v1/approvals?state=pending", "", humanHeaders(tenantA, avery, "operator", "")),
	} {
		if read.code != http.StatusOK || !strings.Contains(read.body, `"risk_score":79`) || !strings.Contains(read.body, `"risk_breakdown":`+wantBreakdown) ||
			strings.Contains(read.body, `"points":-30`) {
			t.Fatalf("%s reads %d %s, want the recomputed breakdown and not the filed one", name, read.code, read.body)
		}
	}

	// ---- 3. it polls its own approval; nobody else's ----------------------------------------
	if got = s.do(control.URL, http.MethodGet, base, "", agentHeaders(controlToken, "")); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"pending"`) {
		t.Fatalf("poll = %d %s", got.code, got.body)
	}
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", agentHeaders(controlToken, "")); got.code != http.StatusNotFound {
		t.Fatalf("result while pending = %d %s, want 404", got.code, got.body)
	}
	for name, token := range map[string]string{"another agent": otherControlToken, "another tenant": foreignControlToken} {
		for _, path := range []string{base, base + "/result"} {
			if got = s.do(control.URL, http.MethodGet, path, "", agentHeaders(token, "")); got.code != http.StatusNotFound {
				t.Fatalf("%s reading %s = %d %s, want 404", name, path, got.code, got.body)
			}
		}
	}
	// With a valid token and every pack on, every other route of the inventory is 403: the
	// agent cannot list, read arguments, decide, or touch any other plane.
	refusedRoutes := 0
	for _, e := range mountInventory {
		if e.Chain != chainHuman {
			continue
		}
		for _, pattern := range e.Routes {
			if agentRoutes[pattern] {
				continue
			}
			method, path := concrete(pattern)
			path = strings.ReplaceAll(path, "/v1/approvals/01900000-0000-7000-8000-0000000000f1", base)
			if got = s.do(control.URL, method, path, `{}`, agentHeaders(controlToken, "e2e-probe")); got.code != http.StatusForbidden {
				t.Fatalf("%s with the agent token = %d %s, want 403", pattern, got.code, got.body)
			}
			refusedRoutes++
		}
	}
	if refusedRoutes < 120 {
		t.Fatalf("only %d routes probed", refusedRoutes)
	}
	// The requester never decides its own approval, as an agent or otherwise.
	if got = s.do(control.URL, http.MethodPost, base+"/approve", "", humanHeaders(tenantA, agent, "admin", "e2e-self-approve")); got.code != http.StatusForbidden {
		t.Fatalf("the requester's id approving = %d %s, want 403", got.code, got.body)
	}

	// ---- 4. a different user approves -------------------------------------------------------
	if got = s.do(control.URL, http.MethodGet, base+"/arguments", "", humanHeaders(tenantA, avery, "operator", "")); got.code != http.StatusOK || !strings.Contains(got.body, "acct_42") {
		t.Fatalf("the approver reading the arguments = %d %s", got.code, got.body)
	}
	if got = s.do(control.URL, http.MethodPost, base+"/approve", "", humanHeaders(tenantA, avery, "operator", "e2e-approve-1")); got.code != http.StatusOK || !strings.Contains(got.body, `"state":"approved"`) {
		t.Fatalf("approve = %d %s", got.code, got.body)
	}
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", agentHeaders(controlToken, "")); got.code != http.StatusNotFound {
		t.Fatalf("result before the resume = %d %s, want 404", got.code, got.body)
	}

	// ---- 5. the worker resumes as the requesting agent --------------------------------------
	outcome, err := worker.ResumeApproval(context.Background(), tenantA, approval.ID)
	if err != nil || outcome != hitl.ResumeResumed {
		t.Fatalf("resume = %q %v", outcome, err)
	}
	if executor.calls.Load() != 1 || executor.last.Load() != `{"account":"acct_42"}` {
		t.Fatalf("executions = %d, arguments %v", executor.calls.Load(), executor.last.Load())
	}
	// At most once.
	if outcome, err = worker.ResumeApproval(context.Background(), tenantA, approval.ID); err != nil || outcome != hitl.ResumeResumed || executor.calls.Load() != 1 {
		t.Fatalf("second resume = %q %v, executions %d", outcome, err, executor.calls.Load())
	}

	// ---- 6. the output is stored next to the invocation, and audited ------------------------
	resultKey := "tenants/" + tenantA + "/hitl/approvals/" + approval.ID + "/result.json"
	stored, ok := objects.data[resultKey]
	if !ok || objects.refs[resultKey].Encryption != "AES256" || objects.refs[resultKey].Classification != "internal" {
		t.Fatalf("result object: present %v, ref %+v, keys %d", ok, objects.refs[resultKey], len(objects.data))
	}
	if _, ok = objects.data["tenants/"+tenantA+"/hitl/approvals/"+approval.ID+"/invocation.json"]; !ok || len(objects.data) != 2 {
		t.Fatalf("objects = %d, want the invocation and the result", len(objects.data))
	}
	objectSum := sha256.Sum256(stored)
	outputSum := sha256.Sum256([]byte(billingOutputStored))
	var resumeRow struct{ actor, state, resultSHA, outputSHA, outcome, status string }
	if err = admin.QueryRow(`SELECT actor, payload_redacted->>'result_state', payload_redacted->>'result_sha256', payload_redacted->>'output_sha256',
		payload_redacted->>'outcome', payload_redacted->>'gateway_status' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.resume'
		ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&resumeRow.actor, &resumeRow.state, &resumeRow.resultSHA, &resumeRow.outputSHA, &resumeRow.outcome, &resumeRow.status); err != nil {
		t.Fatal(err)
	}
	if resumeRow.state != "stored" || resumeRow.resultSHA != hex.EncodeToString(objectSum[:]) || resumeRow.outputSHA != hex.EncodeToString(outputSum[:]) ||
		resumeRow.outcome != "resumed" || resumeRow.status != "200" || resumeRow.actor != "service:hitl-workflow" {
		t.Fatalf("resume audit row = %+v", resumeRow)
	}
	// The gateway's own rows: the same output digest, and the same actor as the agent's filing.
	var gatewayOutput, gatewayActor, filingActor string
	if err = admin.QueryRow(`SELECT payload_redacted->>'output_sha256', actor FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.execute'
		ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&gatewayOutput, &gatewayActor); err != nil {
		t.Fatal(err)
	}
	if err = admin.QueryRow(`SELECT actor FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.request' ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&filingActor); err != nil {
		t.Fatal(err)
	}
	actorSum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantA + ":" + agent))
	if gatewayOutput != resumeRow.outputSHA || gatewayActor != filingActor || filingActor != "principal:"+hex.EncodeToString(actorSum[:]) {
		t.Fatalf("gateway output %s vs %s; actors gateway %s filing %s", gatewayOutput, resumeRow.outputSHA, gatewayActor, filingActor)
	}
	var actions []string
	rows, err := admin.Query(`SELECT action FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.approval.%' ORDER BY sequence`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a string
		if err = rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a)
	}
	_ = rows.Close()
	if !reflect.DeepEqual(actions, []string{"agp.approval.request", "agp.approval.approve", "agp.approval.issue", "agp.approval.resume"}) {
		t.Fatalf("approval audit actions = %v", actions)
	}
	var auditText sql.NullString
	if err = admin.QueryRow(`SELECT string_agg(payload_redacted::text, ' ') FROM audit_events WHERE tenant_id = $1`, tenantA).Scan(&auditText); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{gatewayToken, controlToken, "eyJ", "hitl1.", "acct_42", "inv_0091"} {
		if strings.Contains(auditText.String, secret) {
			t.Fatalf("the audit trail holds %q", secret)
		}
	}

	// ---- 7. the result route --------------------------------------------------------------
	got = s.do(control.URL, http.MethodGet, base+"/result", "", agentHeaders(controlToken, ""))
	var result struct {
		SchemaVersion  string          `json:"schema_version"`
		ApprovalID     string          `json:"approval_id"`
		State          string          `json:"state"`
		Output         json.RawMessage `json:"output"`
		WithheldReason *string         `json:"withheld_reason"`
		OutputSHA256   string          `json:"output_sha256"`
		Redactions     int             `json:"redactions"`
	}
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &result) != nil {
		t.Fatalf("result = %d %s", got.code, got.body)
	}
	if result.SchemaVersion != "approval-result.v1" || result.ApprovalID != approval.ID || result.State != "available" || string(result.Output) != billingOutputStored ||
		result.WithheldReason != nil || result.OutputSHA256 != resumeRow.outputSHA || result.Redactions != 0 {
		t.Fatalf("result = %s", got.body)
	}
	if got = s.do(control.URL, http.MethodGet, base, "", agentHeaders(controlToken, "")); got.code != http.StatusOK || !strings.Contains(got.body, `"resume_state":"resumed"`) ||
		!strings.Contains(got.body, `"token_state":"consumed"`) {
		t.Fatalf("approval after the resume = %d %s", got.code, got.body)
	}
	for name, token := range map[string]string{"another agent": otherControlToken, "another tenant": foreignControlToken} {
		if got = s.do(control.URL, http.MethodGet, base+"/result", "", agentHeaders(token, "")); got.code != http.StatusNotFound || strings.Contains(got.body, "acct_42") {
			t.Fatalf("%s reading the result = %d %s, want 404", name, got.code, got.body)
		}
	}
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", agentHeaders(gatewayToken, "")); got.code != http.StatusUnauthorized {
		t.Fatalf("result with the tool-gw token = %d, want 401", got.code)
	}
	// Humans: agent.manage holders read it; a role without it does not; another tenant's
	// admin finds nothing.
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", humanHeaders(tenantA, avery, "operator", "")); got.code != http.StatusOK || !strings.Contains(got.body, billingOutputStored) {
		t.Fatalf("operator reading the result = %d %s", got.code, got.body)
	}
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", humanHeaders(tenantA, reviewer, "reviewer", "")); got.code != http.StatusForbidden {
		t.Fatalf("reviewer reading the result = %d, want 403", got.code)
	}
	if got = s.do(control.URL, http.MethodGet, base+"/result", "", humanHeaders(tenantB, avery, "admin", "")); got.code != http.StatusNotFound {
		t.Fatalf("another tenant's admin reading the result = %d %s, want 404", got.code, got.body)
	}

	// ---- 8. a denied approval: nothing runs, the result is a typed 409 ----------------------
	// This one is filed above the platform's score and without a breakdown: what is stored is
	// the recompute all the same, and the audit row keeps both scores.
	second := envelope(agent, "e2e-billing-2", run)
	got = s.do(control.URL, http.MethodPost, "/v1/approvals", createWith(second, 95, `[]`), agentHeaders(controlToken, "e2e-file-2"))
	var deniedApproval hitl.ApprovalRequest
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &deniedApproval) != nil {
		t.Fatalf("second filing = %d %s", got.code, got.body)
	}
	if deniedApproval.RiskScore != 79 || !reflect.DeepEqual(deniedApproval.RiskBreakdown, gatewayLines) {
		t.Fatalf("second filing stored %d %+v, want the recompute", deniedApproval.RiskScore, deniedApproval.RiskBreakdown)
	}
	if reported, recomputed := requestAudit(); reported.String != "95" || recomputed.String != "79" {
		t.Fatalf("second filing audit: reported_score %q recomputed_score %q", reported.String, recomputed.String)
	}
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals/"+deniedApproval.ID+"/deny", "", humanHeaders(tenantA, avery, "operator", "e2e-deny-2")); got.code != http.StatusOK {
		t.Fatalf("deny = %d %s", got.code, got.body)
	}
	if outcome, err = worker.ResumeApproval(context.Background(), tenantA, deniedApproval.ID); err != nil || outcome != hitl.ResumeFailed || executor.calls.Load() != 1 {
		t.Fatalf("resume of a denied approval = %q %v, executions %d", outcome, err, executor.calls.Load())
	}
	got = s.do(control.URL, http.MethodGet, "/v1/approvals/"+deniedApproval.ID+"/result", "", agentHeaders(controlToken, ""))
	if got.code != http.StatusConflict || !strings.Contains(got.body, `"message":"approval_denied"`) || !strings.Contains(got.body, `"details":["reason=approval_denied"]`) {
		t.Fatalf("result of a denied approval = %d %s, want the typed 409", got.code, got.body)
	}
	if len(objects.data) != 3 {
		t.Fatalf("objects = %d, want two invocations and one result", len(objects.data))
	}

	// ---- 9. unchanged: a human requester's reported score is kept ---------------------------
	// A person with agent.manage files an approval of their own call with a score far below
	// what the platform would compute (the seeded demo approvals do this). It is accepted as
	// before: the recompute applies to agent requesters only, and the report registers the gap.
	human := envelope(alice, "e2e-billing-h", run)
	human["principal"] = map[string]any{"id": alice, "type": "PRINCIPAL_TYPE_V1_USER"}
	human["delegation_chain"] = []any{}
	got = s.do(control.URL, http.MethodPost, "/v1/approvals", createWith(human, 1, fabricatedBreakdown), humanHeaders(tenantA, alice, "operator", "e2e-file-human"))
	var humanApproval hitl.ApprovalRequest
	if got.code != http.StatusCreated || json.Unmarshal([]byte(got.body), &humanApproval) != nil || !strings.Contains(got.body, `"risk_score":1`) {
		t.Fatalf("a human filing with a reported score of 1 = %d %s, want 201 (today's behaviour)", got.code, got.body)
	}
	// Its breakdown is stored and read back as filed too, and nothing was recomputed.
	if got = s.do(control.URL, http.MethodGet, "/v1/approvals/"+humanApproval.ID, "", humanHeaders(tenantA, avery, "operator", "")); got.code != http.StatusOK ||
		!strings.Contains(got.body, `"risk_score":1`) || !strings.Contains(got.body, `"risk_breakdown":`+fabricatedBreakdown) {
		t.Fatalf("a human's approval reads %d %s, want the filed score and breakdown", got.code, got.body)
	}
	if reported, recomputed := requestAudit(); reported.String != "1" || recomputed.Valid {
		t.Fatalf("human filing audit: reported_score %q, recomputed_score present %v", reported.String, recomputed.Valid)
	}

	// ---- 10. a person's approval never gets an agent credential (review F1) ------------------
	// The mint-time layer. Avery approves Alice's approval and the worker resumes it, holding
	// the local issuer's key: the call leaves without a bearer, exactly as it did before the
	// worker had a key, so the gateway answers 401 and the resume ends failed. No credential
	// naming Alice's id exists at any point.
	before := len(resumed.all())
	if got = s.do(control.URL, http.MethodPost, "/v1/approvals/"+humanApproval.ID+"/approve", "", humanHeaders(tenantA, avery, "operator", "e2e-approve-human")); got.code != http.StatusOK {
		t.Fatalf("approving the human's approval = %d %s", got.code, got.body)
	}
	if outcome, err = worker.ResumeApproval(context.Background(), tenantA, humanApproval.ID); err != nil || outcome != hitl.ResumeFailed || executor.calls.Load() != 1 {
		t.Fatalf("resume of a person's approval = %q %v, executions %d; want failed and nothing run", outcome, err, executor.calls.Load())
	}
	calls := resumed.all()
	if len(calls) != before+1 || calls[before] {
		t.Fatalf("the resume of a person's approval: %d calls, bearer sent %v; want one call without a bearer", len(calls)-before, calls[before:])
	}
	// The agent's own resumes (steps 5 and 8 made one call: the denied approval made none)
	// carried one.
	if before != 1 || !calls[0] {
		t.Fatalf("the agent's resume: %d calls before, bearer %v", before, calls[:before])
	}
	var status sql.NullString
	if err = admin.QueryRow(`SELECT payload_redacted->>'gateway_status' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.resume'
		ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&status); err != nil || status.String != "401" {
		t.Fatalf("the person's resume was answered %q by the gateway (%v), want 401", status.String, err)
	}
}
