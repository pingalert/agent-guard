//go:build integration

package observe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// This file builds its own Tool Gateway wiring against real Postgres rather than reusing
// internal/exec/toolgw's unexported test helpers (fakeAuth, envelopeDoc, post, ...): this
// package is a separate Go package and toolgw's helpers are unexported. Everything below
// uses only toolgw's public surface (toolgw.New, toolgw.Options, toolgw.RegisterExecutor,
// toolgw.RegisterObserveGate is used indirectly through Install, toolgw.RegisterLimiter,
// toolgw.PostgresCapabilities, toolgw.PostgresRecorder, toolgw.Call, toolgw.Result), the
// same pattern cmd/tool-gw/main.go and internal/exec/toolgw/integration_test.go use.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA    = "01999999-0000-7000-8000-000000000001"
	sponsorID  = "01999999-0000-7000-8000-0000000000aa"
	resourceID = "01999999-0000-7000-8000-0000000000d1"
	actionID   = "01999999-0000-7000-8000-0000000000c1"
)

type pgFixture struct {
	admin *sql.DB
	app   *sql.DB
}

// startPostgres runs PostgreSQL 18.6 with every shared + per-module migration (agents,
// agent_versions, agent_runs, tools, tool_versions, audit_events, outbox_events, RLS
// policies -- exactly production's), and returns an admin connection plus one bound to the
// RLS-scoped application role. The container has a unique name and is torn down by exact
// reference only (Docker is shared with other agents running in parallel).
func startPostgres(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-observe-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "observe"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	fx := &pgFixture{}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "observe")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.admin.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE observe TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "observe")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.app.Close() })
	if err = fx.app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func newUUID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// seedAttachedAgent inserts one agents row directly (this package may not import
// internal/modules/governance/agent, per the internal/exec import boundary), with
// attachment_mode=attached and the given observation_traces, and returns its id.
func seedAttachedAgent(t *testing.T, db *sql.DB, tenant, observationTraces string) string {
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
	id, now := newUUID(t), time.Now().UTC()
	if _, err = tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,'attached','attached','enforce',$4::agp_observation_traces,$5,true,1,$6,$6,$7)`,
		id, tenant, "refund-bot-"+id, observationTraces, sponsorID, now, "seed-agent-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// seedAgentVersion inserts one immutable agent_versions row for agentID and returns its id.
func seedAgentVersion(t *testing.T, db *sql.DB, tenant, agentID string) string {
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
	id := newUUID(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, id, tenant, agentID, digest, time.Now().UTC(), "seed-version-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// seedRunningRun inserts one agent_runs row in state 'running' for agentVersionID -- the
// governance-verified signal PostgresRegistry.ActiveRun looks for (never a client-asserted
// envelope label).
func seedRunningRun(t *testing.T, db *sql.DB, tenant, agentVersionID string) {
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
	id := newUUID(t)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1,$2,$3,'payments.refund','staging','running',$4,$5)`,
		id, tenant, agentVersionID, time.Now().UTC(), "seed-run-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// seedRefundTool registers payments.refund.execute v1 as a privileged (irreversible) tool
// allowed in the staging environment.
func seedRefundTool(t *testing.T, db *sql.DB, tenant string) {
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
	toolID, versionID, now := newUUID(t), newUUID(t), time.Now().UTC()
	if _, err = tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'payments.refund.execute','test fixture',1,$3,$3,$4)`, toolID, tenant, now, "seed-tool-refund"); err != nil {
		t.Fatal(err)
	}
	schema := `{"type":"object","required":["refund_id"],"properties":{"refund_id":{"type":"string","minLength":1}},"additionalProperties":false}`
	if _, err = tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
		VALUES ($1,$2,$3,1,$4::jsonb,'high'::agp_tool_base_risk,'irreversible'::agp_tool_reversibility,$5,$6,$7,'legacy')`,
		versionID, tenant, toolID, schema, pq.Array([]string{"staging"}), now, "seed-version-refund"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// fakeAuth trusts whatever TrustedContext it was built with; identity/risk are never taken
// from the request body (mirrors internal/exec/toolgw's own test fakeAuth).
type fakeAuth struct{ trusted *policy.TrustedContext }

func (f fakeAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	if f.trusted == nil {
		return nil, errors.New("no credentials")
	}
	copied := *f.trusted
	return &copied, nil
}

// refundPolicy is a test-only policy bundle, not the shared platform authz.rego. The real,
// unforked bundle (policies/platform/authz.rego) denies every RISK_LEVEL_V1_HIGH input
// unconditionally, so a privileged tool like payments.refund.execute never reaches the
// Tool Gateway's post-allow hooks (kill, observe) under it -- there is no existing rule
// that allows any high-risk capability. This scope owns the observe gate, not policy
// authoring, so this minimal fixture is scoped to this one test only: it allows
// payments.refund.execute for an AGENT principal so the request reaches this change's gate,
// exactly the scenario the spec's integration test names. It changes no file in
// policies/platform and is not installed anywhere outside this test.
func refundPolicy(t *testing.T) *policy.Evaluator {
	t.Helper()
	source := `package platform.authz

import rego.v1

decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	input.capability == "payments.refund.execute"
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_AGENT"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`
	return policy.New("observe-test-authz-v1", map[string]string{"authz.rego": source})
}

func newGateway(t *testing.T, fx *pgFixture, agentID string) *toolgw.Gateway {
	t.Helper()
	trusted := &policy.TrustedContext{TenantID: tenantA, PrincipalID: agentID, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH}
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: toolgw.PostgresCapabilities{DB: fx.app}, Policy: refundPolicy(t),
		Recorder: toolgw.PostgresRecorder{DB: fx.app}, PackEnabled: func(context.Context) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

// sideEffectListener stands in for the customer executor: a hit proves a side effect ran.
type sideEffectListener struct {
	server *httptest.Server
	hits   atomic.Int64
}

func newSideEffectListener(t *testing.T) *sideEffectListener {
	t.Helper()
	l := &sideEffectListener{}
	l.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(l.server.Close)
	host, _, err := net.SplitHostPort(l.server.Listener.Addr().String())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("side-effect listener is not loopback-only: %s", l.server.URL)
	}
	return l
}

type listenerExecutor struct {
	url   string
	calls atomic.Int64
}

func (e *listenerExecutor) Execute(ctx context.Context, call toolgw.Call) (toolgw.Result, error) {
	e.calls.Add(1)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, strings.NewReader(call.Capability))
	if err != nil {
		return toolgw.Result{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return toolgw.Result{}, err
	}
	_ = resp.Body.Close()
	return toolgw.Result{Output: json.RawMessage(`{"ok":true}`)}, nil
}

type allowLimiter struct{}

func (allowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

func envelope(tenant, agentID, environment, idempotencyKey string, labels map[string]any) map[string]any {
	labelValue := map[string]any{}
	for k, v := range labels {
		labelValue[k] = v
	}
	return map[string]any{
		"version": "1", "action_id": actionID, "tenant_id": tenant,
		"principal":        map[string]any{"id": agentID, "type": "PRINCIPAL_TYPE_V1_AGENT"},
		"delegation_chain": []any{},
		"purpose":          "payments.refund", "capability": "payments.refund.execute",
		"resource":        map[string]any{"type": "payment", "id": resourceID},
		"environment":     environment,
		"classification":  []any{"internal"},
		"labels":          labelValue,
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_HIGH", "score": 90},
		"policy":          map[string]any{"bundle_id": "observe-test-authz", "version": "observe-test-authz-v1", "digest": "sha256:" + strings.Repeat("b", 64)},
		"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
		"occurred_at":     "2026-09-29T12:00:00Z",
		"idempotency_key": idempotencyKey,
	}
}

func invoke(t *testing.T, gw *toolgw.Gateway, env map[string]any, args map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"envelope": env, "tool_version": 1, "arguments": args, "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(string(body))))
	return rec
}

// TestAttachedAgentWithoutSDKDeniedPaymentsRefundExecute is the task's named integration
// test (spec "Integration tests required"). An attached agent with observation_traces
// required, calling payments.refund.execute (base_risk high, irreversible) with no
// agent_version_id label -- i.e. its SDK middleware never stamped the call, so
// platform.agent_version.id and platform.agent_run.id are both missing -- is denied before
// any side effect ever reaches the registered executor.
//
// Mutation proof: the same fixture, agent, and gateway wiring allow the call once the SDK
// is attached (the agent_version_id label is present, and a real, governance-verified
// running AgentRun row supplies platform.agent_run.id), and the executor is then reached
// exactly once. Without the mutation-proof case, "the executor was never hit" could as
// easily mean the request never reached the observe gate at all; with it, this test would
// fail if the gate started always-allowing (case 1 would then hit the executor) or
// always-denying (case 2 would then never hit it).
func TestAttachedAgentWithoutSDKDeniedPaymentsRefundExecute(t *testing.T) {
	fx := startPostgres(t)
	seedRefundTool(t, fx.app, tenantA)
	agentID := seedAttachedAgent(t, fx.app, tenantA, TracesRequired)

	t.Run("without_sdk_denied_before_side_effect", func(t *testing.T) {
		listener := newSideEffectListener(t)
		executor := &listenerExecutor{url: listener.server.URL}
		if err := toolgw.RegisterExecutor(executor); err != nil {
			t.Fatal(err)
		}
		if err := toolgw.RegisterLimiter(allowLimiter{}); err != nil {
			t.Fatal(err)
		}
		if err := Install(fx.app); err != nil {
			t.Fatal(err)
		}
		gw := newGateway(t, fx, agentID)

		env := envelope(tenantA, agentID, "staging", "observe-no-sdk-1", nil) // no agent_version_id label: SDK never attached
		rec := invoke(t, gw, env, map[string]any{"refund_id": "re_1"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" {
			t.Fatalf("code = %v, want ERROR_CODE_V1_PERMISSION_DENIED", body["code"])
		}
		if listener.hits.Load() != 0 || executor.calls.Load() != 0 {
			t.Fatalf("side effect ran before deny: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
		}
		reason := auditReason(t, fx.admin, tenantA, "observe-no-sdk-1")
		if reason != "observe_gate" {
			t.Fatalf("deny reason = %q, want observe_gate (denied by policy or another stage instead of the observe gate)", reason)
		}
	})

	t.Run("with_sdk_attached_reaches_executor", func(t *testing.T) {
		agentVersionID := seedAgentVersion(t, fx.app, tenantA, agentID)
		seedRunningRun(t, fx.app, tenantA, agentVersionID)
		listener := newSideEffectListener(t)
		executor := &listenerExecutor{url: listener.server.URL}
		if err := toolgw.RegisterExecutor(executor); err != nil {
			t.Fatal(err)
		}
		if err := toolgw.RegisterLimiter(allowLimiter{}); err != nil {
			t.Fatal(err)
		}
		if err := Install(fx.app); err != nil {
			t.Fatal(err)
		}
		gw := newGateway(t, fx, agentID)

		env := envelope(tenantA, agentID, "staging", "observe-with-sdk-1", map[string]any{"agent_version_id": agentVersionID})
		rec := invoke(t, gw, env, map[string]any{"refund_id": "re_2"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if listener.hits.Load() != 1 || executor.calls.Load() != 1 {
			t.Fatalf("side effect did not run when the SDK was attached: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
		}
	})
}

func auditReason(t *testing.T, db *sql.DB, tenant, idempotencyKey string) string {
	t.Helper()
	digest := toolgwKeyDigest(idempotencyKey)
	var reason string
	err := db.QueryRow(`SELECT payload_redacted->>'reason' FROM audit_events
		WHERE tenant_id = $1 AND action = 'agp.tool.invoke' AND payload_redacted->>'idempotency_key_sha256' = $2
		ORDER BY sequence DESC LIMIT 1`, tenant, digest).Scan(&reason)
	if err != nil {
		t.Fatal(err)
	}
	return reason
}

// toolgwKeyDigest mirrors internal/exec/toolgw's unexported keyDigest exactly (same
// namespace string and SHA-256), so this package's own audit-row lookup does not need to
// import toolgw's private helpers.
func toolgwKeyDigest(key string) string {
	sum := sha256.Sum256([]byte("ent-harness/toolgw/idempotency/v1:" + key))
	return hex.EncodeToString(sum[:])
}
