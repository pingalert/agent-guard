//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// This file proves the wiring end to end against a real Postgres 18.6 testcontainer:
// build() -- the exact function cmd/tool-gw's main() calls -- must leave the process-wide
// toolgw registry (internal/exec/toolgw/register.go) holding the real, Postgres-backed
// observe gate installed from build()'s own *sql.DB, not the package default that allows
// everything. build()'s own Gateway can't be driven directly (its Authenticator is the
// fixed toolgw.RejectAll{}, per the spec), so this constructs a second, test-local Gateway
// with a trusting Authenticator that shares the same process-wide registry state build()
// just wrote to -- exactly the technique internal/exec/toolgw/observe/integration_test.go
// uses to test its own Install from outside the toolgw package.

const toolGWITPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	itTenant     = "01999999-0000-7000-8000-000000000091"
	itSponsor    = "01999999-0000-7000-8000-0000000000a1"
	itResource   = "01999999-0000-7000-8000-0000000000b1"
	itActionID   = "01999999-0000-7000-8000-0000000000c9"
	itBundleName = "toolgw-it-authz"
)

type toolGWITFixture struct {
	admin *sql.DB
	app   *sql.DB
	dsn   string
}

// startToolGWPostgres mirrors internal/exec/toolgw/observe/integration_test.go's
// startPostgres: a uniquely named container, torn down by exact reference only (Docker is
// shared with other agents), with every shared + module migration applied.
func startToolGWPostgres(t *testing.T) *toolGWITFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := itRandomHex(t, 18), itRandomHex(t, 18), itRandomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-toolgw-wiring-pg-" + suffix, Image: toolGWITPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "toolgw"},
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
	fx := &toolGWITFixture{}
	if fx.admin, err = sql.Open("postgres", itPostgresDSN(host, mapped.Port(), "postgres", password, "toolgw")); err != nil {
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE toolgw TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	fx.dsn = itPostgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "toolgw")
	if fx.app, err = sql.Open("postgres", fx.dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.app.Close() })
	if err = fx.app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func itPostgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func itRandomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func itNewUUID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// seedITAttachedAgent inserts an agents row with attachment_mode=attached and the given
// observation_traces, matching observe/integration_test.go's seedAttachedAgent.
func seedITAttachedAgent(t *testing.T, db *sql.DB, tenant, observationTraces string) string {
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
	id, now := itNewUUID(t), time.Now().UTC()
	if _, err = tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,'attached','attached','enforce',$4::agp_observation_traces,$5,true,1,$6,$6,$7)`,
		id, tenant, "wiring-bot-"+id, observationTraces, itSponsor, now, "it-seed-agent-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedITAgentVersion(t *testing.T, db *sql.DB, tenant, agentID string) string {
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
	id := itNewUUID(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,1,$4,$4,$5,$6)`, id, tenant, agentID, digest, time.Now().UTC(), "it-seed-version-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedITRunningRun(t *testing.T, db *sql.DB, tenant, agentVersionID string) {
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
	id := itNewUUID(t)
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1,$2,$3,'payments.refund','staging','running',$4,$5)`,
		id, tenant, agentVersionID, time.Now().UTC(), "it-seed-run-"+id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func seedITRefundTool(t *testing.T, db *sql.DB, tenant string) {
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
	toolID, versionID, now := itNewUUID(t), itNewUUID(t), time.Now().UTC()
	if _, err = tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'payments.refund.execute','wiring test fixture',1,$3,$3,$4)`, toolID, tenant, now, "it-seed-tool-refund"); err != nil {
		t.Fatal(err)
	}
	schema := `{"type":"object","required":["refund_id"],"properties":{"refund_id":{"type":"string","minLength":1}},"additionalProperties":false}`
	if _, err = tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
		VALUES ($1,$2,$3,1,$4::jsonb,'high'::agp_tool_base_risk,'irreversible'::agp_tool_reversibility,$5,$6,$7,'legacy')`,
		versionID, tenant, toolID, schema, pq.Array([]string{"staging"}), now, "it-seed-version-refund"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

type itFakeAuth struct{ trusted *policy.TrustedContext }

func (f itFakeAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	if f.trusted == nil {
		return nil, errors.New("no credentials")
	}
	copied := *f.trusted
	return &copied, nil
}

// itRefundPolicy is a test-only bundle allowing payments.refund.execute for an AGENT
// principal, exactly mirroring observe/integration_test.go's refundPolicy: the real,
// unforked policies/platform/authz.rego denies every high-risk input unconditionally, so
// this change's own gate (which this test targets) would never be reached under it.
func itRefundPolicy(t *testing.T) *policy.Evaluator {
	t.Helper()
	source := `package platform.authz

import rego.v1

decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	input.capability == "payments.refund.execute"
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_AGENT"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`
	return policy.New(itBundleName, map[string]string{"authz.rego": source})
}

type itAllowLimiter struct{}

func (itAllowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

type itSideEffectListener struct {
	server *httptest.Server
	hits   atomic.Int64
}

func newITSideEffectListener(t *testing.T) *itSideEffectListener {
	t.Helper()
	l := &itSideEffectListener{}
	l.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l.hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(l.server.Close)
	return l
}

type itListenerExecutor struct {
	url   string
	calls atomic.Int64
}

func (e *itListenerExecutor) Execute(ctx context.Context, call toolgw.Call) (toolgw.Result, error) {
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

func itEnvelope(tenant, agentID, idempotencyKey string, labels map[string]any) map[string]any {
	labelValue := map[string]any{}
	for k, v := range labels {
		labelValue[k] = v
	}
	return map[string]any{
		"version": "1", "action_id": itActionID, "tenant_id": tenant,
		"principal":        map[string]any{"id": agentID, "type": "PRINCIPAL_TYPE_V1_AGENT"},
		"delegation_chain": []any{},
		"purpose":          "payments.refund", "capability": "payments.refund.execute",
		"resource":        map[string]any{"type": "payment", "id": itResource},
		"environment":     "staging",
		"classification":  []any{"internal"},
		"labels":          labelValue,
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_HIGH", "score": 90},
		"policy":          map[string]any{"bundle_id": itBundleName, "version": itBundleName, "digest": "sha256:" + strings.Repeat("b", 64)},
		"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
		"occurred_at":     "2026-09-29T12:00:00Z",
		"idempotency_key": idempotencyKey,
	}
}

func itInvoke(t *testing.T, gw *toolgw.Gateway, env map[string]any, args map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"envelope": env, "tool_version": 1, "arguments": args, "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(string(body))))
	return rec
}

// TestBuildInstallsRealObserveGateAndWebhookMetrics is the wiring proof:
// build() -- main()'s own build path, unmodified apart from the wiring calls --
// must (1) leave the process-wide observe hook as the real Postgres-backed gate opened
// from its own *sql.DB (never observe's package default, which allows everything, and
// never a second, independent DB connection from that package's own init()), and (2)
// register the webhook executor's metrics onto the Registerer main() itself serves on
// /metrics.
//
// Mutation proof for (1): the same fixture, agent and locally-built Gateway deny a
// privileged call with no SDK attach signals, then allow the identical call once the SDK
// is attached (a real, governance-verified running AgentRun row). Without both halves,
// "denied" could as easily mean the gate always denies as that it is correctly wired.
func TestBuildInstallsRealObserveGateAndWebhookMetrics(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedITRefundTool(t, fx.app, itTenant)
	agentID := seedITAttachedAgent(t, fx.app, itTenant, "required") // observe.TracesRequired

	policyPath := filepath.Join(t.TempDir(), "authz.rego")
	if err := os.WriteFile(policyPath, []byte("package platform.authz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clearToolGWEnv(t)
	t.Setenv("AGP_TOOLS_ENABLED", "true")
	t.Setenv("TOOLGW_DATABASE_URL", fx.dsn)
	t.Setenv("TOOLGW_POLICY_FILE", policyPath)
	t.Setenv("TOOLGW_WEBHOOK_ALLOWED_HOSTS", "executor.example.com:443")

	reg := prometheus.NewRegistry()
	gw, db, err := build(reg, toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if gw == nil {
		t.Fatal("build returned a nil gateway")
	}
	if !hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
		t.Fatal("webhook executor metrics not registered on the gateway's own registry against a real build()")
	}

	trusted := &policy.TrustedContext{TenantID: itTenant, PrincipalID: agentID, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH}
	newLocalGateway := func(t *testing.T) *toolgw.Gateway {
		t.Helper()
		local, err := toolgw.New(toolgw.Options{
			Authenticator: itFakeAuth{trusted: trusted}, Capabilities: toolgw.PostgresCapabilities{DB: fx.app}, Policy: itRefundPolicy(t),
			Recorder: toolgw.PostgresRecorder{DB: fx.app}, PackEnabled: func(context.Context) bool { return true },
		})
		if err != nil {
			t.Fatal(err)
		}
		return local
	}

	t.Run("without_sdk_denied_by_the_real_gate_build_installed", func(t *testing.T) {
		listener := newITSideEffectListener(t)
		executor := &itListenerExecutor{url: listener.server.URL}
		if err = toolgw.RegisterExecutor(executor); err != nil {
			t.Fatal(err)
		}
		if err = toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
			t.Fatal(err)
		}
		local := newLocalGateway(t)

		env := itEnvelope(itTenant, agentID, "toolgw-wiring-no-sdk-1", nil) // no agent_version_id label
		rec := itInvoke(t, local, env, map[string]any{"refund_id": "re_1"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (the process default allows everything, so this proves build() replaced it): %s", rec.Code, rec.Body.String())
		}
		if listener.hits.Load() != 0 || executor.calls.Load() != 0 {
			t.Fatalf("side effect ran before deny: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
		}
	})

	t.Run("with_sdk_attached_the_same_installed_gate_allows", func(t *testing.T) {
		agentVersionID := seedITAgentVersion(t, fx.app, itTenant, agentID)
		seedITRunningRun(t, fx.app, itTenant, agentVersionID)
		listener := newITSideEffectListener(t)
		executor := &itListenerExecutor{url: listener.server.URL}
		if err = toolgw.RegisterExecutor(executor); err != nil {
			t.Fatal(err)
		}
		if err = toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
			t.Fatal(err)
		}
		local := newLocalGateway(t)

		env := itEnvelope(itTenant, agentID, "toolgw-wiring-with-sdk-1", map[string]any{"agent_version_id": agentVersionID})
		rec := itInvoke(t, local, env, map[string]any{"refund_id": "re_2"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (proves the gate isn't just always-denying): %s", rec.Code, rec.Body.String())
		}
		if listener.hits.Load() != 1 || executor.calls.Load() != 1 {
			t.Fatalf("side effect did not run once the SDK was attached: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
		}
	})
}

// ---------------------------------------------------------------------------------------
// integration: the tool-gw process assembled exactly as main assembles it
// (loadBootConfig + assemble, served over real HTTP by httptest.NewServer) with
// identity on in local with a FakeIssuer-backed verifier, against Postgres 18.6 (every
// migration, RLS as tenancy_app) and, for HITL, Valkey 9.1.2. Only the executor (a counting
// side-effect listener) and the shared limiter (allow; no limiter Valkey configured) are
// test doubles; the delegation checker, identity gate, risk gate, approval gate (real hitl
// Tokens over Valkey), peer-call guard and observe gate are the ones the process installs.

const (
	c2Tenant   = "01999999-0000-7000-8000-000000000c21"
	c2Alice    = "01999999-0000-7000-8000-000000000c22"
	c2Resource = "01999999-0000-7000-8000-000000000c23"
	c2Sponsor  = "01999999-0000-7000-8000-000000000c24"
	c2Bundle   = "toolgw-c2-authz"
	hitlValkey = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
)

// c2Policy allows every agent call except capability dataset.denied (used to place OPA in
// the gate order).
const c2Policy = `package platform.authz

import rego.v1

decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []} if {
	object.get(object.get(input, "principal", {}), "type", "") == "PRINCIPAL_TYPE_V1_AGENT"
	input.capability != "dataset.denied"
} else := {"outcome": "deny", "reasons": ["unmatched"], "obligations": []}
`

var c2Tools = []struct{ name, risk, reversibility string }{
	{"dataset.read", "low", "reversible"},
	{"dataset.purge", "high", "irreversible"},
	{"dataset.denied", "low", "reversible"},
}

func seedC2Tools(t *testing.T, db *sql.DB, tenant string) {
	t.Helper()
	inTenantIT(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		schema := `{"type":"object","required":["dataset_id"],"properties":{"dataset_id":{"type":"string","minLength":1}},"additionalProperties":false}`
		for _, tool := range c2Tools {
			toolID, versionID := itNewUUID(t), itNewUUID(t)
			if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
				VALUES ($1,$2,$3,'c2 fixture',1,$4,$4,$5)`, toolID, tenant, tool.name, now, "c2-tool-"+tool.name); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
				VALUES ($1,$2,$3,1,$4::jsonb,$5::agp_tool_base_risk,$6::agp_tool_reversibility,$7,$8,$9,'legacy')`,
				versionID, tenant, toolID, schema, tool.risk, tool.reversibility, pq.Array([]string{"local"}), now, "c2-version-"+tool.name); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func inTenantIT(t *testing.T, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx)) {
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

// seedC2Agent registers a hosted agent with observation_traces=optional (the observe gate
// the process installs then admits privileged calls without SDK spans).
func seedC2Agent(t *testing.T, db *sql.DB, tenant string) string {
	t.Helper()
	id := itNewUUID(t)
	inTenantIT(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'hosted','hosted','enforce','optional',$4,true,$5,$5,$6)`, id, tenant, "c2-agent-"+id, c2Sponsor, now, "c2-agent-"+id); err != nil {
			t.Fatal(err)
		}
	})
	return id
}

func seedC2Grant(t *testing.T, db *sql.DB, tenant, grantor, grantee, parent string, depth int, caps []string) string {
	t.Helper()
	id := itNewUUID(t)
	inTenantIT(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		var parentID any
		if parent != "" {
			parentID = parent
		}
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
			environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),$12)`, id, tenant, grantor, grantee, parentID, pq.Array(caps), pq.Array([]string{"local"}),
			now.Add(-time.Hour), now.Add(time.Hour), depth, c2Sponsor, "c2-grant-"+id); err != nil {
			t.Fatal(err)
		}
	})
	return id
}

func seedC2PeerCall(t *testing.T, db *sql.DB, tenant, caller, callee, capability, tier string, depth int, grant string) string {
	t.Helper()
	id := itNewUUID(t)
	inTenantIT(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability,
			environment, trust_tier, chain_depth, created_at, expires_at, idempotency_key, source_kind, source_id)
			VALUES ($1,$2,$3,$4,$5,$6,'local',$7,$8,now(),now()+interval '1 hour',$9,'delegation',$10)`,
			id, tenant, caller, callee, c2Alice, capability, tier, depth, "c2-peer-"+id, grant); err != nil {
			t.Fatal(err)
		}
	})
	return id
}

// c2Envelope is agent acting for chain (Alice, the human root, first), in local.
func c2Envelope(tenant, agent, capability, key string, labels map[string]any, chain ...string) map[string]any {
	links := []any{}
	for i, id := range chain {
		kind := "PRINCIPAL_TYPE_V1_AGENT"
		if i == 0 {
			kind = "PRINCIPAL_TYPE_V1_USER"
		}
		links = append(links, map[string]any{"id": id, "type": kind})
	}
	if labels == nil {
		labels = map[string]any{}
	}
	return map[string]any{
		"version": "1", "action_id": itActionID, "tenant_id": tenant,
		"principal":        map[string]any{"id": agent, "type": "PRINCIPAL_TYPE_V1_AGENT"},
		"delegation_chain": links,
		"purpose":          "dataset.maintenance", "capability": capability,
		"resource":        map[string]any{"type": "dataset", "id": c2Resource},
		"environment":     "local",
		"classification":  []any{"internal"},
		"labels":          labels,
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 1},
		"policy":          map[string]any{"bundle_id": c2Bundle, "version": c2Bundle, "digest": "sha256:" + strings.Repeat("c", 64)},
		"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
		"occurred_at":     "2026-10-01T12:00:00Z",
		"idempotency_key": key,
	}
}

var c2Args = map[string]any{"dataset_id": "ds_c2"}

// c2Binding is the hitl binding of exactly the call c2Envelope(agent, capability) makes.
func c2Binding(agent, capability string) hitl.Binding {
	return hitl.Binding{TenantID: c2Tenant, PrincipalID: agent, ActionID: itActionID, Capability: capability, ToolVersion: 1,
		ResourceType: "dataset", ResourceID: c2Resource, Environment: "local", Arguments: json.RawMessage(`{"dataset_id":"ds_c2"}`)}
}

type c2Harness struct {
	fx       *toolGWITFixture
	proc     *testProcess
	url      string
	issuer   *wim.FakeIssuer
	executor *itListenerExecutor
	listener *itSideEffectListener
}

// staticRiskContext is a trusted-context stand-in used only where a test must get a call
// past the risk gate to a later gate (production composes FailClosedRiskContext).
type staticRiskContext toolgw.RiskContext

func (s staticRiskContext) RiskContext(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) (toolgw.RiskContext, error) {
	return toolgw.RiskContext(s), nil
}

// bootC2 boots the process with identity on (local FakeIssuer) against fx and serves it.
func bootC2(t *testing.T, fx *toolGWITFixture, configure func(*testing.T), riskContext toolgw.RiskContextSource) *c2Harness {
	t.Helper()
	localFakeEnv(t)
	policyPath := filepath.Join(t.TempDir(), "authz.rego")
	if err := os.WriteFile(policyPath, []byte(c2Policy), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOLGW_DATABASE_URL", fx.dsn)
	t.Setenv("TOOLGW_POLICY_FILE", policyPath)
	if configure != nil {
		configure(t)
	}
	h := &c2Harness{fx: fx, issuer: newLocalFakeIssuer(t)}
	h.proc = mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: h.issuer}, Gates: gateOptions{Registrars: toolgwRegistrars(), RiskContext: riskContext}})
	t.Cleanup(func() {
		// Leave the process-wide packs off for the next test.
		_ = toolgw.RegisterA2APack(func(context.Context) bool { return false })
		_ = toolgw.RegisterHybridPack(func(context.Context) bool { return false })
	})
	h.listener = newITSideEffectListener(t)
	h.executor = &itListenerExecutor{url: h.listener.server.URL}
	if err := toolgw.RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	if err := toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.proc.Handler)
	t.Cleanup(server.Close)
	h.url = server.URL
	return h
}

func (h *c2Harness) effects() int64 { return h.executor.calls.Load() + h.listener.hits.Load() }

func (h *c2Harness) mint(t *testing.T, tenant, agent string) string {
	t.Helper()
	token, err := h.issuer.Mint(wim.WorkloadID{TenantID: tenant, AgentID: agent}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// invoke posts one invocation with the given headers over real HTTP.
func (h *c2Harness) invoke(t *testing.T, env map[string]any, headers map[string]string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"envelope": env, "tool_version": 1, "arguments": c2Args, "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.url+invokePath, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		body.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	return resp.StatusCode, body.String()
}

// lastAudit returns action:outcome:reason of the tenant's last agp.tool.* audit row.
func (h *c2Harness) lastAudit(t *testing.T, tenant string) string {
	t.Helper()
	var action, outcome, reason string
	err := h.fx.admin.QueryRow(`SELECT action, outcome, coalesce(payload_redacted->>'reason','') FROM audit_events
		WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence DESC LIMIT 1`, tenant).Scan(&action, &outcome, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return action + ":" + outcome + ":" + reason
}

func (h *c2Harness) auditText(t *testing.T, tenant string) string {
	t.Helper()
	var text sql.NullString
	if err := h.fx.admin.QueryRow(`SELECT string_agg(payload_redacted::text, ' ') FROM audit_events WHERE tenant_id = $1`, tenant).Scan(&text); err != nil {
		t.Fatal(err)
	}
	return text.String
}

func (h *c2Harness) riskEvents(t *testing.T, tenant string) int {
	t.Helper()
	var n int
	if err := h.fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenant, toolgw.EventRiskThresholdExceeded).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// TestInvokeVerifiedSVIDs (integration DoD): the process authenticates every invoke with a
// SPIFFE SVID. With the production fail-closed risk context a verified call is evaluated
// (412 hitl_required, nothing executes); with a trusted risk context the same verified call
// executes once. Static keys, a foreign trust domain, an expired SVID, no credential are
// 401; an SVID for another agent is 403 and for another tenant 404, all before any effect.
func TestInvokeVerifiedSVIDs(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	other := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read", "dataset.purge"})

	t.Run("fail_closed_risk_context", func(t *testing.T) {
		h := bootC2(t, fx, nil, nil)
		code, body := h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.read", "c2-svid-1", nil, c2Alice), bearer(h.mint(t, c2Tenant, agent)))
		if code != http.StatusPreconditionFailed || !strings.Contains(body, "ERROR_CODE_V1_FAILED_PRECONDITION") {
			t.Fatalf("verified SVID under FailClosedRiskContext = %d %s, want 412 hitl_required", code, body)
		}
		if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:hitl_required" || h.effects() != 0 {
			t.Fatalf("audit=%s effects=%d", got, h.effects())
		}
	})

	h := bootC2(t, fx, nil, staticRiskContext{BlastRadius: 0, TrustScore: 100})
	env := func(key string) map[string]any { return c2Envelope(c2Tenant, agent, "dataset.read", key, nil, c2Alice) }
	code, body := h.invoke(t, env("c2-svid-ok"), bearer(h.mint(t, c2Tenant, agent)))
	if code != http.StatusOK || h.effects() != 2 {
		t.Fatalf("verified SVID = %d effects=%d %s, want 200 and one execution", code, h.effects(), body)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.execute:success:executed" {
		t.Fatalf("audit after execute = %s", got)
	}
	before := h.effects()

	foreignTD, err := wim.NewFakeIssuer("local", spiffeid.RequireTrustDomainFromString("foreign.example"), "tool-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignToken, err := foreignTD.Mint(wim.WorkloadID{TenantID: c2Tenant, AgentID: agent}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// An expired SVID signed by the process's own issuer: 1s lifetime, then waited out.
	shortLived, err := h.issuer.Mint(wim.WorkloadID{TenantID: c2Tenant, AgentID: agent}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2100 * time.Millisecond)
	for name, headers := range map[string]map[string]string{
		"no_credential":  nil,
		"static_key":     {"X-Api-Key": "ak_static_agent_key"},
		"opaque_bearer":  {"Authorization": "Bearer static-agent-key"},
		"foreign_domain": bearer(foreignToken),
		"expired":        bearer(shortLived),
	} {
		code, body := h.invoke(t, env("c2-svid-"+name), headers)
		if code != http.StatusUnauthorized || !strings.Contains(body, "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Fatalf("%s = %d %s, want 401", name, code, body)
		}
	}
	if code, body := h.invoke(t, env("c2-svid-other-agent"), bearer(h.mint(t, c2Tenant, other))); code != http.StatusForbidden {
		t.Fatalf("SVID of another agent = %d %s, want 403 principal_mismatch", code, body)
	}
	otherTenant := "01999999-0000-7000-8000-000000000c2f"
	if code, body := h.invoke(t, env("c2-svid-other-tenant"), bearer(h.mint(t, otherTenant, agent))); code != http.StatusNotFound {
		t.Fatalf("SVID of another tenant = %d %s, want 404", code, body)
	}
	if h.effects() != before {
		t.Fatalf("a refused credential reached execute: %d -> %d", before, h.effects())
	}
}

// startHITLValkey starts the token Valkey (pinned 9.1.2) and returns its address, password
// and container (terminated by exact reference).
func startHITLValkey(t *testing.T) (string, string, testcontainers.Container) {
	t.Helper()
	// Docker is shared by several agents; container start can take minutes on a loaded host.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	password := itRandomHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-c2-hitl-valkey-" + itRandomHex(t, 4), Image: hitlValkey, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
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
	port, err := container.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(host, port.Port())
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", addr, time.Second)
		if derr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey not reachable: %v", derr)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return addr, password, container
}

// hitlConfigure turns HITL on with the token key and the given Valkey.
func hitlConfigure(addr, password string, secretDir *string) func(*testing.T) {
	return func(t *testing.T) {
		*secretDir = writeTokenKey(t, testTokenKey)
		t.Setenv("AGP_IDENTITY_HITL_ENABLED", "true")
		t.Setenv("TOOLGW_SECRET_DIR", *secretDir)
		t.Setenv("TOOLGW_HITL_VALKEY_ADDR", addr)
		t.Setenv("TOOLGW_HITL_VALKEY_PASSWORD", password)
	}
}

// controlAPITokens mints like the control API: the same key and the same Valkey.
func controlAPITokens(t *testing.T, secretDir, addr, password string, opts ...hitl.TokenOption) *hitl.Tokens {
	t.Helper()
	store, err := hitl.NewValkeyTokenStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := hitl.NewTokens(projectedSecrets{dir: secretDir}, store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

func mintApproval(t *testing.T, tokens *hitl.Tokens, b hitl.Binding) string {
	t.Helper()
	token, _, err := tokens.Mint(context.Background(), itNewUUID(t), b)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestInvokeRiskAndApproval (integration): HITL on, real hitl Tokens over Valkey. Under the
// fail-closed risk context the irreversible high-risk tool is 403 risk_exceeded (with a
// risk.threshold_exceeded event); the low-risk one is 412 hitl_required without a token; a
// token minted by the control-API path for exactly this call admits exactly one execution;
// reuse, a token for another call, an expired token and a forged one are 403 with the
// gate's reason; with the token Valkey down a valid token is 503. No token reaches audit.
func TestInvokeRiskAndApproval(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read", "dataset.purge"})
	addr, password, valkey := startHITLValkey(t)
	var secretDir string
	h := bootC2(t, fx, hitlConfigure(addr, password, &secretDir), nil)
	tokens := controlAPITokens(t, secretDir, addr, password)
	svid := bearer(h.mint(t, c2Tenant, agent))
	call := func(capability, key, token string) (int, string) {
		headers := map[string]string{"Authorization": svid["Authorization"]}
		if token != "" {
			headers[toolgw.ApprovalTokenHeader] = token
		}
		return h.invoke(t, c2Envelope(c2Tenant, agent, capability, key, nil, c2Alice), headers)
	}
	expect := func(name string, code int, body string, wantCode int, wantAudit string) {
		t.Helper()
		if code != wantCode {
			t.Fatalf("%s = %d %s, want %d", name, code, body, wantCode)
		}
		if got := h.lastAudit(t, c2Tenant); got != wantAudit {
			t.Fatalf("%s audit = %s, want %s", name, got, wantAudit)
		}
	}

	code, body := call("dataset.purge", "c2-risk-deny", "")
	expect("risk deny", code, body, http.StatusForbidden, "agp.tool.invoke:denied:risk_exceeded")
	if h.riskEvents(t, c2Tenant) != 1 {
		t.Fatalf("risk.threshold_exceeded events = %d, want 1", h.riskEvents(t, c2Tenant))
	}
	// A token never overrides a deny band.
	code, body = call("dataset.purge", "c2-risk-deny-approved", mintApproval(t, tokens, c2Binding(agent, "dataset.purge")))
	expect("risk deny with token", code, body, http.StatusForbidden, "agp.tool.invoke:denied:risk_exceeded")

	code, body = call("dataset.read", "c2-hitl-required", "")
	expect("no token", code, body, http.StatusPreconditionFailed, "agp.tool.invoke:denied:hitl_required")
	if h.effects() != 0 {
		t.Fatalf("executed without approval: %d", h.effects())
	}

	approved := mintApproval(t, tokens, c2Binding(agent, "dataset.read"))
	code, body = call("dataset.read", "c2-approved", approved)
	expect("approved", code, body, http.StatusOK, "agp.tool.execute:success:executed")
	executed := h.effects()
	if executed != 2 {
		t.Fatalf("approved call effects = %d, want exactly one execution", executed)
	}
	code, body = call("dataset.read", "c2-reused", approved)
	expect("reused", code, body, http.StatusForbidden, "agp.tool.invoke:denied:approval_reused")

	mismatched := c2Binding(agent, "dataset.read")
	mismatched.ResourceID = "01999999-0000-7000-8000-000000000c2e"
	code, body = call("dataset.read", "c2-mismatch", mintApproval(t, tokens, mismatched))
	expect("mismatched", code, body, http.StatusForbidden, "agp.tool.invoke:denied:approval_mismatch")

	stale := controlAPITokens(t, secretDir, addr, password, hitl.WithTokenClock(func() time.Time { return time.Now().Add(-5 * time.Minute) }), hitl.WithTokenTTL(time.Minute))
	code, body = call("dataset.read", "c2-expired", mintApproval(t, stale, c2Binding(agent, "dataset.read")))
	expect("expired", code, body, http.StatusForbidden, "agp.tool.invoke:denied:approval_expired")

	code, body = call("dataset.read", "c2-forged", "hitl1.eyJ2IjoiMSJ9.Zm9yZ2Vk")
	expect("forged", code, body, http.StatusForbidden, "agp.tool.invoke:denied:approval_invalid")
	if h.effects() != executed {
		t.Fatalf("a refused token executed: %d -> %d", executed, h.effects())
	}
	if text := h.auditText(t, c2Tenant); strings.Contains(text, approved) || strings.Contains(text, "hitl1.") {
		t.Fatal("an approval token reached the audit trail")
	}

	t.Run("valkey_down_503", func(t *testing.T) {
		pending := mintApproval(t, tokens, c2Binding(agent, "dataset.read"))
		stopCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		timeout := 10 * time.Second
		if err := valkey.Stop(stopCtx, &timeout); err != nil {
			t.Fatal(err)
		}
		code, body := call("dataset.read", "c2-valkey-down", pending)
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "ERROR_CODE_V1_UNAVAILABLE") {
			t.Fatalf("redeem with Valkey down = %d %s, want 503", code, body)
		}
		if h.effects() != executed {
			t.Fatalf("executed with Valkey down: %d -> %d", executed, h.effects())
		}
	})
}

// c2PeerFixture is Alice -> Agent-A (grant) and a P4 sub-delegation A -> B, so B's hop
// passes the delegation check and the decision is the A2A guard's.
type c2PeerFixture struct{ agentA, agentB, grantA string }

func seedC2Peers(t *testing.T, db *sql.DB) c2PeerFixture {
	t.Helper()
	f := c2PeerFixture{agentA: seedC2Agent(t, db, c2Tenant), agentB: seedC2Agent(t, db, c2Tenant)}
	f.grantA = seedC2Grant(t, db, c2Tenant, c2Alice, f.agentA, "", 1, []string{"dataset.read"})
	seedC2Grant(t, db, c2Tenant, f.agentA, f.agentB, f.grantA, 2, []string{"dataset.read"})
	return f
}

// TestInvokePeerCallDepth (integration): with agp.a2a on the process installs the Postgres
// peer-call guard. Agent-B's hop through Agent-A (chain [Alice, A]) is refused with the
// guard's reason when no PeerCall is named, when the named PeerCall records another depth
// (a2a_peer_mismatch), when its trust tier is too low (a2a_trust_tier), and a chain over the
// depth cap is refused (delegation_depth_exceeded, before the guard); the matching PeerCall executes once (positive control). The risk
// context here is a trusted stand-in so the hop reaches the guard: under the production
// FailClosedRiskContext every peer hop is already a risk deny (asserted last).
func TestInvokePeerCallDepth(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	f := seedC2Peers(t, fx.app)
	a2a := func(t *testing.T) { t.Setenv("AGP_A2A_ENABLED", "true") }
	h := bootC2(t, fx, a2a, staticRiskContext{BlastRadius: 0, TrustScore: 100})
	svidB := bearer(h.mint(t, c2Tenant, f.agentB))
	hop := func(key, peerCall string, chain ...string) (int, string) {
		labels := map[string]any{}
		if peerCall != "" {
			labels[toolgw.PeerCallLabel] = peerCall
		}
		return h.invoke(t, c2Envelope(c2Tenant, f.agentB, "dataset.read", key, labels, chain...), svidB)
	}
	denied := func(name string, code int, body, reason string) {
		t.Helper()
		if code != http.StatusForbidden && code != http.StatusPreconditionFailed {
			t.Fatalf("%s = %d %s, want the guard's deny", name, code, body)
		}
		if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:"+reason {
			t.Fatalf("%s audit = %s, want %s", name, got, reason)
		}
		if h.effects() != 0 {
			t.Fatalf("%s executed", name)
		}
	}
	code, body := hop("c2-peer-none", "", c2Alice, f.agentA)
	denied("no PeerCall", code, body, "a2a_peer_call_missing")
	wrongDepth := seedC2PeerCall(t, fx.app, c2Tenant, f.agentA, f.agentB, "dataset.read", "internal", 3, f.grantA)
	code, body = hop("c2-peer-depth", wrongDepth, c2Alice, f.agentA)
	denied("PeerCall at another depth", code, body, "a2a_peer_mismatch")
	untrusted := seedC2PeerCall(t, fx.app, c2Tenant, f.agentA, f.agentB, "dataset.read", "untrusted", 2, f.grantA)
	code, body = hop("c2-peer-tier", untrusted, c2Alice, f.agentA)
	denied("untrusted tier for a write", code, body, "a2a_trust_tier")
	agentC := seedC2Agent(t, fx.app, c2Tenant)
	agentD := seedC2Agent(t, fx.app, c2Tenant)
	code, body = hop("c2-peer-over-cap", "", c2Alice, f.agentA, agentC, agentD)
	// Over the cap (MaxChainDepth 3) the P4 delegation check, which runs before the peer
	// guard (gateOrder), already refuses the chain: 412 delegation_depth_exceeded.
	if code != http.StatusPreconditionFailed || h.lastAudit(t, c2Tenant) != "agp.tool.invoke:denied:delegation_depth_exceeded" || h.effects() != 0 {
		t.Fatalf("chain over the depth cap = %d effects=%d %s (%s)", code, h.effects(), body, h.lastAudit(t, c2Tenant))
	}

	granted := seedC2PeerCall(t, fx.app, c2Tenant, f.agentA, f.agentB, "dataset.read", "internal", 2, f.grantA)
	if code, body = hop("c2-peer-ok", granted, c2Alice, f.agentA); code != http.StatusOK || h.effects() != 2 {
		t.Fatalf("matching PeerCall = %d effects=%d %s", code, h.effects(), body)
	}

	t.Run("fail_closed_risk_denies_every_hop_first", func(t *testing.T) {
		hp := bootC2(t, fx, a2a, nil)
		code, body := hp.invoke(t, c2Envelope(c2Tenant, f.agentB, "dataset.read", "c2-peer-failclosed", map[string]any{toolgw.PeerCallLabel: granted}, c2Alice, f.agentA),
			bearer(hp.mint(t, c2Tenant, f.agentB)))
		if code != http.StatusForbidden || hp.lastAudit(t, c2Tenant) != "agp.tool.invoke:denied:risk_exceeded" || hp.effects() != 0 {
			t.Fatalf("peer hop under FailClosedRiskContext = %d %s audit=%s", code, body, hp.lastAudit(t, c2Tenant))
		}
	})
}

// TestTokenConsumedBeforeLaterDeny (B8): the approval gate consumes the one-shot token
// before the peer-call guard runs, so an approved call the guard then denies has spent its
// token: retrying with a now-valid PeerCall and the same token is approval_reused, and only
// a fresh approval executes (fails closed: the approver must re-approve).
func TestTokenConsumedBeforeLaterDeny(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	f := seedC2Peers(t, fx.app)
	addr, password, _ := startHITLValkey(t)
	var secretDir string
	configure := func(t *testing.T) {
		hitlConfigure(addr, password, &secretDir)(t)
		t.Setenv("AGP_A2A_ENABLED", "true")
	}
	// Blast radius 4, trust 50: B's hop (depth 3, low, reversible, local) scores 78, the
	// approve band, so the call reaches the approval gate and then the peer guard.
	h := bootC2(t, fx, configure, staticRiskContext{BlastRadius: 4, TrustScore: 50})
	tokens := controlAPITokens(t, secretDir, addr, password)
	svidB := h.mint(t, c2Tenant, f.agentB)
	hop := func(key, peerCall, token string) (int, string) {
		labels := map[string]any{}
		if peerCall != "" {
			labels[toolgw.PeerCallLabel] = peerCall
		}
		headers := bearer(svidB)
		if token != "" {
			headers[toolgw.ApprovalTokenHeader] = token
		}
		return h.invoke(t, c2Envelope(c2Tenant, f.agentB, "dataset.read", key, labels, c2Alice, f.agentA), headers)
	}
	if code, body := hop("c2-later-unapproved", "", ""); code != http.StatusPreconditionFailed || h.lastAudit(t, c2Tenant) != "agp.tool.invoke:denied:hitl_required" {
		t.Fatalf("approve band without token = %d %s (%s)", code, body, h.lastAudit(t, c2Tenant))
	}
	token := mintApproval(t, tokens, c2Binding(f.agentB, "dataset.read"))
	if code, body := hop("c2-later-1", "", token); code != http.StatusForbidden || h.lastAudit(t, c2Tenant) != "agp.tool.invoke:denied:a2a_peer_call_missing" {
		t.Fatalf("approved call denied by the peer guard = %d %s (%s)", code, body, h.lastAudit(t, c2Tenant))
	}
	granted := seedC2PeerCall(t, fx.app, c2Tenant, f.agentA, f.agentB, "dataset.read", "internal", 2, f.grantA)
	if code, body := hop("c2-later-2", granted, token); code != http.StatusForbidden || h.lastAudit(t, c2Tenant) != "agp.tool.invoke:denied:approval_reused" {
		t.Fatalf("retry with the spent token = %d %s (%s), want 403 approval_reused", code, body, h.lastAudit(t, c2Tenant))
	}
	if h.effects() != 0 {
		t.Fatalf("executed with a spent token: %d", h.effects())
	}
	if code, body := hop("c2-later-3", granted, mintApproval(t, tokens, c2Binding(f.agentB, "dataset.read"))); code != http.StatusOK || h.effects() != 2 {
		t.Fatalf("re-approved call = %d effects=%d %s", code, h.effects(), body)
	}
}

// orderSpy records the gate sequence of one call.
type orderSpy struct {
	mu    sync.Mutex
	trace []string
}

func (s *orderSpy) hit(gate string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trace = append(s.trace, gate)
}

func (s *orderSpy) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.trace
	s.trace = nil
	return out
}

type spyLimiter struct{ s *orderSpy }

func (l spyLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error {
	l.s.hit("limiter")
	return nil
}

type spyDelegation struct{ s *orderSpy }

func (d spyDelegation) Check(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) (toolgw.DelegationDecision, error) {
	d.s.hit("delegation")
	return toolgw.DelegationDecision{Depth: 1}, nil
}

type spyIdentity struct{ s *orderSpy }

func (i spyIdentity) Verify(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) error {
	i.s.hit("identity")
	return nil
}

type spyRisk struct{ s *orderSpy }

func (r spyRisk) Evaluate(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) error {
	r.s.hit("risk")
	return nil
}

type spyApproval struct{ s *orderSpy }

func (a spyApproval) Authorize(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) error {
	a.s.hit("approval")
	return nil
}

type spyPeer struct{ s *orderSpy }

func (p spyPeer) Allow(context.Context, *platformv1.ActionEnvelopeV1, toolgw.Peer) error {
	p.s.hit("peer_call")
	return nil
}

type spyBundle struct{ s *orderSpy }

func (b spyBundle) Allow(context.Context, *platformv1.ActionEnvelopeV1) error {
	b.s.hit("bundle")
	return nil
}

type spyKill struct{ s *orderSpy }

func (k spyKill) Denied(context.Context, toolgw.Call) (bool, error) {
	k.s.hit("kill")
	return false, nil
}

type spyObserve struct{ s *orderSpy }

func (o spyObserve) AllowPrivileged(context.Context, toolgw.Call) (bool, error) {
	o.s.hit("observe")
	return true, nil
}

type spyExecutor struct{ s *orderSpy }

func (e spyExecutor) Execute(context.Context, toolgw.Call) (toolgw.Result, error) {
	e.s.hit("execute")
	return toolgw.Result{Output: json.RawMessage(`{"ok":true}`)}, nil
}

type spyAutonomy struct{ s *orderSpy }

func (a spyAutonomy) Authorize(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) error {
	a.s.hit("autonomy")
	return nil
}

// TestGateOrderPinned (B8): the gateway the process serves runs
// limiter -> kill -> OPA -> delegation -> identity -> risk -> approval -> [autonomy] ->
// peer-call guard -> hybrid bundle guard -> kill (the re-check) -> observe -> execute.
// autonomy_off: the order is gateOrderAutonomyOff (no autonomy gate). autonomy_on: the autonomy
// gate (the second OPA evaluation) runs after approval and before peer_call, exactly gateOrder.
// Every hook is replaced by a recording spy after boot; OPA (not a hook) is placed by a policy
// deny that stops the call after the limiter and the kill hook and before delegation.
func TestGateOrderPinned(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	h := bootC2(t, fx, func(t *testing.T) { t.Setenv("AGP_A2A_ENABLED", "true") }, nil)
	spy := &orderSpy{}
	register := []error{
		toolgw.RegisterLimiter(spyLimiter{spy}), toolgw.RegisterDelegationChecker(spyDelegation{spy}),
		toolgw.RegisterIdentityVerifier(spyIdentity{spy}), toolgw.RegisterRiskGate(spyRisk{spy}), toolgw.RegisterApprovalGate(spyApproval{spy}),
		toolgw.RegisterPeerCallGuard(spyPeer{spy}), toolgw.RegisterA2APack(func(context.Context) bool { return true }),
		toolgw.RegisterBundleGuard(spyBundle{spy}), toolgw.RegisterHybridPack(func(context.Context) bool { return true }),
		toolgw.RegisterKillPoller(spyKill{spy}), toolgw.RegisterObserveGate(spyObserve{spy}), toolgw.RegisterExecutor(spyExecutor{spy}),
	}
	if err := errors.Join(register...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolgw.RegisterKillPoller(spyKill{&orderSpy{}}) })
	svid := bearer(h.mint(t, c2Tenant, agent))
	without := func(order []string, drop string) []string {
		return slices.DeleteFunc(slices.Clone(order), func(g string) bool { return g == drop })
	}
	t.Run("autonomy_off", func(t *testing.T) {
		// A privileged (high, irreversible) direct hop: every gate applies.
		code, body := h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.purge", "c2-order-1", nil, c2Alice), svid)
		if code != http.StatusOK {
			t.Fatalf("all-allow spies = %d %s", code, body)
		}
		if got := spy.take(); !slices.Equal(got, without(gateOrderAutonomyOff, "opa")) {
			t.Fatalf("gate order = %v, want %v (gateOrderAutonomyOff %v)", got, without(gateOrderAutonomyOff, "opa"), gateOrderAutonomyOff)
		}
		code, body = h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.denied", "c2-order-2", nil, c2Alice), svid)
		if code != http.StatusForbidden {
			t.Fatalf("OPA deny = %d %s", code, body)
		}
		if got := spy.take(); !slices.Equal(got, gateOrder[:slices.Index(gateOrder, "opa")]) {
			t.Fatalf("gates before the OPA deny = %v, want %v", got, gateOrder[:slices.Index(gateOrder, "opa")])
		}
	})
	t.Run("autonomy_on", func(t *testing.T) {
		if err := toolgw.RegisterAutonomyGate(spyAutonomy{spy}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = toolgw.RegisterAutonomyGate(noAutonomy{}) })
		code, body := h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.purge", "c2-order-3", nil, c2Alice), svid)
		if code != http.StatusOK {
			t.Fatalf("all-allow spies = %d %s", code, body)
		}
		if got := spy.take(); !slices.Equal(got, without(gateOrder, "opa")) {
			t.Fatalf("gate order = %v, want %v (gateOrder %v)", got, without(gateOrder, "opa"), gateOrder)
		}
	})
}

// noAutonomy restores a pass-through autonomy gate after the subtest.
type noAutonomy struct{}

func (noAutonomy) Authorize(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) error {
	return nil
}

// TestHealthReadyzMirrorsMTLSWithPostgres: with a real Postgres and the Workload API
// delivered, /readyz is 200 on both the mTLS listener (client X.509-SVID) and the plain
// health listener, with identical bodies; the health listener still answers 404 for the
// invoke and identity routes that the mTLS listener serves.
func TestHealthReadyzMirrorsMTLSWithPostgres(t *testing.T) {
	fx := startToolGWPostgres(t)
	identityEnv(t)
	t.Setenv("TOOLGW_DATABASE_URL", fx.dsn)
	t.Setenv("TOOLGW_HEALTH_ADDR", "127.0.0.1:0")
	authority := newTestAuthority(t, testTD)
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t))}})
	waitReady(t, p)
	mtlsURL, healthURL := startListeners(t, p.process)
	mtls := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(authority.agentSVID(t), authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))}}
	get := func(path string) (int, string) {
		resp, err := mtls.Get(mtlsURL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	mtlsCode, mtlsBody := get("/readyz")
	code, body := healthGet(t, healthURL, http.MethodGet, "/readyz")
	if mtlsCode != http.StatusOK || code != mtlsCode || body != mtlsBody {
		t.Fatalf("readyz mTLS = %d %q, health = %d %q: want 200 on both, identical", mtlsCode, mtlsBody, code, body)
	}
	if c, _ := get(identityPath); c != http.StatusOK {
		t.Fatalf("control: identity route over mTLS with an agent SVID = %d, want 200", c)
	}
	for _, path := range []string{identityPath, invokePath} {
		if c, _ := healthGet(t, healthURL, http.MethodGet, path); c != http.StatusNotFound {
			t.Fatalf("health listener GET %s = %d, want 404", path, c)
		}
	}
	if c, _ := healthGet(t, healthURL, http.MethodPost, invokePath); c != http.StatusNotFound {
		t.Fatalf("health listener POST invoke = %d, want 404", c)
	}
}
