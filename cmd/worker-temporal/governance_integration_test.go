//go:build integration

package main

// integration: worker-temporal built from source (cmd/worker-temporal, the real
// binary, TEMPORAL_ENVIRONMENT=local) polls a real Temporal Server 1.32.0 against Postgres 18.6
// (every migration, RLS through tenancy_app) and Valkey 9.1.2, with both governance workflows
// requested, the HITL token key, the Tool Gateway URL and the kill recovery executor (a key
// generated at run time). The qualification override executor left with the data plane (
//). The control-api side is composed in the test as
// cmd/control-api/mount_governance.go does (Starter on platform-workflows,
// policies/governance/maker_checker.rego), and the Tool Gateway is the in-process gateway of the
// HITL harness (internal/modules/governance/hitl/http_integration_test.go, copied: a test file
// cannot be imported) redeeming tokens through hitl.Tokens on the same Valkey and key. The
// tenant ObjectStore is the fakeS3 double (worker_integration_test.go). The process-wide
// toolgw hooks are installed by this test only.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.temporal.io/sdk/client"
)

const (
	govValkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
	govTrace       = "0123456789abcdef0123456789abcdef"
	govSpan        = "0123456789abcdef"
	govKillKeyID   = "kill-it-1"
	govToolScope   = "payments.refund.execute"
)

// startValkey runs the pinned Valkey with a password and returns host:port and the password.
func startValkey(ctx context.Context, t *testing.T) (string, string) {
	t.Helper()
	password := randHex(t, 16)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p4-gov-valkey-" + randHex(t, 4), Image: govValkeyImage, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--save", "", "--appendonly", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, port := mappedHost(ctx, t, c, "6379/tcp")
	return net.JoinHostPort(host, port), password
}

// valkeyGet is a minimal RESP AUTH + GET (the stores' own clients are unexported).
func valkeyGet(t *testing.T, addr, password, key string) (string, bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	cmd := func(args ...string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
		}
		return b.String()
	}
	if _, err := io.WriteString(conn, cmd("AUTH", password)+cmd("GET", key)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	if line, err := r.ReadString('\n'); err != nil || strings.TrimSpace(line) != "+OK" {
		t.Fatalf("valkey auth: %q %v", line, err)
	}
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	line = strings.TrimSpace(line)
	if line == "$-1" {
		return "", false
	}
	var n int
	if _, err := fmt.Sscanf(line, "$%d", &n); err != nil {
		t.Fatalf("valkey reply %q", line)
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf[:n]), true
}

// ---- the HITL harness's fixture and Tool Gateway (copied from
// internal/modules/governance/hitl/http_integration_test.go) ----------------------------------

type govFixture struct {
	TenantID  string          `json:"tenant_id"`
	Approver  string          `json:"approver_principal_id"`
	Requester string          `json:"requester_principal_id"`
	Sponsor   string          `json:"sponsor_principal_id"`
	GrantID   string          `json:"grant_id"`
	Tool      json.RawMessage `json:"tool"`
	Risk      struct {
		BlastRadius int `json:"blast_radius"`
		TrustScore  int `json:"trust_score"`
	} `json:"risk_context"`
	Create json.RawMessage `json:"create"`
}

type govTool struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	JSONSchema    json.RawMessage `json:"json_schema"`
	BaseRisk      string          `json:"base_risk"`
	Reversibility string          `json:"reversibility"`
	Environments  []string        `json:"environments"`
}

type govEffects struct {
	mu   sync.Mutex
	args []string
}

func (s *govEffects) Execute(_ context.Context, call toolgw.Call) (toolgw.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.args = append(s.args, string(call.Arguments))
	return toolgw.Result{Output: json.RawMessage(`{"refund":"executed"}`)}, nil
}

func (s *govEffects) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.args)
}

type govAllowLimiter struct{}

func (govAllowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

type govAgentAuth struct{ trusted policy.TrustedContext }

func (a govAgentAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	copied := a.trusted
	return &copied, nil
}

type govRiskContext toolgw.RiskContext

func (f govRiskContext) RiskContext(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) (toolgw.RiskContext, error) {
	return toolgw.RiskContext(f), nil
}

// govTokenCapture remembers presented tokens so the test can replay a consumed one.
type govTokenCapture struct {
	mu     sync.Mutex
	tokens []string
	bodies [][]byte
	next   http.Handler
}

func (c *govTokenCapture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if token := r.Header.Get(toolgw.ApprovalTokenHeader); token != "" {
		c.mu.Lock()
		c.tokens, c.bodies = append(c.tokens, token), append(c.bodies, body)
		c.mu.Unlock()
	}
	c.next.ServeHTTP(w, r)
}

func (c *govTokenCapture) last() (string, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tokens) == 0 {
		return "", nil
	}
	return c.tokens[len(c.tokens)-1], c.bodies[len(c.bodies)-1]
}

func inTenant(t *testing.T, app *sql.DB, tenant string, fn func(context.Context, *sql.Tx) error) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = fn(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// startGovGateway seeds the refund tool, the requester agent and the grant, and serves the
// Tool Gateway with the risk gate and the HITL approval gate redeeming through tokens.
func startGovGateway(t *testing.T, app *sql.DB, fx govFixture, tokens *hitl.Tokens, effects *govEffects) (*httptest.Server, *govTokenCapture) {
	t.Helper()
	var tool govTool
	if err := json.Unmarshal(fx.Tool, &tool); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	inTenant(t, app, fx.TenantID, func(ctx context.Context, tx *sql.Tx) error {
		toolID, _ := types.NewUUIDv7()
		versionID, _ := types.NewUUIDv7()
		if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,$4,1,$5,$5,$6)`, toolID, fx.TenantID, tool.Name, tool.Description, now, "seed-tool-"+tool.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
			VALUES ($1,$2,$3,1,$4::jsonb,$5::agp_tool_base_risk,$6::agp_tool_reversibility,$7,$8,$9,'legacy')`,
			versionID, fx.TenantID, toolID, string(tool.JSONSchema), tool.BaseRisk, tool.Reversibility, pq.Array(tool.Environments), now, "seed-version-"+tool.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,'refund-agent','hosted','hosted','enforce','required',$3,true,$4,$4,$5)`, fx.Requester, fx.TenantID, fx.Sponsor, now, "seed-agent"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
			environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
			VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8,1,$9,now(),'seed-grant')`, fx.GrantID, fx.TenantID, fx.Approver, fx.Requester,
			pq.Array([]string{tool.Name}), pq.Array([]string{"staging", "prod-saas"}), now.Add(-time.Hour), now.Add(24*time.Hour), fx.Sponsor)
		return err
	})
	for _, err := range []error{toolgw.RegisterLimiter(govAllowLimiter{}), toolgw.RegisterExecutor(effects), toolgw.InstallDelegationChecker(app)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	source, err := os.ReadFile("../../policies/governance/risk_map.rego")
	if err != nil {
		t.Fatal(err)
	}
	riskMap, err := toolgw.NewRiskMap(string(source))
	if err != nil {
		t.Fatal(err)
	}
	riskGate := toolgw.RiskGateHook{
		Scorer:  func(f toolgw.RiskFactors) int { return risk.Score(risk.RiskInput(f)).Score },
		Map:     riskMap,
		Context: govRiskContext{BlastRadius: fx.Risk.BlastRadius, TrustScore: fx.Risk.TrustScore},
		Emitter: toolgw.PostgresRiskEmitter{DB: app},
	}
	if err = toolgw.InstallRiskGate(riskGate); err != nil {
		t.Fatal(err)
	}
	if err = toolgw.InstallApprovalGate(toolgw.ApprovalGateHook{Risk: riskGate, Redeem: func(ctx context.Context, token string, b toolgw.TokenBinding) (string, error) {
		return tokens.Redeem(ctx, token, hitl.Binding(b))
	}}); err != nil {
		t.Fatal(err)
	}
	allow := policy.New("test-allow-all", map[string]string{"authz.rego": "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"allow\", \"reasons\": [\"test_allow\"], \"obligations\": []}\n"})
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: govAgentAuth{trusted: policy.TrustedContext{TenantID: fx.TenantID, PrincipalID: fx.Requester,
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}},
		Capabilities: toolgw.PostgresCapabilities{DB: app}, Policy: allow, Recorder: toolgw.PostgresRecorder{DB: app},
		PackEnabled: func(context.Context) bool { return true }, IdentityPackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(toolgw.RoutePattern, toolgw.WithApprovalToken(gw))
	capture := &govTokenCapture{next: mux}
	srv := httptest.NewServer(capture)
	t.Cleanup(srv.Close)
	return srv, capture
}

// ---- helpers ---------------------------------------------------------------------------------

func newV7(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func serveAs(t *testing.T, h http.Handler, ctx context.Context, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, reader).WithContext(ctx))
	return rec
}

func hitlActor(t *testing.T, tenant, principal, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return hitl.WithActor(ctx, hitl.Actor{PrincipalID: principal, Role: role, RequestID: newV7(t), TraceID: govTrace, SpanID: govSpan,
		IdempotencyKey: "gov-" + randHex(t, 8), Environment: "staging"})
}

// hitlFiler is hitlActor for the fixture's requester filing its own approval: the requester is
// the refund agent (the gateway of this test authenticates it as an AGENT) and the fixture's
// envelope is AGENT-typed, which create accepts only from a caller authenticated as that
// agent (review F1). The role is carried and ignored, as for any agent.
func hitlFiler(t *testing.T, tenant, principal, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return hitl.WithActor(ctx, hitl.Actor{PrincipalID: principal, Role: role, RequestID: newV7(t), TraceID: govTrace, SpanID: govSpan,
		IdempotencyKey: "gov-" + randHex(t, 8), Environment: "staging", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT})
}

// govRiskScorer is the recompute control-api composes for agent-filed approvals
// (cmd/control-api hitl_risk.go) over this test's database and the fixture's fixed risk
// context, the one this test's gateway scores with.
func govRiskScorer(app *sql.DB, fx govFixture) hitl.RiskScorer {
	capabilities := toolgw.PostgresCapabilities{DB: app}
	return func(ctx context.Context, tenantID string, envelope *platformv1.ActionEnvelopeV1, toolVersion int) (hitl.RiskAssessment, error) {
		capability, err := capabilities.Lookup(ctx, envelope.GetCapability(), toolVersion)
		if err != nil {
			return hitl.RiskAssessment{}, err
		}
		f := toolgw.RiskFactorsFor(toolgw.Call{TenantID: tenantID, Capability: capability.Name, ToolVersion: capability.ToolVersion,
			BaseRisk: capability.BaseRisk, Reversibility: capability.Reversibility, Environment: envelope.GetEnvironment()},
			envelope, toolgw.RiskContext{BlastRadius: fx.Risk.BlastRadius, TrustScore: fx.Risk.TrustScore})
		result := risk.Score(risk.RiskInput(f))
		out := hitl.RiskAssessment{Score: result.Score}
		for _, factor := range result.Breakdown {
			out.Breakdown = append(out.Breakdown, hitl.RiskFactor{Factor: factor.Name, Points: factor.Points})
		}
		return out, nil
	}
}

func sodActor(t *testing.T, tenant, principal, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return sod.WithActor(ctx, sod.Actor{PrincipalID: principal, Role: role, RequestID: newV7(t), TraceID: govTrace, SpanID: govSpan,
		IdempotencyKey: "gov-" + randHex(t, 8), Environment: "local"})
}

func killActor(t *testing.T, tenant, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return kill.WithActor(ctx, kill.Actor{PrincipalID: principal, Role: "operator", RequestID: newV7(t), TraceID: govTrace, SpanID: govSpan,
		IdempotencyKey: "gov-" + randHex(t, 8)})
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return out
}

func auditCount(t *testing.T, admin *sql.DB, tenant, action string) int {
	t.Helper()
	return count(t, admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenant, action)
}

// TestWorkerRunsGovernanceWorkflows is the task's integration requirement (spec F19-F23).
func TestWorkerRunsGovernanceWorkflows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	raw, err := os.ReadFile("../../ui/e2e/fixtures/hitl-refund-approve.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx govFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	tenant := fx.TenantID
	admin, app, appDSN := startPostgres(ctx, t)
	frontend := startTemporal(ctx, t)
	valkeyAddr, valkeyPassword := startValkey(ctx, t)
	for _, pack := range []string{"exec.temporal", "agp.identity"} {
		if _, err := admin.ExecContext(ctx, `INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ($1,$2,'enabled')`, tenant, pack); err != nil {
			t.Fatal(err)
		}
	}

	// Secrets generated at run time: the HITL token key and the kill signing key.
	dir := t.TempDir()
	tokenKey := randHex(t, 24)
	killKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(killKey)
	if err != nil {
		t.Fatal(err)
	}
	// The tenant ObjectStore shared by the control side and the worker.
	s3 := httptest.NewServer(&fakeS3{objects: map[string][]byte{}})
	t.Cleanup(s3.Close)
	access, secret := "fixture"+randHex(t, 6), randHex(t, 20)
	objects, err := object.New(s3.URL, "tenant-objects", access, secret)
	if err != nil {
		t.Fatal(err)
	}

	// The Tool Gateway, redeeming on the same Valkey with the same key.
	tokenStore, err := hitl.NewValkeyTokenStore(valkeyAddr, valkeyPassword)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := hitl.NewTokens(secrets.NewLocalStub(map[string][]byte{hitl.TokenKeySecretName: []byte(tokenKey)}), tokenStore)
	if err != nil {
		t.Fatal(err)
	}
	effects := &govEffects{}
	gateway, capture := startGovGateway(t, app, fx, tokens, effects)

	// The worker binary, built from cmd/worker-temporal.
	bin := filepath.Join(dir, "worker-temporal")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", bin, "github.com/pingalert/agent-guard/cmd/worker-temporal").CombinedOutput(); err != nil {
		t.Fatalf("build worker: %v: %s", err, out)
	}
	fallback := filepath.Join(dir, "kill-fallback")
	if err := os.Mkdir(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	health := freeAddr(t)
	env := append(os.Environ(),
		"TEMPORAL_ENVIRONMENT=local", "TEMPORAL_FRONTEND_ADDRESS="+frontend, "TEMPORAL_RECONCILE_INTERVAL=1s", "WORKER_HEALTH_ADDR="+health,
		"PLATFORM_ENTITLEMENTS_FILE="+writeFile(t, dir, "entitlements.json", `{"exec.temporal":"enabled","agp.identity":"enabled"}`),
		"TEMPORAL_WORKFLOWS="+hitlwf.WorkflowName+","+sodwf.WorkflowName,
		"WORKER_DATABASE_URL_FILE="+writeFile(t, dir, "database-url", appDSN),
		"WORKER_S3_ENDPOINT="+s3.URL, "WORKER_S3_BUCKET=tenant-objects",
		"WORKER_S3_ACCESS_KEY_FILE="+writeFile(t, dir, "access-key", access), "WORKER_S3_SECRET_KEY_FILE="+writeFile(t, dir, "secret-key", secret),
		"WORKER_HITL_TOKEN_KEY_FILE="+writeFile(t, dir, "token-key", tokenKey),
		"WORKER_HITL_TOOLGW_URL="+gateway.URL+"/v1/tool-gateway/invoke",
		"WORKER_VALKEY_ADDR="+valkeyAddr, "WORKER_VALKEY_PASSWORD_FILE="+writeFile(t, dir, "valkey-password", valkeyPassword),
		"WORKER_KILL_SIGNING_KEY_FILE="+writeFile(t, dir, "private-key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der}))),
		"WORKER_KILL_KEY_ID="+govKillKeyID, "WORKER_KILL_FALLBACK_DIR="+fallback, "WORKER_KILL_TTL_SECONDS=30",
		"WORKER_MAKER_CHECKER_FILE="+writeFile(t, dir, "maker-checker.yaml", "agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 2\n      maxTotalDays: 21\n      chainGapDays: 7\n"))
	boot := exec.CommandContext(ctx, bin, "bootstrap")
	boot.Env = env
	if out, err := boot.CombinedOutput(); err != nil {
		t.Fatalf("worker bootstrap: %v: %s", err, out)
	}
	w := exec.Command(bin)
	w.Env = env
	logs, err := os.Create(filepath.Join(dir, "worker.log"))
	if err != nil {
		t.Fatal(err)
	}
	w.Stdout, w.Stderr = logs, logs
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = w.Process.Signal(os.Interrupt)
		_ = w.Wait()
		_ = logs.Close()
		if t.Failed() {
			b, _ := os.ReadFile(logs.Name())
			t.Logf("worker log:\n%s", b)
		}
	})
	eventually(t, "worker ready", func() error {
		resp, err := http.Get("http://" + health + "/readyz")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("readyz %d", resp.StatusCode)
		}
		return nil
	})

	// The control-api side (mount_governance.go): Starter on platform-workflows.
	c, err := client.DialContext(ctx, client.Options{HostPort: frontend, Namespace: "platform-local"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	reg := exectemporal.NewRegistry()
	hp, err := hitlwf.NewPlugin(stubHITL{})
	if err != nil {
		t.Fatal(err)
	}
	sp, err := sodwf.NewPlugin(stubSoD{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []exectemporal.Plugin{hp, sp} {
		if err := reg.RegisterPlugin(p); err != nil {
			t.Fatal(err)
		}
	}
	starter := exectemporal.Starter{Executor: c, TaskQueue: itTaskQueue, Registry: reg, Entitlements: func(context.Context) (kernel.Entitlements, error) {
		return kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackEnabled}, nil
	}}
	on := func(context.Context) bool { return true }
	hitlOpts := []hitl.Option{hitl.WithPack(on), hitl.WithObjects(objects), hitl.WithWorkflows(hitlwf.Client{Starter: starter, Signaler: c}),
		hitl.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))), hitl.WithRiskScorer(govRiskScorer(app, fx)), hitl.WithKillGuard(govKillGuard(t, app))}
	hitlHandler := hitl.NewHandler(hitl.NewService(app, hitlOpts...))
	policySource, err := os.ReadFile("../../policies/governance/maker_checker.rego")
	if err != nil {
		t.Fatal(err)
	}
	capCfg := sod.DefaultCapConfig()
	mcPolicy, err := sod.NewPolicy(string(policySource), capCfg)
	if err != nil {
		t.Fatal(err)
	}
	sodHandler := sod.NewHandler(sod.NewService(app, sod.WithPack(on), sod.WithCapConfig(capCfg), sod.WithObjects(objects), sod.WithPolicy(mcPolicy),
		sod.WithWorkflows(sodwf.Client{Starter: starter, Signaler: c})))

	hitlResult := func(t *testing.T, id string) hitlwf.Result {
		t.Helper()
		wctx, wcancel := context.WithTimeout(ctx, 2*time.Minute)
		defer wcancel()
		var res hitlwf.Result
		if err := c.GetWorkflow(wctx, tenant+"/"+hitlwf.WorkflowID(id), "").Get(wctx, &res); err != nil {
			t.Fatalf("HITL workflow: %v", err)
		}
		return res
	}
	sodResult := func(t *testing.T, id string) sodwf.Result {
		t.Helper()
		wctx, wcancel := context.WithTimeout(ctx, 2*time.Minute)
		defer wcancel()
		var res sodwf.Result
		if err := c.GetWorkflow(wctx, tenant+"/"+sodwf.WorkflowID(id), "").Get(wctx, &res); err != nil {
			t.Fatalf("maker-checker workflow: %v", err)
		}
		return res
	}
	// a filing names a run that has a row; the fixture's agent owns it.
	seedRun := func(t *testing.T, run string) {
		t.Helper()
		var have int
		if err := admin.QueryRow(`SELECT count(*) FROM agent_runs WHERE id = $1`, run).Scan(&have); err != nil || have != 0 {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		version, _ := types.NewUUIDv7()
		if _, err := admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,(SELECT coalesce(max(ordinal), 0) + 1 FROM agent_versions WHERE agent_id = $3),$4,$4,now(),$5)`,
			version, fx.TenantID, fx.Requester, "sha256:"+strings.Repeat("c", 64), "seed-version-"+run); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
			VALUES ($1,$2,$3,'refund','staging','running',now(),$4)`, run, fx.TenantID, version, "seed-run-"+run); err != nil {
			t.Fatal(err)
		}
	}
	createBody := func(t *testing.T, refund string, amount int, run string) []byte {
		t.Helper()
		seedRun(t, run)
		var body map[string]any
		if err := json.Unmarshal(fx.Create, &body); err != nil {
			t.Fatal(err)
		}
		inv := body["invocation"].(map[string]any)
		inv["arguments"] = map[string]any{"refund_id": refund, "amount_minor": amount}
		envl := inv["envelope"].(map[string]any)
		envl["labels"] = map[string]any{"team": "support", "agent_run_id": run}
		envl["idempotency_key"] = "refund-" + strings.ReplaceAll(refund, "_", "-")
		out, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	invokeGateway := func(t *testing.T, body []byte, token string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, gateway.URL+"/v1/tool-gateway/invoke", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set(toolgw.ApprovalTokenHeader, token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	createChange := func(t *testing.T, role, maker string, kind sod.Kind, payload map[string]any) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"kind": kind, "payload": payload})
		out := decodeMap(t, serveAs(t, sodHandler, sodActor(t, tenant, maker, role), http.MethodPost, "/v1/change-requests", body), http.StatusCreated)
		return out["id"].(string)
	}
	approveChange := func(t *testing.T, id, checker string) {
		t.Helper()
		out := decodeMap(t, serveAs(t, sodHandler, sodActor(t, tenant, checker, "change-approver"), http.MethodPost, "/v1/change-requests/"+id+"/approve", nil), http.StatusOK)
		if out["state"] != sod.StateApproved {
			t.Fatalf("approve %v", out)
		}
	}
	changeRow := func(t *testing.T, id string) (string, string) {
		t.Helper()
		var state, execution string
		if err := admin.QueryRowContext(ctx, `SELECT state, execution_state FROM sod_change_requests WHERE id = $1`, id).Scan(&state, &execution); err != nil {
			t.Fatal(err)
		}
		return state, execution
	}

	t.Run("hitl_resume", func(t *testing.T) {
		run := newV7(t)
		body := createBody(t, "rf_7001", 4200, run)
		var create struct {
			Invocation json.RawMessage `json:"invocation"`
		}
		if err := json.Unmarshal(body, &create); err != nil {
			t.Fatal(err)
		}
		before := effects.count()
		if status, out := invokeGateway(t, create.Invocation, ""); status != http.StatusPreconditionFailed || effects.count() != before {
			t.Fatalf("unapproved call: %d %s", status, out)
		}
		created := decodeMap(t, serveAs(t, hitlHandler, hitlFiler(t, tenant, fx.Requester, "agent-owner"), http.MethodPost, "/v1/approvals", body), http.StatusCreated)
		id := created["id"].(string)
		approved := decodeMap(t, serveAs(t, hitlHandler, hitlActor(t, tenant, fx.Approver, "admin"), http.MethodPost, "/v1/approvals/"+id+"/approve", nil), http.StatusOK)
		if approved["state"] != hitl.StateApproved {
			t.Fatalf("approved %v", approved)
		}
		if res := hitlResult(t, id); res.Outcome != hitlwf.OutcomeResumed {
			t.Fatalf("workflow outcome %+v", res)
		}
		if got := effects.count() - before; got != 1 {
			t.Fatalf("executions after approve = %d, want 1", got)
		}
		var resume, tokenState string
		var jti sql.NullString
		if err := admin.QueryRowContext(ctx, `SELECT resume_state, token_state, token_jti::text FROM hitl_approval_requests WHERE id = $1`, id).Scan(&resume, &tokenState, &jti); err != nil {
			t.Fatal(err)
		}
		if resume != hitl.ResumeResumed || tokenState != hitl.TokenConsumed || !jti.Valid {
			t.Fatalf("row resume=%s token=%s jti=%v", resume, tokenState, jti)
		}
		token, resumedBody := capture.last()
		sum := sha256.Sum256([]byte(token))
		if value, ok := valkeyGet(t, valkeyAddr, valkeyPassword, "hitl:token:"+jti.String); token == "" || !ok || value != "1:"+hex.EncodeToString(sum[:]) {
			t.Fatalf("valkey hitl:token:%s = %q (present %v)", jti.String, value, ok)
		}
		if n := count(t, admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND aggregate_id = $2 AND event_type = 'agp.approval.resumed'`, tenant, id); n != 1 {
			t.Fatalf("agp.approval.resumed events %d", n)
		}
		if status, out := invokeGateway(t, resumedBody, token); status != http.StatusForbidden || effects.count()-before != 1 {
			t.Fatalf("token replay: %d %s executions %d", status, out, effects.count()-before)
		}
	})

	t.Run("hitl_expiry", func(t *testing.T) {
		short := hitl.NewHandler(hitl.NewService(app, append(append([]hitl.Option{}, hitlOpts...), hitl.WithTimeout(4*time.Second))...))
		run := newV7(t)
		before := effects.count()
		created := decodeMap(t, serveAs(t, short, hitlFiler(t, tenant, fx.Requester, "agent-owner"), http.MethodPost, "/v1/approvals",
			createBody(t, "rf_7002", 100, run)), http.StatusCreated)
		id := created["id"].(string)
		eventually(t, "approval expired", func() error {
			var state string
			if err := admin.QueryRowContext(ctx, `SELECT state FROM hitl_approval_requests WHERE id = $1`, id).Scan(&state); err != nil {
				return err
			}
			if state != hitl.StateExpired {
				return fmt.Errorf("state %s", state)
			}
			return nil
		})
		if res := hitlResult(t, id); res.Outcome != hitlwf.OutcomeExpired {
			t.Fatalf("workflow outcome %+v", res)
		}
		var jti sql.NullString
		var tokenState string
		if err := admin.QueryRowContext(ctx, `SELECT token_state, token_jti::text FROM hitl_approval_requests WHERE id = $1`, id).Scan(&tokenState, &jti); err != nil {
			t.Fatal(err)
		}
		if tokenState != hitl.TokenNone || jti.Valid || effects.count() != before {
			t.Fatalf("expiry minted or executed: token=%s jti=%v effects=%d", tokenState, jti, effects.count()-before)
		}
		if auditCount(t, admin, tenant, "agp.approval.expire") < 1 {
			t.Fatal("no agp.approval.expire audit row")
		}
	})

	operator, auditor := newV7(t), newV7(t)

	t.Run("sod_policy_change", func(t *testing.T) {
		executesBefore := auditCount(t, admin, tenant, "agp.change.execute")
		id := createChange(t, "operator", operator, sod.KindPolicyChange, map[string]any{"target": "tool_high_consequence", "tool_name": govToolScope,
			"tool_version": 1, "high_consequence": true})
		approveChange(t, id, auditor)
		if res := sodResult(t, id); res.Outcome != sodwf.OutcomeExecuted {
			t.Fatalf("workflow outcome %+v", res)
		}
		if state, execution := changeRow(t, id); state != sod.StateApproved || execution != sodwf.ExecExecuted {
			t.Fatalf("change state=%s execution=%s", state, execution)
		}
		if n := count(t, admin, `SELECT count(*) FROM tool_high_consequence WHERE tenant_id = $1 AND tool_name = $2 AND tool_version = 1 AND high_consequence
			AND change_request_id = $3`, tenant, govToolScope, id); n != 1 {
			t.Fatalf("tool_high_consequence rows %d", n)
		}
		if got := auditCount(t, admin, tenant, "agp.change.execute"); got != executesBefore+1 {
			t.Fatalf("agp.change.execute audit rows %d, want %d", got, executesBefore+1)
		}
	})

	t.Run("sod_kill_recovery", func(t *testing.T) {
		signer, err := kill.NewSigner(govKillKeyID, killKey)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{govKillKeyID: &killKey.PublicKey})
		if err != nil {
			t.Fatal(err)
		}
		primary, err := kill.NewValkeyStore(valkeyAddr, valkeyPassword)
		if err != nil {
			t.Fatal(err)
		}
		fileStore, err := kill.NewFileStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		pubr, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: app}, Primary: primary, Fallback: fileStore,
			Signer: signer, Verifier: verifier, TTL: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		killSvc := kill.NewService(app, pubr)
		scope, scopeID, reason := "tool", govToolScope, "incident: refund storm"
		record, _, err := killSvc.Engage(killActor(t, tenant, operator), kill.EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
		if err != nil {
			t.Fatalf("engage: %v", err)
		}
		snapshot := func() kill.KillSnapshotV1 {
			raw, err := primary.Fetch(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := verifier.Verify(raw, tenant)
			if err != nil {
				t.Fatalf("kill:%s does not verify: %v", tenant, err)
			}
			return snap
		}
		engaged := snapshot()
		executesBefore := auditCount(t, admin, tenant, "agp.change.execute")
		id := createChange(t, "operator", operator, sod.KindKillRecovery, map[string]any{"kill_id": record.ID, "scope": scope, "scope_id": scopeID})
		approveChange(t, id, auditor)
		if res := sodResult(t, id); res.Outcome != sodwf.OutcomeExecuted {
			t.Fatalf("workflow outcome %+v", res)
		}
		if state, execution := changeRow(t, id); state != sod.StateApproved || execution != sodwf.ExecExecuted {
			t.Fatalf("change state=%s execution=%s", state, execution)
		}
		var ackBy, reenableBy sql.NullString
		if err := admin.QueryRowContext(ctx, `SELECT ack_principal_id::text, reenable_principal_id::text FROM kill_records
			WHERE id = $1 AND ack_at IS NOT NULL AND reenabled_at IS NOT NULL`, record.ID).Scan(&ackBy, &reenableBy); err != nil {
			t.Fatalf("kill not acknowledged and re-enabled: %v", err)
		}
		if ackBy.String != sodExecutorPrincipal || reenableBy.String != sodExecutorPrincipal {
			t.Fatalf("recovery principals ack=%s reenable=%s", ackBy.String, reenableBy.String)
		}
		for action, want := range map[string]int{"kill.ack": 1, "kill.reenable": 1, "agp.change.execute": executesBefore + 1} {
			if got := auditCount(t, admin, tenant, action); got != want {
				t.Fatalf("%s audit rows %d, want %d", action, got, want)
			}
		}
		after := snapshot()
		if after.Version <= engaged.Version {
			t.Fatalf("kill snapshot not republished: version %d after %d", after.Version, engaged.Version)
		}
		found := false
		for _, e := range after.Entries {
			if e.ID == record.ID {
				found = e.ReenabledAt != nil
			}
		}
		if !found {
			t.Fatalf("republished snapshot does not carry the re-enabled kill: %+v", after.Entries)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		resp, err := http.Get("http://" + health + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		metrics, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		for _, want := range []string{`worker_sod_executor_composed{kind="kill_recovery"} 1`,
			`worker_hitl_resume_total{outcome="resumed"} 1`, `worker_sod_execute_total{outcome="executed"} 2`, `worker_sod_execute_total{outcome="failed"} 0`,
			"worker_packs_default_enabled 0"} {
			if !strings.Contains(string(metrics), want) {
				t.Fatalf("metrics lack %s:\n%s", want, metrics)
			}
		}
		if strings.Contains(string(metrics), "qualification_override") {
			t.Fatalf("metrics name the removed qualification_override executor:\n%s", metrics)
		}
	})
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("integration deadline exceeded")
	}
}
