//go:build integration

package hitl

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	temporalhitl "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/worker"
)

// integration: the whole HITL approve path against real services. Postgres
// 18.6 (governance migrations through the real per-module runner, RLS, the audit chain and
// the outbox guard), Valkey 9.1.2 (the one-shot token store), the pinned Temporal Server
// 1.32.0 image running the chart's own in-memory config (rendered with helm template, the
// namespace and TenantID search attribute created by exectemporal.Bootstrap, the worker
// driven by the P1 Supervisor), and the real Tool Gateway (toolgw.New with the Postgres
// capability registry, recorder, delegation checker, the real Go risk scorer
// internal/modules/governance/risk.Score mapped by policies/governance/risk_map.rego, and
// the HITL ApprovalGate). Limitations, recorded in the evidence: the ObjectStore is an
// in-memory double of the P0 object.ObjectStore contract (the source-built MinIO fixture
// image is not available on this host), and OPA uses an allow-all bundle because the
// unforked platform authz.rego allows only dataset.read by users (same as the P4 risk
// integration precedent).
//
// When HITL_PLAYWRIGHT_BACKEND=1, TestMain runs no tests: it serves this stack over HTTP
// for ui/e2e/approval-approve.spec.ts (see runPlaywrightBackend).

const (
	postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	valkeyImage   = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
	temporalImage = "docker.io/temporalio/server:1.32.0@sha256:c3e752127759616bb1615e0f9ba0e21635aeb5fdeb922de4f371c350955f46ae"
	taskQueue     = "platform-workflows"
	itRequestID   = "01999999-0000-7000-8000-0000000000b9"
	itTrace       = "0123456789abcdef0123456789abcdef"
	itSpan        = "0123456789abcdef"
	itMissing     = "01999999-0000-7000-8000-0000000000ff"
	tokenKeyBytes = "hitl-integration-key-0123456789abcdef-0123456789"
)

type refundFixture struct {
	TenantID       string          `json:"tenant_id"`
	OtherTenantID  string          `json:"other_tenant_id"`
	Approver       string          `json:"approver_principal_id"`
	SecondApprover string          `json:"second_approver_principal_id"`
	Requester      string          `json:"requester_principal_id"`
	Sponsor        string          `json:"sponsor_principal_id"`
	GrantID        string          `json:"grant_id"`
	Tool           json.RawMessage `json:"tool"`
	RiskContext    struct {
		BlastRadius int `json:"blast_radius"`
		TrustScore  int `json:"trust_score"`
	} `json:"risk_context"`
	Create json.RawMessage `json:"create"`
	Expect struct {
		RefusedStatus          int    `json:"refused_status"`
		RefusedCode            string `json:"refused_code"`
		CreatedState           string `json:"created_state"`
		ApprovedState          string `json:"approved_state"`
		ApprovedResumeResponse string `json:"approved_resume_state_in_response"`
		FinalResumeState       string `json:"final_resume_state"`
		FinalTokenState        string `json:"final_token_state"`
		WorkflowOutcome        string `json:"workflow_outcome"`
		ExecutionsAfterApprove int    `json:"executions_after_approve"`
		ReuseStatus            int    `json:"reuse_status"`
		ReuseCode              string `json:"reuse_code"`
		ReuseAuditReason       string `json:"reuse_audit_reason"`
		DeniedState            string `json:"denied_state"`
		DeniedEvent            string `json:"denied_event"`
		DeniedReason           string `json:"denied_reason"`
	} `json:"expect"`
}

type toolDef struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	JSONSchema    json.RawMessage `json:"json_schema"`
	BaseRisk      string          `json:"base_risk"`
	Reversibility string          `json:"reversibility"`
	Environments  []string        `json:"environments"`
}

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
}

func loadFixture() (refundFixture, error) {
	var fx refundFixture
	raw, err := os.ReadFile(filepath.Join(repoRoot(), "ui", "e2e", "fixtures", "hitl-refund-approve.json"))
	if err != nil {
		return fx, err
	}
	return fx, json.Unmarshal(raw, &fx)
}

// ---- test doubles for the injected boundaries --------------------------------------

// memObjects is an in-memory P0 object.ObjectStore: tenant-prefixed keys, SHA-256
// checked on Put, a foreign-tenant Get is ErrNotFound.
type memObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (m *memObjects) Put(ref object.ObjectRef, body []byte) error {
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if ref.SHA256 != hex.EncodeToString(sum[:]) || (ref.Encryption != "AES256" && ref.Encryption != "aws:kms") {
		return errors.New("object store rejected")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = append([]byte(nil), body...)
	return nil
}

func (m *memObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	body, ok := m.objects[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	sum := sha256.Sum256(body)
	return object.ObjectRef{TenantID: tenantID, Key: key, SHA256: hex.EncodeToString(sum[:])}, append([]byte(nil), body...), nil
}

// sideEffects is the refund executor: every execution is one side effect.
type sideEffects struct {
	mu   sync.Mutex
	args []string
}

func (s *sideEffects) Execute(_ context.Context, call toolgw.Call) (toolgw.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.args = append(s.args, string(call.Arguments))
	return toolgw.Result{Output: json.RawMessage(`{"refund":"executed"}`)}, nil
}

func (s *sideEffects) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.args)
}

type allowLimiter struct{}

func (allowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

type agentAuth struct{ trusted policy.TrustedContext }

func (a agentAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	copied := a.trusted
	return &copied, nil
}

type fixedRiskContext toolgw.RiskContext

func (f fixedRiskContext) RiskContext(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) (toolgw.RiskContext, error) {
	return toolgw.RiskContext(f), nil
}

// tokenCapture sits in front of WithApprovalToken and remembers presented tokens, so the
// test can replay a consumed token (the token is otherwise never stored anywhere).
type tokenCapture struct {
	mu     sync.Mutex
	tokens []string
	bodies [][]byte
	next   http.Handler
}

func (c *tokenCapture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if token := r.Header.Get(toolgw.ApprovalTokenHeader); token != "" {
		c.mu.Lock()
		c.tokens, c.bodies = append(c.tokens, token), append(c.bodies, body)
		c.mu.Unlock()
	}
	c.next.ServeHTTP(w, r)
}

func (c *tokenCapture) last() (string, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tokens) == 0 {
		return "", nil
	}
	return c.tokens[len(c.tokens)-1], c.bodies[len(c.bodies)-1]
}

// ---- the stack ------------------------------------------------------------------------

type stack struct {
	fx         refundFixture
	admin, app *sql.DB
	valkey     *ValkeyTokenStore
	temporal   client.Client
	registry   *exectemporal.Registry
	wf         temporalhitl.Client
	tokens     *Tokens
	objects    *memObjects
	effects    *sideEffects
	capture    *tokenCapture
	gateway    *httptest.Server
	svc        *Service
	handler    http.Handler
	options    []Option
	containers []testcontainers.Container
	closers    []func()
}

var (
	stackOnce sync.Once
	shared    *stack
	stackErr  error
)

func TestMain(m *testing.M) {
	if os.Getenv("HITL_PLAYWRIGHT_BACKEND") == "1" {
		os.Exit(runPlaywrightBackend())
	}
	code := m.Run()
	if shared != nil {
		shared.close()
	}
	os.Exit(code)
}

func mustStack(t *testing.T) *stack {
	t.Helper()
	stackOnce.Do(func() { shared, stackErr = startStack() })
	if stackErr != nil {
		t.Fatal(stackErr)
	}
	// a create names a run that has a row, so the fixture's own run exists.
	shared.ensureRun(t, fixtureRun)
	return shared
}

// fixtureRun is the agent_run_id of the fixture's create body (ui/e2e/fixtures/hitl-refund-approve.json).
const fixtureRun = "01999999-0000-7000-8000-00000000e501"

func (s *stack) close() {
	for i := len(s.closers) - 1; i >= 0; i-- {
		s.closers[i]()
	}
	for _, c := range s.containers {
		_ = c.Terminate(context.Background())
	}
}

func testHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func hostPort(ctx context.Context, c testcontainers.Container, port string) (string, error) {
	host, err := c.Host(ctx)
	if err != nil {
		return "", err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := c.MappedPort(ctx, port)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, mapped.Port()), nil
}

func postgresDSN(addr, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: addr, Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startStack() (*stack, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	fx, err := loadFixture()
	if err != nil {
		return nil, err
	}
	s := &stack{fx: fx, objects: &memObjects{objects: map[string][]byte{}}, effects: &sideEffects{}}
	fail := func(err error) (*stack, error) {
		s.close()
		return nil, err
	}
	suffix := testHex(4)

	// Postgres with the real governance migrations and the non-BYPASSRLS app role.
	password, appPassword := testHex(18), testHex(18)
	pg, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p4-hitl-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "hitl"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if pg != nil {
		s.containers = append(s.containers, pg)
	}
	if err != nil {
		return fail(err)
	}
	addr, err := hostPort(ctx, pg, "5432/tcp")
	if err != nil {
		return fail(err)
	}
	if s.admin, err = sql.Open("postgres", postgresDSN(addr, "postgres", password, "hitl")); err != nil {
		return fail(err)
	}
	s.closers = append(s.closers, func() { _ = s.admin.Close() })
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = s.admin.PingContext(ctx); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		return fail(err)
	}
	if err = (migrate.Runner{DB: s.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fail(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE hitl TO tenancy_app"} {
		if _, err = s.admin.Exec(stmt); err != nil {
			return fail(err)
		}
	}
	if s.app, err = sql.Open("postgres", postgresDSN(addr, "tenancy_app", appPassword, "hitl")); err != nil {
		return fail(err)
	}
	s.closers = append(s.closers, func() { _ = s.app.Close() })
	if err = s.app.PingContext(ctx); err != nil {
		return fail(err)
	}

	// Valkey, the one-shot token store.
	valkeyPassword := testHex(16)
	vk, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p4-hitl-valkey-" + suffix, Image: valkeyImage, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", valkeyPassword, "--save", "", "--appendonly", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}, Started: true})
	if vk != nil {
		s.containers = append(s.containers, vk)
	}
	if err != nil {
		return fail(err)
	}
	vaddr, err := hostPort(ctx, vk, "6379/tcp")
	if err != nil {
		return fail(err)
	}
	if s.valkey, err = NewValkeyTokenStore(vaddr, valkeyPassword); err != nil {
		return fail(err)
	}
	if s.tokens, err = NewTokens(secrets.NewLocalStub(map[string][]byte{TokenKeySecretName: []byte(tokenKeyBytes)}), s.valkey); err != nil {
		return fail(err)
	}

	// Temporal Server 1.32.0 with the chart's in-memory config.
	config, err := renderTemporalConfig()
	if err != nil {
		return fail(err)
	}
	s.closers = append(s.closers, func() { _ = os.RemoveAll(filepath.Dir(config)) })
	tc, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p4-hitl-temporal-" + suffix, Image: temporalImage, ExposedPorts: []string{"7233/tcp"},
		Env:        map[string]string{"BIND_ON_IP": "127.0.0.1", "TEMPORAL_SERVER_CONFIG_FILE_PATH": "/etc/temporal/config/config.yaml"},
		Files:      []testcontainers.ContainerFile{{HostFilePath: config, ContainerFilePath: "/etc/temporal/config/config.yaml", FileMode: 0o644}},
		WaitingFor: wait.ForListeningPort("7233/tcp").WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if tc != nil {
		s.containers = append(s.containers, tc)
	}
	if err != nil {
		return fail(err)
	}
	taddr, err := hostPort(ctx, tc, "7233/tcp")
	if err != nil {
		return fail(err)
	}
	namespace, err := exectemporal.NamespaceFor("ci")
	if err != nil {
		return fail(err)
	}
	quiet := sdklog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var namespaces client.NamespaceClient
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		namespaces, err = client.NewNamespaceClient(client.Options{HostPort: taddr, Logger: quiet})
		if err == nil {
			if s.temporal, err = client.DialContext(ctx, client.Options{HostPort: taddr, Namespace: namespace, Logger: quiet}); err == nil {
				break
			}
			namespaces.Close()
		}
		if time.Now().After(deadline) {
			return fail(fmt.Errorf("dial temporal: %w", err))
		}
	}
	s.closers = append(s.closers, s.temporal.Close, namespaces.Close)
	if err = exectemporal.Bootstrap(ctx, s.temporal, namespaces, namespace, 24*time.Hour, 60, 2*time.Second); err != nil {
		return fail(err)
	}

	// The Tool Gateway with the P4 checks and the HITL ApprovalGate.
	if err = s.startGateway(); err != nil {
		return fail(err)
	}

	// The service, the workflow activities and the P1 Supervisor-driven worker.
	s.registry = exectemporal.NewRegistry()
	entitlements := func(context.Context) (kernel.Entitlements, error) {
		return kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, temporalhitl.Pack: kernel.PackEnabled}, nil
	}
	s.wf = temporalhitl.Client{Starter: exectemporal.Starter{Executor: s.temporal, TaskQueue: taskQueue, Registry: s.registry, Entitlements: entitlements},
		Signaler: s.temporal}
	gateway, err := NewHTTPGateway(s.gateway.URL+"/v1/tool-gateway/invoke", nil, func(*http.Request) error { return nil })
	if err != nil {
		return fail(err)
	}
	s.options = []Option{WithPack(func(context.Context) bool { return true }), WithObjects(s.objects), WithWorkflows(s.wf),
		WithTokens(s.tokens), WithGateway(gateway), WithTimeout(10 * time.Minute), WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
		WithRiskScorer(s.riskScorer()), WithKillGuard(itKillGuard(s.app))}
	s.svc = NewService(s.app, s.options...)
	s.handler = NewHandler(s.svc)
	plugin, err := temporalhitl.NewPlugin(WorkflowActivities{Service: s.svc})
	if err != nil {
		return fail(err)
	}
	if err = s.registry.RegisterPlugin(plugin); err != nil {
		return fail(err)
	}
	sup := &exectemporal.Supervisor{
		Registry: s.registry, Namespace: namespace, Inspector: exectemporal.NewInspector(s.temporal, namespaces), Entitlements: entitlements,
		NewPoller: func() (exectemporal.Poller, error) { return worker.New(s.temporal, taskQueue, worker.Options{}), nil },
	}
	if err = sup.Reconcile(ctx); err != nil || !sup.Ready() {
		return fail(fmt.Errorf("supervisor not ready: %v", err))
	}
	s.closers = append(s.closers, sup.Stop)
	return s, nil
}

// renderTemporalConfig extracts the in-chart server config with helm template (consumed
// from the chart, not forked) into a temporary file.
func renderTemporalConfig() (string, error) {
	chart := filepath.Join(repoRoot(), "deploy", "helm", "platform")
	out, err := exec.Command("helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-ci.yaml"),
		"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=registry.example.invalid/worker-temporal@sha256:"+strings.Repeat("a", 64),
		"--show-only", "templates/temporal.yaml").Output()
	if err != nil {
		return "", fmt.Errorf("helm template: %w", err)
	}
	_, rest, ok := strings.Cut(string(out), "config.yaml: |\n")
	if !ok {
		return "", errors.New("temporal config not rendered")
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if line != "" && !strings.HasPrefix(line, "    ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "    "))
	}
	dir, err := os.MkdirTemp("", "p4-hitl-temporal-")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "config.yaml")
	return path, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func (s *stack) inTenant(tenant string, fn func(context.Context, *sql.Tx) error) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := s.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// seed registers the refund tool, the requester agent (sponsored) and Alice's grant.
func (s *stack) seed() error {
	var tool toolDef
	if err := json.Unmarshal(s.fx.Tool, &tool); err != nil {
		return err
	}
	now := time.Now().UTC()
	return s.inTenant(s.fx.TenantID, func(ctx context.Context, tx *sql.Tx) error {
		toolID, _ := types.NewUUIDv7()
		versionID, _ := types.NewUUIDv7()
		if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,$4,1,$5,$5,$6)`, toolID, s.fx.TenantID, tool.Name, tool.Description, now, "seed-tool-"+tool.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
			VALUES ($1,$2,$3,1,$4::jsonb,$5::agp_tool_base_risk,$6::agp_tool_reversibility,$7,$8,$9,'legacy')`,
			versionID, s.fx.TenantID, toolID, string(tool.JSONSchema), tool.BaseRisk, tool.Reversibility, pq.Array(tool.Environments), now, "seed-version-"+tool.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,'refund-agent','hosted','hosted','enforce','required',$3,true,$4,$4,$5)`, s.fx.Requester, s.fx.TenantID, s.fx.Sponsor, now, "seed-agent"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
			environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
			VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8,1,$9,now(),'seed-grant')`, s.fx.GrantID, s.fx.TenantID, s.fx.Approver, s.fx.Requester,
			pq.Array([]string{tool.Name}), pq.Array([]string{"staging", "prod-saas"}), now.Add(-time.Hour), now.Add(24*time.Hour), s.fx.Sponsor)
		return err
	})
}

func (s *stack) startGateway() error {
	if err := s.seed(); err != nil {
		return err
	}
	if err := toolgw.RegisterLimiter(allowLimiter{}); err != nil {
		return err
	}
	if err := toolgw.RegisterExecutor(s.effects); err != nil {
		return err
	}
	if err := toolgw.InstallDelegationChecker(s.app); err != nil {
		return err
	}
	source, err := os.ReadFile(filepath.Join(repoRoot(), "policies", "governance", "risk_map.rego"))
	if err != nil {
		return err
	}
	riskMap, err := toolgw.NewRiskMap(string(source))
	if err != nil {
		return err
	}
	riskGate := toolgw.RiskGateHook{
		Scorer:  func(f toolgw.RiskFactors) int { return risk.Score(risk.RiskInput(f)).Score },
		Map:     riskMap,
		Context: fixedRiskContext{BlastRadius: s.fx.RiskContext.BlastRadius, TrustScore: s.fx.RiskContext.TrustScore},
		Emitter: toolgw.PostgresRiskEmitter{DB: s.app},
	}
	if err = toolgw.InstallRiskGate(riskGate); err != nil {
		return err
	}
	if err = toolgw.InstallApprovalGate(toolgw.ApprovalGateHook{Risk: riskGate, Redeem: func(ctx context.Context, token string, b toolgw.TokenBinding) (string, error) {
		return s.tokens.Redeem(ctx, token, Binding(b))
	}}); err != nil {
		return err
	}
	allow := policy.New("test-allow-all", map[string]string{"authz.rego": "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"allow\", \"reasons\": [\"test_allow\"], \"obligations\": []}\n"})
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: agentAuth{trusted: policy.TrustedContext{TenantID: s.fx.TenantID, PrincipalID: s.fx.Requester,
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}},
		Capabilities: toolgw.PostgresCapabilities{DB: s.app}, Policy: allow, Recorder: toolgw.PostgresRecorder{DB: s.app},
		PackEnabled: func(context.Context) bool { return true }, IdentityPackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(toolgw.RoutePattern, toolgw.WithApprovalToken(gw))
	s.capture = &tokenCapture{next: mux}
	s.gateway = httptest.NewServer(s.capture)
	s.closers = append(s.closers, s.gateway.Close)
	return nil
}

// ---- helpers ----------------------------------------------------------------------------

func actorCtx(t testing.TB, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan, IdempotencyKey: key, Environment: "staging"})
}

// filerCtx is actorCtx for the fixture's requester filing its own approval. The requester is
// the refund agent (seeded in agents; the stack's gateway authenticates it as an AGENT) and
// the fixture's envelope is AGENT-typed, which create accepts only from a caller
// authenticated as that agent (review F1). The role is carried and, as for every
// agent, ignored. Every other call of these tests, the requester's own included, stays a
// role-bearing person (actorCtx), so the separation-of-duties rules are exercised as before.
func filerCtx(t testing.TB, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan, IdempotencyKey: key, Environment: "staging",
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT})
}

// riskScorer is the recompute control-api composes for agent-filed approvals
// (cmd/control-api hitl_risk.go) over this stack: the registry row, the gateway's factor
// derivation and risk.Score, with the fixture's fixed risk context, which is the one the
// stack's gateway scores with. So it returns the score and the lines of the gateway's 412.
func (s *stack) riskScorer() RiskScorer {
	capabilities := toolgw.PostgresCapabilities{DB: s.app}
	return func(ctx context.Context, tenantID string, envelope *platformv1.ActionEnvelopeV1, toolVersion int) (RiskAssessment, error) {
		capability, err := capabilities.Lookup(ctx, envelope.GetCapability(), toolVersion)
		if err != nil {
			return RiskAssessment{}, err
		}
		f := toolgw.RiskFactorsFor(toolgw.Call{TenantID: tenantID, Capability: capability.Name, ToolVersion: capability.ToolVersion,
			BaseRisk: capability.BaseRisk, Reversibility: capability.Reversibility, Environment: canonicalEnvironment(envelope.GetEnvironment())},
			envelope, toolgw.RiskContext{BlastRadius: s.fx.RiskContext.BlastRadius, TrustScore: s.fx.RiskContext.TrustScore})
		result := risk.Score(risk.RiskInput(f))
		out := RiskAssessment{Score: result.Score}
		for _, factor := range result.Breakdown {
			out.Breakdown = append(out.Breakdown, RiskFactor{Factor: factor.Name, Points: factor.Points})
		}
		return out, nil
	}
}

func serve(t testing.TB, h http.Handler, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	case json.RawMessage:
		reader = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, reader).WithContext(ctx))
	return rec
}

func decodeRequest(t testing.TB, rec *httptest.ResponseRecorder) ApprovalRequest {
	t.Helper()
	var v ApprovalRequest
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return v
}

func wantStatus(t testing.TB, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if code != "" && !strings.Contains(rec.Body.String(), `"code":"`+code+`"`) {
		t.Fatalf("code: want %s: %s", code, rec.Body.String())
	}
}

// createBody returns the fixture create body with a distinct refund, agent run and envelope key.
func (s *stack) createBody(t testing.TB, refund string, amount int, run string) json.RawMessage {
	t.Helper()
	s.ensureRun(t, run)
	return s.createBodyUnseeded(t, refund, amount, run)
}

// createBodyUnseeded is createBody for a run id the test wants to leave without a row.
func (s *stack) createBodyUnseeded(t testing.TB, refund string, amount int, run string) json.RawMessage {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(s.fx.Create, &body); err != nil {
		t.Fatal(err)
	}
	inv := body["invocation"].(map[string]any)
	inv["arguments"] = map[string]any{"refund_id": refund, "amount_minor": amount}
	env := inv["envelope"].(map[string]any)
	env["labels"] = map[string]any{"team": "support", "agent_run_id": run}
	env["idempotency_key"] = "refund-" + strings.ReplaceAll(refund, "_", "-")
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// invokeGateway posts a raw invocation (optionally with a token) to the Tool Gateway.
func (s *stack) invokeGateway(t testing.TB, body []byte, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.gateway.URL+"/v1/tool-gateway/invoke", bytes.NewReader(body))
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
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (s *stack) workflowResult(t testing.TB, tenant, id string) temporalhitl.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var result temporalhitl.Result
	if err := s.temporal.GetWorkflow(ctx, tenant+"/"+temporalhitl.WorkflowID(id), "").Get(ctx, &result); err != nil {
		t.Fatalf("workflow result: %v", err)
	}
	return result
}

func (s *stack) gatewayAudit(t testing.TB, tenant string) []string {
	t.Helper()
	rows, err := s.admin.Query(`SELECT action || ':' || outcome || ':' || coalesce(payload_redacted->>'reason','') FROM audit_events
		WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err = rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (s *stack) events(t testing.TB, tenant, id string) []string {
	t.Helper()
	rows, err := s.admin.Query(`SELECT event_type FROM outbox_events WHERE tenant_id = $1 AND (aggregate_id = $2 OR idempotency_key LIKE '%' || $2)
		AND (event_type LIKE 'agp.approval.%' OR event_type = 'policy.denied') ORDER BY id`, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err = rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func (s *stack) tokenJTI(t testing.TB, id string) string {
	t.Helper()
	var jti sql.NullString
	if err := s.admin.QueryRow(`SELECT token_jti::text FROM hitl_approval_requests WHERE id = $1`, id).Scan(&jti); err != nil {
		t.Fatal(err)
	}
	return jti.String
}

func (s *stack) valkeyValue(t testing.TB, jti string) (string, bool) {
	t.Helper()
	value, isNil, err := s.valkey.call(context.Background(), "GET", tokenKeySpace+jti)
	if err != nil {
		t.Fatal(err)
	}
	return value, !isNil
}

// ---- tests ------------------------------------------------------------------------------

// TestApproveResumesRun (plan command 7, integration requirement "Approve resumes run";
// DoD Playwright approve path is ui/e2e/approval-approve.spec.ts over the same stack).
// The refund call is refused (412 hitl_required, no side effect); the agent files the
// ApprovalRequest (201 pending, the workflow is waiting, the handler did not wait on a
// human); the requester cannot approve its own call (403); another tenant sees the same
// 404 as a missing id; Alice approves (200 approved, not resumed inline); the workflow
// resumes the call through the Tool Gateway exactly once with a one-shot token, which ends
// consumed; replaying the consumed token is 403 approval_reused with no second execution;
// the token appears in no database row or event; idempotency replays and conflicts hold.
func TestApproveResumesRun(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	run := newID(t)
	body := s.createBody(t, "rf_1001", 4200, run)

	// The refused call: the gateway's risk gate puts it in the approve band.
	var create struct {
		Invocation json.RawMessage `json:"invocation"`
	}
	if err := json.Unmarshal(body, &create); err != nil {
		t.Fatal(err)
	}
	before := s.effects.count()
	status, raw := s.invokeGateway(t, create.Invocation, "")
	if status != fx.Expect.RefusedStatus || !strings.Contains(raw, fx.Expect.RefusedCode) || s.effects.count() != before {
		t.Fatalf("refused call: %d %s effects=%d", status, raw, s.effects.count()-before)
	}
	if audit := s.gatewayAudit(t, fx.TenantID); audit[len(audit)-1] != "agp.tool.invoke:denied:hitl_required" {
		t.Fatalf("refused call audit %v", audit)
	}

	// Create: 201 pending, returns while the workflow waits (HTTP never waits on a human).
	agent := filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run)
	started := time.Now()
	rec := serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", body)
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	if time.Since(started) > 10*time.Second || created.State != fx.Expect.CreatedState || created.ResumeState != ResumeWaiting ||
		created.TokenState != TokenNone || created.RequesterPrincipalID != fx.Requester || created.AgentRunID != run || created.Kind != KindToolInvoke ||
		created.Capability != "payments.refund.execute" || created.RiskScore != 85 || !strings.HasPrefix(created.ArgsRef, "tenants/"+fx.TenantID+"/hitl/approvals/") {
		t.Fatalf("created %+v", created)
	}
	desc, err := s.temporal.DescribeWorkflowExecution(context.Background(), fx.TenantID+"/"+temporalhitl.WorkflowID(created.ID), "")
	if err != nil || desc.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
		t.Fatalf("workflow not waiting: %v %v", err, desc.GetWorkflowExecutionInfo().GetStatus())
	}
	if raw := desc.GetWorkflowExecutionInfo().GetSearchAttributes().GetIndexedFields()[exectemporal.SearchAttributeTenantID]; raw == nil ||
		!strings.Contains(string(raw.GetData()), fx.TenantID) {
		t.Fatalf("TenantID search attribute %v", raw)
	}
	// True replay returns the original; the same key with another body is 409.
	if replay := decodeRequest(t, serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", body)); replay.ID != created.ID {
		t.Fatalf("replay created %s, want %s", replay.ID, created.ID)
	}
	wantStatus(t, serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", s.createBody(t, "rf_1001", 4201, run)), 409, "ERROR_CODE_V1_ALREADY_EXISTS")

	// Separation of duties and tenant isolation. The requester is refused its own request even as an
	// operator, who holds approval.decide (rbac.matrix.v2).
	self := actorCtx(t, fx.TenantID, fx.Requester, "operator", "req-self-"+run)
	wantStatus(t, serve(t, s.handler, self, http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// An agent-owner who is not the requester cannot approve or co-approve.
	for _, path := range []string{"/approve", "/co-approve"} {
		owner := actorCtx(t, fx.TenantID, fx.SecondApprover, "agent-owner", "req-owner-"+strings.TrimPrefix(path, "/")+"-"+run)
		wantStatus(t, serve(t, s.handler, owner, http.MethodPost, "/v1/approvals/"+created.ID+path, nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	foreign := actorCtx(t, fx.OtherTenantID, fx.Approver, "admin", "req-foreign-"+run)
	for _, path := range []string{"/v1/approvals/" + created.ID, "/v1/approvals/" + created.ID + "/approve", "/v1/approvals/" + created.ID + "/deny"} {
		method := http.MethodPost
		if !strings.HasSuffix(path, "prove") && !strings.HasSuffix(path, "deny") {
			method = http.MethodGet
		}
		got := serve(t, s.handler, foreign, method, path, nil)
		missing := serve(t, s.handler, foreign, method, strings.Replace(path, created.ID, itMissing, 1), nil)
		if got.Code != 404 || got.Body.String() != missing.Body.String() {
			t.Fatalf("cross-tenant %s %s: %d %q vs missing %q", method, path, got.Code, got.Body.String(), missing.Body.String())
		}
	}

	// Alice approves: the decision commits and the handler returns without resuming.
	alice := actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run)
	rec = serve(t, s.handler, alice, http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil)
	wantStatus(t, rec, 200, "")
	approved := decodeRequest(t, rec)
	if approved.State != fx.Expect.ApprovedState || approved.ResumeState != fx.Expect.ApprovedResumeResponse || approved.DeciderPrincipalID == nil ||
		*approved.DeciderPrincipalID != fx.Approver || approved.DecidedAt == nil {
		t.Fatalf("approved %+v", approved)
	}

	// The workflow resumes the call at the gateway exactly once.
	if got := s.workflowResult(t, fx.TenantID, created.ID); got.Outcome != fx.Expect.WorkflowOutcome {
		var status string
		_ = s.admin.QueryRow(`SELECT coalesce(payload->'data'->>'gateway_status','') FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'agp.approval.resumed'`, created.ID).Scan(&status)
		t.Fatalf("workflow outcome %+v gateway_status=%q gateway audit=%v", got, status, s.gatewayAudit(t, fx.TenantID))
	}
	final := decodeRequest(t, serve(t, s.handler, alice, http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if final.ResumeState != fx.Expect.FinalResumeState || final.TokenState != fx.Expect.FinalTokenState || final.ResumedAt == nil {
		t.Fatalf("final %+v", final)
	}
	if got := s.effects.count() - before; got != fx.Expect.ExecutionsAfterApprove {
		t.Fatalf("executions after approve = %d", got)
	}
	s.effects.mu.Lock()
	lastArgs := s.effects.args[len(s.effects.args)-1]
	s.effects.mu.Unlock()
	if lastArgs != `{"amount_minor":4200,"refund_id":"rf_1001"}` && lastArgs != `{"refund_id":"rf_1001","amount_minor":4200}` {
		t.Fatalf("executed arguments %s", lastArgs)
	}

	// Token consumed in Valkey (use_count 1, digest only); replay is 403 approval_reused.
	token, resumedBody := s.capture.last()
	jti := s.tokenJTI(t, created.ID)
	value, ok := s.valkeyValue(t, jti)
	if token == "" || !ok || value != "1:"+tokenDigest(token) {
		t.Fatalf("valkey hitl:token:%s = %q (present %t)", jti, value, ok)
	}
	status, raw = s.invokeGateway(t, resumedBody, token)
	if status != fx.Expect.ReuseStatus || !strings.Contains(raw, fx.Expect.ReuseCode) || s.effects.count()-before != fx.Expect.ExecutionsAfterApprove {
		t.Fatalf("reuse: %d %s executions=%d", status, raw, s.effects.count()-before)
	}
	if audit := s.gatewayAudit(t, fx.TenantID); audit[len(audit)-1] != "agp.tool.invoke:denied:"+fx.Expect.ReuseAuditReason {
		t.Fatalf("reuse audit %v", audit)
	}

	// Events, in order, each with its audit row in the same transaction.
	if got := strings.Join(s.events(t, fx.TenantID, created.ID), ","); got != "agp.approval.requested,agp.approval.approved,agp.approval.issued,agp.approval.resumed" {
		t.Fatalf("events %s", got)
	}
	var split int
	if err = s.admin.QueryRow(`SELECT count(*) FROM outbox_events o WHERE o.tenant_id = $1 AND o.aggregate_id = $2
		AND NOT EXISTS (SELECT 1 FROM audit_events a WHERE a.tenant_id = o.tenant_id AND a.xmin = o.xmin AND a.action LIKE 'agp.approval.%')`,
		fx.TenantID, created.ID).Scan(&split); err != nil || split != 0 {
		t.Fatalf("events without their audit row: %d %v", split, err)
	}
	// The token is never stored: no row, audit payload or event carries it or its MAC.
	mac := token[strings.LastIndex(token, ".")+1:]
	var leaks int
	if err = s.admin.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE payload_redacted::text LIKE '%' || $1 || '%')
		+ (SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%' || $1 || '%')
		+ (SELECT count(*) FROM hitl_approval_requests r WHERE row_to_json(r)::text LIKE '%' || $1 || '%')`, mac).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("token material stored: %d %v", leaks, err)
	}

	// Decisions are terminal and idempotent.
	if replay := decodeRequest(t, serve(t, s.handler, alice, http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil)); replay.ID != created.ID || replay.State != StateApproved {
		t.Fatalf("approve replay %+v", replay)
	}
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-create-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 409, "")
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-again-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/deny", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
}

// TestDenyEmitsPolicyDenied (plan command 7, integration requirement "deny emits
// policy.denied"): Alice's denial moves pending -> denied and writes the row, its audit
// row and the policy.denied CloudEvent (subject = agent run; capability and the fixed
// redacted reason in data) in one transaction; the workflow ends denied; nothing is
// executed and no token is ever minted; an approve after the deny is 412.
func TestDenyEmitsPolicyDenied(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	run := newID(t)
	agent := filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run)
	rec := serve(t, s.handler, agent, http.MethodPost, "/v1/approvals", s.createBody(t, "rf_2001", 9900, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	before := s.effects.count()

	key := "req-deny-" + run
	// the reason is optional, bounded text; anything else in the body is 400 and decides nothing.
	for _, bad := range []string{`{"reason":"` + strings.Repeat("x", MaxDecisionReason+1) + `"}`, `{"reason":"a\u0007b"}`, `{"note":"x"}`, `{"reason":5}`} {
		wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-bad-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/deny", []byte(bad)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	rec = serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, "/v1/approvals/"+created.ID+"/deny", []byte(`{"reason":"  Refund exceeds the agreed limit.  "}`))
	wantStatus(t, rec, 200, "")
	denied := decodeRequest(t, rec)
	if denied.State != fx.Expect.DeniedState || denied.TokenState != TokenNone || denied.DeciderPrincipalID == nil {
		t.Fatalf("denied %+v", denied)
	}
	if got := s.workflowResult(t, fx.TenantID, created.ID); got.Outcome != temporalhitl.OutcomeDenied {
		t.Fatalf("workflow outcome %+v", got)
	}
	if s.effects.count() != before || s.tokenJTI(t, created.ID) != "" {
		t.Fatalf("deny executed or minted: effects=%d jti=%q", s.effects.count()-before, s.tokenJTI(t, created.ID))
	}
	var eventType, subject, capability, reason, rowXmin, auditXmin, outboxXmin, auditPayload string
	if err := s.admin.QueryRow(`SELECT o.event_type, o.aggregate_id::text, o.payload->'data'->>'capability', o.payload->'data'->>'reason',
		r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text
		FROM outbox_events o
		JOIN hitl_approval_requests r ON r.tenant_id = o.tenant_id AND r.id = $2
		JOIN audit_events a ON a.tenant_id = o.tenant_id AND a.xmin = o.xmin AND a.action = 'agp.approval.deny'
		WHERE o.tenant_id = $1 AND o.idempotency_key = $3`, fx.TenantID, created.ID, key).
		Scan(&eventType, &subject, &capability, &reason, &rowXmin, &auditXmin, &outboxXmin, &auditPayload); err != nil {
		t.Fatalf("policy.denied lookup: %v", err)
	}
	if eventType != fx.Expect.DeniedEvent || subject != run || capability != "payments.refund.execute" || reason != fx.Expect.DeniedReason {
		t.Fatalf("event %s subject=%s capability=%s reason=%s", eventType, subject, capability, reason)
	}
	var decisionReason string
	if err := s.admin.QueryRow(`SELECT COALESCE(payload->'data'->>'decision_reason', '') FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2`, fx.TenantID, key).Scan(&decisionReason); err != nil ||
		decisionReason != "Refund exceeds the agreed limit." {
		t.Fatalf("decision_reason %q %v", decisionReason, err)
	}
	if rowXmin != auditXmin || rowXmin != outboxXmin {
		t.Fatalf("deny split across transactions: row=%s audit=%s outbox=%s", rowXmin, auditXmin, outboxXmin)
	}
	for _, leak := range []string{fx.Requester, fx.Approver, run, "rf_2001", fx.TenantID} {
		if strings.Contains(auditPayload, leak) {
			t.Fatalf("audit payload not redacted (%s): %s", leak, auditPayload)
		}
	}
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-late-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// Deny replay returns the original; the deny key reused for approve is 409.
	if replay := decodeRequest(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, "/v1/approvals/"+created.ID+"/deny", []byte(`{"reason":"  Refund exceeds the agreed limit.  "}`))); replay.State != StateDenied {
		t.Fatalf("deny replay %+v", replay)
	}
	wantStatus(t, serve(t, s.handler, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 409, "")
}

// TestExpiryNeverApproves: with no decision the Temporal deadline expires the request
// (audited, agp.approval.expired); it is never resumed and a late approve is 412.
func TestExpiryNeverApproves(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	short := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithTimeout(3*time.Second))...))
	run := newID(t)
	rec := serve(t, short, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_3001", 100, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	before := s.effects.count()
	if got := s.workflowResult(t, fx.TenantID, created.ID); got.Outcome != temporalhitl.OutcomeExpired {
		t.Fatalf("workflow outcome %+v", got)
	}
	alice := actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-expired-"+run)
	got := decodeRequest(t, serve(t, s.handler, alice, http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if got.State != StateExpired || got.DeciderPrincipalID != nil || got.TokenState != TokenNone || got.ResumeState != ResumeWaiting {
		t.Fatalf("expired %+v", got)
	}
	wantStatus(t, serve(t, s.handler, alice, http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if s.effects.count() != before || strings.Join(s.events(t, fx.TenantID, created.ID), ",") != "agp.approval.requested,agp.approval.expired" {
		t.Fatalf("expiry executed or events %v", s.events(t, fx.TenantID, created.ID))
	}
}

// TestConcurrentApproversOneWins: two approvers race on one pending request while a
// holder keeps the row locked (a blocking hook, not a sleep); exactly one decision
// commits (200) and the other is 412; one approved event.
func TestConcurrentApproversOneWins(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	run := newID(t)
	rec := serve(t, s.handler, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_4001", 50, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	holder, err := s.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec(`SELECT 1 FROM hitl_approval_requests WHERE id = $1 FOR UPDATE`, created.ID); err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 2)
	for i, approver := range []string{fx.Approver, fx.SecondApprover} {
		ctx := actorCtx(t, fx.TenantID, approver, "admin", fmt.Sprintf("req-race-%d-%s", i, run))
		go func() {
			codes <- serve(t, s.handler, ctx, http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil).Code
		}()
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting int
		if err = s.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%hitl_approval_requests%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		if time.Now().After(deadline) {
			_ = holder.Rollback()
			t.Fatal("approvers never blocked on the row")
		}
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := []int{<-codes, <-codes}
	if !(got[0] == 200 && got[1] == 412 || got[0] == 412 && got[1] == 200) {
		t.Fatalf("race outcomes %v, want one 200 and one 412", got)
	}
	var approvedEvents int
	if err = s.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE aggregate_id = $1 AND event_type = 'agp.approval.approved'`, created.ID).Scan(&approvedEvents); err != nil || approvedEvents != 1 {
		t.Fatalf("approved events = %d %v", approvedEvents, err)
	}
	if res := s.workflowResult(t, fx.TenantID, created.ID); res.Outcome != temporalhitl.OutcomeResumed {
		t.Fatalf("workflow %+v", res)
	}
}

// TestConcurrentRedemptionValkey: against real Valkey, 24 concurrent redemptions of one
// token (all released at once) yield exactly one allow; the rest are approval_reused.
func TestConcurrentRedemptionValkey(t *testing.T) {
	s := mustStack(t)
	b := Binding{TenantID: s.fx.TenantID, PrincipalID: s.fx.Requester, ActionID: newID(t), Capability: "payments.refund.execute", ToolVersion: 1,
		ResourceType: "refund", ResourceID: newID(t), Environment: "staging", Arguments: json.RawMessage(`{"refund_id":"rf_5001","amount_minor":1}`)}
	token, claims, err := s.tokens.Mint(context.Background(), newID(t), b)
	if err != nil {
		t.Fatal(err)
	}
	const callers = 24
	start := make(chan struct{})
	results := make(chan string, callers)
	for i := 0; i < callers; i++ {
		go func() {
			<-start
			reason, err := s.tokens.Redeem(context.Background(), token, b)
			if err != nil {
				reason = "error"
			}
			results <- reason
		}()
	}
	close(start)
	allowed, reused := 0, 0
	for i := 0; i < callers; i++ {
		switch <-results {
		case "":
			allowed++
		case ReasonReused:
			reused++
		}
	}
	if allowed != 1 || reused != callers-1 {
		t.Fatalf("allowed=%d reused=%d", allowed, reused)
	}
	if value, ok := s.valkeyValue(t, claims.JTI); !ok || value != "1:"+tokenDigest(token) {
		t.Fatalf("valkey value %q", value)
	}
	// Revocation deletes the record: a fresh token revoked before use is never allowed.
	token2, claims2, err := s.tokens.Mint(context.Background(), newID(t), b)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.tokens.Revoke(context.Background(), claims2.JTI); err != nil {
		t.Fatal(err)
	}
	if reason, err := s.tokens.Redeem(context.Background(), token2, b); err != nil || reason != ReasonInvalid {
		t.Fatalf("revoked token: %q %v", reason, err)
	}
}

type failingWorkflows struct{}

func (failingWorkflows) StartApproval(context.Context, string, string, time.Duration) error {
	return errors.New("temporal down")
}
func (failingWorkflows) SignalApproval(context.Context, string, string, string) error { return nil }

// TestPackOffAndFailuresFailClosed: with the packs off every path is the same 404 and no
// workflow is entitled; a request whose wait cannot start is 503 and is not committed;
// maker-checker rows cannot be written into the HITL table; malformed input is 400;
// retained rows survive the packs being switched off.
func TestPackOffAndFailuresFailClosed(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	off := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithPack(func(context.Context) bool { return false }))...))
	ctx := actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-off")
	unknown := serve(t, off, ctx, http.MethodGet, "/v1/nothing-here", nil)
	for _, probe := range [][2]string{{http.MethodGet, "/v1/approvals"}, {http.MethodPost, "/v1/approvals"}, {http.MethodGet, "/v1/approvals/" + itMissing},
		{http.MethodPost, "/v1/approvals/" + itMissing + "/approve"}, {http.MethodPost, "/v1/approvals/" + itMissing + "/deny"}} {
		got := serve(t, off, ctx, probe[0], probe[1], nil)
		if got.Code != 404 || got.Body.String() != unknown.Body.String() {
			t.Fatalf("pack off %v: %d %s", probe, got.Code, got.Body.String())
		}
	}
	offEnts := kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, temporalhitl.Pack: kernel.PackOff}
	if plan, err := s.registry.Entitled(offEnts, nil); err != nil || len(plan) != 0 || exectemporal.DesiredWorkloads(offEnts, s.registry) != 0 {
		t.Fatalf("pack off plan %v %v", plan, err)
	}
	var retained int
	if err := s.admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests`).Scan(&retained); err != nil {
		t.Fatal(err)
	}

	// The wait cannot start: 503 and nothing committed.
	broken := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(failingWorkflows{}))...))
	run := newID(t)
	wantStatus(t, serve(t, broken, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-broken-"+run), http.MethodPost, "/v1/approvals",
		s.createBody(t, "rf_6001", 1, run)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	var after int
	if err := s.admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests`).Scan(&after); err != nil || after != retained {
		t.Fatalf("rows %d -> %d %v", retained, after, err)
	}

	// HITL != maker-checker: no other kind, no extra fields.
	_, err := s.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, kind, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1,$2,'change_request',$3,'platform.config.change',1,'change_request',$4,'staging',$5,$6,0,$7,now(),now()+interval '1 hour','mc-1',$6)`,
		newID(t), fx.TenantID, newID(t), newID(t), "tenants/"+fx.TenantID+"/hitl/approvals/x", strings.Repeat("a", 64), fx.Requester)
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "23514" || !strings.Contains(pqErr.Message, "hitl_approval_requests_kind") && pqErr.Constraint != "hitl_approval_requests_kind" {
		t.Fatalf("maker-checker row accepted or wrong error: %v", err)
	}
	var withChange map[string]any
	_ = json.Unmarshal(s.createBody(t, "rf_6002", 1, run), &withChange)
	withChange["change_request"] = map[string]any{"maker": fx.Requester, "checker": fx.Approver}
	wantStatus(t, serve(t, s.handler, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-mc-"+run), http.MethodPost, "/v1/approvals", withChange), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	// The DB also refuses a requester deciding its own request.
	rec := serve(t, s.handler, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-sod-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_6003", 1, run))
	wantStatus(t, rec, 201, "")
	pending := decodeRequest(t, rec)
	_, err = s.admin.Exec(`UPDATE hitl_approval_requests SET state = 'approved', decider_principal_id = requester_principal_id, decided_at = now()
		WHERE id = $1`, pending.ID)
	if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
		t.Fatalf("self-approval accepted by the database: %v", err)
	}
}

// TestRunnerRegistersHITLApprovals: the real runner applies governance 0010; the table has
// tenant_id NOT NULL and forced RLS; an unbound application session sees nothing.
func TestRunnerRegistersHITLApprovals(t *testing.T) {
	s := mustStack(t)
	versions, err := (migrate.Runner{DB: s.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	governance := 0
	for _, v := range versions {
		if v.Module == "governance" {
			governance = v.Version
		}
	}
	if governance < 10 {
		t.Fatalf("governance version %d, want >= 10 (0010_hitl_approvals)", governance)
	}
	var enabled, forced bool
	var nullable string
	if err = s.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
		JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id' WHERE c.relname = 'hitl_approval_requests'`).
		Scan(&enabled, &forced, &nullable); err != nil || !enabled || !forced || nullable != "NO" {
		t.Fatalf("rls=%t forced=%t nullable=%s err=%v", enabled, forced, nullable, err)
	}
	var visible int
	if err = s.app.QueryRow(`SELECT count(*) FROM hitl_approval_requests`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound session sees %d rows: %v", visible, err)
	}
}

// ---- Playwright backend -----------------------------------------------------------------

// runPlaywrightBackend serves this stack for ui/e2e/approval-approve.spec.ts and writes its
// base URL to HITL_PLAYWRIGHT_URL_FILE. The approval API is the real NewHandler; the
// caller identity comes from X-Test-* headers (test harness only; production identity is
// the trusted upstream authenticator). /test/* expose side-effect counts, replay of the
// last presented token, and shutdown. It exits after POST /test/shutdown or 10 minutes.
func runPlaywrightBackend() int {
	urlFile := os.Getenv("HITL_PLAYWRIGHT_URL_FILE")
	if urlFile == "" {
		fmt.Fprintln(os.Stderr, "HITL_PLAYWRIGHT_URL_FILE is required")
		return 2
	}
	s, err := startStack()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hitl backend:", err)
		return 1
	}
	defer s.close()
	// the fixture's create names a run that has a row.
	if err = s.ensureRunErr(fixtureRun); err != nil {
		fmt.Fprintln(os.Stderr, "hitl backend:", err)
		return 1
	}
	done := make(chan struct{})
	var once sync.Once
	mux := http.NewServeMux()
	mux.Handle("/v1/approvals", actorFromHeaders(s.fx.Requester, s.handler))
	mux.Handle("/v1/approvals/", actorFromHeaders(s.fx.Requester, s.handler))
	mux.HandleFunc("GET /test/state", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("approval")
		var jti sql.NullString
		if types.Valid(types.PrincipalID(id)) {
			_ = s.admin.QueryRow(`SELECT token_jti::text FROM hitl_approval_requests WHERE id = $1`, id).Scan(&jti)
		}
		useCount := ""
		if jti.Valid {
			if value, isNil, err := s.valkey.call(r.Context(), "GET", tokenKeySpace+jti.String); err == nil && !isNil {
				useCount, _, _ = strings.Cut(value, ":")
			}
		}
		writeJSON(w, 200, map[string]any{"executions": s.effects.count(), "use_count": useCount})
	})
	mux.HandleFunc("POST /test/refused-call", func(w http.ResponseWriter, r *http.Request) {
		var create struct {
			Invocation json.RawMessage `json:"invocation"`
		}
		_ = json.Unmarshal(s.fx.Create, &create)
		status, body := invokeRaw(s, create.Invocation, "")
		writeJSON(w, 200, map[string]any{"status": status, "body": body})
	})
	mux.HandleFunc("POST /test/replay-token", func(w http.ResponseWriter, r *http.Request) {
		token, body := s.capture.last()
		if token == "" {
			writeJSON(w, 409, map[string]any{"error": "no token presented yet"})
			return
		}
		status, raw := invokeRaw(s, body, token)
		writeJSON(w, 200, map[string]any{"status": status, "body": raw})
	})
	mux.HandleFunc("POST /test/shutdown", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
		once.Do(func() { close(done) })
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hitl backend listen:", err)
		return 1
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	if err = os.WriteFile(urlFile, []byte("http://"+listener.Addr().String()), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "hitl backend url file:", err)
		return 1
	}
	select {
	case <-done:
	case <-time.After(10 * time.Minute):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	return 0
}

func invokeRaw(s *stack, body []byte, token string) (int, string) {
	req, err := http.NewRequest(http.MethodPost, s.gateway.URL+"/v1/tool-gateway/invoke", bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	if token != "" {
		req.Header.Set(toolgw.ApprovalTokenHeader, token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// actorFromHeaders is the harness-only identity: X-Test-Tenant, X-Test-Principal,
// X-Test-Role and Idempotency-Key become the tenant scope and the Actor. One request is the
// agent's own: POST /v1/approvals by agentID (the fixture's requester, which the stack's
// gateway authenticates as an AGENT) is the agent filing its AGENT-typed envelope, as
// filerCtx does for the Go tests. Every other request is a role-bearing person, as before.
func actorFromHeaders(agentID string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, err := tenancy.WithTenant(r.Context(), r.Header.Get("X-Test-Tenant"))
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		requestID, _ := types.NewUUIDv7()
		actor := Actor{PrincipalID: r.Header.Get("X-Test-Principal"), Role: r.Header.Get("X-Test-Role"), RequestID: requestID,
			TraceID: itTrace, SpanID: itSpan, IdempotencyKey: r.Header.Get("Idempotency-Key"), Environment: "staging"}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/approvals" && agentID != "" && actor.PrincipalID == agentID {
			actor.PrincipalType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
		}
		next.ServeHTTP(w, r.WithContext(WithActor(ctx, actor)))
	})
}

type quietWorkflows struct{}

func (quietWorkflows) StartApproval(context.Context, string, string, time.Duration) error { return nil }
func (quietWorkflows) SignalApproval(context.Context, string, string, string) error       { return nil }

type refusingGateway struct{ calls int }

func (g *refusingGateway) Invoke(context.Context, string, []byte, string) (int, error) {
	g.calls++
	return http.StatusServiceUnavailable, nil
}

// TestResumeFailureRevokesToken: when the gateway does not execute the resumed call, the
// one token is revoked (deleted from Valkey, token_state revoked, resume_state failed,
// agp.approval.resumed with outcome failed) and a second resume attempt never mints
// another token or calls the gateway again.
func TestResumeFailureRevokesToken(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)
	run := newID(t)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_7001", 7, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")
	acts := WorkflowActivities{Service: svc}
	for attempt := 0; attempt < 2; attempt++ {
		outcome, err := acts.ResumeApproval(context.Background(), fx.TenantID, created.ID)
		if err != nil || outcome != ResumeFailed {
			t.Fatalf("attempt %d: %q %v", attempt, outcome, err)
		}
	}
	if gateway.calls != 1 {
		t.Fatalf("gateway called %d times, want exactly once", gateway.calls)
	}
	final := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if final.ResumeState != ResumeFailed || final.TokenState != TokenRevoked {
		t.Fatalf("final %+v", final)
	}
	if _, present := s.valkeyValue(t, s.tokenJTI(t, created.ID)); present {
		t.Fatal("the revoked token is still in Valkey")
	}
	if got := strings.Join(s.events(t, fx.TenantID, created.ID), ","); got != "agp.approval.requested,agp.approval.approved,agp.approval.issued,agp.approval.resumed" {
		t.Fatalf("events %s", got)
	}
}

// TestDecisionAfterDeadlineIs412: with no workflow running (a worker outage past
// the deadline), a decision arriving at or after expires_at is 412 for approve and deny;
// the request stays pending with no decider, no decision event and no token.
func TestDecisionAfterDeadlineIs412(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	now := time.Now().UTC().Truncate(time.Microsecond)
	clock := func() time.Time { return now }
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithTimeout(10*time.Minute), WithClock(clock))...)
	h := NewHandler(svc)
	run := newID(t)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_8001", 8, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	for _, late := range []time.Duration{10 * time.Minute, 11 * time.Minute} {
		now = created.CreatedAt.Add(late)
		for _, action := range []string{"approve", "deny"} {
			key := fmt.Sprintf("req-late-%s-%d-%s", action, late/time.Minute, run)
			wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, "/v1/approvals/"+created.ID+"/"+action, nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		}
	}
	got := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if got.State != StatePending || got.DeciderPrincipalID != nil || got.DecidedAt != nil || got.TokenState != TokenNone {
		t.Fatalf("late decision changed the request: %+v", got)
	}
	if events := strings.Join(s.events(t, fx.TenantID, created.ID), ","); events != "agp.approval.requested" {
		t.Fatalf("late decision emitted events: %s", events)
	}
	var denied int
	if err := s.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'policy.denied' AND aggregate_id = $2`, fx.TenantID, run).Scan(&denied); err != nil || denied != 0 {
		t.Fatalf("late deny emitted policy.denied: %d %v", denied, err)
	}
}

// TestResumeAfterCrashAfterIssueRevokes: a request whose token was issued but
// whose resume outcome was never recorded (a crash between issue and the gateway call)
// is never given a second token: ResumeApproval revokes the issued jti (Valkey key gone),
// records failed/revoked, makes no gateway call and stores no new token.
func TestResumeAfterCrashAfterIssueRevokes(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)
	run := newID(t)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9001", 9, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")

	// Seed the crash: a token was minted and recorded issued, nothing after that.
	b := Binding{TenantID: fx.TenantID, PrincipalID: fx.Requester, ActionID: newID(t), Capability: created.Capability, ToolVersion: created.ToolVersion,
		ResourceType: created.Resource.Type, ResourceID: created.Resource.ID, Environment: created.Environment,
		Arguments: json.RawMessage(`{"refund_id":"rf_9001","amount_minor":9}`)}
	_, claims, err := s.tokens.Mint(context.Background(), created.ID, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.admin.Exec(`UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $1 WHERE id = $2`, claims.JTI, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, present := s.valkeyValue(t, claims.JTI); !present {
		t.Fatal("seeded token missing from Valkey")
	}
	keysBefore := s.valkeyKeys(t)

	outcome, err := WorkflowActivities{Service: svc}.ResumeApproval(context.Background(), fx.TenantID, created.ID)
	if err != nil || outcome != ResumeFailed {
		t.Fatalf("resume after crash: %q %v", outcome, err)
	}
	if gateway.calls != 0 {
		t.Fatalf("gateway called %d times after a crash-after-issue", gateway.calls)
	}
	if _, present := s.valkeyValue(t, claims.JTI); present {
		t.Fatal("the issued token was not revoked")
	}
	if after := s.valkeyKeys(t); after != keysBefore-1 {
		t.Fatalf("valkey keys %d -> %d, want the one revoked and none minted", keysBefore, after)
	}
	final := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if final.ResumeState != ResumeFailed || final.TokenState != TokenRevoked || s.tokenJTI(t, created.ID) != claims.JTI {
		t.Fatalf("final %+v jti=%s", final, s.tokenJTI(t, created.ID))
	}
}

func (s *stack) valkeyKeys(t testing.TB) int {
	t.Helper()
	value, _, err := s.valkey.call(context.Background(), "DBSIZE")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if _, err = fmt.Sscan(value, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// keyClaimingGateway models the Tool Gateway's tenant-wide idempotency: a key already
// used is 409. It records the key of every resumed call.
type keyClaimingGateway struct {
	claimed map[string]bool
	keys    []string
}

func (g *keyClaimingGateway) Invoke(_ context.Context, _ string, invocation []byte, _ string) (int, error) {
	var inv struct {
		Envelope struct {
			IdempotencyKey string `json:"idempotency_key"`
		} `json:"envelope"`
	}
	if err := json.Unmarshal(invocation, &inv); err != nil {
		return 0, err
	}
	g.keys = append(g.keys, inv.Envelope.IdempotencyKey)
	if g.claimed[inv.Envelope.IdempotencyKey] {
		return http.StatusConflict, nil
	}
	g.claimed[inv.Envelope.IdempotencyKey] = true
	return http.StatusOK, nil
}

// TestWorkflowKeysCannotBePreOccupied (F28): another in-tenant
// principal that knows an approval id and writes the keys the workflow used to derive
// from it (hitl-expire:/hitl-issue:/hitl-resume:<id> in the tenant-wide unique outbox,
// hitl-call:<id> at the gateway) cannot block the expiry or the approved resume. The
// workflow's own retries stay idempotent (one expired event; one token, one gateway
// call, one resumed event), and the approver's replay of its decision still replays.
func TestWorkflowKeysCannotBePreOccupied(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &keyClaimingGateway{claimed: map[string]bool{}}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)
	acts := WorkflowActivities{Service: svc}
	other := newID(t)
	occupy := func(key string) {
		t.Helper()
		err := s.inTenant(fx.TenantID, func(ctx context.Context, tx *sql.Tx) error {
			scope, _ := tenancy.FromContext(ctx)
			squatter := Actor{PrincipalID: other, Role: "admin", RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan, IdempotencyKey: key, Environment: "staging"}
			return svc.emit(ctx, tx, scope, squatter, time.Now().UTC().Truncate(time.Microsecond), "other.module.mutate", other, other,
				"other.module.mutated", map[string]string{"state": "squatted"})
		})
		if err != nil {
			t.Fatalf("pre-occupy %s: %v", key, err)
		}
	}
	create := func(refund string, amount int) (ApprovalRequest, string) {
		t.Helper()
		run := newID(t)
		rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, refund, amount, run))
		wantStatus(t, rec, 201, "")
		return decodeRequest(t, rec), run
	}

	// Expiry: the derivable expire key is taken by someone else.
	pending, _ := create("rf_9101", 91)
	occupy("hitl-expire:" + pending.ID)
	for attempt := 0; attempt < 2; attempt++ {
		state, err := acts.ExpireApproval(context.Background(), fx.TenantID, pending.ID)
		if err != nil || state != StateExpired {
			t.Fatalf("expire attempt %d with a squatted key: %q %v", attempt, state, err)
		}
	}
	if got := strings.Join(s.events(t, fx.TenantID, pending.ID), ","); got != "agp.approval.requested,agp.approval.expired" {
		t.Fatalf("expire events %s", got)
	}

	// Approved resume: the derivable issue, resume and gateway call keys are all taken.
	approved, run := create("rf_9102", 92)
	approveKey := "req-approve-" + run
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", approveKey), http.MethodPost, "/v1/approvals/"+approved.ID+"/approve", nil), 200, "")
	occupy("hitl-issue:" + approved.ID)
	occupy("hitl-resume:" + approved.ID)
	gateway.claimed["hitl-call:"+approved.ID] = true
	for attempt := 0; attempt < 2; attempt++ {
		outcome, err := acts.ResumeApproval(context.Background(), fx.TenantID, approved.ID)
		if err != nil || outcome != ResumeResumed {
			t.Fatalf("resume attempt %d with squatted keys: %q %v (gateway keys %v)", attempt, outcome, err, gateway.keys)
		}
	}
	if len(gateway.keys) != 1 || strings.Contains(gateway.keys[0], approved.ID) || !strings.HasPrefix(gateway.keys[0], "hitl-call:") {
		t.Fatalf("gateway calls %v: want one call under an unguessable key", gateway.keys)
	}
	final := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+approved.ID, nil))
	if final.State != StateApproved || final.ResumeState != ResumeResumed || final.TokenState != TokenConsumed {
		t.Fatalf("final %+v", final)
	}
	if got := strings.Join(s.events(t, fx.TenantID, approved.ID), ","); got != "agp.approval.requested,agp.approval.approved,agp.approval.issued,agp.approval.resumed" {
		t.Fatalf("resume events %s", got)
	}
	// No workflow key is derivable from the approval id.
	var derivable int
	if err := s.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key LIKE 'hitl-%' AND idempotency_key LIKE '%' || $2
		AND event_type LIKE 'agp.approval.%'`, fx.TenantID, approved.ID).Scan(&derivable); err != nil || derivable != 0 {
		t.Fatalf("workflow events under derivable keys: %d %v", derivable, err)
	}
	// The approver's own replay is still idempotent.
	if replay := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", approveKey), http.MethodPost, "/v1/approvals/"+approved.ID+"/approve", nil)); replay.ID != approved.ID || replay.State != StateApproved {
		t.Fatalf("approve replay %+v", replay)
	}
}

// TestCallerKeysBoundToPrincipal (A14; the hitl analogue of A1 F26/F30): a
// caller-supplied Idempotency-Key is bound to the authenticated principal that used it.
// Another in-tenant principal presenting the same key for the same decision (another
// approver, or the requester itself) gets 409, never a replay of the first principal's
// committed decision, and no second decision event is written; the owner's true replay
// still returns the original. The same holds for create. Every such 409 writes one denied
// audit row (reason idempotency_conflict, the operation, the conflicting principal's actor
// reference) and no event.
func TestCallerKeysBoundToPrincipal(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	h := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}))...))
	create := func(refund string, amount int) (ApprovalRequest, string, json.RawMessage) {
		t.Helper()
		run := newID(t)
		body := s.createBody(t, refund, amount, run)
		rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", body)
		wantStatus(t, rec, 201, "")
		return decodeRequest(t, rec), run, body
	}
	count := func(eventType, aggregate string) int {
		t.Helper()
		var n int
		if err := s.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 AND aggregate_id = $3`,
			fx.TenantID, eventType, aggregate).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	conflicts := func(action, operation string) int {
		t.Helper()
		var n int
		if err := s.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND outcome = 'denied'
			AND payload_redacted->>'reason' = 'idempotency_conflict' AND payload_redacted->>'operation' = $3`, fx.TenantID, action, operation).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tc := range []struct{ action, event string }{{"approve", "agp.approval.approved"}, {"deny", "policy.denied"}} {
		t.Run(tc.action, func(t *testing.T) {
			refund := "rf_9201"
			if tc.action == "deny" {
				refund = "rf_9202"
			}
			created, run, _ := create(refund, 92)
			aggregate := created.ID
			if tc.action == "deny" {
				aggregate = run
			}
			key := "req-" + tc.action + "-shared-" + run
			path := "/v1/approvals/" + created.ID + "/" + tc.action
			rec := serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, path, nil)
			wantStatus(t, rec, 200, "")
			first := decodeRequest(t, rec)
			// Another approver and the requester (who may never decide its own request)
			// present the first approver's key for the same decision.
			before := conflicts("agp.approval."+tc.action, tc.action)
			for _, other := range []struct{ principal, role string }{{fx.SecondApprover, "admin"}, {fx.Requester, "operator"}} {
				wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, other.principal, other.role, key), http.MethodPost, path, nil), 409, "")
			}
			if n := conflicts("agp.approval."+tc.action, tc.action) - before; n != 2 {
				t.Fatalf("%s idempotency_conflict audit rows = %d, want 2", tc.action, n)
			}
			if n := count(tc.event, aggregate); n != 1 {
				t.Fatalf("%s events = %d, want 1", tc.event, n)
			}
			replay := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, path, nil))
			if replay.ID != first.ID || replay.State != first.State || replay.DeciderPrincipalID == nil || *replay.DeciderPrincipalID != fx.Approver {
				t.Fatalf("owner replay %+v", replay)
			}
		})
	}
	t.Run("create", func(t *testing.T) {
		created, run, _ := create("rf_9203", 93)
		key := "req-create-" + run
		// Another principal's own valid request under the requester's key is 409, not a
		// replay of the requester's approval.
		var body map[string]any
		if err := json.Unmarshal(s.createBody(t, "rf_9204", 94, newID(t)), &body); err != nil {
			t.Fatal(err)
		}
		env := body["invocation"].(map[string]any)["envelope"].(map[string]any)
		// A person's own valid request: their id, typed USER (review F1).
		env["principal"] = map[string]any{"id": fx.Approver, "type": "PRINCIPAL_TYPE_V1_USER"}
		before := conflicts("agp.approval.request", "create")
		wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", key), http.MethodPost, "/v1/approvals", body), 409, "")
		if n := conflicts("agp.approval.request", "create") - before; n != 1 {
			t.Fatalf("create idempotency_conflict audit rows = %d, want 1", n)
		}
		var actorRef string
		if err := s.admin.QueryRow(`SELECT actor FROM audit_events WHERE tenant_id = $1 AND action = 'agp.approval.request' AND outcome = 'denied'
			ORDER BY sequence DESC LIMIT 1`, fx.TenantID).Scan(&actorRef); err != nil || !strings.HasPrefix(actorRef, "principal:") || strings.Contains(actorRef, fx.Approver) {
			t.Fatalf("conflict audit actor %q %v", actorRef, err)
		}
		if n := count("agp.approval.requested", created.ID); n != 1 {
			t.Fatalf("requested events = %d, want 1", n)
		}
		var rows int
		if err := s.admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests WHERE tenant_id = $1 AND idempotency_key = $2`, fx.TenantID, key).Scan(&rows); err != nil || rows != 1 {
			t.Fatalf("rows under the key = %d %v", rows, err)
		}
		replay := decodeRequest(t, serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", key), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9203", 93, run)))
		if replay.ID != created.ID {
			t.Fatalf("owner create replay %+v, want %s", replay, created.ID)
		}
	})
}

// ensureRun seeds run unless it already has a row.
func (s *stack) ensureRun(t testing.TB, run string) {
	t.Helper()
	if err := s.ensureRunErr(run); err != nil {
		t.Fatal(err)
	}
}

func (s *stack) ensureRunErr(run string) error {
	var one int
	err := s.admin.QueryRow(`SELECT 1 FROM agent_runs WHERE id = $1`, run).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return s.seedRunErr(run)
	}
	return err
}

// seedRun makes run a real agent run of the fixture agent (state running).
func (s *stack) seedRun(t testing.TB, run string) {
	t.Helper()
	if err := s.seedRunErr(run); err != nil {
		t.Fatal(err)
	}
}

func (s *stack) seedRunErr(run string) error {
	version, err := types.NewUUIDv7()
	if err != nil {
		return err
	}
	if _, err = s.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,(SELECT coalesce(max(ordinal), 0) + 1 FROM agent_versions WHERE agent_id = $3),$4,$4,now(),$5)`,
		version, s.fx.TenantID, s.fx.Requester, "sha256:"+strings.Repeat("c", 64), "seed-version-"+run); err != nil {
		return err
	}
	_, err = s.admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1,$2,$3,'refund','staging','running',now(),$4)`, run, s.fx.TenantID, version, "seed-run-"+run)
	return err
}

func (s *stack) endRun(t testing.TB, run, state string) {
	t.Helper()
	if _, err := s.admin.Exec(`UPDATE agent_runs SET state = $2::agp_run_state, ended_at = now() WHERE id = $1`, run, state); err != nil {
		t.Fatal(err)
	}
}

func (s *stack) auditOutcomes(t testing.TB, tenant, action string) []string {
	t.Helper()
	rows, err := s.admin.Query(`SELECT outcome FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence`, tenant, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err = rows.Scan(&o); err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	return out
}

// TestApprovalDoesNotOutliveItsRun: approving a request whose run has ended is 409
// run_ended and the request moves to expired; nothing is executed. An approval granted while
// the run was live, whose run then ends before the resume, is not executed either: the resume
// fails with no gateway call, and the audit row says failed, never success.
func TestApprovalDoesNotOutliveItsRun(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)

	// 1. The run ended before the decision.
	run := newID(t)
	s.seedRun(t, run)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9101", 7, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	s.endRun(t, run, "cancelled")
	rec = serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil)
	wantStatus(t, rec, 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	if !strings.Contains(rec.Body.String(), "reason=run_ended") {
		t.Fatalf("no run_ended reason: %s", rec.Body.String())
	}
	got := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if got.State != StateExpired || got.DeciderPrincipalID != nil || got.TokenState != TokenNone {
		t.Fatalf("approval after run end: %+v", got)
	}
	if gateway.calls != 0 {
		t.Fatalf("gateway called %d times", gateway.calls)
	}

	// 2. The run ends between the approval and the resume.
	run2 := newID(t)
	s.seedRun(t, run2)
	rec = serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run2), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9102", 8, run2))
	wantStatus(t, rec, 201, "")
	created = decodeRequest(t, rec)
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run2), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")
	s.endRun(t, run2, "failed")
	outcome, err := WorkflowActivities{Service: svc}.ResumeApproval(context.Background(), fx.TenantID, created.ID)
	if err != nil || outcome != ResumeFailed || gateway.calls != 0 {
		t.Fatalf("resume after run end: %q %v, gateway calls %d", outcome, err, gateway.calls)
	}
	if outcomes := s.auditOutcomes(t, fx.TenantID, "agp.approval.resume"); len(outcomes) == 0 || outcomes[len(outcomes)-1] != "failed" {
		t.Fatalf("resume audit outcomes = %v, want the last to be failed", outcomes)
	}
}

// loseTaint sets a running run taint_lost (governance 0042) as the runtime's mark would: the
// state changes and ended_at stays NULL.
func (s *stack) loseTaint(t testing.TB, run string) {
	t.Helper()
	result, err := s.admin.Exec(`UPDATE agent_runs SET state = 'taint_lost' WHERE id = $1 AND state = 'running'`, run)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		t.Fatalf("set %s taint_lost: %d rows", run, n)
	}
}

// TestApprovalOfTaintLostRunExpires: a run whose taint was lost is not running, so a held
// call of it is never released: approving it is 409 run_ended and expires the request, and an approved call
// whose run turns taint_lost before the resume fails with no gateway call.
func TestApprovalOfTaintLostRunExpires(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)

	// 1. The run's taint was lost before the decision.
	run := newID(t)
	s.seedRun(t, run)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9104", 7, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	s.loseTaint(t, run)
	rec = serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil)
	wantStatus(t, rec, 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	if !strings.Contains(rec.Body.String(), "reason=run_ended") {
		t.Fatalf("no run_ended reason: %s", rec.Body.String())
	}
	got := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil))
	if got.State != StateExpired || got.DeciderPrincipalID != nil || got.TokenState != TokenNone {
		t.Fatalf("approval after the run's taint was lost: %+v", got)
	}
	if gateway.calls != 0 {
		t.Fatalf("gateway called %d times", gateway.calls)
	}

	// 2. The run's taint is lost between the approval and the resume.
	run2 := newID(t)
	s.seedRun(t, run2)
	rec = serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run2), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9105", 8, run2))
	wantStatus(t, rec, 201, "")
	created = decodeRequest(t, rec)
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run2), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")
	s.loseTaint(t, run2)
	outcome, err := WorkflowActivities{Service: svc}.ResumeApproval(context.Background(), fx.TenantID, created.ID)
	if err != nil || outcome != ResumeFailed || gateway.calls != 0 {
		t.Fatalf("resume after the run's taint was lost: %q %v, gateway calls %d", outcome, err, gateway.calls)
	}
	if outcomes := s.auditOutcomes(t, fx.TenantID, "agp.approval.resume"); len(outcomes) == 0 || outcomes[len(outcomes)-1] != "failed" {
		t.Fatalf("resume audit outcomes = %v, want the last to be failed", outcomes)
	}
}

// TestFailedResumeAuditsFailed: a resume the gateway refused is audited failed.
func TestFailedResumeAuditsFailed(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)
	run := newID(t)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9103", 9, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")
	if outcome, err := (WorkflowActivities{Service: svc}).ResumeApproval(context.Background(), fx.TenantID, created.ID); err != nil || outcome != ResumeFailed {
		t.Fatalf("resume: %q %v", outcome, err)
	}
	if outcomes := s.auditOutcomes(t, fx.TenantID, "agp.approval.resume"); len(outcomes) == 0 || outcomes[len(outcomes)-1] != "failed" {
		t.Fatalf("resume audit outcomes = %v, want failed", outcomes)
	}
	var recorded *string
	if err := s.admin.QueryRow(`SELECT requester_principal_type FROM hitl_approval_requests WHERE id = $1`, created.ID).Scan(&recorded); err != nil || recorded == nil || *recorded != "agent" {
		t.Fatalf("recorded requester type = %v %v, want agent", recorded, err)
	}
}

// TestApprovalIsBoundToItsRunAtCreation: the row records at creation whether the run
// existed. A bound approval whose run row is gone is 409 run_ended and expires; a create naming
// a run id with no row is 412 run_not_found and writes nothing; a legacy row (run_bound false)
// whose run has no row stays decidable, as before.
func TestApprovalIsBoundToItsRunAtCreation(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(&refusingGateway{}))...)
	h := NewHandler(svc)
	bound := func(id string) bool {
		var b bool
		if err := s.admin.QueryRow(`SELECT run_bound FROM hitl_approval_requests WHERE id = $1`, id).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}

	run := newID(t)
	s.seedRun(t, run)
	rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-bind-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9201", 7, run))
	wantStatus(t, rec, 201, "")
	created := decodeRequest(t, rec)
	if !bound(created.ID) {
		t.Fatal("an approval filed for an existing run is not bound to it")
	}
	if _, err := s.admin.Exec(`DELETE FROM agent_runs WHERE id = $1`, run); err != nil {
		t.Fatal(err)
	}
	rec = serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-bind-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil)
	wantStatus(t, rec, 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	if !strings.Contains(rec.Body.String(), "reason=run_ended") {
		t.Fatalf("no run_ended reason: %s", rec.Body.String())
	}
	if got := decodeRequest(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-bind-read-"+run), http.MethodGet, "/v1/approvals/"+created.ID, nil)); got.State != StateExpired {
		t.Fatalf("approval of a vanished run: %+v", got)
	}

	// The resume path: approved while the run was live, then the run row is gone: the held call is not run.
	gateway := &refusingGateway{}
	svc2 := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h2 := NewHandler(svc2)
	run3 := newID(t)
	s.seedRun(t, run3)
	rec = serve(t, h2, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-bind3-"+run3), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9203", 7, run3))
	wantStatus(t, rec, 201, "")
	third := decodeRequest(t, rec)
	wantStatus(t, serve(t, h2, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-bind3-approve-"+run3), http.MethodPost, "/v1/approvals/"+third.ID+"/approve", nil), 200, "")
	if _, err := s.admin.Exec(`DELETE FROM agent_runs WHERE id = $1`, run3); err != nil {
		t.Fatal(err)
	}
	if outcome, err := (WorkflowActivities{Service: svc2}).ResumeApproval(context.Background(), fx.TenantID, third.ID); err != nil || outcome != ResumeFailed || gateway.calls != 0 {
		t.Fatalf("resume of a bound approval whose run is gone: %q %v, gateway calls %d", outcome, err, gateway.calls)
	}

	// a run id with no row is refused (412 run_not_found) before anything is written, for a person and for an agent.
	ghost := newID(t)
	ghostKey := "req-ghost-" + ghost
	rec = serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", ghostKey), http.MethodPost, "/v1/approvals", s.createBodyUnseeded(t, "rf_9202", 7, ghost))
	wantStatus(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if !strings.Contains(rec.Body.String(), "reason=run_not_found") {
		t.Fatalf("no run_not_found reason: %s", rec.Body.String())
	}
	var filed int
	if err := s.admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests WHERE tenant_id = $1 AND idempotency_key = $2`, fx.TenantID, ghostKey).Scan(&filed); err != nil || filed != 0 {
		t.Fatalf("rows filed for a run with no row = %d %v", filed, err)
	}

	// The person path (runExists, not the agent guard) refuses the same way.
	personGhost := newID(t)
	personBody := s.createBodyUnseeded(t, "rf_9206", 7, personGhost)
	var personCreate map[string]any
	if err := json.Unmarshal(personBody, &personCreate); err != nil {
		t.Fatal(err)
	}
	personCreate["invocation"].(map[string]any)["envelope"].(map[string]any)["principal"] = map[string]any{"id": fx.Sponsor, "type": "PRINCIPAL_TYPE_V1_USER"}
	personRaw, _ := json.Marshal(personCreate)
	rec = serve(t, h, actorCtx(t, fx.TenantID, fx.Sponsor, "agent-owner", "req-person-ghost-"+personGhost), http.MethodPost, "/v1/approvals", personRaw)
	wantStatus(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if !strings.Contains(rec.Body.String(), "reason=run_not_found") {
		t.Fatalf("person: no run_not_found reason: %s", rec.Body.String())
	}

	// A row filed before governance 0030 (run_bound false, here set by hand) keeps the old behaviour: when its run has no
	// row, nothing has ended and the approval stays decidable.
	legacyRun := newID(t)
	s.seedRun(t, legacyRun)
	rec = serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "req-legacy-"+legacyRun), http.MethodPost, "/v1/approvals", s.createBody(t, "rf_9205", 7, legacyRun))
	wantStatus(t, rec, 201, "")
	legacy := decodeRequest(t, rec)
	if _, err := s.admin.Exec(`UPDATE hitl_approval_requests SET run_bound = false WHERE id = $1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.admin.Exec(`DELETE FROM agent_runs WHERE id = $1`, legacyRun); err != nil {
		t.Fatal(err)
	}
	if bound(legacy.ID) {
		t.Fatal("the legacy row is still bound")
	}
	wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "req-legacy-approve-"+legacyRun), http.MethodPost, "/v1/approvals/"+legacy.ID+"/approve", nil), 200, "")
}
