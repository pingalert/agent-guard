//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin *sql.DB
	app   *sql.DB
}

type toolFixture struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	JSONSchema    json.RawMessage `json:"json_schema"`
	BaseRisk      string          `json:"base_risk"`
	Reversibility string          `json:"reversibility"`
	Environments  []string        `json:"environments"`
}

type dryRunFixture struct {
	Tools         []toolFixture `json:"tools"`
	AllowedDryRun struct {
		Capability     string          `json:"capability"`
		ToolVersion    int             `json:"tool_version"`
		Environment    string          `json:"environment"`
		PrincipalType  string          `json:"principal_type"`
		RiskLevel      string          `json:"risk_level"`
		Arguments      json.RawMessage `json:"arguments"`
		ExpectedOutput map[string]any  `json:"expected_output"`
	} `json:"allowed_dry_run"`
	ProdWritesDenied []struct {
		Name        string          `json:"name"`
		Capability  string          `json:"capability"`
		Environment string          `json:"environment"`
		RiskLevel   string          `json:"risk_level"`
		DryRun      bool            `json:"dry_run"`
		Arguments   json.RawMessage `json:"arguments"`
		Reason      string          `json:"reason"`
	} `json:"prod_writes_denied"`
}

func loadDryRunFixture(t *testing.T) dryRunFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "dry-run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx dryRunFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Tools) == 0 || len(fx.ProdWritesDenied) == 0 {
		t.Fatal("dry-run fixture incomplete")
	}
	return fx
}

// startPostgres runs PostgreSQL 18.6 with the real shared + per-module migrations (so the
// tool registry tables, RLS, audit chain and outbox guard are exactly production's) and
// returns an admin connection plus one as the RLS-bound tenancy_app role. The container
// has a unique name and is terminated by exact reference on cleanup.
func startPostgres(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-toolgw-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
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
	fx := &pgFixture{}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "toolgw")); err != nil {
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
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "toolgw")); err != nil {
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

// seedTools registers each fixture tool with version 1 in one tenant, as the RLS-bound
// application role, so every registry CHECK/RLS constraint applies to the seed.
func seedTools(t *testing.T, db *sql.DB, tenant string, tools []toolFixture) {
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
	now := time.Now().UTC()
	for _, tool := range tools {
		toolID, _ := types.NewUUIDv7()
		versionID, _ := types.NewUUIDv7()
		if _, err = tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,$4,1,$5,$5,$6)`, toolID, tenant, tool.Name, tool.Description, now, "seed-tool-"+tool.Name); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments, created_at, idempotency_key, classification)
			VALUES ($1,$2,$3,1,$4::jsonb,$5::agp_tool_base_risk,$6::agp_tool_reversibility,$7,$8,$9,'legacy')`,
			versionID, tenant, toolID, string(tool.JSONSchema), tool.BaseRisk, tool.Reversibility, pq.Array(tool.Environments), now, "seed-version-"+tool.Name); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

type integrationGateway struct {
	gw   *Gateway
	logs *bytes.Buffer
}

func newIntegrationGateway(t *testing.T, fx *pgFixture, trusted *policy.TrustedContext, provider secrets.SecretProvider) integrationGateway {
	t.Helper()
	logs := &bytes.Buffer{}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: PostgresCapabilities{DB: fx.app}, Policy: platformPolicy(t),
		Recorder: PostgresRecorder{DB: fx.app}, PackEnabled: func(context.Context) bool { return true }, Secrets: provider,
		Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return integrationGateway{gw: gw, logs: logs}
}

func envelopeFor(tenant, capability, environment, risk, key string) map[string]any {
	env := envelopeDoc(capability, environment, risk)
	env["tenant_id"] = tenant
	env["idempotency_key"] = key
	return env
}

type auditRow struct {
	Action, Outcome, Reason, DryRun, Payload string
}

func auditRows(t *testing.T, db *sql.DB, tenant string) []auditRow {
	t.Helper()
	rows, err := db.Query(`SELECT action, outcome, coalesce(payload_redacted->>'reason',''), coalesce(payload_redacted->>'dry_run',''), payload_redacted::text
		FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err = rows.Scan(&r.Action, &r.Outcome, &r.Reason, &r.DryRun, &r.Payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func outboxPayloads(t *testing.T, db *sql.DB, tenant string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT event_type || ' ' || payload::text FROM outbox_events WHERE tenant_id = $1 ORDER BY id`, tenant)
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

// TestAllowedDryRunSucceeds: a registered, policy-allowed tool (dataset.read, LOW, USER;
// decided by the unforked platform authz.rego) dry-runs on the in-process stub against
// real Postgres: 200 with the deterministic dry-run output, one allowed audit row in the
// caller's tenant, no outbox event, and no side effect even with a live executor
// registered. The registry lookup is RLS-scoped: another tenant has no such capability.
func TestAllowedDryRunSucceeds(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	allowed := fixture.AllowedDryRun
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)

	var args map[string]any
	_ = json.Unmarshal(allowed.Arguments, &args)
	env := envelopeFor(tenantA, allowed.Capability, allowed.Environment, allowed.RiskLevel, "dry-run-1")
	setPath(env, "principal.type", allowed.PrincipalType)
	rec := post(t, ig.gw, invocation(env, allowed.ToolVersion, args, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		InvokeResponse
		Output map[string]any `json:"output"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Decision != "allow" || !resp.DryRun || resp.Capability != allowed.Capability || resp.ToolVersion != allowed.ToolVersion || resp.ActionID != actionID {
		t.Fatalf("response = %+v", resp.InvokeResponse)
	}
	for key, want := range allowed.ExpectedOutput {
		got, _ := json.Marshal(resp.Output[key])
		wantRaw, _ := json.Marshal(want)
		if string(got) != string(wantRaw) {
			t.Fatalf("output[%s] = %s, want %s", key, got, wantRaw)
		}
	}
	compact, _ := json.Marshal(args)
	sum := sha256.Sum256(compact)
	if resp.Output["arguments_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("arguments_sha256 = %v", resp.Output["arguments_sha256"])
	}
	if listener.hits.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatalf("dry run reached the live executor: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}
	audits := auditRows(t, fx.admin, tenantA)
	if len(audits) != 1 || audits[0].Action != "agp.tool.invoke" || audits[0].Outcome != "allowed" || audits[0].DryRun != "true" || audits[0].Reason != "policy_allow" {
		t.Fatalf("audit rows = %+v", audits)
	}
	if strings.Contains(audits[0].Payload, "support-tickets") {
		t.Fatal("audit payload carries tool arguments")
	}
	if events := outboxPayloads(t, fx.admin, tenantA); len(events) != 0 {
		t.Fatalf("dry run emitted events: %v", events)
	}

	// RLS: tenant B with a well-formed tenant-B envelope sees no dataset.read at all.
	igB := newIntegrationGateway(t, fx, trustedUser(tenantB, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	recB := post(t, igB.gw, invocation(envelopeFor(tenantB, allowed.Capability, allowed.Environment, allowed.RiskLevel, "dry-run-b"), 1, args, true))
	assertErrorV1(t, recB, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if b := auditRows(t, fx.admin, tenantB); len(b) != 1 || b[0].Reason != "no_capability" {
		t.Fatalf("tenant B audit = %+v", b)
	}
	// And tenant A calling with a tenant-B envelope is an indistinguishable 404.
	assertErrorV1(t, post(t, ig.gw, invocation(envelopeFor(tenantB, allowed.Capability, allowed.Environment, allowed.RiskLevel, "dry-run-x"), 1, args, true)), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
}

// TestProdWriteDeniedWithoutPolicy: write-class tools in prod-saas (and the legacy prod
// alias) have no allow rule in the platform policy, so every call, dry run or live, is a
// 403 audited deny that never reaches the in-process stub, a registered executor or the
// side-effect listener, and emits no event.
func TestProdWriteDeniedWithoutPolicy(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	for i, tc := range fixture.ProdWritesDenied {
		t.Run(tc.Name, func(t *testing.T) {
			var args map[string]any
			_ = json.Unmarshal(tc.Arguments, &args)
			rec := post(t, ig.gw, invocation(envelopeFor(tenantA, tc.Capability, tc.Environment, tc.RiskLevel, "prod-write-"+tc.Name), 1, args, tc.DryRun))
			assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
			audits := auditRows(t, fx.admin, tenantA)
			if len(audits) != i+1 {
				t.Fatalf("audit rows = %d, want %d", len(audits), i+1)
			}
			last := audits[len(audits)-1]
			if last.Outcome != "denied" || last.Reason != tc.Reason || !strings.Contains(last.Payload, `"environment":"prod-saas"`) {
				t.Fatalf("audit = %+v, want denied %s in prod-saas", last, tc.Reason)
			}
		})
	}
	if listener.hits.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatalf("prod write reached an executor: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}
	for _, row := range auditRows(t, fx.admin, tenantA) {
		if row.Outcome != "denied" {
			t.Fatalf("non-deny audit row for a prod write: %+v", row)
		}
	}
	if events := outboxPayloads(t, fx.admin, tenantA); len(events) != 0 {
		t.Fatalf("denied prod writes emitted events: %v", events)
	}
}

// secretEchoExecutor is a stand-in for a real integration that resolves its credential
// through the SecretProvider and then (badly) echoes it plus fixture secrets back.
type secretEchoExecutor struct {
	name   string
	output json.RawMessage
	calls  int
}

func (e *secretEchoExecutor) Execute(ctx context.Context, call Call) (Result, error) {
	e.calls++
	value, err := call.Secret(ctx, e.name)
	if err != nil {
		return Result{}, err
	}
	var doc map[string]any
	if err = json.Unmarshal(e.output, &doc); err != nil {
		return Result{}, err
	}
	doc["signature"] = string(value)
	doc["echo"] = "signed with " + string(value) + " / " + hexOrB64(value)
	raw, err := json.Marshal(doc)
	return Result{Output: raw}, err
}

func hexOrB64(v []byte) string { return hex.EncodeToString(v) }

type rawExecutor struct{ output json.RawMessage }

func (r rawExecutor) Execute(context.Context, Call) (Result, error) {
	return Result{Output: r.output}, nil
}

// TestSecretsNotInModelVisibleResponse (DoD): an executor that leaks SecretProvider
// material and every fixture credential shape produces a 200 whose model-visible body,
// audit rows, outbox event and logs contain none of them; the executed call is audited
// and emits agp.tool.invoked in the same transaction; replaying the key is 409 and never
// executes twice.
func TestSecretsNotInModelVisibleResponse(t *testing.T) {
	fixture := loadDryRunFixture(t)
	secretsFx := loadSecretFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	executor := &secretEchoExecutor{name: secretsFx.SecretProvider.Name, output: secretsFx.ToolOutput}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	provider := secrets.NewLocalStub(map[string][]byte{secretsFx.SecretProvider.Name: []byte(secretsFx.SecretProvider.Value)})
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), provider)

	body := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "scan-case-1"), 1, readArgs, false)
	rec := post(t, ig.gw, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	forbidden := []string{secretsFx.SecretProvider.Value, secretsFx.SecretProvider.Base64, hex.EncodeToString([]byte(secretsFx.SecretProvider.Value)), "FAKE-fixture-pw", "fakepass"}
	for _, item := range secretsFx.MustDetect {
		forbidden = append(forbidden, item.Sample)
	}
	surfaces := map[string]string{"response": rec.Body.String(), "logs": ig.logs.String()}
	for i, row := range auditRows(t, fx.admin, tenantA) {
		surfaces["audit"+string(rune('0'+i))] = row.Payload
	}
	events := outboxPayloads(t, fx.admin, tenantA)
	for i, event := range events {
		surfaces["outbox"+string(rune('0'+i))] = event
	}
	for surface, text := range surfaces {
		for _, secret := range forbidden {
			if strings.Contains(text, secret) {
				t.Fatalf("%s leaks a secret (%d bytes)", surface, len(secret))
			}
		}
		if len(NewSecretScanner().Scan(text)) != 0 {
			t.Fatalf("%s still contains a scanner finding", surface)
		}
	}
	var resp InvokeResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Redactions == 0 || !strings.Contains(string(resp.Output), Redacted) || !strings.Contains(string(resp.Output), "merged pull request 42 into main") {
		t.Fatalf("model-visible output not sanitized as expected: %s", resp.Output)
	}
	audits := auditRows(t, fx.admin, tenantA)
	if len(audits) != 2 || audits[0].Outcome != "allowed" || audits[1].Action != "agp.tool.execute" || audits[1].Outcome != "success" {
		t.Fatalf("audit rows = %+v", audits)
	}
	if len(events) != 1 || !strings.HasPrefix(events[0], "agp.tool.invoked ") {
		t.Fatalf("outbox = %v", events)
	}
	var atomic int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM outbox_events o JOIN audit_events a ON a.tenant_id = o.tenant_id AND a.xmin = o.xmin
		WHERE o.tenant_id = $1 AND a.action = 'agp.tool.execute'`, tenantA).Scan(&atomic); err != nil || atomic != 1 {
		t.Fatalf("execute audit and event not in one transaction: %d %v", atomic, err)
	}

	replay := post(t, ig.gw, body)
	assertErrorV1(t, replay, http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if executor.calls != 1 {
		t.Fatalf("replayed key executed again: %d calls", executor.calls)
	}

	// A sanitizer that could not prove the output clean withholds it (fail closed).
	_ = RegisterExecutor(rawExecutor{output: json.RawMessage(`{"a":1} trailing`)})
	withheld := post(t, ig.gw, invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "scan-case-2"), 1, readArgs, false))
	if withheld.Code == http.StatusOK {
		t.Fatalf("unsanitizable output returned: %s", withheld.Body.String())
	}
	_, _ = io.Copy(io.Discard, withheld.Body)
}

// ---- F1: live idempotency reservation before execution --------------------------------

// countingEffect performs a side effect against the listener and then returns output or
// an error chosen by the test.
type countingEffect struct {
	url    string
	output json.RawMessage
	err    error
}

func (c countingEffect) Execute(ctx context.Context, call Call) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(call.Capability))
	if err != nil {
		return Result{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Result{}, err
	}
	_ = resp.Body.Close()
	if c.err != nil {
		return Result{}, c.err
	}
	return Result{Output: c.output}, nil
}

// failingCompletion is the real Postgres recorder whose completion write fails, as when
// the database drops after the side effect.
type failingCompletion struct{ PostgresRecorder }

func (failingCompletion) RecordExecuted(context.Context, AuditRecord) error { return ErrDependency }

func reservationRows(t *testing.T, db *sql.DB, tenant string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.invoke' AND outcome = 'allowed'
		AND payload_redacted->>'dry_run' = 'false'`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestLiveRetryNeverReexecutes: once a live call is reserved (the pre-execute allowed
// audit row, written before the executor runs), a retry with the same idempotency key is
// a 409 and never reaches the executor again, whatever happened after execution:
// withheld output (503), executor error after a partial effect (503), or a completion
// record that failed after a 200.
func TestLiveRetryNeverReexecutes(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	cases := []struct {
		name     string
		executor Executor
		recorder Recorder
		first    int
	}{
		{"withheld_output", nil, nil, http.StatusServiceUnavailable},
		{"executor_error_after_effect", nil, nil, http.StatusServiceUnavailable},
		{"completion_record_failed", nil, failingCompletion{PostgresRecorder{DB: fx.app}}, http.StatusOK},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			installTestHooks(t)
			listener := newSideEffectListener(t)
			switch tc.name {
			case "withheld_output":
				tc.executor = countingEffect{url: listener.server.URL, output: json.RawMessage(`{"a":1} trailing`)}
			case "executor_error_after_effect":
				tc.executor = countingEffect{url: listener.server.URL, err: io.ErrUnexpectedEOF}
			default:
				tc.executor = countingEffect{url: listener.server.URL, output: json.RawMessage(`{"ok":true}`)}
			}
			if err := RegisterExecutor(tc.executor); err != nil {
				t.Fatal(err)
			}
			ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
			if tc.recorder != nil {
				ig.gw.recorder = tc.recorder
			}
			body := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "retry-"+tc.name), 1, readArgs, false)
			if rec := post(t, ig.gw, body); rec.Code != tc.first {
				t.Fatalf("first status = %d, want %d: %s", rec.Code, tc.first, rec.Body.String())
			}
			for attempt := 0; attempt < 2; attempt++ {
				assertErrorV1(t, post(t, ig.gw, body), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
			}
			if hits := listener.hits.Load(); hits != 1 {
				t.Fatalf("side effect ran %d times, want exactly 1", hits)
			}
			if n := reservationRows(t, fx.admin, tenantA); n != i+1 {
				t.Fatalf("reservation rows = %d, want %d (one per key)", n, i+1)
			}
		})
	}
	// A dry run with the key does not reserve it, and an unrelated module's outbox event
	// with the same key does not block the gateway.
	installTestHooks(t)
	listener := newSideEffectListener(t)
	_ = RegisterExecutor(countingEffect{url: listener.server.URL, output: json.RawMessage(`{"ok":true}`)})
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	dry := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "dry-then-live"), 1, readArgs, true)
	live := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "dry-then-live"), 1, readArgs, false)
	if rec := post(t, ig.gw, dry); rec.Code != http.StatusOK {
		t.Fatalf("dry run = %d", rec.Code)
	}
	if rec := post(t, ig.gw, live); rec.Code != http.StatusOK || listener.hits.Load() != 1 {
		t.Fatalf("live after dry run = %d hits=%d", rec.Code, listener.hits.Load())
	}
}

// barrierKill holds every request in the kill hook (right after argument validation,
// before the reservation) until n requests have arrived, then releases them
// together, so the reservation step itself is raced deterministically without sleeps.
// Once released it answers at once, so the kill re-check does not block.
type barrierKill struct {
	arrived chan struct{}
	release chan struct{}
}

func (b barrierKill) Denied(context.Context, Call) (bool, error) {
	select {
	case <-b.release:
		return false, nil
	default:
	}
	b.arrived <- struct{}{}
	<-b.release
	return false, nil
}

// blockingEffect signals when it starts executing and blocks until released.
type blockingEffect struct {
	url     string
	entered chan struct{}
	release chan struct{}
}

func (b blockingEffect) Execute(ctx context.Context, call Call) (Result, error) {
	b.entered <- struct{}{}
	<-b.release
	return countingEffect{url: b.url, output: json.RawMessage(`{"ok":true}`)}.Execute(ctx, call)
}

// TestConcurrentSameKeyExecutesOnce: two same-key live calls released into the
// reservation step together execute exactly once (the other is 409); and a duplicate that
// arrives while the first is still executing is a 409 immediately, before the first
// finishes, so the reservation precedes execution.
func TestConcurrentSameKeyExecutesOnce(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)

	t.Run("racing_reservations", func(t *testing.T) {
		installTestHooks(t)
		listener := newSideEffectListener(t)
		_ = RegisterExecutor(countingEffect{url: listener.server.URL, output: json.RawMessage(`{"ok":true}`)})
		barrier := barrierKill{arrived: make(chan struct{}), release: make(chan struct{})}
		_ = RegisterKillPoller(barrier)
		ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
		body := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "race-1"), 1, readArgs, false)
		codes := make(chan int, 2)
		for i := 0; i < 2; i++ {
			go func() { codes <- post(t, ig.gw, body).Code }()
		}
		<-barrier.arrived
		<-barrier.arrived
		close(barrier.release)
		got := map[int]int{}
		for i := 0; i < 2; i++ {
			got[<-codes]++
		}
		if got[http.StatusOK] != 1 || got[http.StatusConflict] != 1 || listener.hits.Load() != 1 {
			t.Fatalf("statuses=%v hits=%d, want one 200, one 409, one execution", got, listener.hits.Load())
		}
	})

	t.Run("duplicate_while_executing", func(t *testing.T) {
		installTestHooks(t)
		listener := newSideEffectListener(t)
		blocking := blockingEffect{url: listener.server.URL, entered: make(chan struct{}, 2), release: make(chan struct{})}
		_ = RegisterExecutor(blocking)
		ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
		body := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "race-2"), 1, readArgs, false)
		first := make(chan int, 1)
		go func() { first <- post(t, ig.gw, body).Code }()
		<-blocking.entered // the first call is inside the executor
		dup := make(chan *httptest.ResponseRecorder, 1)
		go func() { dup <- post(t, ig.gw, body) }()
		select {
		case rec := <-dup:
			close(blocking.release)
			assertErrorV1(t, rec, http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
		case <-blocking.entered:
			close(blocking.release)
			<-dup
			t.Fatal("duplicate entered the executor while the first call was still executing")
		}
		if code := <-first; code != http.StatusOK || listener.hits.Load() != 1 {
			t.Fatalf("first=%d hits=%d", code, listener.hits.Load())
		}
	})
}
