//go:build integration

package webhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type toolFixture struct {
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	JSONSchema    json.RawMessage `json:"json_schema"`
	BaseRisk      string          `json:"base_risk"`
	Reversibility string          `json:"reversibility"`
	Environments  []string        `json:"environments"`
}

type fakeExecutorFixture struct {
	TenantID      string          `json:"tenant_id"`
	PrincipalID   string          `json:"principal_id"`
	Tool          toolFixture     `json:"tool"`
	DeniedTool    toolFixture     `json:"denied_tool"`
	Arguments     json.RawMessage `json:"arguments"`
	Environment   string          `json:"environment"`
	WindowSeconds int             `json:"replay_window_seconds"`
	Response      struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	} `json:"response"`
}

func loadFakeExecutorFixture(t *testing.T) fakeExecutorFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "fake-executor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx fakeExecutorFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.TenantID != tenantA || fx.PrincipalID != principalA || fx.Tool.Name != readCap || fx.Response.Status != http.StatusOK ||
		len(fx.Response.Body) == 0 || fx.WindowSeconds != int(DefaultReplayWindow/time.Second) {
		t.Fatal("fake-executor fixture incomplete or drifted from the test identities")
	}
	return fx
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

// startPostgres runs PostgreSQL 18.6 with the real shared + module migrations so the
// gateway's capability lookup, pre-execute reservation, audit chain and outbox are
// production's. The container has a unique name and is terminated by exact reference.
func startPostgres(t *testing.T) (admin, app *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := randomHex(t, 18), randomHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-webhook-pg-" + randomHex(t, 4), Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "webhook"},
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
	dsn := func(user, pw string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: net.JoinHostPort(host, mapped.Port()), Path: "/webhook"}
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
		return u.String()
	}
	if admin, err = sql.Open("postgres", dsn("postgres", password)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond) // container readiness poll only
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE webhook TO tenancy_app"} {
		if _, err = admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if app, err = sql.Open("postgres", dsn("tenancy_app", appPassword)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	if err = app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return admin, app
}

// seedTools registers each tool at version 1 as the RLS-bound application role.
func seedTools(t *testing.T, db *sql.DB, tenant string, tools ...toolFixture) {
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

func auditOutcomes(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT action || ':' || outcome FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence`, tenantA)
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

func countOf(values []string, want string) int {
	n := 0
	for _, v := range values {
		if v == want {
			n++
		}
	}
	return n
}

// TestFakeExecutorReplayAttackRejected drives the real Tool Gateway (Postgres capability
// lookup, pre-execute reservation, audit + outbox) into the webhook executor and a local
// TLS fake customer executor built from fake-executor.json:
//
//   - an allowed call is signed, delivered once and its fixture output returned;
//   - the captured wire request, replayed verbatim and under every hmac-replay.json
//     mutation, is 401 ErrorV1 at the executor and never reaches its side-effect handler;
//   - the same idempotency key through the gateway is 409 (reservation) with no delivery;
//   - a policy-denied call and a dry run never reach the executor;
//   - a retry-budget exhaustion executes at most MaxAttempts times and its key stays
//     reserved, so a client retry cannot re-execute it.
func TestFakeExecutorReplayAttackRejected(t *testing.T) {
	fx := loadFakeExecutorFixture(t)
	replay := loadReplayFixture(t)
	admin, app := startPostgres(t)
	seedTools(t, app, fx.TenantID, fx.Tool, fx.DeniedTool)

	clock := newFakeClock(time.Now().UTC()) // shared by signer and verifier; advanced explicitly
	key := fakeKey(t)
	cust := newCustomer(t, key, clock.Now)
	fake := newFakeExecutor(t, cust.verifier, fx.Response.Body)

	gwSecrets := newMemSecrets()
	gwSecrets.Set(URLSecretName(fx.TenantID, fx.Tool.Name), []byte(fake.server.URL+"/agp/execute"))
	gwSecrets.Set(SigningKeySecretName(fx.TenantID, fx.Tool.Name), key)
	logs := &logBuffer{}
	exec, err := New(Config{
		AllowedHosts: []string{fake.host()}, AllowLoopback: true, RootCAs: fake.roots(), Timeout: 5 * time.Second,
		Retry:   RetryPolicy{MaxAttempts: 3, BaseBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxElapsed: 30 * time.Second},
		Breaker: BreakerConfig{FailureThreshold: 10, Cooldown: 30 * time.Second},
		Clock:   clock, Logger: slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	registerForTest(t, exec)
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{}, Capabilities: toolgw.PostgresCapabilities{DB: app}, Policy: platformPolicy(t),
		Recorder: toolgw.PostgresRecorder{DB: app}, PackEnabled: func(context.Context) bool { return true },
		Secrets: gwSecrets, Logger: slog.New(slog.NewJSONHandler(logs, nil)), Registerer: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var args any
	if err = json.Unmarshal(fx.Arguments, &args); err != nil {
		t.Fatal(err)
	}

	// 1. Allowed call: delivered exactly once, fixture output returned.
	rec := invokeGW(t, gw, fx.Tool.Name, "webhook-it-1", args, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed call = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Output json.RawMessage `json:"output"`
	}
	if err = json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var gotOut, wantOut any
	_ = json.Unmarshal(resp.Output, &gotOut)
	_ = json.Unmarshal(fx.Response.Body, &wantOut)
	if gb, _ := json.Marshal(gotOut); !bytes.Equal(gb, mustJSON(t, wantOut)) {
		t.Fatalf("output = %s, want fixture response %s", resp.Output, fx.Response.Body)
	}
	if fake.sideEffects.Load() != 1 || fake.raw.Load() != 1 {
		t.Fatalf("side effects = %d raw = %d, want 1/1", fake.sideEffects.Load(), fake.raw.Load())
	}
	outcomes := auditOutcomes(t, admin)
	if countOf(outcomes, "agp.tool.invoke:allowed") != 1 || countOf(outcomes, "agp.tool.execute:success") != 1 {
		t.Fatalf("audit = %v", outcomes)
	}
	captured := fake.requests()[0]
	capturedTS, err := strconv.ParseInt(captured.header.Get(HeaderTimestamp), 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Replay of the captured wire request, verbatim and under every fixture mutation.
	client := fake.server.Client()
	send := func(h http.Header, body []byte) *http.Response {
		req, err := http.NewRequest(http.MethodPost, fake.server.URL+"/agp/execute", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, vs := range h {
			req.Header[k] = vs
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for _, tc := range replay.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			clock.Set(time.Unix(capturedTS, 0).Add(time.Duration(tc.PresentAfterSeconds) * time.Second))
			h, b := mutateCaptured(t, tc.Mutate, captured.header, captured.body, clock.Now())
			before := fake.sideEffects.Load()
			res := send(h, b)
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "ERROR_CODE_V1_UNAUTHENTICATED") {
				t.Fatalf("replay %s = %d %s, want 401 ErrorV1", tc.Name, res.StatusCode, body)
			}
			if fake.sideEffects.Load() != before {
				t.Fatalf("replay %s reached the side-effect handler", tc.Name)
			}
		})
	}
	clock.Set(time.Now().UTC())

	// 3. Same idempotency key through the gateway: the reservation refuses it (409) before
	// the executor, so no new callback is signed or sent.
	raw := fake.raw.Load()
	assertErrorV1(t, invokeGW(t, gw, fx.Tool.Name, "webhook-it-1", args, false), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if fake.raw.Load() != raw {
		t.Fatal("gateway idempotency replay reached the executor")
	}

	// 4. Deny before side effect: policy require_approval (dataset.write) and dry run.
	assertErrorV1(t, invokeGW(t, gw, fx.DeniedTool.Name, "webhook-it-deny", map[string]any{"dataset": "x"}, false), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if rec = invokeGW(t, gw, fx.Tool.Name, "webhook-it-dry", args, true); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `dry_run`) {
		t.Fatalf("dry run = %d %s", rec.Code, rec.Body.String())
	}
	if fake.raw.Load() != raw {
		t.Fatal("denied call or dry run reached the executor")
	}

	// 5. Retry budget end to end: refused (503) three times -> exactly MaxAttempts
	// deliveries, 503 to the caller, failed audit; the key stays reserved.
	fake.setScript(200, 503, 503, 503, 503, 503) // entry 1 was consumed by step 1
	before := fake.sideEffects.Load()
	assertErrorV1(t, invokeGW(t, gw, fx.Tool.Name, "webhook-it-budget", args, false), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if got := fake.sideEffects.Load() - before; got != 3 {
		t.Fatalf("budget exhaustion delivered %d times, want exactly MaxAttempts=3", got)
	}
	raw = fake.raw.Load()
	assertErrorV1(t, invokeGW(t, gw, fx.Tool.Name, "webhook-it-budget", args, false), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if fake.raw.Load() != raw {
		t.Fatal("client retry after budget exhaustion re-executed a reserved call")
	}
	outcomes = auditOutcomes(t, admin)
	if countOf(outcomes, "agp.tool.invoke:failed") != 1 || countOf(outcomes, "agp.tool.execute:success") != 1 {
		t.Fatalf("audit after budget exhaustion = %v", outcomes)
	}

	// 6. Redaction: no key, signature, nonce or executor URL in logs or audit payloads.
	var payloads string
	if err = admin.QueryRow(`SELECT coalesce(string_agg(payload_redacted::text, ' '), '') FROM audit_events WHERE tenant_id = $1`, tenantA).Scan(&payloads); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{string(key), fake.server.URL, fake.host(), strings.TrimPrefix(captured.header.Get(HeaderSignature), "v1="), captured.header.Get(HeaderNonce)} {
		if strings.Contains(logs.String(), s) || strings.Contains(payloads, s) {
			t.Fatalf("secret material %q leaked into logs or audit", s)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
