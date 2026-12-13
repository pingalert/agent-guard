//go:build integration

package kill

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	valkeyImage   = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
	postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
)

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

type valkeyFixture struct {
	container testcontainers.Container
	addr      string
	password  string
}

// startValkey runs Valkey 9.1.2 under a unique name; cleanup terminates that exact container.
func startValkey(t *testing.T) *valkeyFixture {
	t.Helper()
	ctx := context.Background()
	password, suffix := randomHex(t, 12), randomHex(t, 4)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-kill-valkey-" + suffix, Image: valkeyImage, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(host, port.Port())
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, time.Second)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey never became connectable: %v", dialErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return &valkeyFixture{container: c, addr: addr, password: password}
}

type pgFixture struct {
	container testcontainers.Container
	admin     *sql.DB
	app       *sql.DB
}

// startPostgres runs PostgreSQL 18.6 with the real P0 migrations (audit chain, outbox
// guard, RLS) and returns an admin connection plus the RLS-bound tenancy_app role.
func startPostgres(t *testing.T) *pgFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-kill-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "kill"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	fx := &pgFixture{container: c}
	if fx.admin, err = sql.Open("postgres", dsn(host, mapped.Port(), "postgres", password)); err != nil {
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE kill TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if fx.app, err = sql.Open("postgres", dsn(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.app.Close() })
	if err = fx.app.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func dsn(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/kill"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

type drillFixture struct {
	TTLSeconds      int    `json:"ttl_seconds"`
	DeadlineSeconds int    `json:"deadline_seconds"`
	TenantID        string `json:"tenant_id"`
	Operator        struct {
		PrincipalID    string `json:"principal_id"`
		Role           string `json:"role"`
		IdempotencyKey string `json:"idempotency_key"`
	} `json:"operator"`
	Run struct {
		AgentID         string   `json:"agent_id"`
		AgentVersionID  string   `json:"agent_version_id"`
		Purpose         string   `json:"purpose"`
		Tools           []string `json:"tools"`
		CallsBeforeKill int      `json:"calls_before_kill"`
		CallIntervalMS  int      `json:"call_interval_ms"`
	} `json:"run"`
	Bystander struct {
		AgentID        string `json:"agent_id"`
		AgentVersionID string `json:"agent_version_id"`
		Purpose        string `json:"purpose"`
		Tool           string `json:"tool"`
	} `json:"bystander"`
	Kill struct {
		Scope   string `json:"scope"`
		ScopeID string `json:"scope_id"`
		Reason  string `json:"reason"`
	} `json:"kill"`
	Expect struct {
		EngageStatus              int    `json:"engage_status"`
		MaxDenyLatencySeconds     int    `json:"max_deny_latency_seconds"`
		DeniedScope               string `json:"denied_scope"`
		SideEffectsAfterFirstDeny int    `json:"side_effects_after_first_deny"`
		BystanderAllowed          bool   `json:"bystander_allowed"`
	} `json:"expect"`
}

func loadDrill(t *testing.T) drillFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "mid-run-kill.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx drillFixture
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err = dec.Decode(&fx); err != nil {
		t.Fatal(err)
	}
	if fx.TTLSeconds < 1 || fx.TTLSeconds > 30 || fx.DeadlineSeconds != 30 || fx.Expect.MaxDenyLatencySeconds >= fx.DeadlineSeconds ||
		len(fx.Run.Tools) == 0 || fx.Run.CallsBeforeKill < 1 {
		t.Fatalf("drill fixture out of contract: %+v", fx)
	}
	return fx
}

type fabric struct {
	valkey    *valkeyFixture
	pg        *pgFixture
	dir       string
	signer    *Signer
	verifier  *Verifier
	publisher *Publisher
	service   *Service
	handler   http.Handler
	ttl       time.Duration
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newFabric(t *testing.T, ttl time.Duration) *fabric {
	t.Helper()
	f := &fabric{valkey: startValkey(t), pg: startPostgres(t), dir: t.TempDir(), ttl: ttl}
	f.signer, f.verifier = testKey(t, "kill-drill-"+randomHex(t, 3))
	f.publisher = f.newPublisher(t, f.valkey.addr, f.dir)
	f.service = NewService(f.pg.app, f.publisher, WithLogger(quiet()))
	f.handler = NewHandler(f.service)
	return f
}

// newPublisher is the control-side publisher over Postgres kill_records.
func (f *fabric) newPublisher(t *testing.T, valkeyAddr, dir string) *Publisher {
	t.Helper()
	primary, err := NewValkeyStore(valkeyAddr, f.valkey.password)
	if err != nil {
		t.Fatal(err)
	}
	files, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := NewPublisher(PublisherConfig{Records: PostgresRecords{DB: f.pg.app}, Primary: primary, Fallback: files,
		Signer: f.signer, Verifier: f.verifier, TTL: f.ttl, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// startHeartbeat runs Publisher.RunHeartbeat until the returned stop is called.
func (f *fabric) startHeartbeat(t *testing.T) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = f.publisher.RunHeartbeat(ctx); close(done) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

// seedTenant registers a tenant (admin role) so the heartbeat publishes it with no kills.
func (f *fabric) seedTenant(t *testing.T, tenant string) {
	t.Helper()
	org, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pg.admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'kill-test', $2)`, org, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pg.admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)`, tenant, org, "t-"+tenant[len(tenant)-6:]); err != nil {
		t.Fatal(err)
	}
}

// gatewayPoller is what tool-gw builds: its own Valkey client, a fallback directory and
// the public key only — it never touches Postgres, the control API or an AGP worker — with
// the background refresher on.
func (f *fabric) gatewayPoller(t *testing.T, dir string) *Poller {
	t.Helper()
	primary, err := NewValkeyStore(f.valkey.addr, f.valkey.password)
	if err != nil {
		t.Fatal(err)
	}
	files, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPoller(PollerConfig{Primary: primary, Fallback: files, Verifier: f.verifier, TTL: f.ttl, Skew: time.Second, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// flushValkey drops every key (a Valkey restart without persistence).
func (f *fabric) flushValkey(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", f.valkey.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	for _, cmd := range [][]string{{"AUTH", f.valkey.password}, {"FLUSHALL"}} {
		if err = writeCommand(conn, cmd); err != nil {
			t.Fatal(err)
		}
		if reply, _, err := readReply(r); err != nil || reply != "OK" {
			t.Fatalf("%s: %q %v", cmd[0], reply, err)
		}
	}
}

func operatorCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	rid, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: rid,
		TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", IdempotencyKey: key})
}

func engage(t *testing.T, h http.Handler, ctx context.Context, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/kill", strings.NewReader(body)).WithContext(ctx)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func waitFor(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", within, what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sideEffectListener is a loopback HTTP server standing in for the tool's external system
// the simulated executor calls it only for an allowed call, so a hit after the
// first deny would be a real side effect.
type sideEffectListener struct {
	server *httptest.Server
	hits   atomic.Int64
}

func newListener(t *testing.T) *sideEffectListener {
	t.Helper()
	l := &sideEffectListener{}
	l.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l.hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(l.server.Close)
	return l
}

func (l *sideEffectListener) execute(t *testing.T) {
	t.Helper()
	resp, err := http.Post(l.server.URL, "text/plain", strings.NewReader("tool-call"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// TestKillMidRunNextToolDeniedUnderTTL (integration requirement "Kill mid-run; next tool
// denied < 30s in test with short TTL"): an agent run is already calling tools through
// the gateway poller when an operator engages POST /v1/kill at agent scope. The next tool
// call is denied under the 2s test TTL (well before 30s), the loopback side-effect
// listener sees no hit after the first deny, a bystander agent keeps working, and the
// kill record, its audit row and its outbox event committed together.
func TestKillMidRunNextToolDeniedUnderTTL(t *testing.T) {
	fx := loadDrill(t)
	ttl := time.Duration(fx.TTLSeconds) * time.Second
	f := newFabric(t, ttl)
	f.seedTenant(t, fx.TenantID)
	f.startHeartbeat(t)
	ctx := context.Background()
	gw := f.gatewayPoller(t, f.dir)
	waitFor(t, 10*time.Second, "bootstrap snapshot", func() bool { _, err := gw.Snapshot(ctx, fx.TenantID); return err == nil })
	listener := newListener(t)
	subject := func(i int) Subject {
		return Subject{TenantID: fx.TenantID, AgentID: fx.Run.AgentID, AgentVersionID: fx.Run.AgentVersionID,
			Purpose: fx.Run.Purpose, Tool: fx.Run.Tools[i%len(fx.Run.Tools)]}
	}
	call := func(i int) (Decision, error) {
		d, err := gw.Check(ctx, subject(i))
		if err == nil && !d.Denied {
			listener.execute(t) // the executor runs only after the kill check allowed
		}
		return d, err
	}
	interval := time.Duration(fx.Run.CallIntervalMS) * time.Millisecond
	i := 0
	for ; i < fx.Run.CallsBeforeKill; i++ {
		if d, err := call(i); err != nil || d.Denied {
			t.Fatalf("run call %d before kill: %+v %v", i, d, err)
		}
		time.Sleep(interval)
	}
	if listener.hits.Load() != int64(fx.Run.CallsBeforeKill) {
		t.Fatalf("listener hits before kill = %d", listener.hits.Load())
	}

	body := `{"scope":"` + fx.Kill.Scope + `","scope_id":"` + fx.Kill.ScopeID + `","reason":"` + fx.Kill.Reason + `"}`
	opCtx := operatorCtx(t, fx.TenantID, fx.Operator.PrincipalID, fx.Operator.Role, fx.Operator.IdempotencyKey)
	engagedAt := time.Now()
	w := engage(t, f.handler, opCtx, body)
	if w.Code != fx.Expect.EngageStatus {
		t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
	}
	var engaged KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &engaged); err != nil || engaged.ID != KillID(fx.TenantID, fx.Operator.IdempotencyKey) ||
		string(engaged.Scope) != fx.Kill.Scope || engaged.ScopeID != fx.Kill.ScopeID || engaged.TenantID != fx.TenantID ||
		engaged.ActorPrincipalID != fx.Operator.PrincipalID {
		t.Fatalf("engaged record = %+v (%v)", engaged, err)
	}

	deadline := engagedAt.Add(time.Duration(fx.DeadlineSeconds) * time.Second)
	var firstDeny time.Duration
	hitsAtDeny := int64(-1)
	for time.Now().Before(deadline) {
		d, err := call(i)
		i++
		if err != nil {
			t.Fatalf("poll error mid-run: %v", err)
		}
		if d.Denied {
			firstDeny = time.Since(engagedAt)
			hitsAtDeny = listener.hits.Load()
			if string(d.Scope) != fx.Expect.DeniedScope || d.KillID != engaged.ID {
				t.Fatalf("deny decision = %+v, want scope %s kill %s", d, fx.Expect.DeniedScope, engaged.ID)
			}
			break
		}
		time.Sleep(interval)
	}
	if hitsAtDeny < 0 {
		t.Fatalf("next tool not denied within %ds", fx.DeadlineSeconds)
	}
	t.Logf("kill engaged -> first denied tool call after %s (ttl %s, deadline %ds)", firstDeny, ttl, fx.DeadlineSeconds)
	if firstDeny >= time.Duration(fx.Expect.MaxDenyLatencySeconds)*time.Second {
		t.Fatalf("deny latency %s exceeds %ds", firstDeny, fx.Expect.MaxDenyLatencySeconds)
	}
	for n := 0; n < len(fx.Run.Tools)*2; n++ {
		if d, err := call(i + n); err != nil || !d.Denied {
			t.Fatalf("killed run call allowed after deny: %+v %v", d, err)
		}
		time.Sleep(interval)
	}
	if got := listener.hits.Load() - hitsAtDeny; got != int64(fx.Expect.SideEffectsAfterFirstDeny) {
		t.Fatalf("side effects after first deny = %d", got)
	}
	by := Subject{TenantID: fx.TenantID, AgentID: fx.Bystander.AgentID, AgentVersionID: fx.Bystander.AgentVersionID, Purpose: fx.Bystander.Purpose, Tool: fx.Bystander.Tool}
	if d, err := gw.Check(ctx, by); err != nil || d.Denied != !fx.Expect.BystanderAllowed {
		t.Fatalf("bystander decision = %+v %v", d, err)
	}

	// Kill record, audit row and outbox event committed together; payloads carry no raw identifiers.
	var records, audits, events int
	var payload string
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND tenant_id = $2`, engaged.ID, fx.TenantID).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*), coalesce(max(payload_redacted::text),'') FROM audit_events WHERE action = 'kill.engage' AND outcome = 'success'`).Scan(&audits, &payload); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.engaged' AND aggregate_id = $1 AND idempotency_key = $2`, engaged.ID, fx.Operator.IdempotencyKey).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if records != 1 || audits != 1 || events != 1 {
		t.Fatalf("kill records = %d, audit rows = %d, outbox events = %d", records, audits, events)
	}
	for _, leak := range []string{fx.Kill.ScopeID, fx.Kill.Reason, fx.TenantID, fx.Operator.PrincipalID} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload leaks %q: %s", leak, payload)
		}
	}
}

// TestKillEngageIdempotentReplayAndConflict: the kill id is derived from (tenant,
// idempotency key); the same key and body replays the recorded kill (200, one row, one
// audit); a different body is 409; another tenant with the same key gets its own kill,
// and RLS hides each tenant's rows from the other.
func TestKillEngageIdempotentReplayAndConflict(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	body := `{"scope":"tool","scope_id":"github.pr.merge","reason":"bad merges"}`
	first := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "engage-replay-1"), body)
	if first.Code != 201 {
		t.Fatalf("first = %d %s", first.Code, first.Body.String())
	}
	replay := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "engage-replay-1"), body)
	if replay.Code != 200 {
		t.Fatalf("replay = %d %s", replay.Code, replay.Body.String())
	}
	var a, b KillRecord
	_ = json.Unmarshal(first.Body.Bytes(), &a)
	_ = json.Unmarshal(replay.Body.Bytes(), &b)
	if a.ID != KillID(tenantA, "engage-replay-1") || a.ID != b.ID || !a.CreatedAt.Equal(b.CreatedAt) {
		t.Fatalf("replay returned a different record: %+v vs %+v", a, b)
	}
	conflict := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "engage-replay-1"), `{"scope":"tool","scope_id":"dataset.write","reason":"bad merges"}`)
	assertError(t, conflict, 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	ctx := context.Background()
	snap, err := f.publisher.Current(ctx, tenantA)
	if err != nil || len(snap.Entries) != 1 || snap.Entries[0].ID != a.ID {
		t.Fatalf("snapshot after replay/conflict = %+v %v", snap, err)
	}
	var rows, audits int
	if err = f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("kill records = %d %v", rows, err)
	}
	if err = f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.engage'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit rows = %d %v", audits, err)
	}
	// Tenant B, same key: its own kill with its own id.
	other := engage(t, f.handler, operatorCtx(t, tenantB, operatorID, "admin", "engage-replay-1"), body)
	var c KillRecord
	_ = json.Unmarshal(other.Body.Bytes(), &c)
	if other.Code != 201 || c.ID != KillID(tenantB, "engage-replay-1") || c.ID == a.ID {
		t.Fatalf("tenant B = %d %s", other.Code, other.Body.String())
	}
	// RLS: the application role in tenant B sees only tenant B's kill.
	bctx, _ := tenancy.WithTenant(ctx, tenantB)
	tx, err := f.pg.app.BeginTx(bctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(bctx, tx); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = tx.QueryRowContext(bctx, `SELECT count(*) FROM kill_records`).Scan(&visible); err != nil || visible != 1 {
		t.Fatalf("tenant B sees %d kill records (%v)", visible, err)
	}
	if again, _ := f.publisher.Current(ctx, tenantA); len(again.Entries) != 1 {
		t.Fatalf("tenant B engage changed tenant A: %+v", again)
	}
}

// TestKillSurvivesValkeyFlushAndGatewayRestart: after Valkey loses its data,
// the next heartbeat rebuilds the full kill set from Postgres, a later engage keeps the
// earlier kill, and a restarted gateway (empty cache, empty fallback) still denies it.
func TestKillSurvivesValkeyFlushAndGatewayRestart(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	ctx := context.Background()
	if w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "flush-agent-1"), `{"scope":"agent","scope_id":"`+agentA+`","reason":"runaway"}`); w.Code != 201 {
		t.Fatalf("engage = %d %s", w.Code, w.Body.String())
	}
	f.flushValkey(t)
	if _, err := f.publisher.HeartbeatOnce(ctx); err != nil {
		t.Fatal(err)
	}
	restarted := f.gatewayPoller(t, t.TempDir()) // no fallback file: Valkey only
	subj := Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "support.triage", Tool: "dataset.read"}
	if d, err := restarted.Check(ctx, subj); err != nil || !d.Denied || d.Scope != ScopeAgent {
		t.Fatalf("kill lost after valkey flush: %+v %v", d, err)
	}
	// A new engage after another flush publishes both kills.
	f.flushValkey(t)
	if w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "flush-tool-1"), `{"scope":"tool","scope_id":"github.pr.merge","reason":"bad merges"}`); w.Code != 201 {
		t.Fatalf("engage = %d %s", w.Code, w.Body.String())
	}
	snap, err := f.publisher.Current(ctx, tenantA)
	if err != nil || len(snap.Entries) != 2 {
		t.Fatalf("snapshot after flush + engage = %+v %v", snap, err)
	}
	again := f.gatewayPoller(t, t.TempDir())
	if d, err := again.Check(ctx, subj); err != nil || !d.Denied || d.Scope != ScopeAgent {
		t.Fatalf("earlier kill lifted by a later engage: %+v %v", d, err)
	}
}

// TestKillPublishFailureAfterCommitIsDurable: the kill, its audit row and its
// outbox event commit in one transaction before any publish. When the publish then fails
// (Valkey and fallback both unwritable) the response is still 201, nothing is unaudited,
// and the heartbeat of a healthy publisher republishes the kill from Postgres.
func TestKillPublishFailureAfterCommitIsDurable(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()
	broken := f.newPublisher(t, deadAddr, filepath.Join(t.TempDir(), "missing-dir"))
	h := NewHandler(NewService(f.pg.app, broken, WithLogger(quiet())))
	w := engage(t, h, operatorCtx(t, tenantA, operatorID, "operator", "publish-fail-1"), `{"scope":"purpose","scope_id":"support.triage","reason":"freeze"}`)
	if w.Code != 201 {
		t.Fatalf("engage with failed publish = %d %s", w.Code, w.Body.String())
	}
	var rows, audits, events int
	_ = f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records`).Scan(&rows)
	_ = f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.engage'`).Scan(&audits)
	_ = f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.engaged'`).Scan(&events)
	if rows != 1 || audits != 1 || events != 1 {
		t.Fatalf("durable kill: records=%d audits=%d events=%d", rows, audits, events)
	}
	// A retry with the same key reuses the kill (no duplicate) and republishes.
	if w := engage(t, h, operatorCtx(t, tenantA, operatorID, "operator", "publish-fail-1"), `{"scope":"purpose","scope_id":"support.triage","reason":"freeze"}`); w.Code != 200 {
		t.Fatalf("retry = %d %s", w.Code, w.Body.String())
	}
	_ = f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records`).Scan(&rows)
	if rows != 1 {
		t.Fatalf("retry duplicated the kill: %d", rows)
	}
	if _, err := f.publisher.HeartbeatOnce(ctx); err != nil {
		t.Fatal(err)
	}
	gw := f.gatewayPoller(t, f.dir)
	if d, err := gw.Check(ctx, Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "support.triage", Tool: "dataset.read"}); err != nil || !d.Denied || d.Scope != ScopePurpose {
		t.Fatalf("heartbeat did not republish the durable kill: %+v %v", d, err)
	}
}

// TestKillEnforcedWithControlPlaneAndWorkersDown (DoD "Works if AGP workers down (fabric +
// gw only)"): once engaged, the kill holds with the control-API handler gone and no AGP
// worker — only the fabric (Valkey, the signed fallback and the publisher heartbeat) and
// the gateway. With Valkey stopped the fallback keeps it in force while bystanders keep
// working. (spec conflict: 'works if AGP workers down' is overridden for kill
// safety): with the publisher heartbeat also down for longer than TTL + skew, every call
// is denied.
func TestKillEnforcedWithControlPlaneAndWorkersDown(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	stopHeartbeat := f.startHeartbeat(t)
	ctx := context.Background()
	gw := f.gatewayPoller(t, f.dir)
	subj := Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Purpose: "support.triage", Tool: "dataset.read"}
	bystander := Subject{TenantID: tenantA, AgentID: agentB, AgentVersionID: agentVersionB, Purpose: "billing.review", Tool: "dataset.read"}
	waitFor(t, 10*time.Second, "bootstrap snapshot", func() bool { d, err := gw.Check(ctx, subj); return err == nil && !d.Denied })
	if w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "engage-down-1"), `{"scope":"purpose","scope_id":"support.triage","reason":"purpose freeze"}`); w.Code != 201 {
		t.Fatalf("engage = %d %s", w.Code, w.Body.String())
	}
	f.handler, f.service = nil, nil // control API gone; no AGP worker exists in this test
	waitFor(t, 10*time.Second, "kill enforced", func() bool { d, err := gw.Check(ctx, subj); return err == nil && d.Denied && d.Scope == ScopePurpose })

	stop := 10 * time.Second
	if err := f.valkey.container.Stop(ctx, &stop); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(3 * (f.ttl + time.Second))
	for time.Now().Before(end) { // several TTLs on the heartbeat-fed fallback alone
		d, err := gw.Check(ctx, subj)
		if err != nil || !d.Denied || d.Scope != ScopePurpose {
			t.Fatalf("valkey down, fallback: %+v %v", d, err)
		}
		if d, err = gw.Check(ctx, bystander); err != nil || d.Denied {
			t.Fatalf("valkey down, bystander: %+v %v", d, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if d, err := f.gatewayPoller(t, f.dir).Check(ctx, subj); err != nil || !d.Denied {
		t.Fatalf("restarted gateway from fallback: %+v %v", d, err)
	}
	stopHeartbeat()
	waitFor(t, f.ttl+5*time.Second, "fail-closed deny with the publisher down", func() bool {
		_, err := gw.Check(ctx, bystander)
		return errors.Is(err, ErrSnapshotUnavailable)
	})
}
