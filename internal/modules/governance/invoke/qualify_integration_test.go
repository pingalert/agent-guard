//go:build integration

package invoke

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA = "01999999-0000-7000-8000-000000000001"
	tenantB = "01999999-0000-7000-8000-000000000002"
)

type pgFixture struct {
	admin, app *sql.DB
	container  testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		if fixture.app != nil {
			_ = fixture.app.Close()
		}
		if fixture.admin != nil {
			_ = fixture.admin.Close()
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

// publicServer stands in for the DEP qualification API over HTTP. It serves recorded public
// list responses (each validated against the composed platform-v1.yaml schema) and insists on
// the exact public request shape and forwarded credentials.
type publicServer struct {
	mu    sync.Mutex
	body  []byte
	hits  int
	seenV string
}

func (p *publicServer) serve(body json.RawMessage) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.body = body
}

func (p *publicServer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

func (p *publicServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hits++
	if r.Method != http.MethodGet || r.URL.Path != "/v1/qualifications" || len(r.URL.Query()) != 1 || r.Header.Get("Authorization") != "Bearer forwarded-caller" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p.seenV = r.URL.Query().Get("agent_version_id")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(p.body)
}

type stack struct {
	runs, glass, registry http.Handler
	server                *publicServer
	promotion             *bool
}

func newStack(t *testing.T, db *sql.DB, server *publicServer, baseURL string, wired bool, ids []string) *stack {
	t.Helper()
	promotion := true
	opts := []GateOption{WithPromotion(func(context.Context) (bool, error) { return promotion, nil })}
	if wired {
		opts = append(opts, WithQualificationReader(HTTPReader{BaseURL: baseURL, Authorize: func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer forwarded-caller")
			return nil
		}}))
	}
	gate := NewGate(opts...)
	var n int
	var mu sync.Mutex
	svc := agent.NewService(db, agent.WithPack(func(context.Context) bool { return true }), agent.WithIDs(func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if n >= len(ids) {
			return "", agent.ErrUnavailable
		}
		n++
		return ids[n-1], nil
	}), gate.StartGuard())
	handler := agent.NewHandler(svc)
	return &stack{runs: handler, registry: handler, glass: NewBreakGlassHandler(svc, gate, func(context.Context) bool { return true }),
		server: server, promotion: &promotion}
}

func do(t *testing.T, h http.Handler, method, path, tenant, role, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	ctx, err := tenancy.WithTenant(req.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: unitCaller, Role: role, RequestID: unitRequest,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func scalar(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func assertNothingStarted(t *testing.T, admin *sql.DB, key string) {
	t.Helper()
	if n := scalar(t, admin, `SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, key); n != 0 {
		t.Fatalf("denied start emitted %d events", n)
	}
	if n := scalar(t, admin, `SELECT count(*) FROM agent_runs WHERE idempotency_key = $1`, key); n != 0 {
		t.Fatalf("denied start wrote %d runs", n)
	}
}

// assertStartedAtomically: run row, its audit row and its event share one transaction; with
// break-glass the break-glass audit row is in the same transaction too.
func assertStartedAtomically(t *testing.T, admin *sql.DB, runID, key string, glass bool) {
	t.Helper()
	var runX, eventX string
	if err := admin.QueryRow(`SELECT r.xmin::text, o.xmin::text FROM agent_runs r JOIN outbox_events o ON o.idempotency_key = r.idempotency_key
		WHERE r.id = $1 AND r.idempotency_key = $2`, runID, key).Scan(&runX, &eventX); err != nil {
		t.Fatalf("run lookup: %v", err)
	}
	actions := map[string]int{}
	rows, err := admin.Query(`SELECT action, count(*) FROM audit_events WHERE xmin::text = $1 GROUP BY action`, runX)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var n int
		if err = rows.Scan(&action, &n); err != nil {
			t.Fatal(err)
		}
		actions[action] = n
	}
	want := map[string]int{"agp.agent.run.start": 1}
	if glass {
		want[breakGlassAction] = 1
	}
	if runX != eventX || len(actions) != len(want) || actions["agp.agent.run.start"] != 1 || actions[breakGlassAction] != want[breakGlassAction] {
		t.Fatalf("transaction split: run=%s event=%s audit=%v", runX, eventX, actions)
	}
}

// TestPublicClientQualificationWithoutDEPTables is the cross-pack test: run start reads
// qualification state only through the public client (recorded public responses, validated
// against the composed contract), never from DEP tables — no DEP table exists in the database
// (asserted by `to_regclass`) — and the invoke package neither imports dataeval nor holds DEP SQL.
func TestPublicClientQualificationWithoutDEPTables(t *testing.T) {
	fx := mustFixture(t)
	recorded := loadFixture(t).Recorded
	validateRecorded(t, recorded)
	assertNoDEPImportOrSQL(t)

	// No DEP table exists in the database: any governance read of one would fail the start.
	assertNoDEPTables(t, fx.admin)

	server := &publicServer{}
	srv := httptest.NewServer(server)
	defer srv.Close()
	runIDs := []string{unitAgent, unitVersion, "01999999-0000-7000-8000-0000000001e1", "01999999-0000-7000-8000-0000000001e2",
		"01999999-0000-7000-8000-0000000001e3", "01999999-0000-7000-8000-0000000001e4", "01999999-0000-7000-8000-0000000001e5"}
	st := newStack(t, fx.app, server, srv.URL, true, runIDs)

	created := do(t, st.registry, http.MethodPost, "/v1/agents", tenantA, "admin", "seed-agent",
		`{"name":"support-triage","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"`+unitCaller+`"}`)
	version := do(t, st.registry, http.MethodPost, "/v1/agents/"+unitAgent+"/versions", tenantA, "admin", "seed-version",
		`{"artifact_digest":"sha256:`+strings.Repeat("1", 64)+`","config_digest":"sha256:`+strings.Repeat("2", 64)+`"}`)
	if created.Code != 201 || version.Code != 201 {
		t.Fatalf("seed: %d %s / %d %s", created.Code, created.Body, version.Code, version.Body)
	}
	runPath := "/v1/agents/" + unitAgent + "/runs"

	// 1. Public API says BLOCKED: rejected before anything is written.
	server.serve(recorded["blocked"])
	rec := do(t, st.runs, http.MethodPost, runPath, tenantA, "operator", "run-blocked", runBody)
	assertErr(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertNothingStarted(t, fx.admin, "run-blocked")
	if server.count() != 1 || server.seenV != unitVersion {
		t.Fatalf("public client hits = %d, version %q", server.count(), server.seenV)
	}

	// 2. Empty public list: missing qualification is rejected.
	server.serve(recorded["empty"])
	assertErr(t, do(t, st.runs, http.MethodPost, runPath, tenantA, "operator", "run-empty", runBody), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertNothingStarted(t, fx.admin, "run-empty")

	// 3. Public API says QUALIFIED: the start succeeds atomically.
	server.serve(recorded["qualified"])
	rec = do(t, st.runs, http.MethodPost, runPath, tenantA, "operator", "run-qualified", runBody)
	if rec.Code != 201 {
		t.Fatalf("qualified start: %d %s", rec.Code, rec.Body)
	}
	assertStartedAtomically(t, fx.admin, runIDs[2], "run-qualified", false)

	// 4. Break-glass over a BLOCKED public head: one audited run, no qualification read, and a
	// replay returns the same run without a second break-glass record.
	server.serve(recorded["blocked"])
	hits := server.count()
	glassBodyText := glassBody(with(validGlass(time.Now().UTC()), "override_reason", `"INC-77 rollback verification"`))
	rec = do(t, st.glass, http.MethodPost, glassPath, tenantA, "operator", "run-glass", glassBodyText)
	if rec.Code != 201 {
		t.Fatalf("break-glass: %d %s", rec.Code, rec.Body)
	}
	assertStartedAtomically(t, fx.admin, runIDs[3], "run-glass", true)
	replay := do(t, st.glass, http.MethodPost, glassPath, tenantA, "operator", "run-glass", glassBodyText)
	if replay.Code != 201 || !strings.Contains(replay.Body.String(), runIDs[3]) {
		t.Fatalf("replay: %d %s", replay.Code, replay.Body)
	}
	if n := scalar(t, fx.admin, `SELECT count(*) FROM audit_events WHERE action = $1`, breakGlassAction); n != 1 {
		t.Fatalf("break-glass audit rows = %d", n)
	}
	var payload string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE action = $1`, breakGlassAction).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, "INC-77") || strings.Contains(payload, unitAuditor) || !strings.Contains(payload, sha256Hex("INC-77 rollback verification")) {
		t.Fatalf("break-glass payload = %s", payload)
	}
	if server.count() != hits {
		t.Fatal("break-glass read qualifications")
	}
	// Break-glass without reason and auditor is 400 and writes nothing.
	bad := do(t, st.glass, http.MethodPost, glassPath, tenantA, "operator", "run-glass-bad",
		glassBody(with(with(validGlass(time.Now().UTC()), "override_reason", ""), "auditor_principal_id", "")))
	assertErr(t, bad, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	assertNothingStarted(t, fx.admin, "run-glass-bad")

	// 5. Cross-tenant: tenant B gets the same 404 as a missing agent, before any read.
	hits = server.count()
	foreign := do(t, st.runs, http.MethodPost, runPath, tenantB, "operator", "run-foreign", runBody)
	missing := do(t, st.runs, http.MethodPost, "/v1/agents/01999999-0000-7000-8000-0000000000ff/runs", tenantA, "operator", "run-missing", runBody)
	assertErr(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
	if foreign.Body.String() != missing.Body.String() || server.count() != hits {
		t.Fatalf("foreign %s vs missing %s, hits %d->%d", foreign.Body, missing.Body, hits, server.count())
	}

	// 6. dep.promotion off: no qualification read and the run starts.
	*st.promotion = false
	rec = do(t, st.runs, http.MethodPost, runPath, tenantA, "operator", "run-pack-off", runBody)
	if rec.Code != 201 || server.count() != hits {
		t.Fatalf("pack off: %d %s hits %d", rec.Code, rec.Body, server.count())
	}
	assertStartedAtomically(t, fx.admin, runIDs[4], "run-pack-off", false)
	assertErr(t, do(t, st.glass, http.MethodPost, glassPath, tenantA, "operator", "run-glass-off", glassBodyText), 404, "ERROR_CODE_V1_NOT_FOUND")

	// 7. Entitled but no reader wired: fail closed, nothing written.
	unwired := newStack(t, fx.app, server, srv.URL, false, []string{"01999999-0000-7000-8000-0000000001f1"})
	assertErr(t, do(t, unwired.runs, http.MethodPost, runPath, tenantA, "operator", "run-unwired", runBody), 503, "ERROR_CODE_V1_UNAVAILABLE")
	assertNothingStarted(t, fx.admin, "run-unwired")

	// 8. The DEP side answering 404 (its pack off) while AGP is entitled fails closed.
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	dep404 := newStack(t, fx.app, server, notFound.URL, true, []string{"01999999-0000-7000-8000-0000000001f2"})
	assertErr(t, do(t, dep404.runs, http.MethodPost, runPath, tenantA, "operator", "run-dep404", runBody), 503, "ERROR_CODE_V1_UNAVAILABLE")
	assertNothingStarted(t, fx.admin, "run-dep404")
}

var sqlVerb = regexp.MustCompile(`(?i)\b(select|insert|update|delete|from|join|truncate)\b`)

// assertNoDEPImportOrSQL fails if the invoke package (with its test dependencies) imports
// dataeval, if any non-test source of invoke or of the agent start hook names a DEP table in
// SQL-looking text, or if invoke's production code issues any SQL itself.
func assertNoDEPImportOrSQL(t *testing.T) {
	t.Helper()
	out, err := exec.Command("go", "list", "-deps", "-test", "-tags=integration", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "github.com/pingalert/agent-guard/internal/modules/dataeval") {
			t.Fatalf("invoke depends on %s", line)
		}
	}
	tables := depTables(t)
	if len(tables) < 10 || !tables["qualifications"] || !tables["datasets"] {
		t.Fatalf("DEP table list looks wrong: %v", tables)
	}
	for _, dir := range []string{".", filepath.Join("..", "agent")} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.BasicLit:
					if node.Kind == token.STRING && sqlVerb.MatchString(node.Value) {
						for _, word := range regexp.MustCompile(`[a-z_][a-z0-9_]*`).FindAllString(strings.ToLower(node.Value), -1) {
							if tables[word] {
								t.Fatalf("%s: SQL names DEP table %s: %s", file, word, node.Value)
							}
						}
					}
				case *ast.SelectorExpr:
					if dir == "." && strings.HasPrefix(node.Sel.Name, "Query") || dir == "." && strings.HasPrefix(node.Sel.Name, "Exec") {
						t.Fatalf("%s: invoke issues SQL via %s", file, node.Sel.Name)
					}
				}
				return true
			})
		}
	}
}

// depTables is the DEP table list: the CREATE TABLE names of the dataeval migrations, frozen in
// testdata/dep-tables.txt when the data plane left agent-guard.
func depTables(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "dep-tables.txt"))
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]bool{}
	for _, name := range strings.Fields(string(raw)) {
		tables[name] = true
	}
	return tables
}

// assertNoDEPTables fails unless the qualification tables of the data plane are absent from the
// database (the data plane left agent-guard; no migration of this build creates them).
func assertNoDEPTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, table := range []string{"qualifications", "qualification_attestations", "qualification_attestation_revocations"} {
		var present bool
		if err := db.QueryRow("SELECT to_regclass('public.' || $1) IS NOT NULL", table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if present {
			t.Fatalf("DEP table %s exists in the database", table)
		}
	}
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	password, appPassword, suffix := randomHex(18), randomHex(18), randomHex(6)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-runstart-qual-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "invoke"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	fx := &pgFixture{container: container}
	if err != nil {
		return fx, err
	}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	if fx.admin, err = sql.Open("postgres", dsn(host, mapped.Port(), "postgres", password)); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE invoke TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", dsn(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

func dsn(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/invoke"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
