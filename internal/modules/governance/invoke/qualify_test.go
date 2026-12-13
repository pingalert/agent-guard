package invoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	unitTenant   = "01999999-0000-7000-8000-000000000001"
	unitAgent    = "01999999-0000-7000-8000-0000000000a1"
	unitVersion  = "01999999-0000-7000-8000-0000000000c1"
	otherVersion = "01999999-0000-7000-8000-0000000000c9"
	unitRun      = "01999999-0000-7000-8000-0000000000e1"
	unitCaller   = "01999999-0000-7000-8000-0000000000aa"
	unitAuditor  = "01999999-0000-7000-8000-0000000000ad"
	unitRequest  = "01999999-0000-7000-8000-0000000000b1"
)

// ---- scripted SQL spy: lets the real agent.StartRun run without Postgres and records every
// statement, so a denied start can be shown to write nothing (no run, audit or event row).

type spyStmt struct {
	tx    int
	query string
	args  []driver.NamedValue
}

type spyDB struct {
	mu    sync.Mutex
	stmts []spyStmt
	txSeq int
	cur   int
}

var spies sync.Map

type spyDriver struct{}

func (spyDriver) Open(name string) (driver.Conn, error) {
	db, ok := spies.Load(name)
	if !ok {
		return nil, errors.New("unknown spy")
	}
	return &spyConn{db: db.(*spyDB)}, nil
}

func init() { sql.Register("invoke-spy", spyDriver{}) }

type spyConn struct{ db *spyDB }
type spyTx struct{}

func (spyTx) Commit() error   { return nil }
func (spyTx) Rollback() error { return nil }

func (c *spyConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("prepare unsupported") }
func (c *spyConn) Close() error                        { return nil }
func (c *spyConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *spyConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.db.txSeq++
	c.db.cur = c.db.txSeq
	return spyTx{}, nil
}

func (c *spyConn) record(query string, args []driver.NamedValue) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.db.stmts = append(c.db.stmts, spyStmt{tx: c.db.cur, query: query, args: args})
}

func (c *spyConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.record(query, args)
	return driver.RowsAffected(1), nil
}

var spyTime = time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)

func (c *spyConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.record(query, args)
	switch {
	case strings.Contains(query, "current_setting('app.tenant_id'"):
		return &spyRows{cols: []string{"t"}, rows: [][]driver.Value{{unitTenant}}}, nil
	case strings.Contains(query, "SHOW transaction_isolation"):
		return &spyRows{cols: []string{"i"}, rows: [][]driver.Value{{"read committed"}}}, nil
	case strings.Contains(query, "FROM audit_events"), strings.Contains(query, "FROM outbox_events"):
		return &spyRows{cols: []string{"a", "b"}}, nil
	case strings.Contains(query, "FROM agents"):
		return &spyRows{cols: make([]string, 16), rows: [][]driver.Value{{unitAgent, unitTenant, "support-triage", "hosted", "hosted", "observe", "required",
			unitCaller, true, int64(1), spyTime, spyTime, nil, "active", nil, ""}}}, nil
	case strings.Contains(query, "FROM agent_versions"):
		return &spyRows{cols: make([]string, 10), rows: [][]driver.Value{{unitVersion, unitAgent, int64(1),
			"sha256:" + strings.Repeat("1", 64), "sha256:" + strings.Repeat("2", 64), nil, nil, nil, nil, spyTime}}}, nil
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}

type spyRows struct {
	cols []string
	rows [][]driver.Value
	at   int
}

func (r *spyRows) Columns() []string { return r.cols }
func (r *spyRows) Close() error      { return nil }
func (r *spyRows) Next(dest []driver.Value) error {
	if r.at >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.at])
	r.at++
	return nil
}

func (db *spyDB) inserts(table string) []spyStmt {
	db.mu.Lock()
	defer db.mu.Unlock()
	var out []spyStmt
	for _, stmt := range db.stmts {
		if strings.Contains(stmt.query, "INSERT INTO "+table) {
			out = append(out, stmt)
		}
	}
	return out
}

func (db *spyDB) anyInsert() bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, stmt := range db.stmts {
		if strings.Contains(stmt.query, "INSERT") {
			return true
		}
	}
	return false
}

// ---- fakes

type fakeReader struct {
	mu    sync.Mutex
	items []Qualification
	err   error
	calls int
	got   types.AgentVersionID
}

func (f *fakeReader) List(_ context.Context, v types.AgentVersionID) ([]Qualification, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.got = v
	return f.items, f.err
}

type checkerSpy struct {
	calls int
	last  StartRequest
	err   error
}

func installChecker(t *testing.T, spy *checkerSpy) {
	t.Helper()
	RegisterAttestationChecker(AttestationCheckerFunc(func(_ context.Context, req StartRequest) error {
		spy.calls++
		spy.last = req
		return spy.err
	}))
	t.Cleanup(func() { RegisterAttestationChecker(nil) })
}

// modelSpy stands in for the agent runtime: it calls the model only for a run that started.
type modelSpy struct{ calls int }

func (m *modelSpy) afterStart(rec *httptest.ResponseRecorder) {
	if rec.Code == http.StatusCreated {
		m.calls++
	}
}

type env struct {
	db      *spyDB
	svc     *agent.Service
	gate    *Gate
	reader  *fakeReader
	runs    http.Handler
	glass   http.Handler
	checker *checkerSpy
	model   *modelSpy
}

type envConfig struct {
	promotion string // on|off|error|unwired
	reader    string // on|error|unwired
	core      bool
	items     []Qualification
	now       time.Time
}

func newEnv(t *testing.T, cfg envConfig) *env {
	t.Helper()
	name := t.Name()
	db := &spyDB{}
	spies.Store(name, db)
	t.Cleanup(func() { spies.Delete(name) })
	sqlDB, err := sql.Open("invoke-spy", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	reader := &fakeReader{items: cfg.items}
	opts := []GateOption{WithClock(func() time.Time { return cfg.now })}
	switch cfg.reader {
	case "on":
		opts = append(opts, WithQualificationReader(reader))
	case "error":
		reader.err = errors.New("dep down")
		opts = append(opts, WithQualificationReader(reader))
	}
	switch cfg.promotion {
	case "on":
		opts = append(opts, WithPromotion(func(context.Context) (bool, error) { return true, nil }))
	case "off":
		opts = append(opts, WithPromotion(func(context.Context) (bool, error) { return false, nil }))
	case "error":
		opts = append(opts, WithPromotion(func(context.Context) (bool, error) { return false, errors.New("entitlement store down") }))
	}
	gate := NewGate(opts...)
	svc := agent.NewService(sqlDB, agent.WithPack(func(context.Context) bool { return true }),
		agent.WithIDs(func() (string, error) { return unitRun, nil }),
		agent.WithClock(func() time.Time { return spyTime }), gate.StartGuard())
	spy := &checkerSpy{}
	installChecker(t, spy)
	core := cfg.core
	return &env{db: db, svc: svc, gate: gate, reader: reader, runs: agent.NewHandler(svc),
		glass: NewBreakGlassHandler(svc, gate, func(context.Context) bool { return core }), checker: spy, model: &modelSpy{}}
}

func callAs(t *testing.T, h http.Handler, method, path, role, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	ctx, err := tenancy.WithTenant(req.Context(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: unitCaller, Role: role, RequestID: unitRequest,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func assertErr(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d; body %s", rec.Code, status, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("response is cacheable")
	}
	var body struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body: %v (%s)", err, rec.Body.String())
	}
	if body.Code != code || body.Message == "" || len(body.RequestID) != 36 {
		t.Fatalf("error = %+v, want code %s", body, code)
	}
}

// ---- fixture

type fixtureItem struct {
	State          string `json:"state"`
	Current        bool   `json:"current"`
	ExpiresInHours int    `json:"expires_in_hours"`
	Benchmark      string `json:"benchmark"`
	Version        string `json:"version"`
}

type fixtureCase struct {
	Name             string        `json:"name"`
	Promotion        string        `json:"promotion"`
	Reader           string        `json:"reader"`
	Items            []fixtureItem `json:"items"`
	Pad              int           `json:"pad"`
	WantStatus       int           `json:"want_status"`
	WantCode         string        `json:"want_code"`
	WantStart        bool          `json:"want_start"`
	WantReaderCalls  int           `json:"want_reader_calls"`
	WantCheckerCalls int           `json:"want_checker_calls"`
}

type fixtureFile struct {
	Now      time.Time                  `json:"now"`
	Cases    []fixtureCase              `json:"cases"`
	Recorded map[string]json.RawMessage `json:"recorded"`
}

func loadFixture(t *testing.T) fixtureFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "blocked-before-model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixtureFile
	if err = json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 || f.Now.IsZero() {
		t.Fatal("empty fixture")
	}
	return f
}

func (c fixtureCase) qualifications(now time.Time) []Qualification {
	var out []Qualification
	for i, item := range c.Items {
		version := types.AgentVersionID(unitVersion)
		if item.Version == "other" {
			version = otherVersion
		}
		out = append(out, Qualification{ID: fmt.Sprintf("q%d", i), AgentVersionID: version, BenchmarkVersionID: item.Benchmark,
			State: item.State, ExpiresAt: now.Add(time.Duration(item.ExpiresInHours) * time.Hour), Current: item.Current})
	}
	for i := 0; i < c.Pad; i++ {
		out = append(out, Qualification{ID: fmt.Sprintf("pad%d", i), AgentVersionID: unitVersion, BenchmarkVersionID: "b1",
			State: StateQualified, ExpiresAt: now.Add(-time.Hour), Current: false})
	}
	return out
}

const runBody = `{"agent_version_id":"` + unitVersion + `","purpose":"evaluate","environment":"local"}`

// TestBlockedRejectsBeforeModelCall drives every fixture case through POST /v1/agents/{id}/runs,
// the existing run-start route, with the gate installed through agent.WithStartGuard: a
// BLOCKED, EXPIRED, missing or unreadable qualification is rejected before the run, its audit
// row or its event is written, so the runtime never reaches the model.
func TestBlockedRejectsBeforeModelCall(t *testing.T) {
	fx := loadFixture(t)
	for _, tc := range fx.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			e := newEnv(t, envConfig{promotion: tc.Promotion, reader: tc.Reader, core: true, items: tc.qualifications(fx.Now), now: fx.Now})
			rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "run-"+tc.Name, runBody)
			e.model.afterStart(rec)
			if tc.WantStatus == http.StatusCreated {
				if rec.Code != http.StatusCreated {
					t.Fatalf("status = %d, want 201; body %s", rec.Code, rec.Body.String())
				}
			} else {
				assertErr(t, rec, tc.WantStatus, tc.WantCode)
			}
			started := len(e.db.inserts("agent_runs")) == 1 && len(e.db.inserts("outbox_events")) == 1 && len(e.db.inserts("audit_events")) == 1
			if tc.WantStart != started {
				t.Fatalf("started = %v, want %v", started, tc.WantStart)
			}
			if !tc.WantStart && e.db.anyInsert() {
				t.Fatal("a denied start wrote a row")
			}
			wantModel := 0
			if tc.WantStart {
				wantModel = 1
			}
			if e.model.calls != wantModel {
				t.Fatalf("model calls = %d, want %d", e.model.calls, wantModel)
			}
			if e.reader.calls != tc.WantReaderCalls {
				t.Fatalf("reader calls = %d, want %d", e.reader.calls, tc.WantReaderCalls)
			}
			if tc.WantReaderCalls > 0 && e.reader.got != unitVersion {
				t.Fatalf("reader asked for %s", e.reader.got)
			}
			if e.checker.calls != tc.WantCheckerCalls {
				t.Fatalf("checker calls = %d, want %d", e.checker.calls, tc.WantCheckerCalls)
			}
		})
	}
}

func qualifiedNow(now time.Time) []Qualification {
	return []Qualification{{ID: "q1", AgentVersionID: unitVersion, BenchmarkVersionID: "b1", State: StateQualified, ExpiresAt: now.Add(time.Hour), Current: true}}
}

// TestAttestationCheckerSeam: the registered checker runs after an admitted decision, sees the
// start, and its denial is a 412 that writes nothing; an error without an agent sentinel
// fails closed; with no checker the step is a no-op.
func TestAttestationCheckerSeam(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	t.Run("receives_start", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: qualifiedNow(now), now: now})
		rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "att-ok", runBody)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
		got := e.checker.last
		if e.checker.calls != 1 || got.TenantID != unitTenant || got.AgentID != unitAgent || got.AgentVersionID != unitVersion ||
			got.Purpose != "evaluate" || got.Environment != "local" || got.PrincipalID != unitCaller || got.BreakGlass ||
			len(got.Qualifications) != 1 || got.Qualifications[0].ID != "q1" {
			t.Fatalf("checker saw %+v (%d calls)", got, e.checker.calls)
		}
	})
	t.Run("deny_is_412_before_write", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: qualifiedNow(now), now: now})
		e.checker.err = fmt.Errorf("fingerprint mismatch: %w", agent.ErrPrecondition)
		rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "att-deny", runBody)
		assertErr(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if e.db.anyInsert() {
			t.Fatal("checker denial wrote a row")
		}
	})
	t.Run("unknown_error_fails_closed", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: qualifiedNow(now), now: now})
		e.checker.err = errors.New("verifier crashed")
		rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "att-err", runBody)
		assertErr(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if e.db.anyInsert() {
			t.Fatal("checker error wrote a row")
		}
	})
	t.Run("nil_checker_is_noop", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: qualifiedNow(now), now: now})
		RegisterAttestationChecker(nil)
		rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "operator", "att-nil", runBody)
		if rec.Code != http.StatusCreated || e.checker.calls != 0 {
			t.Fatalf("status = %d checker calls = %d", rec.Code, e.checker.calls)
		}
	})
}

func glassBody(fields map[string]string) string {
	order := []string{"agent_version_id", "purpose", "environment", "override_reason", "auditor_principal_id", "expires_at"}
	var parts []string
	for _, key := range order {
		if value, ok := fields[key]; ok {
			parts = append(parts, fmt.Sprintf("%q:%s", key, value))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func validGlass(now time.Time) map[string]string {
	return map[string]string{
		"agent_version_id": `"` + unitVersion + `"`, "purpose": `"evaluate"`, "environment": `"local"`,
		"override_reason": `"INC-42 hotfix verification"`, "auditor_principal_id": `"` + unitAuditor + `"`,
		"expires_at": `"` + now.Add(24*time.Hour).Format(time.RFC3339) + `"`,
	}
}

func with(base map[string]string, key, value string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	if value == "" {
		delete(out, key)
	} else {
		out[key] = value
	}
	return out
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

const glassPath = "/v1/agents/" + unitAgent + "/runs/break-glass"

// TestBreakGlassAudited: break-glass needs dep.promotion, dataset.write AND agent.manage, a
// reason, an auditor other than the caller and an expiry at most 7 days out; it starts one
// run without reading qualifications and writes an audit row (auditor digest, reason sha256,
// never the reason text) in the run's transaction, before the run row.
func TestBreakGlassAudited(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	blocked := []Qualification{{ID: "q1", AgentVersionID: unitVersion, BenchmarkVersionID: "b1", State: StateBlocked, ExpiresAt: now.Add(time.Hour), Current: true}}

	t.Run("audited_start", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: blocked, now: now})
		rec := callAs(t, e.glass, http.MethodPost, glassPath, "operator", "glass-ok", glassBody(validGlass(now)))
		e.model.afterStart(rec)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
		var run agent.AgentRun
		if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil || run.ID != unitRun || run.State != agent.RunRunning {
			t.Fatalf("run = %+v err %v", run, err)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable")
		}
		if e.reader.calls != 0 {
			t.Fatal("break-glass read qualifications")
		}
		if e.checker.calls != 1 || !e.checker.last.BreakGlass || len(e.checker.last.Qualifications) != 0 {
			t.Fatalf("checker saw %+v", e.checker.last)
		}
		audits := e.db.inserts("audit_events")
		runs := e.db.inserts("agent_runs")
		if len(audits) != 2 || len(runs) != 1 {
			t.Fatalf("audit inserts = %d run inserts = %d", len(audits), len(runs))
		}
		glass := audits[0]
		if glass.args[4].Value != "agp.agent.run.break_glass" || glass.args[5].Value != "agent_run" {
			t.Fatalf("first audit row is %v/%v", glass.args[4].Value, glass.args[5].Value)
		}
		if glass.args[3].Value != "principal:"+digest("ent-harness/actor/v1:"+unitTenant+":"+unitCaller) {
			t.Fatalf("audit actor = %v", glass.args[3].Value)
		}
		if glass.tx != runs[0].tx {
			t.Fatal("break-glass audit and run are in different transactions")
		}
		var payload map[string]any
		raw, _ := glass.args[10].Value.([]byte)
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("payload %q: %v", raw, err)
		}
		if payload["override_reason_sha256"] != digest("INC-42 hotfix verification") ||
			payload["auditor"] != "principal:"+digest("ent-harness/actor/v1:"+unitTenant+":"+unitAuditor) ||
			payload["expires_at"] != now.Add(24*time.Hour).Format(time.RFC3339Nano) {
			t.Fatalf("payload = %v", payload)
		}
		if strings.Contains(string(raw), "INC-42") || strings.Contains(string(raw), unitAuditor) {
			t.Fatalf("payload leaks the reason or auditor id: %s", raw)
		}
		if e.model.calls != 1 {
			t.Fatal("started run did not reach the runtime")
		}
	})

	t.Run("seven_days_exactly_allowed", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: blocked, now: now})
		body := glassBody(with(validGlass(now), "expires_at", `"`+now.Add(MaxBreakGlass).Format(time.RFC3339)+`"`))
		if rec := callAs(t, e.glass, http.MethodPost, glassPath, "admin", "glass-7d", body); rec.Code != http.StatusCreated {
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
	})

	valid := validGlass(now)
	cases := []struct {
		name, role, body, promotion string
		core                        bool
		status                      int
		code                        string
	}{
		{"missing_reason", "operator", glassBody(with(valid, "override_reason", "")), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"blank_reason", "operator", glassBody(with(valid, "override_reason", `"   "`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"reason_too_long", "operator", glassBody(with(valid, "override_reason", `"`+strings.Repeat("x", 2001)+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"null_reason", "operator", glassBody(with(valid, "override_reason", `null`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"missing_auditor", "operator", glassBody(with(valid, "auditor_principal_id", "")), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"uppercase_auditor", "operator", glassBody(with(valid, "auditor_principal_id", `"`+strings.ToUpper(unitAuditor)+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"auditor_is_caller", "operator", glassBody(with(valid, "auditor_principal_id", `"`+unitCaller+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"missing_expiry", "operator", glassBody(with(valid, "expires_at", "")), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"expiry_now", "operator", glassBody(with(valid, "expires_at", `"`+now.Format(time.RFC3339)+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"expiry_past", "operator", glassBody(with(valid, "expires_at", `"`+now.Add(-time.Hour).Format(time.RFC3339)+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"expiry_over_7_days", "operator", glassBody(with(valid, "expires_at", `"`+now.Add(MaxBreakGlass+time.Second).Format(time.RFC3339)+`"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"expiry_not_rfc3339", "operator", glassBody(with(valid, "expires_at", `"tomorrow"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"number_value", "operator", glassBody(with(valid, "purpose", `7`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"bad_environment", "operator", glassBody(with(valid, "environment", `"moon"`)), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"duplicate_key", "operator", strings.Replace(glassBody(valid), `"purpose":"evaluate"`, `"purpose":"evaluate","purpose":"other"`, 1), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"case_variant_key", "operator", strings.Replace(glassBody(valid), `"override_reason"`, `"Override_reason"`, 1), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"case_variant_duplicate", "operator", strings.Replace(glassBody(valid), `"purpose":"evaluate"`, `"purpose":"evaluate","PURPOSE":"x"`, 1), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"unknown_key", "operator", strings.Replace(glassBody(valid), "{", `{"state":"QUALIFIED",`, 1), "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"trailing_data", "operator", glassBody(valid) + "{}", "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"not_an_object", "operator", `["x"]`, "on", true, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"agent_owner_forbidden", "agent-owner", glassBody(valid), "on", true, 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"reviewer_forbidden", "reviewer", glassBody(valid), "on", true, 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"promotion_off_is_404", "operator", glassBody(valid), "off", true, 404, "ERROR_CODE_V1_NOT_FOUND"},
		{"promotion_error_is_503", "operator", glassBody(valid), "error", true, 503, "ERROR_CODE_V1_UNAVAILABLE"},
		{"core_off_is_404", "operator", glassBody(valid), "on", false, 404, "ERROR_CODE_V1_NOT_FOUND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envConfig{promotion: tc.promotion, reader: "on", core: tc.core, items: blocked, now: now})
			rec := callAs(t, e.glass, http.MethodPost, glassPath, tc.role, "glass-"+tc.name, tc.body)
			e.model.afterStart(rec)
			assertErr(t, rec, tc.status, tc.code)
			if e.db.anyInsert() || e.model.calls != 0 || e.reader.calls != 0 || e.checker.calls != 0 {
				t.Fatalf("rejected break-glass had a side effect (inserts=%v model=%d reader=%d checker=%d)", e.db.anyInsert(), e.model.calls, e.reader.calls, e.checker.calls)
			}
		})
	}

	t.Run("only_post_on_the_exact_path", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: blocked, now: now})
		assertErr(t, callAs(t, e.glass, http.MethodGet, glassPath, "operator", "glass-get", ""), 404, "ERROR_CODE_V1_NOT_FOUND")
		assertErr(t, callAs(t, e.glass, http.MethodPost, glassPath+"/x", "operator", "glass-sub", glassBody(valid)), 404, "ERROR_CODE_V1_NOT_FOUND")
		if e.db.anyInsert() {
			t.Fatal("side effect")
		}
	})

	t.Run("plain_route_cannot_carry_break_glass", func(t *testing.T) {
		e := newEnv(t, envConfig{promotion: "on", reader: "on", core: true, items: blocked, now: now})
		rec := callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "admin", "plain-glass", glassBody(valid))
		assertErr(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		rec = callAs(t, e.runs, http.MethodPost, "/v1/agents/"+unitAgent+"/runs", "admin", "plain-blocked", runBody)
		assertErr(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if e.db.anyInsert() {
			t.Fatal("side effect")
		}
	})
}

// TestHTTPReaderPublicContract: the public client reads GET /v1/qualifications?agent_version_id=
// with caller credentials from the injected hook, and fails closed (agent.ErrUnavailable) on
// anything it cannot trust.
func TestHTTPReaderPublicContract(t *testing.T) {
	fx := loadFixture(t)
	var hits int
	var status = http.StatusOK
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/qualifications" || r.URL.RawQuery != "agent_version_id="+unitVersion ||
			r.Header.Get("Authorization") != "Bearer forwarded" {
			http.Error(w, "bad request shape", http.StatusTeapot)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	authorize := func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer forwarded")
		return nil
	}
	reader := HTTPReader{BaseURL: srv.URL, Client: srv.Client(), Authorize: authorize}

	body = fx.Recorded["blocked"]
	items, err := reader.List(context.Background(), unitVersion)
	if err != nil || len(items) != 3 || items[0].State != StateBlocked || !items[0].Current || items[1].Current ||
		items[0].AgentVersionID != unitVersion || items[0].ExpiresAt.IsZero() || items[0].BenchmarkVersionID == "" {
		t.Fatalf("items = %+v err %v", items, err)
	}

	failures := map[string]func() HTTPReader{
		"no_authorize": func() HTTPReader { return HTTPReader{BaseURL: srv.URL, Client: srv.Client()} },
		"authorize_error": func() HTTPReader {
			return HTTPReader{BaseURL: srv.URL, Client: srv.Client(), Authorize: func(context.Context, *http.Request) error { return errors.New("no token") }}
		},
		"non_http_scheme": func() HTTPReader {
			return HTTPReader{BaseURL: "file:///etc", Client: srv.Client(), Authorize: authorize}
		},
		"no_host": func() HTTPReader { return HTTPReader{BaseURL: "http://", Client: srv.Client(), Authorize: authorize} },
		"base_with_query": func() HTTPReader {
			return HTTPReader{BaseURL: srv.URL + "?x=1", Client: srv.Client(), Authorize: authorize}
		},
		// credentials embedded in the base URL fail closed.
		"credentialed_base": func() HTTPReader {
			return HTTPReader{BaseURL: strings.Replace(srv.URL, "http://", "http://svc:pw@", 1), Client: srv.Client(), Authorize: authorize}
		},
	}
	for name, build := range failures {
		before := hits
		if _, err := build().List(context.Background(), unitVersion); !errors.Is(err, agent.ErrUnavailable) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if name != "authorize_error" && hits != before {
			t.Fatalf("%s reached the server", name)
		}
	}
	responses := map[string]struct {
		status int
		body   string
	}{
		"dep_pack_off_404":   {404, `{"code":"ERROR_CODE_V1_NOT_FOUND","message":"not found","request_id":"x"}`},
		"non_200_valid_list": {404, string(fx.Recorded["qualified"])},
		"accepted_202_list":  {202, string(fx.Recorded["qualified"])},
		"server_error":       {500, `{}`},
		"malformed":          {200, `{"items":[`},
		"null_items":         {200, `{"items":null}`},
		"missing_items":      {200, `{}`},
		"trailing":           {200, `{"items":[]}{}`},
		"missing_current":    {200, strings.Replace(string(fx.Recorded["qualified"]), `"current": true`, `"other": true`, 1)},
		"missing_state":      {200, strings.Replace(string(fx.Recorded["qualified"]), `"state": "QUALIFIED"`, `"x": "QUALIFIED"`, 1)},
		"bad_expiry":         {200, strings.Replace(string(fx.Recorded["qualified"]), `"expires_at": "2099-10-30T00:00:00Z"`, `"expires_at": "soon"`, 1)},
		"null_state":         {200, strings.Replace(string(fx.Recorded["qualified"]), `"state": "QUALIFIED"`, `"state": null`, 1)},
		"bad_version_id":     {200, strings.Replace(string(fx.Recorded["qualified"]), `"agent_version_id": "`+unitVersion+`"`, `"agent_version_id": "nope"`, 1)},
		"duplicate_state":    {200, strings.Replace(string(fx.Recorded["qualified"]), `"state": "QUALIFIED"`, `"state": "BLOCKED", "state": "QUALIFIED"`, 1)},
		"case_variant_key":   {200, strings.Replace(string(fx.Recorded["qualified"]), `"current": true`, `"current": true, "Current": false`, 1)},
		"items_not_objects":  {200, `{"items":["x"]}`},
	}
	for name, resp := range responses {
		status, body = resp.status, []byte(resp.body)
		if _, err := reader.List(context.Background(), unitVersion); !errors.Is(err, agent.ErrUnavailable) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	status, body = http.StatusOK, bytes.Repeat([]byte(" "), 5<<20)
	if _, err := reader.List(context.Background(), unitVersion); !errors.Is(err, agent.ErrUnavailable) {
		t.Fatalf("oversized body: err = %v", err)
	}
	// a body past the cap fails on length alone, not because
	// whitespace or junk would not parse: this one is a valid, otherwise-acceptable list.
	status, body = http.StatusOK, []byte(`{"items":[],"pad":"`+strings.Repeat("a", 5<<20)+`"}`)
	if _, err := reader.List(context.Background(), unitVersion); !errors.Is(err, agent.ErrUnavailable) {
		t.Fatalf("oversized non-whitespace body: err = %v", err)
	}
	status, body = http.StatusOK, fx.Recorded["empty"]
	if items, err := reader.List(context.Background(), unitVersion); err != nil || len(items) != 0 || items == nil {
		t.Fatalf("empty list: %v %v", items, err)
	}
}
