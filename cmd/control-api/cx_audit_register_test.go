package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// recordingDriver is a minimal database/sql driver that answers the statements the P0
// audit handler, AuditWriter and OutboxWriter issue, and records every write, so the
// registrar test proves the real composed chain without a database server.
type recordingDriver struct {
	mu     sync.Mutex
	writes [][]driver.Value
	sqls   []string
	bound  string
}

var fakeDB = &recordingDriver{}

func init() { sql.Register("cxauditrecorder", fakeDB) }

func (d *recordingDriver) Open(string) (driver.Conn, error) { return &recordingConn{d: d}, nil }

func (d *recordingDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writes, d.sqls, d.bound = nil, nil, ""
}

func (d *recordingDriver) insertsInto(table string) [][]driver.Value {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out [][]driver.Value
	for i, q := range d.sqls {
		if strings.Contains(q, "INSERT INTO "+table) {
			out = append(out, d.writes[i])
		}
	}
	return out
}

type recordingConn struct{ d *recordingDriver }

func (c *recordingConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("prepare unsupported")
}
func (c *recordingConn) Close() error              { return nil }
func (c *recordingConn) Begin() (driver.Tx, error) { return c, nil }
func (c *recordingConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return c, nil
}
func (c *recordingConn) Commit() error   { return nil }
func (c *recordingConn) Rollback() error { return nil }

func named(args []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

func (c *recordingConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if strings.Contains(query, "set_config('app.tenant_id'") && len(args) == 1 {
		c.d.bound, _ = args[0].Value.(string)
	}
	c.d.sqls = append(c.d.sqls, query)
	c.d.writes = append(c.d.writes, named(args))
	return driver.RowsAffected(1), nil
}

func (c *recordingConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	switch {
	case strings.Contains(query, "current_setting('app.tenant_id'"):
		return &fakeRows{cols: []string{"t"}, data: [][]driver.Value{{c.d.bound}}}, nil
	case strings.Contains(query, "SHOW transaction_isolation"):
		return &fakeRows{cols: []string{"i"}, data: [][]driver.Value{{"read committed"}}}, nil
	case strings.Contains(query, "SELECT event_hash FROM audit_events"):
		return &fakeRows{cols: []string{"event_hash"}}, nil
	case strings.Contains(query, "FROM audit_events WHERE tenant_id = $1 AND ($2::bigint"):
		return &fakeRows{cols: make([]string, 11)}, nil
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}

type fakeRows struct {
	cols []string
	data [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.i])
	r.i++
	return nil
}

const (
	cxTenant    = "01999999-0000-7000-8000-00000000c001"
	cxPrincipal = "01999999-0000-7000-8000-00000000b001"
	cxAgent     = "01999999-0000-7000-8000-00000000a0a1"
)

func resolveCXAudit(t *testing.T, state string) kernel.Resolution {
	t.Helper()
	registry := withCXAudit(kernel.Registry{}, func(key string) string {
		if key == "CONTROL_API_AUDIT_TRAIL" {
			return state
		}
		return ""
	})
	resolved, err := registry.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func withAuditDB(t *testing.T, db *sql.DB) {
	t.Helper()
	previous := cxAuditOpenDB
	cxAuditOpenDB = func() (*sql.DB, error) { return db, nil }
	t.Cleanup(func() { cxAuditOpenDB = previous })
}

func serve(h http.Handler, path string, role string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if role != "" {
		r.Header.Set(localTenantHeader, cxTenant)
		r.Header.Set(localPrincipalHeader, cxPrincipal)
		r.Header.Set(localRoleHeader, role)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCXAuditRegistrarMountsTrailAndPrivilegedReadAlert(t *testing.T) {
	trailPath := "/api/v1/agents/" + cxAgent + "/evidence-trail?from=2026-09-01T00:00:00Z&to=2026-10-15T00:00:00Z"

	t.Run("pack off: no routes", func(t *testing.T) {
		resolved := resolveCXAudit(t, "")
		if len(resolved.Routes) != 0 || cxAuditEnabled(resolved) {
			t.Fatalf("disabled pack registered routes: %+v", resolved)
		}
		mux := newMux(resolved, true)
		for _, path := range []string{"/api/v1/audit-events", trailPath} {
			if w := serve(mux, path, "auditor"); w.Code != http.StatusNotFound {
				t.Fatalf("pack off %s = %d", path, w.Code)
			}
		}
	})

	t.Run("pack on: composed chain with alert", func(t *testing.T) {
		fakeDB.reset()
		db, err := sql.Open("cxauditrecorder", "")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		withAuditDB(t, db)
		resolved := resolveCXAudit(t, "enabled")
		if !slices.Contains(resolved.Routes, audit.AuditEventsRoute) || !slices.Contains(resolved.Routes, archive.TrailRoute) || !slices.Contains(resolved.UI, "/audit/trail") {
			t.Fatalf("pack registration = %+v", resolved)
		}
		mux := newMux(resolved, true)
		// Mounted and fail-closed without identity.
		for _, path := range []string{"/api/v1/audit-events", trailPath} {
			if w := serve(mux, path, ""); w.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated %s = %d", path, w.Code)
			}
		}
		if len(fakeDB.insertsInto("audit_events")) != 0 {
			t.Fatal("unauthenticated read wrote audit")
		}
		// Auditor read: the P0 handler audits audit.read, then the alert appends
		// platform.audit.privileged_read plus its outbox CloudEvent before release.
		w := serve(mux, "/api/v1/audit-events", "auditor")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
			t.Fatalf("auditor read = %d %s", w.Code, w.Body.String())
		}
		audits := fakeDB.insertsInto("audit_events")
		if len(audits) != 2 || audits[0][4] != "audit.read" || audits[1][4] != archive.ActionPrivilegedRead || audits[1][6] != "allowed" || audits[1][1] != cxTenant {
			t.Fatalf("audit writes = %v", audits)
		}
		outbox := fakeDB.insertsInto("outbox_events")
		if len(outbox) != 1 || outbox[0][2] != archive.EventPrivilegedRead || outbox[0][1] != cxTenant {
			t.Fatalf("outbox writes = %v", outbox)
		}
		// Denied (operator) attempts are alerted too.
		if w := serve(mux, "/api/v1/audit-events", "operator"); w.Code != http.StatusForbidden {
			t.Fatalf("operator read = %d", w.Code)
		}
		audits = fakeDB.insertsInto("audit_events")
		if len(audits) != 3 || audits[2][4] != archive.ActionPrivilegedRead || audits[2][6] != "denied" {
			t.Fatalf("denied alert = %v", audits)
		}
		// The trail route is the archive handler: the 30-day bound is enforced.
		if w := serve(mux, trailPath, "auditor"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "exceeds 30 days") {
			t.Fatalf("unbounded trail = %d %s", w.Code, w.Body.String())
		}
		// Mock identity headers are ignored outside local mode.
		prod := newMux(resolved, false)
		if w := serve(prod, "/api/v1/audit-events", "auditor"); w.Code != http.StatusUnauthorized {
			t.Fatalf("production mode honored mock identity: %d", w.Code)
		}
	})

	t.Run("pack on without database fails closed", func(t *testing.T) {
		withAuditDB(t, nil)
		mux := newMux(resolveCXAudit(t, "enabled"), true)
		if w := serve(mux, "/api/v1/audit-events", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated = %d", w.Code)
		}
		for _, path := range []string{"/api/v1/audit-events", trailPath} {
			if w := serve(mux, path, "auditor"); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("no database %s = %d", path, w.Code)
			}
		}
	})

	t.Run("composition refuses a missing registrar", func(t *testing.T) {
		previous := cxAuditRegistrars
		cxAuditRegistrars = audit.Registrars{Trail: archive.RegisterTrail}
		t.Cleanup(func() { cxAuditRegistrars = previous })
		withAuditDB(t, nil)
		mux := newMux(resolveCXAudit(t, "enabled"), true)
		if w := serve(mux, "/api/v1/audit-events", "auditor"); w.Code != http.StatusNotFound {
			t.Fatalf("partial composition mounted: %d", w.Code)
		}
	})
}

// ---- running control-api (plan command 4) ----
//
// TestRunningControlAPIInstallsTrailRouteAndPrivilegedReadAlert builds and runs the real
// cmd/control-api binary against Postgres 18.6 (all embedded migrations applied). It needs
// Docker and is skipped with -short. It lives in this boundary file (no separate
// integration-tagged file is in the scope), so it runs with or without
// -tags=integration.

const cxPgImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

func cxToken(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func cxPostgres(t *testing.T) (admin *sql.DB, appDSN string, app *sql.DB) {
	t.Helper()
	ctx := context.Background()
	password := cxToken(t, 12)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: cxPgImage, Name: "cx-audit-trail-api-pg-" + cxToken(t, 6), Labels: map[string]string{"agent-guard.task": "cx-m05-s03-t01"},
		ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_PASSWORD": password, "POSTGRES_DB": "controlapi"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(ctx) })
	host, _ := c.Host(ctx)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dsn := func(user, pw string) string {
		return (&url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: net.JoinHostPort(host, port.Port()), Path: "/controlapi", RawQuery: "sslmode=disable"}).String()
	}
	open := func(d string) *sql.DB {
		db, err := sql.Open("postgres", d)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(cxReadyBound)
		for err = db.Ping(); err != nil && time.Now().Before(deadline); err = db.Ping() {
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	admin = open(dsn("postgres", password))
	if err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	appPassword := cxToken(t, 12)
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD '" + appPassword + "'", "GRANT CONNECT ON DATABASE controlapi TO tenancy_app"} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	appDSN = dsn("tenancy_app", appPassword)
	return admin, appDSN, open(appDSN)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// cxReadyBound is how long the built binary may take to answer /readyz. It allows for a
// loaded gate host (a load average above 20 has pushed start-up past 30 s).
const cxReadyBound = 90 * time.Second

// TestControlAPIReadinessBoundToleratesLoad pins the readiness and database waits of the
// running-binary tests at the loaded-host bound, and that both waits use it.
func TestControlAPIReadinessBoundToleratesLoad(t *testing.T) {
	if cxReadyBound < 90*time.Second {
		t.Fatalf("readiness bound %s is below the loaded-host bound of 90s", cxReadyBound)
	}
	source, err := os.ReadFile("cx_audit_register_test.go")
	if err != nil {
		t.Fatal(err)
	}
	// The needles are split so this test's own text never matches them.
	text, wait := string(source), "deadline := time.Now()."
	if strings.Count(text, wait+"Add(cxReadyBound)") != 2 || strings.Count(text, wait+"Add(") != 2 {
		t.Fatal("the database ping and /readyz waits must both use cxReadyBound")
	}
	if !strings.Contains(text, "readyClient := &http."+"Client{Timeout: 5 * time.Second}") {
		t.Fatal("the /readyz poll must bound each request")
	}
}

func startControlAPI(t *testing.T, binary string, env ...string) string {
	t.Helper()
	addr := freeAddr(t)
	cmd := exec.Command(binary)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "CONTROL_API_ADDR=" + addr, "CONTROL_API_MODE=local", "CONTROL_API_MOCK_AUTH=enabled"}, env...)
	var logs strings.Builder
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	base := "http://" + addr
	deadline := time.Now().Add(cxReadyBound)
	readyClient := &http.Client{Timeout: 5 * time.Second}
	for {
		resp, err := readyClient.Get(base + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return base
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("control-api not ready: %s", logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func call(t *testing.T, base, path, tenant, role string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	if role != "" {
		req.Header.Set(localTenantHeader, tenant)
		req.Header.Set(localPrincipalHeader, cxPrincipal)
		req.Header.Set(localRoleHeader, role)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestRunningControlAPIInstallsTrailRouteAndPrivilegedReadAlert(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker and a built control-api binary")
	}
	binary := filepath.Join(t.TempDir(), "control-api")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build control-api: %v %s", err, out)
	}
	admin, appDSN, app := cxPostgres(t)
	const foreign = "01999999-0000-7000-8000-00000000c002"
	for i, tenant := range []string{cxTenant, foreign} {
		org := fmt.Sprintf("01999999-0000-7000-8000-0000000f0f0%d", i)
		if _, err := admin.Exec("INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org', $2)", org, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec("INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)", tenant, org, fmt.Sprintf("t%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	// Seed a recent agent trail through the P0 AuditWriter + archive link.
	now := time.Now().UTC()
	ctx, err := tenancy.WithTenant(context.Background(), cxTenant)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.AppendAgentTrailTx(ctx, tx, cxAgent, audit.Event{OccurredAt: now.Add(time.Duration(i-10) * time.Hour), Actor: "principal:fixture",
			Action: "agent.run.step", Resource: "agent_run", Outcome: "success", Payload: []byte(`{"step":"s"}`)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	dsnFile := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(dsnFile, []byte(appDSN), 0o600); err != nil {
		t.Fatal(err)
	}
	base := startControlAPI(t, binary, "CONTROL_API_AUDIT_TRAIL=enabled", "CONTROL_API_DATABASE_URL_FILE="+dsnFile)
	window := func(from, to time.Time) string {
		q := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}
		return "/api/v1/agents/" + cxAgent + "/evidence-trail?" + q.Encode()
	}
	day := window(now.Add(-24*time.Hour), now)
	if code, _ := call(t, base, day, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated trail = %d", code)
	}
	code, body := call(t, base, day, cxTenant, "auditor")
	var trail struct {
		AgentID string `json:"agent_id"`
		Items   []struct {
			HashVerified bool `json:"hash_verified"`
		} `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &trail) != nil || trail.AgentID != cxAgent || len(trail.Items) != 5 || !trail.Items[0].HashVerified {
		t.Fatalf("auditor trail = %d %s", code, body)
	}
	if code, body := call(t, base, day, foreign, "auditor"); code != http.StatusNotFound || !strings.Contains(body, "ERROR_CODE_V1_NOT_FOUND") {
		t.Fatalf("cross-tenant trail = %d %s", code, body)
	}
	if code, _ := call(t, base, window(now.Add(-31*24*time.Hour), now), cxTenant, "auditor"); code != http.StatusBadRequest {
		t.Fatalf("31-day trail = %d", code)
	}
	if code, _ := call(t, base, day, cxTenant, "operator"); code != http.StatusForbidden {
		t.Fatalf("operator trail = %d", code)
	}
	// Privileged read through the running binary raises the alert (audit + outbox).
	if code, body := call(t, base, "/api/v1/audit-events?limit=5", cxTenant, "auditor"); code != http.StatusOK || !strings.Contains(body, `"items"`) {
		t.Fatalf("auditor audit-events = %d %s", code, body)
	}
	// an admin holds audit.read and reads the tenant audit log too.
	if code, body := call(t, base, "/api/v1/audit-events?limit=5", cxTenant, "admin"); code != http.StatusOK || !strings.Contains(body, `"items"`) {
		t.Fatalf("admin audit-events = %d %s", code, body)
	}
	if code, _ := call(t, base, "/api/v1/audit-events", cxTenant, "operator"); code != http.StatusForbidden {
		t.Fatalf("operator audit-events = %d", code)
	}
	var allowed, denied, events int
	_ = admin.QueryRow("SELECT count(*) FILTER (WHERE outcome='allowed'), count(*) FILTER (WHERE outcome='denied') FROM audit_events WHERE action = $1 AND tenant_id = $2", archive.ActionPrivilegedRead, cxTenant).Scan(&allowed, &denied)
	_ = admin.QueryRow("SELECT count(*) FROM outbox_events WHERE event_type = $1 AND tenant_id = $2", archive.EventPrivilegedRead, cxTenant).Scan(&events)
	if allowed != 2 || denied != 1 || events != 3 {
		t.Fatalf("privileged-read alerts allowed=%d denied=%d events=%d", allowed, denied, events)
	}
	// Pack off: the same binary exposes neither route.
	off := startControlAPI(t, binary, "CONTROL_API_DATABASE_URL_FILE="+dsnFile)
	for _, path := range []string{day, "/api/v1/audit-events"} {
		if code, _ := call(t, off, path, cxTenant, "auditor"); code != http.StatusNotFound {
			t.Fatalf("pack off %s = %d", path, code)
		}
	}
}
