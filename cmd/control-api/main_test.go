package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// navPack is a composed governance pack with a UI entry, for the navigation tests.
type navPack struct{}

func (navPack) ID() kernel.PackID               { return "agp.policy" }
func (navPack) Dependencies() []kernel.PackID   { return nil }
func (navPack) Register(r *kernel.Registration) { r.UI = append(r.UI, "/policies") }

// TestPacksEndpoint: the anonymous local navigation lists no pack (its only entry, the local
// datasets preview, left with the data plane:), whatever the install enables; without
// the local mock it is 401.
func TestPacksEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name     string
		state    kernel.PackState
		local    bool
		wantCode int
	}{
		{"off", kernel.PackOff, true, 200},
		{"licensed_not_enabled", kernel.PackLicensed, true, 200},
		{"enabled_local", kernel.PackEnabled, true, 200},
		{"enabled_without_local_mock", kernel.PackEnabled, false, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := (kernel.Registry{Packs: []kernel.Pack{navPack{}}, Entitlements: kernel.Entitlements{"agp.policy": tc.state}}).Resolve()
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			newMux(resolved, tc.local).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/packs", nil))
			if w.Code != tc.wantCode {
				t.Fatalf("status %d, want %d", w.Code, tc.wantCode)
			}
			if tc.wantCode == 200 && w.Body.String() != `{"packs":[]}`+"\n" {
				t.Fatalf("navigation %s", w.Body.String())
			}
		})
	}
}

// TestResolveInstallRefusesUnknownPack: an entitlements file naming a pack this
// composition does not gate on (a data-plane pack, a typo) refuses start naming the pack; every
// composed pack is accepted.
func TestResolveInstallRefusesUnknownPack(t *testing.T) {
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil || len(install) != len(composedPackIDs()) {
		t.Fatalf("composed packs refused: %v (%d of %d kept)", err, len(install), len(composedPackIDs()))
	}
	if len(resolved.Enabled) == 0 {
		t.Fatal("composed packs resolved nothing")
	}
	for _, id := range composedPackIDs() {
		if strings.HasPrefix(string(id), "dep.") || id == "datasets" {
			t.Fatalf("a data-plane pack %s is still composed", id)
		}
	}
	for _, unknown := range []kernel.PackID{"dep.studio", "datasets", "dep.core", "agp.unknown"} {
		in := allInstall()
		in[unknown] = kernel.PackEnabled
		_, _, err := resolveInstall(in, true, envMap(map[string]string{"CONTROL_API_LOCAL_DATASETS": "enabled"}))
		if err == nil || !strings.Contains(err.Error(), `"`+string(unknown)+`"`) || !strings.Contains(err.Error(), "PLATFORM_ENTITLEMENTS_FILE") {
			t.Fatalf("install naming %s: %v", unknown, err)
		}
	}
	dir := t.TempDir()
	file := writeFile(t, dir, "ents.json", `{"agp.core":"enabled","dep.studio":"enabled"}`)
	b, err := newBoot(context.Background(), envMap(map[string]string{"PLATFORM_ENTITLEMENTS_FILE": file}))
	if err == nil {
		b.close()
		t.Fatal("boot accepted an entitlements file naming dep.studio")
	}
	if !strings.Contains(err.Error(), "dep.studio") {
		t.Fatalf("boot refusal does not name the pack: %v", err)
	}
}

func TestControlAPIMetricsAndReadiness(t *testing.T) {
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tele.Shutdown(context.Background()) }()
	ready := false
	d := &deps{cfg: config{local: true, environment: "local", maxInflight: 1}, tele: tele, ents: entitlement.NewPostgres(nil, nil, nil, nil),
		readiness: []telemetry.Dependency{{Name: "postgres", Required: true, Check: func(context.Context) error {
			if !ready {
				return context.DeadlineExceeded
			}
			return nil
		}}}}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want int
	}{{"/healthz", 200}, {"/readyz", 503}, {"/api/v1/packs", 200}, {"/metrics", 200}} {
		w := httptest.NewRecorder()
		comp.handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s status %d want %d", tc.path, w.Code, tc.want)
		}
		if tc.path == "/metrics" {
			for _, family := range []string{"control_api_http_requests_total", `control_api_dependency_ready{dependency="postgres"} 0`, "control_api_requests_total"} {
				if !strings.Contains(w.Body.String(), family) {
					t.Fatalf("metrics missing %s", family)
				}
			}
		}
	}
	// a scraper that accepts gzip (Prometheus does by default) still gets plain text: the
	// handler concatenates two registries' output, so it must not let either gzip its part.
	gz := httptest.NewRequest("GET", "/metrics", nil)
	gz.Header.Set("Accept-Encoding", "gzip")
	gzw := httptest.NewRecorder()
	comp.handler.ServeHTTP(gzw, gz)
	if gzw.Code != 200 || gzw.Header().Get("Content-Encoding") != "" || bytes.HasPrefix(gzw.Body.Bytes(), []byte{0x1f, 0x8b}) {
		t.Fatalf("gzip-accepting scrape = %d, Content-Encoding %q, gzip magic %v", gzw.Code, gzw.Header().Get("Content-Encoding"), bytes.HasPrefix(gzw.Body.Bytes(), []byte{0x1f, 0x8b}))
	}
	for _, family := range []string{"control_api_http_requests_total", "control_api_requests_total"} {
		if !strings.Contains(gzw.Body.String(), family) {
			t.Fatalf("gzip-accepting scrape lacks %s", family)
		}
	}
	ready = true
	w := httptest.NewRecorder()
	comp.handler.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != 200 {
		t.Fatalf("recovered readiness status=%d", w.Code)
	}
}

// ---- test fixtures shared by the unit tests -------------------------------------------------

const (
	tenantA    = "01900000-0000-7000-8000-00000000000a"
	tenantB    = "01900000-0000-7000-8000-00000000000b"
	principalA = "01900000-0000-7000-8000-0000000000a1"
	sessionA   = "session-a"
	csrfA      = "csrf-token-a"
)

// entDriver is a fake database/sql driver that answers exactly two statements: the tenant
// binding (set_config) and the entitlement-state read. Everything else fails, so a module
// that reaches its database answers 503: that is what the chain tests need.
type entDriver struct {
	mu     sync.Mutex
	states map[string]map[string]string // tenant -> pack -> state
}

func (d *entDriver) set(tenant, pack, state string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.states[tenant] == nil {
		d.states[tenant] = map[string]string{}
	}
	d.states[tenant][pack] = state
}

func (d *entDriver) Open(string) (driver.Conn, error) { return &entConn{d: d}, nil }

type entConn struct {
	d      *entDriver
	tenant string
}

func (c *entConn) Prepare(q string) (driver.Stmt, error) { return &entStmt{c: c, q: q}, nil }
func (c *entConn) Close() error                          { return nil }
func (c *entConn) Begin() (driver.Tx, error)             { return entTx{}, nil }
func (c *entConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return entTx{}, nil
}

type entTx struct{}

func (entTx) Commit() error   { return nil }
func (entTx) Rollback() error { return nil }

type entStmt struct {
	c *entConn
	q string
}

func (s *entStmt) Close() error  { return nil }
func (s *entStmt) NumInput() int { return -1 }
func (s *entStmt) Exec(args []driver.Value) (driver.Result, error) {
	if strings.Contains(s.q, "set_config('app.tenant_id'") && len(args) == 1 {
		s.c.tenant, _ = args[0].(string)
		return driver.RowsAffected(0), nil
	}
	return nil, errors.New("fake: unsupported statement")
}
func (s *entStmt) Query(args []driver.Value) (driver.Rows, error) {
	if strings.Contains(s.q, "set_config('app.tenant_id'") && len(args) == 1 {
		s.c.tenant, _ = args[0].(string)
		return &entRows{cols: []string{"set_config"}, vals: [][]driver.Value{{s.c.tenant}}}, nil
	}
	if strings.Contains(s.q, "FROM entitlements WHERE pack_id") && len(args) == 1 {
		pack, _ := args[0].(string)
		s.c.d.mu.Lock()
		state := s.c.d.states[s.c.tenant][pack]
		s.c.d.mu.Unlock()
		if state == "" {
			return &entRows{cols: []string{"state"}}, nil
		}
		return &entRows{cols: []string{"state"}, vals: [][]driver.Value{{state}}}, nil
	}
	return nil, errors.New("fake: unsupported query")
}

type entRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *entRows) Columns() []string { return r.cols }
func (r *entRows) Close() error      { return nil }
func (r *entRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

var (
	fakeEntOnce sync.Once
	fakeEnts    = &entDriver{states: map[string]map[string]string{}}
)

// fakeEntDB returns a *sql.DB over the shared fake driver with fresh per-test states.
func fakeEntDB(t *testing.T) (*sql.DB, *entDriver) {
	t.Helper()
	fakeEntOnce.Do(func() { sql.Register("c1entitlements", fakeEnts) })
	fakeEnts.mu.Lock()
	fakeEnts.states = map[string]map[string]string{}
	fakeEnts.mu.Unlock()
	db, err := sql.Open("c1entitlements", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, fakeEnts
}

// memSessions is an in-memory identity.SessionStore. Opaque keys are kept only once opaque is set (nil: PutOpaque
// is a no-op and GetOpaque unsupported, as before console P0-2).
type memSessions struct {
	mu       sync.Mutex
	sessions map[string]identity.Session
	opaque   map[string]string
	// afterGet runs after every GetSession (console P0-2: a revoke between a reader's GET and its write-back).
	afterGet func(id string)
}

func newMemSessions(sessions ...identity.Session) *memSessions {
	m := &memSessions{sessions: map[string]identity.Session{}}
	for _, s := range sessions {
		m.sessions[s.ID] = s
	}
	return m
}

func (m *memSessions) SavePending(context.Context, string, identity.Pending, time.Duration) error {
	return errors.New("unsupported")
}
func (m *memSessions) ConsumePending(context.Context, string) (identity.Pending, error) {
	return identity.Pending{}, errors.New("unsupported")
}
func (m *memSessions) PutSession(_ context.Context, s identity.Session, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}
func (m *memSessions) GetSession(_ context.Context, id string) (identity.Session, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	hook := m.afterGet
	m.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	if !ok {
		return identity.Session{}, errors.New("not found")
	}
	return s, nil
}

// RefreshSession writes back a session only while it is stored (SET ... XX, console P0-2).
func (m *memSessions) RefreshSession(_ context.Context, s identity.Session, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.ID]; !ok {
		return identity.ErrSessionGone
	}
	m.sessions[s.ID] = s
	return nil
}

// EachSession calls fn with each stored session of one principal in one tenant, by id, stopping at its first error.
func (m *memSessions) EachSession(ctx context.Context, tenantID, principalID string, fn func(identity.Session) error) error {
	sessions, _ := m.ListSessions(ctx, tenantID, principalID)
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	for _, s := range sessions {
		if err := fn(s); err != nil {
			return err
		}
	}
	return nil
}
func (m *memSessions) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}
func (m *memSessions) PutOpaque(context.Context, string, string, time.Duration) error { return nil }
func (m *memSessions) GetOpaque(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.opaque[key]; ok {
		return v, nil
	}
	return "", errors.New("unsupported")
}

// ListSessions lists the stored sessions of one principal in one tenant (console P0-2), in no order.
func (m *memSessions) ListSessions(_ context.Context, tenantID, principalID string) ([]identity.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []identity.Session{}
	for _, s := range m.sessions {
		if s.TenantID == tenantID && s.PrincipalID == principalID {
			out = append(out, s)
		}
	}
	return out, nil
}

func liveSession(id, tenant, principal, csrf string, groups ...string) identity.Session {
	now := time.Now().UTC()
	return identity.Session{ID: id, TenantID: tenant, PrincipalID: principal, CSRF: csrf, Groups: groups,
		CreatedAt: now, AbsoluteExpiry: now.Add(time.Hour), IdleExpiry: now.Add(30 * time.Minute)}
}

var testRoles = rolemap.Document{Groups: map[string]string{"ops": "operator", "admins": "admin", "readers": "reviewer", "audit": "auditor"}}

// fixedRoles resolves every tenant through one document, with rolemap's own resolution (tests only). A test that
// adds groups after composing adds them to doc.Groups.
type fixedRoles struct{ doc rolemap.Document }

func (f fixedRoles) Resolve(_ context.Context, _ string, groups []string) (string, bool, error) {
	role, ok := f.doc.Resolve(groups, "")
	return role, ok, nil
}

// allInstall enables every composed pack at install level.
func allInstall() kernel.Entitlements {
	out := kernel.Entitlements{}
	for _, id := range composedPackIDs() {
		out[id] = kernel.PackEnabled
	}
	return out
}

// testComposition composes the human listener over the fake entitlement DB (every pack
// installed, none enabled per tenant until the test enables it) and a session for tenantA.
func testComposition(t *testing.T, mutate func(*deps)) (*composition, *deps, *entDriver) {
	t.Helper()
	db, ents := fakeEntDB(t)
	d := &deps{
		cfg:      config{environment: "staging", maxInflight: 8},
		roles:    fixedRoles{doc: testRoles},
		db:       db,
		ents:     entitlement.NewPostgres(db, nil, nil, allInstall()),
		install:  allInstall(),
		sessions: newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops")), killChecker: noKills{},
	}
	forgetHybridOnCleanup(t, d)
	if mutate != nil {
		mutate(d)
	}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	return comp, d, ents
}

// sessionRequest builds a request authenticated with the tenantA session (and CSRF on unsafe
// methods unless csrf is "").
func sessionRequest(method, path, body, csrf string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	if csrf != "" {
		r.Header.Set(csrfHeader, csrf)
	}
	return r
}

func do(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// errorBody decodes an ErrorV1 body with the request id removed (it is per request).
func errorBody(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("not ErrorV1 JSON (%d): %s", w.Code, w.Body.String())
	}
	if !uuidV7.MatchString(body["request_id"]) {
		t.Fatalf("request_id not a UUIDv7: %q", body["request_id"])
	}
	delete(body, "request_id")
	return body
}

// metricValue reads one counter or gauge sample (0 when absent) from the composition registry.
func metricValue(t *testing.T, m *compositionMetrics, name, label, value string) float64 {
	t.Helper()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, metric := range f.GetMetric() {
			match := label == ""
			for _, l := range metric.GetLabel() {
				if l.GetName() == label && l.GetValue() == value {
					match = true
				}
			}
			if !match {
				continue
			}
			if c := metric.GetCounter(); c != nil {
				return c.GetValue()
			}
			return metric.GetGauge().GetValue()
		}
	}
	return 0
}

// metricPresent reports whether a sample exists.
func metricPresent(t *testing.T, m *compositionMetrics, name string) bool {
	t.Helper()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == name && len(f.GetMetric()) > 0 {
			return true
		}
	}
	return false
}

// TestServerTimeoutsAreSet guards gosec G114: the public control-api listener must bound
// header, body, response and keep-alive time so a slow client cannot pin connections.
func TestServerTimeoutsAreSet(t *testing.T) {
	handler := http.NewServeMux()
	server := newServer("127.0.0.1:0", handler)
	if server.Addr != "127.0.0.1:0" || server.Handler != handler {
		t.Fatalf("server not bound to address/handler: %+v", server)
	}
	for _, tc := range []struct {
		name      string
		got, want time.Duration
	}{
		{"ReadHeaderTimeout", server.ReadHeaderTimeout, serverReadHeaderTimeout},
		{"ReadTimeout", server.ReadTimeout, serverReadTimeout},
		{"WriteTimeout", server.WriteTimeout, serverWriteTimeout},
		{"IdleTimeout", server.IdleTimeout, serverIdleTimeout},
	} {
		if tc.want <= 0 || tc.got != tc.want {
			t.Errorf("%s = %v, want named constant %v (> 0)", tc.name, tc.got, tc.want)
		}
	}
	if serverReadHeaderTimeout > serverReadTimeout {
		t.Errorf("ReadHeaderTimeout %v exceeds ReadTimeout %v", serverReadHeaderTimeout, serverReadTimeout)
	}
}

// TestSecurityHeadersOnEveryResponse guards: every control-api response (JSON routes,
// probes, metrics and the mux's 404) is served with nosniff and a CSP that refuses framing. On
// integ/batch-3 the header wrapper sits on C1's composed human root (compose) and on the
// data-plane mux, so mounted routes behind the auth chain and the data-plane 404 carry it too.
func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tele.Shutdown(context.Background()) }()
	d := &deps{cfg: config{local: true, environment: defaultEnvironment, maxInflight: defaultMaxInflight}, resolved: kernel.Resolution{},
		ents: entitlement.NewPostgres(nil, nil, nil, nil), tele: tele}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, h http.Handler, path string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if got := w.Header().Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "nosniff" {
			t.Errorf("%s %s X-Content-Type-Options = %q, want exactly nosniff", name, path, got)
		}
		if got := w.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != controlAPIContentSecurityPolicy {
			t.Errorf("%s %s Content-Security-Policy = %q, want %q", name, path, got, controlAPIContentSecurityPolicy)
		}
		if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s %s X-Frame-Options = %q, want DENY", name, path, got)
		}
	}
	for _, path := range []string{"/api/v1/packs", "/healthz", "/readyz", "/metrics", "/status", "/no-such-route",
		"/v1/datasets", "/v1/queues/01900000-0000-7000-8000-0000000000f1/review-rubric"} {
		check("human", comp.handler, path)
	}
	check("newMux", newMux(kernel.Resolution{}, true), "/v1/datasets")
	check("dataplane", dataplaneMux(dataplaneGuard{}, nil), "/v1/hybrid/anything")
	if !strings.Contains(controlAPIContentSecurityPolicy, "frame-ancestors 'none'") || !strings.HasPrefix(controlAPIContentSecurityPolicy, "default-src 'none'") ||
		strings.Contains(controlAPIContentSecurityPolicy, "unsafe") || strings.Contains(controlAPIContentSecurityPolicy, "*") {
		t.Fatalf("control-api CSP is not strict: %q", controlAPIContentSecurityPolicy)
	}
}
