package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/setup"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

const (
	setupGroup    = "placeholder-bootstrap-group"
	sessionBoot   = "session-boot"
	csrfBoot      = "csrf-token-boot"
	sessionPlain  = "session-plain-admin"
	csrfPlain     = "csrf-token-plain-admin"
	sessionOps    = "session-ops"
	csrfOps       = "csrf-token-ops"
	principalBoot = "01900000-0000-7000-8000-0000000000b1"
	principalAdm  = "01900000-0000-7000-8000-0000000000b2"
	principalOps  = "01900000-0000-7000-8000-0000000000b3"
	setupRetry    = "placeholder-setup-retry"
)

// setupComposition composes the unit deps with the stored role mapping (a Cache over rolemap.MemoryStore seeded
// with testRoles for tenantA), a MemoryStore setup state writing through that cache, the bootstrap group group and
// three sessions of tenantA: a bootstrap admin (also in "ops"), an admin outside the group and an operator.
func setupComposition(t *testing.T, group string, mutate func(*deps)) (*composition, *deps, *setup.MemoryStore) {
	t.Helper()
	mem := rolemap.NewMemoryStore(group)
	if _, err := mem.SeedIfEmpty(context.Background(), tenantA, testRoles); err != nil {
		t.Fatal(err)
	}
	var store *setup.MemoryStore
	comp, d, _ := testComposition(t, func(d *deps) {
		d.cfg.bootstrapAdminGroup = group
		d.roles = nil
		d.roleMaps = rolemap.NewCache(mem, group, rolemap.CacheTTL, nil)
		store = setup.NewMemoryStore(d.roleMaps)
		d.setups = store
		d.sessions = newMemSessions(liveSession(sessionBoot, tenantA, principalBoot, csrfBoot, "ops", setupGroup),
			liveSession(sessionPlain, tenantA, principalAdm, csrfPlain, "admins"), liveSession(sessionOps, tenantA, principalOps, csrfOps, "ops"))
		if mutate != nil {
			mutate(d)
		}
	})
	return comp, d, store
}

func setupRequest(method, path, body, session, csrf string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	if csrf != "" {
		r.Header.Set(csrfHeader, csrf)
	}
	if method != http.MethodGet {
		r.Header.Set("Idempotency-Key", setupRetry)
	}
	return r
}

func setupView(t *testing.T, w *httptest.ResponseRecorder) setup.View {
	t.Helper()
	var v setup.View
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("setup answer %d: %s", w.Code, w.Body.String())
	}
	return v
}

func sessionBody(t *testing.T, comp *composition, session string) map[string]any {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	w := do(comp.handler, r)
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("/auth/session %d: %s", w.Code, w.Body.String())
	}
	return body
}

// TestSetupRoutesComposed: the setup routes are mounted on the human chain: a bootstrap admin session reads and
// writes (CSRF and Idempotency-Key required); an admin outside the bootstrap group reads but cannot write; an
// operator cannot read; no session is 401.
func TestSetupRoutesComposed(t *testing.T) {
	comp, _, _ := setupComposition(t, setupGroup, nil)
	if v := setupView(t, do(comp.handler, setupRequest(http.MethodGet, "/v1/setup", "", sessionBoot, ""))); !v.Open || !v.BootstrapGroupConfigured || v.SCIMEnabled {
		t.Fatalf("bootstrap admin view (SCIM off in the unit config) %+v", v)
	}
	step := `{"status":"done"}`
	if w := do(comp.handler, setupRequest(http.MethodPost, "/v1/setup/steps/identity", step, sessionBoot, "")); w.Code != http.StatusForbidden {
		t.Fatalf("write without CSRF = %d", w.Code)
	}
	noKey := setupRequest(http.MethodPost, "/v1/setup/steps/identity", step, sessionBoot, csrfBoot)
	noKey.Header.Del("Idempotency-Key")
	if w := do(comp.handler, noKey); w.Code != http.StatusBadRequest {
		t.Fatalf("write without Idempotency-Key = %d", w.Code)
	}
	if v := setupView(t, do(comp.handler, setupRequest(http.MethodPost, "/v1/setup/steps/identity", step, sessionBoot, csrfBoot))); v.Steps[setup.StepIdentity].Status != setup.StatusDone {
		t.Fatalf("identity step %+v", v.Steps)
	}
	setupView(t, do(comp.handler, setupRequest(http.MethodGet, "/v1/setup", "", sessionPlain, "")))
	if w := do(comp.handler, setupRequest(http.MethodPost, "/v1/setup/steps/optional", step, sessionPlain, csrfPlain)); w.Code != http.StatusForbidden {
		t.Fatalf("admin outside the bootstrap group wrote: %d %s", w.Code, w.Body.String())
	}
	if w := do(comp.handler, setupRequest(http.MethodGet, "/v1/setup", "", sessionOps, "")); w.Code != http.StatusForbidden {
		t.Fatalf("operator read setup: %d", w.Code)
	}
	if w := do(comp.handler, httptest.NewRequest(http.MethodGet, "/v1/setup", nil)); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous read setup: %d", w.Code)
	}
}

// TestSetupSaveChangesSessionRole: the setup save writes through the session resolver's own cache, so the next
// request on this replica resolves the new mapping.
func TestSetupSaveChangesSessionRole(t *testing.T) {
	comp, _, _ := setupComposition(t, setupGroup, nil)
	if role := sessionBody(t, comp, sessionOps)["role"]; role != "operator" {
		t.Fatalf("ops role before the save %v", role)
	}
	body := `{"document":{"groups":{"admins":"admin","approvers":"change-approver","ops":"auditor"}},"base_revision":1}`
	w := do(comp.handler, setupRequest(http.MethodPut, "/v1/setup/role-mapping", body, sessionBoot, csrfBoot))
	var saved setup.Saved
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.Revision != 2 {
		t.Fatalf("setup save %d: %s", w.Code, w.Body.String())
	}
	if role := sessionBody(t, comp, sessionOps)["role"]; role != "auditor" {
		t.Fatalf("ops role after the save %v, want auditor", role)
	}
}

// TestSessionReportsBootstrapAdmin: GET /auth/session reports bootstrap_admin for a session holding the bootstrap
// group, false for any other session and for every session when no group is configured.
func TestSessionReportsBootstrapAdmin(t *testing.T) {
	comp, _, _ := setupComposition(t, setupGroup, nil)
	if body := sessionBody(t, comp, sessionBoot); body["bootstrap_admin"] != true || body["role"] != "admin" {
		t.Fatalf("bootstrap admin session %v", body)
	}
	if body := sessionBody(t, comp, sessionPlain); body["bootstrap_admin"] != false || body["role"] != "admin" {
		t.Fatalf("admin session %v", body)
	}
	comp, _, _ = setupComposition(t, "", nil)
	if body := sessionBody(t, comp, sessionBoot); body["bootstrap_admin"] != false {
		t.Fatalf("bootstrap_admin without a configured group %v", body)
	}
}

// TestSetupOpenComposedForHealth: composeSetupOpen gives identity health the tenant's setup state,
// which turns false when setup finishes; without a bootstrap group the bootstrap fact is not tracked and
// bootstrap_group reports unknown, never failing, whatever sign-ins were recorded.
func TestSetupOpenComposedForHealth(t *testing.T) {
	comp, d, store := setupComposition(t, setupGroup, func(d *deps) { d.composeSetupOpen() })
	hooks := d.identityDeps().Health
	if d.setupOpen == nil || hooks == nil || !hooks.BootstrapAdmin([]string{setupGroup}) {
		t.Fatal("setup state not composed into identity health")
	}
	if open, err := hooks.SetupOpen(context.Background(), tenantA); err != nil || !open {
		t.Fatalf("setup open = %v, %v", open, err)
	}
	store.SCIMUsers[tenantA] = true
	for _, s := range [][2]string{{"identity", "done"}, {"scim", "done"}, {"licence", "skipped"}, {"optional", "skipped"}} {
		setupView(t, do(comp.handler, setupRequest(http.MethodPost, "/v1/setup/steps/"+s[0], `{"status":"`+s[1]+`"}`, sessionBoot, csrfBoot)))
	}
	body := `{"document":{"groups":{"admins":"admin","approvers":"change-approver"}},"base_revision":1}`
	if w := do(comp.handler, setupRequest(http.MethodPut, "/v1/setup/role-mapping", body, sessionBoot, csrfBoot)); w.Code != http.StatusOK {
		t.Fatalf("save %d %s", w.Code, w.Body.String())
	}
	setupView(t, do(comp.handler, setupRequest(http.MethodPost, "/v1/setup/finish", "", sessionBoot, csrfBoot)))
	if open, err := hooks.SetupOpen(context.Background(), tenantA); err != nil || open {
		t.Fatalf("setup open after finish = %v, %v", open, err)
	}

	facts := map[string]string{identity.HealthLastLoginKey: nowFact(0), identity.HealthLastGroupsKey: nowFact(0)}
	facts[identity.HealthLastLoginNotBootstrapKey] = facts[identity.HealthLastLoginKey]
	for _, c := range []struct {
		group, want string
	}{{setupGroup, identity.StatusFailing}, {"", identity.StatusUnknown}} {
		comp, d, _ := setupComposition(t, c.group, func(d *deps) {
			d.sessions = newHealthSessions(facts)
			d.composeSetupOpen()
		})
		if d.setupOpen == nil || (d.identityDeps().Health == nil) != (c.group == "") {
			t.Fatalf("group %q: setup open hook %v, health hooks %v", c.group, d.setupOpen != nil, d.identityDeps().Health != nil)
		}
		status, _ := getSetupStatus(t, comp, nil)
		wantCheck(t, status, identity.CheckBootstrapGroup, c.want)
	}
}

// TestBootComposesSetupOpen: with a database configured, newBoot composes the setup-open hook before identity
// health is built; without one there is no setup state and no hook.
func TestBootComposesSetupOpen(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_BOOTSTRAP_ADMIN_GROUP": setupGroup,
		"CONTROL_API_DATABASE_URL_FILE": writeFile(t, dir, "dsn", "postgres://tenancy_app:unused@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")}
	b, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	if b.deps.setupOpen == nil || b.deps.identityDeps().Health == nil {
		t.Fatal("newBoot did not compose the setup-open hook")
	}
	delete(env, "CONTROL_API_DATABASE_URL_FILE")
	b2, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	defer b2.close()
	if b2.deps.setupOpen != nil {
		t.Fatal("setup-open hook composed without a database")
	}
}

// healthFactsValkey is a RESP listener for the boot's session store: GET of a key ending in a fact of facts answers
// that fact recorded a minute ago, any other GET answers not found, and every other command +OK (PING +PONG).
func healthFactsValkey(t *testing.T, facts ...string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	at := nowFact(-time.Minute)
	reply := func(args []string) string {
		switch strings.ToUpper(args[0]) {
		case "PING":
			return "+PONG\r\n"
		case "GET":
			for _, f := range facts {
				if len(args) == 2 && strings.HasSuffix(args[1], f) {
					return "$" + strconv.Itoa(len(at)) + "\r\n" + at + "\r\n"
				}
			}
			return "$-1\r\n"
		}
		return "+OK\r\n"
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil || !strings.HasPrefix(line, "*") {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
					args := make([]string, 0, n)
					for range n {
						head, err := r.ReadString('\n')
						if err != nil || len(head) < 2 {
							return
						}
						size, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
						buf := make([]byte, size+2)
						if _, err := io.ReadFull(r, buf); err != nil {
							return
						}
						args = append(args, string(buf[:size]))
					}
					if len(args) == 0 {
						return
					}
					if _, err := io.WriteString(conn, reply(args)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// TestBootTracksBootstrapGroupWithSetupState: identity health decides once, when the identity readiness line first
// builds it, whether the bootstrap fact is tracked. newBoot composes setup state before that line, so with a
// bootstrap admin's sign-in recorded, the served bootstrap_group check leaves unknown. Without a database there is no
// setup state, and the same recorded fact stays unknown.
func TestBootTracksBootstrapGroupWithSetupState(t *testing.T) {
	addr := healthFactsValkey(t, identity.HealthLastLoginBootstrapKey)
	dir := t.TempDir()
	dsn := writeFile(t, dir, "dsn", "postgres://tenancy_app:unused@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	pass := writeFile(t, dir, "valkey-password", "pw-"+strings.Repeat("z", 8))
	for _, c := range []struct {
		name, dsn, want string
	}{{"setup state composed", dsn, identity.StatusOK}, {"no database", "", identity.StatusUnknown}} {
		env := map[string]string{"CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_BOOTSTRAP_ADMIN_GROUP": setupGroup,
			"CONTROL_API_VALKEY_ADDR": addr, "CONTROL_API_VALKEY_PASSWORD_FILE": pass}
		if c.dsn != "" {
			env["CONTROL_API_DATABASE_URL_FILE"] = c.dsn
		}
		b, err := newBoot(context.Background(), envMap(env))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		status, _ := getSetupStatus(t, b.comp, nil)
		b.close()
		t.Run(c.name, func(t *testing.T) { wantCheck(t, status, identity.CheckBootstrapGroup, c.want) })
	}
}

// TestSetupLocalMockIsNeverBootstrap: the local mock identity with role admin reads setup but never
// writes it: only a session's groups make a bootstrap admin.
func TestSetupLocalMockIsNeverBootstrap(t *testing.T) {
	comp, _, _ := setupComposition(t, setupGroup, func(d *deps) { d.cfg.local = true })
	mock := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(""))
		r.Header.Set(localTenantHeader, tenantA)
		r.Header.Set(localPrincipalHeader, principalAdm)
		r.Header.Set(localRoleHeader, "admin")
		if method != http.MethodGet {
			r.Header.Set("Idempotency-Key", setupRetry)
		}
		return r
	}
	setupView(t, do(comp.handler, mock(http.MethodGet, "/v1/setup")))
	w := do(comp.handler, mock(http.MethodPost, "/v1/setup/finish"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_PERMISSION_DENIED") {
		t.Fatalf("local mock admin finished setup: %d %s", w.Code, w.Body.String())
	}
}
