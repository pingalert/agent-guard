package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// Placeholders of the leak test (low-entropy words).
const (
	leakIssuerPath = "/placeholder-issuer-path"
	leakClientID   = "placeholder-client-id"
	leakGroup      = "placeholder-bootstrap-group"
	leakIdPText    = "placeholder-idp-error-text"
)

// healthSessions is memSessions with working opaque keys (the health facts) and a read counter.
type healthSessions struct {
	*memSessions
	omu    sync.Mutex
	opaque map[string]string
	gets   int
}

func newHealthSessions(facts map[string]string) *healthSessions {
	s := &healthSessions{memSessions: newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops")), opaque: map[string]string{}}
	for k, v := range facts {
		s.opaque[k] = v
	}
	return s
}

func (s *healthSessions) PutOpaque(_ context.Context, key, value string, _ time.Duration) error {
	s.omu.Lock()
	defer s.omu.Unlock()
	s.opaque[key] = value
	return nil
}

func (s *healthSessions) GetOpaque(_ context.Context, key string) (string, error) {
	s.omu.Lock()
	defer s.omu.Unlock()
	s.gets++
	// A fact never written reads as "" (not recorded), as the identity store's own "not found" does.
	return s.opaque[key], nil
}

// discoveryIdP serves a discovery document at <base><path>/.well-known/openid-configuration; mutate edits it, status
// is its HTTP status. hits counts the fetches.
func discoveryIdP(t *testing.T, path string, status int, mutate func(doc map[string]string, base string)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path+"/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		issuer := srv.URL + path
		doc := map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks"}
		if mutate != nil {
			mutate(doc, srv.URL)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// healthComposition composes the unit deps with an OIDC issuer, the given facts and, when tracked, a setup state
// that reports every tenant's setup open.
func healthComposition(t *testing.T, issuer string, facts map[string]string, tracked bool) (*composition, *deps, *healthSessions) {
	t.Helper()
	store := newHealthSessions(facts)
	comp, d, _ := testComposition(t, func(d *deps) {
		d.cfg.oidcIssuer, d.cfg.oidcClientID, d.cfg.oidcSecretFile = issuer, leakClientID, "/placeholder/oidc-client-secret"
		d.cfg.bootstrapAdminGroup = leakGroup
		d.sessions = store
		if tracked {
			d.setupOpen = func(context.Context, string) (bool, error) { return true, nil }
		}
	})
	return comp, d, store
}

func getSetupStatus(t *testing.T, comp *composition, mutate func(*http.Request)) (identity.SetupStatus, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/auth/setup-status", nil)
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	comp.handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("setup status %d, Cache-Control %q, Content-Type %q: %s", w.Code, w.Header().Get("Cache-Control"), w.Header().Get("Content-Type"), w.Body.String())
	}
	var status identity.SetupStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("setup status body %s: %v", w.Body.String(), err)
	}
	return status, w.Body.String()
}

func wantCheck(t *testing.T, s identity.SetupStatus, check, status string) {
	t.Helper()
	for _, c := range s.Checks {
		if c.Check == check {
			if c.Status != status {
				t.Fatalf("%s = %s, want %s (%+v)", check, c.Status, status, s)
			}
			return
		}
	}
	t.Fatalf("%s missing from %+v", check, s)
}

func nowFact(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339Nano) }

// TestSetupStatusOKWhenAllChecksPass: a reachable, well-formed issuer and recorded facts answer state ok with the four
// checks ok, to a request with no session, through the composed public route.
func TestSetupStatusOKWhenAllChecksPass(t *testing.T) {
	idp, _ := discoveryIdP(t, "/local", http.StatusOK, nil)
	comp, _, _ := healthComposition(t, idp.URL+"/local", map[string]string{
		identity.HealthLastLoginKey: nowFact(0), identity.HealthLastGroupsKey: nowFact(-time.Hour),
		identity.HealthLastLoginBootstrapKey: nowFact(-time.Hour), identity.HealthLastLoginNotBootstrapKey: nowFact(0),
		identity.HealthLastSCIMKey: nowFact(0)}, true)
	status, _ := getSetupStatus(t, comp, nil)
	if status.State != identity.StateOK || len(status.Checks) != 4 {
		t.Fatalf("status %+v", status)
	}
	for _, check := range []string{identity.CheckIssuerDiscovery, identity.CheckGroupsClaim, identity.CheckBootstrapGroup, identity.CheckSCIMSync} {
		wantCheck(t, status, check, identity.StatusOK)
	}
}

// TestSetupStatusIssuerUnreachable: an issuer that refuses connections fails issuer_discovery and the state, and
// control_api_identity_check_failing reports it.
func TestSetupStatusIssuerUnreachable(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	comp, _, _ := healthComposition(t, closed.URL+"/local", nil, true)
	status, _ := getSetupStatus(t, comp, nil)
	wantCheck(t, status, identity.CheckIssuerDiscovery, identity.StatusFailing)
	if status.State != identity.StateIncomplete {
		t.Fatalf("state %s with the issuer unreachable", status.State)
	}
	w := httptest.NewRecorder()
	comp.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), `control_api_identity_check_failing{check="issuer_discovery"} 1`) {
		t.Fatal("identity check gauge does not report the failing issuer")
	}
}

// TestSetupStatusMalformedDiscovery: a document without issuer or jwks_uri, or naming another issuer, fails
// issuer_discovery.
func TestSetupStatusMalformedDiscovery(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string, string){
		"no issuer":       func(doc map[string]string, _ string) { delete(doc, "issuer") },
		"no jwks_uri":     func(doc map[string]string, _ string) { delete(doc, "jwks_uri") },
		"issuer mismatch": func(doc map[string]string, base string) { doc["issuer"] = base + "/other" },
	} {
		t.Run(name, func(t *testing.T) {
			idp, _ := discoveryIdP(t, "/local", http.StatusOK, mutate)
			comp, _, _ := healthComposition(t, idp.URL+"/local", nil, true)
			status, _ := getSetupStatus(t, comp, nil)
			wantCheck(t, status, identity.CheckIssuerDiscovery, identity.StatusFailing)
		})
	}
}

// TestSetupStatusNoGroupsClaim: sign-ins recorded and none with a groups claim fail groups_claim and the state.
func TestSetupStatusNoGroupsClaim(t *testing.T) {
	idp, _ := discoveryIdP(t, "/local", http.StatusOK, nil)
	comp, _, _ := healthComposition(t, idp.URL+"/local", map[string]string{
		identity.HealthLastLoginKey: nowFact(0), identity.HealthLastSCIMKey: nowFact(0)}, true)
	status, _ := getSetupStatus(t, comp, nil)
	wantCheck(t, status, identity.CheckGroupsClaim, identity.StatusFailing)
	if status.State != identity.StateIncomplete {
		t.Fatalf("state %s without a groups claim", status.State)
	}
}

// TestSetupStatusNotInBootstrapGroup: the composed hooks resolve the configured bootstrap group (and are absent
// without setup state); a sign-in while setup is open by someone outside it, with no bootstrap admin's recorded,
// fails bootstrap_group; without setup state the check is unknown.
func TestSetupStatusNotInBootstrapGroup(t *testing.T) {
	idp, _ := discoveryIdP(t, "/local", http.StatusOK, nil)
	facts := map[string]string{identity.HealthLastLoginKey: nowFact(0), identity.HealthLastGroupsKey: nowFact(0)}
	facts[identity.HealthLastLoginNotBootstrapKey] = facts[identity.HealthLastLoginKey]
	comp, d, _ := healthComposition(t, idp.URL+"/local", facts, true)
	hooks := d.identityDeps().Health
	if hooks == nil || hooks.SetupOpen == nil || !hooks.BootstrapAdmin([]string{"ops", leakGroup}) || hooks.BootstrapAdmin([]string{"ops"}) {
		t.Fatal("login health hooks not composed with the bootstrap group")
	}
	status, _ := getSetupStatus(t, comp, nil)
	wantCheck(t, status, identity.CheckBootstrapGroup, identity.StatusFailing)
	if status.State != identity.StateIncomplete {
		t.Fatalf("state %s with a non-bootstrap sign-in during setup", status.State)
	}
	comp, d, _ = healthComposition(t, idp.URL+"/local", facts, false)
	if d.identityDeps().Health != nil {
		t.Fatal("login health hooks composed without setup state")
	}
	status, _ = getSetupStatus(t, comp, nil)
	wantCheck(t, status, identity.CheckBootstrapGroup, identity.StatusUnknown)
}

// guardedBuffer collects log output across goroutines.
type guardedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *guardedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *guardedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestSetupStatusNeverLeaksConfig: whatever the checks say, the public body and the log carry no
// issuer URL, client id, bootstrap group, tenant, session group or IdP error text, and request input changes nothing.
func TestSetupStatusNeverLeaksConfig(t *testing.T) {
	logs := &guardedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	failing, _ := discoveryIdP(t, leakIssuerPath, http.StatusInternalServerError, func(doc map[string]string, _ string) {
		doc["error"] = leakIdPText
	})
	mismatch, _ := discoveryIdP(t, leakIssuerPath, http.StatusOK, func(doc map[string]string, _ string) {
		doc["issuer"] = "https://" + leakIdPText + ".example"
	})
	good, _ := discoveryIdP(t, leakIssuerPath, http.StatusOK, nil)
	facts := map[string]string{identity.HealthLastLoginKey: nowFact(0), identity.HealthLastSCIMKey: nowFact(0)}
	facts[identity.HealthLastLoginNotBootstrapKey] = facts[identity.HealthLastLoginKey]
	for _, idp := range []*httptest.Server{failing, mismatch, good} {
		comp, _, _ := healthComposition(t, idp.URL+leakIssuerPath, facts, true)
		_, plain := getSetupStatus(t, comp, nil)
		_, probed := getSetupStatus(t, comp, func(r *http.Request) {
			r.URL.RawQuery = "issuer=" + leakIssuerPath + "&debug=1"
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
			r.Header.Set("X-Tenant-ID", tenantA)
		})
		if probed != plain {
			t.Fatalf("request input changed the answer:\n%s\n%s", plain, probed)
		}
		for _, secret := range []string{idp.URL, strings.TrimPrefix(idp.URL, "http://"), leakIssuerPath, leakClientID, leakGroup,
			leakIdPText, tenantA, principalA, sessionA, "ops"} {
			if strings.Contains(plain, secret) {
				t.Fatalf("setup status leaks %q: %s", secret, plain)
			}
		}
	}
	for _, secret := range []string{leakIssuerPath, leakClientID, leakGroup, leakIdPText} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("identity health log leaks %q: %s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "identity.issuer_discovery_failing") {
		t.Fatalf("no log line for a failing issuer: %s", logs.String())
	}
}

// TestSetupStatusPublicAndBounded: the route needs no session, POST is not served, and 30 concurrent callers cost one
// discovery fetch and one read of each of the five facts.
func TestSetupStatusPublicAndBounded(t *testing.T) {
	idp, hits := discoveryIdP(t, "/local", http.StatusOK, nil)
	comp, _, store := healthComposition(t, idp.URL+"/local", map[string]string{identity.HealthLastGroupsKey: nowFact(0),
		identity.HealthLastLoginKey: nowFact(0), identity.HealthLastSCIMKey: nowFact(0), identity.HealthLastLoginBootstrapKey: nowFact(-time.Hour)}, true)
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			comp.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/setup-status", nil))
			if w.Code != http.StatusOK {
				t.Errorf("concurrent setup status %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if n := hits.Load(); n != 1 {
		t.Fatalf("discovery fetched %d times for 30 callers", n)
	}
	store.omu.Lock()
	gets := store.gets
	store.omu.Unlock()
	if gets != 5 {
		t.Fatalf("facts read %d times for 30 callers", gets)
	}
	w := httptest.NewRecorder()
	comp.handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/auth/setup-status", nil))
	if w.Code/100 == 2 || strings.Contains(w.Body.String(), "checks") {
		t.Fatalf("POST /auth/setup-status answered %d: %s", w.Code, w.Body.String())
	}
}

// TestSCIMHealthComposed: the SCIM handler's Synced hook writes the last SCIM request into the session store.
func TestSCIMHealthComposed(t *testing.T) {
	store := newHealthSessions(nil)
	_, d, _ := testComposition(t, func(d *deps) {
		scimOn(t.TempDir(), scim.NewMemoryStore(), &scimFakeRevoker{})(d)
		d.sessions = store
	})
	sd, err := d.scimHandlerDeps()
	if err != nil || sd.Synced == nil {
		t.Fatalf("SCIM health hook not composed: %v", err)
	}
	sd.Synced(context.Background())
	if v, err := store.GetOpaque(context.Background(), identity.HealthLastSCIMKey); err != nil || v == "" {
		t.Fatalf("last SCIM request not recorded: %q %v", v, err)
	}
}

// TestReadinessReportsIdentityButStaysReady (P0-7): the boot path adds a non-required identity dependency whose check
// fails with the issuer unreachable, while /readyz stays 200. It boots as ci: outside local and ci an issuer needs
// CONTROL_API_INSTALL_TENANT_ID, and that needs a database.
func TestReadinessReportsIdentityButStaysReady(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	dir := t.TempDir()
	b, err := newBoot(context.Background(), envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "ci",
		"CONTROL_API_OIDC_ISSUER": closed.URL + "/local", "CONTROL_API_OIDC_CLIENT_ID": leakClientID,
		"CONTROL_API_OIDC_CLIENT_SECRET_FILE": writeFile(t, dir, "oidc-client-secret", "placeholder-client-secret")}))
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	found := false
	for _, dep := range b.deps.readiness {
		if dep.Name != "identity" {
			continue
		}
		found = true
		if dep.Required {
			t.Fatal("identity readiness is required")
		}
		if dep.Check == nil || dep.Check(context.Background()) == nil {
			t.Fatal("identity readiness check passes with the issuer unreachable")
		}
	}
	if !found {
		t.Fatal("identity readiness dependency not wired")
	}
	w := httptest.NewRecorder()
	b.comp.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/readyz = %d with only the identity dependency failing", w.Code)
	}
}
