package main

// unit tests: SCIM boot configuration, the token directory, the mount (composed
// but disabled, own-auth bearer), metrics, the login gate and its 60-second cache, and the
// OpenAPI route parity.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"

	"gopkg.in/yaml.v3"
)

// scimEnv is a complete, valid enabled configuration (files in dir); over replaces keys and an
// empty value deletes one.
func scimEnv(t *testing.T, dir string, over map[string]string) map[string]string {
	t.Helper()
	tokens := filepath.Join(dir, "scim-tokens")
	if err := os.MkdirAll(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_SCIM":                 "enabled",
		"CONTROL_API_DATABASE_URL_FILE":    writeFile(t, dir, "database-url", "postgres://u@127.0.0.1:1/db?sslmode=disable"),
		"CONTROL_API_VALKEY_ADDR":          "127.0.0.1:1",
		"CONTROL_API_VALKEY_PASSWORD_FILE": writeFile(t, dir, "valkey-password", "valkey-pass\n"),
		"CONTROL_API_SCIM_TOKENS_DIR":      tokens,
	}
	for k, v := range over {
		if v == "" {
			delete(env, k)
			continue
		}
		env[k] = v
	}
	return env
}

// TestSCIMBootRefused (F1): every refused SCIM configuration stops boot with an error naming
// the variable at fault.
func TestSCIMBootRefused(t *testing.T) {
	dir := t.TempDir()
	notDir := writeFile(t, dir, "not-a-dir", "x")
	empty := writeFile(t, dir, "empty-password", "  \n")
	cases := map[string]struct {
		env  map[string]string
		name string
	}{
		"mode not enabled":          {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM": "true"}), "CONTROL_API_SCIM"},
		"mode upper case":           {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM": "Enabled"}), "CONTROL_API_SCIM"},
		"mode disabled":             {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM": "disabled"}), "CONTROL_API_SCIM"},
		"no database":               {scimEnv(t, dir, map[string]string{"CONTROL_API_DATABASE_URL_FILE": ""}), "CONTROL_API_DATABASE_URL_FILE"},
		"no valkey address":         {scimEnv(t, dir, map[string]string{"CONTROL_API_VALKEY_ADDR": ""}), "CONTROL_API_VALKEY_ADDR"},
		"no valkey password":        {scimEnv(t, dir, map[string]string{"CONTROL_API_VALKEY_PASSWORD_FILE": ""}), "CONTROL_API_VALKEY_PASSWORD_FILE"},
		"empty valkey password":     {scimEnv(t, dir, map[string]string{"CONTROL_API_VALKEY_PASSWORD_FILE": empty}), "CONTROL_API_VALKEY_PASSWORD_FILE"},
		"relative tokens dir":       {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": "scim-tokens"}), "CONTROL_API_SCIM_TOKENS_DIR"},
		"relative existing dir":     {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": "."}), "CONTROL_API_SCIM_TOKENS_DIR"},
		"missing tokens dir":        {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": filepath.Join(dir, "absent")}), "CONTROL_API_SCIM_TOKENS_DIR"},
		"tokens dir is a file":      {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": notDir}), "CONTROL_API_SCIM_TOKENS_DIR"},
		"issuer upper case":         {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": "Agent-Guard"}), "CONTROL_API_SCIM_ISSUER_NAME"},
		"issuer leading dot":        {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": ".ent"}), "CONTROL_API_SCIM_ISSUER_NAME"},
		"issuer too long":           {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": strings.Repeat("a", 64)}), "CONTROL_API_SCIM_ISSUER_NAME"},
		"issuer with space":         {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": "agent guard"}), "CONTROL_API_SCIM_ISSUER_NAME"},
		"tokens dir while unset":    {map[string]string{"CONTROL_API_SCIM_TOKENS_DIR": dir}, "CONTROL_API_SCIM_TOKENS_DIR"},
		"issuer while unset":        {map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": "agent-guard"}, "CONTROL_API_SCIM_ISSUER_NAME"},
		"tokens dir while disabled": {map[string]string{"CONTROL_API_SCIM": "", "CONTROL_API_SCIM_TOKENS_DIR": filepath.Join(dir, "scim-tokens")}, "CONTROL_API_SCIM_TOKENS_DIR"},
		// the SCIM base URL of a created token's answer.
		"scim base url http":           {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_BASE_URL": "http://scim.example.invalid/scim/v2"}), "CONTROL_API_SCIM_BASE_URL"},
		"scim base url trailing slash": {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_BASE_URL": "https://scim.example.invalid/scim/v2/"}), "CONTROL_API_SCIM_BASE_URL"},
		"scim base url query":          {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_BASE_URL": "https://scim.example.invalid/scim/v2?x=1"}), "CONTROL_API_SCIM_BASE_URL"},
		"scim base url no host":        {scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_BASE_URL": "https:///scim/v2"}), "CONTROL_API_SCIM_BASE_URL"},
		"scim base url while unset":    {map[string]string{"CONTROL_API_SCIM_BASE_URL": "https://scim.example.invalid/scim/v2"}, "CONTROL_API_SCIM_BASE_URL"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := newBoot(context.Background(), envMap(tc.env))
			if err == nil {
				b.close()
				t.Fatalf("%s accepted", name)
			}
			if !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("%s: error %q does not name %s", name, err, tc.name)
			}
		})
	}
}

// TestSCIMConfigAccepted: a complete enabled configuration boots with the default issuer or a
// valid one, and an unset CONTROL_API_SCIM leaves SCIM off.
func TestSCIMConfigAccepted(t *testing.T) {
	dir := t.TempDir()
	c, err := loadConfig(envMap(scimEnv(t, dir, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.scimEnabled || c.scimIssuerName != "agent-guard" || c.scimTokensDir != filepath.Join(dir, "scim-tokens") || c.scimBaseURL != "" {
		t.Fatalf("config = enabled:%v issuer:%q dir:%q base:%q", c.scimEnabled, c.scimIssuerName, c.scimTokensDir, c.scimBaseURL)
	}
	c, err = loadConfig(envMap(scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_ISSUER_NAME": "idp-1.example"})))
	if err != nil || c.scimIssuerName != "idp-1.example" {
		t.Fatalf("issuer = %q %v", c.scimIssuerName, err)
	}
	// a valid CONTROL_API_SCIM_BASE_URL is accepted and stored (the chart renders it from scim.ingress).
	const scimBase = "https://scim.example.invalid/scim/v2"
	c, err = loadConfig(envMap(scimEnv(t, dir, map[string]string{"CONTROL_API_SCIM_BASE_URL": scimBase})))
	if err != nil || c.scimBaseURL != scimBase {
		t.Fatalf("scim base url refused: %q %v", c.scimBaseURL, err)
	}
	b, err := newBoot(context.Background(), envMap(scimEnv(t, dir, nil)))
	if err != nil {
		t.Fatalf("enabled boot refused: %v", err)
	}
	if b.comp.handlers["shared/identity/scim.NewHandler"] == nil {
		b.close()
		t.Fatal("enabled boot did not mount SCIM")
	}
	b.close()
	off, err := loadConfig(envMap(nil))
	if err != nil || off.scimEnabled || off.scimTokensDir != "" || off.scimIssuerName != "" {
		t.Fatalf("unset config = %+v %v", off.scimEnabled, err)
	}
}

// ---- token directory, mount, metrics -------------------------------------------------------

const (
	scimTokenA = "scim-test-bearer-a"
	scimTokenB = "scim-test-bearer-b"
)

// scimTokens writes the token Secret directory: one file per token digest holding its tenant.
func scimTokens(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "scim-tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for token, tenant := range map[string]string{scimTokenA: tenantA, scimTokenB: tenantB} {
		writeFile(t, dir, strings.TrimPrefix(scim.BearerSecretName(token), scimTokenPrefix), tenant+"\n")
	}
	return dir
}

// TestSCIMTokenDir (F4): only names of the exact scim/token/<64 hex> grammar are read, from
// <dir>/<hex>, trimmed; a missing, empty or blank file is an error, and through the mounted
// handler every such bearer is a 401.
func TestSCIMTokenDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hexName := strings.Repeat("ab", 32)
	writeFile(t, dir, hexName, "  "+tenantA+"\n")
	writeFile(t, dir, strings.Repeat("cd", 32), "")
	writeFile(t, dir, strings.Repeat("ef", 32), " \n\t")
	writeFile(t, root, "x", tenantB) // reachable only by a traversing name
	// Upper-case hex is off-grammar (a distinct name: file systems may fold case).
	writeFile(t, dir, strings.Repeat("AB12", 16), tenantB)
	src := scimTokenDir(dir)
	got, err := src.Get(context.Background(), scimTokenPrefix+hexName)
	if err != nil || string(got) != tenantA {
		t.Fatalf("valid token = %q %v", got, err)
	}
	for _, name := range []string{
		scimTokenPrefix + "../x", scimTokenPrefix + strings.Repeat("AB12", 16), scimTokenPrefix + strings.Repeat("a", 63),
		scimTokenPrefix + strings.Repeat("a", 65), scimTokenPrefix + hexName + "/x", "other/" + hexName, hexName, "",
		scimTokenPrefix + strings.Repeat("cd", 32), scimTokenPrefix + strings.Repeat("ef", 32), scimTokenPrefix + strings.Repeat("12", 32),
	} {
		if v, err := src.Get(context.Background(), name); err == nil {
			t.Fatalf("Get(%q) = %q, want an error", name, v)
		}
	}
	if _, err := scimTokenDir("").Get(context.Background(), scimTokenPrefix+hexName); err == nil {
		t.Fatal("an unset directory must refuse every name")
	}
	// Through the handler: a known-but-empty token file is a 401.
	empty := filepath.Join(t.TempDir(), "tokens")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, empty, strings.TrimPrefix(scim.BearerSecretName(scimTokenA), scimTokenPrefix), "")
	comp, _, _ := testComposition(t, scimOn(empty, scim.NewMemoryStore(), &scimFakeRevoker{}))
	if w := do(comp.handler, scimRequest(http.MethodGet, "/scim/v2/Users/"+principalA, "", scimTokenA)); w.Code != http.StatusUnauthorized {
		t.Fatalf("empty token file = %d %s", w.Code, w.Body.String())
	}
}

// scimFakeRevoker is a session store that holds one session, of tenant A and principal ("" is none).
type scimFakeRevoker struct {
	mu        sync.Mutex
	ended     []string
	principal string
	err       error
}

func (r *scimFakeRevoker) Find(_ context.Context, tenant string, match func(scim.LiveSession) bool) ([]scim.LiveSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session := scim.LiveSession{ID: "one", TenantID: tenant, PrincipalID: r.principal}
	if r.err != nil || r.principal == "" || tenant != tenantA || !match(session) {
		return nil, r.err
	}
	return []scim.LiveSession{session}, nil
}

func (r *scimFakeRevoker) End(_ context.Context, tenant string, sessions []scim.LiveSession) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range sessions {
		r.ended = append(r.ended, tenant+"/"+s.PrincipalID)
	}
	return len(sessions), r.err
}

// scimOn enables SCIM in a test composition over the given token directory, store and revoker.
func scimOn(tokens string, store scim.PrincipalStore, revoker scim.SessionRevoker) func(*deps) {
	return func(d *deps) {
		d.cfg.scimEnabled, d.cfg.scimTokensDir, d.cfg.scimIssuerName = true, tokens, "agent-guard"
		d.scimStore, d.scimRevoker = store, revoker
		d.scimTokens = fakeTokenTable{} // no table token, so every bearer goes on to the directory
	}
}

func scimRequest(method, path, body, token string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/scim+json")
	}
	return r
}

func scimRoutes() []string {
	for _, e := range mountInventory {
		if e.Constructor == "shared/identity/scim.NewHandler" {
			return e.Routes
		}
	}
	return nil
}

// TestSCIMComposedButDisabled (F2): with CONTROL_API_SCIM unset there is no SCIM handler, even
// with store and revoker overrides present, every SCIM route answers 503 with or without a
// bearer or a session, and the human chain carries no login gate.
func TestSCIMComposedButDisabled(t *testing.T) {
	tokens := scimTokens(t)
	comp, d, _ := testComposition(t, func(d *deps) {
		d.cfg.scimTokensDir = tokens
		d.scimStore, d.scimRevoker = scim.NewMemoryStore(), &scimFakeRevoker{}
	})
	if comp.handlers["shared/identity/scim.NewHandler"] != nil {
		t.Fatal("SCIM handler composed while CONTROL_API_SCIM is unset")
	}
	if d.loginGate() != nil {
		t.Fatal("login gate active while CONTROL_API_SCIM is unset")
	}
	routes := scimRoutes()
	if len(routes) != 8 {
		t.Fatalf("inventory SCIM routes = %v", routes)
	}
	for _, pattern := range routes {
		method, path := concrete(pattern)
		for name, r := range map[string]*http.Request{
			"bearer":  scimRequest(method, path, `{}`, scimTokenA),
			"none":    scimRequest(method, path, `{}`, ""),
			"session": sessionRequest(method, path, `{}`, csrfA),
		} {
			if w := do(comp.handler, r); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAVAILABLE") {
				t.Fatalf("%s (%s) disabled = %d %s", pattern, name, w.Code, w.Body.String())
			}
		}
	}
}

// TestSCIMMountedOwnAuth (F3, F22): enabled, the eight routes are served by the SCIM handler
// itself: no bearer, a malformed or unknown bearer, or a session cookie alone is 401; a valid
// bearer creates, reads, replaces and patches users and groups in its tenant with no CSRF
// token; another tenant's bearer gets 404. A deprovision whose audit cannot commit (the unit
// composition's database answers no audit statement) is 503 after the revocation, never 204
// (F14; the committed path is TestSCIMMountIntegration).
func TestSCIMMountedOwnAuth(t *testing.T) {
	revoker := &scimFakeRevoker{}
	comp, _, _ := testComposition(t, scimOn(scimTokens(t), scim.NewMemoryStore(), revoker))
	if comp.handlers["shared/identity/scim.NewHandler"] == nil {
		t.Fatal("SCIM handler not composed")
	}
	for _, pattern := range scimRoutes() {
		method, path := concrete(pattern)
		for name, r := range map[string]*http.Request{
			"none":    scimRequest(method, path, `{}`, ""),
			"unknown": scimRequest(method, path, `{}`, "not-a-provisioned-token"),
			"session": sessionRequest(method, path, `{}`, csrfA),
			"basic": func() *http.Request {
				r := scimRequest(method, path, `{}`, "")
				r.Header.Set("Authorization", "Basic "+scimTokenA)
				return r
			}(),
			"two words": func() *http.Request {
				r := scimRequest(method, path, `{}`, "")
				r.Header.Set("Authorization", "Bearer a b")
				return r
			}(),
		} {
			if w := do(comp.handler, r); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAUTHENTICATED") {
				t.Fatalf("%s (%s) = %d %s", pattern, name, w.Code, w.Body.String())
			}
		}
	}
	user := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"okta|00u1","userName":"alice@example.com","active":true}`
	w := do(comp.handler, scimRequest(http.MethodPost, "/scim/v2/Users", user, scimTokenA))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || !uuidV7.MatchString(created.ID) {
		t.Fatalf("created = %s %v", w.Body.String(), err)
	}
	userPath := "/scim/v2/Users/" + created.ID
	revoker.principal = created.ID
	steps := []struct {
		method, path, body, token string
		want                      int
	}{
		{http.MethodGet, userPath, "", scimTokenA, http.StatusOK},
		{http.MethodGet, userPath, "", scimTokenB, http.StatusNotFound},
		{http.MethodPut, userPath, strings.Replace(user, "alice@", "alice2@", 1), scimTokenA, http.StatusOK},
		{http.MethodPut, userPath, user, scimTokenB, http.StatusNotFound},
		{http.MethodPatch, userPath, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`, scimTokenA, http.StatusOK},
		{http.MethodDelete, userPath, "", scimTokenB, http.StatusNotFound},
		{http.MethodDelete, userPath, "", scimTokenA, http.StatusServiceUnavailable},
	}
	for _, s := range steps {
		if w := do(comp.handler, scimRequest(s.method, s.path, s.body, s.token)); w.Code != s.want {
			t.Fatalf("%s %s = %d %s, want %d", s.method, s.path, w.Code, w.Body.String(), s.want)
		}
	}
	if len(revoker.ended) != 1 || revoker.ended[0] != tenantA+"/"+created.ID {
		t.Fatalf("ended sessions = %v", revoker.ended)
	}
	group := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"Engineers","members":[{"value":"` + created.ID + `"}]}`
	w = do(comp.handler, scimRequest(http.MethodPost, "/scim/v2/Groups", group, scimTokenA))
	if w.Code != http.StatusCreated {
		t.Fatalf("group create = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		method string
		token  string
		want   int
	}{{http.MethodGet, scimTokenA, http.StatusOK}, {http.MethodGet, scimTokenB, http.StatusNotFound}, {http.MethodDelete, scimTokenB, http.StatusNotFound},
		{http.MethodDelete, scimTokenA, http.StatusServiceUnavailable}} {
		if w := do(comp.handler, scimRequest(s.method, "/scim/v2/Groups/"+created.ID, "", s.token)); w.Code != s.want {
			t.Fatalf("group %s = %d %s", s.method, w.Code, w.Body.String())
		}
	}
}

// TestSCIMMetricsRegistered (Observability): the three SCIM metric families are on the
// composition registry with only their bounded labels, and scimLog prints kind, result and
// count only; no tenant, principal or name reaches either.
func TestSCIMMetricsRegistered(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	revoker := &scimFakeRevoker{err: errors.New("valkey down")}
	gate := &fakeGate{refuse: true, match: "external_id"}
	comp, d, _ := testComposition(t, func(d *deps) {
		scimOn(scimTokens(t), scim.NewMemoryStore(), revoker)(d)
		d.scimGate = gate
	})
	user := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"okta|secret-ext","userName":"alice@example.com"}`
	w := do(comp.handler, scimRequest(http.MethodPost, "/scim/v2/Users", user, scimTokenA))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if w := do(comp.handler, scimRequest(http.MethodDelete, "/scim/v2/Users/"+created.ID, "", scimTokenA)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("delete with the revoker down = %d %s", w.Code, w.Body.String())
	}
	scimMetrics{m: d.metrics}.Observe("deprovision", "ok", 2)
	// Unknown label values are dropped (closed sets): no series and no revoked count appear.
	scimMetrics{m: d.metrics}.Observe("sync", "tenant-"+tenantA, 0)
	scimMetrics{m: d.metrics}.Observe("tenant-"+tenantA, "ok", 5)
	if w := do(comp.handler, scimRequest(http.MethodPost, "/scim/v2/Users", `{"schemas":[]}`, scimTokenA)); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid = %d", w.Code)
	}
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/tools", "", "")); w.Code != http.StatusUnauthorized {
		t.Fatalf("refused session = %d", w.Code)
	}
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if !strings.HasPrefix(f.GetName(), "control_api_scim_") {
			continue
		}
		for _, m := range f.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			got[f.GetName()+"{"+strings.Join(labels, ",")+"}"] = m.GetCounter().GetValue()
		}
	}
	want := map[string]float64{
		"control_api_scim_operations_total{kind=sync,result=ok}":                 1,
		"control_api_scim_operations_total{kind=sync,result=invalid}":            1,
		"control_api_scim_operations_total{kind=deprovision,result=unavailable}": 1,
		"control_api_scim_operations_total{kind=deprovision,result=ok}":          1,
		"control_api_scim_sessions_revoked_total{}":                              2,
		"control_api_scim_login_refusals_total{result=refused}":                  1,
		"control_api_scim_deprovision_logins_total{result=covered}":              0,
		"control_api_scim_deprovision_logins_total{result=unclear}":              0,
		"control_api_scim_deprovision_logins_total{result=none}":                 0,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("scim metrics = %v, want %v", got, want)
	}
	scrape := do(comp.handler, httptest.NewRequest(http.MethodGet, "/metrics", nil)).Body.String()
	for _, family := range []string{"control_api_scim_operations_total", "control_api_scim_sessions_revoked_total", "control_api_scim_login_refusals_total"} {
		if !strings.Contains(scrape, "# TYPE "+family+" counter") {
			t.Fatalf("%s not exposed", family)
		}
	}
	for _, secret := range []string{tenantA, created.ID, "okta|secret-ext", "alice@example.com", principalA, scimTokenA} {
		if strings.Contains(scrape, secret) || strings.Contains(logs.String(), secret) {
			t.Fatalf("metrics or logs carry %q", secret)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	line := regexp.MustCompile(`scim kind=(sync|deprovision) result=(ok|invalid|conflict|replay|unavailable) revoked=[0-9]+$`)
	if len(lines) != 3 { // sync ok, sync invalid, deprovision unavailable
		t.Fatalf("scim log lines = %q", lines)
	}
	for _, l := range lines {
		if !line.MatchString(l) {
			t.Fatalf("scim log line %q", l)
		}
	}
	scimLog{}.Sync("deprovision", tenantA, 0) // an unknown result is not logged
	if strings.Contains(logs.String(), tenantA) {
		t.Fatal("an unknown result reached the log")
	}
}

// ---- login gate ------------------------------------------------------------------------------

// fakeGate is a scripted loginGate recording its calls.
type fakeGate struct {
	mu        sync.Mutex
	refuse    bool
	match     string
	err       error
	recordErr error
	checks    []string
	refusals  []string
}

func (g *fakeGate) Deprovisioned(_ context.Context, s identity.Session) (bool, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checks = append(g.checks, s.ID)
	if g.err != nil {
		return false, "", g.err
	}
	if !g.refuse {
		return false, g.match, nil
	}
	return true, g.match, nil
}

func (g *fakeGate) RecordRefusal(_ context.Context, s identity.Session, match string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refusals = append(g.refusals, s.ID+":"+match)
	return g.recordErr
}

func (g *fakeGate) calls() (int, []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.checks), append([]string(nil), g.refusals...)
}

// gateComposition is a SCIM-enabled composition whose login gate is g.
func gateComposition(t *testing.T, g loginGate, mutate ...func(*deps)) (*composition, *deps) {
	t.Helper()
	comp, d, _ := testComposition(t, func(d *deps) {
		scimOn(scimTokens(t), scim.NewMemoryStore(), &scimFakeRevoker{})(d)
		d.scimGate = g
		for _, m := range mutate {
			m(d)
		}
	})
	return comp, d
}

func refusalCount(t *testing.T, d *deps, result string) float64 {
	t.Helper()
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "control_api_scim_login_refusals_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			if len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == result {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// assertCookiesCleared: both session cookies expired with identity's attributes.
func assertCookiesCleared(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	resp := w.Result()
	seen := map[string]bool{}
	for _, c := range resp.Cookies() {
		seen[c.Name] = true
		if c.Value != "" || c.MaxAge != -1 || c.Path != "/" || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.HttpOnly != (c.Name == sessionCookie) {
			t.Fatalf("cookie %s not cleared with the session attributes: %+v", c.Name, c)
		}
	}
	if !seen[sessionCookie] || !seen[csrfCookie] || len(seen) != 2 {
		t.Fatalf("cleared cookies = %v", seen)
	}
}

// gatedRoute is a pack-gated human route: an admitted request with the pack off is the
// indistinguishable 404, so 401 (refused) and 503 (gate unavailable) are unambiguous.
const gatedRoute = "/v1/tools"

// TestLoginGateRefusesDeprovisioned (F15, F17, F18): through the composed human chain, a
// session whose principal SCIM deactivated (by external_id or user name) is deleted, its
// refusal audited, both cookies cleared and the request 401; a failed refusal audit is counted
// and still refuses; an unmatched or active principal is admitted with its session and no
// cookie change; the mock and bearer paths and a session without a mapped role never consult
// the gate.
func TestLoginGateRefusesDeprovisioned(t *testing.T) {
	for _, match := range []string{"external_id", "user_name"} {
		t.Run("refused by "+match, func(t *testing.T) {
			g := &fakeGate{refuse: true, match: match}
			comp, d := gateComposition(t, g)
			w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", ""))
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAUTHENTICATED") {
				t.Fatalf("deprovisioned session = %d %s", w.Code, w.Body.String())
			}
			assertCookiesCleared(t, w)
			if _, err := d.sessions.GetSession(context.Background(), sessionA); err == nil {
				t.Fatal("refused session not deleted")
			}
			if _, refusals := g.calls(); fmt.Sprint(refusals) != fmt.Sprint([]string{sessionA + ":" + match}) {
				t.Fatalf("refusal audits = %v", refusals)
			}
			if refusalCount(t, d, "refused") != 1 || refusalCount(t, d, "audit_failed") != 0 {
				t.Fatal("refusal not counted")
			}
			// The next request with the same cookie has no session at all.
			if w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", "")); w.Code != http.StatusUnauthorized {
				t.Fatalf("replayed cookie = %d", w.Code)
			}
		})
	}
	t.Run("refusal audit failure still refuses", func(t *testing.T) {
		g := &fakeGate{refuse: true, match: "external_id", recordErr: errors.New("audit down")}
		comp, d := gateComposition(t, g)
		w := do(comp.handler, sessionRequest(http.MethodPost, gatedRoute, `{}`, csrfA))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("audit failure = %d %s", w.Code, w.Body.String())
		}
		assertCookiesCleared(t, w)
		if _, err := d.sessions.GetSession(context.Background(), sessionA); err == nil {
			t.Fatal("session kept after a refusal")
		}
		if refusalCount(t, d, "refused") != 1 || refusalCount(t, d, "audit_failed") != 1 {
			t.Fatalf("counts refused=%v audit_failed=%v", refusalCount(t, d, "refused"), refusalCount(t, d, "audit_failed"))
		}
	})
	for name, g := range map[string]*fakeGate{"unmatched": {}, "active": {match: "external_id"}} {
		t.Run(name+" admitted", func(t *testing.T) {
			comp, d := gateComposition(t, g)
			for i := 0; i < 2; i++ {
				w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", ""))
				if w.Code != http.StatusNotFound || len(w.Result().Cookies()) != 0 {
					t.Fatalf("admitted session = %d cookies=%v", w.Code, w.Result().Cookies())
				}
			}
			if _, err := d.sessions.GetSession(context.Background(), sessionA); err != nil {
				t.Fatal("admitted session deleted")
			}
			if n, refusals := g.calls(); n != 2 || len(refusals) != 0 {
				t.Fatalf("checks=%d refusals=%v", n, refusals)
			}
		})
	}
	t.Run("mock, bearer and unmapped sessions never consult the gate", func(t *testing.T) {
		g := &fakeGate{refuse: true, match: "external_id"}
		comp, d := gateComposition(t, g, func(d *deps) {
			d.cfg.local = true
			d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "unmapped-group"))
		})
		mock := httptest.NewRequest(http.MethodGet, gatedRoute, nil)
		mock.Header.Set(localTenantHeader, tenantA)
		mock.Header.Set(localPrincipalHeader, principalA)
		mock.Header.Set(localRoleHeader, "operator")
		if w := do(comp.handler, mock); w.Code != http.StatusNotFound {
			t.Fatalf("mock identity = %d %s", w.Code, w.Body.String())
		}
		bearer := httptest.NewRequest(http.MethodGet, gatedRoute, nil)
		bearer.Header.Set("Authorization", "Bearer x")
		if w := do(comp.handler, bearer); w.Code != http.StatusUnauthorized {
			t.Fatalf("bearer = %d", w.Code)
		}
		if w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", "")); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Fatalf("unmapped session = %d", w.Code)
		}
		if _, err := d.sessions.GetSession(context.Background(), sessionA); err != nil {
			t.Fatal("unmapped session deleted by the gate")
		}
		if n, _ := g.calls(); n != 0 {
			t.Fatalf("gate consulted %d times", n)
		}
	})
}

// TestLoginGateStoreFailure503 (F16): a gate that cannot decide answers 503 UNAVAILABLE, keeps
// the session and its cookies and records no refusal; the real gate over a failing store does
// the same and caches nothing, so the next request after recovery is admitted.
func TestLoginGateStoreFailure503(t *testing.T) {
	g := &fakeGate{err: errors.New("postgres down")}
	comp, d := gateComposition(t, g)
	w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", ""))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAVAILABLE") || len(w.Result().Cookies()) != 0 {
		t.Fatalf("gate failure = %d %s cookies=%v", w.Code, w.Body.String(), w.Result().Cookies())
	}
	if _, err := d.sessions.GetSession(context.Background(), sessionA); err != nil {
		t.Fatal("session deleted on a gate failure")
	}
	if _, refusals := g.calls(); len(refusals) != 0 || refusalCount(t, d, "unavailable") != 1 || refusalCount(t, d, "refused") != 0 {
		t.Fatalf("refusals=%v unavailable=%v", refusals, refusalCount(t, d, "unavailable"))
	}
	store := &fakeLoginStore{err: errors.New("postgres down")}
	real := newSCIMLoginGate(store, nil, time.Now)
	comp, d = gateComposition(t, real)
	if w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("real gate store failure = %d", w.Code)
	}
	store.set(scim.LoginMatch{Status: scim.LoginActive, By: "external_id"}, nil)
	if w := do(comp.handler, sessionRequest(http.MethodGet, gatedRoute, "", "")); w.Code != http.StatusNotFound {
		t.Fatalf("after recovery = %d", w.Code)
	}
	if store.queries() != 2 {
		t.Fatalf("queries = %d, want 2 (an error is never cached)", store.queries())
	}
}

// fakeLoginStore is a counting loginStateReader.
type fakeLoginStore struct {
	mu    sync.Mutex
	match scim.LoginMatch
	err   error
	n     int
	args  []string
}

func (f *fakeLoginStore) LoginState(_ context.Context, tenant, subject, userName string) (scim.LoginMatch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.args = append(f.args, tenant+"|"+subject+"|"+userName)
	return f.match, f.err
}

func (f *fakeLoginStore) set(m scim.LoginMatch, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.match, f.err = m, err
}

func (f *fakeLoginStore) queries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// TestLoginGateCacheBound (F23, coordinator ruling 1): one query at t0; none at t0+59s even
// after the principal is deactivated (admitted from the cache); a query and the refusal at
// t0+60s; an error is never cached; the cache never holds more than loginGateMaxEntries.
func TestLoginGateCacheBound(t *testing.T) {
	t0 := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	now := t0
	clock := func() time.Time { return now }
	store := &fakeLoginStore{match: scim.LoginMatch{Status: scim.LoginActive, By: "external_id"}}
	g := newSCIMLoginGate(store, nil, clock)
	s := liveSession(sessionA, tenantA, principalA, csrfA, "ops")
	s.Subject, s.UserName = "okta|00u1", "alice@example.com"
	check := func(wantRefused bool, wantQueries int) {
		t.Helper()
		refused, match, err := g.Deprovisioned(context.Background(), s)
		if err != nil || refused != wantRefused || store.queries() != wantQueries {
			t.Fatalf("at +%s: refused=%v match=%q err=%v queries=%d, want refused=%v queries=%d", now.Sub(t0), refused, match, err,
				store.queries(), wantRefused, wantQueries)
		}
	}
	check(false, 1)
	if store.args[0] != tenantA+"|okta|00u1|alice@example.com" {
		t.Fatalf("lookup args = %v", store.args)
	}
	store.set(scim.LoginMatch{Status: scim.LoginInactive, By: "external_id"}, nil)
	now = t0.Add(59 * time.Second)
	check(false, 1)
	now = t0.Add(59*time.Second + 999*time.Millisecond)
	check(false, 1)
	now = t0.Add(60 * time.Second) // the ruling's bound, not the constant under test
	check(true, 2)
	now = t0.Add(90 * time.Second)
	check(true, 2)

	// Errors are never cached: each call queries again.
	other := liveSession("session-other", tenantA, principalA, csrfA, "ops")
	store.set(scim.LoginMatch{}, errors.New("postgres down"))
	for i := 1; i <= 2; i++ {
		if _, _, err := g.Deprovisioned(context.Background(), other); err == nil {
			t.Fatal("store error admitted")
		}
		if store.queries() != 2+i {
			t.Fatalf("queries = %d after %d errors", store.queries(), i)
		}
	}
	store.set(scim.LoginMatch{Status: scim.LoginActive, By: "user_name"}, nil)
	if refused, _, err := g.Deprovisioned(context.Background(), other); err != nil || refused || store.queries() != 5 {
		t.Fatalf("after recovery refused=%v err=%v queries=%d", refused, err, store.queries())
	}

	// Size bound: full of live entries the map is cleared; expired entries are swept first.
	bound := newSCIMLoginGate(&fakeLoginStore{match: scim.LoginMatch{Status: scim.LoginActive, By: "external_id"}}, nil, clock)
	for i := 0; i < loginGateMaxEntries; i++ {
		bound.cache[fmt.Sprintf("s%d", i)] = gateEntry{expires: now.Add(time.Second)}
	}
	if _, _, err := bound.Deprovisioned(context.Background(), liveSession("fresh", tenantA, principalA, csrfA)); err != nil {
		t.Fatal(err)
	}
	if len(bound.cache) != 1 {
		t.Fatalf("full live cache not cleared: %d entries", len(bound.cache))
	}
	for i := 0; i < loginGateMaxEntries-1; i++ {
		bound.cache[fmt.Sprintf("s%d", i)] = gateEntry{expires: now.Add(-time.Second)}
	}
	bound.cache["live"] = gateEntry{expires: now.Add(time.Minute)}
	if _, _, err := bound.Deprovisioned(context.Background(), liveSession("fresh-2", tenantA, principalA, csrfA)); err != nil {
		t.Fatal(err)
	}
	if _, ok := bound.cache["live"]; !ok || len(bound.cache) > 3 {
		t.Fatalf("expired entries not swept: %d entries, live kept %v", len(bound.cache), ok)
	}
}

// TestLoginGateRefusesASettledLogin: a session that leads to no entry is refused while its login is settled, by one more
// question that is asked only then, in the session's tenant, and whose answer is kept as long as the other one. An error
// of it refuses with 503 and is not kept; a session that leads to an entry is never asked about.
func TestLoginGateRefusesASettledLogin(t *testing.T) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	store := &fakeLoginStore{}
	g := newSCIMLoginGate(store, nil, func() time.Time { return now })
	var (
		asked   []string
		settled bool
		failure error
	)
	g.settled = func(_ context.Context, tenantID, login string) (bool, error) {
		asked = append(asked, tenantID+" "+login)
		return settled, failure
	}
	check := func(when, id string, wantRefused bool, wantMatch string, wantErr error, wantAsked int) {
		t.Helper()
		refused, match, err := g.Deprovisioned(context.Background(), liveSession(id, tenantA, principalA, csrfA))
		if refused != wantRefused || match != wantMatch || !errors.Is(err, wantErr) || len(asked) != wantAsked {
			t.Errorf("%s: refused %t by %q (%v) after %d questions, want %t by %q (%v) after %d", when, refused, match, err, len(asked), wantRefused, wantMatch, wantErr, wantAsked)
		}
	}
	check("nothing settled", "one", false, "", nil, 1)
	settled = true
	check("within the minute", "one", false, "", nil, 1)
	now = now.Add(time.Minute)
	check("settled", "one", true, "login", nil, 2)
	check("settled, asked again", "one", true, "login", nil, 2)
	if len(asked) == 0 || asked[0] != tenantA+" "+principalA {
		t.Errorf("asked for %q, want the session's tenant and principal", asked)
	}
	failure = errors.New("no such column")
	check("the cascades cannot be read", "two", false, "", scim.ErrUnavailable, 3)
	check("the cascades cannot be read again", "two", false, "", scim.ErrUnavailable, 4)
	failure = nil
	check("the cascades can be read", "two", true, "login", nil, 5)
	for status, refused := range map[scim.LoginStatus]bool{scim.LoginActive: false, scim.LoginInactive: true} {
		store.set(scim.LoginMatch{Status: status, By: "user_name"}, nil)
		check("an entry decides", fmt.Sprint("entry ", status), refused, "user_name", nil, 5)
	}
	if _, _, err := newSCIMLoginGate(&fakeLoginStore{}, nil, nil).Deprovisioned(context.Background(), liveSession("three", tenantA, principalA, csrfA)); !errors.Is(err, scim.ErrUnavailable) {
		t.Errorf("without a database a session that leads to no entry: %v, want unavailable", err)
	}
}

// ---- OpenAPI --------------------------------------------------------------------------------

// TestSCIMOpenAPIMatchesInventory (F20): every inventory SCIM route is an operation of
// platform-v1.yaml; the four routes this change declares have exactly the handler's statuses,
// declare the required id path parameter, and every error status references ErrorV1.
func TestSCIMOpenAPIMatchesInventory(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi", "platform-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	type operation struct {
		Parameters []struct {
			Name     string         `yaml:"name"`
			In       string         `yaml:"in"`
			Required bool           `yaml:"required"`
			Schema   map[string]any `yaml:"schema"`
		} `yaml:"parameters"`
		Responses map[string]struct {
			Content map[string]struct {
				Schema map[string]any `yaml:"schema"`
			} `yaml:"content"`
		} `yaml:"responses"`
	}
	declared := map[string][]string{
		"GET /scim/v2/Users/{id}":   {"200", "401", "404"},
		"PUT /scim/v2/Users/{id}":   {"200", "400", "401", "404", "409", "503"},
		"PATCH /scim/v2/Users/{id}": {"200", "400", "401", "404", "503"},
		"GET /scim/v2/Groups/{id}":  {"200", "401", "404"},
	}
	routes := scimRoutes()
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		node, ok := doc.Paths[path][strings.ToLower(method)]
		if !ok {
			t.Fatalf("%s is mounted but not in platform-v1.yaml", route)
		}
		var op operation
		if err := node.Decode(&op); err != nil {
			t.Fatalf("%s: %v", route, err)
		}
		want, owned := declared[route]
		if !owned {
			continue
		}
		var got []string
		for status, resp := range op.Responses {
			got = append(got, status)
			if status[0] != '2' && resp.Content["application/json"].Schema["$ref"] != "#/components/schemas/ErrorV1" {
				t.Fatalf("%s %s does not reference ErrorV1", route, status)
			}
		}
		sort.Strings(got)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s statuses = %v, want %v", route, got, want)
		}
		if len(op.Parameters) != 1 || op.Parameters[0].Name != "id" || op.Parameters[0].In != "path" || !op.Parameters[0].Required ||
			op.Parameters[0].Schema["type"] != "string" {
			t.Fatalf("%s parameters = %+v", route, op.Parameters)
		}
		delete(declared, route)
	}
	if len(declared) != 0 {
		t.Fatalf("declared routes missing from the inventory: %v", declared)
	}
	// Nothing outside the inventory under /scim.
	inventory := map[string]bool{}
	for _, r := range routes {
		inventory[r] = true
	}
	for path, ops := range doc.Paths {
		if !strings.HasPrefix(path, "/scim/") {
			continue
		}
		for method := range ops {
			if method == "parameters" {
				continue
			}
			if !inventory[strings.ToUpper(method)+" "+path] {
				t.Fatalf("platform-v1.yaml declares %s %s, which is not mounted", strings.ToUpper(method), path)
			}
		}
	}
}
