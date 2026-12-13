package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// the local agent identity of control-api. What a security review would try:
// reach any other route with an agent token, enable the variable outside local, combine it
// with another verifier, present a token the verifier must not accept, and combine the
// bearer with another credential. Keys are generated per test and never leave t.TempDir().

const (
	agentTD         = "platform.local"
	agentIssuerName = "https://local-issuer.platform.local"
	agentA          = "01900000-0000-7000-8000-0000000000e1"
)

type agentKeys struct {
	private *ecdsa.PrivateKey
	pubPEM  []byte
	pubFile string
}

func newAgentKeys(t testing.TB) *agentKeys {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k := &agentKeys{private: key, pubPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	k.pubFile = filepath.Join(t.TempDir(), "local-issuer-public.pem")
	if err = os.WriteFile(k.pubFile, k.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return k
}

// mint issues a token with the code cmd/local-svid runs (wim.NewLocalIssuer + Mint).
func (k *agentKeys) mint(t testing.TB, audience, tenant, agent string, ttl time.Duration) string {
	t.Helper()
	issuer, err := wim.NewLocalIssuer("local", spiffeid.RequireTrustDomainFromString(agentTD), audience, agentIssuerName, k.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Mint(wim.WorkloadID{TenantID: tenant, AgentID: agent}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func agentSegment(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// sign builds an ES256 token with explicit claims under this key's own key id: what the mint
// refuses to produce (an over-long lifetime, an expired token, another issuer).
func (k *agentKeys) sign(t testing.TB, signer *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	kid, err := wim.LocalIssuerKeyID(&k.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signing := agentSegment(t, map[string]any{"alg": "ES256", "kid": kid, "typ": "JWT"}) + "." + agentSegment(t, claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, signer, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func agentClaims(audience, tenant, agent string, issuedAt time.Time, ttl time.Duration) map[string]any {
	return map[string]any{"sub": "spiffe://" + agentTD + "/tenant/" + tenant + "/agent/" + agent, "aud": []string{audience},
		"iss": agentIssuerName, "iat": issuedAt.Unix(), "exp": issuedAt.Add(ttl).Unix()}
}

// localAgentConfig is the configuration loadConfig produces for a valid local setup.
func (k *agentKeys) config() config {
	return config{environment: "local", plaintextBearer: true, maxInflight: 8, roleMap: testRoles,
		agents: agentIdentityConfig{key: &k.private.PublicKey, trustDomain: spiffeid.RequireTrustDomainFromString(agentTD), issuer: agentIssuerName}}
}

func (k *agentKeys) verifier(t testing.TB) *agentVerifier {
	t.Helper()
	v, err := newAgentVerifier(k.config())
	if err != nil || v == nil {
		t.Fatalf("verifier: %v", err)
	}
	return v
}

// agentComposition is testComposition in a valid local setup with the agent verifier, every
// pack enabled for tenantA.
func agentComposition(t *testing.T, k *agentKeys, mutate func(*deps)) (*composition, *deps) {
	t.Helper()
	comp, d, ents := testComposition(t, func(d *deps) {
		d.cfg = k.config()
		d.agents = k.verifier(t)
		if mutate != nil {
			mutate(d)
		}
	})
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	return comp, d
}

func bearerRequest(method, path, body, token string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func agentEnv(k *agentKeys, over map[string]string) map[string]string {
	env := map[string]string{"CONTROL_API_ENVIRONMENT": "local", envAgentIssuerKeyFile: k.pubFile, envAgentTrustDomain: agentTD, envAgentIssuer: agentIssuerName}
	for key, value := range over {
		if value == "\x00unset" {
			delete(env, key)
			continue
		}
		env[key] = value
	}
	return env
}

const unsetVar = "\x00unset"

// TestAgentIdentityBootConfig: the key file is accepted only with CONTROL_API_ENVIRONMENT
// set to exactly local, its trust domain and issuer, and no SPIRE service identity. Every
// other environment the process knows is a boot error that names the key variable (and the
// same environment boots without it); so is every incomplete or conflicting setting.
func TestAgentIdentityBootConfig(t *testing.T) {
	k := newAgentKeys(t)
	dir := t.TempDir()

	c, err := loadConfig(envMap(agentEnv(k, nil)))
	if err != nil || c.agents.key == nil || !c.agents.key.Equal(&k.private.PublicKey) || c.agents.trustDomain.Name() != agentTD || c.agents.issuer != agentIssuerName {
		t.Fatalf("valid local configuration: %+v %v", c.agents, err)
	}
	if !c.plaintextBearer || c.environment != "local" {
		t.Fatalf("the bearer path is off in the accepted configuration: %+v", c)
	}
	// Off by default: nothing set, nothing configured.
	if c, err = loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "local"})); err != nil || c.agents.key != nil {
		t.Fatalf("unset: %+v %v", c.agents, err)
	}

	// Every canonical environment but local, from the process's own table, plus the alias.
	var names []string
	for name := range environments {
		names = append(names, name)
	}
	names = append(names, "prod")
	sort.Strings(names)
	if len(names) < 7 {
		t.Fatalf("environment table shrank: %v", names)
	}
	for _, name := range names {
		if name == "local" {
			continue
		}
		t.Run("environment_"+name, func(t *testing.T) {
			if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": name})); err != nil {
				t.Fatalf("control: %s does not boot without the key: %v", name, err)
			}
			_, err := loadConfig(envMap(agentEnv(k, map[string]string{"CONTROL_API_ENVIRONMENT": name})))
			if err == nil || !strings.Contains(err.Error(), envAgentIssuerKeyFile) || !strings.Contains(err.Error(), "local") {
				t.Fatalf("environment %s accepted the key (err %v)", name, err)
			}
			// The same through the whole boot path.
			b, err := newBoot(context.Background(), envMap(agentEnv(k, map[string]string{"CONTROL_API_ENVIRONMENT": name})))
			if err == nil {
				b.close()
				t.Fatalf("environment %s booted with the key", name)
			}
		})
	}
	// Not exactly "local": unset (the default is local, but the bearer path is off), other
	// spellings, and names that are not environments at all.
	for _, name := range []string{unsetVar, "", "Local", "LOCAL", " local", "local ", "localhost", "dev", "airgap", "production"} {
		t.Run("not_local_"+strings.TrimSpace(strings.ReplaceAll(name, "\x00", "")), func(t *testing.T) {
			if _, err := loadConfig(envMap(agentEnv(k, map[string]string{"CONTROL_API_ENVIRONMENT": name}))); err == nil {
				t.Fatalf("CONTROL_API_ENVIRONMENT=%q accepted the key", name)
			}
		})
	}
	if _, err = loadConfig(envMap(agentEnv(k, map[string]string{"CONTROL_API_ENVIRONMENT": unsetVar}))); err == nil || !strings.Contains(err.Error(), envAgentIssuerKeyFile) {
		t.Fatalf("unset environment: %v (the key would be silently ignored)", err)
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	privDER, _ := x509.MarshalECPrivateKey(k.private)
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	allowlist := writeFile(t, dir, "allow.json", `{"spiffe://td/ns/x/sa/worker-temporal":"review-workflow-reader"}`)

	for name, tc := range map[string]struct {
		over map[string]string
		want string
	}{
		"no_trust_domain":      {map[string]string{envAgentTrustDomain: unsetVar}, envAgentTrustDomain},
		"invalid_trust_domain": {map[string]string{envAgentTrustDomain: "Not A Domain"}, envAgentTrustDomain},
		"trust_domain_as_uri":  {map[string]string{envAgentTrustDomain: "spiffe://platform.local"}, envAgentTrustDomain},
		"no_issuer":            {map[string]string{envAgentIssuer: unsetVar}, envAgentIssuer},
		"fake_issuer":          {map[string]string{envAgentIssuer: wim.FakeIssuerURI}, envAgentIssuer},
		"with_service_allowlist": {map[string]string{"CONTROL_API_SERVICE_ALLOWLIST_FILE": allowlist, "CONTROL_API_SPIFFE_SOCKET": "/run/spire/agent.sock"},
			"CONTROL_API_SERVICE_ALLOWLIST_FILE"},
		"with_spiffe_socket": {map[string]string{"CONTROL_API_SPIFFE_SOCKET": "/run/spire/agent.sock"}, "CONTROL_API_SPIFFE_SOCKET"},
		"with_service_addr":  {map[string]string{"CONTROL_API_SERVICE_ADDR": "0.0.0.0:8444"}, "CONTROL_API_SERVICE_ADDR"},
		"key_unreadable":     {map[string]string{envAgentIssuerKeyFile: filepath.Join(dir, "absent.pem")}, envAgentIssuerKeyFile},
		"key_is_private":     {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "priv.pem", block("EC PRIVATE KEY", privDER))}, envAgentIssuerKeyFile},
		"key_p384":           {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "p384.pem", block("PUBLIC KEY", p384DER))}, envAgentIssuerKeyFile},
		"key_rsa":            {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "rsa.pem", block("PUBLIC KEY", rsaDER))}, envAgentIssuerKeyFile},
		"key_two_blocks":     {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "two.pem", string(k.pubPEM)+string(k.pubPEM))}, envAgentIssuerKeyFile},
		"key_trailing_data":  {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "trail.pem", string(k.pubPEM)+"extra")}, envAgentIssuerKeyFile},
		"key_empty":          {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "empty.pem", "")}, envAgentIssuerKeyFile},
		"key_garbage":        {map[string]string{envAgentIssuerKeyFile: writeFile(t, dir, "junk.pem", "not a key")}, envAgentIssuerKeyFile},
		// The trust domain alone is a stray setting.
		"trust_domain_without_key": {map[string]string{envAgentIssuerKeyFile: unsetVar}, envAgentTrustDomain},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(envMap(agentEnv(k, tc.over)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: err = %v, want one naming %s", name, err, tc.want)
			}
			if strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), dir) {
				t.Fatalf("%s: the error carries file content or a path: %v", name, err)
			}
		})
	}
	// Mock auth and the local mode do not change any of it.
	for _, extra := range []map[string]string{{"CONTROL_API_MODE": "local", "CONTROL_API_MOCK_AUTH": "enabled"}, {"CONTROL_API_MODE": "local"}} {
		if c, err := loadConfig(envMap(agentEnv(k, extra))); err != nil || c.agents.key == nil {
			t.Fatalf("local with %v: %v", extra, err)
		}
		extra["CONTROL_API_ENVIRONMENT"] = "ci"
		if extra["CONTROL_API_MOCK_AUTH"] == "" {
			if _, err := loadConfig(envMap(agentEnv(k, extra))); err == nil {
				t.Fatalf("ci with %v accepted the key", extra)
			}
		}
	}
}

// TestAgentVerifierLoaderIsLocalOnly: the loader refuses, on its own, a configuration that
// loadConfig would never produce: the key in another environment (ci keeps the plaintext
// bearer path, so only this check and wim stand there), without the explicit bearer path, or
// next to a service identity. wim refuses the bundles outside local whatever both say.
func TestAgentVerifierLoaderIsLocalOnly(t *testing.T) {
	k := newAgentKeys(t)
	if v, err := newAgentVerifier(config{environment: "local", plaintextBearer: true}); v != nil || err != nil {
		t.Fatalf("no key: %v %v", v, err)
	}
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap", "prod", "", "Local"} {
		for _, bearer := range []bool{true, false} {
			cfg := k.config()
			cfg.environment, cfg.plaintextBearer = environment, bearer
			// The loader's own refusal, before wim is asked.
			if v, err := newAgentVerifier(cfg); v != nil || !errors.Is(err, errAgentIdentityNotLocal) {
				t.Fatalf("environment %q (bearer %v): verifier %v, err %v", environment, bearer, v, err)
			}
		}
		td := spiffeid.RequireTrustDomainFromString(agentTD)
		if bundles, err := wim.LocalIssuerBundles(environment, td, &k.private.PublicKey); bundles != nil || err == nil {
			t.Fatalf("environment %q: wim built the local issuer bundles", environment)
		}
	}
	for name, mutate := range map[string]func(*config){
		"bearer_path_off":   func(c *config) { c.plaintextBearer = false },
		"service_allowlist": func(c *config) { c.services = &serviceAllowlist{} },
		"spiffe_socket":     func(c *config) { c.spiffeSocket = "/run/spire/agent.sock" },
		"service_listener":  func(c *config) { c.serviceAddr = "0.0.0.0:8444" },
		"no_trust_domain":   func(c *config) { c.agents.trustDomain = spiffeid.TrustDomain{} },
		"no_issuer":         func(c *config) { c.agents.issuer = "" },
		"fake_issuer":       func(c *config) { c.agents.issuer = wim.FakeIssuerURI },
	} {
		cfg := k.config()
		mutate(&cfg)
		if v, err := newAgentVerifier(cfg); v != nil || err == nil {
			t.Fatalf("%s: a verifier was built", name)
		}
	}
	if agentAudience != "control-api" {
		t.Fatalf("audience = %q", agentAudience)
	}
}

// TestAgentRoutesAreExactlySix pins the allowlist (the three approval routes, start and
// end of the agent's own attached run and, the chat completions route) and that each entry
// is a route template the human chain mounts (a renamed route cannot leave a dead or a widened entry).
func TestAgentRoutesAreExactlySix(t *testing.T) {
	want := []string{"GET /v1/approvals/{id}", "GET /v1/approvals/{id}/result", "POST /v1/agents/{id}/runs", "POST /v1/agents/{id}/runs/{run}/end",
		"POST /v1/approvals", "POST /v1/chat/completions"}
	var got []string
	for route, allowed := range agentRoutes {
		if !allowed {
			t.Fatalf("agentRoutes holds a false entry: %s", route)
		}
		got = append(got, route)
	}
	sort.Strings(got)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("agentRoutes = %v, want exactly %v", got, want)
	}
	human := humanRouteTemplates()
	for _, route := range want {
		if !human[route] {
			t.Fatalf("%s is not mounted on the human chain", route)
		}
	}
	// The agent role is not an RBAC role and holds no capability.
	if rbacRoles[agentRole] {
		t.Fatalf("%q is an RBAC role", agentRole)
	}
	for _, capability := range []string{"dataset.read", "dataset.write", "review.submit", "adjudication.publish", "agent.manage", "audit.read",
		"entitlement.manage", "kill.manage", "break_glass.approve_beyond_cap", ""} {
		if rbac.Allowed(agentRole, capability) {
			t.Fatalf("rbac allows %q for the agent role", capability)
		}
	}
}

// TestAgentBearerRouteTable: with a valid agent token, every route of the mount inventory
// (so a route added later is covered without touching this test), and the routes the mux
// registers outside it, is refused with 403 before any module runs, except exactly the routes
// of agentRoutes: the three approval routes reach their unconfigured group, and the two run
// routes the agent module, which refuses another agent's path as not found. Public
// routes and routes that authenticate themselves give an agent token nothing. A human session
// reaches the same composition (control).
func TestAgentBearerRouteTable(t *testing.T) {
	k := newAgentKeys(t)
	comp, _ := agentComposition(t, k, nil)
	token := k.mint(t, "control-api", tenantA, agentA, 5*time.Minute)

	seenAllowed := map[string]bool{}
	total := 0
	for _, e := range mountInventory {
		for _, pattern := range e.Routes {
			total++
			method, path := concrete(pattern)
			w := do(comp.handler, bearerRequest(method, path, `{}`, token))
			switch e.Chain {
			case chainHuman:
				if agentRoutes[pattern] {
					seenAllowed[pattern] = true
					if strings.HasPrefix(pattern, "POST /v1/agents/") {
						// Admitted to the agent module, which binds the path agent to the token's: the
						// path holds another id, so the module's own 404 (not the mux's, not the guard's).
						if w.Code != http.StatusNotFound || errorBody(t, w)["message"] != "not found" || errorBody(t, w)["code"] != "ERROR_CODE_V1_NOT_FOUND" {
							t.Fatalf("%s with an agent token = %d %s, want the agent module's 404", pattern, w.Code, w.Body.String())
						}
						continue
					}
					// Admitted: past authentication and the guard, to the unconfigured group.
					if w.Code != http.StatusServiceUnavailable {
						t.Fatalf("%s with an agent token = %d %s, want 503 from the group itself", pattern, w.Code, w.Body.String())
					}
					continue
				}
				if w.Code != http.StatusForbidden || errorBody(t, w)["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" {
					t.Fatalf("%s (%s) with an agent token = %d %s, want 403", pattern, e.Constructor, w.Code, w.Body.String())
				}
			default:
				// No authentication of ours runs here: the token changes nothing, and the
				// answer is never a success an anonymous caller would not get.
				anon := do(comp.handler, httptest.NewRequest(method, path, strings.NewReader(`{}`)))
				if w.Code != anon.Code && !(e.Chain == chainOwnAuth && w.Code == http.StatusUnauthorized) {
					t.Fatalf("%s (%s) with an agent token = %d, anonymous = %d", pattern, e.Constructor, w.Code, anon.Code)
				}
				if e.Chain == chainOwnAuth && w.Code/100 == 2 {
					t.Fatalf("%s accepted an agent token", pattern)
				}
			}
		}
	}
	if len(seenAllowed) != len(agentRoutes) || total < 120 {
		t.Fatalf("allowed routes seen = %v of %d inventory routes", seenAllowed, total)
	}
	// Routes the mux registers outside the inventory.
	if w := do(comp.handler, bearerRequest(http.MethodGet, "/api/v1/packs", "", token)); w.Code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/packs with an agent token = %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/healthz", "/metrics", "/v1/definitely-absent", "/"} {
		anon := do(comp.handler, httptest.NewRequest(http.MethodGet, path, nil))
		if w := do(comp.handler, bearerRequest(http.MethodGet, path, "", token)); w.Code != anon.Code {
			t.Fatalf("%s with an agent token = %d, anonymous = %d", path, w.Code, anon.Code)
		}
	}
	// The allowed templates with another method are not the allowed routes.
	for _, probe := range [][2]string{{"HEAD", "/v1/approvals/" + agentA}, {"HEAD", "/v1/approvals/" + agentA + "/result"},
		{"PUT", "/v1/approvals/" + agentA}, {"DELETE", "/v1/approvals/" + agentA}, {"PATCH", "/v1/approvals/" + agentA},
		{"POST", "/v1/approvals/" + agentA + "/result"}, {"PUT", "/v1/approvals"}, {"DELETE", "/v1/approvals"},
		{"GET", "/v1/approvals/" + agentA + "/result/x"}, {"GET", "/v1/approvals/" + agentA + "/"}, {"POST", "/v1/approvals/"},
		{"GET", "/v1/agents/" + agentA + "/runs"}, {"PUT", "/v1/agents/" + agentA + "/runs"}, {"POST", "/v1/agents/" + agentA + "/runs/" + agentA}} {
		w := do(comp.handler, bearerRequest(probe[0], probe[1], `{}`, token))
		if w.Code/100 == 2 || w.Code == http.StatusServiceUnavailable {
			t.Fatalf("%s %s with an agent token reached a group: %d", probe[0], probe[1], w.Code)
		}
	}
	// Control: the composition serves these routes to a human of the same tenant.
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/approvals", "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("human GET /v1/approvals = %d (the group should answer 503 here)", w.Code)
	}
	// A pack that is off: the admitted routes stay an indistinguishable 404, everything else 403.
	off, _, _ := testComposition(t, func(d *deps) { d.cfg = k.config(); d.agents = k.verifier(t) })
	for pattern := range agentRoutes {
		method, path := concrete(pattern)
		if w := do(off.handler, bearerRequest(method, path, `{}`, token)); w.Code != http.StatusNotFound {
			t.Fatalf("%s with its pack off = %d", pattern, w.Code)
		}
	}
	if w := do(off.handler, bearerRequest(http.MethodGet, "/v1/approvals", "", token)); w.Code != http.StatusForbidden {
		t.Fatalf("a refused route with its pack off = %d, want 403 (the guard runs before the pack gate)", w.Code)
	}
}

// rejectedAgentTokens is every wrong credential: each must be 401.
func rejectedAgentTokens(t *testing.T, k *agentKeys) map[string]string {
	t.Helper()
	now := time.Now()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(mutate func(map[string]any)) map[string]any {
		claims := agentClaims("control-api", tenantA, agentA, now, 5*time.Minute)
		mutate(claims)
		return claims
	}
	kid, err := wim.LocalIssuerKeyID(&k.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	valid := agentClaims("control-api", tenantA, agentA, now, 5*time.Minute)
	hsSigning := agentSegment(t, map[string]any{"alg": "HS256", "kid": kid, "typ": "JWT"}) + "." + agentSegment(t, valid)
	mac := hmac.New(sha256.New, k.pubPEM)
	mac.Write([]byte(hsSigning))
	fake, err := wim.NewFakeIssuer("local", spiffeid.RequireTrustDomainFromString(agentTD), "control-api", nil)
	if err != nil {
		t.Fatal(err)
	}
	fakeToken, err := fake.Mint(wim.WorkloadID{TenantID: tenantA, AgentID: agentA}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	good := k.sign(t, k.private, valid)
	parts := strings.Split(good, ".")
	return map[string]string{
		// The token the same agent holds for the Tool Gateway.
		"wrong_audience_tool_gw": k.mint(t, "tool-gw", tenantA, agentA, 5*time.Minute),
		"two_audiences":          k.sign(t, k.private, with(func(c map[string]any) { c["aud"] = []string{"control-api", "tool-gw"} })),
		"no_audience":            k.sign(t, k.private, with(func(c map[string]any) { delete(c, "aud") })),
		"wrong_issuer":           k.sign(t, k.private, with(func(c map[string]any) { c["iss"] = "https://spire.platform.local" })),
		"no_issuer":              k.sign(t, k.private, with(func(c map[string]any) { delete(c, "iss") })),
		"wrong_key":              k.sign(t, other, valid),
		"expired":                k.sign(t, k.private, agentClaims("control-api", tenantA, agentA, now.Add(-10*time.Minute), 9*time.Minute)),
		"lifetime_901s":          k.sign(t, k.private, agentClaims("control-api", tenantA, agentA, now, 901*time.Second)),
		"not_yet_valid":          k.sign(t, k.private, agentClaims("control-api", tenantA, agentA, now.Add(10*time.Minute), 5*time.Minute)),
		"alg_none":               agentSegment(t, map[string]any{"alg": "none", "kid": kid, "typ": "JWT"}) + "." + agentSegment(t, valid) + ".",
		"alg_hs256":              hsSigning + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
		"other_tenant_claim":     k.sign(t, k.private, with(func(c map[string]any) { c["tenant_id"] = tenantB })),
		"foreign_trust_domain":   k.sign(t, k.private, with(func(c map[string]any) { c["sub"] = "spiffe://foreign.example/tenant/" + tenantA + "/agent/" + agentA })),
		"not_an_agent":           k.sign(t, k.private, with(func(c map[string]any) { c["sub"] = "spiffe://" + agentTD + "/ns/platform/sa/worker-temporal" })),
		"a_user_path": k.sign(t, k.private, with(func(c map[string]any) {
			c["sub"] = "spiffe://" + agentTD + "/tenant/" + tenantA + "/user/" + principalA
		})),
		"agent_with_extra_path": k.sign(t, k.private, with(func(c map[string]any) {
			c["sub"] = "spiffe://" + agentTD + "/tenant/" + tenantA + "/agent/" + agentA + "/admin"
		})),
		"fake_issuer_token":       fakeToken,
		"tampered_signature":      parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])),
		"tampered_claims":         parts[0] + "." + agentSegment(t, with(func(c map[string]any) { c["sub"] = "spiffe://" + agentTD + "/tenant/" + tenantB + "/agent/" + agentA })) + "." + parts[2],
		"not_a_jwt":               "opaque-static-key",
		"empty_segments":          "..",
		"oversized":               strings.Repeat("a", 9000) + "." + parts[1] + "." + parts[2],
		"embedded_space":          parts[0] + "." + parts[1] + ". " + parts[2],
		"session_id_as_bearer":    sessionA,
		"signed_for_mock_headers": k.sign(t, k.private, with(func(c map[string]any) { c["role"] = "admin"; c["sub"] = "admin" })),
	}
}

// TestAgentBearerRejected: each wrong credential is 401 on an allowed route and on a refused
// one (never a 403, which would confirm the token was read as an agent's); a valid token is
// admitted; malformed Authorization headers are 401.
func TestAgentBearerRejected(t *testing.T) {
	k := newAgentKeys(t)
	comp, _ := agentComposition(t, k, nil)
	routes := [][2]string{{"POST", "/v1/approvals"}, {"GET", "/v1/approvals/" + agentA}, {"GET", "/v1/approvals/" + agentA + "/result"}, {"GET", "/v1/approvals"}, {"GET", "/v1/tools"}}
	for name, token := range rejectedAgentTokens(t, k) {
		t.Run(name, func(t *testing.T) {
			for _, route := range routes {
				w := do(comp.handler, bearerRequest(route[0], route[1], `{}`, token))
				if w.Code != http.StatusUnauthorized || errorBody(t, w)["code"] != "ERROR_CODE_V1_UNAUTHENTICATED" {
					t.Fatalf("%s %s = %d %s, want 401", route[0], route[1], w.Code, w.Body.String())
				}
				if strings.Contains(w.Body.String(), "eyJ") {
					t.Fatalf("the response echoes the token")
				}
			}
		})
	}
	good := k.mint(t, "control-api", tenantA, agentA, 5*time.Minute)
	if w := do(comp.handler, bearerRequest("GET", "/v1/approvals/"+agentA, "", good)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("valid token = %d %s", w.Code, w.Body.String())
	}
	// The longest lifetime the verifier takes is exactly 900 s.
	edge := k.sign(t, k.private, agentClaims("control-api", tenantA, agentA, time.Now(), 900*time.Second))
	if w := do(comp.handler, bearerRequest("GET", "/v1/approvals/"+agentA, "", edge)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("900 s token = %d", w.Code)
	}
	for name, header := range map[string][]string{
		"lowercase_scheme": {"bearer " + good}, "basic": {"Basic " + good}, "no_scheme": {good}, "empty_bearer": {"Bearer "},
		"double_space": {"Bearer  " + good}, "trailing_space": {"Bearer " + good + " "}, "two_headers": {"Bearer " + good, "Bearer " + good},
		"two_tokens_one_header": {"Bearer " + good + ", Bearer " + good}, "tab": {"Bearer\t" + good},
	} {
		r := httptest.NewRequest("GET", "/v1/approvals/"+agentA, nil)
		for _, value := range header {
			r.Header.Add("Authorization", value)
		}
		if w := do(comp.handler, r); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d", name, w.Code)
		}
	}
	// Another verifier's key, trust domain or issuer does not accept this key's tokens.
	for name, mutate := range map[string]func(*deps){
		"another_key": func(d *deps) { d.agents = newAgentKeys(t).verifier(t) },
		"another_issuer": func(d *deps) {
			c := k.config()
			c.agents.issuer = "https://other-issuer"
			d.agents, _ = newAgentVerifier(c)
		},
		"another_trust_domain": func(d *deps) {
			c := k.config()
			c.agents.trustDomain = spiffeid.RequireTrustDomainFromString("other.local")
			d.agents, _ = newAgentVerifier(c)
		},
		"no_verifier":     func(d *deps) { d.agents = nil },
		"bearer_path_off": func(d *deps) { d.cfg.plaintextBearer = false },
		"with_a_service_verifier": func(d *deps) {
			d.services = &serviceVerifier{bundles: &lazyBundles{}, issuer: agentIssuerName, allow: map[string]serviceGrant{}}
		},
	} {
		other, _ := agentComposition(t, k, mutate)
		if w := do(other.handler, bearerRequest("GET", "/v1/approvals/"+agentA, "", good)); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: a valid token of this key = %d", name, w.Code)
		}
	}
}

// TestAgentBearerIsTheOnlyIdentity: the principal is exactly the token's tenant and agent as
// an AGENT with no role, whatever else the request claims; a token that arrives with a
// session cookie, a mock header or the service tenant header is 401 (never the other
// identity, never a mix); a mock or session request without a bearer is unchanged.
func TestAgentBearerIsTheOnlyIdentity(t *testing.T) {
	k := newAgentKeys(t)
	v := k.verifier(t)
	token := k.mint(t, "control-api", tenantA, agentA, 5*time.Minute)
	r := bearerRequest("POST", "/v1/approvals?tenant="+tenantB, `{"tenant_id":"`+tenantB+`","principal_id":"`+principalA+`"}`, token)
	r.Header.Set("X-Forwarded-User", principalA)
	r.Header.Set("X-Tenant-Id", tenantB)
	got, ok := v.identify(r)
	want := verified{TenantID: tenantA, PrincipalID: agentA, Role: "agent", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Agent: true}
	if !ok || got != want {
		t.Fatalf("identity = %+v (%v), want %+v", got, ok, want)
	}
	if got.CSRF != "" || got.Mock || got.Service != nil {
		t.Fatalf("an agent carries another identity's marks: %+v", got)
	}
	// Another tenant's agent is that tenant's principal, nothing else.
	if other, ok := v.identify(bearerRequest("GET", "/v1/approvals/"+agentA, "", k.mint(t, "control-api", tenantB, agentA, time.Minute))); !ok || other.TenantID != tenantB {
		t.Fatalf("tenant B token = %+v", other)
	}

	comp, _ := agentComposition(t, k, func(d *deps) { d.cfg.local = true })
	path := "/v1/approvals/" + agentA
	combos := map[string]func(*http.Request){
		"session_cookie":  func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA}) },
		"unknown_session": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "nope"}) },
		"mock_tenant":     func(r *http.Request) { r.Header.Set(localTenantHeader, tenantA) },
		"mock_principal":  func(r *http.Request) { r.Header.Set(localPrincipalHeader, principalA) },
		"mock_role":       func(r *http.Request) { r.Header.Set(localRoleHeader, "admin") },
		"empty_mock_role": func(r *http.Request) { r.Header.Set(localRoleHeader, "") },
		"service_tenant":  func(r *http.Request) { r.Header.Set(serviceTenantHeader, tenantB) },
		"full_mock_admin": func(r *http.Request) {
			r.Header.Set(localTenantHeader, tenantA)
			r.Header.Set(localPrincipalHeader, principalA)
			r.Header.Set(localRoleHeader, "admin")
		},
		"full_mock_other_tenant": func(r *http.Request) {
			r.Header.Set(localTenantHeader, tenantB)
			r.Header.Set(localPrincipalHeader, principalA)
			r.Header.Set(localRoleHeader, "admin")
		},
	}
	for name, add := range combos {
		for _, route := range [][2]string{{"GET", path}, {"GET", "/v1/approvals"}, {"POST", "/v1/kill"}} {
			r := bearerRequest(route[0], route[1], `{}`, token)
			add(r)
			if w := do(comp.handler, r); w.Code != http.StatusUnauthorized {
				t.Fatalf("%s on %s %s = %d %s, want 401", name, route[0], route[1], w.Code, w.Body.String())
			}
		}
		if _, ok := v.identify(func() *http.Request { r := bearerRequest("GET", path, "", token); add(r); return r }()); ok {
			t.Fatalf("%s: identify accepted a combined credential", name)
		}
	}
	// A bad bearer never falls back to the mock identity it arrived with.
	r = bearerRequest("GET", "/v1/approvals", "", "not-a-token")
	r.Header.Set(localTenantHeader, tenantA)
	r.Header.Set(localPrincipalHeader, principalA)
	r.Header.Set(localRoleHeader, "admin")
	if w := do(comp.handler, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer with mock headers = %d", w.Code)
	}
	// Unchanged: the mock identity and the session, without a bearer.
	r = httptest.NewRequest("GET", "/v1/approvals", nil)
	r.Header.Set(localTenantHeader, tenantA)
	r.Header.Set(localPrincipalHeader, principalA)
	r.Header.Set(localRoleHeader, "admin")
	if w := do(comp.handler, r); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("mock admin = %d", w.Code)
	}
	if w := do(comp.handler, sessionRequest("GET", "/v1/approvals", "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("session = %d", w.Code)
	}
	// An unsafe method: the agent has no CSRF token and needs none (bearer only); a session
	// without one is still refused.
	if w := do(comp.handler, bearerRequest("POST", "/v1/approvals", `{}`, token)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("agent POST = %d", w.Code)
	}
	if w := do(comp.handler, sessionRequest("POST", "/v1/approvals", `{}`, "")); w.Code != http.StatusForbidden {
		t.Fatalf("session POST without CSRF = %d", w.Code)
	}
}

// TestAgentGuard: the guard keys on the principal, by either mark, and on the route template
// with its own method; any other principal passes untouched.
func TestAgentGuard(t *testing.T) {
	reached := 0
	guarded := agentGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached++; w.WriteHeader(http.StatusNoContent) }))
	serve := func(v verified, method, pattern string) int {
		r := httptest.NewRequest(method, "/x", nil)
		r.Pattern = pattern
		w := httptest.NewRecorder()
		guarded.ServeHTTP(w, r.WithContext(withVerified(r.Context(), v)))
		return w.Code
	}
	agentType := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
	for _, v := range []verified{{Agent: true, PrincipalType: agentType}, {Agent: true}, {PrincipalType: agentType},
		{Agent: true, Role: "admin"}, {PrincipalType: agentType, Role: "admin", Mock: true}} {
		for _, tc := range []struct {
			method, pattern string
			want            int
		}{
			{"POST", "POST /v1/approvals", 204}, {"GET", "GET /v1/approvals/{id}", 204}, {"GET", "GET /v1/approvals/{id}/result", 204},
			{"HEAD", "GET /v1/approvals/{id}", 403}, {"GET", "POST /v1/approvals", 403}, {"POST", "GET /v1/approvals/{id}", 403},
			{"GET", "GET /v1/approvals", 403}, {"GET", "GET /v1/approvals/{id}/arguments", 403}, {"POST", "POST /v1/approvals/{id}/approve", 403},
			{"GET", "", 403}, {"GET", "/", 403}, {"GET", "GET /api/v1/packs", 403}, {"GET", "GET /v1/approvals/{id} ", 403},
			{"GET", "/v1/approvals/{id}", 403},
			// the start and end of the agent's own run; no other agent registry route.
			{"POST", "POST /v1/agents/{id}/runs", 204}, {"POST", "POST /v1/agents/{id}/runs/{run}/end", 204},
			{"GET", "GET /v1/agents/{id}/runs/{run}", 403}, {"GET", "POST /v1/agents/{id}/runs", 403}, {"POST", "POST /v1/agents/{id}/versions", 403},
		} {
			if got := serve(v, tc.method, tc.pattern); got != tc.want {
				t.Fatalf("%+v %s %q = %d, want %d", v, tc.method, tc.pattern, got, tc.want)
			}
		}
	}
	before := reached
	for _, v := range []verified{{Role: "admin"}, {Mock: true, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		{Service: &serviceCaller{}, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE}, {}} {
		if got := serve(v, "POST", "POST /v1/kill"); got != 204 {
			t.Fatalf("non-agent %+v = %d", v, got)
		}
	}
	if reached != before+4 {
		t.Fatalf("non-agent requests reached the handler %d times", reached-before)
	}
}

// TestAgentPrincipalInModuleActors: the bridge gives hitl and the agent registry the agent's
// principal type (what their route rules key on; for the agent registry) and every
// module the role that holds nothing.
func TestAgentPrincipalInModuleActors(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/approvals", nil)
	r.Header.Set("Idempotency-Key", "k-1")
	v := verified{TenantID: tenantA, PrincipalID: agentA, Role: agentRole, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Agent: true}
	b, err := newBridged(r.Context(), v, r, "local")
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := bindActors(r.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	values := contextValues(ctx)
	actor, ok := values["github.com/pingalert/agent-guard/internal/modules/governance/hitl.Actor"]
	if !ok {
		t.Fatal("no hitl actor")
	}
	// Read by reflection (contextValues walks unexported context fields); the type is hitl's.
	if actor.Type() != reflect.TypeOf(hitl.Actor{}) || platformv1.PrincipalTypeV1(actor.FieldByName("PrincipalType").Int()) != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT ||
		actor.FieldByName("PrincipalID").String() != agentA || actor.FieldByName("Role").String() != "agent" {
		t.Fatalf("hitl actor = %v", actor)
	}
	registry, ok := values["github.com/pingalert/agent-guard/internal/modules/governance/agent.Actor"]
	if !ok {
		t.Fatal("no agent registry actor")
	}
	if registry.Type() != reflect.TypeOf(agent.Actor{}) || platformv1.PrincipalTypeV1(registry.FieldByName("PrincipalType").Int()) != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT ||
		registry.FieldByName("PrincipalID").String() != agentA {
		t.Fatalf("agent registry actor = %v", registry)
	}
	for _, name := range moduleActors {
		if role := values[name].FieldByName("Role"); role.IsValid() && role.String() != "agent" {
			t.Fatalf("%s.Role = %q", name, role.String())
		}
	}
}

// TestExtprocRefusesAgentBearer: the ext_proc listener has no agent identity.
func TestExtprocRefusesAgentBearer(t *testing.T) {
	k := newAgentKeys(t)
	_, d := agentComposition(t, k, nil)
	auth := d.extprocAuthenticator()
	if tenant, err := auth(bearerRequest("POST", "/v1/chat/completions", "", k.mint(t, "control-api", tenantA, agentA, time.Minute))); err == nil || tenant != "" {
		t.Fatalf("ext_proc accepted an agent token: %q", tenant)
	}
}
