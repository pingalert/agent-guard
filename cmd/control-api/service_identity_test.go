package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	workerID     = "spiffe://platform.agent-guard.invalid/ns/platform/sa/worker-temporal"
	testIssuer   = "https://spire.platform.agent-guard.invalid"
	goldPolicyOf = "/v1/agents"
	// svcRouteList and svcRouteItem are the governance routes the service tests allowlist (the
	// review gold routes they used left with the data plane).
	svcRouteList = "GET /v1/agents"
	svcRouteItem = "GET /v1/agents/{id}"
)

// svidMinter signs JWT-SVIDs (ES256) for a test trust domain.
type svidMinter struct {
	key    *ecdsa.PrivateKey
	kid    string
	bundle *jwtbundle.Bundle
}

func newSVIDMinter(t *testing.T) *svidMinter {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	td := spiffeid.RequireTrustDomainFromString("platform.agent-guard.invalid")
	b := jwtbundle.New(td)
	if err := b.AddJWTAuthority("k1", &key.PublicKey); err != nil {
		t.Fatal(err)
	}
	return &svidMinter{key: key, kid: "k1", bundle: b}
}

type svidClaims struct {
	sub, iss string
	aud      []string
	iat, exp time.Time
	noIat    bool
}

func (m *svidMinter) mint(t *testing.T, c svidClaims, key *ecdsa.PrivateKey) string {
	t.Helper()
	if key == nil {
		key = m.key
	}
	enc := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	claims := map[string]any{"sub": c.sub, "aud": c.aud, "exp": c.exp.Unix(), "iss": c.iss}
	if !c.noIat {
		claims["iat"] = c.iat.Unix()
	}
	signing := enc(map[string]string{"alg": "ES256", "kid": m.kid, "typ": "JWT"}) + "." + enc(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (m *svidMinter) valid(t *testing.T) string {
	now := time.Now()
	return m.mint(t, svidClaims{sub: workerID, iss: testIssuer, aud: []string{serviceAudience}, iat: now.Add(-time.Minute), exp: now.Add(5 * time.Minute)}, nil)
}

// bearerGrants is the v2 allowlist grant of the worker (review-read: the two agent GET routes).
func bearerGrants(t *testing.T) map[string]serviceGrant {
	t.Helper()
	return mustAllowlist(t, svcAllowlistJSON(false)).callers
}

// bearerServiceVerifier is the development-only JWT-SVID verifier for the worker.
func bearerServiceVerifier(t *testing.T, m *svidMinter) *serviceVerifier {
	t.Helper()
	return &serviceVerifier{bundles: m.bundle, issuer: testIssuer, allow: bearerGrants(t)}
}

// serviceComposition composes the human listener with the bearer path enabled (an explicit
// local/ci environment).
func serviceComposition(t *testing.T, m *svidMinter) (*composition, *entDriver) {
	t.Helper()
	comp, _, ents := testComposition(t, func(d *deps) {
		d.cfg.environment, d.cfg.plaintextBearer = "ci", true
		d.services = bearerServiceVerifier(t, m)
	})
	return comp, ents
}

func serviceRequest(method, path, token, tenant string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if tenant != "" {
		r.Header.Set(serviceTenantHeader, tenant)
	}
	return r
}

// TestServiceIdentityRefusals: unknown ID, wrong audience, wrong issuer, lifetime > 900s,
// expired, unknown signing key, malformed bearer or a missing/invalid tenant header are 401.
func TestServiceIdentityRefusals(t *testing.T) {
	m := newSVIDMinter(t)
	comp, ents := serviceComposition(t, m)
	ents.set(tenantA, "agp.core", "enabled")
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	good := svidClaims{sub: workerID, iss: testIssuer, aud: []string{serviceAudience}, iat: now.Add(-time.Minute), exp: now.Add(5 * time.Minute)}
	with := func(f func(*svidClaims)) svidClaims { c := good; f(&c); return c }
	cases := map[string]struct {
		token, tenant string
	}{
		"unknown SPIFFE ID":        {m.mint(t, with(func(c *svidClaims) { c.sub = workerID + "-x" }), nil), tenantA},
		"prefix of an allowed ID":  {m.mint(t, with(func(c *svidClaims) { c.sub = "spiffe://platform.agent-guard.invalid/ns/platform" }), nil), tenantA},
		"wrong audience":           {m.mint(t, with(func(c *svidClaims) { c.aud = []string{"tool-gw"} }), nil), tenantA},
		"extra audience":           {m.mint(t, with(func(c *svidClaims) { c.aud = []string{serviceAudience, "tool-gw"} }), nil), tenantA},
		"wrong issuer":             {m.mint(t, with(func(c *svidClaims) { c.iss = "https://evil" }), nil), tenantA},
		"lifetime over 900s":       {m.mint(t, with(func(c *svidClaims) { c.iat = now.Add(-time.Minute); c.exp = now.Add(15 * time.Minute) }), nil), tenantA},
		"no iat":                   {m.mint(t, with(func(c *svidClaims) { c.noIat = true }), nil), tenantA},
		"expired":                  {m.mint(t, with(func(c *svidClaims) { c.iat = now.Add(-10 * time.Minute); c.exp = now.Add(-time.Minute) }), nil), tenantA},
		"unknown signing key":      {m.mint(t, good, other), tenantA},
		"malformed bearer":         {"not-a-jwt", tenantA},
		"missing tenant header":    {m.valid(t), ""},
		"non-canonical tenant hdr": {m.valid(t), "tenant-a"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, tc.token, tc.tenant))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
			}
		})
	}
	// Control: a valid SVID passes authentication and the route guard (the fake DB then
	// refuses the audit write, so the read fails closed with 503 instead of being served).
	if w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("valid SVID = %d %s", w.Code, w.Body.String())
	}
	// No allowlist configured: every bearer is 401.
	plain, _, _ := testComposition(t, func(d *deps) { d.cfg.environment, d.cfg.plaintextBearer = "ci", true })
	if w := do(plain.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA)); w.Code != http.StatusUnauthorized {
		t.Fatalf("bearer without allowlist = %d", w.Code)
	}
}

// TestServiceTenantHeaderBounded: the tenant header is honored only for an allowlisted
// service, only on its allowlist group's two GET routes (403 elsewhere, after Pack: 404 when the pack is
// off); a human session sending it has it ignored.
func TestServiceTenantHeaderBounded(t *testing.T) {
	m := newSVIDMinter(t)
	comp, ents := serviceComposition(t, m)
	token := m.valid(t)
	// Pack off for the tenant: 404 before the service guard.
	if w := do(comp.handler, serviceRequest(http.MethodGet, "/v1/tools", token, tenantA)); w.Code != http.StatusNotFound {
		t.Fatalf("pack off = %d", w.Code)
	}
	ents.set(tenantA, "agp.core", "enabled")
	ents.set(tenantA, "agp.tools", "enabled")
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/tools"},
		{http.MethodPost, goldPolicyOf},
		{http.MethodGet, "/v1/agent-runs"},
		{http.MethodGet, "/v1/tools/files.copy"},
		{http.MethodPost, "/v1/agents/01900000-0000-7000-8000-0000000000c1/versions"},
	} {
		if w := do(comp.handler, serviceRequest(tc.method, tc.path, token, tenantA)); w.Code != http.StatusForbidden {
			t.Fatalf("service %s %s = %d", tc.method, tc.path, w.Code)
		}
	}
	for _, path := range []string{goldPolicyOf, "/v1/agents/01900000-0000-7000-8000-0000000000c1"} {
		if w := do(comp.handler, serviceRequest(http.MethodGet, path, token, tenantA)); w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized {
			t.Fatalf("allowed service route %s = %d", path, w.Code)
		}
	}
	// A human session with the header: tenant comes from the session. tenantB has every
	// pack off, tenantA has dep.studio on, so reaching past Pack proves the header was ignored.
	r := sessionRequest(http.MethodGet, "/v1/agent-runs", "", "")
	r.Header.Set(serviceTenantHeader, tenantB)
	if w := do(comp.handler, r); w.Code == http.StatusNotFound || w.Code == http.StatusUnauthorized {
		t.Fatalf("human request used the service tenant header: %d", w.Code)
	}
	ents.set(tenantA, "agp.core", "off")
	r = sessionRequest(http.MethodGet, "/v1/agent-runs", "", "")
	r.Header.Set(serviceTenantHeader, tenantB)
	ents.set(tenantB, "agp.core", "enabled")
	if w := do(comp.handler, r); w.Code != http.StatusNotFound {
		t.Fatalf("human request must stay in its session tenant (pack off there): %d", w.Code)
	}
}

// TestPlaintextBearerRefusedInCluster ((iii)): outside local/ci a valid, allowlisted
// JWT-SVID bearer on the plain-HTTP human listener is 401 and counted; sessions are unchanged.
func TestPlaintextBearerRefusedInCluster(t *testing.T) {
	m := newSVIDMinter(t)
	dir := t.TempDir()
	v2 := writeFile(t, dir, "v2.json", svcAllowlistJSON(false))
	for _, env := range []string{"staging", "prod-saas", "prod", "dedicated", "hybrid-control", "hybrid-dp"} {
		t.Run(env, func(t *testing.T) {
			cfg, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, "CONTROL_API_SPIFFE_SOCKET": "/s",
				"CONTROL_API_SPIFFE_JWT_ISSUER": testIssuer, "CONTROL_API_SERVICE_ALLOWLIST_FILE": v2}))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.plaintextBearer {
				t.Fatalf("%s enabled the plaintext bearer path", env)
			}
			comp, d, ents := testComposition(t, func(d *deps) {
				d.cfg.environment, d.cfg.plaintextBearer = cfg.environment, cfg.plaintextBearer
				// Even with a verifier wired (it never is outside local/ci), the bearer is refused.
				d.services = bearerServiceVerifier(t, m)
			})
			ents.set(tenantA, "agp.core", "enabled")
			w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("bearer in %s = %d %s", env, w.Code, w.Body.String())
			}
			if metricValue(t, d.metrics, "control_api_service_plaintext_refused_total", "", "") != 1 {
				t.Fatal("plaintext refusal not counted")
			}
			// Sessions are unaffected.
			if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/agent-runs", "", "")); w.Code == http.StatusUnauthorized {
				t.Fatalf("session refused in %s", env)
			}
		})
	}
}

// TestPlaintextBearerLocalOnly: with CONTROL_API_ENVIRONMENT explicitly local or ci
// the bearer path is served as before and nothing is counted.
func TestPlaintextBearerLocalOnly(t *testing.T) {
	m := newSVIDMinter(t)
	dir := t.TempDir()
	v1 := writeFile(t, dir, "v2.json", svcAllowlistJSON(false))
	for _, env := range []string{"local", "ci"} {
		t.Run(env, func(t *testing.T) {
			cfg, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, "CONTROL_API_SPIFFE_SOCKET": "/s",
				"CONTROL_API_SPIFFE_JWT_ISSUER": testIssuer, "CONTROL_API_SERVICE_ALLOWLIST_FILE": v1}))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.plaintextBearer || cfg.services == nil {
				t.Fatalf("%s: bearer %v services %+v", env, cfg.plaintextBearer, cfg.services)
			}
			comp, d, ents := testComposition(t, func(d *deps) {
				d.cfg.environment, d.cfg.plaintextBearer = cfg.environment, cfg.plaintextBearer
				d.services = &serviceVerifier{bundles: m.bundle, issuer: testIssuer, allow: cfg.services.callers}
			})
			ents.set(tenantA, "agp.core", "enabled")
			// Authenticated and route-allowed; the fake DB then refuses the audit (503).
			if w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA)); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("bearer in %s = %d %s", env, w.Code, w.Body.String())
			}
			if metricValue(t, d.metrics, "control_api_service_plaintext_refused_total", "", "") != 0 {
				t.Fatal("served bearer counted as refused")
			}
		})
	}
	// local/ci with the bearer path still needs the issuer.
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "ci", "CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v1})); err == nil {
		t.Fatal("ci allowlist without an issuer accepted")
	}
}

// TestPlaintextBearerRequiresExplicitEnvironment (m3): CONTROL_API_ENVIRONMENT unset defaults
// to local for everything else, but not for the bearer path: it is 401.
func TestPlaintextBearerRequiresExplicitEnvironment(t *testing.T) {
	m := newSVIDMinter(t)
	dir := t.TempDir()
	v1 := writeFile(t, dir, "v2.json", svcAllowlistJSON(false))
	cfg, err := loadConfig(envMap(map[string]string{"CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v1}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.environment != "local" || cfg.plaintextBearer {
		t.Fatalf("unset environment: %q bearer %v", cfg.environment, cfg.plaintextBearer)
	}
	comp, d, ents := testComposition(t, func(d *deps) {
		d.cfg.environment, d.cfg.plaintextBearer = cfg.environment, cfg.plaintextBearer
		d.services = &serviceVerifier{bundles: m.bundle, issuer: testIssuer, allow: cfg.services.callers}
	})
	ents.set(tenantA, "agp.core", "enabled")
	if w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA)); w.Code != http.StatusUnauthorized {
		t.Fatalf("bearer with environment unset = %d", w.Code)
	}
	if metricValue(t, d.metrics, "control_api_service_plaintext_refused_total", "", "") != 1 {
		t.Fatal("refusal not counted")
	}
	// The boot path never wires the JWT verifier without an explicit local/ci.
	b, err := newBoot(context.Background(), envMap(map[string]string{"CONTROL_API_SPIFFE_SOCKET": dir + "/absent.sock", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v1}))
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	if b.deps.services != nil {
		t.Fatal("JWT-SVID verifier wired without an explicit local/ci environment")
	}
}

// the service guard's audit row names each route's own resource; an allowlisted route
// the table does not name is labelled by its own path.
func TestServiceResourcePerRoute(t *testing.T) {
	for route, want := range map[string]string{
		modelgw.InjectionRoute: "injection_classify",
		svcRouteItem:           "agents",
		"GET /v1/{id}":         "service_route",
		"GET /healthz":         "service_route",
		"":                     "service_route",
	} {
		if got := serviceResource(route); got != want {
			t.Errorf("serviceResource(%q) = %q, want %q", route, got, want)
		}
	}
}
