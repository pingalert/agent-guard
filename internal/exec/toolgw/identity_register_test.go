package toolgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"gopkg.in/yaml.v3"
)

// unit tests for the workload identity registration: the SVID
// authenticator and the IdentityVerifier registered through the P4 registrar
// (RegisterIdentityVerifier), deny-before-execute for expired/foreign/static credentials,
// the recorded SPIRE 1.15.3 fixture, and the SPIRE Helm pin/topology contract. The live
// SPIRE server/agent cases are in identity_integration_test.go (build tag integration).

var platformTrustDomain = spiffeid.RequireTrustDomainFromString(wim.TrustDomainName)

// wimClock is a settable verifier clock shared by authn and the pre-execute re-check.
type wimClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(now time.Time) *wimClock { return &wimClock{now: now} }

func (c *wimClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *wimClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// spireLike is a hosted-style authority: X.509 CA + JWT key published through ordinary
// go-spiffe bundles and the SPIRE jwt_issuer, standing in for a SPIRE server in unit tests.
type spireLike struct {
	caKey  *ecdsa.PrivateKey
	ca     *x509.Certificate
	jwtKey *ecdsa.PrivateKey
	kid    string
	set    *x509bundle.Set
	jwts   *jwtbundle.Set
}

const spireIssuer = "https://spire.platform.local"

func newSpireLike(t testing.TB) *spireLike {
	t.Helper()
	caKey := ecKey(t)
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{Organization: []string{"SPIFFE"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, URIs: []*url.URL{{Scheme: "spiffe", Host: wim.TrustDomainName}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	s := &spireLike{caKey: caKey, ca: ca, jwtKey: ecKey(t), kid: "spire-jwt-1"}
	s.set = x509bundle.NewSet(x509bundle.FromX509Authorities(platformTrustDomain, []*x509.Certificate{ca}))
	jb := jwtbundle.New(platformTrustDomain)
	jb.AddJWTAuthority(s.kid, &s.jwtKey.PublicKey)
	s.jwts = jwtbundle.NewSet(jb)
	return s
}

func (s *spireLike) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return s.set.GetX509BundleForTrustDomain(td)
}

func (s *spireLike) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	return s.jwts.GetJWTBundleForTrustDomain(td)
}

func ecKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func spiffeURI(tenant, agent string) string {
	return "spiffe://platform.local/tenant/" + tenant + "/agent/" + agent
}

// jwt mints a SPIRE-style JWT-SVID (ES256, kid, iss) for tenant/agent issued at iat.
func (s *spireLike) jwt(t testing.TB, tenant, agent string, iat time.Time, ttl time.Duration) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": s.kid, "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{"sub": spiffeURI(tenant, agent), "aud": []string{"tool-gw"}, "iss": spireIssuer,
		"iat": iat.Unix(), "exp": iat.Add(ttl).Unix()})
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, sig, err := ecdsa.Sign(rand.Reader, s.jwtKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	sig.FillBytes(raw[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(raw)
}

// leaf issues an X.509-SVID (and its key) for mTLS.
func (s *spireLike) leaf(t testing.TB, tenant, agent string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key := ecKey(t)
	u, _ := url.Parse(spiffeURI(tenant, agent))
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter, URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ca, &key.PublicKey, s.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func hostedVerifier(t testing.TB, environment string, bundles wim.Bundles, clock *wimClock) *wim.Verifier {
	t.Helper()
	v, err := wim.NewVerifier(wim.Policy{Environment: environment, TrustDomain: platformTrustDomain, Audience: "tool-gw",
		Issuer: spireIssuer, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew, Now: clock.Now}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// identityHarness is the P4 harness with the workload authenticator (wrapped so the
// verified identity reaches the IdentityVerifier) and the IdentityGate registered.
type identityHarness struct {
	*harness
	auth       *WorkloadAuthenticator
	handler    http.Handler
	delegation *hookDelegation
}

// hookDelegation allows every chain; hook runs inside the check, i.e. after authn and
// immediately before the identity gate (a deterministic point to move the clock).
type hookDelegation struct {
	calls atomic.Int64
	hook  func()
}

func (d *hookDelegation) Check(context.Context, Call, *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	d.calls.Add(1)
	if d.hook != nil {
		d.hook()
	}
	return DelegationDecision{Depth: 2}, nil
}

func newIdentityHarness(t testing.TB, verifier *wim.Verifier, identityOn bool) *identityHarness {
	t.Helper()
	installTestHooks(t)
	resetP4Hooks()
	t.Cleanup(resetP4Hooks)
	auth, err := InstallWorkloadIdentity(verifier, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{caps: standardCaps(), recorder: &fakeRecorder{}, registry: prometheus.NewRegistry(), listener: newSideEffectListener(t)}
	h.executor = &listenerExecutor{url: h.listener.server.URL}
	if err = RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	delegation := &hookDelegation{}
	if err = RegisterDelegationChecker(delegation); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{Authenticator: auth, Capabilities: h.caps, Policy: allowAllPolicy(), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Registerer: h.registry, Logger: quietLogger(),
		IdentityPackEnabled: func(context.Context) bool { return identityOn }})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return &identityHarness{harness: h, auth: auth, handler: auth.Wrap(gw), delegation: delegation}
}

// invokeWith posts an invocation through handler after mutate adjusts the request.
func invokeWith(t testing.TB, handler http.Handler, body any, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func agentCall(agent, key string) map[string]any {
	env := delegatedEnvelope(agent, "dataset.read", "staging", key, aliceP)
	return invocation(env, 1, readArgs, false)
}

// TestIdentityRegisterUsesP4Hooks: identity_register.go reaches the gateway only through
// the registrar (RegisterIdentityVerifier); gateway.go, p4hooks.go,
// p4register.go, p4noop.go and cmd/tool-gw/main.go are not edited (registrar ownership),
// and a nil verifier registers nothing.
func TestIdentityRegisterUsesP4Hooks(t *testing.T) {
	resetP4Hooks()
	t.Cleanup(resetP4Hooks)
	if _, err := InstallWorkloadIdentity(nil, nil); err == nil {
		t.Fatal("nil verifier installed")
	}
	if _, ok := currentP4().identity.(noopIdentity); !ok {
		t.Fatal("a failed install registered an identity verifier")
	}
	clock := newTestClock(time.Now())
	auth, err := InstallWorkloadIdentity(hostedVerifier(t, "staging", newSpireLike(t), clock), nil)
	if err != nil || auth == nil {
		t.Fatalf("install: %v", err)
	}
	if _, ok := currentP4().identity.(IdentityGate); !ok {
		t.Fatalf("registered identity verifier = %T, want IdentityGate", currentP4().identity)
	}

	calls, idents := inspect(t, "identity_register.go")
	if !calls["RegisterIdentityVerifier"] {
		t.Fatal("identity_register.go does not call RegisterIdentityVerifier")
	}
	for _, private := range []string{"p4registry", "runP4", "p4Denied"} {
		if idents[private] {
			t.Fatalf("identity_register.go reaches into registrar internals via %s", private)
		}
	}
	for _, owned := range []string{"gateway.go", "p4hooks.go", "p4register.go", "p4noop.go", filepath.Join("..", "..", "..", "cmd", "tool-gw", "main.go")} {
		raw, err := os.ReadFile(owned)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"wim.", "shared/wim", "WorkloadAuthenticator", "IdentityGate", "InstallWorkloadIdentity"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatalf("%s references %s: workload identity must enter only through the P4 registrar", owned, marker)
			}
		}
	}
	gateway, _ := os.ReadFile("gateway.go")
	if n := bytes.Count(gateway, []byte("g.runP4(")); n != 1 {
		t.Fatalf("gateway.go has %d runP4 insertions, want exactly 1", n)
	}
	want := []string{"RegisterApprovalGate", "RegisterDelegationChecker", "RegisterIdentityVerifier", "RegisterRetryEmitter", "RegisterRiskGate"}
	if got := exportedFuncs(t, "p4register.go"); !slices.Equal(got, want) {
		t.Fatalf("p4register.go registrars = %v", got)
	}
}

func inspect(t testing.TB, file string) (calls, idents map[string]bool) {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls, idents = map[string]bool{}, map[string]bool{}
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok {
				calls[id.Name] = true
			}
		case *ast.Ident:
			idents[node.Name] = true
		}
		return true
	})
	return calls, idents
}

func exportedFuncs(t testing.TB, file string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, decl := range parsed.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && ast.IsExported(fn.Name.Name) {
			names = append(names, fn.Name.Name)
		}
	}
	slices.Sort(names)
	return names
}

// TestWorkloadIdentityDeniesBeforeExecute: with agp.identity on, a current SVID executes;
// an expired, not-yet-valid, foreign-tenant, wrong-principal or missing credential is
// refused before any side effect (401 at authn, 404 cross-tenant, 403 audited at the
// identity gate), including an SVID that expires between authn and execute.
func TestWorkloadIdentityDeniesBeforeExecute(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	h := newIdentityHarness(t, hostedVerifier(t, "staging", authority, clock), true)

	current := authority.jwt(t, tenantA, agentP4, start.Add(-time.Minute), 5*time.Minute)
	if rec := invokeWith(t, h.handler, agentCall(agentP4, "wim-ok-1"), bearer(current)); rec.Code != 200 {
		t.Fatalf("current SVID: %d %s", rec.Code, rec.Body.String())
	}
	if h.sideEffects() != 2 || h.delegation.calls.Load() != 1 {
		t.Fatalf("current SVID effects=%d delegation=%d", h.sideEffects(), h.delegation.calls.Load())
	}

	expired := authority.jwt(t, tenantA, agentP4, start.Add(-10*time.Minute), 5*time.Minute)
	future := authority.jwt(t, tenantA, agentP4, start.Add(5*time.Minute), 5*time.Minute)
	for name, mutate := range map[string]func(*http.Request){
		"expired SVID":       bearer(expired),
		"not yet valid SVID": bearer(future),
		"no credential":      nil,
		"static api key":     func(r *http.Request) { r.Header.Set("X-Api-Key", "agent-static-key-0001") },
		"static bearer key":  bearer("sk_live_0123456789abcdef"),
		"basic auth":         func(r *http.Request) { r.SetBasicAuth("agent", "static-password") },
		"two authorizations": func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+current)
			r.Header.Add("Authorization", "Bearer "+current)
		},
		"key beside svid": func(r *http.Request) { bearer(current)(r); r.Header.Set("X-Agent-Key", "static") },
	} {
		rec := invokeWith(t, h.handler, agentCall(agentP4, "wim-deny-"+strings.ReplaceAll(name, " ", "-")), mutate)
		assertErrorV1(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	}
	if h.sideEffects() != 2 || h.delegation.calls.Load() != 1 {
		t.Fatalf("a rejected credential reached the pipeline: effects=%d delegation=%d", h.sideEffects(), h.delegation.calls.Load())
	}

	// Cross-tenant: an SVID for tenant B presenting tenant A's envelope is the
	// indistinguishable 404, before capability lookup.
	foreign := authority.jwt(t, tenantB, agentP4, start, 5*time.Minute)
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(agentP4, "wim-cross-1"), bearer(foreign)), 404, "ERROR_CODE_V1_NOT_FOUND")
	// Another agent's SVID cannot act as agentP4.
	other := authority.jwt(t, tenantA, "01999999-0000-7000-8000-0000000000e8", start, 5*time.Minute)
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(agentP4, "wim-principal-1"), bearer(other)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != 2 {
		t.Fatalf("foreign identity reached execute: effects=%d", h.sideEffects())
	}

	// The SVID is valid at authn but expires before execute: the delegation checker
	// (which runs just before the identity gate) advances the clock past expiry, so the
	// IdentityVerifier re-check denies (403, audited) before any side effect.
	racing := authority.jwt(t, tenantA, agentP4, start.Add(-4*time.Minute), 5*time.Minute)
	h.delegation.hook = func() { clock.Set(start.Add(time.Minute)) }
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(agentP4, "wim-race-1"), bearer(racing)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != 2 || !slices.Contains(h.recorder.outcomes(), outcomeDenied+":workload_identity_expired") {
		t.Fatalf("expiry before execute: effects=%d records=%v", h.sideEffects(), h.recorder.outcomes())
	}
	h.delegation.hook = nil
	clock.Set(start)

	// Authenticator used without Wrap: the verified identity never reaches the gate, so an
	// agent call is denied (fail closed) rather than trusted.
	assertErrorV1(t, invokeWith(t, h.gw, agentCall(agentP4, "wim-unwrapped-1"), bearer(current)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != 2 || !slices.Contains(h.recorder.outcomes(), outcomeDenied+":workload_identity_missing") {
		t.Fatalf("unwrapped: effects=%d records=%v", h.sideEffects(), h.recorder.outcomes())
	}

	// Case-insensitive Bearer scheme and a second current SVID after rotation execute.
	rotated := authority.jwt(t, tenantA, agentP4, start, 5*time.Minute)
	if rec := invokeWith(t, h.handler, agentCall(agentP4, "wim-ok-2"), func(r *http.Request) { r.Header.Set("Authorization", "bearer "+rotated) }); rec.Code != 200 {
		t.Fatalf("rotated SVID: %d %s", rec.Code, rec.Body.String())
	}
	if h.sideEffects() != 4 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}

// TestIdentityPackOffSkipsIdentityGate: with agp.identity off the IdentityGate never runs
// (the P3 pipeline is unchanged) while authn still requires a verified SVID.
func TestIdentityPackOffSkipsIdentityGate(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	h := newIdentityHarness(t, hostedVerifier(t, "staging", authority, clock), false)
	current := authority.jwt(t, tenantA, agentP4, start, 5*time.Minute)
	if rec := invokeWith(t, h.gw, agentCall(agentP4, "wim-off-1"), bearer(current)); rec.Code != 200 {
		t.Fatalf("pack off: %d %s", rec.Code, rec.Body.String())
	}
	if h.delegation.calls.Load() != 0 || h.sideEffects() != 2 {
		t.Fatalf("pack off ran P4: delegation=%d effects=%d", h.delegation.calls.Load(), h.sideEffects())
	}
	expired := authority.jwt(t, tenantA, agentP4, start.Add(-10*time.Minute), 5*time.Minute)
	assertErrorV1(t, invokeWith(t, h.gw, agentCall(agentP4, "wim-off-2"), bearer(expired)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if h.sideEffects() != 2 {
		t.Fatalf("expired SVID executed with pack off: %d", h.sideEffects())
	}
}

// TestX509SVIDOverMTLS: an X.509-SVID presented as the TLS client certificate is the
// workload credential; an expired or foreign-CA certificate is 401 before execute, and a
// TLS peer plus an Authorization header is ambiguous (401).
func TestX509SVIDOverMTLS(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	h := newIdentityHarness(t, hostedVerifier(t, "dedicated", authority, clock), true)
	server := httptest.NewUnstartedServer(h.handler)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)

	call := func(cert tls.Certificate, key string, extra func(*http.Request)) int {
		t.Helper()
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}}
		raw, _ := json.Marshal(agentCall(agentP4, key))
		req, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/tool-gateway/invoke", bytes.NewReader(raw))
		if extra != nil {
			extra(req)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		client.CloseIdleConnections()
		return resp.StatusCode
	}
	current := authority.leaf(t, tenantA, agentP4, start.Add(-time.Minute), start.Add(9*time.Minute))
	if code := call(current, "wim-mtls-1", nil); code != 200 {
		t.Fatalf("current X.509-SVID: %d", code)
	}
	if code := call(current, "wim-mtls-2", bearer(authority.jwt(t, tenantA, agentP4, start, time.Minute))); code != 401 {
		t.Fatalf("ambiguous credentials: %d", code)
	}
	clock.Set(start.Add(9 * time.Minute))
	if code := call(current, "wim-mtls-3", nil); code != 401 {
		t.Fatalf("expired X.509-SVID: %d", code)
	}
	clock.Set(start)
	impostor := newSpireLike(t).leaf(t, tenantA, agentP4, start.Add(-time.Minute), start.Add(9*time.Minute))
	if code := call(impostor, "wim-mtls-4", nil); code != 401 {
		t.Fatalf("foreign CA X.509-SVID: %d", code)
	}
	if h.sideEffects() != 2 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}

// TestStaticAgentKeyRejectedOnProdSaaS: on the production path (prod-saas, dedicated,
// hybrid-control, hybrid-dp) only SPIRE SVIDs authenticate an agent: static keys and
// FakeIssuer tokens are 401, and a FakeIssuer-backed verifier cannot even be built.
func TestStaticAgentKeyRejectedOnProdSaaS(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	fake, err := wim.NewFakeIssuer(wim.EnvLocal, platformTrustDomain, "tool-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	fakeToken, err := fake.Mint(wim.WorkloadID{TenantID: tenantA, AgentID: agentP4}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"prod-saas", "prod", "dedicated", "hybrid-control", "hybrid-dp"} {
		if _, err := wim.NewVerifier(wim.Policy{Environment: env, TrustDomain: platformTrustDomain, Audience: "tool-gw",
			Issuer: wim.FakeIssuerURI, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, fake.Bundles()); !errors.Is(err, wim.ErrFakeIssuerNotLocal) {
			t.Fatalf("%s: FakeIssuer verifier built: %v", env, err)
		}
		h := newIdentityHarness(t, hostedVerifier(t, env, authority, clock), true)
		for name, mutate := range map[string]func(*http.Request){
			"x-api-key":        func(r *http.Request) { r.Header.Set("X-Api-Key", "agent-static-key") },
			"api-key":          func(r *http.Request) { r.Header.Set("Api-Key", "agent-static-key") },
			"agent key":        func(r *http.Request) { r.Header.Set("X-Agent-Api-Key", "agent-static-key") },
			"bearer static":    bearer("agent-static-key-4f1c9a"),
			"token scheme":     func(r *http.Request) { r.Header.Set("Authorization", "Token agent-static-key") },
			"fakeissuer token": bearer(fakeToken),
			"long-lived jwt":   bearer(authority.jwt(t, tenantA, agentP4, start.Add(-time.Minute), 24*time.Hour)),
		} {
			assertErrorV1(t, invokeWith(t, h.handler, agentCall(agentP4, "static-"+env+"-"+strings.ReplaceAll(name, " ", "-")), mutate), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
		}
		if rec := invokeWith(t, h.handler, agentCall(agentP4, "svid-"+env), bearer(authority.jwt(t, tenantA, agentP4, start, 5*time.Minute))); rec.Code != 200 {
			t.Fatalf("%s: SPIRE SVID rejected: %d %s", env, rec.Code, rec.Body.String())
		}
		if h.sideEffects() != 2 {
			t.Fatalf("%s: effects=%d", env, h.sideEffects())
		}
	}
}

// TestFakeIssuerAuthenticatesOnlyLocal: a local verifier over FakeIssuer bundles accepts
// FakeIssuer attached-agent tokens (local development); the same token is refused by a
// staging verifier.
func TestFakeIssuerAuthenticatesOnlyLocal(t *testing.T) {
	fake, err := wim.NewFakeIssuer(wim.EnvLocal, platformTrustDomain, "tool-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	local, err := fake.VerifierAt(nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := fake.Mint(wim.WorkloadID{TenantID: tenantA, AgentID: agentP4}, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h := newIdentityHarness(t, local, true)
	if rec := invokeWith(t, h.handler, agentCall(agentP4, "fake-local-1"), bearer(token)); rec.Code != 200 {
		t.Fatalf("local FakeIssuer token: %d %s", rec.Code, rec.Body.String())
	}
	staging := newIdentityHarness(t, hostedVerifier(t, "staging", newSpireLike(t), newTestClock(time.Now())), true)
	assertErrorV1(t, invokeWith(t, staging.handler, agentCall(agentP4, "fake-staging-1"), bearer(token)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if staging.sideEffects() != 0 {
		t.Fatalf("staging executed a FakeIssuer token")
	}
}

// recordedSVID is testdata/expired-svid.json: public material recorded from the pinned
// local SPIRE 1.15.3 server/agent (no private keys).
type recordedSVID struct {
	SpireVersion string `json:"spire_version"`
	ServerImage  string `json:"server_image"`
	AgentImage   string `json:"agent_image"`
	TrustDomain  string `json:"trust_domain"`
	SPIFFEID     string `json:"spiffe_id"`
	TenantID     string `json:"tenant_id"`
	AgentID      string `json:"agent_id"`
	JWTIssuer    string `json:"jwt_issuer"`
	Audience     string `json:"audience"`
	X509         struct {
		Chain     []string  `json:"chain_der_b64"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
		Serial    string    `json:"serial"`
	} `json:"x509_svid"`
	JWT struct {
		Header    string    `json:"header_b64url"`
		Payload   string    `json:"payload_b64url"`
		Signature string    `json:"signature_b64url"`
		IssuedAt  time.Time `json:"issued_at"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"jwt_svid"`
	Bundle json.RawMessage `json:"bundle_spiffe"`
}

func loadRecordedSVID(t testing.TB) (recordedSVID, *spiffebundle.Bundle, []*x509.Certificate) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "expired-svid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx recordedSVID
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || strings.Contains(string(raw), fx.JWT.Header+"."+fx.JWT.Payload) {
		t.Fatal("fixture must hold public material only and no contiguous bearer token")
	}
	bundle, err := spiffebundle.Parse(platformTrustDomain, fx.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	var chain []*x509.Certificate
	for _, b64 := range fx.X509.Chain {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, cert)
	}
	return fx, bundle, chain
}

// TestRecordedSPIRESVIDFixture: CI proves SPIRE 1.15.3 SVID handling from recorded
// fixtures (FakeIssuer is never a CI issuer): inside its window the recorded X.509-SVID
// is the current SVID and executes; at its expiry it is 401 before execute; the recorded
// (long expired) JWT-SVID is 401 before execute.
func TestRecordedSPIRESVIDFixture(t *testing.T) {
	fx, bundle, chain := loadRecordedSVID(t)
	if fx.SpireVersion != "1.15.3" || fx.ServerImage != spireServerImage || fx.AgentImage != spireAgentImage ||
		fx.TrustDomain != wim.TrustDomainName || fx.JWTIssuer != spireIssuer || fx.Audience != "tool-gw" {
		t.Fatalf("fixture provenance = %+v", fx)
	}
	clock := newTestClock(fx.X509.NotBefore.Add(20 * time.Second))
	verifier, err := wim.NewVerifier(wim.Policy{Environment: "ci", TrustDomain: platformTrustDomain, Audience: fx.Audience,
		Issuer: fx.JWTIssuer, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew, Now: clock.Now}, bundle)
	if err != nil {
		t.Fatal(err)
	}
	id, err := verifier.VerifyX509(chain)
	if err != nil || id.SPIFFEID != fx.SPIFFEID || id.Workload.TenantID != fx.TenantID || id.Workload.AgentID != fx.AgentID || id.Serial != strings.TrimLeft(fx.X509.Serial, "0") {
		t.Fatalf("recorded current X.509-SVID: %+v %v", id, err)
	}
	if !id.RotationDue(fx.X509.NotBefore.Add(fx.X509.NotAfter.Sub(fx.X509.NotBefore) / 2)) {
		t.Fatal("recorded SVID not due for rotation at half-life")
	}

	h := newIdentityHarness(t, verifier, true)
	peer := func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: chain} }
	envelope := func(key string) map[string]any { return agentCall(fx.AgentID, key) }
	if fx.TenantID != tenantA || fx.AgentID != agentP4 {
		t.Fatalf("fixture workload %s/%s must match the harness tenant/agent", fx.TenantID, fx.AgentID)
	}
	if rec := invokeWith(t, h.handler, envelope("recorded-1"), peer); rec.Code != 200 {
		t.Fatalf("recorded current SVID: %d %s", rec.Code, rec.Body.String())
	}
	clock.Set(fx.X509.NotAfter)
	assertErrorV1(t, invokeWith(t, h.handler, envelope("recorded-2"), peer), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	clock.Set(time.Now())
	token := fx.JWT.Header + "." + fx.JWT.Payload + "." + fx.JWT.Signature
	assertErrorV1(t, invokeWith(t, h.handler, envelope("recorded-3"), bearer(token)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if _, err = verifier.VerifyJWT(token); !errors.Is(err, wim.ErrExpired) {
		t.Fatalf("recorded JWT-SVID err = %v, want expired", err)
	}
	if h.sideEffects() != 2 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}

// TestIdentityHandler: GET /v1/tool-gateway/identity returns the verified workload
// identity (no credential material); invalid is 401, pack off 404.
func TestIdentityHandler(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	auth, err := NewWorkloadAuthenticator(hostedVerifier(t, "hybrid-dp", authority, clock), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	on := true
	handler := NewIdentityHandler(auth, func(context.Context) bool { return on })
	get := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/tool-gateway/identity", nil)
		if mutate != nil {
			mutate(req)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	token := authority.jwt(t, tenantA, agentP4, start.Add(-3*time.Minute), 5*time.Minute)
	rec := get(bearer(token))
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("identity: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err = dec.Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["spiffe_id"] != spiffeURI(tenantA, agentP4) || body["tenant_id"] != tenantA || body["agent_id"] != agentP4 ||
		body["credential_kind"] != "jwt-svid" || body["rotation_due"] != true || body["trust_domain"] != wim.TrustDomainName {
		t.Fatalf("body = %v", body)
	}
	if _, err := time.Parse(time.RFC3339, body["expires_at"].(string)); err != nil {
		t.Fatalf("expires_at: %v", err)
	}
	if strings.Contains(rec.Body.String(), strings.Split(token, ".")[2]) || len(body) != 7 {
		t.Fatalf("identity response leaks credential material or extra fields: %v", body)
	}
	assertErrorV1(t, get(bearer(authority.jwt(t, tenantA, agentP4, start.Add(-10*time.Minute), 5*time.Minute))), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	assertErrorV1(t, get(nil), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	on = false
	assertErrorV1(t, get(bearer(token)), 404, "ERROR_CODE_V1_NOT_FOUND")
	nilPack := NewIdentityHandler(auth, nil)
	req := httptest.NewRequest(http.MethodGet, "/v1/tool-gateway/identity", nil)
	bearer(token)(req)
	rr := httptest.NewRecorder()
	nilPack.ServeHTTP(rr, req)
	assertErrorV1(t, rr, 404, "ERROR_CODE_V1_NOT_FOUND")
	if _, err := NewWorkloadAuthenticator(nil, nil); err == nil {
		t.Fatal("nil verifier authenticator built")
	}
}

// TestWorkloadAPIBundlesFailsClosed: an unreachable SPIRE Workload API socket yields an
// error (the process must not start with a permissive verifier), never empty bundles.
func TestWorkloadAPIBundlesFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	bundles, closer, err := WorkloadAPIBundles(ctx, "unix://"+filepath.Join(t.TempDir(), "missing.sock"))
	if err == nil || bundles != nil || closer != nil {
		t.Fatalf("unreachable Workload API: bundles=%v err=%v", bundles, err)
	}
	for _, addr := range []string{"", "http://spire-agent:8081", "unix://relative/sock"} {
		if _, _, err := WorkloadAPIBundles(context.Background(), addr); err == nil {
			t.Fatalf("address %q accepted", addr)
		}
	}
}

// ---- SPIRE Helm pin and topology contract --------------------------------------------

const (
	spireServerImage = "ghcr.io/spiffe/spire-server:1.15.3@sha256:4082f30d3e0ddc4000a171392c4ea174345ee44d161ee917c70b97b2ecfba141"
	spireAgentImage  = "ghcr.io/spiffe/spire-agent:1.15.3@sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff"
)

var requiredSpireTopologies = []string{"staging", "dedicated", "hybrid-control", "hybrid-dp"}

// lockImages reads deploy/images.lock ("<name words> <reference>" lines).
func lockImages(t testing.TB, raw []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.LastIndex(line, " ")
		if i < 0 {
			continue
		}
		out[line[:i]] = line[i+1:]
	}
	return out
}

// checkSpireFragment enforces the SPIRE contract on values-fragments/spire.yaml: the
// images are exactly the deploy/images.lock pins (no invented digest, no floating tag),
// spire.enabled is true and covers staging/dedicated/hybrid-control/hybrid-dp, and
// FakeIssuer is limited to local.
func checkSpireFragment(fragment []byte, lock map[string]string) error {
	var doc struct {
		Agp struct {
			Identity map[string]any `yaml:"identity"`
		} `yaml:"agp"`
	}
	if err := yaml.Unmarshal(fragment, &doc); err != nil {
		return err
	}
	spireRaw, ok := doc.Agp.Identity["spire"].(map[string]any)
	if !ok || len(doc.Agp.Identity) != 1 {
		return errors.New("spire.yaml must set exactly agp.identity.spire")
	}
	if enabled, ok := spireRaw["enabled"].(bool); !ok || !enabled {
		return errors.New("topology contract: agp.identity.spire.enabled must be true")
	}
	if spireRaw["version"] != "1.15.3" {
		return errors.New("pin policy: SPIRE version must be 1.15.3")
	}
	for key, lockName := range map[string]string{"serverImage": "SPIRE server", "agentImage": "SPIRE agent"} {
		image, _ := spireRaw[key].(string)
		if lock[lockName] == "" || image != lock[lockName] {
			return errors.New("pin policy: " + key + " is not the deploy/images.lock pin")
		}
	}
	topologies, _ := spireRaw["topologies"].([]any)
	for _, required := range requiredSpireTopologies {
		if !slices.Contains(topologies, any(required)) {
			return errors.New("topology contract: SPIRE missing for " + required)
		}
	}
	for _, topology := range topologies {
		if topology == "local" || topology == "ci" {
			return errors.New("topology contract: SPIRE is not deployed to local/ci (recorded fixtures and FakeIssuer)")
		}
	}
	fake, _ := spireRaw["fakeIssuer"].(map[string]any)
	fakeTopologies, _ := fake["topologies"].([]any)
	if len(fakeTopologies) != 1 || fakeTopologies[0] != "local" {
		return errors.New("claim: FakeIssuer must be local-only")
	}
	return nil
}

// TestSpireHelmPinAndTopologyContract: the committed fragment satisfies the contract and
// the lock matches deploy/toolchain.toml; an invented digest, a floating tag,
// spire.enabled false, a missing hosted topology or a hosted FakeIssuer fails it; and the
// runtime script refuses an invented digest (exit 2) and reports a hosted topology with
// no configured cluster as blocked (exit 3) without writing evidence.
func TestSpireHelmPinAndTopologyContract(t *testing.T) {
	root := repoRoot(t)
	fragment, err := os.ReadFile(filepath.Join(root, "deploy", "helm", "platform", "values-fragments", "spire.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	lockRaw, err := os.ReadFile(filepath.Join(root, "deploy", "images.lock"))
	if err != nil {
		t.Fatal(err)
	}
	lock := lockImages(t, lockRaw)
	if lock["SPIRE server"] != spireServerImage || lock["SPIRE agent"] != spireAgentImage {
		t.Fatalf("deploy/images.lock SPIRE pins = %q / %q", lock["SPIRE server"], lock["SPIRE agent"])
	}
	pinFile, err := os.ReadFile(filepath.Join(root, "deploy", "toolchain.toml"))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := toolchainpin.Parse(pinFile)
	if err != nil {
		t.Fatal(err)
	}
	if pins["images"]["SPIRE server"] != spireServerImage || pins["images"]["SPIRE agent"] != spireAgentImage {
		t.Fatalf("deploy/toolchain.toml SPIRE pins = %q / %q", pins["images"]["SPIRE server"], pins["images"]["SPIRE agent"])
	}
	if err = checkSpireFragment(fragment, lock); err != nil {
		t.Fatalf("committed spire.yaml: %v", err)
	}
	mutations := map[string][2]string{
		"invented server digest": {"4082f30d3e0ddc4000a171392c4ea174345ee44d161ee917c70b97b2ecfba141", "4082f30d3e0ddc4000a171392c4ea174345ee44d161ee917c70b97b2ecfba142"},
		"floating agent tag":     {"spire-agent:1.15.3@sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff", "spire-agent:1.15.3"},
		"spire disabled":         {"    spire:\n      enabled: true", "    spire:\n      enabled: false"},
		"staging missing":        {"        - staging\n", ""},
		"hybrid-dp missing":      {"        - hybrid-dp\n", ""},
		"fake issuer hosted":     {"          - local\n", "          - staging\n"},
		"spire on local":         {"        - staging\n", "        - staging\n        - local\n"},
	}
	for name, m := range mutations {
		if !bytes.Contains(fragment, []byte(m[0])) {
			t.Fatalf("%s: mutation anchor %q not in spire.yaml", name, m[0])
		}
		if err := checkSpireFragment(bytes.Replace(fragment, []byte(m[0]), []byte(m[1]), 1), lock); err == nil {
			t.Fatalf("%s: contract accepted a broken fragment", name)
		}
	}

	script := filepath.Join(root, "scripts", "e2e", "spire_runtime.sh")
	evidence := filepath.Join(t.TempDir(), "never-written.json")
	run := func(env []string, args ...string) (int, string) {
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}
	asserts := []string{"--assert-svid-rotation", "--assert-current-svid-accepted", "--assert-expired-svid-rejected-before-execute"}
	invented := strings.Replace(spireServerImage, "ba141", "ba142", 1)
	if code, out := run(nil, append([]string{"--topology", "staging", "--image-server", invented, "--image-agent", spireAgentImage, "--evidence", evidence}, asserts...)...); code != 2 || !strings.Contains(out, "pin policy") {
		t.Fatalf("invented digest: exit %d %s", code, out)
	}
	if code, out := run(nil, append([]string{"--topology", "staging", "--image-server", "ghcr.io/spiffe/spire-server:1.15.3", "--image-agent", spireAgentImage, "--evidence", evidence}, asserts...)...); code != 2 || !strings.Contains(out, "pin policy") {
		t.Fatalf("floating tag: exit %d %s", code, out)
	}
	hostedEvidence := ".local/workload-identity/dedicated.json"
	code, out := run([]string{"SPIRE_KUBE_CONTEXT_DEDICATED="}, append([]string{"--topology", "dedicated", "--image-server", spireServerImage, "--image-agent", spireAgentImage, "--evidence", hostedEvidence}, asserts...)...)
	if code != 3 || !strings.Contains(out, `"status": "blocked"`) {
		t.Fatalf("hosted topology without a cluster: exit %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(root, hostedEvidence)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blocked run wrote %s", hostedEvidence)
	}
	if code, out := run(nil, append([]string{"--topology", "staging", "--image-server", spireServerImage, "--image-agent", spireAgentImage, "--evidence", evidence}, asserts...)...); code != 2 || !strings.Contains(out, "evidence") {
		t.Fatalf("non-canonical evidence path: exit %d %s", code, out)
	}
	if code, out := run(nil, "--topology", "staging", "--image-server", spireServerImage, "--image-agent", spireAgentImage, "--evidence", ".local/workload-identity/staging.json"); code != 2 {
		t.Fatalf("missing assertion flags: exit %d %s", code, out)
	}
}

// TestIdentityGateBindsTenantAndPrincipal exercises IdentityGate directly (defense in
// depth behind the gateway's bindIdentity): the verified SVID must match the call tenant,
// the envelope tenant, and the envelope AGENT principal; a USER principal without an SVID
// passes (no workload credential applies); SERVICE/unspecified without one is denied.
func TestIdentityGateBindsTenantAndPrincipal(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	verifier := hostedVerifier(t, "staging", authority, clock)
	id, err := verifier.VerifyJWT(authority.jwt(t, tenantA, agentP4, start, 5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	gate := IdentityGate{verifier: verifier}
	withID := func() context.Context {
		holder := &identityHolder{}
		if !holder.store(id) || holder.store(id) {
			t.Fatal("identity holder must accept exactly one identity")
		}
		return context.WithValue(context.Background(), identityHolderKey{}, holder)
	}
	envelope := func(tenant, principal string, kind platformv1.PrincipalTypeV1) *platformv1.ActionEnvelopeV1 {
		return &platformv1.ActionEnvelopeV1{TenantId: tenant, Principal: &platformv1.PrincipalRefV1{Id: principal, Type: kind}}
	}
	agentKind, userKind := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	cases := []struct {
		name   string
		ctx    context.Context
		call   string
		env    *platformv1.ActionEnvelopeV1
		reason string
	}{
		{"bound", withID(), tenantA, envelope(tenantA, agentP4, agentKind), ""},
		{"call tenant differs", withID(), tenantB, envelope(tenantA, agentP4, agentKind), "workload_identity_tenant_mismatch"},
		{"envelope tenant differs", withID(), tenantA, envelope(tenantB, agentP4, agentKind), "workload_identity_tenant_mismatch"},
		{"other agent", withID(), tenantA, envelope(tenantA, "01999999-0000-7000-8000-0000000000e8", agentKind), "workload_identity_principal_mismatch"},
		{"svid acting as user", withID(), tenantA, envelope(tenantA, agentP4, userKind), "workload_identity_principal_mismatch"},
		{"user without svid", context.Background(), tenantA, envelope(tenantA, principalA, userKind), ""},
		{"service without svid", context.Background(), tenantA, envelope(tenantA, agentP4, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE), "workload_identity_missing"},
		{"nil envelope", withID(), tenantA, nil, "workload_identity_not_configured"},
	}
	for _, tc := range cases {
		err := gate.Verify(tc.ctx, Call{TenantID: tc.call}, tc.env)
		var denied *DeniedError
		switch {
		case tc.reason == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.reason != "" && (!errors.As(err, &denied) || denied.Reason != tc.reason):
			t.Errorf("%s: err = %v, want deny %s", tc.name, err, tc.reason)
		}
	}
	if err := (IdentityGate{}).Verify(withID(), Call{TenantID: tenantA}, envelope(tenantA, agentP4, agentKind)); err == nil {
		t.Fatal("unconfigured gate allowed")
	}
}
