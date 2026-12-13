package main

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
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// identity wiring units. Every test here drives the real composition
// (loadBootConfig + assemble, the functions main() calls) and talks to it over HTTP; only
// the SPIRE Workload API is replaced, by an in-memory test authority (staging-shaped) or
// the local FakeIssuer.

const (
	testTD       = "platform.local"
	testTenant   = "01999999-0000-7000-8000-000000000a01"
	testAgent    = "01999999-0000-7000-8000-000000000a02"
	testOtherTD  = "foreign.example"
	identityPath = "/v1/tool-gateway/identity"
	invokePath   = "/v1/tool-gateway/invoke"
)

// testAuthority is an in-memory SPIRE stand-in for one trust domain: an X.509 CA and a JWT
// signing key, published as one SPIFFE bundle.
type testAuthority struct {
	td     spiffeid.TrustDomain
	caKey  *ecdsa.PrivateKey
	ca     *x509.Certificate
	jwtKey *ecdsa.PrivateKey
	kid    string
	bundle *spiffebundle.Bundle
}

func newTestAuthority(t testing.TB, td string) *testAuthority {
	t.Helper()
	domain := spiffeid.RequireTrustDomainFromString(td)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca " + td},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs: []*url.URL{domain.ID().URL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	jwtKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &testAuthority{td: domain, caKey: caKey, ca: ca, jwtKey: jwtKey, kid: "test-" + td, bundle: spiffebundle.New(domain)}
	a.bundle.SetX509Authorities([]*x509.Certificate{ca})
	if err = a.bundle.AddJWTAuthority(a.kid, &jwtKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	return a
}

// svid issues an X.509-SVID for id valid over [notBefore, notAfter].
func (a *testAuthority) svid(t testing.TB, id spiffeid.ID, notBefore, notAfter time.Time) *x509svid.SVID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: notBefore, NotAfter: notAfter, URIs: []*url.URL{id.URL()},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.ca, &key.PublicKey, a.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &x509svid.SVID{ID: id, Certificates: []*x509.Certificate{cert}, PrivateKey: key}
}

func (a *testAuthority) agentID(t testing.TB) spiffeid.ID {
	t.Helper()
	id, err := wim.AgentSPIFFEID(a.td, testTenant, testAgent)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (a *testAuthority) agentSVID(t testing.TB) *x509svid.SVID {
	now := time.Now()
	return a.svid(t, a.agentID(t), now.Add(-10*time.Second), now.Add(5*time.Minute))
}

func (a *testAuthority) serverSVID(t testing.TB) *x509svid.SVID {
	now := time.Now()
	return a.svid(t, spiffeid.RequireFromSegments(a.td, "ns", "platform-staging", "sa", "tool-gw"), now.Add(-10*time.Second), now.Add(10*time.Minute))
}

// jwt signs an ES256 JWT-SVID with explicit claims (so tests can produce the wrong
// audience, an over-long lifetime or an expired token, which a real issuer refuses to mint).
func (a *testAuthority) jwt(t testing.TB, subject spiffeid.ID, audience, issuer string, issuedAt, expiresAt time.Time) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "kid": a.kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"sub": subject.String(), "aud": []string{audience}, "iss": issuer,
		"iat": issuedAt.Unix(), "exp": expiresAt.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	head := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(head))
	r, s, err := ecdsa.Sign(rand.Reader, a.jwtKey, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return head + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// opener returns a sourceOpener serving this authority's bundle and the given server SVID
// immediately (the Workload API replaced by memory).
func (a *testAuthority) opener(server *x509svid.SVID) sourceOpener {
	return func(context.Context, identityConfig) (workloadSources, io.Closer, error) {
		return workloadSources{Bundles: a.bundle, SVID: server}, io.NopCloser(nil), nil
	}
}

const testIssuer = "https://spire.platform.local"

// identityEnv is the staging identity environment (hosted: mTLS listener required).
func identityEnv(t *testing.T) {
	t.Helper()
	validBaseEnv(t)
	t.Setenv("AGP_IDENTITY_ENABLED", "true")
	t.Setenv("TOOLGW_ENVIRONMENT", "staging")
	t.Setenv("TOOLGW_SPIFFE_TRUST_DOMAIN", testTD)
	t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", testIssuer)
	t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "unix:///run/spire/agent-sockets/spire-agent.sock")
	t.Setenv("TOOLGW_TLS", "spiffe")
	t.Setenv("TOOLGW_RISK_MAP_FILE", riskMapPath(t))
	t.Setenv(envVerdictKeyFile, verdictKeyPath(t)) // required outside local
	t.Setenv(envVerdictKeyringFile, verdictKeyringPath(t))
}

// localFakeEnv is the local identity environment backed by the FakeIssuer.
func localFakeEnv(t *testing.T) {
	t.Helper()
	validBaseEnv(t)
	t.Setenv("AGP_IDENTITY_ENABLED", "true")
	t.Setenv("TOOLGW_ENVIRONMENT", "local")
	t.Setenv("TOOLGW_SPIFFE_TRUST_DOMAIN", testTD)
	t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true")
	t.Setenv("TOOLGW_RISK_MAP_FILE", riskMapPath(t))
}

// riskMapPath is the repository's real policies/governance/risk_map.rego.
func riskMapPath(t testing.TB) string {
	t.Helper()
	return "../../policies/governance/risk_map.rego"
}

// recordingRegistrars captures every gate registration instead of writing the process-wide
// toolgw registry, so unit tests never leak hooks into one another.
type recordingRegistrars struct {
	calls    []string
	risk     []toolgw.RiskGateHook
	approval []toolgw.ApprovalGateHook
	runTaint []toolgw.RunTaintHook
	a2a      func(context.Context) bool
}

func (r *recordingRegistrars) registrars() *gateRegistrars {
	return &gateRegistrars{
		InstallPeerCallGuard: func(*sql.DB) error { r.calls = append(r.calls, "peer_call_guard"); return nil },
		RegisterA2APack: func(enabled func(context.Context) bool) error {
			r.calls = append(r.calls, "a2a_pack")
			r.a2a = enabled
			return nil
		},
		InstallRiskGate: func(h toolgw.RiskGateHook) error {
			r.calls = append(r.calls, "risk_gate")
			r.risk = append(r.risk, h)
			return nil
		},
		InstallApprovalGate: func(h toolgw.ApprovalGateHook) error {
			r.calls = append(r.calls, "approval_gate")
			r.approval = append(r.approval, h)
			return nil
		},
		InstallRunTaint: func(h toolgw.RunTaintHook) error {
			r.calls = append(r.calls, "run_taint")
			r.runTaint = append(r.runTaint, h)
			return nil
		},
	}
}

type testProcess struct {
	*process
	metrics *prometheus.Registry
}

// boot runs loadBootConfig and assemble exactly as main() does, with the given options.
func boot(t *testing.T, opts bootOptions) (*testProcess, error) {
	t.Helper()
	cfg, err := loadBootConfig(getenvFromOS)
	if err != nil {
		return nil, err
	}
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Gates.Registrars == nil {
		opts.Gates.Registrars = (&recordingRegistrars{}).registrars()
	}
	reg := prometheus.NewRegistry()
	ctx, cancel := context.WithCancel(context.Background())
	p, err := assemble(ctx, cfg, tele, reg, opts)
	if err != nil {
		cancel()
		return nil, err
	}
	t.Cleanup(func() { cancel(); p.Close() })
	return &testProcess{process: p, metrics: reg}, nil
}

func mustBoot(t *testing.T, opts bootOptions) *testProcess {
	t.Helper()
	p, err := boot(t, opts)
	if err != nil {
		t.Fatalf("boot: %v", err)
	}
	return p
}

func serve(p http.Handler, method, path string, headers map[string]string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, m := range mutate {
		m(req)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	return rec
}

func withPeer(svid *x509svid.SVID) func(*http.Request) {
	return func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: svid.Certificates} }
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

func newLocalFakeIssuer(t *testing.T) *wim.FakeIssuer {
	t.Helper()
	issuer, err := wim.NewFakeIssuer("local", spiffeid.RequireTrustDomainFromString(testTD), "tool-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func mintLocal(t *testing.T, issuer *wim.FakeIssuer) string {
	t.Helper()
	token, err := issuer.Mint(wim.WorkloadID{TenantID: testTenant, AgentID: testAgent}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestBootIdentityConfig: with AGP_IDENTITY_ENABLED=true every missing or invalid identity
// setting is a boot error (never a silently degraded gateway).
func TestBootIdentityConfig(t *testing.T) {
	cases := []struct {
		name  string
		env   func(*testing.T)
		want  string
		valid bool
	}{
		{name: "staging_valid", env: identityEnv, valid: true},
		{name: "local_fake_valid", env: localFakeEnv, valid: true},
		{name: "ci_plain_valid", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", "ci")
			t.Setenv("TOOLGW_TLS", "")
		}, valid: true},
		{name: "environment_missing", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_ENVIRONMENT", "") }, want: "TOOLGW_ENVIRONMENT"},
		{name: "environment_unknown", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_ENVIRONMENT", "qa") }, want: "TOOLGW_ENVIRONMENT"},
		{name: "environment_legacy_alias", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_ENVIRONMENT", "prod") }, want: "TOOLGW_ENVIRONMENT"},
		{name: "environment_case", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_ENVIRONMENT", "Staging") }, want: "TOOLGW_ENVIRONMENT"},
		{name: "trust_domain_missing", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_SPIFFE_TRUST_DOMAIN", "") }, want: "TOOLGW_SPIFFE_TRUST_DOMAIN"},
		{name: "trust_domain_invalid", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_SPIFFE_TRUST_DOMAIN", "Not A Domain") }, want: "TOOLGW_SPIFFE_TRUST_DOMAIN"},
		{name: "issuer_missing", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", "") }, want: "TOOLGW_SPIFFE_JWT_ISSUER"},
		{name: "socket_missing", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "") }, want: "TOOLGW_SPIFFE_ENDPOINT_SOCKET"},
		{name: "socket_not_unix", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "tcp://127.0.0.1:8081")
		}, want: "TOOLGW_SPIFFE_ENDPOINT_SOCKET"},
		{name: "hosted_without_tls", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_TLS", "") }, want: "TOOLGW_TLS"},
		{name: "hosted_tls_other_value", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_TLS", "on") }, want: "TOOLGW_TLS"},
		{name: "prod_saas_without_tls", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", "prod-saas")
			t.Setenv("TOOLGW_TLS", "")
		}, want: "TOOLGW_TLS"},
		{name: "airgap_without_tls", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", "airgap")
			t.Setenv("TOOLGW_TLS", "")
		}, want: "TOOLGW_TLS"},
		{name: "local_with_tls", env: func(t *testing.T) { localFakeEnv(t); t.Setenv("TOOLGW_TLS", "spiffe") }, want: "TOOLGW_TLS"},
		{name: "fake_issuer_in_staging", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true") }, want: "FakeIssuer"},
		// Issuer and socket unset, so only the local-only rule can refuse it.
		{name: "fake_issuer_in_staging_minimal", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true")
			t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", "")
			t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "")
		}, want: "local-only"},
		{name: "fake_issuer_in_airgap_minimal", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", "airgap")
			t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true")
			t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", "")
			t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "")
		}, want: "local-only"},
		{name: "fake_issuer_in_ci", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", "ci")
			t.Setenv("TOOLGW_TLS", "")
			t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true")
		}, want: "FakeIssuer"},
		{name: "fake_issuer_flag_garbage", env: func(t *testing.T) { localFakeEnv(t); t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "yes") }, want: "TOOLGW_SPIFFE_FAKE_ISSUER"},
		{name: "fake_issuer_foreign_issuer", env: func(t *testing.T) {
			localFakeEnv(t)
			t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", testIssuer)
		}, want: "TOOLGW_SPIFFE_JWT_ISSUER"},
		{name: "fake_issuer_uri_outside_local", env: func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", wim.FakeIssuerURI)
		}, want: "FakeIssuer"},
		// the trusted-issuer switch needs identity on and is exactly true or false.
		{name: "trusted_issuers_identity_off", env: func(t *testing.T) {
			validBaseEnv(t)
			t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true")
		}, want: "TOOLGW_TRUSTED_ISSUERS"},
		{name: "trusted_issuers_garbage", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_TRUSTED_ISSUERS", "yes") }, want: "TOOLGW_TRUSTED_ISSUERS"},
		{name: "trusted_issuers_on", env: func(t *testing.T) { identityEnv(t); t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true") }, valid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.env(t)
			_, err := loadBootConfig(getenvFromOS)
			if tc.valid {
				if err != nil {
					t.Fatalf("valid configuration refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("boot accepted an invalid identity configuration (want an error naming %s)", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}

	// the switch on with identity on sets TrustedIssuers; unset leaves it off.
	t.Run("trusted_issuers_sets_config", func(t *testing.T) {
		identityEnv(t)
		cfg, err := loadBootConfig(getenvFromOS)
		if err != nil || cfg.Identity.TrustedIssuers {
			t.Fatalf("switch unset: TrustedIssuers %t, %v", cfg.Identity.TrustedIssuers, err)
		}
		t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true")
		if cfg, err = loadBootConfig(getenvFromOS); err != nil || !cfg.Identity.TrustedIssuers {
			t.Fatalf("switch on: TrustedIssuers %t, %v", cfg.Identity.TrustedIssuers, err)
		}
	})

	// The FakeIssuer is refused by the verifier itself outside local, even if a caller
	// bypassed the config check and handed one to the identity wiring.
	t.Run("fake_issuer_object_outside_local", func(t *testing.T) {
		identityEnv(t)
		cfg, err := loadBootConfig(getenvFromOS)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Identity.FakeIssuer = true
		if _, err = newWorkloadIdentity(context.Background(), cfg.Identity, identityOptions{FakeIssuer: newLocalFakeIssuer(t)}); err == nil {
			t.Fatal("identity wiring accepted a FakeIssuer in staging")
		}
	})
}

// TestIdentityOffKeepsRejectAll: identity off keeps P3 behavior: no identity setting
// (not even TOOLGW_TLS or TOOLGW_ENVIRONMENT) is read, the process starts, the gateway is
// RejectAll (every invoke 401, even with a valid-looking SVID), no TLS listener and no
// identity route.
func TestIdentityOffKeepsRejectAll(t *testing.T) {
	validBaseEnv(t)
	t.Setenv("AGP_IDENTITY_ENABLED", "")
	t.Setenv("TOOLGW_TLS", "garbage-is-ignored")
	t.Setenv("TOOLGW_ENVIRONMENT", "not-a-topology")
	reg := &recordingRegistrars{}
	p := mustBoot(t, bootOptions{Gates: gateOptions{Registrars: reg.registrars()}})
	if p.TLS != nil {
		t.Fatal("identity off must keep plain HTTP")
	}
	issuer := newLocalFakeIssuer(t)
	rec := serve(p.Handler, http.MethodPost, invokePath, map[string]string{"Authorization": "Bearer " + mintLocal(t, issuer)})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "ERROR_CODE_V1_UNAUTHENTICATED" {
		t.Fatalf("invoke with identity off = %d %s, want 401 (RejectAll)", rec.Code, rec.Body.String())
	}
	if rec := serve(p.Handler, http.MethodGet, identityPath, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("identity route with identity off = %d, want 404 (not mounted)", rec.Code)
	}
	for _, call := range reg.calls {
		if call == "risk_gate" || call == "approval_gate" {
			t.Fatalf("identity off installed %s", call)
		}
	}
	if got := bootGateState(t, p.metrics, "identity"); got != "off" {
		t.Fatalf("toolgw_boot_gates identity state = %q, want off", got)
	}
}

// TestSpireUnreachableStartsUnready: identity on with a Workload API socket nobody serves:
// the process still starts (boot does not block on SPIRE), readyz reports spiffe_bundle
// unready, and every invoke is 401 because no bundle can verify anything.
func TestSpireUnreachableStartsUnready(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "unix://"+t.TempDir()+"/no-agent.sock")
	authority := newTestAuthority(t, testTD)
	started := time.Now()
	p := mustBoot(t, bootOptions{})
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("boot blocked on an unreachable Workload API for %s", elapsed)
	}
	if p.TLS == nil {
		t.Fatal("staging must serve the mTLS listener")
	}
	if rec := serve(p.Handler, http.MethodGet, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with SPIRE unreachable = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if err := p.identity.Ready(context.Background()); err == nil {
		t.Fatal("spiffe_bundle reported ready with SPIRE unreachable")
	}
	if got := dependencyReady(t, p.metrics, "spiffe_bundle"); got != 0 {
		t.Fatalf("toolgw_dependency_ready{dependency=spiffe_bundle} = %v, want 0", got)
	}
	jwt := authority.jwt(t, authority.agentID(t), "tool-gw", testIssuer, time.Now(), time.Now().Add(5*time.Minute))
	if rec := serve(p.Handler, http.MethodPost, invokePath, map[string]string{"Authorization": "Bearer " + jwt}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invoke with SPIRE unreachable (JWT) = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if rec := serve(p.Handler, http.MethodPost, invokePath, nil, withPeer(authority.agentSVID(t))); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invoke with SPIRE unreachable (X.509) = %d %s, want 401", rec.Code, rec.Body.String())
	}
	if _, err := p.TLS.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("the mTLS listener produced a server certificate without a SPIRE SVID")
	}
}

// TestStaticKeyRefused: a static agent key header (with or without an otherwise valid
// SVID), a Basic credential and an opaque bearer are all 401; the same process accepts the
// valid SVID alone (positive control).
func TestStaticKeyRefused(t *testing.T) {
	localFakeEnv(t)
	issuer := newLocalFakeIssuer(t)
	p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: issuer}})
	token := mintLocal(t, issuer)
	for name, headers := range map[string]map[string]string{
		"x_api_key":             {"X-Api-Key": "ak_live_static"},
		"x_agent_key":           {"X-Agent-Key": "static"},
		"api_key_with_svid":     {"Api-Key": "static", "Authorization": "Bearer " + token},
		"x_api_key_with_svid":   {"X-Api-Key": "ak_live_static", "Authorization": "Bearer " + token},
		"x_agent_key_with_svid": {"X-Agent-Key": "static", "Authorization": "Bearer " + token},
		"basic":                 {"Authorization": "Basic dXNlcjpwYXNz"},
		"opaque_bearer":         {"Authorization": "Bearer sk_static_agent_key"},
		"x_agent_api_key_alone": {"X-Agent-Api-Key": "static"},
	} {
		for _, path := range []string{invokePath, identityPath} {
			method := http.MethodPost
			if path == identityPath {
				method = http.MethodGet
			}
			if rec := serve(p.Handler, method, path, headers); rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s on %s = %d %s, want 401", name, path, rec.Code, rec.Body.String())
			}
		}
	}
	if rec := serve(p.Handler, http.MethodGet, identityPath, map[string]string{"Authorization": "Bearer " + token}); rec.Code != http.StatusOK {
		t.Fatalf("positive control: valid FakeIssuer SVID = %d %s", rec.Code, rec.Body.String())
	}
}

// TestSVIDAudienceLifetimeExpiry: a JWT-SVID with the wrong audience, a lifetime over 900s,
// an expired one, a wrong issuer or a foreign trust domain is 401; an X.509-SVID over 900s
// or expired is 401; the correct SVIDs are accepted (positive controls).
func TestSVIDAudienceLifetimeExpiry(t *testing.T) {
	identityEnv(t)
	authority := newTestAuthority(t, testTD)
	foreign := newTestAuthority(t, testOtherTD)
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t))}})
	waitReady(t, p)
	now := time.Now()
	agent := authority.agentID(t)
	foreignAgent, err := wim.AgentSPIFFEID(foreign.td, testTenant, testAgent)
	if err != nil {
		t.Fatal(err)
	}
	bearer := func(token string) map[string]string { return map[string]string{"Authorization": "Bearer " + token} }
	for name, token := range map[string]string{
		"wrong_audience": authority.jwt(t, agent, "control-api", testIssuer, now, now.Add(5*time.Minute)),
		"over_900s":      authority.jwt(t, agent, "tool-gw", testIssuer, now, now.Add(901*time.Second)),
		"expired":        authority.jwt(t, agent, "tool-gw", testIssuer, now.Add(-10*time.Minute), now.Add(-time.Minute)),
		"wrong_issuer":   authority.jwt(t, agent, "tool-gw", "https://other-issuer", now, now.Add(5*time.Minute)),
		"foreign_td":     foreign.jwt(t, foreignAgent, "tool-gw", testIssuer, now, now.Add(5*time.Minute)),
		"non_agent_path": authority.jwt(t, spiffeid.RequireFromSegments(authority.td, "ns", "x", "sa", "worker-temporal"), "tool-gw", testIssuer, now, now.Add(5*time.Minute)),
	} {
		if rec := serve(p.Handler, http.MethodGet, identityPath, bearer(token)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("JWT %s = %d %s, want 401", name, rec.Code, rec.Body.String())
		}
		if rec := serve(p.Handler, http.MethodPost, invokePath, bearer(token)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("invoke JWT %s = %d %s, want 401", name, rec.Code, rec.Body.String())
		}
	}
	for name, svid := range map[string]*x509svid.SVID{
		"x509_over_900s": authority.svid(t, agent, now.Add(-time.Minute), now.Add(15*time.Minute)),
		"x509_expired":   authority.svid(t, agent, now.Add(-10*time.Minute), now.Add(-time.Minute)),
		"x509_foreign":   foreign.svid(t, foreignAgent, now.Add(-10*time.Second), now.Add(5*time.Minute)),
	} {
		if rec := serve(p.Handler, http.MethodGet, identityPath, nil, withPeer(svid)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401", name, rec.Code, rec.Body.String())
		}
	}
	if rec := serve(p.Handler, http.MethodGet, identityPath, bearer(authority.jwt(t, agent, "tool-gw", testIssuer, now, now.Add(5*time.Minute)))); rec.Code != http.StatusOK {
		t.Fatalf("positive control JWT = %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(p.Handler, http.MethodGet, identityPath, nil, withPeer(authority.agentSVID(t))); rec.Code != http.StatusOK {
		t.Fatalf("positive control X.509 = %d %s", rec.Code, rec.Body.String())
	}
}

// TestIdentityRouteMounted (B6): GET /v1/tool-gateway/identity is mounted behind the chain;
// without an SVID it is 401; with one it returns identifiers only.
func TestIdentityRouteMounted(t *testing.T) {
	localFakeEnv(t)
	issuer := newLocalFakeIssuer(t)
	p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: issuer}})
	rec := serve(p.Handler, http.MethodGet, identityPath, nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "ERROR_CODE_V1_UNAUTHENTICATED" {
		t.Fatalf("identity route without SVID = %d %s, want 401", rec.Code, rec.Body.String())
	}
	token := mintLocal(t, issuer)
	rec = serve(p.Handler, http.MethodGet, identityPath, map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusOK {
		t.Fatalf("identity route with SVID = %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["tenant_id"] != testTenant || body["agent_id"] != testAgent || body["trust_domain"] != testTD {
		t.Fatalf("identity body = %v", body)
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("identity route echoed the credential")
	}
	if got := bootGateState(t, p.metrics, "identity"); got != "installed" {
		t.Fatalf("toolgw_boot_gates identity = %q, want installed", got)
	}
}

// TestJWTWithClientCertAmbiguous: on the hosted mTLS listener every
// request carries the client X.509-SVID, so a JWT-SVID in Authorization alongside it is
// ambiguous_credentials (401). The same certificate alone is accepted; no certificate, or
// one from an untrusted CA, fails at the handshake.
func TestJWTWithClientCertAmbiguous(t *testing.T) {
	identityEnv(t)
	authority := newTestAuthority(t, testTD)
	logs := &bytes.Buffer{}
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t)), Logger: slog.New(slog.NewTextHandler(logs, nil))}})
	waitReady(t, p)
	if p.TLS == nil {
		t.Fatal("staging must serve mTLS")
	}
	if p.TLS.ClientAuth != tls.RequireAnyClientCert || p.TLS.VerifyPeerCertificate == nil {
		t.Fatalf("listener does not require and verify client certificates: ClientAuth=%v", p.TLS.ClientAuth)
	}
	// Serve exactly as main() does (http.Server with p.TLS); httptest.StartTLS would inject
	// its own certificate ahead of the SPIFFE GetCertificate.
	listener, err := tls.Listen("tcp", "127.0.0.1:0", p.TLS)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p.Handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
	serverURL := "https://" + listener.Addr().String()

	client := func(svid *x509svid.SVID) *http.Client {
		var cfg *tls.Config
		if svid == nil {
			cfg = tlsconfig.TLSClientConfig(authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))
		} else {
			cfg = tlsconfig.MTLSClientConfig(svid, authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	}
	get := func(c *http.Client, header string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, serverURL+identityPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		return c.Do(req)
	}
	jwt := authority.jwt(t, authority.agentID(t), "tool-gw", testIssuer, time.Now(), time.Now().Add(5*time.Minute))
	resp, err := get(client(authority.agentSVID(t)), "Bearer "+jwt)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("client certificate plus JWT = %d, want 401 ambiguous_credentials", resp.StatusCode)
	}
	if !strings.Contains(logs.String(), "ambiguous_credentials") {
		t.Fatalf("rejection reason not ambiguous_credentials: %s", logs.String())
	}
	if strings.Contains(logs.String(), jwt) {
		t.Fatal("the JWT reached the log")
	}
	resp, err = get(client(authority.agentSVID(t)), "")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("client certificate alone = %d, want 200", resp.StatusCode)
	}
	if resp, err = get(client(nil), "Bearer "+jwt); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a JWT without a client certificate reached the handler (%d): the listener must require a certificate", resp.StatusCode)
	}
	untrusted := newTestAuthority(t, testTD)
	if resp, err = get(&http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(untrusted.agentSVID(t), authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))}}, ""); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a client certificate from an untrusted CA reached the handler (%d)", resp.StatusCode)
	}
}

// TestTrustedIssuersOptionalClientCert: with the switch on, the hosted mTLS
// listener lets a client without a certificate connect; such a client reaches only the invoke and
// identity routes (/metrics, /readyz and /healthz answer it 404), a presented certificate is still
// verified, and with the switch off a certificate stays required.
func TestTrustedIssuersOptionalClientCert(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true")
	// item J: the hosted run relay, against a fake upstream.
	relayUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "01999999-0000-7000-8000-000000000a0d", "tenant_id": r.Header.Get(toolgw.RunRelayTenantHeader),
			"agent_version_id": "01999999-0000-7000-8000-000000000a03", "attached": true})
	}))
	t.Cleanup(relayUpstream.Close)
	t.Setenv(envRunRelay, relayUpstream.URL)
	t.Setenv(envRunRelayServerID, "spiffe://"+testTD+"/ns/platform/sa/control-api")
	t.Setenv(envValkeyAddr, "valkey:6379")
	t.Setenv("TOOLGW_GATEWAY_PER_MINUTE", "60")
	relayOpts := runRelayOptions{Client: relayUpstream.Client(), Counter: &relayMemCounter{}}
	authority := newTestAuthority(t, testTD)
	// The directory's first read fails against the unreachable DSN and is only logged.
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t)), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, RunRelay: relayOpts})
	waitReady(t, p)
	if p.TLS == nil || p.TLS.ClientAuth != tls.RequestClientCert || p.TLS.VerifyPeerCertificate == nil {
		t.Fatalf("listener with trusted issuers on: TLS %v", p.TLS)
	}
	serverURL := serveTLS(t, p)
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.TLSClientConfig(authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))},
		Timeout: 10 * time.Second}
	withCert := func(svid *x509svid.SVID) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(svid, authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))},
			Timeout: 10 * time.Second}
	}

	conn, err := tls.Dial("tcp", strings.TrimPrefix(serverURL, "https://"), tlsconfig.TLSClientConfig(authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td)))
	if err != nil {
		t.Fatalf("a client without a certificate did not complete the handshake: %v", err)
	}
	_ = conn.Close()

	do := func(c *http.Client, method, path, bearer string) int {
		t.Helper()
		req, err := http.NewRequest(method, serverURL+path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/metrics", "/readyz", "/healthz"} {
		if code := do(plain, http.MethodGet, path, ""); code != http.StatusNotFound {
			t.Fatalf("GET %s without a certificate = %d, want 404", path, code)
		}
	}
	if code := do(plain, http.MethodGet, identityPath, ""); code != http.StatusUnauthorized {
		t.Fatalf("identity route without a certificate or bearer = %d, want 401", code)
	}
	jwt := authority.jwt(t, authority.agentID(t), "tool-gw", testIssuer, time.Now(), time.Now().Add(5*time.Minute))
	if code := do(plain, http.MethodGet, identityPath, jwt); code != http.StatusOK {
		t.Fatalf("identity route with the agent JWT-SVID = %d, want 200", code)
	}
	if code := do(plain, http.MethodPost, invokePath, ""); code == http.StatusNotFound {
		t.Fatal("the invoke route without a certificate is 404: it must reach the gateway")
	}
	// the MCP endpoint is open to a client without a certificate, which then authenticates by bearer.
	if code := do(plain, http.MethodPost, mcpPath, ""); code != http.StatusUnauthorized {
		t.Fatalf("the MCP route without a certificate or bearer = %d, want 401 (404 means certOnlyOutside hides it)", code)
	}
	// Item J: the run relay's start route is open to a client without a certificate, by the JWT-SVID.
	relayReq, err := http.NewRequest(http.MethodPost, serverURL+"/v1/tool-gateway/runs",
		strings.NewReader(`{"agent_version_id":"01999999-0000-7000-8000-000000000a03","purpose":"session","environment":"staging"}`))
	if err != nil {
		t.Fatal(err)
	}
	relayReq.Header.Set("Authorization", "Bearer "+jwt)
	relayReq.Header.Set("Idempotency-Key", "agent-guard-hook.run.optional-cert")
	relayResp, err := plain.Do(relayReq)
	if err != nil {
		t.Fatalf("POST /v1/tool-gateway/runs without a certificate: %v", err)
	}
	_ = relayResp.Body.Close()
	if relayResp.StatusCode != http.StatusCreated {
		t.Fatalf("run relay start without a certificate, with the JWT-SVID = %d, want 201 (404 means certOnlyOutside hides it)", relayResp.StatusCode)
	}
	if code := do(withCert(authority.agentSVID(t)), http.MethodGet, "/metrics", ""); code != http.StatusOK {
		t.Fatalf("GET /metrics with the agent SVID = %d, want 200", code)
	}
	untrusted := newTestAuthority(t, testTD)
	if resp, err := withCert(untrusted.agentSVID(t)).Get(serverURL + identityPath); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("a certificate from an untrusted authority reached the handler (%d)", resp.StatusCode)
	}

	// The switch off: a certificate is required again.
	t.Setenv("TOOLGW_TRUSTED_ISSUERS", "false")
	off := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t)), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}})
	waitReady(t, off)
	offURL := serveTLS(t, off)
	if resp, err := plain.Get(offURL + identityPath); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("with the switch off a client without a certificate reached the handler (%d)", resp.StatusCode)
	}
}

// serveTLS serves p over a real TLS listener with p.TLS, as main() does.
func serveTLS(t *testing.T, p *testProcess) string {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", p.TLS)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p.Handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + listener.Addr().String()
}

// TestTrustedIssuersNeedTools: the switch without AGP_TOOLS_ENABLED is a boot error.
func TestTrustedIssuersNeedTools(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true")
	t.Setenv("AGP_TOOLS_ENABLED", "")
	authority := newTestAuthority(t, testTD)
	_, err := boot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t))}})
	if err == nil || !strings.Contains(err.Error(), "TOOLGW_TRUSTED_ISSUERS") {
		t.Fatalf("boot with the switch on and tools off = %v, want an error naming TOOLGW_TRUSTED_ISSUERS", err)
	}
}

func waitReady(t *testing.T, p *testProcess) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := p.identity.Ready(context.Background()); err == nil {
			if got := dependencyReady(t, p.metrics, "spiffe_bundle"); got != 1 {
				t.Fatalf("identity ready but toolgw_dependency_ready{dependency=spiffe_bundle} = %v", got)
			}
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("identity sources never became ready: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// bootGateState returns the state label set to 1 for gate on toolgw_boot_gates.
func bootGateState(t *testing.T, reg *prometheus.Registry, gate string) string {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "toolgw_boot_gates" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["gate"] == gate && m.GetGauge().GetValue() == 1 {
				return labels["state"]
			}
		}
	}
	return ""
}

func newBufferLogger(buf *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(buf, nil)) }

// dependencyReady reads toolgw_dependency_ready for dependency (-1 when absent).
func dependencyReady(t *testing.T, reg *prometheus.Registry, dependency string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "toolgw_dependency_ready" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "dependency" && l.GetValue() == dependency {
					return m.GetGauge().GetValue()
				}
			}
		}
	}
	return -1
}
