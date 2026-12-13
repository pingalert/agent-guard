package main

import (
	"bytes"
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
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// local demo seams, driven through the functions main calls (loadBootConfig,
// assemble, build): the local issuer key file, the *_FILE credentials and the plain-HTTP
// webhook flag. The two relaxations are boot errors in every environment but local; with
// the new variables unset nothing here changes what the process does. Keys are generated
// per test and never written anywhere but t.TempDir().

const (
	localIssuerName = "https://local-issuer.platform.local"
	envLocalKeyFile = "TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE"
	envPlainHTTP    = "TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP"
)

// environmentsOtherThanLocal is every environment name the gateway knows except local, then
// the values that are not environments at all (unset, the legacy alias, near misses).
var (
	knownOtherEnvironments = []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
	notEnvironments        = []string{"", "prod", "Local", "LOCAL", " local", "local ", "dev"}
)

// TestEveryKnownEnvironmentIsCovered pins the table above to the gateway's own vocabulary:
// a new environment name must be added to the refusal tables.
func TestEveryKnownEnvironmentIsCovered(t *testing.T) {
	want := append([]string{"local"}, knownOtherEnvironments...)
	if len(canonicalEnvironments) != len(want) {
		t.Fatalf("canonicalEnvironments = %v, tables cover %v", canonicalEnvironments, want)
	}
	for _, name := range want {
		found := false
		for _, known := range canonicalEnvironments {
			found = found || known == name
		}
		if !found {
			t.Fatalf("environment %q is in the tables but not in canonicalEnvironments %v", name, canonicalEnvironments)
		}
	}
}

// localIssuerKeys is a generated local issuer key pair with the public half in a PEM file.
type localIssuerKeys struct {
	private *ecdsa.PrivateKey
	pubFile string
}

func newLocalIssuerKeys(t testing.TB) *localIssuerKeys {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &localIssuerKeys{private: key, pubFile: writeTemp(t, "local-issuer-public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

func writeTemp(t testing.TB, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// mint issues a token with the code cmd/local-svid runs (wim.NewLocalIssuer + Mint).
func (k *localIssuerKeys) mint(t testing.TB, tenant, agent string, ttl time.Duration) string {
	t.Helper()
	issuer, err := wim.NewLocalIssuer("local", spiffeid.RequireTrustDomainFromString(testTD), gatewayAudience, localIssuerName, k.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Mint(wim.WorkloadID{TenantID: tenant, AgentID: agent}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// sign builds an ES256 token with explicit claims under this key's own key id (what the
// mint refuses to produce: a wrong audience, an over-long lifetime, an expired token).
func (k *localIssuerKeys) sign(t testing.TB, signer *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	kid, err := wim.LocalIssuerKeyID(&k.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signing := jwtSegment(t, map[string]any{"alg": "ES256", "kid": kid, "typ": "JWT"}) + "." + jwtSegment(t, claims)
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

func jwtSegment(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func localIssuerClaims(tenant, agent string, issuedAt time.Time, ttl time.Duration) map[string]any {
	return map[string]any{"sub": "spiffe://" + testTD + "/tenant/" + tenant + "/agent/" + agent, "aud": []string{gatewayAudience},
		"iss": localIssuerName, "iat": issuedAt.Unix(), "exp": issuedAt.Add(ttl).Unix()}
}

// rejectedLocalIssuerTokens is every wrong credential of the brief: each must be 401.
func rejectedLocalIssuerTokens(t testing.TB, keys *localIssuerKeys, tenant, agent string) map[string]string {
	t.Helper()
	now := time.Now()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(mutate func(map[string]any)) map[string]any {
		claims := localIssuerClaims(tenant, agent, now, 5*time.Minute)
		mutate(claims)
		return claims
	}
	kid, err := wim.LocalIssuerKeyID(&keys.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&keys.private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	valid := localIssuerClaims(tenant, agent, now, 5*time.Minute)
	hsSigning := jwtSegment(t, map[string]any{"alg": "HS256", "kid": kid, "typ": "JWT"}) + "." + jwtSegment(t, valid)
	mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	mac.Write([]byte(hsSigning))
	fake, err := wim.NewFakeIssuer("local", spiffeid.RequireTrustDomainFromString(testTD), gatewayAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	fakeToken, err := fake.Mint(wim.WorkloadID{TenantID: tenant, AgentID: agent}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	good := keys.sign(t, keys.private, valid)
	parts := strings.Split(good, ".")
	return map[string]string{
		"wrong_key":            keys.sign(t, other, valid),
		"wrong_audience":       keys.sign(t, keys.private, with(func(c map[string]any) { c["aud"] = []string{"control-api"} })),
		"wrong_issuer":         keys.sign(t, keys.private, with(func(c map[string]any) { c["iss"] = "https://spire.platform.local" })),
		"expired":              keys.sign(t, keys.private, localIssuerClaims(tenant, agent, now.Add(-10*time.Minute), 9*time.Minute)),
		"ttl_over_900s":        keys.sign(t, keys.private, localIssuerClaims(tenant, agent, now, 901*time.Second)),
		"alg_none":             jwtSegment(t, map[string]any{"alg": "none", "kid": kid, "typ": "JWT"}) + "." + jwtSegment(t, valid) + ".",
		"alg_hs256":            hsSigning + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
		"other_tenant_claim":   keys.sign(t, keys.private, with(func(c map[string]any) { c["tenant_id"] = "01999999-0000-7000-8000-00000000ffff" })),
		"foreign_trust_domain": keys.sign(t, keys.private, with(func(c map[string]any) { c["sub"] = "spiffe://foreign.example/tenant/" + tenant + "/agent/" + agent })),
		"not_an_agent":         keys.sign(t, keys.private, with(func(c map[string]any) { c["sub"] = "spiffe://" + testTD + "/ns/platform/sa/worker" })),
		"fake_issuer_token":    fakeToken,
		"tampered_signature":   parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])),
	}
}

// localIssuerEnv is the local identity environment backed by the local issuer key file.
func localIssuerEnv(t *testing.T, keys *localIssuerKeys) {
	t.Helper()
	validBaseEnv(t)
	t.Setenv("AGP_IDENTITY_ENABLED", "true")
	t.Setenv("TOOLGW_ENVIRONMENT", "local")
	t.Setenv("TOOLGW_SPIFFE_TRUST_DOMAIN", testTD)
	t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", localIssuerName)
	t.Setenv(envLocalKeyFile, keys.pubFile)
	t.Setenv("TOOLGW_RISK_MAP_FILE", riskMapPath(t))
}

// TestLocalIssuerBootConfig: TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE is accepted only in
// local, with identity on, an issuer, neither of the other two identity sources and a
// readable ECDSA P-256 PKIX public key. Everything else is a boot error.
func TestLocalIssuerBootConfig(t *testing.T) {
	keys := newLocalIssuerKeys(t)

	t.Run("local_valid", func(t *testing.T) {
		localIssuerEnv(t, keys)
		cfg, err := loadBootConfig(getenvFromOS)
		if err != nil {
			t.Fatalf("valid local issuer configuration refused: %v", err)
		}
		id := cfg.Identity
		if id.LocalIssuerKey == nil || !id.LocalIssuerKey.Equal(&keys.private.PublicKey) || id.FakeIssuer || id.Socket != "" || id.MTLS ||
			id.Issuer != localIssuerName || id.Environment != "local" {
			t.Fatalf("identity config = %+v", id)
		}
	})

	// With identity on and an otherwise valid configuration for that environment, so the
	// local-only rule is the only thing that can refuse it.
	for _, environment := range knownOtherEnvironments {
		t.Run("identity_on_"+environment, func(t *testing.T) {
			identityEnv(t) // staging-shaped: socket, issuer, TOOLGW_TLS=spiffe
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			verdictKeyFor(t, environment)
			if environment == "ci" {
				t.Setenv("TOOLGW_TLS", "")
			}
			if _, err := loadBootConfig(getenvFromOS); err != nil {
				t.Fatalf("control: %s without the key file must boot: %v", environment, err)
			}
			for _, socket := range []string{"unix:///run/spire/agent-sockets/spire-agent.sock", ""} {
				t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", socket)
				t.Setenv(envLocalKeyFile, keys.pubFile)
				assertBootError(t, envLocalKeyFile, "local-only")
			}
		})
		t.Run("identity_off_"+environment, func(t *testing.T) {
			validBaseEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			if _, err := loadBootConfig(getenvFromOS); err != nil {
				t.Fatalf("control: identity off in %s must boot: %v", environment, err)
			}
			t.Setenv(envLocalKeyFile, keys.pubFile)
			assertBootError(t, envLocalKeyFile, "local-only")
		})
	}
	for _, environment := range notEnvironments {
		for _, identity := range []string{"true", ""} {
			t.Run("not_an_environment_"+environment+"_identity_"+identity, func(t *testing.T) {
				localIssuerEnv(t, keys)
				t.Setenv("AGP_IDENTITY_ENABLED", identity)
				t.Setenv("TOOLGW_ENVIRONMENT", environment)
				assertBootError(t, envLocalKeyFile, "local-only")
			})
		}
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
	sec1, err := x509.MarshalECPrivateKey(keys.private)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(keys.pubFile)
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }

	for _, tc := range []struct {
		name string
		env  func(*testing.T)
		want []string
	}{
		{"identity_off_in_local", func(t *testing.T) { t.Setenv("AGP_IDENTITY_ENABLED", "") }, []string{envLocalKeyFile, "AGP_IDENTITY_ENABLED"}},
		{"with_fake_issuer", func(t *testing.T) {
			t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true")
			t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", "")
		},
			[]string{envLocalKeyFile, "TOOLGW_SPIFFE_FAKE_ISSUER", "mutually exclusive"}},
		{"with_fake_issuer_and_issuer", func(t *testing.T) { t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "true") },
			[]string{envLocalKeyFile, "TOOLGW_SPIFFE_FAKE_ISSUER", "mutually exclusive"}},
		{"with_spire_socket", func(t *testing.T) { t.Setenv("TOOLGW_SPIFFE_ENDPOINT_SOCKET", "unix:///run/spire/agent.sock") },
			[]string{envLocalKeyFile, "TOOLGW_SPIFFE_ENDPOINT_SOCKET", "mutually exclusive"}},
		{"issuer_missing", func(t *testing.T) { t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", "") }, []string{"TOOLGW_SPIFFE_JWT_ISSUER", envLocalKeyFile}},
		{"issuer_is_the_fake_issuer", func(t *testing.T) { t.Setenv("TOOLGW_SPIFFE_JWT_ISSUER", wim.FakeIssuerURI) }, []string{"TOOLGW_SPIFFE_JWT_ISSUER", envLocalKeyFile}},
		{"fake_issuer_flag_garbage", func(t *testing.T) { t.Setenv("TOOLGW_SPIFFE_FAKE_ISSUER", "yes") }, []string{"TOOLGW_SPIFFE_FAKE_ISSUER"}},
		{"tls_set_in_local", func(t *testing.T) { t.Setenv("TOOLGW_TLS", "spiffe") }, []string{"TOOLGW_TLS"}},
		{"file_missing", func(t *testing.T) { t.Setenv(envLocalKeyFile, filepath.Join(t.TempDir(), "absent.pem")) }, []string{envLocalKeyFile, "unreadable"}},
		{"file_is_a_directory", func(t *testing.T) { t.Setenv(envLocalKeyFile, t.TempDir()) }, []string{envLocalKeyFile, "unreadable"}},
		{"file_empty", func(t *testing.T) { t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", nil)) }, []string{envLocalKeyFile, "PUBLIC KEY"}},
		{"file_not_pem", func(t *testing.T) { t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", []byte("not a key"))) }, []string{envLocalKeyFile, "PUBLIC KEY"}},
		{"file_private_key", func(t *testing.T) { t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", block("EC PRIVATE KEY", sec1))) }, []string{envLocalKeyFile, "PUBLIC KEY"}},
		{"file_p384", func(t *testing.T) { t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", block("PUBLIC KEY", p384DER))) }, []string{envLocalKeyFile, "P-256"}},
		{"file_rsa", func(t *testing.T) { t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", block("PUBLIC KEY", rsaDER))) }, []string{envLocalKeyFile, "P-256"}},
		{"file_two_keys", func(t *testing.T) {
			t.Setenv(envLocalKeyFile, writeTemp(t, "k.pem", append(append([]byte{}, pubPEM...), pubPEM...)))
		}, []string{envLocalKeyFile, "PUBLIC KEY"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localIssuerEnv(t, keys)
			tc.env(t)
			assertBootError(t, tc.want...)
		})
	}

	// The wiring refuses a local issuer key outside local even if a caller bypassed the
	// configuration check (wim.NewVerifier refuses the bundles), and refuses it combined
	// with another identity source.
	t.Run("key_object_outside_local", func(t *testing.T) {
		for _, environment := range knownOtherEnvironments {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			verdictKeyFor(t, environment)
			if environment == "ci" {
				t.Setenv("TOOLGW_TLS", "")
			}
			cfg, err := loadBootConfig(getenvFromOS)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Identity.LocalIssuerKey = &keys.private.PublicKey
			cfg.Identity.Socket = ""
			if w, err := newWorkloadIdentity(context.Background(), cfg.Identity, identityOptions{}); err == nil {
				w.Close()
				t.Fatalf("identity wiring accepted a local issuer key in %s", environment)
			}
		}
	})
	// loadLocalIssuerKey applies the local-only rule itself as well (the check before the
	// identity switch makes it unreachable through loadIdentityConfig).
	t.Run("key_loader_outside_local", func(t *testing.T) {
		for _, environment := range append(append([]string{}, knownOtherEnvironments...), notEnvironments...) {
			key, err := loadLocalIssuerKey(func(string) string { return "" }, identityConfig{Enabled: true, Environment: environment, Issuer: localIssuerName}, keys.pubFile)
			if key != nil || err == nil || !strings.Contains(err.Error(), "local-only") {
				t.Fatalf("environment %q: key loaded (err=%v)", environment, err)
			}
		}
		if key, err := loadLocalIssuerKey(func(string) string { return "" }, identityConfig{Enabled: true, Environment: "local", Issuer: localIssuerName}, keys.pubFile); err != nil || key == nil {
			t.Fatalf("control: local refused: %v", err)
		}
	})
	t.Run("key_object_with_another_source", func(t *testing.T) {
		localIssuerEnv(t, keys)
		cfg, err := loadBootConfig(getenvFromOS)
		if err != nil {
			t.Fatal(err)
		}
		withFake, withSocket := cfg.Identity, cfg.Identity
		withFake.FakeIssuer = true
		withSocket.Socket = "unix:///run/spire/agent.sock"
		for name, id := range map[string]identityConfig{"fake_issuer": withFake, "socket": withSocket} {
			if w, err := newWorkloadIdentity(context.Background(), id, identityOptions{}); err == nil {
				w.Close()
				t.Fatalf("identity wiring accepted a local issuer key together with %s", name)
			}
		}
	})
}

// assertBootError: loadBootConfig fails and the error names every want.
func assertBootError(t *testing.T, want ...string) {
	t.Helper()
	_, err := loadBootConfig(getenvFromOS)
	if err == nil {
		t.Fatalf("boot accepted the configuration (want an error naming %v)", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not name %q", err, w)
		}
	}
}

// TestLocalIssuerAuthenticates: the process booted with the local issuer key file accepts a
// token minted from the matching private key (the agent identity, never anything else) and
// answers 401 to every wrong token, to static keys and to a missing credential, on both
// routes. Enabling the seam is logged.
func TestLocalIssuerAuthenticates(t *testing.T) {
	keys := newLocalIssuerKeys(t)
	localIssuerEnv(t, keys)
	logs := &bytes.Buffer{}
	p := mustBoot(t, bootOptions{Identity: identityOptions{Logger: slog.New(slog.NewTextHandler(logs, nil))}})
	if p.TLS != nil {
		t.Fatal("local keeps plain HTTP")
	}
	if !strings.Contains(logs.String(), "tool-gw.local_issuer_enabled") {
		t.Fatalf("enabling the local issuer was not logged: %s", logs.String())
	}
	if err := p.identity.Ready(context.Background()); err != nil {
		t.Fatalf("spiffe_bundle readiness with a local issuer key: %v", err)
	}

	token := keys.mint(t, testTenant, testAgent, 10*time.Minute)
	rec := serve(p.Handler, http.MethodGet, identityPath, bearerHeader(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("identity route with a local issuer token = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["tenant_id"] != testTenant || body["agent_id"] != testAgent || body["trust_domain"] != testTD {
		t.Fatalf("identity body = %v", body)
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(logs.String(), token) {
		t.Fatal("the credential was echoed or logged")
	}
	// The maximum lifetime is accepted.
	if rec = serve(p.Handler, http.MethodGet, identityPath, bearerHeader(keys.mint(t, testTenant, testAgent, 900*time.Second))); rec.Code != http.StatusOK {
		t.Fatalf("900s token = %d %s", rec.Code, rec.Body.String())
	}

	rejected := rejectedLocalIssuerTokens(t, keys, testTenant, testAgent)
	for name, bad := range rejected {
		for _, route := range []struct{ method, path string }{{http.MethodGet, identityPath}, {http.MethodPost, invokePath}} {
			rec := serve(p.Handler, route.method, route.path, bearerHeader(bad))
			if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "ERROR_CODE_V1_UNAUTHENTICATED" {
				t.Fatalf("%s on %s = %d %s, want 401", name, route.path, rec.Code, rec.Body.String())
			}
		}
	}
	for name, headers := range map[string]map[string]string{
		"no_credential":        nil,
		"x_api_key":            {"X-Api-Key": "ak_live_static"},
		"x_api_key_with_token": {"X-Api-Key": "ak_live_static", "Authorization": "Bearer " + token},
		"x_agent_key":          {"X-Agent-Key": "static"},
		"basic":                {"Authorization": "Basic dXNlcjpwYXNz"},
		"opaque_bearer":        {"Authorization": "Bearer sk_static_agent_key"},
		"tenant_headers_only":  {"X-Ent-Local-Tenant": testTenant, "X-Ent-Local-Principal": testAgent, "X-Ent-Local-Role": "admin"},
	} {
		for _, route := range []struct{ method, path string }{{http.MethodGet, identityPath}, {http.MethodPost, invokePath}} {
			if rec := serve(p.Handler, route.method, route.path, headers); rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s on %s = %d %s, want 401", name, route.path, rec.Code, rec.Body.String())
			}
		}
	}
	// An X.509-SVID, even from a real-looking authority, never verifies against the local
	// issuer's bundles.
	authority := newTestAuthority(t, testTD)
	if rec := serve(p.Handler, http.MethodGet, identityPath, nil, withPeer(authority.agentSVID(t))); rec.Code != http.StatusUnauthorized {
		t.Fatalf("X.509-SVID against the local issuer = %d %s, want 401", rec.Code, rec.Body.String())
	}
}

func bearerHeader(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// TestCredentialFilesBoot: each of the four credentials may come from NAME_FILE; both forms
// set, or an unreadable or empty file, is a boot error naming the variable (never the
// value), whichever packs are on; with NAME_FILE unset the plain value is used untouched.
func TestCredentialFilesBoot(t *testing.T) {
	const secret = "file-credential-s3cr3t"
	variables := []string{"TOOLGW_DATABASE_URL", "TOOLGW_VALKEY_PASSWORD", "TOOLGW_KILL_VALKEY_PASSWORD", "TOOLGW_HITL_VALKEY_PASSWORD", "TOOLGW_RUN_TAINT_VALKEY_PASSWORD"}
	if len(variables) != len(credentialVariables) {
		t.Fatalf("credentialVariables = %v", credentialVariables)
	}
	for _, name := range variables {
		for _, tools := range []string{"true", ""} {
			t.Run(name+"_tools_"+tools, func(t *testing.T) {
				validBaseEnv(t)
				t.Setenv("AGP_TOOLS_ENABLED", tools)
				t.Setenv(name, "")
				t.Setenv(name+"_FILE", writeTemp(t, "credential", []byte(secret+"\n")))
				cfg, err := loadBootConfig(getenvFromOS)
				if err != nil {
					t.Fatalf("%s_FILE refused: %v", name, err)
				}
				if name == "TOOLGW_HITL_VALKEY_PASSWORD" && cfg.Gates.HITLValkeyPassword != secret {
					t.Fatalf("HITL password from file = %q", cfg.Gates.HITLValkeyPassword)
				}
				if name == "TOOLGW_RUN_TAINT_VALKEY_PASSWORD" && cfg.Gates.RunTaintValkeyPassword != secret {
					t.Fatal("run-taint password not read from its file")
				}

				t.Setenv(name, "plain-credential")
				assertCredentialError(t, secret, name, name+"_FILE", "both set")

				t.Setenv(name, "")
				t.Setenv(name+"_FILE", filepath.Join(t.TempDir(), "absent"))
				assertCredentialError(t, secret, name+"_FILE", "unreadable")

				t.Setenv(name+"_FILE", writeTemp(t, "empty", []byte("\n")))
				assertCredentialError(t, secret, name+"_FILE", "empty")
			})
		}
	}

	t.Run("unset_keeps_the_plain_values", func(t *testing.T) {
		validBaseEnv(t)
		t.Setenv("TOOLGW_HITL_VALKEY_PASSWORD", " plain hitl password ")
		cfg, err := loadBootConfig(getenvFromOS)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Gates.HITLValkeyPassword != " plain hitl password " {
			t.Fatalf("plain HITL password changed: %q", cfg.Gates.HITLValkeyPassword)
		}
		if cfg.Gates != loadGateConfig(getenvFromOS) {
			t.Fatalf("gate config differs from loadGateConfig with no *_FILE variable set: %+v", cfg.Gates)
		}
	})

	// build() (the function that opens the database and installs the limiter) reads the
	// DSN and the limiter password from their files.
	t.Run("build_reads_the_files", func(t *testing.T) {
		validBaseEnv(t)
		dsn := os.Getenv("TOOLGW_DATABASE_URL")
		t.Setenv("TOOLGW_DATABASE_URL", "")
		if _, _, err := build(prometheus.NewRegistry(), toolgw.RejectAll{}); err == nil || !strings.Contains(err.Error(), "TOOLGW_DATABASE_URL is required") {
			t.Fatalf("control: build without a DSN err = %v", err)
		}
		t.Setenv("TOOLGW_DATABASE_URL_FILE", writeTemp(t, "dsn", []byte(dsn+"\n")))
		t.Setenv("TOOLGW_VALKEY_ADDR", "127.0.0.1:1")
		t.Setenv("TOOLGW_GATEWAY_PER_MINUTE", "60")
		t.Setenv("TOOLGW_VALKEY_PASSWORD_FILE", writeTemp(t, "valkey", []byte(secret+"\n")))
		gw, db, err := build(prometheus.NewRegistry(), toolgw.RejectAll{})
		if err != nil || gw == nil || db == nil {
			t.Fatalf("build with *_FILE credentials: %v", err)
		}
		_ = db.Close()

		t.Setenv("TOOLGW_VALKEY_PASSWORD", "plain-credential")
		if _, _, err = build(prometheus.NewRegistry(), toolgw.RejectAll{}); err == nil || !strings.Contains(err.Error(), "TOOLGW_VALKEY_PASSWORD_FILE are both set") {
			t.Fatalf("build with both limiter password forms err = %v", err)
		}
		t.Setenv("TOOLGW_VALKEY_PASSWORD", "")
		t.Setenv("TOOLGW_DATABASE_URL", dsn)
		if _, _, err = build(prometheus.NewRegistry(), toolgw.RejectAll{}); err == nil || !strings.Contains(err.Error(), "TOOLGW_DATABASE_URL_FILE are both set") || strings.Contains(err.Error(), "tester:pw") {
			t.Fatalf("build with both DSN forms err = %v", err)
		}
	})
}

func assertCredentialError(t *testing.T, secret string, want ...string) {
	t.Helper()
	_, err := loadBootConfig(getenvFromOS)
	if err == nil {
		t.Fatalf("boot accepted the configuration (want an error naming %v)", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not name %q", err, w)
		}
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "plain-credential") {
		t.Fatalf("error carries a credential: %q", err)
	}
}

// TestPlainHTTPFlagBoot: TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP is accepted only as "enabled" in
// local; any value in any other environment is a boot error, identity on or off.
func TestPlainHTTPFlagBoot(t *testing.T) {
	t.Run("local_identity_on", func(t *testing.T) {
		localFakeEnv(t)
		t.Setenv(envPlainHTTP, "enabled")
		if _, err := loadBootConfig(getenvFromOS); err != nil {
			t.Fatalf("local + enabled refused: %v", err)
		}
		for _, value := range []string{"true", "1", "Enabled", "disabled"} {
			t.Setenv(envPlainHTTP, value)
			assertBootError(t, envPlainHTTP)
		}
	})
	t.Run("local_identity_off", func(t *testing.T) {
		validBaseEnv(t)
		t.Setenv("TOOLGW_ENVIRONMENT", "local")
		t.Setenv(envPlainHTTP, "enabled")
		if _, err := loadBootConfig(getenvFromOS); err != nil {
			t.Fatalf("local + enabled with identity off refused: %v", err)
		}
	})
	for _, environment := range knownOtherEnvironments {
		t.Run("identity_on_"+environment, func(t *testing.T) {
			identityEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			verdictKeyFor(t, environment)
			if environment == "ci" {
				t.Setenv("TOOLGW_TLS", "")
			}
			if _, err := loadBootConfig(getenvFromOS); err != nil {
				t.Fatalf("control: %s without the flag must boot: %v", environment, err)
			}
			for _, value := range []string{"enabled", "true", "disabled"} {
				t.Setenv(envPlainHTTP, value)
				assertBootError(t, envPlainHTTP, "local-only", "TOOLGW_ENVIRONMENT")
			}
		})
		t.Run("identity_off_"+environment, func(t *testing.T) {
			validBaseEnv(t)
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			t.Setenv(envPlainHTTP, "enabled")
			assertBootError(t, envPlainHTTP, "local-only")
		})
	}
	for _, environment := range notEnvironments {
		t.Run("not_an_environment_"+environment, func(t *testing.T) {
			validBaseEnv(t) // identity off: TOOLGW_ENVIRONMENT is otherwise not read at all
			t.Setenv("TOOLGW_ENVIRONMENT", environment)
			if _, err := loadBootConfig(getenvFromOS); err != nil {
				t.Fatalf("control: identity off with environment %q must boot: %v", environment, err)
			}
			t.Setenv(envPlainHTTP, "enabled")
			assertBootError(t, envPlainHTTP, "local-only")
		})
	}

	// In local with the flag, build() installs the webhook executor (its metrics appear);
	// outside local the executor is not installed even if build() is reached.
	t.Run("build_installs_the_executor_in_local", func(t *testing.T) {
		t.Cleanup(func() { _ = toolgw.RegisterExecutor(toolgw.InprocStub{}) })
		validBaseEnv(t)
		t.Setenv("TOOLGW_ENVIRONMENT", "local")
		t.Setenv(webhook.EnvAllowedHosts, "demo-tools:8444")
		t.Setenv(envPlainHTTP, "enabled")
		reg := prometheus.NewRegistry()
		_, db, err := build(reg, toolgw.RejectAll{})
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		if !hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
			t.Fatal("the webhook executor was not installed in local with the flag")
		}

		t.Setenv("TOOLGW_ENVIRONMENT", "staging")
		reg = prometheus.NewRegistry()
		if _, db, err = build(reg, toolgw.RejectAll{}); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		if hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
			t.Fatal("the webhook executor was installed with the plain-HTTP flag outside local")
		}
	})
}
