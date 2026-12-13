package toolgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// the authenticator hands wim.VerifyPresented the request's scheme, token,
// DPoP proofs, method and URI. The SVIDs and proofs are signed at run time; the replay cache is
// an in-memory fake.

type memoryReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *memoryReplay) Claim(_ context.Context, key string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen[key] {
		return false, nil
	}
	m.seen[key] = true
	return true, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// es256 signs header.claims with key (compact JWS, R || S).
func es256(t testing.TB, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	rawHeader, _ := json.Marshal(header)
	rawClaims, _ := json.Marshal(claims)
	signing := b64url(rawHeader) + "." + b64url(rawClaims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return signing + "." + b64url(raw)
}

// dpopClient is an agent's DPoP key: its public jwk and RFC 7638 thumbprint.
type dpopClient struct {
	key        *ecdsa.PrivateKey
	jwk        map[string]any
	thumbprint string
}

func newDPoPClient(t testing.TB) *dpopClient {
	key := ecKey(t)
	x, y := make([]byte, 32), make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + b64url(x) + `","y":"` + b64url(y) + `"}`))
	return &dpopClient{key: key, jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": b64url(x), "y": b64url(y)}, thumbprint: b64url(sum[:])}
}

// proof is a DPoP proof for token at method and htu, issued now with a fresh jti.
func (c *dpopClient) proof(t testing.TB, token, method, htu string, now time.Time) string {
	ath := sha256.Sum256([]byte(token))
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		t.Fatal(err)
	}
	return es256(t, c.key, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": c.jwk},
		map[string]any{"jti": b64url(jti), "htm": method, "htu": htu, "iat": now.Unix(), "ath": b64url(ath[:])})
}

// replayDigest matches a hex SHA-256 digest, the shape of a replay key.
var replayDigest = regexp.MustCompile(`[0-9a-f]{64}`)

// assertNoCredential fails when log holds credential material (: a refusal logs a fixed
// reason only): any of values, the jti or htu of a JWS among them, or a hex SHA-256 digest.
func assertNoCredential(t testing.TB, name, log string, values ...string) {
	t.Helper()
	for _, value := range values {
		if parts := strings.Split(value, "."); len(parts) == 3 {
			raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
			var claims map[string]any
			_ = json.Unmarshal(raw, &claims)
			for _, member := range []string{"jti", "htu"} {
				if s, ok := claims[member].(string); ok {
					values = append(values, s)
				}
			}
		}
	}
	for _, value := range values {
		if value != "" && strings.Contains(log, value) {
			t.Fatalf("%s: the log holds credential material: %q", name, log)
		}
	}
	if replayDigest.MatchString(log) {
		t.Fatalf("%s: the log holds a hex digest: %q", name, log)
	}
}

// boundJWT is a SPIRE-style JWT-SVID whose cnf.jkt binds it to jkt.
func (s *spireLike) boundJWT(t testing.TB, tenant, agent string, iat time.Time, ttl time.Duration, jkt string) string {
	t.Helper()
	return es256(t, s.jwtKey, map[string]any{"alg": "ES256", "kid": s.kid, "typ": "JWT"}, map[string]any{"sub": spiffeURI(tenant, agent),
		"aud": []string{"tool-gw"}, "iss": spireIssuer, "iat": iat.Unix(), "exp": iat.Add(ttl).Unix(), "cnf": map[string]any{"jkt": jkt}})
}

// TestAuthenticatorPresentsDPoP: "Authorization: DPoP" with one proof naming the request's method
// and URI (http without TLS, https with it, the Host and path the client sent) verifies, at the
// identity route and through Authenticate; a proof for another method, scheme or path, a bound
// token sent as Bearer and a DPoP header beside a client certificate are 401 with their reason,
// and the log holds no token, proof, proof jti or htu, thumbprint or digest.
func TestAuthenticatorPresentsDPoP(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	clock := newTestClock(start)
	authority := newSpireLike(t)
	verifier := hostedVerifier(t, "hybrid-dp", authority, clock)
	if err := verifier.SetReplay(wim.ReplayPolicy{Cache: &memoryReplay{seen: map[string]bool{}}}); err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	auth, err := NewWorkloadAuthenticator(verifier, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	client := newDPoPClient(t)
	token := authority.boundJWT(t, tenantA, agentP4, start, 5*time.Minute, client.thumbprint)
	handler := NewIdentityHandler(auth, func(context.Context) bool { return true })
	var lastProof string
	get := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://gw.example/v1/tool-gateway/identity", nil)
		mutate(req)
		lastProof = req.Header.Get("DPoP")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	dpop := func(proof string, tlsOn bool) func(*http.Request) {
		return func(r *http.Request) {
			r.Header.Set("Authorization", "DPoP "+token)
			r.Header.Set("DPoP", proof)
			if tlsOn {
				r.TLS = &tls.ConnectionState{}
			} else {
				r.TLS = nil
			}
		}
	}
	leaf := authority.leaf(t, tenantA, agentP4, start.Add(-time.Minute), start.Add(5*time.Minute))
	const plainURL, tlsURL = "http://gw.example/v1/tool-gateway/identity", "https://gw.example/v1/tool-gateway/identity"
	if rec := get(dpop(client.proof(t, token, http.MethodGet, plainURL, start), false)); rec.Code != 200 {
		t.Fatalf("DPoP over plain HTTP: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(dpop(client.proof(t, token, http.MethodGet, tlsURL, start), true)); rec.Code != 200 {
		t.Fatalf("DPoP over TLS: %d %s", rec.Code, rec.Body.String())
	}
	for name, c := range map[string]struct {
		mutate func(*http.Request)
		reason string
	}{
		"http htu over TLS":   {dpop(client.proof(t, token, http.MethodGet, plainURL, start), true), "dpop_invalid"},
		"https htu over HTTP": {dpop(client.proof(t, token, http.MethodGet, tlsURL, start), false), "dpop_invalid"},
		"POST proof on GET":   {dpop(client.proof(t, token, http.MethodPost, plainURL, start), false), "dpop_invalid"},
		"other path":          {dpop(client.proof(t, token, http.MethodGet, "http://gw.example/v1/tool-gateway/invoke", start), false), "dpop_invalid"},
		"bound token as Bearer": {func(r *http.Request) {
			r.TLS = nil
			r.Header.Set("Authorization", "Bearer "+token)
		}, "dpop_required"},
		"DPoP beside a client certificate": {func(r *http.Request) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf.Leaf}}
			r.Header.Set("DPoP", client.proof(t, token, http.MethodGet, tlsURL, start))
		}, "ambiguous_credentials"},
	} {
		logs.Reset()
		if rec := get(c.mutate); rec.Code != 401 || !strings.Contains(logs.String(), "reason="+c.reason) {
			t.Fatalf("%s: %d, log %q, want 401 with reason %s", name, rec.Code, logs.String(), c.reason)
		}
		assertNoCredential(t, name, logs.String(), token, lastProof, client.thumbprint)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", nil)
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", client.proof(t, token, http.MethodPost, "http://example.com/v1/tool-gateway/invoke", start))
	trusted, err := auth.Authenticate(req)
	if err != nil || trusted.TenantID != tenantA || trusted.PrincipalID != agentP4 {
		t.Fatalf("Authenticate with DPoP: %+v %v", trusted, err)
	}
}
