package identity_test

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/adapters/idp/saml"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/identity"
)

const (
	claimTenant  = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	forgedTenant = "018f6b2a-7c3e-7a11-ab4d-9e0f1a2b3c4f"
	subjectID    = "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e"
	clientID     = "agent-guard"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type auditLog struct {
	mu   sync.Mutex
	recs []identity.AuditRecord
}

func (a *auditLog) Record(_ context.Context, rec identity.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recs = append(a.recs, rec)
	return nil
}

func (a *auditLog) has(outcome string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, rec := range a.recs {
		if rec.Outcome == outcome {
			return true
		}
	}
	return false
}

type tokenMode struct {
	mu            sync.Mutex
	omitTenant    bool
	badSignature  bool
	badAudience   bool
	badNonce      bool
	tokenRequests int
	// extra claims added to every ID token (user-name claim tests).
	extra map[string]any
}

func (m *tokenMode) extraClaims() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{}
	for k, v := range m.extra {
		out[k] = v
	}
	return out
}

func (m *tokenMode) snapshot() (omit, badSig, badAud, badNonce bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.omitTenant, m.badSignature, m.badAudience, m.badNonce
}

func (m *tokenMode) hit() {
	m.mu.Lock()
	m.tokenRequests++
	m.mu.Unlock()
}

func (m *tokenMode) hits() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokenRequests
}

type countingStore struct {
	inner   identity.SessionStore
	mu      sync.Mutex
	puts    int
	failGet bool
}

func (s *countingStore) SavePending(ctx context.Context, state string, pending identity.Pending, ttl time.Duration) error {
	return s.inner.SavePending(ctx, state, pending, ttl)
}

func (s *countingStore) ConsumePending(ctx context.Context, state string) (identity.Pending, error) {
	return s.inner.ConsumePending(ctx, state)
}

func (s *countingStore) PutSession(ctx context.Context, session identity.Session, ttl time.Duration) error {
	s.mu.Lock()
	s.puts++
	s.mu.Unlock()
	return s.inner.PutSession(ctx, session, ttl)
}

func (s *countingStore) GetSession(ctx context.Context, id string) (identity.Session, error) {
	s.mu.Lock()
	fail := s.failGet
	s.mu.Unlock()
	if fail {
		return identity.Session{}, identity.ErrUnavailable
	}
	return s.inner.GetSession(ctx, id)
}

func (s *countingStore) DeleteSession(ctx context.Context, id string) error {
	return s.inner.DeleteSession(ctx, id)
}

func (s *countingStore) PutOpaque(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.inner.PutOpaque(ctx, key, value, ttl)
}

func (s *countingStore) GetOpaque(ctx context.Context, key string) (string, error) {
	return s.inner.GetOpaque(ctx, key)
}

func (s *countingStore) Puts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts
}

type harness struct {
	app     *httptest.Server
	idp     *httptest.Server
	client  *http.Client
	store   identity.SessionStore
	counted *countingStore
	clock   *fakeClock
	audit   *auditLog
	mode    *tokenMode
	samlKey *rsa.PrivateKey
	stop    func()
}

func newHarness(t *testing.T, idle, absolute time.Duration) *harness {
	t.Helper()
	return newHarnessWithRoles(t, idle, absolute, nil)
}

// newHarnessWithRoles is newHarness with Config.RoleOf set (nil: unset).
func newHarnessWithRoles(t *testing.T, idle, absolute time.Duration, roleOf func([]string) (string, bool)) *harness {
	t.Helper()
	return newHarnessWithIdentity(t, idle, absolute, roleOf, nil)
}

// newHarnessWithIdentity is newHarness with Config.RoleOf and Config.CapabilitiesOf set (nil:
// unset) and, optionally, Config.Admit.
func newHarnessWithIdentity(t *testing.T, idle, absolute time.Duration, roleOf func([]string) (string, bool),
	capabilitiesOf func(string) []string, admit ...func(context.Context, identity.Session) error) *harness {
	t.Helper()
	var admitFn func(context.Context, identity.Session) error
	if len(admit) == 1 {
		admitFn = admit[0]
	}
	return newHarnessFull(t, idle, absolute, roleOf, capabilitiesOf, nil, admitFn)
}

// newHarnessFull is newHarnessWithIdentity with Config.TenantName and Config.Admit set (nil: unset).
func newHarnessFull(t *testing.T, idle, absolute time.Duration, roleOf func([]string) (string, bool),
	capabilitiesOf func(string) []string, tenantName func(context.Context, string) string,
	admitFn func(context.Context, identity.Session) error) *harness {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)}
	mode := &tokenMode{}
	good, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := newTestIdP(t, good, bad, mode, "test-client-secret")
	secret := "test-client-secret"
	adapter, err := oidc.New(oidc.Config{
		Issuer:     idp.URL + "/local",
		ClientID:   clientID,
		SecretName: "oidc-client-secret",
		HTTPClient: idp.Client(),
		Now:        clock.Now,
	}, secrets.NewLocalStub(map[string][]byte{"oidc-client-secret": []byte(secret)}))
	if err != nil {
		t.Fatal(err)
	}
	cert, samlKey := testCert(t)
	samlAdapter, err := saml.New(saml.Config{
		Issuer:      "https://idp.example/saml",
		Audience:    clientID,
		SSOURL:      idp.URL + "/saml",
		Certificate: cert,
		Now:         clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	inner, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	store := &countingStore{inner: inner}
	audit := &auditLog{}
	var base string
	handler := identity.NewHandler(identity.Config{
		IssuerName:     "local",
		PublicBase:     func() string { return base },
		IdleTTL:        idle,
		AbsoluteTTL:    absolute,
		StateTTL:       10 * time.Minute,
		RoleOf:         roleOf,
		CapabilitiesOf: capabilitiesOf,
		Admit:          admitFn,
		TenantName:     tenantName,
	}, identity.Deps{
		OIDC:  adapter,
		SAML:  samlAdapter,
		Store: store,
		Clock: clock,
		Audit: audit,
	})
	app := httptest.NewUnstartedServer(handler)
	app.StartTLS()
	t.Cleanup(app.Close)
	base = app.URL
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := app.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &harness{app: app, idp: idp, client: client, store: store, counted: store, clock: clock, audit: audit, mode: mode, samlKey: samlKey, stop: stop}
}

func testCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "saml-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newTestIdP(t *testing.T, good, bad *rsa.PrivateKey, mode *tokenMode, secret string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	codes := map[string]string{}
	var mu sync.Mutex
	mux.HandleFunc("/local/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL + "/local",
			"authorization_endpoint": srv.URL + "/local/authorize",
			"token_endpoint":         srv.URL + "/local/token",
			"jwks_uri":               srv.URL + "/local/jwks",
		})
	})
	mux.HandleFunc("/local/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{rsaJWK(good, "good")}})
	})
	mux.HandleFunc("/local/authorize", func(w http.ResponseWriter, r *http.Request) {
		code := "code-" + r.URL.Query().Get("state")
		mu.Lock()
		codes[code] = r.URL.Query().Get("nonce")
		mu.Unlock()
		redirect, err := url.Parse(r.URL.Query().Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect", http.StatusBadRequest)
			return
		}
		q := redirect.Query()
		q.Set("code", code)
		q.Set("state", r.URL.Query().Get("state"))
		redirect.RawQuery = q.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
	})
	mux.HandleFunc("/local/token", func(w http.ResponseWriter, r *http.Request) {
		mode.hit()
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("client_secret") != secret || r.PostForm.Get("client_id") != clientID {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		nonce := codes[r.PostForm.Get("code")]
		mu.Unlock()
		omit, badSig, badAud, badNonce := mode.snapshot()
		if badNonce {
			nonce = "nonce-mismatch"
		}
		claims := map[string]any{
			"iss":   srv.URL + "/local",
			"sub":   subjectID,
			"aud":   clientID,
			"nonce": nonce,
			"exp":   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
			"iat":   time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
			"nbf":   time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
		}
		if badAud {
			claims["aud"] = "wrong-audience"
		}
		if !omit {
			claims["tenant_id"] = claimTenant
			claims["groups"] = []string{"reviewer"}
		}
		for k, v := range mode.extraClaims() {
			claims[k] = v
		}
		key := good
		kid := "good"
		if badSig {
			key = bad
			kid = "bad"
		}
		token := signJWT(key, kid, claims)
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": token, "access_token": token, "token_type": "Bearer"})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func rsaJWK(key *rsa.PrivateKey, kid string) map[string]string {
	return map[string]string{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func signJWT(key *rsa.PrivateKey, kid string, claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	signing := enc(header) + "." + enc(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + enc(sig)
}

func (h *harness) callbackFromLogin(t *testing.T, protocol string) (code, state, samlReq string) {
	t.Helper()
	target := h.app.URL + "/auth/login"
	if protocol != "" {
		target += "?protocol=" + protocol
	}
	resp, err := h.client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("login status = %d, body = %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if protocol == "saml" {
		return "", loc.Query().Get("RelayState"), loc.Query().Get("SAMLRequest")
	}
	idpClient := h.idp.Client()
	idpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	idpResp, err := idpClient.Get(loc.String())
	if err != nil {
		t.Fatal(err)
	}
	defer idpResp.Body.Close()
	if idpResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d", idpResp.StatusCode)
	}
	back, err := url.Parse(idpResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return back.Query().Get("code"), back.Query().Get("state"), ""
}

func (h *harness) finish(t *testing.T, code, state, bodyTenant string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	var body io.Reader
	if bodyTenant != "" {
		body = strings.NewReader(`{"tenant_id":"` + bodyTenant + `"}`)
	}
	req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), body)
	if err != nil {
		t.Fatal(err)
	}
	if bodyTenant != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertUnauthenticated(t *testing.T, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 401, body = %s", resp.StatusCode, body)
	}
	raw, _ := io.ReadAll(resp.Body)
	parsed, err := contracts.ParseErrorJSON(raw)
	if err != nil {
		t.Fatalf("error json: %v body=%s", err, raw)
	}
	if parsed.Code.String() != "ERROR_CODE_V1_UNAUTHENTICATED" {
		t.Fatalf("code = %s", parsed.Code.String())
	}
	if strings.Contains(string(raw), "eyJ") || strings.Contains(string(raw), forgedTenant) {
		t.Fatalf("error leaked token or forged tenant: %s", raw)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "ag_session" && c.Value != "" && c.MaxAge >= 0 {
			t.Fatalf("session cookie set on failure: %+v", c)
		}
	}
}

func assertNoSessionPuts(t *testing.T, before, after int) {
	t.Helper()
	if after != before {
		t.Fatalf("session puts = %d, want %d", after, before)
	}
}

func cookieByName(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertSessionCookie(t *testing.T, c *http.Cookie) {
	t.Helper()
	if c == nil || c.Value == "" {
		t.Fatal("missing session cookie")
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags = HttpOnly:%v Secure:%v SameSite:%v", c.HttpOnly, c.Secure, c.SameSite)
	}
}

func (h *harness) sessionTenant(t *testing.T) string {
	t.Helper()
	resp, err := h.client.Get(h.app.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("session status = %d body=%s", resp.StatusCode, body)
	}
	var payload struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	return payload.TenantID
}

func (h *harness) puts() int { return h.counted.Puts() }

func TestTokenWithoutTenantReturns401(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	h.mode.omitTenant = true
	before := h.puts()
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "")
	assertUnauthenticated(t, resp)
	assertNoSessionPuts(t, before, h.puts())

	t.Run("bad_signature", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		h.mode.badSignature = true
		before := h.puts()
		code, state, _ := h.callbackFromLogin(t, "")
		assertUnauthenticated(t, h.finish(t, code, state, ""))
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("bad_audience", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		h.mode.badAudience = true
		before := h.puts()
		code, state, _ := h.callbackFromLogin(t, "")
		assertUnauthenticated(t, h.finish(t, code, state, ""))
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("bad_nonce", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		h.mode.badNonce = true
		before := h.puts()
		code, state, _ := h.callbackFromLogin(t, "")
		assertUnauthenticated(t, h.finish(t, code, state, ""))
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("bad_state", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		before := h.puts()
		hits := h.mode.hits()
		resp, err := h.client.Get(h.app.URL + "/auth/callback?code=stolen&state=not-issued")
		if err != nil {
			t.Fatal(err)
		}
		assertUnauthenticated(t, resp)
		assertNoSessionPuts(t, before, h.puts())
		if h.mode.hits() != hits {
			t.Fatal("bad state exchanged a code")
		}
	})
	t.Run("idp_outage", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		h.idp.Close()
		before := h.puts()
		resp, err := h.client.Get(h.app.URL + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d, want 503, body=%s", resp.StatusCode, body)
		}
		raw, _ := io.ReadAll(resp.Body)
		if _, err := contracts.ParseErrorJSON(raw); err != nil {
			t.Fatal(err)
		}
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("saml_signature_wrapping", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		before := h.puts()
		_, state, _ := h.callbackFromLogin(t, "saml")
		signed := signSAML(t, h, state, claimTenant)
		unsigned := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_wrap"><saml:Attribute Name="tenant_id"><saml:AttributeValue>` + forgedTenant + `</saml:AttributeValue></saml:Attribute></saml:Assertion>`
		wrapped := strings.Replace(string(signed), "<saml:Assertion", unsigned+"<saml:Assertion", 1)
		assertUnauthenticated(t, postSAML(t, h, state, []byte(wrapped)))
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("saml_parsed_tenant_not_signed", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		before := h.puts()
		_, state, _ := h.callbackFromLogin(t, "saml")
		signed := signSAML(t, h, state, claimTenant)
		outer := `<saml:Attribute Name="tenant_id"><saml:AttributeValue>` + forgedTenant + `</saml:AttributeValue></saml:Attribute>`
		wrapped := strings.Replace(string(signed), "<saml:Assertion", outer+"<saml:Assertion", 1)
		resp := postSAML(t, h, state, []byte(wrapped))
		assertUnauthenticated(t, resp)
		assertNoSessionPuts(t, before, h.puts())
	})
	t.Run("saml_bad_signature", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		before := h.puts()
		_, state, _ := h.callbackFromLogin(t, "saml")
		req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback", strings.NewReader(url.Values{
			"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte("<Response>bad</Response>"))},
			"RelayState":   {state},
		}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		assertUnauthenticated(t, resp)
		assertNoSessionPuts(t, before, h.puts())
	})
}

func TestBodyTenantIgnored(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, forgedTenant)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}
	assertSessionCookie(t, cookieByName(resp, "ag_session"))
	if got := h.sessionTenant(t); got != claimTenant {
		t.Fatalf("tenant = %s, want claim %s not forged %s", got, claimTenant, forgedTenant)
	}
	if h.audit.has("login") == false {
		t.Fatal("login audit missing")
	}

	t.Run("saml", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		_, state, _ := h.callbackFromLogin(t, "saml")
		response := signSAML(t, h, state, claimTenant)
		req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback", strings.NewReader(url.Values{
			"SAMLResponse": {base64.StdEncoding.EncodeToString(response)},
			"RelayState":   {state},
			"tenant_id":    {forgedTenant},
		}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("saml callback status = %d body=%s", resp.StatusCode, body)
		}
		if got := h.sessionTenant(t); got != claimTenant {
			t.Fatalf("saml tenant = %s", got)
		}
	})
}

func TestSecondAdapterCompletesStoredPKCE(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	other := h.appWithNewOIDCAdapter(t)
	code, state, _ := h.callbackFromLogin(t, "")
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := other.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequest(http.MethodPost, other.URL+"/auth/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("second adapter callback status = %d body=%s", resp.StatusCode, body)
	}
	session, err := client.Get(other.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Body.Close()
	var payload struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(session.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.TenantID != claimTenant {
		t.Fatalf("second adapter tenant = %s", payload.TenantID)
	}
}

func (h *harness) appWithNewOIDCAdapter(t *testing.T) *httptest.Server {
	t.Helper()
	adapter, err := oidc.New(oidc.Config{
		Issuer: h.idp.URL + "/local", ClientID: clientID, SecretName: "oidc-client-secret",
		HTTPClient: h.idp.Client(), Now: h.clock.Now,
	}, secrets.NewLocalStub(map[string][]byte{"oidc-client-secret": []byte("test-client-secret")}))
	if err != nil {
		t.Fatal(err)
	}
	var base string
	handler := identity.NewHandler(identity.Config{
		IssuerName: "local", PublicBase: func() string { return base },
		IdleTTL: 15 * time.Minute, AbsoluteTTL: 8 * time.Hour, StateTTL: 10 * time.Minute,
	}, identity.Deps{OIDC: adapter, Store: h.store, Clock: h.clock, Audit: &auditLog{}})
	app := httptest.NewUnstartedServer(handler)
	app.StartTLS()
	t.Cleanup(app.Close)
	base = app.URL
	return app
}

func postSAML(t *testing.T, h *harness, state string, response []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback", strings.NewReader(url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(response)},
		"RelayState":   {state},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestSessionRotationPreventsFixation(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	planted := "attacker-session-id"
	if err := h.store.PutSession(context.Background(), identity.Session{
		ID: planted, TenantID: forgedTenant, PrincipalID: subjectID, CSRF: "old",
		CreatedAt: h.clock.Now(), AbsoluteExpiry: h.clock.Now().Add(time.Hour), IdleExpiry: h.clock.Now().Add(time.Hour),
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "", &http.Cookie{Name: "ag_session", Value: planted})
	defer resp.Body.Close()
	rotated := cookieByName(resp, "ag_session")
	assertSessionCookie(t, rotated)
	if rotated.Value == planted {
		t.Fatal("login reused pre-login session id")
	}
	if _, err := h.store.GetSession(context.Background(), planted); err == nil {
		t.Fatal("planted session still valid")
	}
	if got := h.sessionTenant(t); got != claimTenant {
		t.Fatalf("rotated tenant = %s", got)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "")
	session := cookieByName(resp, "ag_session")
	csrf := cookieByName(resp, "ag_csrf")
	resp.Body.Close()
	assertSessionCookie(t, session)
	if csrf == nil || csrf.Value == "" {
		t.Fatal("missing csrf cookie")
	}
	denied, err := h.client.Post(h.app.URL+"/auth/logout", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf status = %d", denied.StatusCode)
	}
	if _, err := h.store.GetSession(context.Background(), session.Value); err != nil {
		t.Fatal("csrf failure revoked session")
	}
	req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CSRF-Token", csrf.Value)
	req.Header.Set("Idempotency-Key", "logout-1")
	out, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out.Body.Close()
	if out.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d", out.StatusCode)
	}
	if _, err := h.store.GetSession(context.Background(), session.Value); err == nil {
		t.Fatal("logout left session")
	}
	again, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	again.Body.Close()
	if again.StatusCode != http.StatusNoContent {
		t.Fatalf("idempotent logout status = %d", again.StatusCode)
	}
	if !h.audit.has("logout") {
		t.Fatal("logout audit missing")
	}
	stale, err := h.client.Get(h.app.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	assertUnauthenticated(t, stale)
}

// logoutPost sends POST /auth/logout through the harness client (its cookie jar carries the
// current session cookie, as a browser would) with optional CSRF and idempotency headers.
func (h *harness) logoutPost(t *testing.T, csrf, key string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// F5: a used Idempotency-Key must not let a request without a valid CSRF token skip the
// CSRF check. Order 1: key used by a completed logout, then replayed with a live session
// cookie and no (or a wrong) CSRF token.
func TestLogoutReplayDoesNotBypassCSRF(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	code, state, _ := h.callbackFromLogin(t, "")
	first := h.finish(t, code, state, "")
	firstCSRF := cookieByName(first, "ag_csrf")
	first.Body.Close()
	if out := h.logoutPost(t, firstCSRF.Value, "logout-shared"); out.StatusCode != http.StatusNoContent {
		t.Fatalf("first logout status = %d", out.StatusCode)
	}
	code, state, _ = h.callbackFromLogin(t, "")
	second := h.finish(t, code, state, "")
	victim := cookieByName(second, "ag_session")
	victimCSRF := cookieByName(second, "ag_csrf")
	second.Body.Close()
	for _, csrf := range []string{"", "wrong-csrf-token", firstCSRF.Value} {
		out := h.logoutPost(t, csrf, "logout-shared")
		if out.StatusCode != http.StatusForbidden {
			t.Fatalf("replayed key with csrf %q: status = %d, want 403", csrf, out.StatusCode)
		}
		if c := cookieByName(out, "ag_session"); c != nil {
			t.Fatalf("replayed key without csrf cleared cookies: %v", c)
		}
		if _, err := h.store.GetSession(context.Background(), victim.Value); err != nil {
			t.Fatal("replayed key without csrf revoked the live session")
		}
	}
	if out := h.logoutPost(t, victimCSRF.Value, "logout-victim"); out.StatusCode != http.StatusNoContent {
		t.Fatalf("victim logout status = %d", out.StatusCode)
	}
}

// F5 order 2: a CSRF-rejected request does not poison its key; the valid request with the
// same key then succeeds, and its true replay (same key, same CSRF token, cookies already
// cleared) returns the cached 204.
func TestLogoutCSRFRejectionThenReplay(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "")
	session := cookieByName(resp, "ag_session")
	csrf := cookieByName(resp, "ag_csrf")
	resp.Body.Close()
	if out := h.logoutPost(t, "", "logout-k2"); out.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf status = %d, want 403", out.StatusCode)
	}
	if _, err := h.store.GetSession(context.Background(), session.Value); err != nil {
		t.Fatal("csrf failure revoked session")
	}
	if out := h.logoutPost(t, csrf.Value, "logout-k2"); out.StatusCode != http.StatusNoContent {
		t.Fatalf("valid logout after rejection status = %d", out.StatusCode)
	}
	if _, err := h.store.GetSession(context.Background(), session.Value); err == nil {
		t.Fatal("logout left session")
	}
	if out := h.logoutPost(t, csrf.Value, "logout-k2"); out.StatusCode != http.StatusNoContent {
		t.Fatalf("true replay status = %d, want cached 204", out.StatusCode)
	}
	if out := h.logoutPost(t, "", "logout-k2"); out.StatusCode == http.StatusNoContent {
		t.Fatal("replay without csrf returned the cached 204")
	}
}

func TestSessionExpires(t *testing.T) {
	h := newHarness(t, 2*time.Minute, 10*time.Minute)
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "")
	session := cookieByName(resp, "ag_session")
	resp.Body.Close()
	assertSessionCookie(t, session)
	h.clock.Advance(3 * time.Minute)
	stale, err := h.client.Get(h.app.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	assertUnauthenticated(t, stale)
	if !h.audit.has("session_expired") {
		t.Fatal("expiry audit missing")
	}
	if _, err := h.store.GetSession(context.Background(), session.Value); err == nil {
		t.Fatal("expired session still readable as valid")
	}

	t.Run("valkey_loss", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		code, state, _ := h.callbackFromLogin(t, "")
		resp := h.finish(t, code, state, "")
		resp.Body.Close()
		h.counted.failGet = true
		lost, err := h.client.Get(h.app.URL + "/auth/session")
		if err != nil {
			t.Fatal(err)
		}
		assertUnauthenticated(t, lost)
	})
}

func signSAML(t *testing.T, h *harness, state, tenant string) []byte {
	t.Helper()
	pending, err := h.store.ConsumePending(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SavePending(context.Background(), state, pending, time.Minute); err != nil {
		t.Fatal(err)
	}
	return signSAMLResponse(h.samlKey, pending.Nonce, h.app.URL+"/auth/callback", tenant, h.clock.Now())
}

func startRESP(t *testing.T, password string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	data := map[string]string{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRESP(conn, password, &mu, data)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func serveRESP(conn net.Conn, password string, mu *sync.Mutex, data map[string]string) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	authed := false
	for {
		args, err := readRESP(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		if !authed {
			if cmd == "AUTH" && len(args) == 2 && args[1] == password {
				authed = true
				_, _ = io.WriteString(conn, "+OK\r\n")
				continue
			}
			_, _ = io.WriteString(conn, "-NOAUTH\r\n")
			return
		}
		switch cmd {
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "SET":
			if len(args) < 3 {
				_, _ = io.WriteString(conn, "-ERR\r\n")
				continue
			}
			mu.Lock()
			data[args[1]] = args[2]
			mu.Unlock()
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "GET":
			mu.Lock()
			val, ok := data[args[1]]
			mu.Unlock()
			if !ok {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
		case "DEL":
			mu.Lock()
			delete(data, args[1])
			mu.Unlock()
			_, _ = io.WriteString(conn, ":1\r\n")
		default:
			_, _ = io.WriteString(conn, "-ERR\r\n")
		}
	}
}

func readRESP(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("resp %q", line)
	}
	n := 0
	fmt.Sscanf(strings.TrimSpace(line[1:]), "%d", &n)
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size := 0
		fmt.Sscanf(strings.TrimSpace(head[1:]), "%d", &size)
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

func signSAMLResponse(key *rsa.PrivateKey, nonce, acs, tenant string, now time.Time) []byte {
	instant := now.UTC().Format(time.RFC3339)
	until := now.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	before := now.Add(-time.Minute).UTC().Format(time.RFC3339)
	assertion := fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_assert" IssueInstant="%s" Version="2.0"><saml:Issuer>https://idp.example/saml</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="tenant_id"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>reviewer</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`, instant, subjectID, nonce, until, acs, before, until, clientID, tenant)
	sum := sha256.Sum256([]byte(assertion))
	digest := base64.StdEncoding.EncodeToString(sum[:])
	signedInfo := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#ID_assert"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, digest)
	infoSum := sha256.Sum256([]byte(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, infoSum[:])
	if err != nil {
		panic(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "saml-test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "saml-test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	_ = certDER
	signature := fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature>`, signedInfo, base64.StdEncoding.EncodeToString(sig))
	signedAssertion := strings.TrimSuffix(assertion, "</saml:Assertion>") + signature + "</saml:Assertion>"
	response := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_resp" InResponseTo="%s" Version="2.0" IssueInstant="%s" Destination="%s"><saml:Issuer>https://idp.example/saml</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>%s</samlp:Response>`, nonce, instant, acs, signedAssertion)
	return []byte(response)
}

// TestLoginRedirectsOnlyToConfiguredIdP backs the gosec G710 false-positive triage: the
// /auth/login Location is built only from the configured IdP endpoint and the server's own
// callback, so hostile request input cannot steer it to an external URL.
func TestLoginRedirectsOnlyToConfiguredIdP(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	const evil = "https://evil.example/steal"
	hostile := url.Values{"next": {evil}, "redirect_uri": {evil}, "return_to": {"//evil.example"}, "RelayState": {evil}, "state": {evil}}
	for _, tc := range []struct{ protocol, wantPrefix string }{
		{"oidc", h.idp.URL + "/local/authorize?"},
		{"saml", h.idp.URL + "/saml?"},
	} {
		q := url.Values{"protocol": {tc.protocol}}
		for k, v := range hostile {
			q[k] = v
		}
		resp, err := h.client.Get(h.app.URL + "/auth/login?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		location := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(location, tc.wantPrefix) {
			t.Fatalf("%s: status=%d Location=%q, want 302 to %s", tc.protocol, resp.StatusCode, location, tc.wantPrefix)
		}
		if strings.Contains(location, "evil.example") {
			t.Fatalf("%s: request input leaked into Location %q", tc.protocol, location)
		}
		loc, err := url.Parse(location)
		if err != nil {
			t.Fatal(err)
		}
		if tc.protocol == "oidc" && loc.Query().Get("redirect_uri") != h.app.URL+"/auth/callback" {
			t.Fatalf("redirect_uri = %q, want own callback", loc.Query().Get("redirect_uri"))
		}
	}
	for _, protocol := range []string{evil, "//evil.example", "OIDC"} {
		resp, err := h.client.Get(h.app.URL + "/auth/login?protocol=" + url.QueryEscape(protocol))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
			t.Fatalf("protocol=%q: status=%d Location=%q, want 401 without redirect", protocol, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

// loginSession completes an OIDC login through the harness and returns the stored session.
func (h *harness) loginSession(t *testing.T) identity.Session {
	t.Helper()
	code, state, _ := h.callbackFromLogin(t, "")
	resp := h.finish(t, code, state, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}
	cookie := cookieByName(resp, "ag_session")
	if cookie == nil || cookie.Value == "" {
		t.Fatal("no session cookie")
	}
	session, err := h.store.GetSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// TestOIDCUserNameClaim: the OIDC adapter fills IdentityClaims.UserName
// with the trimmed, lower-cased preferred_username, else email; a non-string value or a value
// longer than 256 bytes gives "" (no user-name match, so the SCIM gate can only fall back to
// the subject); nothing else about the login changes.
func TestOIDCUserNameClaim(t *testing.T) {
	long := strings.Repeat("a", 250) + "@x.org"
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"preferred username", map[string]any{"preferred_username": "  Alice@Example.COM ", "email": "other@example.com"}, "alice@example.com"},
		{"email fallback", map[string]any{"email": "Bob@Example.com"}, "bob@example.com"},
		{"blank preferred falls back", map[string]any{"preferred_username": "   ", "email": "carol@example.com"}, "carol@example.com"},
		{"neither claim", map[string]any{}, ""},
		{"non-string preferred", map[string]any{"preferred_username": 42, "email": "dave@example.com"}, ""},
		{"non-string email", map[string]any{"email": []string{"erin@example.com"}}, ""},
		{"too long", map[string]any{"preferred_username": long + "x"}, ""},
		{"exactly 256 bytes", map[string]any{"preferred_username": long}, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(long) != 256 {
				t.Fatalf("fixture length %d", len(long))
			}
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			h.mode.extra = tc.extra
			session := h.loginSession(t)
			if session.UserName != tc.want {
				t.Fatalf("user name = %q, want %q", session.UserName, tc.want)
			}
			if session.Subject != subjectID || session.TenantID != claimTenant {
				t.Fatalf("session identity changed: %+v", session)
			}
		})
	}
}

// TestSessionCarriesUserName (F19): the minted session carries the claims' user name under the
// json key user_name (omitted when empty); a legacy session without the field decodes with an
// empty user name and every other field unchanged.
func TestSessionCarriesUserName(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	h.mode.extra = map[string]any{"preferred_username": "Alice@Example.com"}
	session := h.loginSession(t)
	if session.UserName != "alice@example.com" {
		t.Fatalf("session user name = %q", session.UserName)
	}
	raw, err := json.Marshal(session)
	if err != nil || !strings.Contains(string(raw), `"user_name":"alice@example.com"`) {
		t.Fatalf("encoded session = %s %v", raw, err)
	}
	session.UserName = ""
	if raw, _ = json.Marshal(session); strings.Contains(string(raw), "user_name") {
		t.Fatalf("empty user name must be omitted: %s", raw)
	}
	legacy := `{"id":"s1","tenant_id":"` + claimTenant + `","principal_id":"p1","issuer":"i","subject":"sub","groups":["g"],"csrf":"c",` +
		`"created_at":"2026-09-26T12:00:00Z","absolute_expiry":"2026-09-26T20:00:00Z","idle_expiry":"2026-09-26T12:15:00Z"}`
	var decoded identity.Session
	if err := json.Unmarshal([]byte(legacy), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.UserName != "" || decoded.DisplayName != "" || decoded.ID != "s1" || decoded.Subject != "sub" || len(decoded.Groups) != 1 || decoded.CSRF != "c" {
		t.Fatalf("legacy session = %+v", decoded)
	}
}

// TestAuditRecordCarriesPrincipal (X20): every login and logout audit record
// carries the session's principal, so the control-api audit sink can derive its actor digest.
func TestAuditRecordCarriesPrincipal(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	session := h.loginSession(t)
	if session.PrincipalID == "" {
		t.Fatal("session without a principal")
	}
	h.audit.mu.Lock()
	defer h.audit.mu.Unlock()
	logins := 0
	for _, rec := range h.audit.recs {
		if rec.Outcome != "login" {
			continue
		}
		logins++
		if rec.PrincipalID != session.PrincipalID || rec.TenantID != session.TenantID {
			t.Fatalf("login audit record principal %q tenant %q, want %q %q", rec.PrincipalID, rec.TenantID, session.PrincipalID, session.TenantID)
		}
	}
	if logins != 1 {
		t.Fatalf("%d login audit records, want 1", logins)
	}
}

// TestOIDCDisplayNameClaim (demo-profile): the OIDC adapter fills IdentityClaims.DisplayName
// with the trimmed name, else preferred_username, case kept; a claim that is not a string, is
// blank, longer than 256 bytes or holds a control or format character is skipped. The session
// carries it under display_name, and the SCIM user name is unchanged.
func TestOIDCDisplayNameClaim(t *testing.T) {
	long := strings.Repeat("a", 256)
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"name first", map[string]any{"name": "  Sam Okafor ", "preferred_username": "sam@example.com"}, "Sam Okafor"},
		{"preferred username fallback", map[string]any{"preferred_username": "Riley Quinn"}, "Riley Quinn"},
		{"blank name falls back", map[string]any{"name": "  ", "preferred_username": "Riley Quinn"}, "Riley Quinn"},
		{"non-string name falls back", map[string]any{"name": 42, "preferred_username": "Riley Quinn"}, "Riley Quinn"},
		{"control character skipped", map[string]any{"name": "Sam\nOkafor", "preferred_username": "Sam Okafor"}, "Sam Okafor"},
		{"format character skipped", map[string]any{"name": "Sam\u202eOkafor", "preferred_username": "Sam Okafor"}, "Sam Okafor"},
		{"too long skipped", map[string]any{"name": long + "x"}, ""},
		{"exactly 256 bytes", map[string]any{"preferred_username": long}, long},
		{"neither claim", map[string]any{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			h.mode.extra = tc.extra
			session := h.loginSession(t)
			if session.DisplayName != tc.want {
				t.Fatalf("display name = %q, want %q", session.DisplayName, tc.want)
			}
			if session.Subject != subjectID || session.TenantID != claimTenant {
				t.Fatalf("session identity changed: %+v", session)
			}
		})
	}
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	h.mode.extra = map[string]any{"preferred_username": "Sam Okafor"}
	session := h.loginSession(t)
	if session.UserName != "sam okafor" {
		t.Fatalf("user name = %q, want the SCIM-normalized form", session.UserName)
	}
	raw, err := json.Marshal(session)
	if err != nil || !strings.Contains(string(raw), `"display_name":"Sam Okafor"`) {
		t.Fatalf("encoded session = %s %v", raw, err)
	}
}

// TestSessionEndpointReportsIdentity (demo-profile): GET /auth/session returns exactly the
// tenant, principal, display name and the role Config.RoleOf resolves from the session's groups;
// without RoleOf, or when it resolves none, the role is "".
func TestSessionEndpointReportsIdentity(t *testing.T) {
	var seen []string
	roleOf := func(groups []string) (string, bool) {
		seen = append([]string(nil), groups...)
		if len(groups) == 1 && groups[0] == "reviewer" {
			return "reviewer", true
		}
		return "", false
	}
	none := func([]string) (string, bool) { return "", false }
	for _, tc := range []struct {
		name   string
		roleOf func([]string) (string, bool)
		extra  map[string]any
		role   string
		dname  string
	}{
		{"resolved role and name", roleOf, map[string]any{"preferred_username": "Sam Okafor"}, "reviewer", "Sam Okafor"},
		{"no display name", roleOf, nil, "reviewer", ""},
		{"no role resolved", none, map[string]any{"name": "Sam Okafor"}, "", "Sam Okafor"},
		{"no resolver", nil, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithRoles(t, 15*time.Minute, 8*time.Hour, tc.roleOf)
			h.mode.extra = tc.extra
			session := h.loginSession(t)
			resp, err := h.client.Get(h.app.URL + "/auth/session")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d cache = %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
			}
			var got map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"tenant_id": claimTenant, "principal_id": session.PrincipalID, "role": tc.role, "display_name": tc.dname,
				"capabilities": []any{}}
			if fmt.Sprint(got) != fmt.Sprint(want) || session.PrincipalID == "" {
				t.Fatalf("/auth/session = %v, want %v", got, want)
			}
		})
	}
	if len(seen) != 1 || seen[0] != "reviewer" {
		t.Fatalf("RoleOf saw groups %v, want the session's [reviewer]", seen)
	}
}

// TestSessionEndpointAppliesAdmit: with Config.Admit set, GET /auth/session reports
// a session only when Admit accepts it: a refusal is 401 with both session cookies cleared, an
// ErrUnavailable is 503 with the cookies kept, and Admit sees the session the cookie names.
func TestSessionEndpointAppliesAdmit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		cleared bool
	}{
		{"admitted", nil, http.StatusOK, false},
		{"refused", identity.ErrUnauthenticated, http.StatusUnauthorized, true},
		{"gate unavailable", identity.ErrUnavailable, http.StatusServiceUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen []string
			admit := func(_ context.Context, s identity.Session) error {
				seen = append(seen, s.ID)
				return tc.err
			}
			h := newHarnessWithIdentity(t, 15*time.Minute, 8*time.Hour, nil, nil, admit)
			session := h.loginSession(t)
			resp, err := h.client.Get(h.app.URL + "/auth/session")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if len(seen) != 1 || seen[0] != session.ID {
				t.Fatalf("Admit saw %v, want [%s]", seen, session.ID)
			}
			cleared := map[string]bool{}
			for _, c := range resp.Cookies() {
				if c.MaxAge < 0 && c.Value == "" {
					cleared[c.Name] = true
				}
			}
			if got := cleared["ag_session"] && cleared["ag_csrf"]; got != tc.cleared {
				t.Fatalf("cookies cleared = %v (%v), want %v", got, resp.Cookies(), tc.cleared)
			}
		})
	}
}

// TestSessionEndpointReportsCapabilities: GET /auth/session lists the capabilities
// Config.CapabilitiesOf gives the resolved role, sorted; with no role resolved, or no resolver,
// the list is empty (never null) and CapabilitiesOf is not consulted.
func TestSessionEndpointReportsCapabilities(t *testing.T) {
	var asked []string
	capsOf := func(role string) []string {
		asked = append(asked, role)
		if role == "operator" {
			return []string{"kill.manage", "agent.manage", "dataset.write", "dataset.read"}
		}
		return nil
	}
	operator := func([]string) (string, bool) { return "operator", true }
	none := func([]string) (string, bool) { return "", false }
	for _, tc := range []struct {
		name   string
		roleOf func([]string) (string, bool)
		capsOf func(string) []string
		want   string
	}{
		{"sorted capabilities of the role", operator, capsOf, `["agent.manage","dataset.read","dataset.write","kill.manage"]`},
		{"no role resolved", none, capsOf, `[]`},
		{"no capabilities resolver", operator, nil, `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithIdentity(t, 15*time.Minute, 8*time.Hour, tc.roleOf, tc.capsOf)
			h.loginSession(t)
			resp, err := h.client.Get(h.app.URL + "/auth/session")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var got struct {
				Capabilities json.RawMessage `json:"capabilities"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || string(got.Capabilities) != tc.want {
				t.Fatalf("status = %d capabilities = %s, want %s", resp.StatusCode, got.Capabilities, tc.want)
			}
		})
	}
	if fmt.Sprint(asked) != "[operator]" {
		t.Fatalf("CapabilitiesOf asked for %v, want only the resolved role [operator]", asked)
	}
}

// TestSessionEndpointReportsTenantName: GET /auth/session adds tenant_name when
// Config.TenantName returns one for the session's tenant, and omits the field when it is unset or
// returns "".
func TestSessionEndpointReportsTenantName(t *testing.T) {
	var asked []string
	named := func(_ context.Context, tenant string) string { asked = append(asked, tenant); return "Acme Research" }
	empty := func(context.Context, string) string { return "" }
	for _, tc := range []struct {
		name string
		fn   func(context.Context, string) string
		want any
	}{
		{"named", named, "Acme Research"},
		{"empty name", empty, nil},
		{"no resolver", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessFull(t, 15*time.Minute, 8*time.Hour, nil, nil, tc.fn, nil)
			h.loginSession(t)
			resp, err := h.client.Get(h.app.URL + "/auth/session")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var got map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || got["tenant_name"] != tc.want {
				t.Fatalf("status = %d tenant_name = %v, want %v", resp.StatusCode, got["tenant_name"], tc.want)
			}
		})
	}
	if len(asked) != 1 || asked[0] != claimTenant {
		t.Fatalf("TenantName asked for %v, want the session's tenant only", asked)
	}
}
