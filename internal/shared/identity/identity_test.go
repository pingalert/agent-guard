package identity_test

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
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
	// calls counts Record calls; the failAt-th (1-based) is refused (console P0-2's partial failures).
	calls, failAt int
}

func (a *auditLog) Record(_ context.Context, rec identity.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.calls == a.failAt {
		return errors.New("audit sink down")
	}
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
	failPut bool
	// failList makes ListSessions answer ErrUnavailable (a Valkey outage, console P0-2).
	failList bool
	// failDelete makes DeleteSession answer ErrUnavailable (console P0-2).
	failDelete bool
	// failDeleteAt makes only the n-th DeleteSession call (1-based) answer ErrUnavailable (console P0-2).
	failDeleteAt, deletes int
	// afterGet runs after every GetSession (console P0-2: a revoke landing between a reader's GET and its
	// write-back).
	afterGet func(id string)
	// gets counts GetSession calls.
	gets int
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
	fail := s.failPut
	s.mu.Unlock()
	if fail {
		return identity.ErrUnavailable
	}
	return s.inner.PutSession(ctx, session, ttl)
}

// RefreshSession counts as a put and honours failPut, as the write-back PutSession did before console P0-2.
func (s *countingStore) RefreshSession(ctx context.Context, session identity.Session, ttl time.Duration) error {
	s.mu.Lock()
	s.puts++
	fail := s.failPut
	s.mu.Unlock()
	if fail {
		return identity.ErrUnavailable
	}
	return s.inner.RefreshSession(ctx, session, ttl)
}

func (s *countingStore) GetSession(ctx context.Context, id string) (identity.Session, error) {
	s.mu.Lock()
	s.gets++
	fail, hook := s.failGet, s.afterGet
	s.mu.Unlock()
	if fail {
		return identity.Session{}, identity.ErrUnavailable
	}
	session, err := s.inner.GetSession(ctx, id)
	if hook != nil {
		hook(id)
	}
	return session, err
}

func (s *countingStore) DeleteSession(ctx context.Context, id string) error {
	s.mu.Lock()
	s.deletes++
	fail := s.failDelete || s.deletes == s.failDeleteAt
	s.mu.Unlock()
	if fail {
		return identity.ErrUnavailable
	}
	return s.inner.DeleteSession(ctx, id)
}

// EachSession honours failList, as ListSessions does.
func (s *countingStore) EachSession(ctx context.Context, tenantID, principalID string, fn func(identity.Session) error) error {
	s.mu.Lock()
	fail := s.failList
	s.mu.Unlock()
	if fail {
		return identity.ErrUnavailable
	}
	return s.inner.EachSession(ctx, tenantID, principalID, fn)
}

func (s *countingStore) ListSessions(ctx context.Context, tenantID, principalID string) ([]identity.Session, error) {
	s.mu.Lock()
	fail := s.failList
	s.mu.Unlock()
	if fail {
		return nil, identity.ErrUnavailable
	}
	return s.inner.ListSessions(ctx, tenantID, principalID)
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
	var tenantRoleOf roleOfFunc
	if roleOf != nil {
		tenantRoleOf = func(_ context.Context, _ string, groups []string) (string, bool, error) {
			role, ok := roleOf(groups)
			return role, ok, nil
		}
	}
	return newHarnessFull(t, idle, absolute, tenantRoleOf, capabilitiesOf, nil, admitFn)
}

// roleOfFunc is Config.RoleOf.
type roleOfFunc = func(ctx context.Context, tenantID string, groups []string) (string, bool, error)

// newHarnessFull is newHarnessWithIdentity with Config.TenantName and Config.Admit set (nil: unset).
func newHarnessFull(t *testing.T, idle, absolute time.Duration, roleOf roleOfFunc,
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
	query := url.Values{}
	if protocol != "" {
		query.Set("protocol", protocol)
	}
	return h.callbackFromLoginQuery(t, query)
}

// callbackFromLoginQuery is callbackFromLogin with the login's whole query (protocol, return, ...).
func (h *harness) callbackFromLoginQuery(t *testing.T, query url.Values) (code, state, samlReq string) {
	t.Helper()
	protocol := query.Get("protocol")
	target := h.app.URL + "/auth/login"
	if len(query) > 0 {
		target += "?" + query.Encode()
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
		defer lost.Body.Close()
		// Console P0-1,: a store outage is 503, not a sign-out (TestSessionHTTPStoreUnavailableIs503).
		if lost.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("valkey loss = %d, want 503", lost.StatusCode)
		}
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
	sets := &respSets{members: map[string]map[string]bool{}, ttl: map[string]int{}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRESP(conn, password, &mu, data, sets)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// respSets is the fake server's sets (console P0-2's set index) and their TTLs in seconds (absent: none).
type respSets struct {
	members map[string]map[string]bool
	ttl     map[string]int
}

// badSetPrincipal names a principal whose set index the fake answers with a malformed reply (console P0-2).
const badSetPrincipal = "018f6b2a-7c3e-7a11-8b4d-0000000bad01"

func serveRESP(conn net.Conn, password string, mu *sync.Mutex, data map[string]string, sets *respSets) {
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
			_, exists := data[args[1]]
			if slices.Contains(args[3:], "XX") && !exists {
				mu.Unlock()
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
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
			delete(sets.members, args[1])
			delete(sets.ttl, args[1])
			mu.Unlock()
			_, _ = io.WriteString(conn, ":1\r\n")
		case "SADD", "SREM":
			mu.Lock()
			if sets.members[args[1]] == nil {
				sets.members[args[1]] = map[string]bool{}
			}
			changed := 0
			for _, m := range args[2:] {
				if (cmd == "SADD") != sets.members[args[1]][m] {
					changed++
				}
				if cmd == "SADD" {
					sets.members[args[1]][m] = true
				} else {
					delete(sets.members[args[1]], m)
				}
			}
			if len(sets.members[args[1]]) == 0 {
				delete(sets.members, args[1])
				delete(sets.ttl, args[1])
			}
			mu.Unlock()
			fmt.Fprintf(conn, ":%d\r\n", changed)
		case "SCARD", "SMEMBERS", "SSCAN":
			if strings.Contains(args[1], badSetPrincipal) {
				_, _ = io.WriteString(conn, "+OK\r\n")
				continue
			}
			mu.Lock()
			var members []string
			for m := range sets.members[args[1]] {
				members = append(members, m)
			}
			mu.Unlock()
			sort.Strings(members)
			switch cmd {
			case "SCARD":
				fmt.Fprintf(conn, ":%d\r\n", len(members))
				continue
			case "SSCAN":
				// One page: every member, cursor 0.
				_, _ = io.WriteString(conn, "*2\r\n$1\r\n0\r\n")
			}
			fmt.Fprintf(conn, "*%d\r\n", len(members))
			for _, m := range members {
				fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(m), m)
			}
		case "EXPIRE":
			// EXPIRE key seconds [NX|GT] on a set (a set without a TTL never takes a GT expiry, as in Valkey).
			seconds, _ := strconv.Atoi(args[2])
			mu.Lock()
			old, has := sets.ttl[args[1]]
			set := sets.members[args[1]] != nil
			ok := set && (len(args) == 3 || (args[3] == "NX" && !has) || (args[3] == "GT" && has && seconds > old))
			if ok {
				sets.ttl[args[1]] = seconds
			}
			mu.Unlock()
			if ok {
				_, _ = io.WriteString(conn, ":1\r\n")
			} else {
				_, _ = io.WriteString(conn, ":0\r\n")
			}
		case "TTL":
			mu.Lock()
			seconds, has := sets.ttl[args[1]]
			mu.Unlock()
			if !has {
				seconds = -1
			}
			fmt.Fprintf(conn, ":%d\r\n", seconds)
		case "SCAN":
			// SCAN 0 MATCH <prefix>* COUNT n: every matching key in one page (console P0-2's ListSessions).
			if len(args) != 6 || args[1] != "0" || !strings.HasSuffix(args[3], "*") {
				_, _ = io.WriteString(conn, "-ERR\r\n")
				continue
			}
			prefix := strings.TrimSuffix(args[3], "*")
			mu.Lock()
			var keys []string
			for key := range data {
				if strings.HasPrefix(key, prefix) {
					keys = append(keys, key)
				}
			}
			mu.Unlock()
			sort.Strings(keys)
			fmt.Fprintf(conn, "*2\r\n$1\r\n0\r\n*%d\r\n", len(keys))
			for _, key := range keys {
				fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(key), key)
			}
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
	hostile := url.Values{"next": {evil}, "redirect_uri": {evil}, "return_to": {"//evil.example"}, "return": {"//evil.example"}, "RelayState": {evil}, "state": {evil}}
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
				"capabilities": []any{}, "bootstrap_admin": false, "groups": []any{"reviewer"}, "idle_expires_at": session.IdleExpiry.UTC().Format(time.RFC3339),
				"absolute_expires_at": session.AbsoluteExpiry.UTC().Format(time.RFC3339)}
			if session.UserName != "" {
				want["user_name"] = session.UserName
			}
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

// TestAuthSessionRoleUnavailableIs503 (P0-4): when Config.RoleOf cannot read the tenant's role mapping,
// GET /auth/session answers 503 ERROR_CODE_V1_UNAVAILABLE with no session fields and keeps both cookies; RoleOf is
// asked in the session's own tenant.
func TestAuthSessionRoleUnavailableIs503(t *testing.T) {
	var tenants []string
	roleOf := func(_ context.Context, tenantID string, _ []string) (string, bool, error) {
		tenants = append(tenants, tenantID)
		return "", false, errors.New("role mapping store down")
	}
	h := newHarnessFull(t, 15*time.Minute, 8*time.Hour, roleOf, nil, nil, nil)
	session := h.loginSession(t)
	resp, err := h.client.Get(h.app.URL + "/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "ERROR_CODE_V1_UNAVAILABLE") ||
		strings.Contains(string(raw), session.PrincipalID) {
		t.Fatalf("/auth/session = %d %s, want 503 ERROR_CODE_V1_UNAVAILABLE without session fields", resp.StatusCode, raw)
	}
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			t.Fatalf("cookie %s cleared on a role-mapping outage", c.Name)
		}
	}
	if len(tenants) != 1 || tenants[0] != session.TenantID {
		t.Fatalf("RoleOf asked in tenants %v, want [%s]", tenants, session.TenantID)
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

// TestIsPassive (console P0-1): only a GET or HEAD whose X-AG-Passive is exactly "1" is a passive read.
func TestIsPassive(t *testing.T) {
	for _, tc := range []struct {
		name, method, value string
		want                bool
	}{
		{"GET X-AG-Passive: 1", http.MethodGet, "1", true},
		{"HEAD X-AG-Passive: 1", http.MethodHead, "1", true},
		{"GET X-AG-Passive: 0", http.MethodGet, "0", false},
		{"GET X-AG-Passive: true", http.MethodGet, "true", false},
		{"GET without the header", http.MethodGet, "", false},
		{"POST X-AG-Passive: 1", http.MethodPost, "1", false},
		{"PUT X-AG-Passive: 1", http.MethodPut, "1", false},
		{"PATCH X-AG-Passive: 1", http.MethodPatch, "1", false},
		{"DELETE X-AG-Passive: 1", http.MethodDelete, "1", false},
		{"OPTIONS X-AG-Passive: 1", http.MethodOptions, "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/auth/session", nil)
			if tc.value != "" {
				r.Header.Set(identity.PassiveHeader, tc.value)
			}
			if got := identity.IsPassive(r); got != tc.want {
				t.Fatalf("IsPassive(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
	if identity.IsPassive(nil) {
		t.Fatal("IsPassive(nil) = true")
	}
}

// sessionExpiries is GET /auth/session's two expiries, with X-AG-Passive: 1 when passive.
func sessionExpiries(t *testing.T, h *harness, passive bool) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.app.URL+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	if passive {
		req.Header.Set(identity.PassiveHeader, "1")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	idle, _ := body["idle_expires_at"].(string)
	absolute, _ := body["absolute_expires_at"].(string)
	return resp.StatusCode, idle, absolute
}

// wholeSecondUTC is format: RFC 3339, UTC, whole seconds.
var wholeSecondUTC = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// TestSessionHTTPReportsExpiries (console P0-1): GET /auth/session reports idle_expires_at and
// absolute_expires_at (RFC 3339, UTC, whole seconds) equal to the stored session's; a passive read leaves both the
// stored and the reported idle expiry unchanged, an active one slides it; a slid idle expiry never passes the
// absolute one.
func TestSessionHTTPReportsExpiries(t *testing.T) {
	format := func(at time.Time) string { return at.UTC().Format(time.RFC3339) }
	t.Run("passive_and_active", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		session := h.loginSession(t)
		h.clock.Advance(time.Minute + 500*time.Millisecond)
		code, idle, absolute := sessionExpiries(t, h, true)
		if code != http.StatusOK || idle != format(session.IdleExpiry) || absolute != format(session.AbsoluteExpiry) {
			t.Fatalf("passive: %d idle=%q absolute=%q, want idle %q absolute %q", code, idle, absolute,
				format(session.IdleExpiry), format(session.AbsoluteExpiry))
		}
		stored, err := h.store.GetSession(context.Background(), session.ID)
		if err != nil || !stored.IdleExpiry.Equal(session.IdleExpiry) {
			t.Fatalf("passive read changed the stored idle expiry: %v -> %v (%v)", session.IdleExpiry, stored.IdleExpiry, err)
		}
		code, idle, absolute = sessionExpiries(t, h, false)
		slid := h.clock.Now().Add(15 * time.Minute)
		if code != http.StatusOK || idle != format(slid) || absolute != format(session.AbsoluteExpiry) {
			t.Fatalf("active: %d idle=%q absolute=%q, want idle %q", code, idle, absolute, format(slid))
		}
		if !wholeSecondUTC.MatchString(idle) || !wholeSecondUTC.MatchString(absolute) {
			t.Fatalf("active: idle=%q absolute=%q not whole-second UTC", idle, absolute)
		}
		if stored, _ = h.store.GetSession(context.Background(), session.ID); !stored.IdleExpiry.Equal(slid) {
			t.Fatalf("active read: stored idle expiry %v, want %v", stored.IdleExpiry, slid)
		}
	})
	t.Run("offset_zone_reported_utc", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		session := h.loginSession(t)
		zone := time.FixedZone("x", 19800)
		session.IdleExpiry, session.AbsoluteExpiry = session.IdleExpiry.In(zone), session.AbsoluteExpiry.In(zone)
		if err := h.store.PutSession(context.Background(), session, 8*time.Hour); err != nil {
			t.Fatal(err)
		}
		code, idle, absolute := sessionExpiries(t, h, true)
		if code != http.StatusOK || !wholeSecondUTC.MatchString(idle) || !wholeSecondUTC.MatchString(absolute) {
			t.Fatalf("offset zone: %d idle=%q absolute=%q not whole-second UTC", code, idle, absolute)
		}
	})
	t.Run("capped_at_absolute", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 20*time.Minute)
		h.loginSession(t)
		h.clock.Advance(10 * time.Minute)
		code, idle, absolute := sessionExpiries(t, h, false)
		if code != http.StatusOK || idle != absolute {
			t.Fatalf("capped: %d idle=%q absolute=%q: idle past absolute", code, idle, absolute)
		}
	})
}

// TestSessionHTTPPassiveStillExpires (console P0-1): a passive read of a session past its idle or its absolute
// expiry is 401, the session deleted and the expiry audited, as for any read.
func TestSessionHTTPPassiveStillExpires(t *testing.T) {
	for _, tc := range []struct {
		name           string
		idle, absolute time.Duration
		at             time.Duration
	}{
		{"idle_expired", 2 * time.Minute, 10 * time.Minute, 3 * time.Minute},
		// newSession does not cap the idle expiry at the absolute one: 12 minutes in, only the absolute has passed.
		{"absolute_expired", 15 * time.Minute, 10 * time.Minute, 12 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, tc.idle, tc.absolute)
			session := h.loginSession(t)
			h.clock.Advance(tc.at)
			if code, _, _ := sessionExpiries(t, h, true); code != http.StatusUnauthorized {
				t.Fatalf("passive read of an expired session = %d, want 401", code)
			}
			if _, err := h.store.GetSession(context.Background(), session.ID); err == nil {
				t.Fatal("expired session still stored after a passive read")
			}
			if !h.audit.has("session_expired") {
				t.Fatal("expiry audit missing after a passive read")
			}
		})
	}
}

// TestSessionHTTPPassiveStillAdmits (console P0-1): a passive GET /auth/session passes Config.Admit (the SCIM
// login gate) like any read: a refusal is 401 with both session cookies cleared.
func TestSessionHTTPPassiveStillAdmits(t *testing.T) {
	admitted := 0
	refuse := func(context.Context, identity.Session) error { admitted++; return identity.ErrUnauthenticated }
	h := newHarnessWithIdentity(t, 15*time.Minute, 8*time.Hour, nil, nil, refuse)
	h.loginSession(t)
	req, err := http.NewRequest(http.MethodGet, h.app.URL+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(identity.PassiveHeader, "1")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cleared := map[string]bool{}
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 && c.Value == "" {
			cleared[c.Name] = true
		}
	}
	if resp.StatusCode != http.StatusUnauthorized || admitted != 1 || !cleared["ag_session"] || !cleared["ag_csrf"] {
		t.Fatalf("passive read passed Admit: %d, Admit called %d times, cookies %v", resp.StatusCode, admitted, resp.Cookies())
	}
}

// TestSessionHTTPStoreUnavailableIs503 (console P0-1): when the session store cannot answer, GET /auth/session
// is 503 ERROR_CODE_V1_UNAVAILABLE, passive or not, with no cookie set or cleared and the session kept.
func TestSessionHTTPStoreUnavailableIs503(t *testing.T) {
	for _, tc := range []struct {
		name             string
		passive, failPut bool
	}{
		{"get_outage_passive", true, false},
		{"get_outage_active", false, false},
		{"put_outage_active", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			session := h.loginSession(t)
			h.counted.mu.Lock()
			h.counted.failGet, h.counted.failPut = !tc.failPut, tc.failPut
			h.counted.mu.Unlock()
			req, err := http.NewRequest(http.MethodGet, h.app.URL+"/auth/session", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.passive {
				req.Header.Set(identity.PassiveHeader, "1")
			}
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "ERROR_CODE_V1_UNAVAILABLE") {
				t.Fatalf("%s = %d %s, want 503 on store outage", tc.name, resp.StatusCode, raw)
			}
			if cookies := resp.Header.Values("Set-Cookie"); len(cookies) != 0 {
				t.Fatalf("%s set cookies %v on a store outage", tc.name, cookies)
			}
			h.counted.mu.Lock()
			h.counted.failGet, h.counted.failPut = false, false
			h.counted.mu.Unlock()
			if _, err := h.store.GetSession(context.Background(), session.ID); err != nil {
				t.Fatalf("%s: the session was deleted on a store outage: %v", tc.name, err)
			}
		})
	}
	// A missing session is not an outage: it stays 401, passive or not.
	for _, passive := range []bool{true, false} {
		name := "missing_session_active"
		if passive {
			name = "missing_session_passive"
		}
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 15*time.Minute, 8*time.Hour)
			session := h.loginSession(t)
			if err := h.store.DeleteSession(context.Background(), session.ID); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodGet, h.app.URL+"/auth/session", nil)
			if err != nil {
				t.Fatal(err)
			}
			if passive {
				req.Header.Set(identity.PassiveHeader, "1")
			}
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(raw), "ERROR_CODE_V1_UNAUTHENTICATED") {
				t.Fatalf("%s = %d %s, want 401 on a missing session", name, resp.StatusCode, raw)
			}
		})
	}
}

// callbackLocation reads a finished callback: it must be a 302 that set a session, and its Location is returned.
func callbackLocation(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}
	assertSessionCookie(t, cookieByName(resp, "ag_session"))
	return resp.Header.Get("Location")
}

// escapeNonASCII is the Location form of a path: net/http percent-encodes each byte above 0x7F, in lower-case hex.
func escapeNonASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			fmt.Fprintf(&b, "%%%02x", s[i])
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// TestLoginCarriesReturnThroughState: the return path given to GET /auth/login comes back as the callback's redirect,
// over OIDC (state) and SAML (RelayState), and never reaches the IdP.
func TestLoginCarriesReturnThroughState(t *testing.T) {
	const page = "/setup/people?kind=group"
	t.Run("oidc", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		resp, err := h.client.Get(h.app.URL + "/auth/login?" + url.Values{"return": {page}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if location := resp.Header.Get("Location"); strings.Contains(location, "setup") {
			t.Fatalf("return path sent to the IdP: %q", location)
		}
		code, state, _ := h.callbackFromLoginQuery(t, url.Values{"return": {page}})
		if got := callbackLocation(t, h.finish(t, code, state, "")); got != h.app.URL+page {
			t.Fatalf("oidc callback Location = %q, want %q", got, h.app.URL+page)
		}
	})
	t.Run("saml", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		resp, err := h.client.Get(h.app.URL + "/auth/login?" + url.Values{"protocol": {"saml"}, "return": {page}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		location := resp.Header.Get("Location")
		loc, err := url.Parse(location)
		if err != nil {
			t.Fatal(err)
		}
		request := inflateSAMLRequest(t, loc.Query().Get("SAMLRequest"))
		for _, sent := range []string{location, request} {
			for _, word := range []string{"setup", "%2Fsetup"} {
				if strings.Contains(sent, word) {
					t.Fatalf("return path sent to the IdP (login Location or inflated SAML request): %q", sent)
				}
			}
		}
		state := loc.Query().Get("RelayState")
		response := signSAML(t, h, state, claimTenant)
		if got := callbackLocation(t, postSAML(t, h, state, response)); got != h.app.URL+page {
			t.Fatalf("saml callback Location = %q, want %q", got, h.app.URL+page)
		}
	})
}

// TestLoginWithoutReturnRedirectsHome: a sign-in started without a return path, or with an empty one, ends at
// <public base>/.
func TestLoginWithoutReturnRedirectsHome(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, query := range []url.Values{{}, {"return": {""}}} {
		code, state, _ := h.callbackFromLoginQuery(t, query)
		if got := callbackLocation(t, h.finish(t, code, state, "")); got != h.app.URL+"/" {
			t.Fatalf("query %q: callback Location = %q, want %q", query.Encode(), got, h.app.URL+"/")
		}
	}
}

// TestLoginReturnPathTable runs every case of testdata/return_paths.json through a real sign-in: a
// refused return lands on <public base>/, a safe one on <public base> and the path.
func TestLoginReturnPathTable(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, c := range returnPathCases(t) {
		code, state, _ := h.callbackFromLoginQuery(t, url.Values{"return": {c.input()}})
		want := h.app.URL + escapeNonASCII(c.want())
		if got := callbackLocation(t, h.finish(t, code, state, "")); got != want {
			t.Errorf("%s: return %q: callback Location = %q, want %q", c.Name, c.input(), got, want)
		}
	}
}

// TestLoginStoresOnlyASafeReturnPath: the login state keeps the checked return path, never the raw value.
func TestLoginStoresOnlyASafeReturnPath(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, tc := range []struct{ raw, want string }{
		{"/setup/people", "/setup/people"},
		{"//evil.example", "/"},
		{"/%5Cevil", "/"},
	} {
		resp, err := h.client.Get(h.app.URL + "/auth/login?" + url.Values{"return": {tc.raw}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		pending, err := h.store.ConsumePending(context.Background(), loc.Query().Get("state"))
		if err != nil {
			t.Fatal(err)
		}
		if pending.ReturnPath != tc.want {
			t.Fatalf("return %q: stored return path = %q, want %q", tc.raw, pending.ReturnPath, tc.want)
		}
	}
}

// TestCallbackIgnoresReturnOnCallbackURL: a return parameter on the callback, in its URL or its form, never
// changes where the sign-in ends.
func TestCallbackIgnoresReturnOnCallbackURL(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, tc := range []struct{ start, want string }{
		{"/setup/people", "/setup/people"},
		{"", "/"},
	} {
		query := url.Values{}
		if tc.start != "" {
			query.Set("return", tc.start)
		}
		code, state, _ := h.callbackFromLoginQuery(t, query)
		target := h.app.URL + "/auth/callback?" + url.Values{"code": {code}, "state": {state}, "return": {"//evil.example"}}.Encode()
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(url.Values{"return": {"/agents"}}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := callbackLocation(t, resp); got != h.app.URL+tc.want {
			t.Fatalf("started with %q: callback Location = %q, want %q", tc.start, got, h.app.URL+tc.want)
		}
	}
}

// TestCallbackRechecksStoredReturnPath: a login state holding an unsafe or empty return path (written by an older
// build, or altered in the store) still ends at <public base>/.
func TestCallbackRechecksStoredReturnPath(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, stored := range []string{"//evil.example", "/%2F%2Fevil.example", ""} {
		code, state, _ := h.callbackFromLogin(t, "")
		pending, err := h.store.ConsumePending(context.Background(), state)
		if err != nil {
			t.Fatal(err)
		}
		pending.ReturnPath = stored
		if err := h.store.SavePending(context.Background(), state, pending, time.Minute); err != nil {
			t.Fatal(err)
		}
		if got := callbackLocation(t, h.finish(t, code, state, "")); got != h.app.URL+"/" {
			t.Fatalf("stored return path %q: callback Location = %q, want %q", stored, got, h.app.URL+"/")
		}
	}
}

// inflateSAMLRequest reads a redirect-binding SAMLRequest: base64 of raw DEFLATE.
func inflateSAMLRequest(t *testing.T, encoded string) string {
	t.Helper()
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	inflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(inflated), "AuthnRequest") {
		t.Fatalf("inflated SAML request is not an AuthnRequest: %q", inflated)
	}
	return string(inflated)
}

// TestCallbackIgnoresRequestHost: the callback's redirect is the configured public base and the stored path, never
// built from the callback request's Host, X-Forwarded-Host or X-Forwarded-Proto.
func TestCallbackIgnoresRequestHost(t *testing.T) {
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	for _, tc := range []struct{ start, want string }{
		{"/setup/people", "/setup/people"},
		{"", "/"},
	} {
		query := url.Values{}
		if tc.start != "" {
			query.Set("return", tc.start)
		}
		code, state, _ := h.callbackFromLoginQuery(t, query)
		req, err := http.NewRequest(http.MethodPost, h.app.URL+"/auth/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "evil.example"
		req.Header.Set("X-Forwarded-Host", "evil.example")
		req.Header.Set("X-Forwarded-Proto", "http")
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := callbackLocation(t, resp); got != h.app.URL+tc.want {
			t.Fatalf("started with %q, hostile host headers: callback Location = %q, want %q", tc.start, got, h.app.URL+tc.want)
		}
	}
}

// assertFailedCallback: a callback that fails answers 401 with no Location and sets no session cookie.
func assertFailedCallback(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	location, session := resp.Header.Get("Location"), cookieByName(resp, "ag_session")
	if resp.StatusCode != http.StatusUnauthorized || location != "" || session != nil {
		t.Fatalf("%s: failed callback status = %d, Location = %q, session cookie set = %v; want 401, no Location, no cookie",
			what, resp.StatusCode, location, session != nil)
	}
}

// TestCallbackErrorDoesNotRedirectToReturnPath: a sign-in started with a return path that then fails (the IdP
// refuses, the SAML response does not verify, the login state expired or is unknown) answers 401: it never
// redirects to the stored path and sets no session.
func TestCallbackErrorDoesNotRedirectToReturnPath(t *testing.T) {
	start := url.Values{"return": {"/setup/people"}}
	t.Run("oidc idp error", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		_, state, _ := h.callbackFromLoginQuery(t, start)
		resp, err := h.client.Get(h.app.URL + "/auth/callback?" + url.Values{"error": {"access_denied"}, "state": {state}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		assertFailedCallback(t, "oidc idp error", resp)
	})
	t.Run("saml response that does not verify", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		_, state, _ := h.callbackFromLoginQuery(t, url.Values{"protocol": {"saml"}, "return": {"/setup/people"}})
		pending, err := h.store.ConsumePending(context.Background(), state)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.store.SavePending(context.Background(), state, pending, time.Minute); err != nil {
			t.Fatal(err)
		}
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		response := signSAMLResponse(other, pending.Nonce, h.app.URL+"/auth/callback", claimTenant, h.clock.Now())
		assertFailedCallback(t, "saml response that does not verify", postSAML(t, h, state, response))
	})
	t.Run("expired login state", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		code, state, _ := h.callbackFromLoginQuery(t, start)
		h.clock.Advance(10*time.Minute + time.Second)
		assertFailedCallback(t, "expired login state", h.finish(t, code, state, ""))
	})
	t.Run("unknown login state", func(t *testing.T) {
		h := newHarness(t, 15*time.Minute, 8*time.Hour)
		code, _, _ := h.callbackFromLoginQuery(t, start)
		assertFailedCallback(t, "unknown login state", h.finish(t, code, "unknown-state", ""))
	})
}
