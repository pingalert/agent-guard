package googleregistry

// the token exchange against a fake TLS server for the real host names (certificate made at test time,
// reached through the guarded client's test dialer), and the per-process token cache: its key, single flight, refresh
// and bound.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	tokenHost     = "oauth2.googleapis.com"
	listHost      = "agentregistry.googleapis.com"
	testProject   = "acme-demo"
	testLocation  = "us-central1"
	testTenant    = "01999999-0000-7000-8000-0000000000a1"
	testConnector = "01999999-0000-7000-8000-0000000003b1"
)

var (
	testAuthRef  = "tenants/" + testTenant + "/shadow-connectors/google-registry"
	otherAuthRef = "tenants/" + testTenant + "/shadow-connectors/google-registry-two"
	listPath     = "/v1/projects/" + testProject + "/locations/" + testLocation + "/agents"
)

type tokenSeen struct {
	host, path, contentType, auth, body, assertion string
	form                                           url.Values
	keyIndex                                       int // index of the registered key that signed the assertion, -1 if none
	iat                                            int64
}

// String leaves out the body and the assertion, so no failure message prints one.
func (s tokenSeen) String() string {
	return fmt.Sprintf("{host:%s path:%s type:%s authorization:%t key:%d iat:%d}", s.host, s.path, s.contentType, s.auth != "", s.keyIndex, s.iat)
}

// mapSecrets is a SecretProvider over a map the test may change between pulls.
type mapSecrets struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (p *mapSecrets) Get(_ context.Context, name string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v, ok := p.m[name]; ok {
		return append([]byte(nil), v...), nil
	}
	return nil, secrets.ErrNotFound
}

func (p *mapSecrets) set(name string, v []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[name] = v
}

type listSeen struct {
	host, path, query, auth, accept string
}

type reply struct {
	status int
	header map[string]string
	body   string
	// chunked writes the body after a flush, so no Content-Length is sent.
	chunked bool
}

func ok(body string) reply {
	return reply{status: 200, header: map[string]string{"Content-Type": "application/json"}, body: body}
}

func status(code int, body string) reply {
	return reply{status: code, header: map[string]string{"Content-Type": "application/json"}, body: body}
}

func grant(access string, expires int) reply {
	return ok(fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":%d}`, access, expires))
}

// fakeGoogle serves both hosts over TLS: the token endpoint (default: a fresh access value per request, 3600 s,
// named after the signing key) and the list route (default: no agents).
type fakeGoogle struct {
	t          *testing.T
	pki        *shadow.StubPKI
	srv        *httptest.Server
	addr       string
	keys       []*rsa.PublicKey
	mu         sync.Mutex
	tokens     []tokenSeen
	lists      []listSeen
	tokenReply func(n int, s tokenSeen) reply
	listReply  func(n int, s listSeen) reply
	hold       func() // called in the token handler before it answers
}

func newFake(t *testing.T, keys ...*rsa.PrivateKey) *fakeGoogle {
	t.Helper()
	pki, err := shadow.NewStubPKI(tokenHost, listHost)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGoogle{t: t, pki: pki}
	for _, k := range keys {
		f.keys = append(f.keys, &k.PublicKey)
	}
	f.onToken(func(n int, s tokenSeen) reply { return grant(fmt.Sprintf("at-%d-%d", s.keyIndex, n), 3600) })
	f.onList(func(int, listSeen) reply { return ok(`{}`) })
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.Certificate}, MinVersion: tls.VersionTLS12}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.addr = strings.TrimPrefix(f.srv.URL, "https://")
	return f
}

func (f *fakeGoogle) serve(w http.ResponseWriter, r *http.Request) {
	var rep reply
	f.mu.Lock()
	hold, tokenReply, listReply := f.hold, f.tokenReply, f.listReply
	f.mu.Unlock()
	if r.Host == tokenHost {
		body, _ := io.ReadAll(r.Body)
		s := tokenSeen{host: r.Host, path: r.URL.Path, contentType: r.Header.Get("Content-Type"), auth: r.Header.Get("Authorization"),
			body: string(body), keyIndex: -1}
		s.form, _ = url.ParseQuery(string(body))
		s.assertion = s.form.Get("assertion")
		s.keyIndex, s.iat = f.verify(s.assertion)
		if hold != nil {
			hold()
		}
		f.mu.Lock()
		n := len(f.tokens)
		f.tokens = append(f.tokens, s)
		f.mu.Unlock()
		rep = tokenReply(n, s)
	} else {
		s := listSeen{host: r.Host, path: r.URL.EscapedPath(), query: r.URL.RawQuery, auth: r.Header.Get("Authorization"), accept: r.Header.Get("Accept")}
		f.mu.Lock()
		n := len(f.lists)
		f.lists = append(f.lists, s)
		f.mu.Unlock()
		rep = listReply(n, s)
	}
	for k, v := range rep.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(rep.status)
	if rep.chunked {
		w.(http.Flusher).Flush()
	}
	_, _ = w.Write([]byte(rep.body))
}

// verify returns the index of the registered key whose signature the assertion carries, and its iat.
func (f *fakeGoogle) verify(assertion string) (int, int64) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return -1, 0
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return -1, 0
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		_ = json.Unmarshal(raw, &claims)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	for i, k := range f.keys {
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil {
			return i, claims.Iat
		}
	}
	return -1, claims.Iat
}

func (f *fakeGoogle) onToken(fn func(n int, s tokenSeen) reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenReply = fn
}

func (f *fakeGoogle) onList(fn func(n int, s listSeen) reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listReply = fn
}

func (f *fakeGoogle) onHold(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hold = fn
}

func (f *fakeGoogle) tokenRequests() []tokenSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tokenSeen(nil), f.tokens...)
}

func (f *fakeGoogle) listRequests() []listSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]listSeen(nil), f.lists...)
}

func (f *fakeGoogle) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, f.addr)
}

func allowList(t *testing.T, hosts ...string) *netutil.AllowList {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{listHost + ":443", tokenHost + ":443"}
	}
	a, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// testClient is the connector's guarded client (its own routes) pointed at the fake through the test dialer.
func testClient(t *testing.T, f *fakeGoogle) *http.Client {
	t.Helper()
	c, err := shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), RootCAs: f.pki.CertPool, Timeout: 5 * time.Second,
		Routes: routes(testProject, testLocation), Dial: f.dial})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type clock struct {
	mu     sync.Mutex
	at     time.Time
	sleeps []time.Duration
}

func newClock() *clock { return &clock{at: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = at
}

func (c *clock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.at = c.at.Add(d)
	return nil
}

func account(t *testing.T, key *rsa.PrivateKey, kid string) ServiceAccount {
	t.Helper()
	sa, err := ParseServiceAccount(keyFile(t, key, kid))
	if err != nil {
		t.Fatal(err)
	}
	return sa
}

func bounded(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// TestTokenExchange: the exact form, content type and absence of Authorization; the response rules; the status
// mapping on the token route; a fresh assertion per attempt; the key file's token_uri never used.
func TestTokenExchange(t *testing.T) {
	key := rsaKey(t, 2048)
	sa := account(t, key, keyID("a"))

	// Good: one request, its exact shape, and the access value returned.
	f := newFake(t, key)
	clk := newClock()
	cache := NewTokenCache()
	got, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now)
	reqs := f.tokenRequests()
	if err != nil || got != "at-0-0" || len(reqs) != 1 {
		t.Fatalf("good exchange: %q %v after %d requests", got, err, len(reqs))
	}
	s := reqs[0]
	if s.host != tokenHost || s.path != "/token" || s.contentType != "application/x-www-form-urlencoded" || s.auth != "" || s.keyIndex != 0 ||
		s.iat != clk.now().Add(-10*time.Second).Unix() {
		t.Fatalf("token request %+v", s)
	}
	if want := (url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {s.assertion}}).Encode(); s.body != want ||
		len(s.form) != 2 {
		t.Fatalf("form %q, want %q", s.body, want)
	}
	// A cached value is served without a request.
	if again, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now); err != nil || again != got || len(f.tokenRequests()) != 1 {
		t.Fatalf("cache hit: %q %v after %d requests", again, err, len(f.tokenRequests()))
	}

	// expires_in 59 is used once; the next call at the same clock exchanges again.
	f = newFake(t, key)
	f.onToken(func(n int, s tokenSeen) reply { return grant(fmt.Sprintf("short-%d", n), 59) })
	cache = NewTokenCache()
	first, err1 := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now)
	second, err2 := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now)
	if err1 != nil || err2 != nil || first != "short-0" || second != "short-1" || len(f.tokenRequests()) != 2 {
		t.Fatalf("expires_in 59: %q %v, %q %v after %d requests", first, err1, second, err2, len(f.tokenRequests()))
	}

	// Lower-case token_type is Bearer.
	f = newFake(t, key)
	f.onToken(func(int, tokenSeen) reply {
		return ok(`{"access_token":"lower-1","token_type":"bearer","expires_in":3600,"id_token":"x"}`)
	})
	if v, err := NewTokenCache().Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now); err != nil || v != "lower-1" {
		t.Fatalf("token_type bearer: %q %v", v, err)
	}

	// Refusals: each ErrAuthenticationRequired after exactly one request, nothing cached.
	long := strings.Repeat("a", 4097)
	for name, rep := range map[string]reply{
		"expires_in 0":          ok(`{"access_token":"v1","token_type":"Bearer","expires_in":0}`),
		"expires_in 3601":       ok(`{"access_token":"v1","token_type":"Bearer","expires_in":3601}`),
		"expires_in string":     ok(`{"access_token":"v1","token_type":"Bearer","expires_in":"3600"}`),
		"expires_in fraction":   ok(`{"access_token":"v1","token_type":"Bearer","expires_in":3599.5}`),
		"expires_in missing":    ok(`{"access_token":"v1","token_type":"Bearer"}`),
		"no access_token":       ok(`{"token_type":"Bearer","expires_in":3600}`),
		"empty access_token":    ok(`{"access_token":"","token_type":"Bearer","expires_in":3600}`),
		"space in access_token": ok(`{"access_token":"v1 v2","token_type":"Bearer","expires_in":3600}`),
		"long access_token":     ok(`{"access_token":"` + long + `","token_type":"Bearer","expires_in":3600}`),
		"numeric access_token":  ok(`{"access_token":12,"token_type":"Bearer","expires_in":3600}`),
		"token_type mac":        ok(`{"access_token":"v1","token_type":"mac","expires_in":3600}`),
		"token_type missing":    ok(`{"access_token":"v1","expires_in":3600}`),
		"malformed":             ok(`{"access_token":"v1",`),
		"duplicate keys":        ok(`{"access_token":"v1","access_token":"v2","token_type":"Bearer","expires_in":3600}`),
		"case differs":          ok(`{"Access_Token":"v1","token_type":"Bearer","expires_in":3600}`),
		"array":                 ok(`[]`),
		"not json":              {status: 200, header: map[string]string{"Content-Type": "text/plain"}, body: "v1"},
		"400 invalid_grant":     status(400, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`),
		"400 invalid_scope":     status(400, `{"error":"invalid_scope"}`),
		"401":                   status(401, `{"error":"invalid_client"}`),
		"403":                   status(403, `{"error":"disabled_client"}`),
		"302":                   {status: 302, header: map[string]string{"Location": "https://" + tokenHost + "/elsewhere"}},
		"oversize":              ok(`{"access_token":"v1","token_type":"Bearer","expires_in":3600,"pad":"` + strings.Repeat("x", MaxTokenBytes) + `"}`),
	} {
		f := newFake(t, key)
		f.onToken(func(int, tokenSeen) reply { return rep })
		cache := NewTokenCache()
		if v, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now); !errors.Is(err, shadow.ErrAuthenticationRequired) || v != "" ||
			len(f.tokenRequests()) != 1 || len(cache.entries) != 0 {
			t.Errorf("%s: %q %v after %d requests, want ErrAuthenticationRequired after one", name, v, err, len(f.tokenRequests()))
		}
	}

	// 500 three times: ErrUnavailable after three attempts.
	f = newFake(t, key)
	f.onToken(func(int, tokenSeen) reply { return status(500, `{}`) })
	cache = NewTokenCache()
	cache.sleep = newClock().sleep
	if v, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now); !errors.Is(err, shadow.ErrUnavailable) || v != "" || len(f.tokenRequests()) != 3 {
		t.Fatalf("500 x3: %q %v after %d requests", v, err, len(f.tokenRequests()))
	}

	// 429 with Retry-After 2, then 200: the second attempt carries a fresh assertion whose iat is the first's + 2.
	f = newFake(t, key)
	f.onToken(func(n int, s tokenSeen) reply {
		if n == 0 {
			return reply{status: 429, header: map[string]string{"Retry-After": "2", "Content-Type": "application/json"}, body: `{}`}
		}
		return grant("after-429", 3600)
	})
	retryClock := newClock()
	cache = NewTokenCache()
	cache.sleep = retryClock.sleep
	v, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, retryClock.now)
	reqs = f.tokenRequests()
	if err != nil || v != "after-429" || len(reqs) != 2 || reqs[1].iat != reqs[0].iat+2 || reqs[0].assertion == reqs[1].assertion || reqs[1].keyIndex != 0 {
		t.Fatalf("429 then 200: %q %v, requests %d", v, err, len(reqs))
	}

	// The key file's token_uri never chooses the host.
	f = newFake(t, key)
	other := with(t, key, func(m map[string]any) { m["token_uri"] = "https://accounts.google.com/o/oauth2/token" })
	osa, err := ParseServiceAccount(other)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := NewTokenCache().Token(bounded(t), testClient(t, f), testAuthRef, osa, clk.now); err != nil || v == "" ||
		len(f.tokenRequests()) != 1 || f.tokenRequests()[0].host != tokenHost || f.tokenRequests()[0].path != "/token" {
		t.Fatalf("token_uri: %q %v %+v", v, err, f.tokenRequests())
	}
}

// TestTokenCacheKeySeparatesKeys (F1): the cache key is (auth_ref, email, key id, PKCS #8 DER, scope). Two auth_refs
// with one email and key id but different keys get two exchanges and each connector's list call carries the value
// minted for its own key; one auth_ref and key twice is one exchange; one key under two auth_refs is two; a rotated key
// under the same auth_ref, email and key id is a new exchange.
func TestTokenCacheKeySeparatesKeys(t *testing.T) {
	keys := otherKeys(t)
	f := newFake(t, keys...)
	cache := NewTokenCache()
	kid := keyID("shared")
	fileA, fileB, fileC := keyFile(t, keys[0], kid), keyFile(t, keys[1], kid), keyFile(t, keys[2], kid)
	provider := &mapSecrets{m: map[string][]byte{testAuthRef: fileA, otherAuthRef: fileB}}
	connA, _ := newTestConnector(t, f, provider, cache, testAuthRef)
	connB, _ := newTestConnector(t, f, provider, cache, otherAuthRef)
	pull := func(c *Connector) {
		t.Helper()
		if _, err := c.Pull(bounded(t)); err != nil {
			t.Fatal(err)
		}
	}
	pull(connA)
	pull(connB)
	tokens, lists := f.tokenRequests(), f.listRequests()
	if len(tokens) != 2 || tokens[0].keyIndex != 0 || tokens[1].keyIndex != 1 || len(lists) != 2 ||
		lists[0].auth != "Bearer at-0-0" || lists[1].auth != "Bearer at-1-1" {
		t.Fatalf("two tenants' keys with one email and key id: tokens %+v lists %+v", tokens, lists)
	}
	// The same auth_ref and key again: no exchange.
	pull(connA)
	if len(f.tokenRequests()) != 2 || f.listRequests()[2].auth != "Bearer at-0-0" {
		t.Fatalf("same auth_ref and key: %d exchanges", len(f.tokenRequests()))
	}
	// The same key under another auth_ref: a new exchange.
	saA := account(t, keys[0], kid)
	if v, err := cache.Token(bounded(t), connA.client, "tenants/"+testTenant+"/shadow-connectors/third", saA, newClock().now); err != nil ||
		v != "at-0-2" || len(f.tokenRequests()) != 3 {
		t.Fatalf("same key under another auth_ref: %q %v", v, err)
	}
	// Rotation: the same auth_ref, email and key id with a new key exchanges anew, and the list carries the new value.
	provider.set(testAuthRef, fileC)
	pull(connA)
	tokens, lists = f.tokenRequests(), f.listRequests()
	if len(tokens) != 4 || tokens[3].keyIndex != 2 || lists[len(lists)-1].auth != "Bearer at-2-3" {
		t.Fatalf("rotated key: tokens %+v last list %+v", tokens, lists[len(lists)-1])
	}
	if cacheKey(testAuthRef, saA, Scope) == cacheKey(otherAuthRef, saA, Scope) ||
		cacheKey(testAuthRef, saA, Scope) == cacheKey(testAuthRef, account(t, keys[1], kid), Scope) ||
		cacheKey(testAuthRef, saA, Scope) == cacheKey(testAuthRef, saA, "other") {
		t.Fatal("cache key ignores a field")
	}
	// Length prefixes: moving a byte between adjacent fields changes the key.
	if cacheKey("ab", ServiceAccount{ClientEmail: "c"}, Scope) == cacheKey("a", ServiceAccount{ClientEmail: "bc"}, Scope) {
		t.Fatal("cache key fields are not length-prefixed")
	}
}

// TestTokenCacheSingleFlight (F23): concurrent callers of one key share one exchange, its error included; the
// in-flight record is removed after a failure; a leader whose context ends returns while its waiters still get the
// value. Every wait is bounded by a 10 s context, so a stuck in-flight record fails an assertion.
func TestTokenCacheSingleFlight(t *testing.T) {
	key := rsaKey(t, 2048)
	sa := account(t, key, keyID("a"))
	clk := newClock()
	const callers = 8
	run := func(f *fakeGoogle, cache *TokenCache) ([]string, []error) {
		var entered atomic.Int32
		all := make(chan struct{})
		cache.entered = func() {
			if entered.Add(1) == callers {
				close(all)
			}
		}
		f.onHold(func() {
			select {
			case <-all:
			case <-time.After(10 * time.Second):
			}
		})
		client := testClient(t, f)
		values, errs := make([]string, callers), make([]error, callers)
		var wg sync.WaitGroup
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				values[i], errs[i] = cache.Token(bounded(t), client, testAuthRef, sa, clk.now)
			}(i)
		}
		wg.Wait()
		return values, errs
	}

	f := newFake(t, key)
	cache := NewTokenCache()
	values, errs := run(f, cache)
	if len(f.tokenRequests()) != 1 {
		t.Fatalf("%d token requests for %d concurrent callers, want 1", len(f.tokenRequests()), callers)
	}
	for i := range values {
		if errs[i] != nil || values[i] != "at-0-0" {
			t.Fatalf("caller %d: %q %v", i, values[i], errs[i])
		}
	}

	// A failing exchange: every caller gets its error; the next call exchanges again.
	f = newFake(t, key)
	f.onToken(func(n int, s tokenSeen) reply {
		if n == 0 {
			return status(400, `{"error":"invalid_grant"}`)
		}
		return grant("recovered", 3600)
	})
	cache = NewTokenCache()
	values, errs = run(f, cache)
	if len(f.tokenRequests()) != 1 {
		t.Fatalf("failing exchange: %d token requests, want 1", len(f.tokenRequests()))
	}
	for i := range values {
		if !errors.Is(errs[i], shadow.ErrAuthenticationRequired) || values[i] != "" {
			t.Fatalf("failing exchange, caller %d: %q %v", i, values[i], errs[i])
		}
	}
	if v, err := cache.Token(bounded(t), testClient(t, f), testAuthRef, sa, clk.now); err != nil || v != "recovered" || len(f.tokenRequests()) != 2 {
		t.Fatalf("after a failed exchange: %q %v with %d token requests, want a new exchange", v, err, len(f.tokenRequests()))
	}

	// A leader whose context is cancelled returns; its waiters still get the value.
	f = newFake(t, key)
	arrived, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.onHold(func() {
		once.Do(func() { close(arrived) })
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	})
	cache = NewTokenCache()
	client := testClient(t, f)
	leaderCtx, cancelLeader := context.WithCancel(bounded(t))
	leaderDone := make(chan error, 1)
	go func() {
		_, err := cache.Token(leaderCtx, client, testAuthRef, sa, clk.now)
		leaderDone <- err
	}()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the leader's exchange never reached the token server")
	}
	var waiters sync.WaitGroup
	waiterValues := make([]string, 3)
	waiterErrs := make([]error, 3)
	for i := range waiterValues {
		waiters.Add(1)
		go func(i int) {
			defer waiters.Done()
			waiterValues[i], waiterErrs[i] = cache.Token(bounded(t), client, testAuthRef, sa, clk.now)
		}(i)
	}
	cancelLeader()
	select {
	case err := <-leaderDone:
		if err == nil {
			t.Fatal("a cancelled leader returned a value before the exchange finished")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a cancelled leader did not return")
	}
	close(release)
	waiters.Wait()
	for i := range waiterValues {
		if waiterErrs[i] != nil || waiterValues[i] != "at-0-0" {
			t.Fatalf("waiter %d after the leader's cancellation: %q %v", i, waiterValues[i], waiterErrs[i])
		}
	}
	if len(f.tokenRequests()) != 1 {
		t.Fatalf("%d token requests, want 1", len(f.tokenRequests()))
	}
}

// TestTokenRefreshAfterExpiry (F23): a value is served until expiry - 60 s, read at the call.
func TestTokenRefreshAfterExpiry(t *testing.T) {
	key := rsaKey(t, 2048)
	sa := account(t, key, keyID("a"))
	f := newFake(t, key)
	clk := newClock()
	t0 := clk.now()
	cache := NewTokenCache()
	client := testClient(t, f)
	if v, err := cache.Token(bounded(t), client, testAuthRef, sa, clk.now); err != nil || v != "at-0-0" {
		t.Fatal(v, err)
	}
	clk.set(t0.Add(3600*time.Second - 61*time.Second))
	if v, err := cache.Token(bounded(t), client, testAuthRef, sa, clk.now); err != nil || v != "at-0-0" || len(f.tokenRequests()) != 1 {
		t.Fatalf("at expiry - 61 s: %q %v after %d requests, want the cached value", v, err, len(f.tokenRequests()))
	}
	clk.set(t0.Add(3600*time.Second - 30*time.Second))
	if v, err := cache.Token(bounded(t), client, testAuthRef, sa, clk.now); err != nil || v != "at-0-1" || len(f.tokenRequests()) != 2 {
		t.Fatalf("at expiry - 30 s: %q %v after %d requests, want a new exchange", v, err, len(f.tokenRequests()))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestTokenCacheBounded: at most MaxCacheEntries entries; before an insert into a full cache the expired entries go,
// then (all live) the entry with the earliest expiry.
func TestTokenCacheBounded(t *testing.T) {
	key := rsaKey(t, 1024) // signing speed only: the cache does not parse keys
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	sa := ServiceAccount{ClientEmail: testEmail, PrivateKeyID: keyID("a"), key: key, der: der}
	var expires atomic.Int32
	expires.Store(60)
	client, err := shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), Routes: routes(testProject, testLocation),
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"access_token":"v","token_type":"Bearer","expires_in":%d}`, expires.Load())
			return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader([]byte(body))),
				ContentLength: int64(len(body)), Request: r}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	clk := newClock()
	cache := NewTokenCache()
	ref := func(i int) string { return "tenants/" + testTenant + "/shadow-connectors/n" + strconv.Itoa(i) }
	get := func(i int) {
		t.Helper()
		if _, err := cache.Token(bounded(t), client, ref(i), sa, clk.now); err != nil {
			t.Fatalf("auth_ref %d: %v", i, err)
		}
	}
	// Two short-lived entries, then expired.
	get(0)
	get(1)
	clk.set(clk.now().Add(2 * time.Minute))
	expires.Store(3600)
	get(2) // the earliest live expiry
	clk.set(clk.now().Add(time.Second))
	for i := 3; i < MaxCacheEntries+1; i++ { // 1025 auth_refs in all
		get(i)
	}
	if n := len(cache.entries); n > MaxCacheEntries {
		t.Fatalf("%d entries, want at most %d", n, MaxCacheEntries)
	}
	for _, i := range []int{0, 1} {
		if _, ok := cache.entries[cacheKey(ref(i), sa, Scope)]; ok {
			t.Fatalf("expired entry %d kept", i)
		}
	}
	for i := 2; i < MaxCacheEntries+1; i++ {
		if _, ok := cache.entries[cacheKey(ref(i), sa, Scope)]; !ok {
			t.Fatalf("live entry %d evicted while expired ones could go", i)
		}
	}
	// Full of live entries: the earliest expiry goes.
	get(MaxCacheEntries + 1)
	clk.set(clk.now().Add(time.Second))
	get(MaxCacheEntries + 2)
	if n := len(cache.entries); n != MaxCacheEntries {
		t.Fatalf("%d entries, want %d", n, MaxCacheEntries)
	}
	if _, ok := cache.entries[cacheKey(ref(2), sa, Scope)]; ok {
		t.Fatal("the entry with the earliest expiry was kept")
	}
	if _, ok := cache.entries[cacheKey(ref(MaxCacheEntries+2), sa, Scope)]; !ok {
		t.Fatal("the new entry is missing")
	}
	// Invalidate drops one entry.
	cache.Invalidate(ref(3), sa)
	if _, ok := cache.entries[cacheKey(ref(3), sa, Scope)]; ok {
		t.Fatal("Invalidate kept the entry")
	}
}
