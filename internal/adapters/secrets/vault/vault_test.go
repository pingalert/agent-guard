package vault

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// the Vault backend against a local fake (httptest TLS on loopback). Every role id, secret id, service
// account token, client token, value and lease below is a placeholder built at run time (L-0002).

var (
	roleID      = "role-" + strings.Repeat("0123456789abcdef", 1)
	roleProof   = "proof-" + strings.Repeat("0123456789abcdef", 2)
	kubeJWT     = "jwt-" + strings.Repeat("0123456789abcdef", 3)
	kvValue     = "https://executor.example.test/" + strings.Repeat("0123456789abcdef", 1)
	leaseValue  = "lease-" + strings.Repeat("0123456789abcdef", 2)
	accessValue = "access-" + strings.Repeat("0123456789abcdef", 1)
	marker      = "vault-marker-" + strings.Repeat("0123456789abcdef", 1)
)

const (
	testTenant = "01999999-0000-7000-8000-000000000001"
	urlName    = "toolgw/webhook/" + testTenant + "/dataset.read/executor-url"
	leasePath  = "database/creds/crm-read"
	leaseID    = "database/creds/crm-read/AbCdEf0123456789"
)

type seenRequest struct {
	method, path, token, namespace, vaultRequest string
	body                                         map[string]string
}

// fakeVault is a local Vault: logins at auth/<mount>/login issue tokens token-<n>, KV version 2 reads under
// secret/data/, a lease engine at database/creds/crm-read and sys/leases/revoke. A request whose token was not
// issued, or was revoked, is 403. status overrides the answer of one path (with body when set).
type fakeVault struct {
	server *httptest.Server
	mu     sync.Mutex
	seen   []seenRequest
	issued map[string]bool
	logins int
	lease  int64
	kv     map[string]string
	status map[string]int
	body   map[string][]byte
	answer []byte // the lease engine's 200 answer
	hold   bool   // hold every answer until the client gives up
	slow   bool   // send the headers at once and the body three seconds later
}

func newFakeVault(t testing.TB) *fakeVault {
	t.Helper()
	v := &fakeVault{issued: map[string]bool{}, lease: 30, kv: map[string]string{}, status: map[string]int{}, body: map[string][]byte{}}
	v.answer = leaseAnswer(nil)
	v.server = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.server.Close)
	return v
}

func leaseAnswer(mutate func(map[string]any)) []byte {
	answer := map[string]any{"lease_id": leaseID, "lease_duration": 60, "renewable": true,
		"data": map[string]any{"username": "v-approle-crm-read-0123456789", "password": leaseValue}}
	if mutate != nil {
		mutate(answer)
	}
	raw, _ := json.Marshal(answer)
	return raw
}

func (v *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := map[string]string{}
	_ = json.Unmarshal(raw, &body)
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	v.mu.Lock()
	v.seen = append(v.seen, seenRequest{method: r.Method, path: path, token: r.Header.Get("X-Vault-Token"),
		namespace: r.Header.Get("X-Vault-Namespace"), vaultRequest: r.Header.Get("X-Vault-Request"), body: body})
	status, override := v.status[path]
	custom, hasBody := v.body[path]
	hold, slow := v.hold, v.slow
	login := strings.HasPrefix(path, "auth/") && strings.HasSuffix(path, "/login")
	authorized := v.issued[r.Header.Get("X-Vault-Token")]
	var answer []byte
	switch {
	case override:
	case login:
		v.logins++
		token := fmt.Sprintf("token-%02d-%s", v.logins, strings.Repeat("0123456789abcdef", 1))
		v.issued[token] = true
		status, answer = http.StatusOK, []byte(fmt.Sprintf(`{"auth":{"client_token":%q,"lease_duration":%d,"renewable":true}}`, token, v.lease))
	case !authorized:
		status, answer = http.StatusForbidden, []byte(`{"errors":["permission denied `+marker+`"]}`)
	case strings.HasPrefix(path, "secret/data/"):
		value, ok := v.kv[strings.TrimPrefix(path, "secret/data/")]
		if !ok {
			status, answer = http.StatusNotFound, []byte(`{"errors":[]}`)
			break
		}
		answer, _ = json.Marshal(map[string]any{"data": map[string]any{"data": map[string]any{"value": value}, "metadata": map[string]any{"version": 3}}})
		status = http.StatusOK
	case path == leasePath:
		status, answer = http.StatusOK, v.answer
	case path == "sys/leases/revoke" && r.Method == http.MethodPut:
		status = http.StatusNoContent
	default:
		status, answer = http.StatusNotFound, []byte(`{"errors":[]}`)
	}
	if hasBody {
		answer = custom
	}
	v.mu.Unlock()
	if hold {
		<-r.Context().Done()
		return
	}
	if status == http.StatusTemporaryRedirect {
		w.Header().Set("Location", v.server.URL+"/v1/secret/data/elsewhere")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if slow {
		w.(http.Flusher).Flush()
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
			return
		}
	}
	_, _ = w.Write(answer)
}

func (v *fakeVault) requests() []seenRequest {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]seenRequest(nil), v.seen...)
}

func (v *fakeVault) update(f func(*fakeVault)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f(v)
}

// revokeTokens revokes every token issued so far, as an operator's `vault token revoke` would.
func (v *fakeVault) revokeTokens() {
	v.update(func(v *fakeVault) { v.issued = map[string]bool{} })
}

func (v *fakeVault) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(v.server.Certificate())
	return pool
}

// fakeClock is a settable clock.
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

func writeFile(t testing.TB, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// appRoleConfig is a valid AppRole configuration for v, with a fake clock.
func appRoleConfig(t testing.TB, v *fakeVault, clock *fakeClock) Config {
	t.Helper()
	return Config{Address: v.server.URL, Auth: AuthAppRole, RoleID: roleID, RoleSecretFile: writeFile(t, "secret-id", roleProof+"\n"),
		KVPrefix: "agent-guard", CacheTTL: 30 * time.Second, Timeout: time.Second, RootCAs: v.roots(), Now: clock.Now}
}

func newClient(t testing.TB, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func count(requests []seenRequest, method, path string) int {
	n := 0
	for _, r := range requests {
		if r.method == method && r.path == path {
			n++
		}
	}
	return n
}

// TestKVGetReadsTheNamedPath (V1): Get logs in with AppRole (the role id and the secret id from its file, at the
// approle mount), reads the latest version of <mount>/data/<prefix>/<name> with the client token, the namespace
// and X-Vault-Request, and returns the "value" field trimmed. A value and an absence are reused for the cache
// TTL, then read again (a rotation is seen); a full cache is emptied before the next name is kept; with no
// cache every Get reads. The caller's copy is its own.
func TestKVGetReadsTheNamedPath(t *testing.T) {
	v := newFakeVault(t)
	v.kv["agent-guard/"+urlName] = "  " + kvValue + "\n"
	clock := &fakeClock{now: time.Now()}
	cfg := appRoleConfig(t, v, clock)
	cfg.Namespace = "team-a/tools"
	c := newClient(t, cfg)
	ctx := context.Background()
	got, err := c.Get(ctx, urlName)
	if err != nil || string(got) != kvValue {
		t.Fatalf("Get = %q, %v", got, err)
	}
	seen := v.requests()
	if len(seen) != 2 {
		t.Fatalf("requests = %d, want a login and a read", len(seen))
	}
	login, read := seen[0], seen[1]
	if login.method != http.MethodPost || login.path != "auth/approle/login" || login.body["role_id"] != roleID ||
		login.body["secret_id"] != roleProof || len(login.body) != 2 || login.token != "" || login.vaultRequest != "true" || login.namespace != "team-a/tools" {
		t.Fatalf("login request %s %s token %q members %d", login.method, login.path, login.token, len(login.body))
	}
	if read.method != http.MethodGet || read.path != "secret/data/agent-guard/"+urlName || !strings.HasPrefix(read.token, "token-01-") ||
		read.namespace != "team-a/tools" || read.vaultRequest != "true" {
		t.Fatalf("read request %s %s token %q namespace %q", read.method, read.path, read.token, read.namespace)
	}
	got[0] = 'X'
	again, err := c.Get(ctx, urlName)
	if err != nil || string(again) != kvValue || len(v.requests()) != 2 {
		t.Fatalf("a cached Get = %q, %v, requests %d", again, err, len(v.requests()))
	}
	again[0] = 'X'
	if third, _ := c.Get(ctx, urlName); string(third) != kvValue {
		t.Fatal("a caller's copy changed the cached value")
	}
	if _, err = c.Get(ctx, "toolgw/missing"); !errors.Is(err, secrets.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if _, err = c.Get(ctx, "toolgw/missing"); !errors.Is(err, secrets.ErrNotFound) || count(v.requests(), http.MethodGet, "secret/data/agent-guard/toolgw/missing") != 1 {
		t.Fatalf("a cached absence = %v, reads %d", err, count(v.requests(), http.MethodGet, "secret/data/agent-guard/toolgw/missing"))
	}
	rotated := kvValue + "/rotated"
	v.update(func(v *fakeVault) { v.kv["agent-guard/"+urlName] = rotated })
	clock.Advance(29 * time.Second)
	if got, _ = c.Get(ctx, urlName); string(got) != kvValue {
		t.Fatal("the cache ended before its TTL")
	}
	clock.Advance(time.Second)
	if got, err = c.Get(ctx, urlName); err != nil || string(got) != rotated {
		t.Fatalf("after the cache TTL: %q, %v", got, err)
	}
	// A full cache is emptied before the next name is kept, so a new name is still cached.
	for i := 0; len(c.cache) < maxCacheEntries; i++ {
		c.store(fmt.Sprintf("filler/%d", i), []byte(kvValue), true)
	}
	v.update(func(v *fakeVault) { v.kv["agent-guard/toolgw/after-full"] = kvValue })
	for i := 0; i < 2; i++ {
		if _, err = c.Get(ctx, "toolgw/after-full"); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(v.requests(), http.MethodGet, "secret/data/agent-guard/toolgw/after-full"); n != 1 || len(c.cache) != 1 {
		t.Fatalf("after a full cache: %d reads, %d cached names", n, len(c.cache))
	}
	cfg.CacheTTL = 0
	uncached := newClient(t, cfg)
	before := count(v.requests(), http.MethodGet, "secret/data/agent-guard/"+urlName)
	for i := 0; i < 3; i++ {
		if _, err = uncached.Get(ctx, urlName); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(v.requests(), http.MethodGet, "secret/data/agent-guard/"+urlName) - before; n != 3 {
		t.Fatalf("without a cache: %d reads for 3 Gets", n)
	}
	cfg.KVPrefix = ""
	v.update(func(v *fakeVault) { v.kv[urlName] = kvValue })
	if got, err = newClient(t, cfg).Get(ctx, urlName); err != nil || string(got) != kvValue ||
		count(v.requests(), http.MethodGet, "secret/data/"+urlName) != 1 {
		t.Fatalf("without a prefix: %q, %v", got, err)
	}
}

// TestKubernetesLogin (V2): the kubernetes method sends the role and the service account token read from its
// file at the kubernetes mount (or the configured one); a rotated token file is read at the next login.
func TestKubernetesLogin(t *testing.T) {
	v := newFakeVault(t)
	v.kv[urlName] = kvValue
	clock := &fakeClock{now: time.Now()}
	jwtFile := writeFile(t, "token", kubeJWT)
	c := newClient(t, Config{Address: v.server.URL + "/", Auth: AuthKubernetes, AuthMount: "k8s/cluster-a", Role: "tool-gw", JWTFile: jwtFile,
		Timeout: time.Second, RootCAs: v.roots(), Now: clock.Now})
	if _, err := c.Get(context.Background(), urlName); err != nil {
		t.Fatal(err)
	}
	login := v.requests()[0]
	if login.path != "auth/k8s/cluster-a/login" || login.body["role"] != "tool-gw" || login.body["jwt"] != kubeJWT || len(login.body) != 2 {
		t.Fatalf("kubernetes login %s members %d", login.path, len(login.body))
	}
	rotated := kubeJWT + "-rotated"
	if err := os.WriteFile(jwtFile, []byte(rotated), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	if _, err := c.Get(context.Background(), urlName); err != nil {
		t.Fatal(err)
	}
	seen := v.requests()
	if last := seen[len(seen)-2]; last.path != "auth/k8s/cluster-a/login" || last.body["jwt"] != rotated {
		t.Fatal("the second login did not read the rotated token file")
	}
}

// TestTokenRefresh (V3): the client logs in again once two thirds of the token's lease have passed, not before;
// a 403 to a token at least reloginAfterDenial old drops it and the request is sent once more after a new login;
// a fresh token's 403 is ErrDenied with no login; a second 403 is ErrDenied after exactly read, login, read, and
// the refusals after it log in no more; concurrent first requests log in once.
func TestTokenRefresh(t *testing.T) {
	v := newFakeVault(t)
	v.kv[urlName] = kvValue
	clock := &fakeClock{now: time.Now()}
	cfg := appRoleConfig(t, v, clock)
	cfg.KVPrefix, cfg.CacheTTL = "", 0
	c := newClient(t, cfg)
	ctx := context.Background()
	logins := func() int { return count(v.requests(), http.MethodPost, "auth/approle/login") }
	if _, err := c.Get(ctx, urlName); err != nil || logins() != 1 {
		t.Fatalf("first Get: %v, logins %d", err, logins())
	}
	clock.Advance(19 * time.Second)
	if _, err := c.Get(ctx, urlName); err != nil || logins() != 1 {
		t.Fatalf("before two thirds of the lease: %v, logins %d", err, logins())
	}
	clock.Advance(time.Second)
	if _, err := c.Get(ctx, urlName); err != nil || logins() != 2 {
		t.Fatalf("at two thirds of the lease: %v, logins %d", err, logins())
	}
	v.revokeTokens()
	clock.Advance(reloginAfterDenial)
	if got, err := c.Get(ctx, urlName); err != nil || string(got) != kvValue || logins() != 3 {
		t.Fatalf("after a revoked token: %q, %v, logins %d", got, err, logins())
	}
	// A fresh token refused is the policy: ErrDenied after the read alone, no new login.
	v.update(func(v *fakeVault) { v.status[urlPathOf(urlName)] = http.StatusForbidden })
	before := len(v.requests())
	if _, err := c.Get(ctx, urlName); !errors.Is(err, secrets.ErrDenied) || len(v.requests())-before != 1 {
		t.Fatalf("a refused read with a fresh token = %v, %d requests", err, len(v.requests())-before)
	}
	// A refused token reloginAfterDenial old is dropped: read, login, read, then ErrDenied. The refusals after
	// it, within reloginAfterDenial, log in no more.
	clock.Advance(reloginAfterDenial)
	before = len(v.requests())
	if _, err := c.Get(ctx, urlName); !errors.Is(err, secrets.ErrDenied) {
		t.Fatalf("a refused read = %v", err)
	}
	if seen := v.requests()[before:]; len(seen) != 3 || seen[0].path != urlPathOf(urlName) || seen[1].path != "auth/approle/login" || seen[2].path != urlPathOf(urlName) {
		t.Fatalf("a refused read made %d requests", len(seen))
	}
	before = logins()
	for i := 0; i < 5; i++ {
		if _, err := c.Get(ctx, urlName); !errors.Is(err, secrets.ErrDenied) {
			t.Fatalf("refused read %d = %v", i, err)
		}
	}
	if n := logins() - before; n != 0 {
		t.Fatalf("5 more refused reads logged in %d times", n)
	}

	fresh := newClient(t, cfg)
	v.update(func(v *fakeVault) { delete(v.status, urlPathOf(urlName)) })
	before = logins()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := fresh.Get(ctx, urlName)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := logins() - before; n != 1 {
		t.Fatalf("8 concurrent first requests logged in %d times", n)
	}
}

func urlPathOf(name string) string { return "secret/data/" + name }

// counterValue reads a counter without prometheus/testutil (whose diff dependency is not in go.mod).
func counterValue(t testing.TB, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// TestErrorClasses (V4): every answer maps to one of the three sentinels, and nothing else reaches the error:
// 404 not found (cached), 403 denied, any other status, a redirect (never followed), a slow or silent Vault, and
// every unusable answer unavailable; neither a refusal nor a failure is cached. A login refused (400, 401, 403)
// is denied; a failing login, an unusable login answer, a missing login file or an untrusted certificate is
// unavailable, and after a failed login the waiting requests answer its error without a login of their own. The
// counter records each request's operation and outcome.
func TestErrorClasses(t *testing.T) {
	v := newFakeVault(t)
	clock := &fakeClock{now: time.Now()}
	cfg := appRoleConfig(t, v, clock)
	cfg.KVPrefix = ""
	ctx := context.Background()
	reads := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"404", http.StatusNotFound, `{"errors":[]}`, secrets.ErrNotFound},
		{"403", http.StatusForbidden, `{"errors":["` + marker + `"]}`, secrets.ErrDenied},
		{"400", http.StatusBadRequest, `{"errors":["` + marker + `"]}`, secrets.ErrUnavailable},
		{"429", http.StatusTooManyRequests, ``, secrets.ErrUnavailable},
		{"500", http.StatusInternalServerError, `{"errors":["` + marker + `"]}`, secrets.ErrUnavailable},
		{"503 sealed", http.StatusServiceUnavailable, `{"errors":["Vault is sealed"]}`, secrets.ErrUnavailable},
		{"307 to another path", http.StatusTemporaryRedirect, ``, secrets.ErrUnavailable},
		{"not json", http.StatusOK, `value=` + marker, secrets.ErrUnavailable},
		{"no data", http.StatusOK, `{"warnings":["` + marker + `"]}`, secrets.ErrUnavailable},
		{"no value", http.StatusOK, `{"data":{"data":{"url":"` + marker + `"}}}`, secrets.ErrUnavailable},
		{"value not a string", http.StatusOK, `{"data":{"data":{"value":42}}}`, secrets.ErrUnavailable},
		{"value blank", http.StatusOK, `{"data":{"data":{"value":" \n"}}}`, secrets.ErrUnavailable},
		{"value over 64 KiB", http.StatusOK, `{"data":{"data":{"value":"` + strings.Repeat("a", maxValueBytes+1) + `"}}}`, secrets.ErrUnavailable},
		{"answer over 1 MiB", http.StatusOK, `{"data":{"data":{"value":"` + marker + `"}}}` + strings.Repeat(" ", maxAnswerBytes), secrets.ErrUnavailable},
	}
	reg := prometheus.NewRegistry()
	if err := RegisterMetrics(reg); err != nil {
		t.Fatal(err)
	}
	for i, tc := range reads {
		name := fmt.Sprintf("toolgw/case-%02d", i)
		v.update(func(v *fakeVault) { v.status[urlPathOf(name)], v.body[urlPathOf(name)] = tc.status, []byte(tc.body) })
		c := newClient(t, cfg)
		outcome := map[error]string{secrets.ErrNotFound: "not_found", secrets.ErrDenied: "denied", secrets.ErrUnavailable: "unavailable"}[tc.want]
		counted := counterValue(t, requests.WithLabelValues("read", outcome))
		_, err := c.Get(ctx, name)
		if !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
			continue
		}
		if got := counterValue(t, requests.WithLabelValues("read", outcome)) - counted; got != 1 {
			t.Errorf("%s: read %s counted %v times", tc.name, outcome, got)
		}
		reads := count(v.requests(), http.MethodGet, urlPathOf(name))
		_, _ = c.Get(ctx, name)
		cachedAbsence := tc.want == secrets.ErrNotFound
		if again := count(v.requests(), http.MethodGet, urlPathOf(name)); (again == reads) != cachedAbsence {
			t.Errorf("%s: reads %d then %d (cached %v)", tc.name, reads, again, cachedAbsence)
		}
	}
	if count(v.requests(), http.MethodGet, "secret/data/elsewhere") != 0 {
		t.Fatal("a redirect was followed")
	}

	logins := []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"400", http.StatusBadRequest, `{"errors":["invalid role or secret ID ` + marker + `"]}`, secrets.ErrDenied},
		{"401", http.StatusUnauthorized, ``, secrets.ErrDenied},
		{"403", http.StatusForbidden, ``, secrets.ErrDenied},
		{"500", http.StatusInternalServerError, ``, secrets.ErrUnavailable},
		{"no auth", http.StatusOK, `{"data":{}}`, secrets.ErrUnavailable},
		{"short token", http.StatusOK, `{"auth":{"client_token":"abc","lease_duration":60}}`, secrets.ErrUnavailable},
		{"token with a newline", http.StatusOK, `{"auth":{"client_token":"token-0123456789\n","lease_duration":60}}`, secrets.ErrUnavailable},
		{"no lease", http.StatusOK, `{"auth":{"client_token":"token-0123456789abcdef","lease_duration":0}}`, secrets.ErrUnavailable},
	}
	for _, tc := range logins {
		v.update(func(v *fakeVault) {
			v.kv[urlName] = kvValue
			v.status["auth/approle/login"], v.body["auth/approle/login"] = tc.status, []byte(tc.body)
		})
		counted := counterValue(t, requests.WithLabelValues("login", map[bool]string{true: "denied", false: "unavailable"}[tc.want == secrets.ErrDenied]))
		before := len(v.requests())
		_, err := newClient(t, cfg).Get(ctx, urlName)
		if !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
			t.Errorf("login %s: %v, want %v", tc.name, err, tc.want)
		}
		if seen := v.requests()[before:]; len(seen) != 1 {
			t.Errorf("login %s: %d requests, want the login only", tc.name, len(seen))
		}
		if counterValue(t, requests.WithLabelValues("login", map[bool]string{true: "denied", false: "unavailable"}[tc.want == secrets.ErrDenied]))-counted != 1 {
			t.Errorf("login %s: not counted", tc.name)
		}
	}
	v.update(func(v *fakeVault) { delete(v.status, "auth/approle/login"); delete(v.body, "auth/approle/login") })
	missing := cfg
	missing.RoleSecretFile = filepath.Join(t.TempDir(), "absent")
	before := len(v.requests())
	if _, err := newClient(t, missing).Get(ctx, urlName); !errors.Is(err, secrets.ErrUnavailable) || len(v.requests()) != before {
		t.Fatalf("a missing secret id file: %v, requests %d", err, len(v.requests())-before)
	}
	empty := cfg
	empty.RoleSecretFile = writeFile(t, "empty", " \n")
	if _, err := newClient(t, empty).Get(ctx, urlName); !errors.Is(err, secrets.ErrUnavailable) || len(v.requests()) != before {
		t.Fatalf("an empty secret id file: %v", err)
	}
	// A Vault certificate the client does not trust (the system roots only): unavailable, and the handshake
	// fails before any request reaches the fake.
	untrusted := cfg
	untrusted.RootCAs = nil
	if _, err := newClient(t, untrusted).Get(ctx, urlName); !errors.Is(err, secrets.ErrUnavailable) || len(v.requests()) != before {
		t.Fatalf("an untrusted certificate: %v, %d requests", err, len(v.requests())-before)
	}

	v.update(func(v *fakeVault) { v.hold = true })
	started := time.Now()
	if _, err := newClient(t, cfg).Get(ctx, urlName); !errors.Is(err, secrets.ErrUnavailable) || time.Since(started) > 5*time.Second {
		t.Fatalf("a silent Vault: %v after %s", err, time.Since(started))
	}
	// 8 concurrent first Gets on a silent Vault: one login is tried, and the other Gets fail with its error
	// once it ends (loginBackoff) instead of each trying its own login in turn.
	convoy := newClient(t, cfg)
	before = count(v.requests(), http.MethodPost, "auth/approle/login")
	started = time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := convoy.Get(ctx, urlName)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, secrets.ErrUnavailable) {
			t.Fatalf("a Get waiting on a silent Vault: %v", err)
		}
	}
	if n := count(v.requests(), http.MethodPost, "auth/approle/login") - before; n != 1 || time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("8 Gets on a silent Vault: %d logins in %s", n, time.Since(started))
	}
	v.update(func(v *fakeVault) { v.hold, v.slow = false, true })
	started = time.Now()
	if _, err := newClient(t, cfg).Get(ctx, urlName); !errors.Is(err, secrets.ErrUnavailable) || time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("a slow answer: %v after %s", err, time.Since(started))
	}
	v.update(func(v *fakeVault) { v.slow = false })
}

// TestNamesStayUnderTheirPath (V5): a name is only ever read at its own path. Every name that is not 1 to 16
// segments of letters, digits, '.', '_' and '-' (none starting with '.'), at most 512 bytes, is ErrNotFound
// before any request, login included.
func TestNamesStayUnderTheirPath(t *testing.T) {
	v := newFakeVault(t)
	c := newClient(t, appRoleConfig(t, v, &fakeClock{now: time.Now()}))
	bad := []string{"", "..", ".", "a/../b", "../" + urlName, "a//b", "/a", "a/", "./a", "a/.hidden", "%2e%2e/a", "a?b", "a#b", `a\b`, "a b",
		"a\nb", "a:b", strings.Repeat("a/", 16) + "a", strings.Repeat("a", 129), strings.Repeat("abcdefgh/", 57) + "a", "toolgw/é"}
	for _, name := range bad {
		if _, err := c.Get(context.Background(), name); !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if seen := v.requests(); len(seen) != 0 {
		t.Fatalf("%d requests for invalid names", len(seen))
	}
	for _, name := range []string{urlName, "hitl/capability-token-key", urlName + ".previous", strings.Repeat("a/", 15) + "a"} {
		if !validPath(name) {
			t.Errorf("name %q refused", name)
		}
	}
}

// TestConfig (V6): New and ConfigFromEnv refuse every configuration they must, with errors that name no value;
// a client New builds uses no proxy.
func TestConfig(t *testing.T) {
	v := newFakeVault(t)
	good := appRoleConfig(t, v, &fakeClock{now: time.Now()})
	if c, err := New(good); err != nil || c.http.Transport.(*http.Transport).Proxy != nil {
		t.Fatalf("a valid configuration: %v, or its client uses a proxy", err)
	}
	bad := map[string]func(*Config){
		"http address":           func(c *Config) { c.Address = "http://vault.example.test:8200" },
		"address with a path":    func(c *Config) { c.Address = "https://vault.example.test/v1" },
		"address with a user":    func(c *Config) { c.Address = "https://u:" + roleProof + "@vault.example.test" },
		"address with a query":   func(c *Config) { c.Address = "https://vault.example.test/?x=1" },
		"address with fragment":  func(c *Config) { c.Address = "https://vault.example.test/#f" },
		"no address":             func(c *Config) { c.Address = "" },
		"no auth":                func(c *Config) { c.Auth = "" },
		"token auth":             func(c *Config) { c.Auth = "token" },
		"no role id":             func(c *Config) { c.RoleID = "" },
		"role id with space":     func(c *Config) { c.RoleID = "role id" },
		"no secret id file":      func(c *Config) { c.RoleSecretFile = "" },
		"approle with k8s role":  func(c *Config) { c.Role = "tool-gw" },
		"approle with jwt file":  func(c *Config) { c.JWTFile = "/var/run/token" },
		"kubernetes with roleid": func(c *Config) { c.Auth = AuthKubernetes; c.Role = "tool-gw"; c.JWTFile = "/t"; c.RoleSecretFile = "" },
		"kubernetes no jwt file": func(c *Config) { c.Auth = AuthKubernetes; c.Role = "tool-gw"; c.RoleID, c.RoleSecretFile = "", "" },
		"bad namespace":          func(c *Config) { c.Namespace = "team a" },
		"namespace traversal":    func(c *Config) { c.Namespace = "../root" },
		"bad auth mount":         func(c *Config) { c.AuthMount = "approle/../token" },
		"bad kv mount":           func(c *Config) { c.KVMount = "/secret" },
		"bad kv prefix":          func(c *Config) { c.KVPrefix = "a//b" },
		"negative timeout":       func(c *Config) { c.Timeout = -time.Second },
		"long timeout":           func(c *Config) { c.Timeout = MaxTimeout + time.Second },
		"negative cache":         func(c *Config) { c.CacheTTL = -time.Second },
		"long cache":             func(c *Config) { c.CacheTTL = MaxCacheTTL + time.Second },
	}
	for name, mutate := range bad {
		cfg := good
		mutate(&cfg)
		_, err := New(cfg)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), roleProof) {
			t.Errorf("%s: the error names a value", name)
		}
	}

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemOf(v), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"P_ADDR": v.server.URL, "P_AUTH_METHOD": "approle", "P_APPROLE_ROLE_ID": roleID, "P_APPROLE_SECRET_ID_FILE": good.RoleSecretFile,
		"P_CA_FILE": ca, "P_KV_PREFIX": "agent-guard"}
	getenv := func(k string) string { return env[k] }
	cfg, err := ConfigFromEnv(getenv, "P_")
	if err != nil || cfg.CacheTTL != DefaultCacheTTL || cfg.Timeout != DefaultTimeout || cfg.RootCAs == nil || cfg.KVMount != "secret" || cfg.AuthMount != "approle" {
		t.Fatalf("from the environment: %+v %v", cfg, err)
	}
	v.kv["agent-guard/"+urlName] = kvValue
	if got, err := newClient(t, cfg).Get(context.Background(), urlName); err != nil || string(got) != kvValue {
		t.Fatalf("a client from the environment: %q, %v", got, err)
	}
	env["P_AUTH_METHOD"], env["P_KUBERNETES_ROLE"] = "kubernetes", "tool-gw"
	delete(env, "P_APPROLE_ROLE_ID")
	delete(env, "P_APPROLE_SECRET_ID_FILE")
	if cfg, err = ConfigFromEnv(getenv, "P_"); err != nil || cfg.JWTFile != DefaultKubernetesJWTFile {
		t.Fatalf("kubernetes defaults: %v %q", err, cfg.JWTFile)
	}
	env["P_CACHE_TTL_SECONDS"], env["P_TIMEOUT_SECONDS"] = "0", "30"
	if cfg, err = ConfigFromEnv(getenv, "P_"); err != nil || cfg.CacheTTL != 0 || cfg.Timeout != MaxTimeout {
		t.Fatalf("bounds: %v %v %v", err, cfg.CacheTTL, cfg.Timeout)
	}
	for name, value := range map[string]string{"P_CACHE_TTL_SECONDS": "301", "P_TIMEOUT_SECONDS": "0", "P_CA_FILE": good.RoleSecretFile, "P_ADDR": "vault.example.test"} {
		old := env[name]
		env[name] = value
		if _, err = ConfigFromEnv(getenv, "P_"); err == nil || !strings.Contains(err.Error(), "P_") || strings.Contains(err.Error(), roleProof) {
			t.Errorf("%s=%s: %v", name, value, err)
		}
		env[name] = old
	}
}

func pemOf(v *fakeVault) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.server.Certificate().Raw})
}

// TestLeaseIssueAndRevoke (V7): Issue GETs the engine path with the client token and returns the lease (null
// members left out); Revoke PUTs the lease id to sys/leases/revoke. Every unusable answer is unavailable and,
// when it names a well-formed lease, that lease is revoked before Issue returns; 403 is denied and 404 not
// found; Vault's own mounts and malformed paths or lease ids are refused before any request.
func TestLeaseIssueAndRevoke(t *testing.T) {
	v := newFakeVault(t)
	v.answer = leaseAnswer(func(m map[string]any) {
		m["data"] = map[string]any{"access_key": accessValue, "secret_key": leaseValue, "security_token": nil}
	})
	clock := &fakeClock{now: time.Now()}
	c := newClient(t, appRoleConfig(t, v, clock))
	ctx := context.Background()
	lease, err := c.Issue(ctx, leasePath)
	if err != nil || lease.ID != leaseID || lease.Duration != time.Minute || len(lease.Data) != 2 || lease.Data["secret_key"] != leaseValue ||
		lease.Data["access_key"] != accessValue {
		t.Fatalf("Issue = %+v (%d members), %v", lease.Duration, len(lease.Data), err)
	}
	if got := v.requests()[1]; got.method != http.MethodGet || got.path != leasePath || !strings.HasPrefix(got.token, "token-01-") {
		t.Fatalf("issue request %s %s", got.method, got.path)
	}
	if err = c.Revoke(ctx, lease.ID); err != nil {
		t.Fatal(err)
	}
	seen := v.requests()
	if last := seen[len(seen)-1]; last.method != http.MethodPut || last.path != "sys/leases/revoke" || last.body["lease_id"] != leaseID || len(last.body) != 1 {
		t.Fatalf("revoke request %s %s %v", last.method, last.path, last.body)
	}

	unusable := map[string]func(map[string]any){
		"no lease id":         func(m map[string]any) { delete(m, "lease_id") },
		"lease id with space": func(m map[string]any) { m["lease_id"] = "database/creds/x y" },
		"zero duration":       func(m map[string]any) { m["lease_duration"] = 0 },
		"textual duration":    func(m map[string]any) { m["lease_duration"] = "60" },
		"huge duration":       func(m map[string]any) { m["lease_duration"] = int64(1) << 40 },
		"no data":             func(m map[string]any) { delete(m, "data") },
		"only null data":      func(m map[string]any) { m["data"] = map[string]any{"password": nil} },
		"number member":       func(m map[string]any) { m["data"] = map[string]any{"password": leaseValue, "port": 5432} },
		"short member":        func(m map[string]any) { m["data"] = map[string]any{"password": "1234567"} },
		"long member": func(m map[string]any) {
			m["data"] = map[string]any{"password": strings.Repeat("a", maxLeaseValueBytes+1)}
		},
		"upper-case key": func(m map[string]any) { m["data"] = map[string]any{"Password": leaseValue} },
		"17 members": func(m map[string]any) {
			data := map[string]any{}
			for i := 0; i < maxLeaseMembers+1; i++ {
				data[fmt.Sprintf("k%02d", i)] = leaseValue
			}
			m["data"] = data
		},
	}
	malformed := map[string]bool{"no lease id": true, "lease id with space": true}
	for name, mutate := range unusable {
		v.update(func(v *fakeVault) { v.answer = leaseAnswer(mutate) })
		before := count(v.requests(), http.MethodPut, "sys/leases/revoke")
		if _, err = c.Issue(ctx, leasePath); !errors.Is(err, secrets.ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
		if revoked := count(v.requests(), http.MethodPut, "sys/leases/revoke") - before; revoked != map[bool]int{true: 0, false: 1}[malformed[name]] {
			t.Errorf("%s: revoked %d times", name, revoked)
		}
	}
	for _, limit := range []map[string]any{{"password": strings.Repeat("a", minLeaseValueBytes)}, {"password": strings.Repeat("a", maxLeaseValueBytes)}} {
		v.update(func(v *fakeVault) { v.answer = leaseAnswer(func(m map[string]any) { m["data"] = limit }) })
		if _, err = c.Issue(ctx, leasePath); err != nil {
			t.Errorf("a member at the limit: %v", err)
		}
	}
	for status, want := range map[int]error{http.StatusForbidden: secrets.ErrDenied, http.StatusNotFound: secrets.ErrNotFound, http.StatusInternalServerError: secrets.ErrUnavailable} {
		v.update(func(v *fakeVault) { v.status[leasePath] = status })
		if _, err = c.Issue(ctx, leasePath); !errors.Is(err, want) {
			t.Errorf("issue %d: %v", status, err)
		}
		v.update(func(v *fakeVault) { v.status["sys/leases/revoke"] = status })
		if err = c.Revoke(ctx, leaseID); !errors.Is(err, want) {
			t.Errorf("revoke %d: %v", status, err)
		}
		v.update(func(v *fakeVault) { delete(v.status, leasePath); delete(v.status, "sys/leases/revoke") })
	}
	before := len(v.requests())
	for _, path := range []string{"sys/leases/lookup", "auth/token/create", "identity/oidc/token/x", "cubbyhole/x", "database", "database/../sys/x", "/database/creds/x", ""} {
		if _, err = c.Issue(ctx, path); !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("issue %q: %v", path, err)
		}
	}
	for _, id := range []string{"", "a b", "lease\nid", strings.Repeat("a", 513)} {
		if err = c.Revoke(ctx, id); !errors.Is(err, secrets.ErrNotFound) {
			t.Errorf("revoke %q: %v", id, err)
		}
	}
	if len(v.requests()) != before {
		t.Fatal("a refused path or lease id reached Vault")
	}
}

// TestLeaseRedacts (V8): a lease prints and logs its lifetime and member count only.
func TestLeaseRedacts(t *testing.T) {
	l := Lease{ID: leaseID, Duration: time.Minute, Data: map[string]string{"password": leaseValue}}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("lease", "l", l)
	printed := fmt.Sprintf("%v %+v %#v %s %q %x %d", l, l, l, l, l, l, l) + fmt.Sprint(l) + fmt.Sprintln(&l) + logged.String()
	if strings.Contains(printed, leaseValue) || strings.Contains(printed, leaseID) || !strings.Contains(printed, "1m0s") {
		t.Fatalf("lease printed as %s", printed)
	}
}
