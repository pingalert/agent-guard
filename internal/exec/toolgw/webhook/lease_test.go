package webhook

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/prometheus/client_golang/prometheus"
)

// the dynamic_secret mode against a local fake Vault (httptest TLS on loopback) through the real
// vault.Client. Every role id, secret id, lease id and leased value is a placeholder built at run time.

const (
	dynPath    = "database/creds/crm-read"
	dynUser    = "v-approle-crm-read-0123456789"
	dynRoleID  = "role-0123456789abcdef"
	dynLeaseID = dynPath + "/AbCdEf0123456789"
)

var (
	dynPassword = "leased-" + strings.Repeat("0123456789abcdef", 2)
	dynProof    = "proof-" + strings.Repeat("0123456789abcdef", 2)
)

type vaultRequest struct {
	method, path string
	body         map[string]string
	effects      int64 // the executor's side effects when Vault received this request
}

// fakeVault answers AppRole logins, leases at dynPath (each request its own lease when distinct) and
// sys/leases/revoke. status overrides the answer of one path; answer is the lease engine's 200 body.
type fakeVault struct {
	server   *httptest.Server
	effects  func() int64
	mu       sync.Mutex
	seen     []vaultRequest
	status   map[string]int
	answer   []byte
	distinct bool
}

func dynAnswer(mutate func(map[string]any)) []byte {
	answer := map[string]any{"lease_id": dynLeaseID, "lease_duration": 60, "renewable": true,
		"data": map[string]any{"username": dynUser, "password": dynPassword}}
	if mutate != nil {
		mutate(answer)
	}
	raw, _ := json.Marshal(answer)
	return raw
}

func newFakeVault(t testing.TB, effects func() int64) *fakeVault {
	t.Helper()
	v := &fakeVault{effects: effects, status: map[string]int{}, answer: dynAnswer(nil)}
	v.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := map[string]string{}
		_ = json.Unmarshal(raw, &body)
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		v.mu.Lock()
		status, override := v.status[path]
		answer := v.answer
		if path == dynPath && v.distinct {
			n := len(v.seen)
			answer = dynAnswer(func(m map[string]any) {
				m["lease_id"] = fmt.Sprintf("%s-%02d", dynLeaseID, n)
				m["data"] = map[string]any{"username": dynUser, "password": fmt.Sprintf("%s-%02d", dynPassword, n)}
			})
		}
		v.seen = append(v.seen, vaultRequest{method: r.Method, path: path, body: body, effects: v.effects()})
		v.mu.Unlock()
		switch {
		case override:
		case path == "auth/approle/login":
			status, answer = http.StatusOK, []byte(`{"auth":{"client_token":"token-0123456789abcdef","lease_duration":600}}`)
		case path == dynPath && r.Header.Get("X-Vault-Token") == "token-0123456789abcdef":
			status = http.StatusOK
		case path == "sys/leases/revoke" && r.Method == http.MethodPut:
			status, answer = http.StatusNoContent, nil
		default:
			status, answer = http.StatusForbidden, []byte(`{"errors":["permission denied"]}`)
		}
		if status != http.StatusOK {
			answer = []byte(`{"errors":["` + stsMarker + `"]}`)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(answer)
	}))
	t.Cleanup(v.server.Close)
	return v
}

func (v *fakeVault) update(f func(*fakeVault)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f(v)
}

func (v *fakeVault) requests(method, path string) []vaultRequest {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []vaultRequest
	for _, r := range v.seen {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func (v *fakeVault) client(t testing.TB) *vault.Client {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secret-id")
	if err := os.WriteFile(file, []byte(dynProof), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := vault.New(vault.Config{Address: v.server.URL, Auth: vault.AuthAppRole, RoleID: dynRoleID, RoleSecretFile: file,
		Timeout: time.Second, RootCAs: v.server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dynEntry(tenant string) CredentialEntry {
	return CredentialEntry{TenantID: tenant, Capability: readCap, Mode: decisionlog.CredentialModeDynamicSecret, SecretPath: dynPath}
}

// newLeaseHarness is newHarness with a dynamic_secret entry for tenantA's tool and a fake Vault behind it.
func newLeaseHarness(t testing.TB, mutate func(*Config)) (*gwHarness, *fakeVault) {
	t.Helper()
	var h *gwHarness
	v := newFakeVault(t, func() int64 {
		if h == nil {
			return 0
		}
		return h.fake.sideEffects.Load()
	})
	h = newHarness(t, func(c *Config) {
		c.Credentials, c.Leases = []CredentialEntry{dynEntry(tenantA)}, v.client(t)
		if mutate != nil {
			mutate(c)
		}
	})
	return h, v
}

func revocationCount(t testing.TB, reg *prometheus.Registry, outcome string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "toolgw_webhook_lease_revocations_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			if len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == outcome {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// TestDynamicSecretLeasedForTheCall (L1): a dynamic_secret tool gets, per live call, one lease at its Vault
// path; the callback carries the secret's members as a non-standing dynamic_secret credential expiring with
// the lease, and nothing else; the allowed row records dynamic_secret; the lease is revoked after the executor
// answered, once. A member echoed by the executor is scrubbed, and no log holds a secret, the lease id or the
// login proof.
func TestDynamicSecretLeasedForTheCall(t *testing.T) {
	h, v := newLeaseHarness(t, nil)
	if rec := h.invoke(t, "lease-1"); rec.Code != http.StatusOK {
		t.Fatalf("invoke = %d %s", rec.Code, rec.Body.String())
	}
	issued := v.requests(http.MethodGet, dynPath)
	if len(issued) != 1 || issued[0].effects != 0 {
		t.Fatalf("leases = %d, want one before the callback", len(issued))
	}
	raw, credential, _ := callbackCredential(t, h, 0)
	var members map[string]any
	_ = json.Unmarshal(raw, &members)
	if credential.Mode != decisionlog.CredentialModeDynamicSecret || credential.Standing || len(credential.Secret) != 2 ||
		credential.Secret["username"] != dynUser || credential.Secret["password"] != dynPassword || credential.AccessToken != "" ||
		credential.ExpiresAt == nil || !credential.ExpiresAt.Equal(h.clock.Now().UTC().Add(time.Minute)) || len(members) != 4 ||
		strings.Contains(string(raw), dynLeaseID) {
		t.Fatalf("callback credential %s", raw)
	}
	revoked := v.requests(http.MethodPut, "sys/leases/revoke")
	if len(revoked) != 1 || revoked[0].body["lease_id"] != dynLeaseID || revoked[0].effects != 1 {
		t.Fatalf("revocations %d (after %v side effects)", len(revoked), revoked)
	}
	if got := lastAllowed(t, h).Decision.CredentialMode; got != decisionlog.CredentialModeDynamicSecret {
		t.Fatalf("allowed row credential mode %q", got)
	}
	if n := credentialCount(t, h.metrics, decisionlog.CredentialModeDynamicSecret, "minted"); n != 1 {
		t.Fatalf("minted dynamic_secret = %v", n)
	}
	if n := revocationCount(t, h.metrics, "revoked"); n != 1 {
		t.Fatalf("revoked = %v", n)
	}

	echo, _ := json.Marshal(map[string]string{"note": dynPassword, "user": dynUser})
	h.fake.mu.Lock()
	h.fake.body = echo
	h.fake.mu.Unlock()
	rec := h.invoke(t, "lease-2")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), dynPassword) || strings.Contains(rec.Body.String(), dynUser) {
		t.Fatalf("echoed secret: %d %s", rec.Code, rec.Body.String())
	}
	if len(v.requests(http.MethodGet, dynPath)) != 2 || len(v.requests(http.MethodPut, "sys/leases/revoke")) != 2 {
		t.Fatal("the second call did not get its own lease, revoked")
	}
	logs := h.logs.String()
	for _, secret := range []string{dynPassword, dynUser, dynLeaseID, dynProof, "token-0123456789abcdef"} {
		if strings.Contains(logs, secret) {
			t.Fatal("a leased member, the lease id, the login proof or the Vault client token reached the logs")
		}
	}
}

// TestDynamicSecretFailsClosed (L2): every failure to lease answers 503 before the callback, with its reason
// logged and the failed row still dynamic_secret: Vault refusing the login or the path, the path missing or
// Vault failing, an unusable answer (revoked by the client), a lease longer than the mint TTL (revoked here,
// once), and a plain-HTTP executor (Vault never asked). No log line holds Vault's answer.
func TestDynamicSecretFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*fakeVault)
		reason  string
		revokes int
	}{
		{"login refused", func(v *fakeVault) { v.status["auth/approle/login"] = http.StatusBadRequest }, "secret_denied", 0},
		{"path refused", func(v *fakeVault) { v.status[dynPath] = http.StatusForbidden }, "secret_denied", 0},
		{"path missing", func(v *fakeVault) { v.status[dynPath] = http.StatusNotFound }, "secret_not_found", 0},
		{"vault failing", func(v *fakeVault) { v.status[dynPath] = http.StatusInternalServerError }, "secret_unavailable", 0},
		{"unusable answer", func(v *fakeVault) {
			v.answer = dynAnswer(func(m map[string]any) { m["data"] = map[string]any{"password": 5432} })
		}, "secret_unavailable", 1},
		{"lease longer than the mint ttl", func(v *fakeVault) {
			v.answer = dynAnswer(func(m map[string]any) { m["lease_duration"] = 61 })
		}, "lease_ttl_refused", 1},
	}
	for _, tc := range cases {
		h, v := newLeaseHarness(t, nil)
		v.update(tc.mutate)
		refusedBeforeTheCallback(t, h, "lease-fail", tc.reason)
		if got := lastRecordOf(t, h); got.Outcome != "failed" || got.Decision.CredentialMode != decisionlog.CredentialModeDynamicSecret {
			t.Fatalf("%s: last row %s mode %q", tc.name, got.Outcome, got.Decision.CredentialMode)
		}
		if n := len(v.requests(http.MethodPut, "sys/leases/revoke")); n != tc.revokes {
			t.Fatalf("%s: revocations %d, want %d", tc.name, n, tc.revokes)
		}
		if n := credentialCount(t, h.metrics, decisionlog.CredentialModeDynamicSecret, "failed"); n != 1 {
			t.Fatalf("%s: failed dynamic_secret = %v", tc.name, n)
		}
		if logs := h.logs.String(); strings.Contains(logs, stsMarker) || strings.Contains(logs, dynPassword) || strings.Contains(logs, dynLeaseID) {
			t.Fatalf("%s: Vault's answer, a leased member or the lease id reached the logs", tc.name)
		}
	}

	reg := prometheus.NewRegistry()
	var v *fakeVault
	h, plain := plainHarness(t, func(c *Config, p *plainExecutor) {
		plainLocal(c, p)
		v = newFakeVault(t, func() int64 { return 0 })
		c.Credentials, c.Leases, c.Registerer = []CredentialEntry{dynEntry(tenantA)}, v.client(t), reg
	})
	assertErrorV1(t, h.invoke(t, "plain-lease"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if len(v.requests(http.MethodGet, dynPath)) != 0 || plain.raw.Load() != 0 || !strings.Contains(h.logs.String(), `"reason":"credential_needs_https"`) {
		t.Fatal("a dynamic_secret call over plain HTTP leased a secret or reached the executor")
	}
}

// TestDynamicSecretRevokedWhateverTheOutcome (L3): the lease is revoked once the call is over, whatever its
// outcome: an executor failure (503 to the caller), and a refused callback retried with the same secret and
// then delivered (one lease, one revocation after the delivery), and a call whose caller goes away while the
// executor works (revoked all the same). A failed revocation does not change the call's outcome: it is logged
// with its reason and counted.
func TestDynamicSecretRevokedWhateverTheOutcome(t *testing.T) {
	h, v := newLeaseHarness(t, nil)
	h.fake.setScript(http.StatusInternalServerError)
	assertErrorV1(t, h.invoke(t, "lease-ambiguous"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if revoked := v.requests(http.MethodPut, "sys/leases/revoke"); len(revoked) != 1 || revoked[0].effects != 1 {
		t.Fatalf("after an executor failure: %d revocations", len(revoked))
	}

	h, v = newLeaseHarness(t, nil)
	h.fake.setScript(http.StatusServiceUnavailable)
	if rec := h.invoke(t, "lease-retried"); rec.Code != http.StatusOK {
		t.Fatalf("retried call = %d", rec.Code)
	}
	_, first, _ := callbackCredential(t, h, 0)
	_, second, _ := callbackCredential(t, h, 1)
	revoked := v.requests(http.MethodPut, "sys/leases/revoke")
	if len(v.requests(http.MethodGet, dynPath)) != 1 || first.Secret["password"] != second.Secret["password"] || len(revoked) != 1 || revoked[0].effects != 2 {
		t.Fatalf("a retried call: %d leases, %d revocations", len(v.requests(http.MethodGet, dynPath)), len(revoked))
	}

	// The caller goes away while the executor works: the call ends, and its lease is still revoked, on a
	// context the call's cancellation does not end.
	h, v = newLeaseHarness(t, nil)
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	h.fake.mu.Lock()
	h.fake.block = block
	h.fake.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, err := json.Marshal(map[string]any{"envelope": envelopeDoc(readCap, "lease-cancelled"), "tool_version": 1, "arguments": readArgs, "dry_run": false})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.gw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw)).WithContext(ctx))
	}()
	for deadline := time.Now().Add(5 * time.Second); h.fake.sideEffects.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the executor was never reached")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled call did not end")
	}
	if revoked := v.requests(http.MethodPut, "sys/leases/revoke"); len(revoked) != 1 || revoked[0].body["lease_id"] != dynLeaseID {
		t.Fatalf("after a cancelled call: %d revocations", len(revoked))
	}

	for status, reason := range map[int]string{http.StatusInternalServerError: "revoke_unavailable", http.StatusForbidden: "revoke_denied"} {
		h, v = newLeaseHarness(t, nil)
		v.update(func(v *fakeVault) { v.status["sys/leases/revoke"] = status })
		if rec := h.invoke(t, "lease-revoke-fails"); rec.Code != http.StatusOK {
			t.Fatalf("revoke %d: call = %d", status, rec.Code)
		}
		if !strings.Contains(h.logs.String(), `"msg":"toolgw.webhook.lease_revoke_failed"`) || !strings.Contains(h.logs.String(), `"reason":"`+reason+`"`) ||
			revocationCount(t, h.metrics, "failed") != 1 || revocationCount(t, h.metrics, "revoked") != 0 || strings.Contains(h.logs.String(), dynLeaseID) {
			t.Fatalf("revoke %d: not logged as %s, or not counted", status, reason)
		}
	}
}

// TestDynamicSecretConcurrentCalls (L4): concurrent calls do not cross: 8 calls at once get 8 leases, each
// callback carries the secret of its own lease, and exactly those 8 leases are revoked. A broker holding two
// tenants' entries leases a call of tenant B at tenant B's path, never tenant A's.
func TestDynamicSecretConcurrentCalls(t *testing.T) {
	h, v := newLeaseHarness(t, nil)
	v.update(func(v *fakeVault) { v.distinct = true })
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes <- invokeGW(t, h.gw, readCap, fmt.Sprintf("lease-concurrent-%d", i), map[string]any{"dataset": fmt.Sprintf("d%d", i), "limit": 1}, false).Code
		}(i)
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusOK {
			t.Fatalf("a concurrent call = %d", code)
		}
	}
	passwords := map[string]bool{}
	for i := 0; i < 8; i++ {
		_, credential, _ := callbackCredential(t, h, i)
		passwords[credential.Secret["password"]] = true
	}
	revoked := map[string]bool{}
	for _, r := range v.requests(http.MethodPut, "sys/leases/revoke") {
		revoked[r.body["lease_id"]] = true
	}
	issued := v.requests(http.MethodGet, dynPath)
	if len(passwords) != 8 || len(revoked) != 8 || len(issued) != 8 {
		t.Fatalf("8 calls: %d distinct secrets, %d revoked leases, %d leases", len(passwords), len(revoked), len(issued))
	}
	// Two tenants' entries: a call of tenant B leases tenant B's path, never tenant A's.
	pathB := dynPath + "-b"
	b, err := newBroker([]CredentialEntry{dynEntry(tenantA), {TenantID: tenantB, Capability: readCap, Mode: decisionlog.CredentialModeDynamicSecret, SecretPath: pathB}},
		http.DefaultClient, newFakeClock(time.Now()), bytes.NewReader(nil), time.Minute, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.useLeases(v.client(t)); err != nil {
		t.Fatal(err)
	}
	_, _ = b.Mint(context.Background(), toolgw.Call{TenantID: tenantB, Capability: readCap, ActionID: actionID, IdempotencyKey: "lease-b"})
	if len(v.requests(http.MethodGet, pathB)) == 0 || len(v.requests(http.MethodGet, dynPath)) != 8 {
		t.Fatalf("tenant B's call: %d leases at its path, %d at tenant A's", len(v.requests(http.MethodGet, pathB)), len(v.requests(http.MethodGet, dynPath)))
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for i, r := range v.seen {
		if r.path == dynPath && !revoked[fmt.Sprintf("%s-%02d", dynLeaseID, i)] {
			t.Fatalf("lease %d was not revoked", i)
		}
	}
}

// TestDynamicSecretConfiguration (L5): a dynamic_secret entry names only a valid secret_path outside Vault's own
// mounts, and no other tenant's entry names the same path; a static or token_exchange entry names none. New
// refuses a dynamic_secret entry without a lease source; the environment builds the Vault client from
// TOOLGW_VAULT_* only when an entry needs it, and refuses the configuration without it.
func TestDynamicSecretConfiguration(t *testing.T) {
	entry := func(mutate func(map[string]any)) map[string]any {
		e := map[string]any{"tenant_id": tenantA, "capability": "dataset.read", "mode": "dynamic_secret", "secret_path": dynPath}
		if mutate != nil {
			mutate(e)
		}
		return e
	}
	doc := func(entries ...map[string]any) string {
		raw, _ := json.Marshal(map[string]any{"tools": entries})
		return string(raw)
	}
	good := doc(entry(nil), entry(func(m map[string]any) { m["capability"] = "dataset.write" }),
		entry(func(m map[string]any) { m["tenant_id"] = tenantB; m["secret_path"] = "database/creds/crm-read-b" }))
	if entries, err := ParseCredentials([]byte(good)); err != nil || len(entries) != 3 || entries[0].SecretPath != dynPath {
		t.Fatalf("valid configuration: %v %+v", err, entries)
	}
	bad := map[string]string{
		"no secret path":          doc(entry(func(m map[string]any) { delete(m, "secret_path") })),
		"a single segment":        doc(entry(func(m map[string]any) { m["secret_path"] = "database" })),
		"sys path":                doc(entry(func(m map[string]any) { m["secret_path"] = "sys/leases/lookup" })),
		"auth path":               doc(entry(func(m map[string]any) { m["secret_path"] = "auth/token/create" })),
		"traversal":               doc(entry(func(m map[string]any) { m["secret_path"] = "database/../sys/x" })),
		"leading slash":           doc(entry(func(m map[string]any) { m["secret_path"] = "/" + dynPath })),
		"query":                   doc(entry(func(m map[string]any) { m["secret_path"] = dynPath + "?ttl=1h" })),
		"with a token endpoint":   doc(entry(func(m map[string]any) { m["token_endpoint"] = "https://sts.example.test/token" })),
		"with an audience":        doc(entry(func(m map[string]any) { m["audience"] = "api://crm" })),
		"static with a path":      doc(entry(func(m map[string]any) { m["mode"] = "static" })),
		"exchange with a path":    doc(map[string]any{"tenant_id": tenantA, "capability": "dataset.read", "mode": "token_exchange", "token_endpoint": "https://sts.example.test/token", "client_id": "tool-gw", "audience": "api://crm", "secret_path": dynPath}),
		"path of another tenant":  doc(entry(nil), entry(func(m map[string]any) { m["tenant_id"] = tenantB })),
		"path of an earlier one":  doc(entry(func(m map[string]any) { m["tenant_id"] = tenantB }), entry(func(m map[string]any) { m["capability"] = "dataset.write" }), entry(nil)),
		"unknown member in entry": doc(entry(func(m map[string]any) { m["secret_ttl"] = "60" })),
	}
	for name, raw := range bad {
		if _, err := ParseCredentials([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	base := Config{AllowedHosts: []string{"executor.example.com:443"}, Timeout: time.Second,
		Retry:   RetryPolicy{MaxAttempts: 1, BaseBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond, MaxElapsed: time.Second},
		Breaker: BreakerConfig{FailureThreshold: 1, Cooldown: time.Second}, Credentials: []CredentialEntry{dynEntry(tenantA)}}
	if _, err := New(base); err == nil {
		t.Fatal("New accepted a dynamic_secret entry without a lease source")
	}
	v := newFakeVault(t, func() int64 { return 0 })
	base.Leases = v.client(t)
	if _, err := New(base); err != nil {
		t.Fatalf("New with a lease source: %v", err)
	}

	proof := filepath.Join(t.TempDir(), "secret-id")
	if err := os.WriteFile(proof, []byte(dynProof), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"AGP_TOOLS_ENABLED": "true", EnvAllowedHosts: "executor.example.com:443", EnvBroker: good}
	getenv := func(k string) string { return env[k] }
	if _, _, err := configFromEnv(getenv); err == nil || !strings.Contains(err.Error(), "TOOLGW_VAULT_") {
		t.Fatalf("a dynamic_secret entry without TOOLGW_VAULT_*: %v", err)
	}
	for k, value := range map[string]string{"ADDR": "https://vault.example.test:8200", "AUTH_METHOD": "approle", "APPROLE_ROLE_ID": dynRoleID, "APPROLE_SECRET_ID_FILE": proof} {
		env[EnvVaultPrefix+k] = value
	}
	cfg, ok, err := configFromEnv(getenv)
	if err != nil || !ok || cfg.Leases == nil {
		t.Fatalf("a dynamic_secret entry with TOOLGW_VAULT_*: %v %v", ok, err)
	}
	if _, isVault := cfg.Leases.(*vault.Client); !isVault {
		t.Fatalf("lease source %T", cfg.Leases)
	}
	env[EnvBroker] = `{"tools":[{"tenant_id":"` + tenantA + `","capability":"dataset.read","mode":"static"}]}`
	if cfg, _, err = configFromEnv(getenv); err != nil || cfg.Leases != nil {
		t.Fatalf("no dynamic_secret entry: lease source %v, %v", cfg.Leases, err)
	}
}

// TestDynamicSecretRedacts (L6): a dynamic-secret credential prints and logs its mode and standing flag only;
// its JSON (the callback) holds the secret and never the lease id.
func TestDynamicSecretRedacts(t *testing.T) {
	expires := time.Unix(1790000000, 0).UTC()
	c := Credential{Mode: decisionlog.CredentialModeDynamicSecret, Secret: map[string]string{"password": dynPassword}, ExpiresAt: &expires, leaseID: dynLeaseID}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("credential", "c", c)
	printed := fmt.Sprintf("%v %+v %#v %s %q %x %d", c, c, c, c, c, c, c) + fmt.Sprint(c) + fmt.Sprintln(&c) + logged.String()
	if strings.Contains(printed, dynPassword) || strings.Contains(printed, dynLeaseID) || !strings.Contains(printed, "dynamic_secret") {
		t.Fatalf("credential printed as %s", printed)
	}
	encoded := credentialJSON(t, c)
	if !strings.Contains(encoded, dynPassword) || strings.Contains(encoded, dynLeaseID) {
		t.Fatalf("callback encoding %s", encoded)
	}
}

// TestDynamicSecretRefusedOnMCPUpstream (F20): dynamic_secret does not apply to a tool pinned on an upstream MCP
// server. Such a call is refused 503 before the mint: the upstream server is never asked, Vault never leases a
// secret (so no lease is left unrevoked), and the call counts as a failed dynamic_secret credential.
func TestDynamicSecretRefusedOnMCPUpstream(t *testing.T) {
	h := newMCPHarness(t, mcpDigest(t, mcpTool))
	v := newFakeVault(t, func() int64 { return 0 })
	b, err := newBroker([]CredentialEntry{dynEntry(tenantA)}, h.exec.client, h.exec.cfg.Clock, h.exec.cfg.Random, h.exec.cfg.MintTTL, h.exec.cfg.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.useLeases(v.client(t)); err != nil {
		t.Fatal(err)
	}
	h.exec.broker = b
	rec := h.invoke(t, "mcp-dyn-1")
	issued, revoked := len(v.requests(http.MethodGet, dynPath)), len(v.requests(http.MethodPut, "sys/leases/revoke"))
	if rec.Code != http.StatusServiceUnavailable || issued != 0 || len(h.upstream.requests()) != 0 {
		t.Fatalf("call = %d; leases issued %d, revoked %d; upstream requests %d", rec.Code, issued, revoked, len(h.upstream.requests()))
	}
	if n := credentialCount(t, h.metrics, decisionlog.CredentialModeDynamicSecret, "failed"); n != 1 {
		t.Fatalf("failed dynamic_secret = %v", n)
	}
}
