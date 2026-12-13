//go:build integration

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
)

// integration: the process assembled exactly as main assembles it (loadBootConfig +
// assemble, served over real HTTP) in local with the three demo seams on at once, against
// Postgres 18.6 (every migration, RLS as tenancy_app):
//
//   - identity from TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE, the caller's token minted by
//     the code cmd/local-svid runs (wim.NewLocalIssuer + Mint);
//   - the database DSN from TOOLGW_DATABASE_URL_FILE;
//   - the real webhook executor over plain HTTP (TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP=enabled) to
//     an allowlisted mock tools server that verifies the HMAC with the webhook package's own
//     Verifier.
//
// The only test doubles are the limiter (allow; no limiter Valkey), the risk context (so a
// low-risk call lands in the allow band) and the mock tools server itself. The delegation
// checker, identity gate, risk gate, kill default and observe gate are the installed ones.

// staticKeySource is the mock tools server's key store.
type staticKeySource []byte

func (s staticKeySource) VerificationKeys(context.Context) ([][]byte, error) {
	return [][]byte{[]byte(s)}, nil
}

type mockTools struct {
	server   *httptest.Server
	raw      atomic.Int64
	verified atomic.Int64
}

func newMockTools(t *testing.T, key []byte) *mockTools {
	t.Helper()
	verifier, err := webhook.NewVerifier(webhook.VerifierConfig{Keys: staticKeySource(key), Window: webhook.DefaultReplayWindow})
	if err != nil {
		t.Fatal(err)
	}
	m := &mockTools{}
	inner := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Capability string          `json:"capability"`
			Arguments  json.RawMessage `json:"arguments"`
		}
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &body) != nil || body.Capability != "dataset.read" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.verified.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"title":"Local demo result","snippet":"served by the mock tools server","url":"https://kb.example.com/articles/1"}]}`))
	}))
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.raw.Add(1)
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockTools) host() string { return m.server.Listener.Addr().String() }

func auditCounts(t *testing.T, fx *toolGWITFixture, tenant string) (total, executed int) {
	t.Helper()
	if err := fx.admin.QueryRow(`SELECT count(*), count(*) FILTER (WHERE action = 'agp.tool.execute' AND outcome = 'success')
		FROM audit_events WHERE tenant_id = $1`, tenant).Scan(&total, &executed); err != nil {
		t.Fatal(err)
	}
	return total, executed
}

func TestLocalDemoSeamsEndToEnd(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	other := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read"})

	keys := newLocalIssuerKeys(t)
	signingKey := []byte("FAKE-TEST-ONLY-" + itRandomHex(t, 32))
	mock := newMockTools(t, signingKey)

	// The per-tenant, per-capability executor URL and signing key the webhook executor reads
	// through TOOLGW_SECRET_DIR (a trailing newline, as a mounted secret file has).
	secretDir := t.TempDir()
	for name, value := range map[string][]byte{
		webhook.URLSecretName(c2Tenant, "dataset.read"):        []byte(mock.server.URL + "/v1/execute\n"),
		webhook.SigningKeySecretName(c2Tenant, "dataset.read"): append(append([]byte{}, signingKey...), '\n'),
	} {
		path := filepath.Join(secretDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, value, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	localIssuerEnv(t, keys)
	t.Setenv("TOOLGW_DATABASE_URL", "")
	t.Setenv("TOOLGW_DATABASE_URL_FILE", writeTemp(t, "database-url", []byte(fx.dsn+"\n")))
	t.Setenv("TOOLGW_POLICY_FILE", writeTemp(t, "authz.rego", []byte(c2Policy)))
	t.Setenv("TOOLGW_SECRET_DIR", secretDir)
	t.Setenv(webhook.EnvAllowedHosts, mock.host())
	t.Setenv(envPlainHTTP, "enabled")

	proc := mustBoot(t, bootOptions{Gates: gateOptions{Registrars: toolgwRegistrars(), RiskContext: staticRiskContext{BlastRadius: 0, TrustScore: 100}}})
	t.Cleanup(func() {
		_ = toolgw.RegisterExecutor(toolgw.InprocStub{})
		_ = toolgw.RegisterA2APack(func(context.Context) bool { return false })
		_ = toolgw.RegisterHybridPack(func(context.Context) bool { return false })
	})
	if err := toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(proc.Handler)
	t.Cleanup(server.Close)
	h := &c2Harness{fx: fx, proc: proc, url: server.URL}
	env := func(key string) map[string]any { return c2Envelope(c2Tenant, agent, "dataset.read", key, nil, c2Alice) }
	token := keys.mint(t, c2Tenant, agent, 10*time.Minute)

	// 1. The executor the environment installed never dials loopback, plain HTTP or not: the
	// allowed call is authorized (an "allowed" row) and then fails closed before a byte
	// reaches the mock tools server.
	code, body := h.invoke(t, env("local-demo-loopback"), bearer(token))
	if code != http.StatusServiceUnavailable || mock.raw.Load() != 0 {
		t.Fatalf("loopback executor through the environment wiring = %d %s (mock hits %d), want 503 and no request", code, body, mock.raw.Load())
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:failed:executor_error" {
		t.Fatalf("audit after the blocked dial = %s", got)
	}

	// 2. The same configuration with the test-only loopback seam (the mock tools server
	// stands in for the compose host): the call executes through the real webhook executor.
	if err := webhook.Install(webhook.Config{
		AllowedHosts: []string{mock.host()}, AllowPlainHTTP: true, Environment: "local", AllowLoopback: true,
		Timeout: 5 * time.Second,
		Retry:   webhook.RetryPolicy{MaxAttempts: 3, BaseBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxElapsed: 30 * time.Second},
		Breaker: webhook.BreakerConfig{FailureThreshold: 5, Cooldown: 30 * time.Second},
	}); err != nil {
		t.Fatal(err)
	}
	code, body = h.invoke(t, env("local-demo-allowed"), bearer(token))
	if code != http.StatusOK {
		t.Fatalf("allowed call with a local issuer token = %d %s, want 200", code, body)
	}
	var response struct {
		Decision string `json:"decision"`
		Output   struct {
			Results []struct {
				Title string `json:"title"`
			} `json:"results"`
		} `json:"output"`
		Redactions int `json:"redactions"`
	}
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatal(err)
	}
	if response.Decision != "allow" || len(response.Output.Results) != 1 || response.Output.Results[0].Title != "Local demo result" || response.Redactions != 0 {
		t.Fatalf("response = %s", body)
	}
	if mock.raw.Load() != 1 || mock.verified.Load() != 1 {
		t.Fatalf("mock tools: raw=%d verified=%d, want one HMAC-verified callback", mock.raw.Load(), mock.verified.Load())
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.execute:success:executed" {
		t.Fatalf("audit after execute = %s", got)
	}
	if strings.Contains(h.auditText(t, c2Tenant), token) {
		t.Fatal("the token reached the audit trail")
	}
	total, executed := auditCounts(t, fx, c2Tenant)
	if executed != 1 {
		t.Fatalf("executed rows = %d, want 1", executed)
	}

	// 3. Every wrong credential is 401 before any effect: nothing reaches the mock tools
	// server and no audit row is written at all (so none claims success).
	i := 0
	for name, bad := range rejectedLocalIssuerTokens(t, keys, c2Tenant, agent) {
		i++
		code, body = h.invoke(t, env("local-demo-rejected-"+itoa(i)), bearer(bad))
		if code != http.StatusUnauthorized || !strings.Contains(body, "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Fatalf("%s = %d %s, want 401", name, code, body)
		}
	}
	for name, headers := range map[string]map[string]string{
		"no_credential":     nil,
		"static_key":        {"X-Api-Key": "ak_static_agent_key"},
		"static_with_token": {"X-Api-Key": "ak_static_agent_key", "Authorization": "Bearer " + token},
		"opaque_bearer":     {"Authorization": "Bearer static-agent-key"},
	} {
		code, body = h.invoke(t, env("local-demo-static-"+name), headers)
		if code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401", name, code, body)
		}
	}
	if afterTotal, afterExecuted := auditCounts(t, fx, c2Tenant); afterTotal != total || afterExecuted != 1 || mock.raw.Load() != 1 {
		t.Fatalf("a rejected credential left a trace: audit rows %d -> %d, executed %d, mock hits %d", total, afterTotal, afterExecuted, mock.raw.Load())
	}

	// 4. A validly signed token for another agent or another tenant authenticates as that
	// principal and is then refused by the gateway's own binding of the envelope to the
	// verified identity (403 and 404, exactly as a SPIRE SVID is): nothing executes.
	if code, body = h.invoke(t, env("local-demo-other-agent"), bearer(keys.mint(t, c2Tenant, other, time.Minute))); code != http.StatusForbidden {
		t.Fatalf("token of another agent = %d %s, want 403 principal_mismatch", code, body)
	}
	otherTenant := "01999999-0000-7000-8000-000000000c2f"
	if code, body = h.invoke(t, env("local-demo-other-tenant"), bearer(keys.mint(t, otherTenant, agent, time.Minute))); code != http.StatusNotFound {
		t.Fatalf("token with another tenant in sub = %d %s, want 404", code, body)
	}
	if _, afterExecuted := auditCounts(t, fx, c2Tenant); afterExecuted != 1 || mock.raw.Load() != 1 {
		t.Fatalf("a mismatched identity executed: executed rows %d, mock hits %d", afterExecuted, mock.raw.Load())
	}
	var foreignRows int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND outcome IN ('success', 'allowed')`, otherTenant).Scan(&foreignRows); err != nil {
		t.Fatal(err)
	}
	if foreignRows != 0 {
		t.Fatalf("the other tenant has %d allowed or success rows", foreignRows)
	}

	// 5. A policy deny still denies (the seams change who may call and what an allowed call
	// executes, not what is allowed): dataset.denied is refused by OPA with the local token.
	denied := c2Envelope(c2Tenant, agent, "dataset.denied", "local-demo-denied", nil, c2Alice)
	if code, body = h.invoke(t, denied, bearer(token)); code != http.StatusForbidden {
		t.Fatalf("policy-denied capability = %d %s, want 403", code, body)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:policy_unmatched" || mock.raw.Load() != 1 {
		t.Fatalf("audit after a policy deny = %s (mock hits %d)", got, mock.raw.Load())
	}
}
