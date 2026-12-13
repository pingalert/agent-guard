package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// the hosted run relay's configuration and mount (run_relay.go).

// relayStagingEnv is a complete hosted configuration with the relay on.
func relayStagingEnv() map[string]string {
	return map[string]string{
		"AGP_TOOLS_ENABLED":             "true",
		"AGP_IDENTITY_ENABLED":          "true",
		"TOOLGW_ENVIRONMENT":            "staging",
		"TOOLGW_SPIFFE_TRUST_DOMAIN":    testTD,
		"TOOLGW_SPIFFE_JWT_ISSUER":      "https://spire-oidc." + testTD,
		"TOOLGW_SPIFFE_ENDPOINT_SOCKET": "unix:///run/spire/agent-sockets/spire-agent.sock",
		"TOOLGW_TLS":                    "spiffe",
		"TOOLGW_VALKEY_ADDR":            "valkey:6379",
		envRunRelay:                     "https://control-api:8444",
		envRunRelayServerID:             "spiffe://" + testTD + "/ns/platform/sa/control-api",
	}
}

func relayGetenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

func TestRunRelayConfig(t *testing.T) {
	verdictKey, verdictRing := verdictKeyPath(t), verdictKeyringPath(t) // loadBootConfig needs them outside local
	bootEnv := func(env map[string]string) func(string) string {
		env[envVerdictKeyFile], env[envVerdictKeyringFile] = verdictKey, verdictRing
		return relayGetenv(env)
	}
	cfg, err := loadRunRelayConfig(relayGetenv(map[string]string{}))
	if err != nil || cfg.URL != "" {
		t.Fatalf("unset: %+v %v", cfg, err)
	}
	for _, name := range []string{envRunRelayServerID, envRunRelayPerMinute, envRunRelayTimeout} {
		if _, err := loadRunRelayConfig(relayGetenv(map[string]string{name: "x"})); err == nil || !strings.Contains(err.Error(), "require "+envRunRelay) {
			t.Errorf("%s without %s: %v", name, envRunRelay, err)
		}
	}
	type bad struct {
		edit func(map[string]string)
		name string // named in the message
	}
	cases := map[string]bad{
		"local":             {func(e map[string]string) { e["TOOLGW_ENVIRONMENT"] = "local"; delete(e, "TOOLGW_TLS") }, "TOOLGW_TLS"},
		"ci":                {func(e map[string]string) { e["TOOLGW_ENVIRONMENT"] = "ci"; delete(e, "TOOLGW_TLS") }, "TOOLGW_TLS"},
		"identity off":      {func(e map[string]string) { delete(e, "AGP_IDENTITY_ENABLED") }, "AGP_IDENTITY_ENABLED"},
		"tools off":         {func(e map[string]string) { e["AGP_TOOLS_ENABLED"] = "false" }, "AGP_TOOLS_ENABLED"},
		"http URL":          {func(e map[string]string) { e[envRunRelay] = "http://control-api:8444" }, envRunRelay + " must be"},
		"URL with path":     {func(e map[string]string) { e[envRunRelay] = "https://control-api:8444/v1" }, envRunRelay + " must be"},
		"URL with query":    {func(e map[string]string) { e[envRunRelay] = "https://control-api:8444?x=1" }, envRunRelay + " must be"},
		"URL with user":     {func(e map[string]string) { e[envRunRelay] = "https://u:p@control-api:8444" }, envRunRelay + " must be"},
		"no server ID":      {func(e map[string]string) { delete(e, envRunRelayServerID) }, envRunRelayServerID},
		"server ID no path": {func(e map[string]string) { e[envRunRelayServerID] = "spiffe://" + testTD }, envRunRelayServerID},
		"server ID not exact": {func(e map[string]string) {
			e[envRunRelayServerID] = "spiffe://" + testTD + "/ns/platform/sa/control-api/"
		}, envRunRelayServerID},
		"no socket":       {func(e map[string]string) { delete(e, "TOOLGW_SPIFFE_ENDPOINT_SOCKET") }, "TOOLGW_SPIFFE_ENDPOINT_SOCKET"},
		"socket not unix": {func(e map[string]string) { e["TOOLGW_SPIFFE_ENDPOINT_SOCKET"] = "tcp://127.0.0.1:1" }, "TOOLGW_SPIFFE_ENDPOINT_SOCKET"},
		"no Valkey":       {func(e map[string]string) { delete(e, "TOOLGW_VALKEY_ADDR") }, "TOOLGW_VALKEY_ADDR"},
		"per-minute 0":    {func(e map[string]string) { e[envRunRelayPerMinute] = "0" }, envRunRelayPerMinute},
		"per-minute 601":  {func(e map[string]string) { e[envRunRelayPerMinute] = "601" }, envRunRelayPerMinute},
		"per-minute 07":   {func(e map[string]string) { e[envRunRelayPerMinute] = "07" }, envRunRelayPerMinute},
		"timeout 0s":      {func(e map[string]string) { e[envRunRelayTimeout] = "0s" }, envRunRelayTimeout},
		"timeout 11s":     {func(e map[string]string) { e[envRunRelayTimeout] = "11s" }, envRunRelayTimeout},
		"timeout x":       {func(e map[string]string) { e[envRunRelayTimeout] = "x" }, envRunRelayTimeout},
	}
	for name, c := range cases {
		env := relayStagingEnv()
		c.edit(env)
		if _, err := loadRunRelayConfig(relayGetenv(env)); err == nil || !strings.Contains(err.Error(), c.name) {
			t.Errorf("%s: %v, want an error naming %s", name, err, c.name)
		}
		// loadBootConfig refuses the same set.
		if _, err := loadBootConfig(bootEnv(env)); err == nil || !strings.Contains(err.Error(), c.name) {
			t.Errorf("%s: loadBootConfig: %v, want an error naming %s", name, err, c.name)
		}
	}
	env := relayStagingEnv()
	cfg, err = loadRunRelayConfig(relayGetenv(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.URL != "https://control-api:8444" || cfg.ServerID.String() != env[envRunRelayServerID] || cfg.PerMinute != 30 || cfg.Timeout != 5*time.Second ||
		cfg.Socket != env["TOOLGW_SPIFFE_ENDPOINT_SOCKET"] {
		t.Fatalf("staging set = %+v", cfg)
	}
	env[envRunRelay] = "https://control-api:8444/"
	env[envRunRelayPerMinute], env[envRunRelayTimeout] = "12", "3s"
	if cfg, err = loadRunRelayConfig(relayGetenv(env)); err != nil || cfg.URL != "https://control-api:8444" || cfg.PerMinute != 12 || cfg.Timeout != 3*time.Second {
		t.Fatalf("explicit set = %+v %v", cfg, err)
	}
	boot, err := loadBootConfig(bootEnv(relayStagingEnv()))
	if err != nil {
		t.Fatalf("loadBootConfig, staging set: %v", err)
	}
	if boot.RunRelay.URL != "https://control-api:8444" {
		t.Fatalf("bootConfig.RunRelay = %+v", boot.RunRelay)
	}
}

// relayMemCounter is an in-memory starts counter.
type relayMemCounter struct {
	mu     sync.Mutex
	counts map[string]int64
}

func (c *relayMemCounter) IncrWindow(_ context.Context, key string, _ time.Duration) (int64, time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = map[string]int64{}
	}
	c.counts[key]++
	return c.counts[key], time.Minute, nil
}

func TestRunRelayMount(t *testing.T) {
	issuer := newLocalFakeIssuer(t)
	identity, err := newWorkloadIdentity(context.Background(), identityConfig{Enabled: true, Environment: wim.EnvLocal,
		TrustDomain: spiffeid.RequireTrustDomainFromString(testTD), Issuer: wim.FakeIssuerURI, FakeIssuer: true},
		identityOptions{FakeIssuer: issuer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Close)
	var (
		mu   sync.Mutex
		seen []string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "01999999-0000-7000-8000-000000000a0d", "tenant_id": r.Header.Get(toolgw.RunRelayTenantHeader),
			"agent_version_id": in["agent_version_id"], "attached": true})
	}))
	t.Cleanup(upstream.Close)
	cfg := runRelayConfig{URL: upstream.URL, ServerID: spiffeid.RequireFromString("spiffe://" + testTD + "/ns/platform/sa/control-api"),
		PerMinute: 30, Timeout: 5 * time.Second}
	opts := runRelayOptions{Client: upstream.Client(), Counter: &relayMemCounter{}}

	mux := http.NewServeMux()
	if err := mountRunRelay(mux, cfg, gateConfig{}, identity, prometheus.NewRegistry(), opts); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern} {
		method, path, _ := strings.Cut(pattern, " ")
		if _, got := mux.Handler(httptest.NewRequest(method, path, nil)); got != pattern {
			t.Errorf("mux resolves %s to %q, want %q", pattern, got, pattern)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/runs",
		strings.NewReader(`{"agent_version_id":"01999999-0000-7000-8000-000000000a03","purpose":"session","environment":"staging"}`))
	req.Header.Set("Authorization", "Bearer "+mintLocal(t, issuer))
	req.Header.Set("Idempotency-Key", "agent-guard-hook.run.mount")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	if rec.Code != http.StatusCreated || len(got) != 1 || got[0] != "/v1/agents/"+testAgent+"/runs" {
		t.Fatalf("relayed start = %d %s, upstream %v", rec.Code, rec.Body.String(), got)
	}

	// URL "" mounts nothing: both routes are 404.
	off := http.NewServeMux()
	if err := mountRunRelay(off, runRelayConfig{}, gateConfig{}, identity, prometheus.NewRegistry(), opts); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/tool-gateway/runs", "/v1/tool-gateway/runs/end"} {
		rec := httptest.NewRecorder()
		off.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusNotFound {
			t.Errorf("relay off: %s = %d, want 404", path, rec.Code)
		}
	}
	// A configured relay without the workload identity is a boot error.
	if err := mountRunRelay(http.NewServeMux(), cfg, gateConfig{}, nil, prometheus.NewRegistry(), opts); err == nil {
		t.Fatalf("nil identity accepted")
	}
}
