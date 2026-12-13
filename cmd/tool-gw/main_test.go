package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// clearToolGWEnv removes every TOOLGW_*/AGP_TOOLS_ENABLED variable this binary reads, so
// each test starts from a clean slate regardless of what the outer environment (or a
// previous subtest) set. t.Setenv below layers the values a given test actually wants on
// top of this and is restored automatically by the testing package.
func clearToolGWEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(name, "AGP_") || strings.HasPrefix(name, "TOOLGW_") {
			old, existed := os.LookupEnv(name)
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
			if existed {
				t.Cleanup(func() { _ = os.Setenv(name, old) })
			}
		}
	}
}

// validBaseEnv returns the shared P0 dependency environment build() requires regardless of
// webhook/observe wiring: a syntactically valid (never dialed in these tests) Postgres DSN
// and a readable policy file. Rego content is irrelevant here: policy.New never errors or
// panics on a bad bundle (it records a fault that always denies at Decide time), and none
// of these tests call Decide.
func validBaseEnv(t *testing.T) {
	t.Helper()
	clearToolGWEnv(t)
	policyPath := filepath.Join(t.TempDir(), "authz.rego")
	if err := os.WriteFile(policyPath, []byte("package platform.authz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGP_TOOLS_ENABLED", "true")
	t.Setenv("TOOLGW_DATABASE_URL", "postgres://tester:pw@127.0.0.1:5432/toolgw_test_unreachable?sslmode=disable")
	t.Setenv("TOOLGW_POLICY_FILE", policyPath)
}

// hasFamily reports whether reg has registered at least one metric family named name.
func hasFamily(t *testing.T, reg *prometheus.Registry, name string) bool {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return true
		}
	}
	return false
}

// TestBuildRegistersBundleLoaderMetrics: build() registers the C4 loader metrics on
// the gateway's own registry (they were registered by a function nothing called).
func TestBuildRegistersBundleLoaderMetrics(t *testing.T) {
	validBaseEnv(t)
	reg := prometheus.NewRegistry()
	_, db, err := build(reg, toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if !hasFamily(t, reg, "toolgw_bundle_cache_age_seconds") {
		t.Fatal("toolgw_bundle_cache_age_seconds not registered: loader metrics would never reach /metrics")
	}
}

// TestBuildWiresWebhookMetricsRegisterer proves the first wiring gap is
// closed: with agp.tools on and a valid TOOLGW_WEBHOOK_* configuration, build() installs
// the webhook executor onto the *same* prometheus.Registerer the rest of the gateway
// serves on /metrics (main.go passes its own `metrics` registry into build, unchanged).
// Before this fix, webhook.Install was only ever reached through that package's own
// init(), which always builds a Config with a nil Registerer -- toolgw_webhook_* would
// never have appeared here.
func TestBuildWiresWebhookMetricsRegisterer(t *testing.T) {
	validBaseEnv(t)
	t.Setenv(webhook.EnvAllowedHosts, "executor.example.com:443")

	reg := prometheus.NewRegistry()
	gw, db, err := build(reg, toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if gw == nil || db == nil {
		t.Fatal("build returned a nil gateway or db")
	}
	if !hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
		t.Fatal("toolgw_webhook_breaker_open_total not registered on the gateway's own registry: webhook metrics would never reach /metrics")
	}
}

// TestBuildWebhookBadConfigFailsClosedNotFatal proves the "never silently skip, but never
// crash the whole gateway either" contract: an invalid TOOLGW_WEBHOOK_* setting must leave
// the executor unregistered (its metrics absent, the in-process stub -- which refuses
// every live call -- still in place) without making build() itself fail. The rest of the
// gateway (DB, policy, observe) must still come up.
func TestBuildWebhookBadConfigFailsClosedNotFatal(t *testing.T) {
	validBaseEnv(t)
	t.Setenv(webhook.EnvAllowedHosts, "executor.example.com:443")
	t.Setenv(webhook.EnvTimeoutSeconds, "0") // out of the documented 1..30 range

	reg := prometheus.NewRegistry()
	gw, db, err := build(reg, toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build must not fail just because the webhook executor's own config is bad: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if gw == nil || db == nil {
		t.Fatal("build returned a nil gateway or db")
	}
	if hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
		t.Fatal("toolgw_webhook_breaker_open_total registered despite invalid config: the bad executor should never have been installed")
	}
}

// TestBuildWebhookOffByDefaultInstallsNothing confirms the pre-existing "off means nothing
// registers" contract still holds once TOOLGW_SECRET_DIR/InstallFromEnv are wired in: with
// agp.tools enabled at the gateway level but no TOOLGW_WEBHOOK_ALLOWED_HOSTS at all, build()
// still succeeds and no webhook metrics ever appear.
func TestBuildWebhookOffByDefaultInstallsNothing(t *testing.T) {
	validBaseEnv(t)

	reg := prometheus.NewRegistry()
	gw, db, err := build(reg, toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if gw == nil || db == nil {
		t.Fatal("build returned a nil gateway or db")
	}
	if hasFamily(t, reg, "toolgw_webhook_breaker_open_total") {
		t.Fatal("webhook metrics registered with no TOOLGW_WEBHOOK_ALLOWED_HOSTS configured at all")
	}
}

// TestProjectedSecretsGet exercises the new SecretProvider boundary directly: a name that
// maps onto a real file under the configured directory resolves and is trimmed, and a
// name attempting to escape the directory (or an empty/unresolvable one) is refused rather
// than silently reading something outside dir or panicking.
func TestProjectedSecretsGet(t *testing.T) {
	dir := t.TempDir()
	name := "toolgw/webhook/01999999-0000-7000-8000-000000000001/agp.crm.update/executor-url"
	full := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("https://executor.example.com:443/agp/execute\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := projectedSecrets{dir: dir}

	got, err := provider.Get(context.Background(), name)
	if err != nil {
		t.Fatalf("Get(%q): %v", name, err)
	}
	if string(got) != "https://executor.example.com:443/agp/execute" {
		t.Fatalf("Get(%q) = %q, want trimmed file contents", name, got)
	}

	for _, bad := range []string{"", "../etc/passwd", "toolgw/../../etc/passwd", "nonexistent/name"} {
		if _, err = provider.Get(context.Background(), bad); err == nil {
			t.Fatalf("Get(%q) succeeded, want an error", bad)
		}
	}
}

// TestHealthAddrConfig: TOOLGW_HEALTH_ADDR is optional and unset by default (no
// second listener); when set it must be a host:port with a numeric port that differs from
// TOOLGW_ADDR, otherwise boot fails (never a silently ignored setting).
func TestHealthAddrConfig(t *testing.T) {
	validBaseEnv(t)
	cfg, err := loadBootConfig(getenvFromOS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HealthAddr != "" {
		t.Fatalf("HealthAddr defaults to %q, want unset", cfg.HealthAddr)
	}
	mainSrv, healthSrv := servers(&process{Addr: cfg.Addr, Handler: http.NotFoundHandler(), Health: http.NotFoundHandler()})
	if mainSrv == nil || healthSrv != nil {
		t.Fatalf("unset TOOLGW_HEALTH_ADDR must start no health listener (got %v)", healthSrv)
	}
	t.Setenv("TOOLGW_ADDR", "0.0.0.0:8443")
	t.Setenv("TOOLGW_HEALTH_ADDR", "0.0.0.0:8081")
	if cfg, err = loadBootConfig(getenvFromOS); err != nil || cfg.HealthAddr != "0.0.0.0:8081" {
		t.Fatalf("HealthAddr = %q, %v", cfg.HealthAddr, err)
	}
	health := http.NewServeMux()
	_, healthSrv = servers(&process{Addr: cfg.Addr, HealthAddr: cfg.HealthAddr, Handler: http.NotFoundHandler(), Health: health})
	if healthSrv == nil || healthSrv.Addr != "0.0.0.0:8081" || healthSrv.Handler != http.Handler(health) || healthSrv.TLSConfig != nil || healthSrv.ReadHeaderTimeout == 0 {
		t.Fatalf("health server = %+v, want plain HTTP on 0.0.0.0:8081 serving the health mux", healthSrv)
	}
	for _, bad := range []string{"8081", "0.0.0.0:", "0.0.0.0:http", "0.0.0.0:70000", "0.0.0.0:8443", " "} {
		t.Setenv("TOOLGW_HEALTH_ADDR", bad)
		if _, err := loadBootConfig(getenvFromOS); err == nil {
			t.Fatalf("TOOLGW_HEALTH_ADDR=%q accepted, want a boot error", bad)
		}
	}
}

// healthGet issues GET path on a plain-HTTP health listener.
func healthGet(t *testing.T, base, method, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// startListeners serves p exactly as main() does: the mTLS listener with p.TLS and the
// plain health listener with p.Health, on loopback ephemeral ports.
func startListeners(t *testing.T, p *process) (mtlsURL, healthURL string) {
	t.Helper()
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", p.TLS)
	if err != nil {
		t.Fatal(err)
	}
	healthLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.Addr, p.HealthAddr = tlsLn.Addr().String(), healthLn.Addr().String()
	mainSrv, healthSrv := servers(p)
	mainSrv.ErrorLog, healthSrv.ErrorLog = log.New(io.Discard, "", 0), log.New(io.Discard, "", 0)
	go func() { _ = mainSrv.Serve(tlsLn) }()
	go func() { _ = healthSrv.Serve(healthLn) }()
	t.Cleanup(func() { _ = mainSrv.Close(); _ = healthSrv.Close() })
	return "https://" + tlsLn.Addr().String(), "http://" + healthLn.Addr().String()
}

// TestHealthListenerServesOnlyHealthRoutes: on the plain health listener the invoke
// and identity routes (both mounted on the mTLS listener: 401 without credentials there,
// never 404) are 404, as is every other path; /healthz is 200 and /metrics serves the
// gateway's own registry. No credential is ever required, because nothing there acts.
func TestHealthListenerServesOnlyHealthRoutes(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_HEALTH_ADDR", "127.0.0.1:0")
	authority := newTestAuthority(t, testTD)
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: authority.opener(authority.serverSVID(t))}})
	waitReady(t, p)
	if p.Health == nil {
		t.Fatal("assemble built no health handler")
	}
	if rec := serve(p.Handler, http.MethodPost, invokePath, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("control: invoke on the main handler = %d, want 401 (route mounted)", rec.Code)
	}
	if rec := serve(p.Handler, http.MethodGet, identityPath, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("control: identity on the main handler = %d, want 401 (route mounted)", rec.Code)
	}
	_, healthURL := startListeners(t, p.process)
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, invokePath}, {http.MethodGet, invokePath}, {http.MethodGet, identityPath},
		{http.MethodPost, identityPath}, {http.MethodGet, "/v1/tool-gateway/"}, {http.MethodGet, "/"},
		{http.MethodPost, "/healthz"}, {http.MethodPost, "/readyz"},
	} {
		code, _ := healthGet(t, healthURL, c.method, c.path)
		want := http.StatusNotFound
		if c.path == "/healthz" || c.path == "/readyz" {
			want = http.StatusMethodNotAllowed
		}
		if code != want {
			t.Fatalf("health listener %s %s = %d, want %d", c.method, c.path, code, want)
		}
	}
	if code, _ := healthGet(t, healthURL, http.MethodGet, "/healthz"); code != http.StatusOK {
		t.Fatalf("health listener /healthz = %d, want 200", code)
	}
	code, body := healthGet(t, healthURL, http.MethodGet, "/metrics")
	if code != http.StatusOK || !strings.Contains(body, `toolgw_dependency_ready{dependency="spiffe_bundle"} 1`) || !strings.Contains(body, "toolgw_boot_gates") {
		t.Fatalf("health listener /metrics = %d, missing the gateway registry series:\n%s", code, body)
	}
}

// TestHealthReadyzMirrorsMTLS: /readyz on the health listener is the same readiness
// handler as on the mTLS listener: identical status and body while the Workload API has not
// delivered (503), and still identical once it has (Postgres unreachable here: 503 on both;
// the 200 case with a real Postgres is TestHealthReadyzMirrorsMTLSWithPostgres).
func TestHealthReadyzMirrorsMTLS(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_HEALTH_ADDR", "127.0.0.1:0")
	authority := newTestAuthority(t, testTD)
	release := make(chan struct{})
	opener := func(ctx context.Context, cfg identityConfig) (workloadSources, io.Closer, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return workloadSources{}, nil, ctx.Err()
		}
		return authority.opener(authority.serverSVID(t))(ctx, cfg)
	}
	p := mustBoot(t, bootOptions{Identity: identityOptions{Open: opener}})
	mtlsURL, healthURL := startListeners(t, p.process)

	if code, body := healthGet(t, healthURL, http.MethodGet, "/readyz"); code != http.StatusServiceUnavailable || body != "required dependency unavailable\n" {
		t.Fatalf("health /readyz before the Workload API = %d %q, want 503", code, body)
	}
	if _, err := p.TLS.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("mTLS listener has a certificate before the Workload API delivered")
	}
	close(release)
	waitReady(t, p)
	mtls := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(authority.agentSVID(t), authority.bundle, tlsconfig.AuthorizeMemberOf(authority.td))}}
	resp, err := mtls.Get(mtlsURL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	mtlsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	code, body := healthGet(t, healthURL, http.MethodGet, "/readyz")
	if code != resp.StatusCode || body != string(mtlsBody) {
		t.Fatalf("health /readyz = %d %q, mTLS /readyz = %d %q: must mirror", code, body, resp.StatusCode, mtlsBody)
	}
	if code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with Postgres unreachable = %d, want 503 on both listeners", code)
	}
	if got := dependencyReady(t, p.metrics, "spiffe_bundle"); got != 1 {
		t.Fatalf("spiffe_bundle gauge = %v after the Workload API delivered", got)
	}
}

type recordingPool struct {
	open, idle int
	idleTime   time.Duration
}

func (p *recordingPool) SetMaxOpenConns(n int)              { p.open = n }
func (p *recordingPool) SetMaxIdleConns(n int)              { p.idle = n }
func (p *recordingPool) SetConnMaxIdleTime(d time.Duration) { p.idleTime = d }

// TestConfigurePoolAppliesTheBounds: the pool is bounded: 16 open, 8 idle, idle connections
// close after 5 minutes.
func TestConfigurePoolAppliesTheBounds(t *testing.T) {
	var p recordingPool
	configurePool(&p)
	if p.open != 16 || p.idle != 8 || p.idleTime != 5*time.Minute {
		t.Fatalf("pool = %+v, want open 16, idle 8, idle time 5m", p)
	}
}

// TestBuildBoundsThePool: build applies configurePool to the handle it opens, so the real *sql.DB is capped.
func TestBuildBoundsThePool(t *testing.T) {
	validBaseEnv(t)
	_, db, err := build(prometheus.NewRegistry(), toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if got := db.Stats().MaxOpenConnections; got != 16 {
		t.Fatalf("MaxOpenConnections = %d, want 16", got)
	}
}

// TestBuildWiresExplainToAgent: build reads the explain_to_agent setting and hands it to the gateway
// (a none default and one full override give those levels from Gateway.ExplainLevel), and logs one boot line with
// the default and the override counts by level, never a tenant id.
func TestBuildWiresExplainToAgent(t *testing.T) {
	validBaseEnv(t)
	const full = "01999999-0000-7000-8000-00000000e0f1"
	t.Setenv(envExplainToAgent, "none")
	t.Setenv(envExplainToAgentTenants, full+"=full")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	gw, db, err := build(prometheus.NewRegistry(), toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if got := gw.ExplainLevel(full); got != toolgw.ExplainFull {
		t.Fatalf("ExplainLevel(the full tenant) = %q", got)
	}
	for _, tenant := range []string{"", "01999999-0000-7000-8000-00000000e0f2"} {
		if got := gw.ExplainLevel(tenant); got != toolgw.ExplainNone {
			t.Fatalf("ExplainLevel(%q) = %q, want the none default", tenant, got)
		}
	}
	var lines []string
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.Contains(line, "explain_to_agent") {
			lines = append(lines, line)
		}
	}
	const want = "tool-gw: explain_to_agent default none, overrides 0 none, 0 safe, 1 full"
	if len(lines) != 1 || !strings.HasSuffix(lines[0], want) {
		t.Fatalf("boot lines %q, want one ending %q", lines, want)
	}
	if strings.Contains(logged.String(), full) || strings.Contains(logged.String(), "01999999-") {
		t.Fatalf("the boot log names a tenant id: %s", logged.String())
	}
}

// TestLoadBootConfigRefusesExplainToAgent: boot refuses an invalid setting and full as the deployment
// default, with an error naming the variable and containing neither the value nor a tenant id.
func TestLoadBootConfigRefusesExplainToAgent(t *testing.T) {
	const tenant = "01999999-0000-7000-8000-00000000e0f3"
	for name, tc := range map[string]struct{ variable, value, secret string }{
		"an invalid default":      {envExplainToAgent, "verbose-9c1d", "verbose-9c1d"},
		"full as the default":     {envExplainToAgent, "full", "full"},
		"an invalid override":     {envExplainToAgentTenants, tenant + "=loud-4b2e", "loud-4b2e"},
		"a malformed override id": {envExplainToAgentTenants, "acme-tenant-77=full", "acme-tenant-77"},
	} {
		t.Run(name, func(t *testing.T) {
			validBaseEnv(t)
			t.Setenv(tc.variable, tc.value)
			_, err := loadBootConfig(getenvFromOS)
			if err == nil {
				t.Fatal("accepted")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.variable) || strings.Contains(msg, tc.secret) || strings.Contains(msg, tenant) {
				t.Fatalf("error %q must name %s and neither the value nor a tenant id", msg, tc.variable)
			}
		})
	}
	validBaseEnv(t)
	t.Setenv(envExplainToAgent, "none")
	t.Setenv(envExplainToAgentTenants, tenant+"=full")
	if _, err := loadBootConfig(getenvFromOS); err != nil {
		t.Fatalf("a valid setting refused: %v", err)
	}
}
