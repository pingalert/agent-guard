package webhook

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// Plain-HTTP executor URLs. The mode exists for the local demo's
// mock tools container only: it can be switched on in environment=local alone, an http://
// URL is held to the same allowlist as https, and its destination must be a private
// address. Everything else about a callback (HMAC signing, retries, breaker, timeouts,
// response handling) is the code path https uses.

// otherEnvironments is every environment name other than exactly "local".
var otherEnvironments = []string{wim.EnvCI, wim.EnvStaging, wim.EnvProdSaaS, wim.EnvDedicated, wim.EnvHybridControl, wim.EnvHybridDP, wim.EnvAirgap,
	"prod", "", "Local", "LOCAL", " local", "local ", "dev"}

func mapEnv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// TestPlainHTTPFromEnv: TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP is off when unset, on only as
// "enabled" in exactly local, and an error everywhere else whatever its value.
func TestPlainHTTPFromEnv(t *testing.T) {
	for _, environment := range append([]string{wim.EnvLocal}, otherEnvironments...) {
		on, err := PlainHTTPFromEnv(mapEnv(map[string]string{EnvEnvironment: environment}))
		if on || err != nil {
			t.Fatalf("unset in %q: on=%v err=%v", environment, on, err)
		}
	}
	on, err := PlainHTTPFromEnv(mapEnv(map[string]string{EnvEnvironment: wim.EnvLocal, EnvAllowPlainHTTP: "enabled"}))
	if !on || err != nil {
		t.Fatalf("enabled in local: on=%v err=%v", on, err)
	}
	for _, value := range []string{"true", "1", "yes", "on", "Enabled", "ENABLED", "enabled ", "disabled", "false"} {
		on, err = PlainHTTPFromEnv(mapEnv(map[string]string{EnvEnvironment: wim.EnvLocal, EnvAllowPlainHTTP: value}))
		if on || err == nil || !strings.Contains(err.Error(), EnvAllowPlainHTTP) {
			t.Fatalf("value %q in local: on=%v err=%v", value, on, err)
		}
	}
	for _, environment := range otherEnvironments {
		for _, value := range []string{"enabled", "true", "disabled", "false", "0"} {
			t.Run("env_"+environment+"_"+value, func(t *testing.T) {
				on, err := PlainHTTPFromEnv(mapEnv(map[string]string{EnvEnvironment: environment, EnvAllowPlainHTTP: value}))
				if on || !errors.Is(err, ErrPlainHTTPNotLocal) {
					t.Fatalf("on=%v err=%v, want ErrPlainHTTPNotLocal", on, err)
				}
				if !strings.Contains(err.Error(), EnvAllowPlainHTTP) || !strings.Contains(err.Error(), EnvEnvironment) {
					t.Fatalf("error does not name the variables: %v", err)
				}
			})
		}
	}
}

// TestPlainHTTPConfigFromEnv: the environment wiring sets the mode only in local (never
// loopback), leaves the configuration untouched when the flag is unset, and registers
// nothing when the flag is set anywhere else.
func TestPlainHTTPConfigFromEnv(t *testing.T) {
	base := func(over map[string]string) func(string) string {
		m := map[string]string{"AGP_TOOLS_ENABLED": "true", EnvAllowedHosts: "demo-tools:8444"}
		for k, v := range over {
			m[k] = v
		}
		return mapEnv(m)
	}
	cfg, ok, err := configFromEnv(base(map[string]string{EnvEnvironment: wim.EnvLocal, EnvAllowPlainHTTP: "enabled"}))
	if err != nil || !ok {
		t.Fatalf("local + enabled: ok=%v err=%v", ok, err)
	}
	if !cfg.AllowPlainHTTP || cfg.Environment != wim.EnvLocal || cfg.AllowLoopback {
		t.Fatalf("local + enabled config = plain:%v env:%q loopback:%v", cfg.AllowPlainHTTP, cfg.Environment, cfg.AllowLoopback)
	}
	exec, err := New(cfg)
	if err != nil || exec.plainClient == nil {
		t.Fatalf("env config unusable: %v", err)
	}
	// Unset: identical to the configuration before the flag existed, in every environment.
	for _, environment := range append([]string{wim.EnvLocal}, otherEnvironments...) {
		cfg, ok, err = configFromEnv(base(map[string]string{EnvEnvironment: environment}))
		if err != nil || !ok || cfg.AllowPlainHTTP || cfg.Environment != "" || cfg.AllowLoopback {
			t.Fatalf("unset in %q: ok=%v err=%v plain=%v env=%q", environment, ok, err, cfg.AllowPlainHTTP, cfg.Environment)
		}
		if exec, err = New(cfg); err != nil || exec.plainClient != nil {
			t.Fatalf("unset in %q: executor has a plain client (err=%v)", environment, err)
		}
	}
	for _, environment := range otherEnvironments {
		t.Run("env_"+environment, func(t *testing.T) {
			getenv := base(map[string]string{EnvEnvironment: environment, EnvAllowPlainHTTP: "enabled"})
			if _, ok, err := configFromEnv(getenv); ok || !errors.Is(err, ErrPlainHTTPNotLocal) {
				t.Fatalf("configFromEnv: ok=%v err=%v, want ErrPlainHTTPNotLocal", ok, err)
			}
			if err := installFromEnvWithRegisterer(getenv, nil); !errors.Is(err, ErrPlainHTTPNotLocal) {
				t.Fatalf("install: err=%v, want ErrPlainHTTPNotLocal (nothing registered)", err)
			}
			// The constructor refuses it too, whoever builds the Config.
			cfg := validConfig()
			cfg.AllowPlainHTTP, cfg.Environment = true, environment
			if exec, err := New(cfg); exec != nil || !errors.Is(err, ErrPlainHTTPNotLocal) {
				t.Fatalf("New: err=%v, want ErrPlainHTTPNotLocal", err)
			}
		})
	}
}

// TestCheckPlainDialAddress: the dial rule of the plain-HTTP client. Private addresses pass;
// public addresses and everything the https rule blocks are refused; loopback passes only
// with the test-only AllowLoopback.
func TestCheckPlainDialAddress(t *testing.T) {
	for _, tc := range []struct {
		address       string
		allowLoopback bool
		allowed       bool
	}{
		{"10.0.0.5:8444", false, true},
		{"172.18.0.3:8444", false, true},
		{"172.31.255.254:80", false, true},
		{"192.168.65.2:8444", false, true},
		{"[fd00::1234]:8444", false, true},
		{"[::ffff:10.0.0.5]:8444", false, true},
		{"8.8.8.8:80", false, false},
		{"93.184.216.34:8444", false, false},
		{"172.32.0.1:8444", false, false},
		{"100.64.0.1:8444", false, false},
		{"[2001:db8::1]:8444", false, false},
		{"169.254.169.254:80", false, false},
		{"169.254.169.254:80", true, false},
		{"[fe80::1]:8444", false, false},
		{"0.0.0.0:8444", false, false},
		{"[::]:8444", false, false},
		{"224.0.0.1:8444", false, false},
		{"[ff02::1]:8444", false, false},
		{"127.0.0.1:8444", false, false},
		{"[::1]:8444", false, false},
		{"[::ffff:127.0.0.1]:8444", false, false},
		{"127.0.0.1:8444", true, true},
		{"[::1]:8444", true, true},
		{"8.8.8.8:80", true, false},
		{"demo-tools:8444", false, false},
		{"10.0.0.5", false, false},
		{"", false, false},
	} {
		err := checkPlainDialAddress(tc.address, tc.allowLoopback)
		if tc.allowed != (err == nil) {
			t.Fatalf("checkPlainDialAddress(%q, loopback=%v) = %v, want allowed=%v", tc.address, tc.allowLoopback, err, tc.allowed)
		}
		if err != nil && !errors.Is(err, errBlockedAddress) {
			t.Fatalf("checkPlainDialAddress(%q) err = %v, want errBlockedAddress", tc.address, err)
		}
		// The https rule is unchanged: it admits public addresses and blocks the same
		// special ranges.
		if https := checkDialAddress(tc.address, tc.allowLoopback); https != nil && err == nil {
			t.Fatalf("%q passes the plain rule but not the https rule", tc.address)
		}
	}
	if err := checkDialAddress("8.8.8.8:443", false); err != nil {
		t.Fatalf("https rule refuses a public address: %v", err)
	}
}

// plainExecutor is the mock tools stand-in: a plain-HTTP httptest server (loopback) whose
// handler is the package's own Verifier middleware in front of a scripted side effect.
type plainExecutor struct {
	server      *httptest.Server
	raw         atomic.Int64
	sideEffects atomic.Int64

	mu     sync.Mutex
	script []int
	last   http.Header
}

func newPlainExecutor(t testing.TB, verifier *Verifier, body string) *plainExecutor {
	t.Helper()
	p := &plainExecutor{}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		n := int(p.sideEffects.Add(1))
		p.mu.Lock()
		p.last = r.Header.Clone()
		status := http.StatusOK
		if n-1 < len(p.script) {
			status = p.script[n-1]
		}
		p.mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	verified := verifier.Middleware(inner)
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.raw.Add(1)
		if r.TLS != nil {
			t.Error("plain executor received a TLS request")
		}
		verified.ServeHTTP(w, r)
	}))
	t.Cleanup(p.server.Close)
	if !strings.HasPrefix(p.server.URL, "http://") {
		t.Fatalf("plain executor is not plain HTTP: %s", p.server.URL)
	}
	host, _, err := net.SplitHostPort(p.host())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("plain executor is not loopback-only: %s", p.server.URL)
	}
	return p
}

func (p *plainExecutor) host() string { return p.server.Listener.Addr().String() }

func (p *plainExecutor) lastHeader() http.Header {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// plainHarness is newHarness with the plain-HTTP mode configured by mutate and a plain
// executor that verifies with the harness's customer key. The tool's executor URL points
// at the plain executor.
func plainHarness(t testing.TB, mutate func(c *Config, plain *plainExecutor)) (*gwHarness, *plainExecutor) {
	t.Helper()
	h := newHarness(t, nil)
	plain := newPlainExecutor(t, h.customer.verifier, `{"results":[{"title":"t"}]}`)
	// Rebuild the harness's executor (same clock, logger, retry and breaker settings) with
	// the plain executor allowlisted and whatever mutate switches on.
	cfg := h.exec.cfg
	cfg.Registerer = nil
	cfg.AllowedHosts = append(append([]string{}, cfg.AllowedHosts...), plain.host())
	if mutate != nil {
		mutate(&cfg, plain)
	}
	exec, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
	registerForTest(t, exec)
	h.secrets.Set(URLSecretName(tenantA, readCap), []byte(plain.server.URL+"/v1/execute"))
	return h, plain
}

func plainLocal(c *Config, _ *plainExecutor) { c.AllowPlainHTTP, c.Environment = true, wim.EnvLocal }

// TestPlainHTTPExecutorLocalOnly: in local with the flag, a signed callback reaches an
// allowlisted plain-HTTP executor and its output comes back; without the flag, to a host
// that is not allowlisted, or to loopback (as the environment wiring always has it) the
// call fails closed before a byte is sent. https callbacks behave as before either way.
func TestPlainHTTPExecutorLocalOnly(t *testing.T) {
	t.Run("allowed_in_local_with_flag_to_allowlisted_host", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		rec := h.invoke(t, "plain-ok-1")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"results"`) {
			t.Fatalf("plain-HTTP call = %d %s, want 200 with the executor's output", rec.Code, rec.Body.String())
		}
		if plain.raw.Load() != 1 || plain.sideEffects.Load() != 1 {
			t.Fatalf("raw=%d verified=%d, want one HMAC-verified callback", plain.raw.Load(), plain.sideEffects.Load())
		}
		header := plain.lastHeader()
		for _, name := range []string{HeaderTimestamp, HeaderNonce, HeaderSignature, HeaderIdempotencyKey} {
			if header.Get(name) == "" {
				t.Fatalf("plain-HTTP callback lacks %s", name)
			}
		}
		if h.recorder.executedCount() != 1 {
			t.Fatalf("executed records = %d, want 1", h.recorder.executedCount())
		}
		if !strings.Contains(h.logs.String(), "toolgw.webhook.plain_http_enabled") {
			t.Fatal("enabling plain HTTP was not logged")
		}
		// https to the allowlisted TLS executor is unchanged with the mode on.
		h.secrets.Set(URLSecretName(tenantA, readCap), []byte(h.fake.server.URL+"/agp/execute"))
		if rec = h.invoke(t, "plain-ok-https"); rec.Code != http.StatusOK || h.fake.sideEffects.Load() != 1 {
			t.Fatalf("https call with the mode on = %d %s (side effects %d)", rec.Code, rec.Body.String(), h.fake.sideEffects.Load())
		}
	})

	t.Run("wrong_signing_key_is_still_refused_by_the_receiver", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		h.secrets.Set(SigningKeySecretName(tenantA, readCap), fakeKey(t))
		assertErrorV1(t, h.invoke(t, "plain-bad-key"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if plain.raw.Load() != 1 || plain.sideEffects.Load() != 0 {
			t.Fatalf("raw=%d verified=%d, want the callback refused by HMAC verification", plain.raw.Load(), plain.sideEffects.Load())
		}
		if !strings.Contains(h.logs.String(), `"reason":"executor_rejected"`) {
			t.Fatalf("executor_rejected not reported: %s", h.logs.String())
		}
	})

	t.Run("retry_policy_unchanged", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		plain.mu.Lock()
		plain.script = []int{http.StatusServiceUnavailable}
		plain.mu.Unlock()
		if rec := h.invoke(t, "plain-retry"); rec.Code != http.StatusOK {
			t.Fatalf("refused-then-ok over plain HTTP = %d %s", rec.Code, rec.Body.String())
		}
		if plain.sideEffects.Load() != 2 || len(h.clock.Sleeps()) != 1 {
			t.Fatalf("attempts=%d sleeps=%v, want one retry after a 503", plain.sideEffects.Load(), h.clock.Sleeps())
		}
	})

	refused := func(t *testing.T, h *gwHarness, key string, servers ...*plainExecutor) {
		t.Helper()
		assertErrorV1(t, h.invoke(t, key), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		for _, s := range servers {
			if s.raw.Load() != 0 {
				t.Fatal("a request reached a plain-HTTP executor that must not be called")
			}
		}
		if !strings.Contains(h.logs.String(), `"reason":"url_not_allowed"`) {
			t.Fatalf("url_not_allowed not reported: %s", h.logs.String())
		}
		if len(h.clock.Sleeps()) != 0 {
			t.Fatal("a refused destination was retried")
		}
		if h.recorder.executedCount() != 0 {
			t.Fatal("a refused call was recorded as executed")
		}
	}

	t.Run("refused_without_the_flag", func(t *testing.T) {
		h, plain := plainHarness(t, nil) // allowlisted, loopback allowed, flag off
		refused(t, h, "plain-no-flag", plain)
	})

	t.Run("refused_to_a_host_not_on_the_allowlist", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		other := newPlainExecutor(t, h.customer.verifier, `{}`)
		h.secrets.Set(URLSecretName(tenantA, readCap), []byte(other.server.URL+"/v1/execute"))
		refused(t, h, "plain-not-allowlisted", plain, other)
	})

	t.Run("refused_to_loopback", func(t *testing.T) {
		// The environment wiring never sets AllowLoopback: an allowlisted http://127.0.0.1
		// URL is blocked at dial time, exactly as an https one is.
		h, plain := plainHarness(t, func(c *Config, p *plainExecutor) {
			plainLocal(c, p)
			c.AllowLoopback = false
		})
		refused(t, h, "plain-loopback", plain)
		h.secrets.Set(URLSecretName(tenantA, readCap), []byte("http://localhost:"+strings.Split(plain.host(), ":")[1]+"/v1/execute"))
		assertErrorV1(t, h.invoke(t, "plain-localhost"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if plain.raw.Load() != 0 {
			t.Fatal("localhost reached a loopback executor")
		}
	})

	t.Run("url_form_rules_apply_to_http", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		base := plain.server.URL
		for name, raw := range map[string]string{
			"userinfo":      strings.Replace(base, "http://", "http://user:pw@", 1),
			"fragment":      base + "/v1/execute#frag",
			"default_port":  "http://" + strings.Split(plain.host(), ":")[0] + "/v1/execute",
			"metadata_ip":   "http://169.254.169.254/latest/meta-data",
			"other_scheme":  strings.Replace(base, "http://", "ftp://", 1),
			"https_to_http": strings.Replace(base, "http://", "https://", 1) + "/v1/execute",
		} {
			h.secrets.Set(URLSecretName(tenantA, readCap), []byte(raw))
			assertErrorV1(t, h.invoke(t, "plain-form-"+name), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
			if plain.sideEffects.Load() != 0 {
				t.Fatalf("%s: a callback was accepted", name)
			}
		}
	})

	t.Run("redirect_not_followed", func(t *testing.T) {
		h, plain := plainHarness(t, plainLocal)
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.server.URL+"/v1/execute", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirector.Close)
		cfg := h.exec.cfg
		cfg.AllowedHosts = []string{redirector.Listener.Addr().String()}
		exec, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		registerForTest(t, exec)
		h.secrets.Set(URLSecretName(tenantA, readCap), []byte(redirector.URL+"/v1/execute"))
		assertErrorV1(t, h.invoke(t, "plain-redirect"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if plain.raw.Load() != 0 {
			t.Fatal("a redirect was followed over plain HTTP")
		}
	})

	t.Run("refused_in_another_environment", func(t *testing.T) {
		for _, environment := range otherEnvironments {
			cfg := validConfig()
			cfg.AllowPlainHTTP, cfg.Environment, cfg.AllowLoopback = true, environment, true
			if exec, err := New(cfg); exec != nil || !errors.Is(err, ErrPlainHTTPNotLocal) {
				t.Fatalf("environment %q: an executor with plain HTTP was built (err=%v)", environment, err)
			}
		}
	})
}

// TestPlainClientNeverSpeaksTLS: the plain-HTTP client cannot open a TLS connection, so an
// https callback can never be sent under the plain rule (and vice versa: without the mode
// there is no plain client at all).
func TestPlainClientNeverSpeaksTLS(t *testing.T) {
	client := newPlainClient(2*time.Second, true)
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the plain client reached a TLS server")
	}))
	t.Cleanup(tlsServer.Close)
	resp, err := client.Get(tlsServer.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the plain client completed an https request")
	}
	if !errors.Is(err, errBlockedAddress) {
		t.Fatalf("err = %v, want errBlockedAddress", err)
	}
	exec, err := New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	if exec.plainClient != nil {
		t.Fatal("an executor without the mode has a plain client")
	}
	if _, err = exec.checkURL("http://executor.example.com:443/x"); !errors.Is(err, ErrURLNotAllowed) {
		t.Fatalf("http URL without the mode: err = %v, want ErrURLNotAllowed", err)
	}
	if u, err := exec.checkURL("https://executor.example.com/x"); err != nil || exec.clientFor(u) != exec.client {
		t.Fatalf("https URL: err=%v", err)
	}
}
