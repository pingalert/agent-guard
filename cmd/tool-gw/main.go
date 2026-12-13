// Command tool-gw is the extractable Tool Gateway process. It serves
// POST /v1/tool-gateway/invoke only when the agp.tools pack is enabled, and denies by
// default: every dependency it cannot configure leaves the gateway refusing calls rather
// than executing them unchecked.
//
// Environment:
//
//	TOOLGW_ADDR               listen address (default 127.0.0.1:8080)
//	TOOLGW_HEALTH_ADDR        optional plain-HTTP health listener host:port (unset by
//	                          default: no second listener). It serves only GET /healthz,
//	                          GET /readyz (the same readiness handler as TOOLGW_ADDR) and
//	                          GET /metrics, so kubelet probes and a plain Prometheus scrape
//	                          work while TOOLGW_ADDR requires client certificates (mTLS).
//	                          Invoke and identity routes are never served on it.
//	AGP_TOOLS_ENABLED         "true" enables the agp.tools pack (default off: no route)
//	AGP_IDENTITY_ENABLED      "true" enables agp.identity: every invoke
//	                          then passes the Postgres-backed delegation check (default
//	                          off: the P4 checks are skipped)
//	TOOLGW_DATABASE_URL       Postgres DSN for the RLS-bound application role (required when enabled)
//	TOOLGW_DATABASE_URL_FILE  file holding that DSN instead (see "Credential files" below)
//	TOOLGW_POLICY_FILE        platform authz.rego path (default /etc/agent-guard/policy/authz.rego)
//	TOOLGW_POLICY_VERSION     bundle version label (default platform-authz-v1)
//	TOOLGW_POLICY_PUBLIC_KEY_FILE, TOOLGW_POLICY_VERSION_CACHE_TTL
//	                          the tenants' signed policy versions (policy_versions.go):
//	                          the first gate enforces the calling tenant's current version; the
//	                          policy file above decides only for a tenant that has none
//	TOOLGW_SECRET_DIR         optional projected-secret directory backing the gateway's
//	                          SecretProvider (Options.Secrets); file names under it are the
//	                          secret names verbatim, e.g. a file at
//	                          toolgw/webhook/{tenant_id}/{capability}/executor-url under this
//	                          directory backs webhook.URLSecretName. Unset leaves every
//	                          secret unavailable (fail closed for anything that needs one).
//	TOOLGW_SECRET_BACKEND, TOOLGW_VAULT_*
//	                          the SecretProvider's backend (secret_backend.go): unset or
//	                          file (TOOLGW_SECRET_DIR), or vault (HashiCorp Vault KV version 2,
//	                          vault.ConfigFromEnv, TOOLGW_SECRET_DIR unset); anything else, or an
//	                          invalid Vault setting, is a boot error with agp.tools on
//	TOOLGW_VALKEY_ADDR        Valkey host:port for the shared gateway rate limiter
//	TOOLGW_VALKEY_PASSWORD    Valkey password
//	TOOLGW_VALKEY_PASSWORD_FILE  file holding that password instead
//	TOOLGW_VALKEY_USERNAME, TOOLGW_VALKEY_TLS, TOOLGW_VALKEY_TLS_CA_FILE, TOOLGW_VALKEY_TLS_SERVER_NAME,
//	TOOLGW_VALKEY_POOL_SIZE   the shared Valkey client (docs/operator/valkey-tls.md): ACL user,
//	                          TLS enabled|disabled, absolute CA bundle, verified name, pool size 1..256
//	                          (default 16), for every Valkey endpoint (limiter, kill poller, HITL tokens,
//	                          run taint); each needs one of their addresses
//	TOOLGW_GATEWAY_PER_MINUTE per-tenant gateway quota; without Valkey and a quota the
//	                          limiter stays deny-closed (every call 503)
//	TOOLGW_OTEL_ENDPOINT, TOOLGW_OTEL_ALLOWED_HOST  optional allowlisted OTLP exporter
//	TOOLGW_RUN_TAINT_VALKEY_ADDR, TOOLGW_RUN_TAINT_VALKEY_PASSWORD (or _FILE)
//	                          the run-taint store control-api starts each run's taint in
//	                          (gates.go); unset, an agent call that names a run is 503
//	TOOLGW_REQUIRE_RUN_BINDING, TOOLGW_REQUIRE_RUN_BINDING_EXCEPT
//	                          require_run_binding: whether an agent call must name a run (default
//	                          from TOOLGW_ENVIRONMENT) and the tenants that get the opposite
//	TOOLGW_RUN_TOKEN_KEYRING_FILE, TOOLGW_REQUIRE_RUN_TOKEN
//	                          the run-token public keyring (run_token.go): an agent's
//	                          X-Ent-Run-Token is verified and its run beats the label; and whether
//	                          every agent call must carry one (default false)
//	TOOLGW_EXPLAIN_TO_AGENT, TOOLGW_EXPLAIN_TO_AGENT_TENANTS
//	                          explain_to_agent (explain.go): the default none or safe (unset safe)
//	                          and <tenant id>=<none|safe|full> per-tenant levels, the only way to full
//	TOOLGW_GUARDRAIL_FAIL_MODE, TOOLGW_GUARDRAIL_STAGES
//	                          the injection classifier's fail mode (guardrail.go): the default closed
//	                          or open, and <tenant id>/<kind>=<closed|open>[:<timeout>] per tenant and kind
//
// Credential files (usable in every environment). Five credentials may be given
// as a file path instead of a value, so a container reads them from /run/secrets:
// TOOLGW_DATABASE_URL_FILE, TOOLGW_VALKEY_PASSWORD_FILE, TOOLGW_KILL_VALKEY_PASSWORD_FILE,
// TOOLGW_HITL_VALKEY_PASSWORD_FILE and TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE
// (toolgw.CredentialFromEnv: the file content with surrounding white space, i.e. the trailing
// newline, trimmed). Setting both NAME and NAME_FILE is a boot error, and so is a NAME_FILE that
// is unreadable, empty or larger than 64 KiB; the error names the variable and never the
// content. With NAME_FILE unset NAME is read exactly as before.
//
// Local demo only. Two settings relax a production rule and are refused,
// as a boot error, unless TOOLGW_ENVIRONMENT is exactly "local":
//
//	TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE  verify agent JWT-SVIDs signed by a local
//	                          issuer key file (identity.go; cmd/local-svid mints them)
//	TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP  "enabled": the webhook executor may call an http://
//	                          executor URL on an allowlisted host:port that resolves to a
//	                          private address (webhook/register.go; cmd/demo-tools answers)
//
// wiring (decision, corrective): with agp.tools on, build also installs the
// webhook executor (webhook.InstallFromEnv, reading TOOLGW_WEBHOOK_*
// documented in internal/exec/toolgw/webhook/register.go, given this process's own metrics
// Registerer so toolgw_webhook_* series reach /metrics) and the observation
// gate (observe.Install, given this process's own *sql.DB once opened, rather than relying
// on that package's env-driven init()). Either one missing or invalid configuration leaves
// it registering nothing and logging why: the webhook executor keeps refusing live calls
// through the in-process stub. The toolgw default observe gate allows everything, so a
// failed observe.Install is fatal: build returns the error and the process does not start.
//
// boot wiring: with AGP_IDENTITY_ENABLED=true the authenticator is the SPIFFE
// workload authenticator (identity.go: the SVID authenticator registered through the P4 hook, the
// tele.Wrap(auth.Wrap(WithRunToken(WithApprovalToken(mux)))) chain, the identity route and, outside
// local/ci, an mTLS listener backed by the SPIRE Workload API), and the agent-to-agent peer-call
// guard, the risk gate and the HITL approval gate are installed (gates.go). Every one is
// deny-closed: an invalid or missing setting is a boot error. With identity off the
// authenticator stays toolgw.RejectAll: the process starts, reports health and
// metrics, and answers every invocation 401.
//
// with agp.tools and agp.identity on, POST /v1/tool-gateway/mcp is the MCP endpoint
// (internal/exec/toolgw/mcp, MCP 2026-07-28, stateless): tools/list lists the tools the agent is
// granted in TOOLGW_ENVIRONMENT and tools/call is one invoke of the same gateway, behind the same
// handler chain. It reads no variable of its own.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/mcp"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/observe"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// projectedSecrets is the gateway's SecretProvider boundary: files under dir, named
// exactly as the SecretProvider name they answer for (webhook.URLSecretName and
// webhook.SigningKeySecretName produce path-shaped names such as
// "toolgw/webhook/{tenant_id}/{capability}/executor-url", which nest naturally under dir).
// Mirrors cmd/outbox-publisher/main.go's projectedSecrets boundary for this process.
type projectedSecrets struct{ dir string }

var _ secrets.SecretProvider = projectedSecrets{}

func (s projectedSecrets) Get(_ context.Context, name string) ([]byte, error) {
	if name == "" || strings.Contains(name, "..") {
		return nil, errors.New("secret unavailable")
	}
	clean := filepath.Clean("/" + filepath.FromSlash(name))
	if clean == string(filepath.Separator) {
		return nil, errors.New("secret unavailable")
	}
	b, err := os.ReadFile(filepath.Join(s.dir, clean)) // #nosec G304 -- name is rejected if it contains '..' and is rooted-cleaned before joining under the configured secret dir
	if err != nil || len(b) == 0 {
		return nil, errors.New("secret unavailable")
	}
	return bytes.TrimSpace(b), nil
}

func main() {
	cfg, err := loadBootConfig(getenvFromOS)
	if err != nil {
		log.Fatal(err)
	}
	if cfg.ToolsEnabled {
		// one PING per shared Valkey client; a failure only logs valkey.boot_ping_failed.
		pingValkeysAtBoot(context.Background(), cfg.Gates, slog.Default())
	}
	var exporter telemetry.Config
	if endpoint := os.Getenv("TOOLGW_OTEL_ENDPOINT"); endpoint != "" {
		spanExporter, err := telemetry.NewOTLPExporter(context.Background(), endpoint, os.Getenv("TOOLGW_OTEL_ALLOWED_HOST"))
		if err != nil {
			log.Fatal(err)
		}
		exporter.Exporter = spanExporter
	}
	tele, err := telemetry.New(exporter)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = tele.Shutdown(context.Background()) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := assemble(ctx, cfg, tele, prometheus.NewRegistry(), bootOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer p.Close()
	server, health := servers(p)
	if health != nil {
		go func() { log.Fatal(health.ListenAndServe()) }()
	}
	if p.TLS != nil {
		// Certificates come from the SPIRE Workload API through TLSConfig.GetCertificate.
		log.Fatal(server.ListenAndServeTLS("", ""))
	}
	log.Fatal(server.ListenAndServe())
}

// servers returns the main server (mTLS when p.TLS is set) and, only when a health address
// is configured, the plain-HTTP health server carrying p.Health.
func servers(p *process) (*http.Server, *http.Server) {
	srv := &http.Server{Addr: p.Addr, Handler: p.Handler, TLSConfig: p.TLS, ReadHeaderTimeout: 5 * time.Second}
	if p.HealthAddr == "" {
		return srv, nil
	}
	return srv, &http.Server{Addr: p.HealthAddr, Handler: p.Health, ReadHeaderTimeout: 5 * time.Second}
}

// getenvFromOS is the process environment (tests set it with t.Setenv).
func getenvFromOS(name string) string { return os.Getenv(name) }

// bootConfig is the validated process configuration.
type bootConfig struct {
	ToolsEnabled bool
	Addr         string
	HealthAddr   string
	Identity     identityConfig
	Gates        gateConfig
	// RunRelay is TOOLGW_RUN_RELAY and its settings (run_relay.go); URL "" is off.
	RunRelay runRelayConfig
	// RunToken is TOOLGW_RUN_TOKEN_KEYRING_FILE and TOOLGW_REQUIRE_RUN_TOKEN (run_token.go).
	RunToken runTokenConfig
}

// credentialVariables are the credentials that have a NAME_FILE form (toolgw.CredentialFromEnv).
var credentialVariables = []string{"TOOLGW_DATABASE_URL", "TOOLGW_VALKEY_PASSWORD", "TOOLGW_KILL_VALKEY_PASSWORD", envHITLValkeyPassword, envRunTaintValkeyPassword}

// credential resolves NAME or NAME_FILE; an ambiguous or unusable setting is a boot error.
func credential(getenv func(string) string, name string) (string, error) {
	value, err := toolgw.CredentialFromEnv(getenv, name)
	if err != nil {
		return "", fmt.Errorf("tool-gw: %w", err)
	}
	return value, nil
}

// loadBootConfig validates the environment; any invalid identity setting is a boot error,
// and so are an unusable NAME_FILE credential and a local-only setting outside local.
func loadBootConfig(getenv func(string) string) (bootConfig, error) {
	identity, err := loadIdentityConfig(getenv)
	if err != nil {
		return bootConfig{}, err
	}
	// The local-only plain-HTTP flag: refused here, before anything is assembled, in every
	// environment but local (the webhook package refuses to register on it as well).
	if _, err = webhook.PlainHTTPFromEnv(getenv); err != nil {
		return bootConfig{}, fmt.Errorf("tool-gw: %w", err)
	}
	// Every NAME_FILE credential is checked up front, whichever packs are on; build and the
	// kill poller read the same variables through the same function.
	resolved := map[string]string{}
	for _, name := range credentialVariables {
		if resolved[name], err = credential(getenv, name); err != nil {
			return bootConfig{}, err
		}
	}
	cfg := bootConfig{ToolsEnabled: getenv("AGP_TOOLS_ENABLED") == "true", Addr: getenv("TOOLGW_ADDR"), Identity: identity, Gates: loadGateConfig(getenv)}
	cfg.Gates.HITLValkeyPassword = resolved[envHITLValkeyPassword]
	cfg.Gates.ValkeyPassword = resolved["TOOLGW_VALKEY_PASSWORD"]
	cfg.Gates.RunTaintValkeyPassword = resolved[envRunTaintValkeyPassword]
	// the shared Valkey client's ACL user, TLS and pool, for every Valkey endpoint.
	if cfg.Gates.Valkey, err = loadValkeyOptions(getenv); err != nil {
		return bootConfig{}, err
	}
	// The policy signing keys and the cache time are checked here, whichever packs are on;
	// build reads the same variables through the same function.
	if _, err = loadPolicyVersionConfig(getenv); err != nil {
		return bootConfig{}, err
	}
	// the verdict key, checked here; build reads it through the same function.
	if _, err = loadVerdictSigner(getenv, identity); err != nil {
		return bootConfig{}, err
	}
	// S3: the injection classifier's variables are checked here; build probes the route.
	if _, err = loadInjectionModelConfig(getenv); err != nil {
		return bootConfig{}, err
	}
	// the guardrail fail mode per tenant and kind (guardrail.go); build reads it through the same function.
	if _, err = loadGuardrailStages(getenv); err != nil {
		return bootConfig{}, err
	}
	// the run-token keyring and require switch (run_token.go).
	if cfg.RunToken, err = loadRunTokenConfig(getenv, identity); err != nil {
		return bootConfig{}, err
	}
	// the hosted run relay's variables (run_relay.go).
	if cfg.RunRelay, err = loadRunRelayConfig(getenv); err != nil {
		return bootConfig{}, err
	}
	// the explain_to_agent setting (explain.go); build reads it through the same function.
	if _, err = loadExplainToAgent(getenv); err != nil {
		return bootConfig{}, err
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	if cfg.HealthAddr, err = healthAddr(getenv("TOOLGW_HEALTH_ADDR"), cfg.Addr); err != nil {
		return bootConfig{}, err
	}
	return cfg, nil
}

// healthAddr validates the optional TOOLGW_HEALTH_ADDR: empty keeps it off; otherwise a
// host:port with a numeric port in 0..65535 that is not TOOLGW_ADDR itself.
func healthAddr(v, addr string) (string, error) {
	if v == "" {
		return "", nil
	}
	_, port, err := net.SplitHostPort(v)
	if err == nil {
		var n int
		if n, err = strconv.Atoi(port); err == nil && (n < 0 || n > 65535) {
			err = errors.New("port out of range")
		}
	}
	if err != nil || v == addr {
		return "", errors.New("tool-gw: TOOLGW_HEALTH_ADDR must be host:port, distinct from TOOLGW_ADDR")
	}
	return v, nil
}

// bootOptions are the test seams of assemble; main() passes the zero value.
type bootOptions struct {
	Identity identityOptions
	Gates    gateOptions
	RunRelay runRelayOptions
}

// process is the assembled tool-gw: the served handler and, in hosted topologies with
// identity on, the mTLS listener configuration. Health is the plain health mux (healthz,
// readyz, metrics only), served on HealthAddr when one is configured.
type process struct {
	Handler    http.Handler
	TLS        *tls.Config
	Addr       string
	Health     http.Handler
	HealthAddr string
	identity   *workloadIdentity
	db         *sql.DB
}

// Close releases the Workload API sources and the database handle.
func (p *process) Close() {
	if p == nil {
		return
	}
	p.identity.Close()
	if p.db != nil {
		_ = p.db.Close()
	}
}

// assemble composes the process exactly as main() serves it: identity (when on), the
// gateway, the gates, the routes and the handler chain. Any configuration error is
// returned (boot fails); nothing is served half-wired.
func assemble(ctx context.Context, cfg bootConfig, tele *telemetry.Telemetry, metrics *prometheus.Registry, opts bootOptions) (_ *process, err error) {
	state := kernel.PackOff
	if cfg.ToolsEnabled {
		state = kernel.PackEnabled
	}
	resolved, err := kernel.Registry{Packs: []kernel.Pack{toolgw.Pack{}}, Entitlements: kernel.Entitlements{toolgw.PackID: state}}.Resolve()
	if err != nil {
		return nil, err
	}
	p := &process{Addr: cfg.Addr, HealthAddr: cfg.HealthAddr}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	mux, health := http.NewServeMux(), http.NewServeMux()
	healthz := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	metricsHandler := promhttp.HandlerFor(metrics, promhttp.HandlerOpts{})
	for _, m := range []*http.ServeMux{mux, health} {
		m.Handle("GET /healthz", healthz)
		m.Handle("GET /metrics", metricsHandler)
	}

	var (
		auth policy.Authenticator = toolgw.RejectAll{}
		deps []telemetry.Dependency
	)
	if cfg.Identity.TrustedIssuers && !cfg.ToolsEnabled {
		return nil, errors.New("tool-gw: TOOLGW_TRUSTED_ISSUERS=true requires AGP_TOOLS_ENABLED=true")
	}
	if cfg.Identity.Enabled {
		if p.identity, err = newWorkloadIdentity(ctx, cfg.Identity, opts.Identity); err != nil {
			return nil, err
		}
		// the replay guard and DPoP on the gateway's shared Valkey (TOOLGW_REPLAY_GUARD).
		if err = p.identity.enableReplayGuard(cfg.Gates, metrics); err != nil {
			return nil, err
		}
		auth, p.TLS = p.identity.Auth, p.identity.TLS
		identity := p.identity
		deps = append(deps, telemetry.Dependency{Name: "spiffe_bundle", Required: true, Check: identity.Ready})
		if err = metrics.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "toolgw_dependency_ready",
			Help: "Required dependency readiness (1 ready, 0 unavailable).", ConstLabels: prometheus.Labels{"dependency": "spiffe_bundle"}},
			func() float64 {
				if identity.Ready(context.Background()) != nil {
					return 0
				}
				return 1
			})); err != nil {
			return nil, err
		}
	}
	if cfg.ToolsEnabled {
		var gw *toolgw.Gateway
		if gw, p.db, err = build(metrics, auth); err != nil {
			return nil, err
		}
		provider, err := secretProviderFromEnv(getenvFromOS) // the HITL token key's backend
		if err != nil {
			return nil, err
		}
		states, err := installGates(ctx, cfg.Gates, p.db, provider, opts.Gates)
		if err != nil {
			return nil, err
		}
		// the run-token stage, with the keyring's verifier when one is configured (run_token.go).
		if err = installRunToken(cfg.RunToken, states, toolgw.InstallRunToken); err != nil {
			return nil, err
		}
		if err = registerBootGates(metrics, states); err != nil {
			return nil, err
		}
		if _, err = toolgw.Register(mux, resolved, gw); err != nil {
			return nil, err
		}
		if p.identity != nil {
			// the tenants' trusted issuers, on the gateway's database (TOOLGW_TRUSTED_ISSUERS).
			if err = p.identity.enableTrustedIssuers(ctx, p.db, metrics, opts.Identity); err != nil {
				return nil, err
			}
			// B6: the identity route behind the same chain (agp.tools and agp.identity on).
			mux.Handle(toolgw.IdentityRoutePattern, toolgw.NewIdentityHandler(p.identity.Auth, func(context.Context) bool { return true }))
			// the MCP endpoint, a translator in front of the same gateway, its authenticator and its database.
			var endpoint *mcp.Handler
			if endpoint, err = mcp.New(mcp.Options{Gateway: gw, Authenticator: auth, Tools: toolgw.PostgresMCPTools{DB: p.db},
				Environment: cfg.Identity.Environment, PackEnabled: func(context.Context) bool { return true }, Registerer: metrics}); err != nil {
				return nil, err
			}
			mux.Handle(mcp.RoutePattern, endpoint)
		}
		// the hosted run relay, only with TOOLGW_RUN_RELAY (run_relay.go).
		if err = mountRunRelay(mux, cfg.RunRelay, cfg.Gates, p.identity, metrics, opts.RunRelay); err != nil {
			return nil, err
		}
		db := p.db
		deps = append(deps, telemetry.Dependency{Name: "postgres", Required: true, Check: func(ctx context.Context) error { return db.PingContext(ctx) }})
	}
	readyz := tele.Readiness(deps)
	mux.Handle("GET /readyz", readyz)
	// the health mux carries only healthz, readyz (this same handler) and metrics.
	health.Handle("GET /readyz", readyz)
	p.Health = health
	log.Printf("tool-gw enabled_packs=%v dag_digest=%s identity=%t mtls=%t", resolved.Enabled, resolved.Digest, cfg.Identity.Enabled, p.TLS != nil)
	if p.identity != nil {
		p.Handler = handlerChain(tele.Wrap, p.identity.Auth, mux)
		// with the client certificate optional, a TLS client without one reaches only invoke
		// and identity; /metrics, /readyz and /healthz stay behind the certificate (TOOLGW_HEALTH_ADDR).
		if cfg.Identity.TrustedIssuers && p.TLS != nil {
			p.Handler = certOnlyOutside(p.Handler, toolgw.RoutePattern, toolgw.IdentityRoutePattern, toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern,
				mcp.RoutePattern)
		}
	} else {
		p.Handler = tele.Wrap(mux)
	}
	return p, nil
}

// The tool-gw Postgres pool. database/sql opens connections without bound by default, so a burst
// of calls could take every connection of the server. One call holds a connection for one statement or
// transaction at a time (capability read, decision and audit rows, the observe gate), so a replica needs
// about one connection per call in flight. 16 per replica: the chart runs 2 replicas by default (32 in
// all, the 32 of one control-api pod, cmd/control-api/main.go) and allows at most 10 (160 in all, which the
// operator's Postgres max_connections must cover beside control-api). Idle is half of open, up from the
// database/sql default of 2, so a steady load does not re-dial; idle connections close after 5 minutes (the
// control-api value). Fixed constants: the chart passes tool-gw only the environment variables it names
// (deploy/helm/platform/templates/tool-gw.yaml), so a new variable would need a chart change.
const (
	dbMaxOpenConns    = 16
	dbMaxIdleConns    = 8
	dbConnMaxIdleTime = 5 * time.Minute
)

// poolSettings is the part of *sql.DB that configurePool sets; a test gives it a fake.
type poolSettings interface {
	SetMaxOpenConns(int)
	SetMaxIdleConns(int)
	SetConnMaxIdleTime(time.Duration)
}

// configurePool bounds the Postgres pool (see the constants above).
func configurePool(db poolSettings) {
	db.SetMaxOpenConns(dbMaxOpenConns)
	db.SetMaxIdleConns(dbMaxIdleConns)
	db.SetConnMaxIdleTime(dbConnMaxIdleTime)
}

// capabilityLookup is the gateway's registry read: the tool registry tables under tenant RLS,
// answered from memory for at most toolgw.CapabilityCacheTTL.
func capabilityLookup(db *sql.DB) toolgw.CapabilityLookup {
	cached, err := toolgw.NewCachedCapabilities(toolgw.PostgresCapabilities{DB: db}, nil)
	if err != nil {
		return toolgw.PostgresCapabilities{DB: db}
	}
	return cached
}

// build wires the gateway from its P0 dependencies, with auth as its authenticator
// (toolgw.RejectAll with identity off, the SVID authenticator with it on), and installs the
// shared limiter when Valkey and a quota are configured.
func build(metrics prometheus.Registerer, auth policy.Authenticator) (*toolgw.Gateway, *sql.DB, error) {
	dsn, err := credential(getenvFromOS, "TOOLGW_DATABASE_URL")
	if err != nil {
		return nil, nil, err
	}
	if dsn == "" {
		return nil, nil, errors.New("tool-gw: TOOLGW_DATABASE_URL is required when agp.tools is enabled")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, nil, err
	}
	configurePool(db)
	// wire the observation fail-closed gate to this process's own DB handle, not its
	// env-driven init() (which -- because it is still linked in and runs before main() --
	// already tried once against its own separate connection; this call is the one that
	// takes effect, since main() always runs after every package init()). db is never nil
	// here, so this always installs the real Postgres-backed gate.
	if err = observe.Install(db); err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("tool-gw: observe gate not installed: %w", err)
	}
	path := os.Getenv("TOOLGW_POLICY_FILE")
	if path == "" {
		path = "/etc/agent-guard/policy/authz.rego"
	}
	source, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_POLICY_FILE env var or a fixed default, not request input
	if err != nil {
		return nil, nil, err
	}
	identity := os.Getenv("AGP_IDENTITY_ENABLED") == "true"
	version := os.Getenv("TOOLGW_POLICY_VERSION")
	if version == "" {
		version = "platform-authz-v1"
	}
	secretProvider, err := secretProviderFromEnv(getenvFromOS) // TOOLGW_SECRET_BACKEND
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// the first gate enforces each tenant's signed policy version, read from this
	// process's own database. It is always composed: without a trusted key a tenant that has a
	// version is refused, never handed to the platform default.
	versions, err := loadPolicyVersionConfig(getenvFromOS)
	if err != nil {
		return nil, nil, err
	}
	tenantPolicy, err := toolgw.NewTenantPolicy(toolgw.TenantPolicyOptions{Verifier: versions.Verifier,
		Source: toolgw.PostgresPolicyVersions{DB: db}, CacheTTL: versions.TTL, Registerer: metrics})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errPolicyVersions, err)
	}
	if versions.Verifier == nil {
		log.Printf("tool-gw: %s is not set: no policy signing key is trusted. A tenant that has a published policy version is refused (policy_version_invalid); a tenant without one is decided by the platform default policy", envPolicyPublicKeyFile)
	} else {
		log.Printf("tool-gw: tenant policy versions are verified with %d trusted key(s), cached for at most %s", versions.Keys, versions.TTL)
	}
	// the verdict key. loadBootConfig has already refused a missing key where one is
	// required (it knows the identity configuration); here only the key itself is read.
	verdicts, err := loadVerdictSigner(getenvFromOS, identityConfig{})
	if err != nil {
		return nil, nil, err
	}
	if verdicts == nil {
		log.Printf("tool-gw: no verdict key (%s unset): decision rows are written unsigned (local only)", envVerdictKeyFile)
	} else {
		log.Printf("tool-gw: decision rows are signed with verdict key %s", verdicts.KeyID())
	}
	// S3: the injection classifier, control-api's classify route; unreachable at start is a
	// start error (injection_model.go).
	injectionModel, classifyTimeout, err := loadInjectionModel(getenvFromOS)
	if err != nil {
		return nil, nil, err
	}
	// the guardrail fail mode per tenant and kind; the boot line names counts, never a tenant id.
	stages, err := loadGuardrailStages(getenvFromOS)
	if err != nil {
		return nil, nil, err
	}
	if injectionModel != nil {
		log.Printf("tool-gw: guardrail fail mode %s, overrides %d closed, %d open", stages.Default, stages.Counts[guardrail.FailClosed], stages.Counts[guardrail.FailOpen])
	}
	// the explain_to_agent levels; the boot line names counts, never a tenant id.
	explain, err := loadExplainToAgent(getenvFromOS)
	if err != nil {
		return nil, nil, err
	}
	log.Printf("tool-gw: explain_to_agent default %s, overrides %d none, %d safe, %d full", explain.Default, explain.Counts[toolgw.ExplainNone], explain.Counts[toolgw.ExplainSafe], explain.Counts[toolgw.ExplainFull])
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: auth,
		Capabilities:  capabilityLookup(db),
		Policy:        policy.New(version, map[string]string{"authz.rego": string(source)}),
		Recorder:      toolgw.PostgresRecorder{DB: db, Verdicts: verdicts},
		PackEnabled:   func(context.Context) bool { return true },
		Registerer:    metrics,
		Secrets:       secretProvider,
		TenantPolicy:  tenantPolicy,
		// the first gate's input.history, from this process's own decision log.
		History:       toolgw.PostgresHistory{DB: db},
		HistoryLimit:  versions.HistoryLimit,
		HistoryWindow: versions.HistoryWindow,
		// agp.identity switch; the gateway skips every P4 check when off.
		IdentityPackEnabled: func(context.Context) bool { return identity },
		// S3: nil (heuristic only) unless TOOLGW_INJECTION_MODEL is set;: its fail mode per
		// tenant and kind.
		Guardrail:        injectionModel,
		InjectionTimeout: classifyTimeout,
		GuardrailStages:  stages.Stage,
		// each tenant's explain_to_agent level.
		ExplainToAgent: explain.Level,
	})
	if err != nil {
		return nil, nil, err
	}
	// wire the webhook executor with this process's own metrics Registerer, so its
	// toolgw_webhook_* series land on the same /metrics endpoint as the rest of the
	// gateway (a bare blank import, or init()'s own nil-Registerer call, would register the
	// executor but leave its metrics unregistered). Missing or invalid TOOLGW_WEBHOOK_*
	// registers nothing; the gateway keeps its in-process stub, which refuses every live
	// call (dry runs unaffected).
	if err = webhook.InstallFromEnv(metrics); err != nil {
		log.Printf("tool-gw: webhook executor not installed: %v", err)
	}
	// the C4 bundle loader metrics (toolgw_bundle_*, toolgw_kill_fetch_total) are package
	// globals; register them on this process's registry so they reach /metrics.
	if err = toolgw.RegisterBundleLoaderMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// toolgw_run_taint_total on this process's registry.
	if err = toolgw.RegisterRunTaintMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// toolgw_run_token_total on this process's registry.
	if err = toolgw.RegisterRunTokenMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// the shared Valkey client's connection and command counters.
	if err = valkey.RegisterMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// secrets_vault_requests_total, for the Vault secret backend and the dynamic_secret leases.
	if err = vault.RegisterMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// the kill poller's collectors (polls, decisions, inline polls, refreshers); the poller is
	// built in init(), before this registry exists.
	if err = toolgw.RegisterKillPollerMetrics(metrics); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	// the tool.retry producer, and the delegation checker when agp.identity
	// is on (otherwise the deny-closed default would refuse every call with the pack on).
	if err = toolgw.RegisterRetryEmitter(toolgw.PostgresRetryEmitter{DB: db}); err != nil {
		return nil, nil, err
	}
	if identity {
		if err = toolgw.InstallDelegationChecker(db); err != nil {
			return nil, nil, err
		}
	}
	if addr := os.Getenv("TOOLGW_VALKEY_ADDR"); addr != "" {
		quota, err := strconv.Atoi(os.Getenv("TOOLGW_GATEWAY_PER_MINUTE"))
		if err != nil || quota <= 0 {
			return nil, nil, errors.New("tool-gw: TOOLGW_GATEWAY_PER_MINUTE must be a positive integer with TOOLGW_VALKEY_ADDR")
		}
		password, err := credential(getenvFromOS, "TOOLGW_VALKEY_PASSWORD")
		if err != nil {
			return nil, nil, err
		}
		opts, err := loadValkeyOptions(getenvFromOS)
		if err != nil {
			return nil, nil, err
		}
		client, err := sharedValkey(opts, addr, password)
		if err != nil {
			return nil, nil, err
		}
		counter, err := ratelimit.NewValkeyCounterWithClient(client)
		if err != nil {
			return nil, nil, err
		}
		limiter := ratelimit.NewLimiter(counter, ratelimit.FixedEditionLimits(nil, ratelimit.EditionLimits{Gateway: quota}), ratelimit.Fairness{})
		if err = toolgw.InstallSharedLimiter(limiter, ratelimit.AuditDenyRecorder{DB: db}); err != nil {
			return nil, nil, err
		}
	}
	return gw, db, nil
}
