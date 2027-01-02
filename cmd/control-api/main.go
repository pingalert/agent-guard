// Command control-api is the deployable control-plane API: the modular
// monolith composition of every built module behind verified identity and per-tenant packs,
// plus the Envoy ext_proc listener, the data-plane mTLS listener and the status-page metrics.
//
// Environment (all optional unless noted; every listed file is boot-validated):
//
//	CONTROL_API_ADDR                      human listener (default 127.0.0.1:8080)
//	CONTROL_API_ENVIRONMENT               canonical environment (default local; the plaintext JWT-SVID
//	                                      bearer path needs it explicitly set to local or ci)
//	CONTROL_API_MODE / CONTROL_API_MOCK_AUTH   local mock identity (local only)
//	CONTROL_API_DATABASE_URL_FILE         tenancy_app DSN (projected secret file)
//	PLATFORM_ENTITLEMENTS_FILE            trusted install entitlements (pack -> state JSON)
//	CONTROL_API_VALKEY_ADDR / _PASSWORD_FILE   P0 session store
//	CONTROL_API_VALKEY_USERNAME / _TLS / _TLS_CA_FILE / _TLS_SERVER_NAME / _POOL_SIZE   the shared Valkey client
//	                                      (docs/operator/valkey-tls.md): ACL user, TLS enabled|disabled,
//	                                      absolute CA bundle, verified name, pool size 1..256 (default 16); each
//	                                      needs CONTROL_API_VALKEY_ADDR
//	CONTROL_API_ROLE_MAP_FILE             seed of the tenant role mappings (P0-4): at boot each tenant without a
//	                                      mapping gets this IdP group -> RBAC role map (+ precedence); never read again
//	CONTROL_API_BOOTSTRAP_ADMIN_GROUP     IdP group whose members are always admin (P0-8); no mapping may name it
//	CONTROL_API_INSTALL_TENANT_ID         the install's one tenant (lowercase UUIDv7): created at boot when the
//	                                      database holds no tenant; every sign-in from the OIDC issuer belongs to
//	                                      it and a token's tenant_id claim must name it. Unset: the claim decides
//	CONTROL_API_INSTALL_ORGANIZATION_NAME its organization's name when the boot creates it (default "Default organization")
//	CONTROL_API_SERVICE_ALLOWLIST_FILE    control-api-service-allowlist.v2: trust domain, route groups,
//	                                      exact SPIFFE ID -> {role, groups} (a v1 flat map is refused)
//	CONTROL_API_SERVICE_ADDR              in-cluster X.509-SVID mutual-TLS service listener (chart 0.0.0.0:8444);
//	                                      requires the socket and a v2 allowlist
//	CONTROL_API_SPIFFE_SOCKET / CONTROL_API_SPIFFE_JWT_ISSUER   SPIRE Workload API, JWT issuer (local/ci bearer)
//	CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE   local demo only (agent_identity.go): PKIX P-256
//	                                      public key of the local issuer; an agent's JWT-SVID (audience
//	                                      control-api, ES256, at most 900 s) then authenticates it for its own
//	                                      approvals only (POST /v1/approvals, GET /v1/approvals/{id} and
//	                                      .../result; 403 everywhere else). Boot error unless
//	                                      CONTROL_API_ENVIRONMENT is set to exactly local, without
//	                                      CONTROL_API_SPIFFE_TRUST_DOMAIN and CONTROL_API_SPIFFE_JWT_ISSUER, or
//	                                      with the service allowlist, CONTROL_API_SPIFFE_SOCKET or
//	                                      CONTROL_API_SERVICE_ADDR
//	CONTROL_API_SPIFFE_TRUST_DOMAIN       trust domain of those agent tokens (only with the key file above)
//	TEMPORAL_FRONTEND_ADDRESS / TEMPORAL_TASK_QUEUE   Temporal (namespace platform-<env>)
//	OBJECT_STORE_ENDPOINT / _BUCKET / _ACCESS_KEY_FILE / _SECRET_KEY_FILE   tenant ObjectStore
//	CONTROL_API_POLICY_DIR                policies/ tree (governance/risk_map, governance/maker_checker)
//	CONTROL_API_EXTPROC_ENABLED / _ADDR   ext_proc gRPC listener (:9002)
//	CONTROL_API_DATAPLANE_*               data-plane mTLS listener, CA, cert, key, trust domain, revocations
//	CONTROL_API_STATUS_PAGE=enabled       public GET /status
//	CONTROL_API_STATUS_PROMETHEUS_URL     Prometheus base URL: fleet-wide status tiles (status_fleet.go); unset: per-server only
//	CONTROL_API_MAX_INFLIGHT              saturation denominator
//	CONTROL_API_RUN_TAINT=enabled         run taint in Valkey for every created and runtime-driven run;
//	                                      requires the database, Valkey address and password
//	CONTROL_API_RUN_LEASE                 run-taint lease, (0, 24h] (default 1h)
//	CONTROL_API_PACKS_DEFAULT=enabled     missing tenant entitlement rows read as the install state
//	                                      (refused in staging and prod-saas, completion.go)
//	CONTROL_API_RUNTIME=noop|script       started agent runs driven by the runtime registry (noop: local/ci)
//	CONTROL_API_RUNTIME_SCRIPT_FILE       script adapter script (must end run.succeeded or run.failed)
//	CONTROL_API_MODEL_GATEWAY_FILE        control-api-model-gateway.v1: OpenAI-compatible upstreams and key files
//	CONTROL_API_MODEL_GATEWAY_MOCK=enabled   in-process mock-echo model (CONTROL_API_ENVIRONMENT=local only)
//	CONTROL_API_POLICY_ADVISOR=enabled    in-process periodic run of the Policy Advisor (agp.policy,
//	                                      policy_advisor.go: _INTERVAL, _WINDOW_DAYS, _MIN_APPROVALS, _MIN_DENIALS);
//	                                      every environment, default off
//	CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS   single-label plain-HTTP object-store hosts (local only)
//	CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE   PEM P-256 public key verifying listing approvals
//	CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID     its key id (default sha256- + 32 hex of the SPKI DER)
//	CONTROL_API_KILL_SIGNING_KEY_FILE / _KEY_ID / _FALLBACK_DIR / _TTL_SECONDS   kill snapshot publisher
//	                                      (kill_publisher.go): P-256 private key PEM, key id,
//	                                      absolute fallback directory, TTL 1..30 s (default 30); any set requires
//	                                      all three files/ids plus the database and the Valkey address and password;
//	                                      composed only with agp.tools or agp.hybrid enabled at install
//	PLATFORM_LICENCE_FILE                 the signed licence (ent-harness.licence.v1, docs/product/editions.md),
//	                                      read once at start; unset: the open-source edition. A missing, unreadable,
//	                                      oversized, malformed or wrongly signed licence runs as the open-source
//	                                      edition with one Warn line (never a boot failure). Without its feature a
//	                                      gated route answers 403 enterprise_licence_required, and the SIEM export
//	                                      worker, the fleet status sampler and the data-plane listener are not started
//	PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE  development trust root: a PKIX PEM P-256 public key, honoured only in a
//	                                      development build (Go tag devlicence: the local stack) when
//	                                      CONTROL_API_ENVIRONMENT is explicitly local or ci; a release build ignores
//	                                      the key and logs edition.dev_key_refused. Its licence must have
//	                                      edition development and shows trust development (production trust is the
//	                                      keyring compiled into internal/shared/edition)
//
// The data plane (dataeval) is not in this build: its settings
// (dataPlaneSettings, config.go) refuse start, and an entitlements file naming a pack this
// composition does not gate on refuses start.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/types"

	_ "github.com/lib/pq"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"go.temporal.io/sdk/client"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if code, ok := runOneShot(ctx, os.Args[1:], os.Getenv, os.Stdout); ok {
		stop()
		os.Exit(code)
	}
	if processMode(os.Args[1:]) == modeHybridWorker {
		if err := runHybridWorker(ctx, os.Getenv); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(ctx, os.Getenv); err != nil {
		log.Fatal(err)
	}
}

// defaultEdition is the edition without PLATFORM_LICENCE_FILE: the open-source edition. The package's
// TestMain replaces it with a signed test licence; TestDefaultEditionIsOSS pins this declaration.
var defaultEdition = edition.OSS()

// licenceOptions reads PLATFORM_LICENCE_FILE and PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE. The development key counts only
// in a devlicence build whose raw CONTROL_API_ENVIRONMENT is explicitly local or ci (edition.DevKeyAllowed).
func licenceOptions(getenv func(string) string) edition.LoadOptions {
	return edition.LoadOptions{LicenceFile: getenv("PLATFORM_LICENCE_FILE"), DevKeyFile: getenv("PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE"),
		AllowDevKey: edition.DevKeyAllowed(getenv("CONTROL_API_ENVIRONMENT"))}
}

// enterpriseBoot is the boot plan: cfg with each enterprise background part cleared unless its feature is
// enabled, and one warning per part cleared. newBoot applies it before it builds deps, so every later site (the
// status source, the data-plane revocations and listener, the SIEM export worker) reads the planned cfg.
func enterpriseBoot(cfg config, st *edition.State) (planned config, warnings []string) {
	if cfg.statusFleetURL != "" && !st.Enabled(edition.OpsFleetStatus) {
		cfg.statusFleetURL = ""
		warnings = append(warnings, "CONTROL_API_STATUS_PROMETHEUS_URL ("+string(edition.OpsFleetStatus)+")")
	}
	if cfg.siemExport.enabled && !st.Enabled(edition.SIEMSinks) {
		cfg.siemExport.enabled = false
		warnings = append(warnings, "CONTROL_API_SIEM_EXPORT ("+string(edition.SIEMSinks)+")")
	}
	if cfg.dataplane.addr != "" && !st.Enabled(edition.HybridDataPlanes) {
		cfg.dataplane.addr = ""
		warnings = append(warnings, "CONTROL_API_DATAPLANE_ADDR ("+string(edition.HybridDataPlanes)+")")
	}
	return cfg, warnings
}

// logEdition writes the start line (spec Observability): Warn for an invalid, expired or grace licence and for
// development trust, with the reason word.
func logEdition(logger *slog.Logger, st *edition.State) {
	attrs := []any{"status", string(st.Status()), "trust", string(st.Trust())}
	editionName, licenceID, expiresAt := string(edition.StatusOSS), "", ""
	if l, ok := st.Licence(); ok {
		editionName, licenceID, expiresAt = l.Edition, l.LicenceID, l.ExpiresAt.Format(time.RFC3339)
	}
	enabled := make([]string, 0, len(edition.Features))
	for _, f := range st.EnabledFeatures() {
		enabled = append(enabled, string(f))
	}
	attrs = append(attrs, "edition", editionName, "licence_id", licenceID, "expires_at", expiresAt, "enabled", strings.Join(enabled, ","))
	switch st.Status() {
	case edition.StatusInvalid, edition.StatusExpired, edition.StatusGrace:
		logger.Warn("edition", append(attrs, "reason", st.Reason())...)
	default:
		if st.Trust() == edition.TrustDevelopment {
			logger.Warn("edition", attrs...)
		} else {
			logger.Info("edition", attrs...)
		}
	}
	if st.Trust() == edition.TrustDevelopment {
		logger.Warn("edition.development_trust", "licence_id", licenceID)
	}
}

// boot is everything run needs before it listens; boot errors stop the process.
type boot struct {
	deps    *deps
	comp    *composition
	cleanup []func()
}

func (b *boot) close() {
	for i := len(b.cleanup) - 1; i >= 0; i-- {
		b.cleanup[i]()
	}
}

// Listener timeouts (gosec G114, hardening batch 2 / A11): the control API serves short JSON
// request/response routes only (no streaming), so every phase of a connection is bounded. Every
// composed route finishes well inside the write timeout.
const (
	serverReadHeaderTimeout = 5 * time.Second
	serverReadTimeout       = 30 * time.Second
	serverWriteTimeout      = 30 * time.Second
	serverIdleTimeout       = 120 * time.Second
)

// controlAPIContentSecurityPolicy: control-api serves JSON only, so nothing may load, run
// or frame from its responses.
const controlAPIContentSecurityPolicy = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// newServer is the control-api human listener.
func newServer(address string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

// installPack is a kernel pack the composition gates on (no dependencies: per-tenant
// enablement is the entitlement store's, not the kernel DAG's).
type installPack kernel.PackID

func (p installPack) ID() kernel.PackID           { return kernel.PackID(p) }
func (installPack) Dependencies() []kernel.PackID { return nil }
func (installPack) Register(*kernel.Registration) {}

// composedPackIDs are every pack the inventory and listeners gate on.
func composedPackIDs() []kernel.PackID {
	seen := map[kernel.PackID]bool{packExecTemporal: true, modelgw.PackID: true}
	for _, e := range mountInventory {
		for _, id := range e.Packs {
			seen[id] = true
		}
	}
	for _, e := range dataplaneInventory {
		for _, id := range e.Packs {
			seen[id] = true
		}
	}
	seen[packAgpHybrid] = true
	out := make([]kernel.PackID, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// resolveInstall builds the install resolution from trusted entitlements. An entry for a pack
// the composition does not gate on refuses start, naming the pack: the data plane's
// packs are not in this build, and a misnamed pack must not be dropped silently.
func resolveInstall(install kernel.Entitlements, local bool, getenv func(string) string) (kernel.Resolution, kernel.Entitlements, error) {
	registry := kernel.Registry{Entitlements: kernel.Entitlements{}}
	known := map[kernel.PackID]bool{}
	for _, id := range composedPackIDs() {
		if id == modelgw.PackID {
			registry.Packs = append(registry.Packs, modelgw.Pack{})
		} else {
			registry.Packs = append(registry.Packs, installPack(id))
		}
		known[id] = true
	}
	ids := make([]kernel.PackID, 0, len(install))
	for id := range install {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	filtered := kernel.Entitlements{}
	for _, id := range ids {
		if !known[id] {
			return kernel.Resolution{}, nil, fmt.Errorf("PLATFORM_ENTITLEMENTS_FILE: pack %q is not composed in this build (the data plane is not in this build)", id)
		}
		registry.Entitlements[id] = install[id]
		filtered[id] = install[id]
	}
	registry = withCXAudit(registry, getenv) // audit-trail pack (cx_audit_register.go)
	resolved, err := registry.Resolve()
	return resolved, filtered, err
}

// packsHandler is GET /api/v1/packs (UI navigation; local mock only, unchanged contract).
func packsHandler(resolved kernel.Resolution, local bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if !local {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "UNAUTHENTICATED", "message": "Authentication is not configured", "request_id": "", "details": []any{}})
			return
		}
		// The only navigation pack (the local datasets preview) left with the data plane.
		_ = json.NewEncoder(w).Encode(map[string]any{"packs": []map[string]any{}})
	}
}

// fileSecrets is a SecretProvider over one mounted secret file per name.
type fileSecrets map[string]string

func (f fileSecrets) Get(_ context.Context, name string) ([]byte, error) {
	path, ok := f[name]
	if !ok {
		return nil, errors.New("secret not found")
	}
	v, err := readSecretFile(path)
	if err != nil || v == "" {
		return nil, errors.New("secret unavailable")
	}
	return []byte(v), nil
}

var _ secrets.SecretProvider = fileSecrets{}

// newBoot validates configuration and builds every dependency and the composition.
func newBoot(ctx context.Context, getenv func(string) string) (*boot, error) {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return nil, err
	}
	// a release build never trusts the development key; one warning when it is configured anyway.
	if !edition.DevLicenceBuild && getenv("PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE") != "" {
		slog.Default().Warn("edition.dev_key_refused", "variable", "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE", "reason", edition.DevKeyRefused)
	}
	// the licence, read once; a fault runs as the open-source edition and never stops the boot.
	st := defaultEdition
	if lo := licenceOptions(getenv); lo.LicenceFile != "" {
		st = edition.Load(lo)
	}
	logEdition(slog.Default(), st)
	cfg, bootWarnings := enterpriseBoot(cfg, st)
	for _, w := range bootWarnings {
		slog.Default().Warn("edition.not_started", "setting", w, "reason", "not licensed")
	}
	b := &boot{}
	policies, err := loadPolicies(cfg.policyDir)
	if err != nil {
		return nil, fmt.Errorf("CONTROL_API_POLICY_DIR: %w", err)
	}
	install := kernel.Entitlements{}
	if cfg.entitlementsFile != "" {
		if install, err = exectemporal.EntitlementFile(cfg.entitlementsFile)(ctx); err != nil {
			return nil, errors.New("PLATFORM_ENTITLEMENTS_FILE invalid")
		}
	}
	resolved, install, err := resolveInstall(install, cfg.local, getenv)
	if err != nil {
		return nil, err
	}
	var exporter telemetry.Config
	if endpoint := getenv("CONTROL_API_OTEL_ENDPOINT"); endpoint != "" {
		spanExporter, err := telemetry.NewOTLPExporter(ctx, endpoint, getenv("CONTROL_API_OTEL_ALLOWED_HOST"))
		if err != nil {
			return nil, err
		}
		exporter.Exporter = spanExporter
	}
	tele, err := telemetry.New(exporter)
	if err != nil {
		return nil, err
	}
	b.cleanup = append(b.cleanup, func() { _ = tele.Shutdown(context.Background()) })

	d := &deps{cfg: cfg, install: install, resolved: resolved, tele: tele, policies: policies, inflight: &atomic.Int64{}, metrics: newCompositionMetrics(),
		edition: st}
	if policies.riskMap != nil {
		d.risk = policies.riskMap
	}
	if cfg.databaseURLFile != "" {
		dsn, err := readSecretFile(cfg.databaseURLFile)
		if err != nil {
			return nil, errors.New("CONTROL_API_DATABASE_URL_FILE unreadable")
		}
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			return nil, errors.New("database configuration invalid")
		}
		db.SetMaxOpenConns(32)
		db.SetConnMaxIdleTime(5 * time.Minute)
		d.db = db
		b.cleanup = append(b.cleanup, func() { _ = db.Close() })
		d.readiness = append(d.readiness, telemetry.Dependency{Name: "postgres", Required: true, Check: db.PingContext})
	}
	d.ents = entitlement.NewPostgres(d.db, nil, nil, install)
	// The install tenant first, so a new one is in the tenant list the role-mapping seed reads.
	if err := d.ensureInstallTenant(ctx, slog.Default()); err != nil {
		b.close()
		return nil, err
	}
	// P0-4: tenants without a role mapping get the CONTROL_API_ROLE_MAP_FILE document once; a failure stops the boot.
	if err := d.seedRoleMappings(ctx, slog.Default()); err != nil {
		b.close()
		return nil, err
	}
	if cfg.objectEndpoint != "" && cfg.objectBucket != "" && cfg.objectAccess != "" && cfg.objectSecret != "" {
		store, err := object.NewWithConfig(object.Config{Endpoint: cfg.objectEndpoint, Bucket: cfg.objectBucket, AccessKey: cfg.objectAccess,
			SecretKey: cfg.objectSecret, PlainHTTPHosts: cfg.completion.objectPlainHTTPHosts})
		if err != nil {
			return nil, errors.New("object store configuration invalid")
		}
		d.objects = store
	}
	if cfg.valkeyAddr != "" {
		client, err := cfg.valkeyClient()
		if err != nil {
			return nil, errors.New("session store configuration invalid")
		}
		store, err := identity.NewValkeyStoreWithClient(client, "session:")
		if err != nil {
			return nil, errors.New("session store configuration invalid")
		}
		d.sessions = store
	}
	if cfg.oidcIssuer != "" && cfg.oidcClientID != "" && cfg.oidcSecretFile != "" {
		adapter, err := oidc.New(oidc.Config{Issuer: cfg.oidcIssuer, ClientID: cfg.oidcClientID, SecretName: "oidc-client-secret", ExtraScopes: cfg.oidcExtraScopes}, // #nosec G101 -- SecretProvider key name, not a credential
			fileSecrets{"oidc-client-secret": cfg.oidcSecretFile})
		if err != nil {
			return nil, errors.New("OIDC configuration invalid")
		}
		d.login.OIDC = adapter
	}
	// Console P0-5: the setup-open hook of identity health. It must precede the identity readiness line, whose first
	// call builds the health status and fixes there whether the bootstrap fact is tracked.
	d.composeSetupOpen()
	// P0-7: identity health is reported, never required (a broken IdP must still serve the setup-incomplete page).
	d.readiness = append(d.readiness, d.identityReadiness())
	if cfg.services != nil && cfg.plaintextBearer {
		// Development only: the JWT-SVID bearer path of the human listener.
		bundles := &lazyBundles{}
		d.services = &serviceVerifier{bundles: bundles, issuer: cfg.spiffeIssuer, allow: cfg.services.callers}
		wctx, cancel := context.WithCancel(context.Background())
		b.cleanup = append(b.cleanup, cancel)
		go func() {
			src, err := workloadapi.NewJWTSource(wctx, workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+cfg.spiffeSocket)))
			if err != nil {
				log.Printf("spiffe: workload API unavailable; service identities are refused")
				return
			}
			bundles.set(src)
			<-wctx.Done()
			_ = src.Close()
		}()
	}
	// Local demo only: agent bearers of the local issuer. nil unless configured.
	if d.agents, err = newAgentVerifier(cfg); err != nil {
		return nil, err
	}
	if d.agents != nil {
		slog.Default().Warn("control-api.local_issuer_enabled", "environment", cfg.environment)
	}
	if cfg.serviceAddr != "" {
		// The service listener's own X.509-SVID and the trust bundle. Until the
		// Workload API answers every handshake is refused and service_svid is not ready.
		src := &svidauth.LazySource{}
		d.serviceSource = src
		d.readiness = append(d.readiness, serviceSVIDReadiness(src))
		wctx, cancel := context.WithCancel(context.Background())
		b.cleanup = append(b.cleanup, cancel)
		go func() {
			x, err := workloadapi.NewX509Source(wctx, workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+cfg.spiffeSocket)))
			if err != nil {
				log.Printf("spiffe: workload API unavailable; the service listener refuses every handshake")
				return
			}
			src.Set(x, x)
			<-wctx.Done()
			_ = x.Close()
		}()
	}
	if cfg.temporalFrontend != "" {
		ns, err := exectemporal.NamespaceFor(cfg.environment)
		if err != nil {
			return nil, err
		}
		if host, port, err := net.SplitHostPort(cfg.temporalFrontend); err != nil || host == "" || port == "" {
			return nil, errors.New("TEMPORAL_FRONTEND_ADDRESS must be host:port")
		}
		c, err := client.NewLazyClient(client.Options{HostPort: cfg.temporalFrontend, Namespace: ns})
		if err != nil {
			return nil, errors.New("temporal configuration invalid")
		}
		b.cleanup = append(b.cleanup, c.Close)
		queue := cfg.temporalTaskQueue
		if queue == "" {
			queue = "platform-workflows"
		}
		d.temporal = &temporalDeps{executor: c, signals: c, schedules: c.ScheduleClient(), taskQueue: queue}
	}
	sm := &statusMetrics{db: d.db, inflight: d.inflight, maxInflight: cfg.maxInflight, metrics: d.metrics,
		gatherer: tele.Gatherer(),
		// Reads d.readiness at call time, so dependencies appended below (dataplane_revocations) are probed too.
		readiness: func(ctx context.Context) (int, int) { return tele.ProbeReadiness(ctx, d.readiness) }}
	d.status = statusSource(sm, cfg.statusPage, cfg.statusFleetURL)
	if cfg.dataplane.addr != "" {
		revoked := newRevocationList(cfg.dataplane.revocationFile, cfg.dataplane.revocationAge, nil)
		d.readiness = append(d.readiness, telemetry.Dependency{Name: "dataplane_revocations", Required: true, Check: revoked.Ready})
		d.revocations = revoked
	}
	// the kill snapshot publisher (nil: unconfigured or packs off at install).
	if d.kill, err = newKillComposition(cfg.kill, d.db, resolved, cfg.valkeyClient, slog.Default()); err != nil {
		b.close()
		return nil, err
	}
	// the SSF/CAEP receiver (CONTROL_API_SSF_RECEIVER=enabled), over the kill composition.
	if err = newSSFComposition(b, d); err != nil {
		b.close()
		return nil, err
	}
	if err := d.composeCompletion(b); err != nil {
		b.close()
		return nil, err
	}
	comp, err := compose(d)
	if err != nil {
		b.close()
		return nil, err
	}
	if d.kill != nil {
		// Appended last, so close cancels and awaits it before the database closes.: it runs
		// under the single-writer heartbeat lease (kill_publisher.go).
		heartbeat, err := d.killHeartbeat()
		if err != nil {
			b.close()
			return nil, err
		}
		startKillHeartbeat(b, heartbeat)
		// the engage consumer, appended after the heartbeat so close stops it first.
		if err := startKillContainment(b, d); err != nil {
			b.close()
			return nil, err
		}
	}
	if cfg.policyAdvisor.advisor.Enabled {
		if err := startPolicyAdvisorRunner(b, d); err != nil {
			b.close()
			return nil, err
		}
	}
	// the SIEM export worker (only with CONTROL_API_SIEM_EXPORT=enabled and a database).
	if err := startSIEMExportWorker(b, d); err != nil {
		b.close()
		return nil, err
	}
	// one PING on the shared Valkey client; a failure only logs valkey.boot_ping_failed.
	cfg.pingValkeyAtBoot(ctx, slog.Default())
	b.deps, b.comp = d, comp
	return b, nil
}

// seedRoleMappings is P0-4: with CONTROL_API_ROLE_MAP_FILE set, every tenant without a role mapping gets the file's
// document as revision 1 (source seed, audited in the same transaction); a tenant with a row is never touched. The
// request path never reads the file. A tenant id that is not a UUIDv7 is skipped and counted; any other failure stops
// the boot (fail closed: the pod restarts, and the rerun seeds only the tenants still without a row). A seed that
// leaves no admin while no bootstrap group is set, or maps no group to change-approver, is still written and warned
// about once.
func (d *deps) seedRoleMappings(ctx context.Context, logger *slog.Logger) error {
	if d.cfg.roleMapSeed == nil {
		return nil
	}
	if d.db == nil && d.tenantIDs == nil {
		logger.Warn("role_mapping.seed_skipped", "variable", "CONTROL_API_ROLE_MAP_FILE", "reason", "no database")
		return nil
	}
	list := d.tenantIDs
	if list == nil {
		list = kill.PostgresRecords{DB: d.db}.TenantIDs
	}
	tenants, err := list(ctx)
	if err != nil {
		return errors.New("CONTROL_API_ROLE_MAP_FILE: seeding failed: tenants unavailable")
	}
	if d.cfg.roleMapSeedNoAdmin {
		logger.Warn("role_mapping.seed_no_admin", "variable", "CONTROL_API_ROLE_MAP_FILE")
	}
	if d.cfg.roleMapSeedNoChecker {
		logger.Warn("role_mapping.seed_no_checker", "variable", "CONTROL_API_ROLE_MAP_FILE")
	}
	seeded, skipped := 0, 0
	for _, tenant := range tenants {
		if !types.Valid(types.TenantID(tenant)) {
			skipped++ // it resolves only the bootstrap admin group
			continue
		}
		ok, err := d.roleMappings().SeedIfEmpty(ctx, tenant, *d.cfg.roleMapSeed)
		if err != nil {
			return fmt.Errorf("CONTROL_API_ROLE_MAP_FILE: seeding failed: %w", err)
		}
		if ok {
			seeded++
		}
	}
	if skipped > 0 {
		logger.Warn("role_mapping.seed_skipped", "variable", "CONTROL_API_ROLE_MAP_FILE", "reason", "tenant id not UUIDv7", "tenants", skipped)
	}
	logger.Info(fmt.Sprintf("CONTROL_API_ROLE_MAP_FILE seeded %d tenants; the file is no longer read", seeded))
	return nil
}

// run boots and serves every configured listener until ctx ends or one fails.
func run(ctx context.Context, getenv func(string) string) error {
	b, err := newBoot(ctx, getenv)
	if err != nil {
		return err
	}
	defer b.close()
	d := b.deps
	errs := make(chan error, 4)
	human := newServer(d.cfg.addr, b.comp.handler)
	human.MaxHeaderBytes = 64 << 10
	go func() { errs <- human.ListenAndServe() }()
	if s, ok := d.status.(interface{ run(context.Context) }); ok {
		go s.run(ctx)
	}
	if d.cfg.extprocEnabled {
		srv, _, err := newExtprocServer(d)
		if err != nil {
			return err
		}
		lis, err := net.Listen("tcp", d.cfg.extprocAddr)
		if err != nil {
			return err
		}
		defer srv.Stop()
		go func() { errs <- srv.Serve(lis) }()
	}
	if d.cfg.dataplane.addr != "" {
		guard := dataplaneGuard{td: d.cfg.dataplane.trustDomain, revoked: d.revocations, ents: d.ents, refusals: d.metrics.dpRefusals}
		handlers := map[string]http.Handler{}
		if err := mountDataplane(d, handlers); err != nil {
			return err
		}
		srv, err := newDataplaneServer(d, guard, dataplaneMux(guard, handlers))
		if err != nil {
			return err
		}
		go func() { errs <- srv.ListenAndServeTLS("", "") }()
		defer func() { _ = srv.Close() }()
	}
	if d.cfg.serviceAddr != "" {
		h, err := d.serviceHandler(b.comp, d.cfg.services, nil)
		if err != nil {
			return err
		}
		srv := newServiceServer(d.cfg.serviceAddr, h, newServiceTLSConfig(d.serviceSource, d.cfg.services.policy), d.metrics.serviceHandshakes)
		go func() { errs <- srv.ListenAndServeTLS("", "") }()
		defer func() { _ = srv.Close() }()
	}
	log.Printf("control-api listening enabled_packs=%s dag_digest=%s", strings.Join(packStrings(d.resolved.Enabled), ","), d.resolved.Digest)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return human.Shutdown(shutdown)
	case err := <-errs:
		return err
	}
}

func packStrings(ids []kernel.PackID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// newMux composes the human listener with no backing dependencies (every group 503 after
// auth, packs off). It keeps the P0/CX test seam (cx_audit_register_test.go) unchanged.
func newMux(resolved kernel.Resolution, local bool) http.Handler {
	d := &deps{cfg: config{local: local, environment: defaultEnvironment, maxInflight: defaultMaxInflight}, resolved: resolved,
		ents: entitlement.NewPostgres(nil, nil, nil, nil)}
	comp, err := compose(d)
	if err != nil {
		return securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
		}))
	}
	return comp.handler
}

// securityHeaders sets the response headers before any handler writes, so every
// response (including errors and the mux's 404) carries them. compose wraps the human listener's
// root with it and dataplaneMux wraps the data-plane listener.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", controlAPIContentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}
