package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/pingalert/agent-guard/internal/shared/wim/replay"
	"github.com/pingalert/agent-guard/internal/shared/wim/trustedissuers"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// SPIFFE workload identity wiring. With AGP_IDENTITY_ENABLED=true the
// gateway authenticates every request with an SVID through toolgw.InstallWorkloadIdentity,
// serves tele.Wrap(auth.Wrap(toolgw.WithRunToken(toolgw.WithApprovalToken(mux)))), and in hosted topologies
// listens with mTLS backed by the SPIRE Workload API. With it off nothing here is read and
// the gateway keeps toolgw.RejectAll.
//
// Environment (identity on):
//
//	TOOLGW_ENVIRONMENT             canonical topology: local, ci, staging, prod-saas,
//	                               dedicated, hybrid-control, hybrid-dp, airgap (required)
//	TOOLGW_SPIFFE_TRUST_DOMAIN     the only accepted trust domain (required)
//	TOOLGW_SPIFFE_JWT_ISSUER       required JWT-SVID iss (SPIRE jwt_issuer; required unless
//	                               the local FakeIssuer is used)
//	TOOLGW_SPIFFE_ENDPOINT_SOCKET  SPIRE Workload API, unix:///absolute/path (required
//	                               unless the local FakeIssuer is used)
//	TOOLGW_SPIFFE_FAKE_ISSUER      "true" uses wim.FakeIssuer; local only (boot error elsewhere)
//	TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE
//	                               local demo only: a PKIX "PUBLIC KEY" PEM file, ECDSA
//	                               P-256. The gateway then verifies agent JWT-SVIDs signed by
//	                               the matching private key (cmd/local-svid mints them) under
//	                               the same rules as SPIRE tokens, ES256 only. Setting it is a
//	                               boot error unless TOOLGW_ENVIRONMENT is exactly "local" (ci
//	                               included, identity on or off), with identity off, together
//	                               with TOOLGW_SPIFFE_FAKE_ISSUER=true or
//	                               TOOLGW_SPIFFE_ENDPOINT_SOCKET, without
//	                               TOOLGW_SPIFFE_JWT_ISSUER, or when the file is unreadable or
//	                               not such a key.
//	TOOLGW_TLS                     "spiffe" (required outside local/ci, refused in local/ci)
//	TOOLGW_TRUSTED_ISSUERS         "true" also accepts JWTs of the tenants' approved trusted
//	                               issuers (internal/shared/wim/federation.go), read from
//	                               the gateway's database (governance 0041) and verified against
//	                               each issuer's JWKS; requires identity on and AGP_TOOLS_ENABLED.
//	                               With mTLS a client certificate becomes optional: one that is
//	                               presented is still verified against the SPIRE bundle, and a
//	                               client without one authenticates with a bearer token and
//	                               reaches only the invoke and identity routes (/metrics, /readyz
//	                               and /healthz answer it 404: scrape and probe through
//	                               TOOLGW_HEALTH_ADDR). Read at boot only. Unset or "false" keeps
//	                               the gateway SPIRE-only.
//	TOOLGW_REPLAY_GUARD            (internal/shared/wim/presented.go): "off" (or unset)
//	                               refuses DPoP and keeps bearer JWTs reusable for their life;
//	                               "dpop" accepts DPoP-bound JWTs ("Authorization: DPoP" with one
//	                               DPoP proof, RFC 9449), each proof once; "enforce" also makes
//	                               an unbound JWT living longer than 60 s single use (it needs a
//	                               jti, accepted once). dpop and enforce require identity on and
//	                               TOOLGW_VALKEY_ADDR with TOOLGW_VALKEY_PASSWORD: the replay
//	                               keys (wim:replay:*) live in the gateway's shared Valkey, and a
//	                               Valkey that cannot answer refuses the credential (401). A
//	                               JWT whose cnf binds a key is never accepted as a bearer token,
//	                               whatever the setting. Read at boot only.
//
// The verifier admits only agent SVIDs (spiffe://<td>/tenant/<t>/agent/<a>, or the SVID of one
// version of the agent, .../agent/<a>/version/<v>, whose version the gateway then takes as
// proven:, internal/exec/toolgw/version_claim.go), audience tool-gw, the configured
// issuer, lifetime <= 900s. SPIRE being unreachable never blocks boot: the sources are
// opened in the background, readyz reports spiffe_bundle unready and every credential is
// rejected (401) until the first bundle arrives. No SPIFFE ID or credential is ever logged
// here.

const (
	envIdentityEnabled = "AGP_IDENTITY_ENABLED"
	envEnvironment     = "TOOLGW_ENVIRONMENT"
	envTrustDomain     = "TOOLGW_SPIFFE_TRUST_DOMAIN"
	envJWTIssuer       = "TOOLGW_SPIFFE_JWT_ISSUER"
	envEndpointSocket  = "TOOLGW_SPIFFE_ENDPOINT_SOCKET"
	envFakeIssuer      = "TOOLGW_SPIFFE_FAKE_ISSUER"
	envTLS             = "TOOLGW_TLS"
	envTrustedIssuers  = "TOOLGW_TRUSTED_ISSUERS"
	envReplayGuard     = "TOOLGW_REPLAY_GUARD"
	// envLocalIssuerKeyFile is the public half of the local issuer key (local only).
	envLocalIssuerKeyFile = "TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE"

	// gatewayAudience is the only accepted JWT-SVID audience.
	gatewayAudience = "tool-gw"
	// tlsModeSPIFFE is the only TOOLGW_TLS value; it selects the SPIRE-backed mTLS listener.
	tlsModeSPIFFE = "spiffe"
	// The TOOLGW_REPLAY_GUARD values beside off.
	replayGuardDPoP    = "dpop"
	replayGuardEnforce = "enforce"
)

// canonicalEnvironments is the exact topology vocabulary (no aliases, no case folding).
var canonicalEnvironments = []string{
	wim.EnvLocal, wim.EnvCI, wim.EnvStaging, wim.EnvProdSaaS, wim.EnvDedicated, wim.EnvHybridControl, wim.EnvHybridDP, wim.EnvAirgap,
}

// identityConfig is the validated identity configuration.
type identityConfig struct {
	Enabled     bool
	Environment string
	TrustDomain spiffeid.TrustDomain
	Issuer      string
	Socket      string
	FakeIssuer  bool
	// MTLS selects the SPIRE-backed mTLS listener (hosted topologies).
	MTLS bool
	// LocalIssuerKey is the public key read from TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE;
	// nil unless that variable is set, which loadIdentityConfig accepts only in local.
	LocalIssuerKey *ecdsa.PublicKey
	// TrustedIssuers accepts the tenants' trusted-issuer JWTs (TOOLGW_TRUSTED_ISSUERS).
	TrustedIssuers bool
	// ReplayGuard is TOOLGW_REPLAY_GUARD: "" (off), replayGuardDPoP or replayGuardEnforce.
	ReplayGuard string
}

// plainHTTPEnvironment reports whether environment keeps the plain HTTP listener.
func plainHTTPEnvironment(environment string) bool {
	return environment == wim.EnvLocal || environment == wim.EnvCI
}

// loadIdentityConfig validates the identity environment. With identity off it reads
// nothing else and never fails (the data-plane Deployment sets none of it), except that
// the local-only TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE is refused wherever it cannot
// take effect: outside TOOLGW_ENVIRONMENT=local, or with identity off.
func loadIdentityConfig(getenv func(string) string) (identityConfig, error) {
	localKeyFile := getenv(envLocalIssuerKeyFile)
	if localKeyFile != "" {
		if environment := getenv(envEnvironment); !wim.LocalIssuerAllowed(environment) {
			return identityConfig{}, fmt.Errorf("tool-gw: %s is local-only: it is refused unless %s=local (environment %q)", envLocalIssuerKeyFile, envEnvironment, environment)
		}
		if getenv(envIdentityEnabled) != "true" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s requires %s=true", envLocalIssuerKeyFile, envIdentityEnabled)
		}
	}
	trusted := false
	switch getenv(envTrustedIssuers) {
	case "", "false":
	case "true":
		trusted = true
	default:
		return identityConfig{}, fmt.Errorf("tool-gw: %s must be true or false", envTrustedIssuers)
	}
	guard := getenv(envReplayGuard)
	switch guard {
	case "", "off":
		guard = ""
	case replayGuardDPoP, replayGuardEnforce:
		if getenv(envValkeyAddr) == "" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s=%s requires %s", envReplayGuard, guard, envValkeyAddr)
		}
	default:
		return identityConfig{}, fmt.Errorf("tool-gw: %s must be off, %s or %s", envReplayGuard, replayGuardDPoP, replayGuardEnforce)
	}
	if getenv(envIdentityEnabled) != "true" {
		if trusted {
			return identityConfig{}, fmt.Errorf("tool-gw: %s=true requires %s=true", envTrustedIssuers, envIdentityEnabled)
		}
		if guard != "" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s=%s requires %s=true", envReplayGuard, guard, envIdentityEnabled)
		}
		return identityConfig{}, nil
	}
	cfg := identityConfig{Enabled: true, Environment: getenv(envEnvironment), TrustedIssuers: trusted, ReplayGuard: guard}
	if !slices.Contains(canonicalEnvironments, cfg.Environment) {
		return identityConfig{}, fmt.Errorf("tool-gw: %s must be one of %s with identity on", envEnvironment, strings.Join(canonicalEnvironments, ", "))
	}
	rawTD := getenv(envTrustDomain)
	if rawTD == "" {
		return identityConfig{}, fmt.Errorf("tool-gw: %s is required with identity on", envTrustDomain)
	}
	td, err := spiffeid.TrustDomainFromString(rawTD)
	if err != nil || td.Name() != rawTD {
		return identityConfig{}, fmt.Errorf("tool-gw: %s is not a valid SPIFFE trust domain", envTrustDomain)
	}
	cfg.TrustDomain = td
	switch fake := getenv(envFakeIssuer); fake {
	case "", "false":
	case "true":
		cfg.FakeIssuer = true
	default:
		return identityConfig{}, fmt.Errorf("tool-gw: %s must be true or false", envFakeIssuer)
	}
	cfg.Issuer = getenv(envJWTIssuer)
	if localKeyFile != "" {
		if cfg.LocalIssuerKey, err = loadLocalIssuerKey(getenv, cfg, localKeyFile); err != nil {
			return identityConfig{}, err
		}
	} else if cfg.FakeIssuer {
		if !wim.FakeIssuerAllowed(cfg.Environment) {
			return identityConfig{}, fmt.Errorf("tool-gw: the FakeIssuer is local-only (environment %s)", cfg.Environment)
		}
		if cfg.Issuer != "" && cfg.Issuer != wim.FakeIssuerURI {
			return identityConfig{}, fmt.Errorf("tool-gw: %s must be unset or the FakeIssuer URI with the FakeIssuer", envJWTIssuer)
		}
		cfg.Issuer = wim.FakeIssuerURI
	} else {
		if cfg.Issuer == "" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s is required with identity on", envJWTIssuer)
		}
		if cfg.Issuer == wim.FakeIssuerURI && !wim.FakeIssuerAllowed(cfg.Environment) {
			return identityConfig{}, fmt.Errorf("tool-gw: the FakeIssuer issuer is local-only (environment %s)", cfg.Environment)
		}
		cfg.Socket = getenv(envEndpointSocket)
		if cfg.Socket == "" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s is required with identity on", envEndpointSocket)
		}
		if !strings.HasPrefix(cfg.Socket, "unix:///") {
			return identityConfig{}, fmt.Errorf("tool-gw: %s must be unix:///absolute/path", envEndpointSocket)
		}
	}
	mode := getenv(envTLS)
	if plainHTTPEnvironment(cfg.Environment) {
		if mode != "" {
			return identityConfig{}, fmt.Errorf("tool-gw: %s must be unset in %s (plain HTTP)", envTLS, cfg.Environment)
		}
		return cfg, nil
	}
	if mode != tlsModeSPIFFE {
		return identityConfig{}, fmt.Errorf("tool-gw: %s=%s is required in hosted environment %s", envTLS, tlsModeSPIFFE, cfg.Environment)
	}
	cfg.MTLS = true
	return cfg, nil
}

// loadLocalIssuerKey validates the local issuer configuration and reads the public key.
// The key file is one of three mutually exclusive identity sources (with the FakeIssuer and
// the SPIRE Workload API socket) and exists only in local.
func loadLocalIssuerKey(getenv func(string) string, cfg identityConfig, path string) (*ecdsa.PublicKey, error) {
	if !wim.LocalIssuerAllowed(cfg.Environment) {
		return nil, fmt.Errorf("tool-gw: %s is local-only: it is refused unless %s=local (environment %q)", envLocalIssuerKeyFile, envEnvironment, cfg.Environment)
	}
	if cfg.FakeIssuer {
		return nil, fmt.Errorf("tool-gw: %s and %s=true are mutually exclusive", envLocalIssuerKeyFile, envFakeIssuer)
	}
	if getenv(envEndpointSocket) != "" {
		return nil, fmt.Errorf("tool-gw: %s and %s are mutually exclusive", envLocalIssuerKeyFile, envEndpointSocket)
	}
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("tool-gw: %s is required with %s", envJWTIssuer, envLocalIssuerKeyFile)
	}
	if cfg.Issuer == wim.FakeIssuerURI {
		return nil, fmt.Errorf("tool-gw: %s must not be the FakeIssuer URI with %s", envJWTIssuer, envLocalIssuerKeyFile)
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set local issuer key file env var, not request input
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s is unreadable", envLocalIssuerKeyFile)
	}
	key, err := wim.ParseLocalIssuerPublicKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s must hold one PEM PUBLIC KEY block with an ECDSA P-256 key", envLocalIssuerKeyFile)
	}
	return key, nil
}

// workloadSources is what the SPIRE Workload API provides: the trust bundles (X.509 and
// JWT authorities) for the verifier and, for the mTLS listener, the server X.509-SVID.
type workloadSources struct {
	Bundles wim.Bundles
	SVID    x509svid.Source
}

// sourceOpener opens the workload sources; it may block until they are available or ctx
// ends. workloadAPIOpener is the production one; tests substitute an in-memory authority.
type sourceOpener func(ctx context.Context, cfg identityConfig) (workloadSources, io.Closer, error)

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// workloadAPIOpener opens the bundle source (toolgw.WorkloadAPIBundles) and, with mTLS,
// an X509Source for the server SVID, both on the configured SPIRE agent socket.
func workloadAPIOpener(ctx context.Context, cfg identityConfig) (workloadSources, io.Closer, error) {
	bundles, bundleCloser, err := toolgw.WorkloadAPIBundles(ctx, cfg.Socket)
	if err != nil {
		return workloadSources{}, nil, err
	}
	if !cfg.MTLS {
		return workloadSources{Bundles: bundles}, bundleCloser, nil
	}
	svid, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(cfg.Socket)))
	if err != nil {
		_ = bundleCloser.Close()
		return workloadSources{}, nil, err
	}
	return workloadSources{Bundles: bundles, SVID: svid}, closerFunc(func() error {
		return errors.Join(svid.Close(), bundleCloser.Close())
	}), nil
}

// errSourcesNotReady is every lookup before the first Workload API update.
var errSourcesNotReady = errors.New("tool-gw: SPIFFE workload sources not ready")

// sourceHolder serves the current workload sources and fails closed until there are any:
// a verifier or TLS handshake against it before SPIRE answers rejects everything.
type sourceHolder struct {
	current atomic.Pointer[workloadSources]
}

var (
	_ wim.Bundles       = (*sourceHolder)(nil)
	_ x509svid.Source   = (*sourceHolder)(nil)
	_ x509bundle.Source = (*sourceHolder)(nil)
)

func (h *sourceHolder) load() (*workloadSources, error) {
	if s := h.current.Load(); s != nil && s.Bundles != nil {
		return s, nil
	}
	return nil, errSourcesNotReady
}

func (h *sourceHolder) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	s, err := h.load()
	if err != nil {
		return nil, err
	}
	return s.Bundles.GetX509BundleForTrustDomain(td)
}

func (h *sourceHolder) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	s, err := h.load()
	if err != nil {
		return nil, err
	}
	return s.Bundles.GetJWTBundleForTrustDomain(td)
}

func (h *sourceHolder) GetX509SVID() (*x509svid.SVID, error) {
	s, err := h.load()
	if err != nil {
		return nil, err
	}
	if s.SVID == nil {
		return nil, errSourcesNotReady
	}
	return s.SVID.GetX509SVID()
}

// identityOptions are the test seams of the identity wiring; production uses the zero value.
type identityOptions struct {
	// FakeIssuer replaces the FakeIssuer the local wiring would create (tests mint with it).
	FakeIssuer *wim.FakeIssuer
	// Open replaces the SPIRE Workload API opener.
	Open sourceOpener
	// Logger receives authentication rejections (fixed reasons only); nil is slog.Default.
	Logger *slog.Logger
	// TrustedIssuerRefresh, TrustedIssuerRootCAs and TrustedIssuerDial are the trusted-issuer
	// directory's test seams (trustedissuers.Config); production leaves them zero.
	TrustedIssuerRefresh time.Duration
	TrustedIssuerRootCAs *x509.CertPool
	TrustedIssuerDial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// workloadIdentity is the wired identity: the verifier, the authenticator registered with
// the gateway, and the mTLS server configuration in hosted topologies.
type workloadIdentity struct {
	cfg      identityConfig
	Verifier *wim.Verifier
	Auth     *toolgw.WorkloadAuthenticator
	// TLS is the mTLS listener configuration; nil keeps plain HTTP (local, ci).
	TLS     *tls.Config
	sources *sourceHolder
	stop    context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	closer  io.Closer
	// directory is the trusted-issuer directory (TOOLGW_TRUSTED_ISSUERS); nil while
	// the switch is off.
	directory *trustedissuers.Directory
}

// newWorkloadIdentity builds the verifier and authenticator, registers the toolgw
// IdentityGate (InstallWorkloadIdentity) and starts opening the workload sources in the
// background (never blocking boot on SPIRE).
func newWorkloadIdentity(ctx context.Context, cfg identityConfig, opts identityOptions) (*workloadIdentity, error) {
	if !cfg.Enabled {
		return nil, errors.New("tool-gw: identity wiring requested with identity off")
	}
	w := &workloadIdentity{cfg: cfg, sources: &sourceHolder{}, done: make(chan struct{})}
	policy := wim.Policy{Environment: cfg.Environment, TrustDomain: cfg.TrustDomain, Audience: gatewayAudience, Issuer: cfg.Issuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}
	var (
		verifier *wim.Verifier
		err      error
	)
	if cfg.LocalIssuerKey != nil {
		// Local demo only. The bundles go to the verifier directly, so wim's own rule
		// (local issuer bundles are refused outside local, ES256 only) applies as well as
		// loadIdentityConfig's; the other two identity sources must be off.
		if cfg.FakeIssuer || cfg.Socket != "" {
			return nil, fmt.Errorf("tool-gw: %s is mutually exclusive with the FakeIssuer and the SPIRE socket", envLocalIssuerKeyFile)
		}
		bundles, err := wim.LocalIssuerBundles(cfg.Environment, cfg.TrustDomain, cfg.LocalIssuerKey)
		if err != nil {
			return nil, fmt.Errorf("tool-gw: local issuer: %w", err)
		}
		if verifier, err = wim.NewVerifier(policy, bundles); err != nil {
			return nil, fmt.Errorf("tool-gw: workload identity verifier: %w", err)
		}
		logger := opts.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(ctx, "tool-gw.local_issuer_enabled", "environment", cfg.Environment)
		w.sources.current.Store(&workloadSources{Bundles: bundles})
		close(w.done)
	} else if cfg.FakeIssuer {
		issuer := opts.FakeIssuer
		if issuer == nil {
			if issuer, err = wim.NewFakeIssuer(cfg.Environment, cfg.TrustDomain, gatewayAudience, nil); err != nil {
				return nil, fmt.Errorf("tool-gw: FakeIssuer: %w", err)
			}
		}
		// The FakeIssuer bundles go to the verifier directly so wim's own local-only check
		// applies as well as loadIdentityConfig's.
		if verifier, err = wim.NewVerifier(policy, issuer.Bundles()); err != nil {
			return nil, fmt.Errorf("tool-gw: workload identity verifier: %w", err)
		}
		w.sources.current.Store(&workloadSources{Bundles: issuer.Bundles()})
		close(w.done)
	} else {
		if verifier, err = wim.NewVerifier(policy, w.sources); err != nil {
			return nil, fmt.Errorf("tool-gw: workload identity verifier: %w", err)
		}
		open := opts.Open
		if open == nil {
			open = workloadAPIOpener
		}
		var runCtx context.Context
		runCtx, w.stop = context.WithCancel(ctx)
		go w.run(runCtx, open, opts.Logger)
	}
	w.Verifier = verifier
	if w.Auth, err = toolgw.InstallWorkloadIdentity(verifier, opts.Logger); err != nil {
		w.Close()
		return nil, fmt.Errorf("tool-gw: workload identity: %w", err)
	}
	if cfg.MTLS {
		// go-spiffe's MTLS server config requires a client certificate on every handshake
		// (RequireAnyClientCert) and verifies it against the SPIRE X.509 bundle for this
		// trust domain in VerifyPeerCertificate; the authorizer admits any SPIFFE ID in the
		// trust domain, authorization stays with the verifier and the gates.
		w.TLS = tlsconfig.MTLSServerConfig(w.sources, w.sources, tlsconfig.AuthorizeMemberOf(cfg.TrustDomain))
		if cfg.TrustedIssuers {
			w.TLS = optionalClientCert(w.TLS)
		}
	}
	return w, nil
}

// optionalClientCert lets a client without a certificate complete the handshake (: the agent of a
// tenant's trusted issuer presents only a bearer token). A certificate that is presented is still verified
// by go-spiffe's hook against the SPIRE bundle and the trust domain; a request with neither credential is
// 401 at the authenticator.
func optionalClientCert(cfg *tls.Config) *tls.Config {
	verify := cfg.VerifyPeerCertificate
	cfg.ClientAuth = tls.RequestClientCert
	cfg.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return nil
		}
		return verify(raw, chains)
	}
	return cfg
}

// certOnlyOutside answers 404 to a request that arrived over TLS without a client certificate on every
// route but the open patterns (: with trusted issuers on the certificate is optional, and the
// main mux also serves /metrics, /readyz and /healthz, which must stay behind it). A plain-HTTP request
// (r.TLS nil) and a request with a certificate pass unchanged.
func certOnlyOutside(next http.Handler, open ...string) http.Handler {
	allowed := map[string]bool{}
	for _, pattern := range open {
		allowed[pattern] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) == 0 && !allowed[r.Method+" "+r.URL.Path] {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// enableTrustedIssuers composes the trusted-issuer directory on the gateway's database and installs it
// in the verifier. It does nothing while TOOLGW_TRUSTED_ISSUERS is off.
func (w *workloadIdentity) enableTrustedIssuers(ctx context.Context, db *sql.DB, metrics prometheus.Registerer, opts identityOptions) error {
	if w == nil || !w.cfg.TrustedIssuers {
		return nil
	}
	if db == nil {
		return fmt.Errorf("tool-gw: %s needs the gateway database", envTrustedIssuers)
	}
	dir, err := trustedissuers.New(trustedissuers.Config{DB: db, Logger: opts.Logger, Registerer: metrics,
		RefreshEvery: opts.TrustedIssuerRefresh, RootCAs: opts.TrustedIssuerRootCAs, Dial: opts.TrustedIssuerDial})
	if err != nil {
		return fmt.Errorf("tool-gw: trusted issuers: %w", err)
	}
	if err = w.Verifier.SetFederation(dir); err != nil {
		return fmt.Errorf("tool-gw: trusted issuers: %w", err)
	}
	dir.Start(ctx)
	w.directory = dir
	return nil
}

// enableReplayGuard installs the replay cache in the verifier on the gateway's shared
// Valkey (TOOLGW_VALKEY_ADDR and its password): DPoP proofs are accepted, each once, and with
// enforce an unbound JWT living longer than 60 s is single use. It does nothing while
// TOOLGW_REPLAY_GUARD is off.
func (w *workloadIdentity) enableReplayGuard(gates gateConfig, metrics prometheus.Registerer) error {
	if w == nil || w.cfg.ReplayGuard == "" {
		return nil
	}
	client, err := sharedValkey(gates.Valkey, gates.ValkeyAddr, gates.ValkeyPassword)
	if err != nil {
		return fmt.Errorf("tool-gw: %s: %w", envReplayGuard, err)
	}
	store, err := replay.New(replay.Config{Client: client, Registerer: metrics})
	if err != nil {
		return fmt.Errorf("tool-gw: %s: %w", envReplayGuard, err)
	}
	if err = w.Verifier.SetReplay(wim.ReplayPolicy{Cache: store, SingleUse: w.cfg.ReplayGuard == replayGuardEnforce}); err != nil {
		return fmt.Errorf("tool-gw: %s: %w", envReplayGuard, err)
	}
	return nil
}

// run opens the workload sources, retrying until they open or ctx ends.
func (w *workloadIdentity) run(ctx context.Context, open sourceOpener, logger *slog.Logger) {
	defer close(w.done)
	if logger == nil {
		logger = slog.Default()
	}
	backoff := 500 * time.Millisecond
	for {
		sources, closer, err := open(ctx, w.cfg)
		if err == nil && sources.Bundles != nil && (!w.cfg.MTLS || sources.SVID != nil) {
			w.mu.Lock()
			if ctx.Err() != nil {
				w.mu.Unlock()
				if closer != nil {
					_ = closer.Close()
				}
				return
			}
			w.closer = closer
			w.mu.Unlock()
			w.sources.current.Store(&sources)
			logger.InfoContext(ctx, "tool-gw.spiffe_sources_ready")
			return
		}
		if err == nil {
			err = errSourcesNotReady
			if closer != nil {
				_ = closer.Close()
			}
		}
		if ctx.Err() != nil {
			return
		}
		logger.WarnContext(ctx, "tool-gw.spiffe_sources_unavailable", "error", err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

// Ready is the spiffe_bundle readiness check: the bundles (and, with mTLS, the server
// SVID) have arrived from the Workload API.
func (w *workloadIdentity) Ready(context.Context) error {
	s, err := w.sources.load()
	if err != nil {
		return err
	}
	if w.cfg.MTLS {
		if s.SVID == nil {
			return errSourcesNotReady
		}
		if _, err = s.SVID.GetX509SVID(); err != nil {
			return errSourcesNotReady
		}
	}
	return nil
}

// Close stops the background opener and closes the Workload API sources.
func (w *workloadIdentity) Close() {
	if w == nil {
		return
	}
	if w.stop != nil {
		w.stop()
	}
	w.directory.Close()
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closer != nil {
		_ = w.closer.Close()
		w.closer = nil
	}
}

// handlerChain is the served handler with identity on (B1):
// tele.Wrap(auth.Wrap(toolgw.WithRunToken(toolgw.WithApprovalToken(mux)))). WithApprovalToken is the
// only way an approval token reaches the gate, and WithRunToken the only way a run token reaches the
// run-token stage; each strips its header before anything else sees it.
func handlerChain(teleWrap func(http.Handler) http.Handler, auth *toolgw.WorkloadAuthenticator, mux http.Handler) http.Handler {
	return teleWrap(auth.Wrap(toolgw.WithRunToken(toolgw.WithApprovalToken(mux))))
}
