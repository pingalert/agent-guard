package main

// Boot configuration. Everything here is trusted install configuration read
// once at start-up; nothing is ever taken from a request. Anything the spec names as boot-
// validated (role map, service allowlist, revocation file, ext_proc address) that is set but
// invalid stops the process (TestBootConfigRefused).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// rbacRoles are the roles of the reviewed RBAC matrix (rbac.Roles); a role map value outside this set
// is refused at boot. reviewer and adjudicator stay accepted and hold no action in rbac.matrix.v2
//; security-lead holds only break_glass.approve_beyond_cap and change-approver only
// change_request.decide.
var rbacRoles = func() map[string]bool {
	set := map[string]bool{}
	for _, role := range rbac.Roles() {
		set[role] = true
	}
	return set
}()

// environments is the canonical environment set (internal/shared/delegation, wim);
// "prod" is the legacy alias of prod-saas.
var environments = map[string]bool{"local": true, "ci": true, "staging": true, "prod-saas": true, "dedicated": true, "hybrid-control": true, "hybrid-dp": true}

// serviceRoles maps the service roles to the effective RBAC role written into module actors.
// injection-classifier (S3) is tool-gw's role for the injection classify route
// (injection_classify.go), which admits that role only; its effective role is the read-only P0
// role auditor, bounded to its allowlist route groups (service_identity.go). The data plane's
// review-workflow-reader left with it. agent-run-relay is the role of a caller
// that holds only the reserved group agent-run-relay (run_relay.go); its effective role is agent, which
// holds no RBAC capability, so it reaches nothing through serviceGuard.
var serviceRoles = map[string]string{injectionClassifierRole: "auditor", agentRunRelayRole: agentRole}

const (
	maxConfigFile           = 64 << 10
	defaultRevocationMaxAge = 24 * time.Hour
	defaultMaxInflight      = 256
	defaultEnvironment      = "local"
)

type config struct {
	local       bool // CONTROL_API_MODE=local and CONTROL_API_MOCK_AUTH=enabled
	addr        string
	environment string

	// roleMapSeed is CONTROL_API_ROLE_MAP_FILE: only the seed of tenants without a role mapping (P0-4, main.go
	// seedRoleMappings); the request path never reads it. bootstrapAdminGroup is CONTROL_API_BOOTSTRAP_ADMIN_GROUP:
	// its members are always admin (P0-8) and no mapping may name it. roleMapSeedNoAdmin: the seed maps no group to
	// admin and no bootstrap group is set; it is still seeded and the boot warns role_mapping.seed_no_admin.
	// roleMapSeedNoChecker: the seed maps no group to change-approver, so nobody can approve the first mapping change;
	// it is still seeded and the boot warns role_mapping.seed_no_checker.
	roleMapSeed          *rolemap.Document
	roleMapSeedNoAdmin   bool
	roleMapSeedNoChecker bool
	bootstrapAdminGroup  string
	// installTenantID is CONTROL_API_INSTALL_TENANT_ID, the self-hosted install's one tenant (install_tenant.go):
	// created at boot and the tenant of every sign-in from the OIDC issuer; "" keeps the token's tenant_id claim.
	// installOrganization is its organization's name, used only when the boot creates the tenant.
	installTenantID     string
	installOrganization string

	services      *serviceAllowlist // exact SPIFFE IDs, their roles and route groups
	spiffeSocket  string
	spiffeIssuer  string
	serviceTenant bool // a service allowlist is configured
	// serviceAddr is the in-cluster X.509-SVID mTLS service listener.
	serviceAddr string
	// plaintextBearer: the JWT-SVID bearer path on the plain-HTTP human listener is honored
	// only when CONTROL_API_ENVIRONMENT is explicitly local or ci ((iii)).
	plaintextBearer bool

	databaseURLFile  string
	entitlementsFile string
	valkeyAddr       string
	valkeyPassword   string
	valkeyOptions    valkey.Options // CONTROL_API_VALKEY_USERNAME, _TLS*, _POOL_SIZE
	// kill is the kill snapshot publisher (kill_publisher.go): CONTROL_API_KILL_*.
	kill killConfig

	temporalFrontend  string
	temporalTaskQueue string

	objectEndpoint, objectBucket, objectAccess, objectSecret string

	oidcIssuer, oidcClientID, oidcSecretFile, publicBase string
	// oidcExtraScopes is CONTROL_API_OIDC_EXTRA_SCOPES (loadOIDCScopes): requested after openid profile email.
	oidcExtraScopes []string

	policyDir string
	// makerCheckerFile is CONTROL_API_MAKER_CHECKER_FILE, the values-fragments/maker-checker.yaml
	// break-glass renewal cap. Unset: the cap configuration is invalid and
	// every grant on an active chain needs a security-lead approval (fail closed).
	makerCheckerFile string

	dataplane dataplaneConfig

	extprocEnabled bool
	extprocAddr    string

	statusPage  bool
	maxInflight int
	// statusFleetURL is the validated Prometheus base URL for fleet-wide status tiles; empty: per-server only.
	statusFleetURL string

	// SCIM: CONTROL_API_SCIM=enabled mounts the SCIM handler over the
	// Postgres principal store, with bearer tokens from CONTROL_API_SCIM_TOKENS_DIR (one file
	// per token SHA-256 hex digest holding the tenant UUIDv7), and turns on the login gate.
	scimEnabled    bool
	scimIssuerName string
	scimTokensDir  string
	// the SCIM base URL of a created token's answer (CONTROL_API_SCIM_BASE_URL); "" falls back (scimBaseURL).
	scimBaseURL string

	// sessionIdleTTL and sessionAbsoluteTTL are CONTROL_API_SESSION_IDLE_TTL and CONTROL_API_SESSION_ABSOLUTE_TTL
	// (console P0-1, loadSessionConfig): 1m <= idle <= absolute <= 24h, defaults 30m and 12h.
	sessionIdleTTL, sessionAbsoluteTTL time.Duration

	// Run taint: CONTROL_API_RUN_TAINT=enabled starts each created run's
	// taint in Valkey and binds every runtime-driven run to it (attestation_wiring.go).
	runTaint bool
	runLease time.Duration // CONTROL_API_RUN_LEASE, (0, 24h], default 1h
	// runTokens is CONTROL_API_RUN_TOKEN_KEY_FILE's issuer (run_token.go); nil when unset.
	runTokens *runtoken.Issuer
	// runTokenVerifier verifies run tokens against CONTROL_API_RUN_TOKEN_KEYRING_FILE for the chat
	// route (chat_completions.go); nil when unset.
	runTokenVerifier *runtoken.Verifier

	// completion is the demo composition completion (completion.go).
	completion completionConfig

	// eventSubEgress is CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS (event_subscriptions.go).
	eventSubEgress *netutil.AllowList

	// shadowEgress and shadowAuthDir are CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS and CONTROL_API_SHADOW_AUTH_DIR
	// (shadow_connectors.go).
	shadowEgress  *netutil.AllowList
	shadowAuthDir string
	// shadowVendorRecorded is CONTROL_API_SHADOW_VENDOR_FEEDS=recorded (explicit local only).
	shadowVendorRecorded bool

	// siemExport is CONTROL_API_SIEM_EXPORT and its three companions (siem_export.go).
	siemExport siemExportConfig

	// ssf is CONTROL_API_SSF_RECEIVER (ssf_receiver.go).
	ssf ssfConfig

	// policyVerifier holds CONTROL_API_POLICY_PUBLIC_KEY_FILE's keys (policy_studio.go);
	// nil when unset: publishing is then not configured and the studio's propose and rollback
	// routes answer 503.
	policyVerifier *policyversion.Verifier

	// verdictKey is CONTROL_API_VERDICT_SIGNING_KEY_FILE's Ed25519 verdict key (verdicts.go);
	// nil when unset (local only).
	verdictKey *decisionlog.VerdictSigner
	// verdictKeyring is CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE's verdict public keyring (
	// rotation); set exactly when verdictKey is, and verdictKey is one of its active keys.
	verdictKeyring *decisionlog.VerdictKeyring

	// policyAdvisor is the Policy Advisor's window, thresholds, switch and interval (
	// policy_advisor.go: CONTROL_API_POLICY_ADVISOR and its four companions).
	policyAdvisor policyAdvisorConfig

	// policyDraftModel is CONTROL_API_POLICY_DRAFT_MODEL (policy_draft_model.go): the
	// gateway model a draft from a document is written with; empty: the template matcher.
	policyDraftModel string

	// injectionModel is CONTROL_API_INJECTION_MODEL (S3, injection_classify.go): the gateway model
	// tool-gw's injection classifier is served by; empty: the classify route is 503.
	injectionModel string

	// agents is the local-only agent identity (agent_identity.go): the local issuer's
	// public key, trust domain and issuer. Zero unless CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE
	// is set, which loadAgentIdentityConfig accepts only in CONTROL_API_ENVIRONMENT=local.
	agents agentIdentityConfig
}

type dataplaneConfig struct {
	addr           string
	caFile         string
	certFile       string
	keyFile        string
	trustDomain    spiffeid.TrustDomain
	revocationFile string
	revocationAge  time.Duration
}

// loadConfig reads and validates the boot configuration.
func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		local:             getenv("CONTROL_API_MODE") == "local" && getenv("CONTROL_API_MOCK_AUTH") == "enabled",
		addr:              getenv("CONTROL_API_ADDR"),
		databaseURLFile:   getenv("CONTROL_API_DATABASE_URL_FILE"),
		entitlementsFile:  getenv("PLATFORM_ENTITLEMENTS_FILE"),
		valkeyAddr:        getenv("CONTROL_API_VALKEY_ADDR"),
		temporalFrontend:  getenv("TEMPORAL_FRONTEND_ADDRESS"),
		temporalTaskQueue: getenv("TEMPORAL_TASK_QUEUE"),
		objectEndpoint:    getenv("OBJECT_STORE_ENDPOINT"),
		objectBucket:      getenv("OBJECT_STORE_BUCKET"),
		oidcIssuer:        getenv("CONTROL_API_OIDC_ISSUER"),
		oidcClientID:      getenv("CONTROL_API_OIDC_CLIENT_ID"),
		oidcSecretFile:    getenv("CONTROL_API_OIDC_CLIENT_SECRET_FILE"),
		publicBase:        getenv("CONTROL_API_PUBLIC_BASE_URL"),
		policyDir:         getenv("CONTROL_API_POLICY_DIR"),
		makerCheckerFile:  getenv("CONTROL_API_MAKER_CHECKER_FILE"),
		spiffeSocket:      getenv("CONTROL_API_SPIFFE_SOCKET"),
		spiffeIssuer:      getenv("CONTROL_API_SPIFFE_JWT_ISSUER"),
		serviceAddr:       getenv("CONTROL_API_SERVICE_ADDR"),
		statusPage:        getenv("CONTROL_API_STATUS_PAGE") == "enabled",
		extprocEnabled:    getenv("CONTROL_API_EXTPROC_ENABLED") == "true",
		extprocAddr:       getenv("CONTROL_API_EXTPROC_ADDR"),
		maxInflight:       defaultMaxInflight,
	}
	if c.addr == "" {
		c.addr = "127.0.0.1:8080"
	}
	env := getenv("CONTROL_API_ENVIRONMENT")
	// The bearer path needs an explicitly set local/ci: the unset default below is not enough.
	c.plaintextBearer = env == "local" || env == "ci"
	if env == "" {
		env = defaultEnvironment
	}
	if env == "prod" {
		env = "prod-saas"
	}
	if !environments[env] {
		return c, errors.New("CONTROL_API_ENVIRONMENT is not a canonical environment")
	}
	c.environment = env
	// The data plane is not in this build: its settings refuse start.
	if err := refuseDataPlaneSettings(getenv); err != nil {
		return c, err
	}
	// Local-only agent identity (agent_identity.go): refused first, before any other setting.
	if err := loadAgentIdentityConfig(&c, getenv); err != nil {
		return c, err
	}
	if getenv("CONTROL_API_MOCK_AUTH") == "enabled" && !c.local {
		return c, errors.New("CONTROL_API_MOCK_AUTH is allowed only with CONTROL_API_MODE=local")
	}
	var err error
	if err = loadSessionConfig(&c, getenv); err != nil {
		return c, err
	}
	c.bootstrapAdminGroup = getenv("CONTROL_API_BOOTSTRAP_ADMIN_GROUP")
	if c.bootstrapAdminGroup != "" && (!rolemap.ValidGroupName(c.bootstrapAdminGroup) || strings.TrimSpace(c.bootstrapAdminGroup) != c.bootstrapAdminGroup) {
		return c, errors.New("CONTROL_API_BOOTSTRAP_ADMIN_GROUP: invalid group name")
	}
	if err := loadInstallTenant(&c, getenv); err != nil {
		return c, err
	}
	if path := getenv("CONTROL_API_ROLE_MAP_FILE"); path != "" {
		seed, err := loadRoleMap(path, c.bootstrapAdminGroup)
		if err != nil {
			return c, fmt.Errorf("CONTROL_API_ROLE_MAP_FILE: %w", err)
		}
		c.roleMapSeed = &seed
		c.roleMapSeedNoAdmin = errors.Is(seed.Validate(c.bootstrapAdminGroup), rolemap.ErrNoAdmin)
		c.roleMapSeedNoChecker = !mapsRole(seed, checkerRole)
	}
	if path := getenv("CONTROL_API_SERVICE_ALLOWLIST_FILE"); path != "" {
		if c.services, err = loadServiceAllowlist(path, c.environment); err != nil {
			return c, fmt.Errorf("CONTROL_API_SERVICE_ALLOWLIST_FILE: %w", err)
		}
		if c.spiffeSocket == "" {
			return c, errors.New("a service allowlist requires CONTROL_API_SPIFFE_SOCKET")
		}
		if c.plaintextBearer && c.spiffeIssuer == "" {
			return c, errors.New("the local/ci JWT-SVID bearer path requires CONTROL_API_SPIFFE_JWT_ISSUER")
		}
		c.serviceTenant = true
	}
	if c.serviceAddr != "" {
		if err = validListenAddr(c.serviceAddr); err != nil {
			return c, fmt.Errorf("CONTROL_API_SERVICE_ADDR: %w", err)
		}
		if c.spiffeSocket == "" {
			return c, errors.New("CONTROL_API_SERVICE_ADDR requires CONTROL_API_SPIFFE_SOCKET (the listener's identity is its X.509-SVID)")
		}
		if c.services == nil {
			return c, errors.New("CONTROL_API_SERVICE_ADDR requires a control-api-service-allowlist.v2 CONTROL_API_SERVICE_ALLOWLIST_FILE")
		}
	}
	if path := getenv("CONTROL_API_VALKEY_PASSWORD_FILE"); path != "" {
		if c.valkeyPassword, err = readSecretFile(path); err != nil {
			return c, errors.New("CONTROL_API_VALKEY_PASSWORD_FILE unreadable")
		}
	}
	// the shared client's ACL user, TLS and pool (CONTROL_API_VALKEY_USERNAME, _TLS, _TLS_CA_FILE,
	// _TLS_SERVER_NAME, _POOL_SIZE); refused without CONTROL_API_VALKEY_ADDR.
	if c.valkeyOptions, err = valkey.OptionsFromEnv(getenv, "CONTROL_API_"); err != nil {
		return c, err
	}
	if c.valkeyAddr == "" && !c.valkeyOptions.IsZero() {
		return c, errors.New("CONTROL_API_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE need CONTROL_API_VALKEY_ADDR")
	}
	if err = loadOIDCScopes(&c, getenv); err != nil {
		return c, err
	}
	if err = loadSCIMConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadRunTaintConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadPolicyStudioConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadPolicyAdvisorConfig(&c, getenv); err != nil {
		return c, err
	}
	if a, s := getenv("OBJECT_STORE_ACCESS_KEY_FILE"), getenv("OBJECT_STORE_SECRET_KEY_FILE"); a != "" && s != "" {
		if c.objectAccess, err = readSecretFile(a); err != nil {
			return c, errors.New("OBJECT_STORE_ACCESS_KEY_FILE unreadable")
		}
		if c.objectSecret, err = readSecretFile(s); err != nil {
			return c, errors.New("OBJECT_STORE_SECRET_KEY_FILE unreadable")
		}
	}
	if raw := getenv("CONTROL_API_MAX_INFLIGHT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100000 {
			return c, errors.New("CONTROL_API_MAX_INFLIGHT must be 1..100000")
		}
		c.maxInflight = n
	}
	if raw := getenv("CONTROL_API_STATUS_PROMETHEUS_URL"); raw != "" {
		if c.statusFleetURL, err = parseFleetURL(raw); err != nil {
			return c, err
		}
	}
	if c.extprocEnabled {
		if c.extprocAddr == "" {
			c.extprocAddr = ":9002"
		}
		if err = validListenAddr(c.extprocAddr); err != nil {
			return c, fmt.Errorf("CONTROL_API_EXTPROC_ADDR: %w", err)
		}
	} else if c.extprocAddr != "" {
		if err = validListenAddr(c.extprocAddr); err != nil {
			return c, fmt.Errorf("CONTROL_API_EXTPROC_ADDR: %w", err)
		}
	}
	if c.dataplane, err = loadDataplaneConfig(getenv); err != nil {
		return c, err
	}
	if c.kill, err = loadKillConfig(getenv, c); err != nil {
		return c, err
	}
	// after the kill key and the local issuer key, which the run-token key must not be.
	if err = loadRunTokenConfig(&c, getenv); err != nil {
		return c, err
	}
	if c.completion, err = loadCompletionConfig(getenv, c); err != nil {
		return c, err
	}
	if err := loadEventSubscriptionConfig(&c, getenv); err != nil {
		return c, err
	}
	if err := loadShadowConnectorConfig(&c, getenv); err != nil {
		return c, err
	}
	if err := loadSIEMExportConfig(&c, getenv); err != nil {
		return c, err
	}
	if err := loadSSFConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadVerdictConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadPolicyDraftModelConfig(&c, getenv); err != nil {
		return c, err
	}
	if err = loadInjectionModelConfig(&c, getenv); err != nil {
		return c, err
	}
	return c, nil
}

// valkeyClient returns the process's shared client for CONTROL_API_VALKEY_*: the session store, the SCIM
// revoker, the run-taint store, the kill publisher, the kill snapshot route and the model budget share one pool.
func (c config) valkeyClient() (*valkey.Client, error) {
	vc, err := c.valkeyOptions.Config(c.valkeyAddr, c.valkeyPassword)
	if err != nil {
		return nil, err
	}
	return valkey.Shared(vc)
}

// pingValkeyAtBoot sends one PING on the shared client; a failure only logs valkey.boot_ping_failed (a wrong CA,
// server name or ACL user shows at boot, never as a boot failure).
func (c config) pingValkeyAtBoot(ctx context.Context, logger *slog.Logger) {
	if c.valkeyAddr == "" {
		return
	}
	if client, err := c.valkeyClient(); err == nil {
		valkey.PingAtBoot(ctx, client, logger, "CONTROL_API_")
	}
}

func loadDataplaneConfig(getenv func(string) string) (dataplaneConfig, error) {
	d := dataplaneConfig{
		addr:           getenv("CONTROL_API_DATAPLANE_ADDR"),
		caFile:         getenv("CONTROL_API_DATAPLANE_CA_FILE"),
		certFile:       getenv("CONTROL_API_DATAPLANE_CERT_FILE"),
		keyFile:        getenv("CONTROL_API_DATAPLANE_KEY_FILE"),
		revocationFile: getenv("CONTROL_API_DATAPLANE_REVOCATION_FILE"),
		revocationAge:  defaultRevocationMaxAge,
	}
	if raw := getenv("CONTROL_API_DATAPLANE_REVOCATION_MAX_AGE"); raw != "" {
		age, err := time.ParseDuration(raw)
		if err != nil || age < time.Minute || age > 30*24*time.Hour {
			return d, errors.New("CONTROL_API_DATAPLANE_REVOCATION_MAX_AGE must be between 1m and 720h")
		}
		d.revocationAge = age
	}
	if d.addr == "" {
		return d, nil
	}
	if err := validListenAddr(d.addr); err != nil {
		return d, fmt.Errorf("CONTROL_API_DATAPLANE_ADDR: %w", err)
	}
	if d.caFile == "" || d.certFile == "" || d.keyFile == "" || d.revocationFile == "" {
		return d, errors.New("the data-plane listener requires CA, certificate, key and revocation files")
	}
	td, err := spiffeid.TrustDomainFromString(getenv("CONTROL_API_DATAPLANE_TRUST_DOMAIN"))
	if err != nil || td.IsZero() {
		return d, errors.New("CONTROL_API_DATAPLANE_TRUST_DOMAIN is not a SPIFFE trust domain")
	}
	d.trustDomain = td
	// The revocation file must be valid at boot; at run time an invalid file fails closed.
	raw, err := os.ReadFile(d.revocationFile)
	if err != nil {
		return d, errors.New("CONTROL_API_DATAPLANE_REVOCATION_FILE unreadable")
	}
	if _, err = parseRevocations(raw); err != nil {
		return d, fmt.Errorf("CONTROL_API_DATAPLANE_REVOCATION_FILE: %w", err)
	}
	return d, nil
}

// scimIssuerGrammar is CONTROL_API_SCIM_ISSUER_NAME's grammar (the chart schema's pattern).
var scimIssuerGrammar = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// loadOIDCScopes reads CONTROL_API_OIDC_EXTRA_SCOPES, the comma-separated scopes the sign-in requests
// after openid profile email (oidc.ParseExtraScopes), for example "groups" for an IdP that sends the
// groups claim only for that scope. Unset or empty requests the three. It needs CONTROL_API_OIDC_ISSUER;
// every refusal names the variable.
func loadOIDCScopes(c *config, getenv func(string) string) error {
	raw := getenv("CONTROL_API_OIDC_EXTRA_SCOPES")
	if raw == "" {
		return nil
	}
	if c.oidcIssuer == "" {
		return errors.New("CONTROL_API_OIDC_EXTRA_SCOPES needs CONTROL_API_OIDC_ISSUER")
	}
	scopes, err := oidc.ParseExtraScopes(raw)
	if err != nil {
		return fmt.Errorf("CONTROL_API_OIDC_EXTRA_SCOPES: %w", err)
	}
	c.oidcExtraScopes = scopes
	return nil
}

const defaultSCIMIssuer = "agent-guard"

// loadSCIMConfig reads CONTROL_API_SCIM and its three companions. Unset leaves SCIM off (every
// SCIM route stays 503) and refuses a stray companion; enabled requires the database, Valkey
// address and a non-empty Valkey password (the principal store and the session revoker). The
// token directory is optional (tokens minted through the API live in scim_tokens); when
// set it must be an existing absolute directory. CONTROL_API_SCIM_BASE_URL, when set, must be
// an https base URL (scimBaseURLValid). Every refusal names its variable.
func loadSCIMConfig(c *config, getenv func(string) string) error {
	mode, dir, issuer := getenv("CONTROL_API_SCIM"), getenv("CONTROL_API_SCIM_TOKENS_DIR"), getenv("CONTROL_API_SCIM_ISSUER_NAME")
	base := getenv("CONTROL_API_SCIM_BASE_URL")
	switch mode {
	case "":
		if dir != "" {
			return errors.New("CONTROL_API_SCIM_TOKENS_DIR is set but CONTROL_API_SCIM is not enabled")
		}
		if issuer != "" {
			return errors.New("CONTROL_API_SCIM_ISSUER_NAME is set but CONTROL_API_SCIM is not enabled")
		}
		if base != "" {
			return errors.New("CONTROL_API_SCIM_BASE_URL is set but CONTROL_API_SCIM is not enabled")
		}
		return nil
	case "enabled":
	default:
		return errors.New("CONTROL_API_SCIM must be unset or enabled")
	}
	if c.databaseURLFile == "" {
		return errors.New("CONTROL_API_SCIM=enabled requires CONTROL_API_DATABASE_URL_FILE")
	}
	if c.valkeyAddr == "" {
		return errors.New("CONTROL_API_SCIM=enabled requires CONTROL_API_VALKEY_ADDR")
	}
	if c.valkeyPassword == "" {
		return errors.New("CONTROL_API_SCIM=enabled requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE")
	}
	if dir != "" && !filepath.IsAbs(dir) {
		return errors.New("CONTROL_API_SCIM_TOKENS_DIR must be an absolute directory")
	}
	if info, err := os.Stat(dir); dir != "" && (err != nil || !info.IsDir()) {
		return errors.New("CONTROL_API_SCIM_TOKENS_DIR must be an existing directory")
	}
	if base != "" && !scimBaseURLValid(base) {
		return errors.New("CONTROL_API_SCIM_BASE_URL must be an https URL with a host and no query, fragment or trailing slash")
	}
	if issuer == "" {
		issuer = defaultSCIMIssuer
	} else if !scimIssuerGrammar.MatchString(issuer) {
		return errors.New("CONTROL_API_SCIM_ISSUER_NAME must match ^[a-z0-9][a-z0-9.-]{0,62}$")
	}
	c.scimEnabled, c.scimTokensDir, c.scimIssuerName, c.scimBaseURL = true, dir, issuer, base
	return nil
}

// scimBaseURLValid: an https URL with a host and no user info, query or fragment, not ending in "/" (the chart
// renders https://<scim.ingress.host>/scim/v2).
func scimBaseURLValid(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && !strings.HasSuffix(raw, "/")
}

// dataPlaneSettings are the data plane's control-api settings: each refuses
// start when set, naming itself. Nothing else reads them.
var dataPlaneSettings = []string{
	"CONTROL_API_ATTESTATION_ENFORCEMENT",
	"CONTROL_API_ATTESTATION_CACHE_TTL",
	"CONTROL_API_QUALIFICATION_ATTESTATION_KEYRING_FILE",
	"CONTROL_API_QUALIFICATION_ATTESTATION_SEED_FILE",
	"CONTROL_API_QUALIFICATION_ATTESTATION_ISSUER",
	"CONTROL_API_QUALIFICATION_NOTIFIER",
	"CONTROL_API_QUALIFY_EXPIRY_INTERVAL",
	"CONTROL_API_QUALIFY_EXPIRY_TASK_QUEUE",
	"CONTROL_API_CAMPAIGN_RUNNER",
	"CONTROL_API_LOCAL_DATASETS",
	"CONTROL_API_INTAKE_CLAMD_ADDR",
	"CONTROL_API_INTAKE_MALWARE_SCAN_BYPASS",
	"CONTROL_API_MODEL_REGISTRY_KEY_FILE",
	"CONTROL_API_MANIFEST_SIGNING_SEED_FILE",
	"CONTROL_API_MANIFEST_LEGACY_KEYRING_FILE",
}

// refuseDataPlaneSettings fails on the first data-plane setting that is set (non-empty).
func refuseDataPlaneSettings(getenv func(string) string) error {
	return refuseSettings(getenv, dataPlaneSettings)
}

// refuseSettings fails on the first of names that is set (non-empty), naming it.
func refuseSettings(getenv func(string) string, names []string) error {
	for _, name := range names {
		if getenv(name) != "" {
			return fmt.Errorf("%s is set, but the data plane is not in this build: unset it", name)
		}
	}
	return nil
}

const (
	defaultSessionAbsoluteTTL = 12 * time.Hour
	minSessionTTL             = time.Minute
	maxSessionTTL             = 24 * time.Hour
)

// loadSessionConfig reads CONTROL_API_SESSION_IDLE_TTL and CONTROL_API_SESSION_ABSOLUTE_TTL (console P0-1). Unset or
// empty keeps the default (30m idle, 12h absolute); a set value is a Go duration, and 1m <= idle <= absolute <= 24h
// must hold. Every refusal names its variable.
func loadSessionConfig(c *config, getenv func(string) string) error {
	c.sessionIdleTTL, c.sessionAbsoluteTTL = defaultIdleTTL, defaultSessionAbsoluteTTL
	for _, v := range []struct {
		name string
		dst  *time.Duration
	}{{"CONTROL_API_SESSION_IDLE_TTL", &c.sessionIdleTTL}, {"CONTROL_API_SESSION_ABSOLUTE_TTL", &c.sessionAbsoluteTTL}} {
		raw := getenv(v.name)
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d < minSessionTTL || d > maxSessionTTL {
			return fmt.Errorf("%s must be a duration in [1m, 24h]", v.name)
		}
		*v.dst = d
	}
	if c.sessionIdleTTL > c.sessionAbsoluteTTL {
		return errors.New("CONTROL_API_SESSION_IDLE_TTL must not exceed CONTROL_API_SESSION_ABSOLUTE_TTL")
	}
	return nil
}

const defaultRunLease = time.Hour

// loadRunTaintConfig reads CONTROL_API_RUN_TAINT and CONTROL_API_RUN_LEASE. The lease is
// validated whenever set. Unset or empty is off; any other value than enabled refuses boot;
// enabled requires the database, the Valkey address and a non-empty password (the run-taint
// store). Every refusal names its variable.
func loadRunTaintConfig(c *config, getenv func(string) string) error {
	c.runLease = defaultRunLease
	if raw := getenv("CONTROL_API_RUN_LEASE"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 || d > invoke.MaxRunLease {
			return errors.New("CONTROL_API_RUN_LEASE must be a duration in (0, 24h]")
		}
		c.runLease = d
	}
	switch getenv("CONTROL_API_RUN_TAINT") {
	case "":
		return nil
	case "enabled":
	default:
		return errors.New("CONTROL_API_RUN_TAINT must be unset or enabled")
	}
	if c.databaseURLFile == "" {
		return errors.New("CONTROL_API_RUN_TAINT=enabled requires CONTROL_API_DATABASE_URL_FILE")
	}
	if c.valkeyAddr == "" {
		return errors.New("CONTROL_API_RUN_TAINT=enabled requires CONTROL_API_VALKEY_ADDR")
	}
	if c.valkeyPassword == "" {
		return errors.New("CONTROL_API_RUN_TAINT=enabled requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE")
	}
	c.runTaint = true
	return nil
}

var hostPort = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]*$`)

// validListenAddr accepts host:port (host may be empty) with a numeric port 1..65535.
func validListenAddr(addr string) error {
	if !hostPort.MatchString(addr) {
		return errors.New("invalid listen address")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("invalid listen address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("invalid listen port")
	}
	return nil
}

func readSecretFile(path string) (string, error) {
	raw, err := readBounded(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is an operator-set CONTROL_API_*/OBJECT_STORE_*/PLATFORM_* file env var, or the key_file of the operator-set CONTROL_API_MODEL_GATEWAY_FILE (a model key file, re-read bounded on every model completion call, modelgw_compose.go), or (SCIM, per request) <CONTROL_API_SCIM_TOKENS_DIR>/<sha256 hex of the request bearer>, read only after the name matches ^scim/token/[0-9a-f]{64}$ (scim.go), or (SIEM export, per delivery) <CONTROL_API_SIEM_EXPORT_SECRET_DIR>/<tenant>.<name>, read only after the reference matches siemSecretRef (siem_export.go), so no request text becomes a path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigFile {
		return nil, errors.New("file too large")
	}
	return raw, nil
}

// strictObject decodes a JSON object whose keys must be exact and unique (duplicate keys and
// case variants are refused: Go's decoder would otherwise fold case and keep the last one).
func strictObject(raw []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			return nil, errors.New("invalid key")
		}
		if allowed != nil && !allowed[key] {
			return nil, fmt.Errorf("unknown key %q", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		var v json.RawMessage
		if err = dec.Decode(&v); err != nil {
			return nil, errors.New("invalid value")
		}
		out[key] = v
	}
	if tok, err = dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("not a JSON object")
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return out, nil
}

func strictStringMap(raw json.RawMessage) (map[string]string, error) {
	obj, err := strictObject(raw, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, fmt.Errorf("value of %q is not a string", k)
		}
		out[k] = s
	}
	return out, nil
}

// loadRoleMap reads the CONTROL_API_ROLE_MAP_FILE seed.
func loadRoleMap(path, bootstrapGroup string) (rolemap.Document, error) {
	raw, err := readBounded(path)
	if err != nil {
		return rolemap.Document{}, errors.New("unreadable")
	}
	return parseRoleMap(raw, bootstrapGroup)
}

// checkerRole is the only role that approves a role-mapping change; the bootstrap admin group never grants it.
const checkerRole = "change-approver"

// mapsRole reports whether some group of doc maps to role.
func mapsRole(doc rolemap.Document, role string) bool {
	for _, mapped := range doc.Groups {
		if mapped == role {
			return true
		}
	}
	return false
}

// parseRoleMap reads the CONTROL_API_ROLE_MAP_FILE seed strictly and applies the lockout guard with the install's
// bootstrap admin group: the boot refuses a seed that maps that group or is invalid. A seed that leaves no admin is
// accepted (an upgrade must not stop an install that boots today); the boot warns about it.
func parseRoleMap(raw []byte, bootstrapGroup string) (rolemap.Document, error) {
	obj, err := strictObject(raw, map[string]bool{"groups": true, "precedence": true})
	if err != nil {
		return rolemap.Document{}, err
	}
	groupsRaw, ok := obj["groups"]
	if !ok {
		return rolemap.Document{}, errors.New("groups required")
	}
	groups, err := strictStringMap(groupsRaw)
	if err != nil {
		return rolemap.Document{}, err
	}
	if len(groups) == 0 {
		return rolemap.Document{}, errors.New("groups must not be empty")
	}
	doc := rolemap.Document{Groups: groups}
	if p, ok := obj["precedence"]; ok {
		var list []string
		dec := json.NewDecoder(bytes.NewReader(p))
		if err := dec.Decode(&list); err != nil || list == nil {
			return rolemap.Document{}, errors.New("precedence must be a list of roles")
		}
		doc.Precedence = list
	}
	if err := doc.Validate(bootstrapGroup); err != nil && !errors.Is(err, rolemap.ErrNoAdmin) {
		return rolemap.Document{}, err
	}
	return doc, nil
}

// serviceAllowlistSchema is the v2 allowlist (CONTROL_API_SERVICE_ALLOWLIST_FILE, spec §3).
const serviceAllowlistSchema = "control-api-service-allowlist.v2"

// serviceAllowlist is the boot-validated allowlist: route groups of exact human-chain route
// templates, and exact SPIFFE IDs each with a service role and the groups it may reach.
type serviceAllowlist struct {
	// policy is the X.509-SVID policy for the service listener.
	policy svidauth.Policy
	groups map[string][]string
	// callers is keyed by the exact SPIFFE ID string.
	callers map[string]serviceGrant
}

// serviceGrant is one caller's role and its route templates (route -> the group granting it).
type serviceGrant struct {
	role   string
	groups []string
	routes map[string]string
	// relay holds the run routes of the reserved group agent-run-relay: only
	// relayGuard reads them, so serviceGuard never admits them on either listener.
	relay map[string]string
}

// routes is every route template named by any group, sorted.
func (a *serviceAllowlist) routes() []string {
	seen := map[string]bool{}
	var out []string
	for _, routes := range a.groups {
		for _, r := range routes {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	sort.Strings(out)
	return out
}

// routeGroup is the first group (sorted) naming route: the bounded metric label.
func (a *serviceAllowlist) routeGroup(route string) string {
	names := make([]string, 0, len(a.groups))
	for g := range a.groups {
		names = append(names, g)
	}
	sort.Strings(names)
	for _, g := range names {
		for _, r := range a.groups[g] {
			if r == route {
				return g
			}
		}
	}
	return "none"
}

// humanRouteTemplates are the route templates C1's inventory serves on the human chain.
func humanRouteTemplates() map[string]bool {
	out := map[string]bool{}
	for _, e := range mountInventory {
		if e.Chain != chainHuman {
			continue
		}
		for _, r := range e.Routes {
			out[r] = true
		}
	}
	return out
}

var (
	groupName   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	routeMethod = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE) /`)
)

// loadServiceAllowlist reads the v2 allowlist. The v1 flat map is refused (its only routes,
// the review gold routes, left with the data plane:).
func loadServiceAllowlist(path, environment string) (*serviceAllowlist, error) {
	raw, err := readBounded(path)
	if err != nil {
		return nil, errors.New("unreadable")
	}
	return parseServiceAllowlist(raw, environment)
}

func parseServiceAllowlist(raw []byte, environment string) (*serviceAllowlist, error) {
	top, err := strictObject(raw, nil)
	if err != nil {
		return nil, err
	}
	if _, ok := top["schema"]; !ok {
		return nil, errors.New("a v1 flat-map allowlist is not supported (the data plane is not in this build); use " + serviceAllowlistSchema)
	}
	return parseServiceAllowlistV2(raw)
}

func parseServiceAllowlistV2(raw []byte) (*serviceAllowlist, error) {
	top, err := strictObject(raw, map[string]bool{"schema": true, "trust_domain": true, "groups": true, "callers": true})
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"schema", "trust_domain", "groups", "callers"} {
		if _, ok := top[k]; !ok {
			return nil, fmt.Errorf("%s required", k)
		}
	}
	var schema, tdRaw string
	if json.Unmarshal(top["schema"], &schema) != nil || schema != serviceAllowlistSchema {
		return nil, errors.New("schema must be " + serviceAllowlistSchema)
	}
	if json.Unmarshal(top["trust_domain"], &tdRaw) != nil {
		return nil, errors.New("trust_domain must be a string")
	}
	td, err := spiffeid.TrustDomainFromString(tdRaw)
	if err != nil || td.IsZero() || td.String() != tdRaw {
		return nil, errors.New("trust_domain is not an exact SPIFFE trust domain")
	}
	known := humanRouteTemplates()
	groupsObj, err := strictObject(top["groups"], nil)
	if err != nil {
		return nil, fmt.Errorf("groups: %w", err)
	}
	if len(groupsObj) == 0 {
		return nil, errors.New("groups must not be empty")
	}
	a := &serviceAllowlist{groups: map[string][]string{}, callers: map[string]serviceGrant{}}
	for name, v := range groupsObj {
		if !groupName.MatchString(name) {
			return nil, fmt.Errorf("group %q: invalid name", name)
		}
		routes, err := strictStringList(v)
		if err != nil || len(routes) == 0 {
			return nil, fmt.Errorf("group %q: a non-empty list of route templates is required", name)
		}
		seen := map[string]bool{}
		for _, r := range routes {
			if seen[r] {
				return nil, fmt.Errorf("group %q: duplicate route %q", name, r)
			}
			seen[r] = true
			if !routeMethod.MatchString(r) || strings.Contains(r, "...") || strings.HasSuffix(r, "/") || !known[r] {
				return nil, fmt.Errorf("group %q: %q is not a route template served on the human chain", name, r)
			}
		}
		// the run routes only in the reserved group agent-run-relay, which names exactly them.
		if err := relayGroupRoutes(name, routes); err != nil {
			return nil, err
		}
		a.groups[name] = routes
	}
	callersObj, err := strictObject(top["callers"], nil)
	if err != nil {
		return nil, fmt.Errorf("callers: %w", err)
	}
	if len(callersObj) == 0 {
		return nil, errors.New("callers must not be empty")
	}
	exact := map[spiffeid.ID]svidauth.Caller{}
	relayCaller := "" // the one caller that holds agent-run-relay
	for idRaw, v := range callersObj {
		id, err := spiffeid.FromString(idRaw)
		if err != nil || id.String() != idRaw || id.Path() == "" {
			return nil, fmt.Errorf("%q is not an exact SPIFFE ID", idRaw)
		}
		if id.TrustDomain() != td {
			return nil, fmt.Errorf("%q is outside trust_domain", idRaw)
		}
		entry, err := strictObject(v, map[string]bool{"role": true, "groups": true})
		if err != nil {
			return nil, fmt.Errorf("caller %q: %w", idRaw, err)
		}
		var role string
		if r, ok := entry["role"]; !ok || json.Unmarshal(r, &role) != nil {
			return nil, fmt.Errorf("caller %q: role required", idRaw)
		}
		if _, ok := serviceRoles[role]; !ok {
			return nil, fmt.Errorf("caller %q: unknown service role %q", idRaw, role)
		}
		g, ok := entry["groups"]
		if !ok {
			return nil, fmt.Errorf("caller %q: groups required", idRaw)
		}
		groups, err := strictStringList(g)
		if err != nil || len(groups) == 0 {
			return nil, fmt.Errorf("caller %q: a non-empty list of groups is required", idRaw)
		}
		if role == agentRunRelayRole && (len(groups) != 1 || groups[0] != agentRunRelayGroup) {
			return nil, fmt.Errorf("caller %q: role %s holds only group %s", idRaw, agentRunRelayRole, agentRunRelayGroup)
		}
		grant := serviceGrant{role: role, groups: groups, routes: map[string]string{}, relay: map[string]string{}}
		for _, name := range groups {
			routes, ok := a.groups[name]
			if !ok {
				return nil, fmt.Errorf("caller %q: unknown group %q", idRaw, name)
			}
			// at most one caller relays (the chart's tool-gw).
			if name == agentRunRelayGroup {
				if relayCaller != "" {
					return nil, fmt.Errorf("caller %q: group %s is held by another caller: at most one caller may hold it", idRaw, agentRunRelayGroup)
				}
				relayCaller = idRaw
			}
			for _, r := range routes {
				if agentRunRelayRoutes[r] {
					grant.relay[r] = a.routeGroup(r) // relayGuard's only, never a service route
					continue
				}
				if _, dup := grant.routes[r]; !dup {
					grant.routes[r] = a.routeGroup(r)
				}
			}
		}
		a.callers[idRaw] = grant
		exact[id] = svidauth.Caller{Name: path.Base(id.Path()), Role: role, Groups: groups}
	}
	if a.policy, err = svidauth.NewPolicy(td, exact); err != nil {
		return nil, err
	}
	return a, nil
}

// strictStringList decodes a JSON array of strings (nothing else).
func strictStringList(raw json.RawMessage) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var list []string
	if err := dec.Decode(&list); err != nil || list == nil {
		return nil, errors.New("not a list of strings")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return list, nil
}
