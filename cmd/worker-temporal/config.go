package main

// Worker configuration. Everything comes from the environment the chart renders
// (deploy/helm/platform/templates/worker-temporal.yaml); secrets are read from mounted files.
//
// Production plugins are opt-in by name: a plugin is registered only when its
// workflow is listed in TEMPORAL_WORKFLOWS (the chart's temporal.worker.workflows), and then
// its dependencies are mandatory — anything missing or invalid is a start error, so the worker
// never polls half-configured:
//
//	agp.hybrid.HybridRetentionWorkflow         WORKER_DATABASE_URL_FILE (+ optional HYBRID_WORK_RETENTION)
//	agp.identity.HITLApprovalWorkflow          WORKER_DATABASE_URL_FILE, WORKER_S3_*, WORKER_HITL_TOKEN_KEY_FILE,
//	                                            WORKER_HITL_TOOLGW_URL, WORKER_VALKEY_ADDR,
//	                                            WORKER_VALKEY_PASSWORD_FILE (governance.go)
//	agp.identity.MakerCheckerWorkflow          WORKER_DATABASE_URL_FILE (+ optional WORKER_MAKER_CHECKER_FILE;
//	                                            executor: WORKER_KILL_* with WORKER_VALKEY_*; governance.go)
//	agp.identity.DeprovisionCascadeWorkflow    WORKER_DATABASE_URL_FILE, WORKER_DEPROVISION_EVIDENCE_KEY_FILE and
//	agp.identity.DeprovisionSweepWorkflow      WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE (both required outside local;
//	                                            requested together; deprovision.go); sponsor kills
//: WORKER_KILL_* with WORKER_VALKEY_*, optional (without
//	                                            them sponsorless agents stay suspended, with a WARN)
//
// With WORKER_VALKEY_ADDR, WORKER_VALKEY_USERNAME, _TLS (enabled|disabled), _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE
// configure the one shared Valkey client of the token store and the kill publisher (governance.go,
// docs/operator/valkey-tls.md); like WORKER_VALKEY_ADDR they are stray without a workflow that uses Valkey.
//
// The data plane is not in this build: its workflows (dataPlaneWorkflows) and
// settings (workerDataPlaneSettings) refuse start, naming themselves. Any other unknown workflow
// name keeps the Supervisor's ErrUnknownWorkflow.
//
// CONTROL_API_PACKS_DEFAULT: the control-api flag, read here too so one
// demo setting drives both processes. "" keeps a missing tenant entitlements row off; "enabled"
// reads a missing row as on for every per-tenant pack check of every plugin (an explicit off or
// licensed row stays off). Any other value, or "enabled" in staging or prod-saas, is a start error.
//
// WORKER_DATABASE_URL_FILE  file holding the tenancy_app (RLS-bound) Postgres DSN
// WORKER_S3_ENDPOINT, WORKER_S3_BUCKET, WORKER_S3_REGION, WORKER_S3_PLAIN_HTTP_HOST,
// WORKER_S3_ACCESS_KEY_FILE, WORKER_S3_SECRET_KEY_FILE   tenant ObjectStore (HITL argument objects)
//
// Later plugins add their requested name to productionWorkflows and their settings to
// pluginConfig/loadPluginConfig, plus the chart's $production line
// (TestChartCatalogMatchesRegistry).
//
// the agent ClusterSPIFFEID writer is not a workflow; it is a
// ticker in this process (spire_entries.go), configured by:
//
//	SPIRE_ENTRIES_ENABLED                 "true" runs the writer; "" or "false" does not
//	SPIRE_ENTRIES_TENANT_NAMESPACES_FILE  closed tenant_id -> runtime namespace JSON map (boot-validated)
//	SPIRE_ENTRIES_RELEASE_NAMESPACE       the platform namespace (never a tenant runtime namespace)
//	SPIRE_ENTRIES_INTERVAL                tick period, default 60s, bounded 15s..10m
//	SPIRE_ENTRIES_KUBE_CA_FILE            API server CA (kube-root-ca.crt), default /var/run/agent-guard/kube-ca/ca.crt
//	SPIRE_ENTRIES_KUBE_TOKEN_FILE         projected SA token, default /var/run/agent-guard/kube-token/token
//	WORKER_DATABASE_URL_FILE              the tenancy_app DSN (the agent registry is read under RLS)

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/spireentries"
)

const defaultTaskQueue = "platform-workflows"

type config struct {
	environment, namespace, frontend, taskQueue, entitlementsFile, healthAddr string
	workflows                                                                 []string
	// packsDefault reads a missing tenant entitlements row as enabled (CONTROL_API_PACKS_DEFAULT).
	packsDefault bool
	interval     time.Duration
	plugins      pluginConfig
	spireEntries spireEntriesConfig
}

// dataPlaneWorkflows are the data plane's workflow names (literal: their packages leave with it,
//); a TEMPORAL_WORKFLOWS entry naming one refuses start.
var dataPlaneWorkflows = []string{
	"dep.core.PublishDatasetWorkflow",
	"dep.studio.ReviewWorkflow",
	"dep.studio.ReviewWorkflowFake",
	"dep.promotion.QualificationExpiryWorkflow",
	"eval.EvalParent",
	"eval.EvalChild",
}

// workerDataPlaneSettings are the data plane's worker settings: each refuses start when set
// (non-empty), naming itself. Nothing else reads them.
var workerDataPlaneSettings = []string{
	"TEMPORAL_EVAL", "TEMPORAL_FIXTURES",
	"REVIEW_API_URL", "REVIEW_PLAIN_HTTP_HOST", "REVIEW_SERVICE_CREDENTIAL", "REVIEW_SPIFFE_SOCKET", "REVIEW_API_SPIFFE_ID",
	"EVAL_DATABASE_URL_FILE", "EVAL_S3_ENDPOINT", "EVAL_S3_BUCKET", "EVAL_S3_REGION", "EVAL_S3_PLAIN_HTTP_HOST",
	"EVAL_S3_ACCESS_KEY_FILE", "EVAL_S3_SECRET_KEY_FILE",
	"WORKER_QUALIFICATION_ATTESTATION_SEED_FILE", "WORKER_QUALIFICATION_ATTESTATION_KEYRING_FILE", "WORKER_QUALIFICATION_ATTESTATION_ISSUER",
}

// objectStoreConfig is the tenant ObjectStore the HITL plugin reads argument objects from.
type objectStoreConfig struct {
	endpoint, bucket, region, plainHTTPHost, accessKeyFile, secretKeyFile string
}

// pluginConfig is the production plugins' configuration (see the file comment).
type pluginConfig struct {
	retention       bool
	hitl, sod       bool
	governance      governanceConfig
	databaseURLFile string
	objects         objectStoreConfig
	// the deprovision cascade and sweep (requested together) and their evidence key.
	deprovisionCascade, deprovisionSweep bool
	deprovision                          deprovisionConfig
}

func (p pluginConfig) any() bool {
	return p.retention || p.hitl || p.sod || p.deprovisionCascade || p.deprovisionSweep
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func localOrCI(environment string) bool { return environment == "local" || environment == "ci" }

func loadConfig() (config, error) {
	c := config{
		environment:      os.Getenv("TEMPORAL_ENVIRONMENT"),
		frontend:         os.Getenv("TEMPORAL_FRONTEND_ADDRESS"),
		taskQueue:        env("TEMPORAL_TASK_QUEUE", defaultTaskQueue),
		entitlementsFile: os.Getenv("PLATFORM_ENTITLEMENTS_FILE"),
		healthAddr:       env("WORKER_HEALTH_ADDR", "0.0.0.0:8081"),
	}
	for _, name := range workerDataPlaneSettings {
		if os.Getenv(name) != "" {
			return c, fmt.Errorf("%s is set, but the data plane is not in this build: unset it", name)
		}
	}
	ns, err := exectemporal.NamespaceFor(c.environment)
	if err != nil {
		return c, err
	}
	c.namespace = ns
	if host, port, err := net.SplitHostPort(c.frontend); err != nil || host == "" || port == "" {
		return c, errors.New("TEMPORAL_FRONTEND_ADDRESS must be host:port")
	}
	if c.entitlementsFile == "" {
		return c, errors.New("PLATFORM_ENTITLEMENTS_FILE required")
	}
	if raw := os.Getenv("TEMPORAL_WORKFLOWS"); raw != "" {
		c.workflows = strings.Split(raw, ",")
	}
	for _, name := range c.workflows {
		for _, refused := range dataPlaneWorkflows {
			if name == refused {
				return c, fmt.Errorf("TEMPORAL_WORKFLOWS names %s, but the data plane is not in this build: remove it", name)
			}
		}
	}
	switch os.Getenv("CONTROL_API_PACKS_DEFAULT") {
	case "":
	case "enabled":
		if c.environment == "staging" || c.environment == "prod-saas" {
			return c, errors.New("CONTROL_API_PACKS_DEFAULT=enabled is refused in staging and prod-saas")
		}
		c.packsDefault = true
	default:
		return c, errors.New("CONTROL_API_PACKS_DEFAULT must be empty or enabled")
	}
	c.interval, err = time.ParseDuration(env("TEMPORAL_RECONCILE_INTERVAL", "10s"))
	if err != nil || c.interval < time.Second || c.interval > 5*time.Minute {
		return c, errors.New("TEMPORAL_RECONCILE_INTERVAL must be between 1s and 5m")
	}
	return c, nil
}

// loadPluginConfig selects the production plugins whose workflows c.workflows requests and
// validates their non-secret settings (secret files are read by buildPluginDeps). It is not run
// for `bootstrap`, which registers the namespace only.
func loadPluginConfig(c config) (pluginConfig, error) {
	var p pluginConfig
	for _, name := range c.workflows {
		switch name {
		case hybridretention.WorkflowName:
			p.retention = true
		case hitlwf.WorkflowName:
			p.hitl = true
		case sodwf.WorkflowName:
			p.sod = true
		case deprovisionwf.CascadeWorkflowName:
			p.deprovisionCascade = true
		case deprovisionwf.SweeperWorkflowName:
			p.deprovisionSweep = true
		}
	}
	// Local-only settings are refused before anything else is read (hitl_local_issuer.go).
	if err := hitlLocalIssuerPrecheck(c, p); err != nil {
		return p, err
	}
	// The deprovision workflows come together; their evidence settings are stray without them.
	if err := deprovisionPrecheck(p); err != nil {
		return p, err
	}
	if !p.any() {
		// Governance settings without their workflow are refused even with nothing requested.
		return p, governanceStray(p)
	}
	if p.databaseURLFile = os.Getenv("WORKER_DATABASE_URL_FILE"); p.databaseURLFile == "" {
		return p, errors.New("WORKER_DATABASE_URL_FILE required by the requested workflows")
	}
	if p.hitl {
		p.objects = objectStoreConfig{
			endpoint: os.Getenv("WORKER_S3_ENDPOINT"), bucket: os.Getenv("WORKER_S3_BUCKET"), region: os.Getenv("WORKER_S3_REGION"),
			plainHTTPHost: os.Getenv("WORKER_S3_PLAIN_HTTP_HOST"),
			accessKeyFile: os.Getenv("WORKER_S3_ACCESS_KEY_FILE"), secretKeyFile: os.Getenv("WORKER_S3_SECRET_KEY_FILE"),
		}
		if p.objects.endpoint == "" || p.objects.bucket == "" || p.objects.accessKeyFile == "" || p.objects.secretKeyFile == "" {
			return p, errors.New("WORKER_S3_ENDPOINT, WORKER_S3_BUCKET, WORKER_S3_ACCESS_KEY_FILE and WORKER_S3_SECRET_KEY_FILE required by " + hitlwf.WorkflowName)
		}
	}
	var err error
	if p.governance, err = loadGovernanceConfig(c, p); err != nil {
		return p, err
	}
	if p.deprovision, err = loadDeprovisionConfig(c, p); err != nil {
		return p, err
	}
	return p, nil
}

func readSecretFile(env string) (string, error) {
	path := os.Getenv(env)
	if path == "" {
		return "", fmt.Errorf("%s is not set", env)
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- path comes from an operator-set *_FILE env var in the pod spec, not request input
	if err != nil {
		return "", fmt.Errorf("%s unreadable", env)
	}
	return strings.TrimSpace(string(b)), nil
}

// spireEntriesConfig is the agent ClusterSPIFFEID writer's configuration.
type spireEntriesConfig struct {
	enabled                            bool
	namespaces                         spireentries.NamespaceMap
	cfg                                spireentries.Config
	interval                           time.Duration
	caFile, tokenFile, databaseURLFile string
}

const (
	defaultKubeCAFile    = "/var/run/agent-guard/kube-ca/ca.crt"
	defaultKubeTokenFile = "/var/run/agent-guard/kube-token/token"
	// The default automounted token path is refused: the writer uses only the projected token.
	automountTokenDir = "/var/run/secrets/kubernetes.io/"
)

// loadSpireEntriesConfig validates the writer settings; any error is a start error, so the
// writer never runs half-configured. The namespace map is boot-validated here (a namespace
// shared by two tenants or a reserved namespace fails the start).
func loadSpireEntriesConfig() (spireEntriesConfig, error) {
	var s spireEntriesConfig
	switch os.Getenv("SPIRE_ENTRIES_ENABLED") {
	case "", "false":
		return s, nil
	case "true":
		s.enabled = true
	default:
		return s, errors.New("SPIRE_ENTRIES_ENABLED must be true or false")
	}
	s.cfg.ReleaseNamespace = os.Getenv("SPIRE_ENTRIES_RELEASE_NAMESPACE")
	if s.cfg.ReleaseNamespace == "" {
		return s, errors.New("SPIRE_ENTRIES_RELEASE_NAMESPACE required")
	}
	mapFile := os.Getenv("SPIRE_ENTRIES_TENANT_NAMESPACES_FILE")
	if mapFile == "" {
		return s, errors.New("SPIRE_ENTRIES_TENANT_NAMESPACES_FILE required")
	}
	raw, err := os.ReadFile(mapFile) // #nosec G304 G703 -- operator-set *_FILE path from the pod spec, not request input
	if err != nil {
		return s, errors.New("SPIRE_ENTRIES_TENANT_NAMESPACES_FILE unreadable")
	}
	if s.namespaces, err = spireentries.ParseNamespaceMap(raw, s.cfg); err != nil {
		return s, fmt.Errorf("SPIRE_ENTRIES_TENANT_NAMESPACES_FILE: %w", err)
	}
	s.interval, err = time.ParseDuration(env("SPIRE_ENTRIES_INTERVAL", "60s"))
	if err != nil || s.interval < 15*time.Second || s.interval > 10*time.Minute {
		return s, errors.New("SPIRE_ENTRIES_INTERVAL must be between 15s and 10m")
	}
	s.caFile = env("SPIRE_ENTRIES_KUBE_CA_FILE", defaultKubeCAFile)
	s.tokenFile = env("SPIRE_ENTRIES_KUBE_TOKEN_FILE", defaultKubeTokenFile)
	if !strings.HasPrefix(s.caFile, "/") || !strings.HasPrefix(s.tokenFile, "/") {
		return s, errors.New("SPIRE_ENTRIES_KUBE_CA_FILE and SPIRE_ENTRIES_KUBE_TOKEN_FILE must be absolute paths")
	}
	if strings.HasPrefix(s.tokenFile, automountTokenDir) {
		return s, errors.New("SPIRE_ENTRIES_KUBE_TOKEN_FILE must be the projected token, not the automounted one")
	}
	if s.databaseURLFile = os.Getenv("WORKER_DATABASE_URL_FILE"); s.databaseURLFile == "" {
		return s, errors.New("WORKER_DATABASE_URL_FILE required by the SPIRE entries writer")
	}
	return s, nil
}
