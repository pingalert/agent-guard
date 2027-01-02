package main

// Demo composition completion (design-). Nine variables, each
// boot-validated and each composing one seam; with all of them unset the composition is
// unchanged:
//
//	CONTROL_API_PACKS_DEFAULT=enabled            missing tenant entitlement rows read as the install state
//	                                             (refused in staging and prod-saas)
//	CONTROL_API_RUNTIME=noop|script              started agent runs are driven by the runtime registry
//	CONTROL_API_RUNTIME_SCRIPT_FILE              the script adapter's script (must end succeeded or failed)
//	CONTROL_API_MODEL_GATEWAY_FILE               control-api-model-gateway.v1 (OpenAI-compatible upstreams)
//	CONTROL_API_MODEL_GATEWAY_MOCK=enabled       in-process mock-echo model (CONTROL_API_ENVIRONMENT=local only)
//	CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS    single-label plain-HTTP object-store hosts (local only)
//	CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE    PEM P-256 public key that verifies listing approvals
//	CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID      its key id (default sha256- + 32 hex of the SPKI DER)
//
// Every refusal names its variable and never prints file bytes.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"

	"github.com/pingalert/agent-guard/internal/adapters/runtime/script"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"

	"github.com/prometheus/client_golang/prometheus"
)

type completionConfig struct {
	packsDefault         bool
	runtime              string
	runtimeScript        script.Script
	gateway              *gatewayFile
	gatewayMock          bool
	objectPlainHTTPHosts []string
	marketplaceKeys      *marketplace.KeyRing
	marketplaceKeyID     string
}

var (
	// plainHTTPHost is object.serviceLabel (internal/shared/storage/object/s3.go).
	plainHTTPHost = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	// marketplaceKeyIDGrammar is marketplace's signing key id grammar (model.go).
	marketplaceKeyIDGrammar = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

const maxPlainHTTPHosts = 8

// loadCompletionConfig validates the nine completion variables against the rest of c.
func loadCompletionConfig(getenv func(string) string, c config) (completionConfig, error) {
	var out completionConfig
	// The mock and the plain-HTTP allowlist need CONTROL_API_ENVIRONMENT literally local: the
	// unset default does not count.
	literalLocal := getenv("CONTROL_API_ENVIRONMENT") == "local"

	switch getenv("CONTROL_API_PACKS_DEFAULT") {
	case "":
	case "enabled":
		if c.environment == "staging" || c.environment == "prod-saas" {
			return out, errors.New("CONTROL_API_PACKS_DEFAULT=enabled is refused in staging and prod-saas")
		}
		out.packsDefault = true
	default:
		return out, errors.New("CONTROL_API_PACKS_DEFAULT must be unset or enabled")
	}

	if err := loadRuntimeConfig(getenv, c, &out); err != nil {
		return out, err
	}

	switch getenv("CONTROL_API_MODEL_GATEWAY_MOCK") {
	case "":
	case "enabled":
		if !literalLocal {
			return out, errors.New("CONTROL_API_MODEL_GATEWAY_MOCK=enabled requires CONTROL_API_ENVIRONMENT=local")
		}
		out.gatewayMock = true
	default:
		return out, errors.New("CONTROL_API_MODEL_GATEWAY_MOCK must be unset or enabled")
	}
	if path := getenv("CONTROL_API_MODEL_GATEWAY_FILE"); path != "" {
		raw, err := readBounded(path)
		if err != nil {
			return out, errors.New("CONTROL_API_MODEL_GATEWAY_FILE unreadable")
		}
		gw, err := parseGatewayFile(raw, c.environment == "local" || c.environment == "ci")
		if err != nil {
			return out, fmt.Errorf("CONTROL_API_MODEL_GATEWAY_FILE: %w", err)
		}
		out.gateway = gw
	}
	if out.gateway != nil || out.gatewayMock {
		if c.valkeyAddr == "" {
			return out, errors.New("a configured model gateway requires CONTROL_API_VALKEY_ADDR (the tenant budget)")
		}
		if c.objectEndpoint == "" || c.objectBucket == "" || c.objectAccess == "" || c.objectSecret == "" {
			return out, errors.New("a configured model gateway requires OBJECT_STORE_ENDPOINT, OBJECT_STORE_BUCKET, " +
				"OBJECT_STORE_ACCESS_KEY_FILE and OBJECT_STORE_SECRET_KEY_FILE (the prompts)")
		}
		if c.valkeyPassword == "" && c.environment != "local" {
			return out, errors.New("a configured model gateway requires a non-empty CONTROL_API_VALKEY_PASSWORD_FILE outside local")
		}
	}

	if raw := getenv("CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS"); raw != "" {
		if !literalLocal {
			return out, errors.New("CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS requires CONTROL_API_ENVIRONMENT=local")
		}
		if c.objectEndpoint == "" {
			return out, errors.New("CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS requires OBJECT_STORE_ENDPOINT")
		}
		hosts := strings.Split(raw, ",")
		if len(hosts) > maxPlainHTTPHosts {
			return out, errors.New("CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS allows at most 8 hosts")
		}
		seen := map[string]bool{}
		for _, h := range hosts {
			if !plainHTTPHost.MatchString(h) || net.ParseIP(h) != nil || strings.Contains(h, "metadata") || seen[h] {
				return out, errors.New("CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS must list distinct single DNS labels (no IPs, no metadata hosts)")
			}
			seen[h] = true
		}
		out.objectPlainHTTPHosts = hosts
	}

	keyFile, keyID := getenv("CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE"), getenv("CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID")
	if keyFile == "" {
		if keyID != "" {
			return out, errors.New("CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID is set but CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE is not")
		}
		return out, nil
	}
	raw, err := readBounded(keyFile)
	if err != nil {
		return out, errors.New("CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE unreadable")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return out, errors.New("CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE must hold one PEM PUBLIC KEY")
	}
	if keyID == "" {
		sum := sha256.Sum256(block.Bytes)
		keyID = "sha256-" + hex.EncodeToString(sum[:])[:32]
	} else if !marketplaceKeyIDGrammar.MatchString(keyID) {
		return out, errors.New("CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID must match ^[a-z0-9][a-z0-9._-]{0,63}$")
	}
	ring, err := marketplace.NewKeyRing(map[string]string{keyID: string(raw)})
	if err != nil {
		return out, errors.New("CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE is not an ECDSA P-256 public key")
	}
	out.marketplaceKeys, out.marketplaceKeyID = ring, keyID
	return out, nil
}

// loadRuntimeConfig reads CONTROL_API_RUNTIME and CONTROL_API_RUNTIME_SCRIPT_FILE.
func loadRuntimeConfig(getenv func(string) string, c config, out *completionConfig) error {
	name, file := getenv("CONTROL_API_RUNTIME"), getenv("CONTROL_API_RUNTIME_SCRIPT_FILE")
	switch name {
	case "", "noop", "script":
	default:
		return errors.New("CONTROL_API_RUNTIME must be unset, noop or script")
	}
	if file != "" && name != "script" {
		return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE is set but CONTROL_API_RUNTIME is not script")
	}
	if name == "" {
		return nil
	}
	if c.databaseURLFile == "" {
		return errors.New("CONTROL_API_RUNTIME requires CONTROL_API_DATABASE_URL_FILE (runs are persisted)")
	}
	if name == "noop" && c.environment != "local" && c.environment != "ci" {
		return errors.New("CONTROL_API_RUNTIME=noop is allowed only in local and ci (a noop run never ends)")
	}
	if name == "script" {
		if file == "" {
			return errors.New("CONTROL_API_RUNTIME=script requires CONTROL_API_RUNTIME_SCRIPT_FILE")
		}
		raw, err := readBounded(file)
		if err != nil {
			return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE unreadable")
		}
		if _, err = strictObject(raw, map[string]bool{"script": true}); err != nil {
			return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE must be a strict JSON object with one script member")
		}
		s, err := script.ParseFixture(raw)
		if err != nil {
			return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE is not a valid runtime script")
		}
		if len(s.Steps) == 0 {
			return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE needs at least one step")
		}
		for _, step := range s.Steps {
			if step.Type == runtime.EventAwaitingInput {
				return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE may not wait for input (there is no resume route)")
			}
		}
		if last := s.Steps[len(s.Steps)-1].Type; last != runtime.EventSucceeded && last != runtime.EventFailed {
			return errors.New("CONTROL_API_RUNTIME_SCRIPT_FILE must end with run.succeeded or run.failed")
		}
		out.runtimeScript = s
	}
	out.runtime = name
	return nil
}

// completionMetrics are the metrics on the control-api registry.
type completionMetrics struct {
	runtimeHandoffs *prometheus.CounterVec
	runtimeEvents   *prometheus.CounterVec
	runtimeEndWatch *prometheus.CounterVec
	runtimeLeases   *prometheus.CounterVec
	runtimeReclaims *prometheus.CounterVec
	runtimeTaint    *prometheus.CounterVec
	identityAudit   *prometheus.CounterVec
	loginRecords    *prometheus.CounterVec
	packsDefault    prometheus.Gauge
}

// registerCompletionMetrics registers (once per registry) and pre-initialises the completion
// metrics; a registry that already holds them is reused.
func (d *deps) registerCompletionMetrics() error {
	if d.completionMetrics != nil {
		return nil
	}
	if d.metrics == nil {
		d.metrics = newCompositionMetrics()
	}
	reg := d.metrics.registry
	m := &completionMetrics{
		runtimeHandoffs: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_handoffs_total",
			Help: "Started agent runs handed to the runtime registry, by result."}, []string{"result"}),
		runtimeEvents: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_events_total",
			Help: "Runtime events of supervised agent runs recorded in agent_run_events, by result."}, []string{"result"}),
		runtimeEndWatch: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_end_watch_total",
			Help: "Supervised agent runs found ended elsewhere and stopped here, failed stops and failed state reads, by result."}, []string{"result"}),
		runtimeLeases: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_leases_total",
			Help: "Supervision leases of agent runs claimed, refused, failed, lost to another replica and fenced, by result."}, []string{"result"}),
		runtimeReclaims: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_reclaims_total",
			Help: "Agent runs whose supervision lease expired, ended here or left to another replica, by result."}, []string{"result"}),
		runtimeTaint: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_runtime_taint_total",
			Help: "Supervised agent runs marked taint_lost here, failed marks, runs revived after a resume and failed revives, by result."}, []string{"result"}),
		identityAudit: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_identity_audit_total",
			Help: "Login, logout and session-expiry audit appends, by result."}, []string{"result"}),
		loginRecords: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_login_records_total",
			Help: "Sign-ins whose principal was recorded (ok), was recorded under another id than the session store held (differs), or that were refused without a record (failed)."}, []string{"result"}),
		packsDefault: prometheus.NewGauge(prometheus.GaugeOpts{Name: "control_api_packs_default_enabled",
			Help: "1 when CONTROL_API_PACKS_DEFAULT=enabled reads a missing tenant entitlements row as the install state."}),
	}
	register := func(c prometheus.Collector) (prometheus.Collector, error) {
		if err := reg.Register(c); err != nil {
			var already prometheus.AlreadyRegisteredError
			if errors.As(err, &already) {
				return already.ExistingCollector, nil
			}
			return nil, err
		}
		return c, nil
	}
	c, err := register(m.runtimeHandoffs)
	if err != nil {
		return err
	}
	m.runtimeHandoffs = c.(*prometheus.CounterVec)
	if c, err = register(m.runtimeEvents); err != nil {
		return err
	}
	m.runtimeEvents = c.(*prometheus.CounterVec)
	if c, err = register(m.runtimeEndWatch); err != nil {
		return err
	}
	m.runtimeEndWatch = c.(*prometheus.CounterVec)
	if c, err = register(m.runtimeLeases); err != nil {
		return err
	}
	m.runtimeLeases = c.(*prometheus.CounterVec)
	if c, err = register(m.runtimeReclaims); err != nil {
		return err
	}
	m.runtimeReclaims = c.(*prometheus.CounterVec)
	if c, err = register(m.runtimeTaint); err != nil {
		return err
	}
	m.runtimeTaint = c.(*prometheus.CounterVec)
	if c, err = register(m.identityAudit); err != nil {
		return err
	}
	m.identityAudit = c.(*prometheus.CounterVec)
	if c, err = register(m.loginRecords); err != nil {
		return err
	}
	m.loginRecords = c.(*prometheus.CounterVec)
	if c, err = register(m.packsDefault); err != nil {
		return err
	}
	m.packsDefault = c.(prometheus.Gauge)
	depth := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "control_api_runtime_queue_depth", Help: "Started agent runs queued for the runtime registry."},
		func() float64 {
			if d.runtime == nil {
				return 0
			}
			return float64(d.runtime.consumer.Depth())
		})
	if _, err = register(depth); err != nil {
		return err
	}
	for _, r := range runtime.ConsumerResults {
		m.runtimeHandoffs.WithLabelValues(r)
	}
	for _, r := range runtime.RecordResults {
		m.runtimeEvents.WithLabelValues(r)
	}
	for _, r := range runtime.EndWatchResults {
		m.runtimeEndWatch.WithLabelValues(r)
	}
	for _, r := range runtime.LeaseResults {
		m.runtimeLeases.WithLabelValues(r)
	}
	for _, r := range runtime.ReclaimResults {
		m.runtimeReclaims.WithLabelValues(r)
	}
	for _, r := range runtime.TaintResults {
		m.runtimeTaint.WithLabelValues(r)
	}
	for _, r := range []string{"ok", "failed"} {
		m.identityAudit.WithLabelValues(r)
	}
	for _, r := range identity.LoginRecordResults {
		m.loginRecords.WithLabelValues(r)
	}
	d.completionMetrics = m
	return nil
}

// composeCompletion composes the completion seams (called by newBoot immediately before
// compose): the packs default, the model gateway and the runtime registry.
func (d *deps) composeCompletion(b *boot) error {
	if err := d.registerCompletionMetrics(); err != nil {
		return err
	}
	cfg := d.cfg.completion
	packs := "off"
	if cfg.packsDefault {
		d.ents = entitlement.NewPostgres(d.db, nil, nil, d.install, entitlement.MissingRowEnabled())
		d.completionMetrics.packsDefault.Set(1)
		packs = "on"
	}
	if err := d.composeModelGateway(); err != nil {
		return err
	}
	if err := d.composeRuntime(b); err != nil {
		return err
	}
	runtimeName, gateway, keyID := "off", "off", "off"
	if d.runtime != nil {
		runtimeName = d.runtime.name
	}
	switch {
	case cfg.gateway != nil && cfg.gatewayMock:
		gateway = "file+mock"
	case cfg.gateway != nil:
		gateway = "file"
	case cfg.gatewayMock:
		gateway = "mock"
	}
	if cfg.marketplaceKeys != nil {
		keyID = cfg.marketplaceKeyID
	}
	log.Printf("control-api completion packs_default=%s runtime=%s model_gateway=%s marketplace_key_id=%s", packs, runtimeName, gateway, keyID)
	return nil
}

// marketplaceOptions are the marketplace service options: the pack gate, plus the configured
// verifier (unset: every approval stays 412 untrusted key).
func (d *deps) marketplaceOptions() []marketplace.Option {
	opts := []marketplace.Option{marketplace.WithPack(d.packOn(marketplace.Pack))}
	if ring := d.cfg.completion.marketplaceKeys; ring != nil {
		opts = append(opts, marketplace.WithVerifier(ring))
	}
	return opts
}
