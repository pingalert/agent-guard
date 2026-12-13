package main

// Governance waits. control-api starts agp.identity.HITLApprovalWorkflow and
// agp.identity.MakerCheckerWorkflow on TEMPORAL_TASK_QUEUE (default platform-workflows); this
// worker registers them, when requested by name in TEMPORAL_WORKFLOWS, with their real
// activities (internal/modules/governance/hitl and sod WorkflowActivities). The activities run
// as local activities of the workflow, so nothing is registered on the Supervisor's workers.
//
//	agp.identity.HITLApprovalWorkflow   WORKER_DATABASE_URL_FILE, WORKER_S3_* (the stored
//	                                    invocation), WORKER_HITL_TOKEN_KEY_FILE (the one-shot
//	                                    token HMAC key, shared with tool-gw), WORKER_VALKEY_ADDR,
//	                                    WORKER_VALKEY_PASSWORD_FILE (the token store, shared with
//	                                    tool-gw), WORKER_HITL_TOOLGW_URL (.../v1/tool-gateway/invoke)
//	agp.identity.MakerCheckerWorkflow   WORKER_DATABASE_URL_FILE (+ optional
//	                                    WORKER_MAKER_CHECKER_FILE, the break-glass cap fragment)
//
// Approved maker-checker changes run in process (coordinator ruling 1): policy_change inside
// the sod service and kill_recovery through kill.Service Acknowledge then Reenable, with the
// fixed operator service actor sodExecutorPrincipal. The kill-recovery executor is composed
// only when its configuration is present (absent: those changes end execution_state=failed with
// their audit row). The qualification_override executor left with the data plane:
// its WORKER_QUALIFICATION_ATTESTATION_* settings refuse start (config.go).
//
//	kill_recovery           WORKER_KILL_SIGNING_KEY_FILE (control-api's P-256 key),
//	                        WORKER_KILL_KEY_ID, WORKER_KILL_FALLBACK_DIR, WORKER_KILL_TTL_SECONDS
//	                        (1..30, default 30), WORKER_VALKEY_ADDR, WORKER_VALKEY_PASSWORD_FILE
//
// An approved policy_change with target policy_overlay (the Policy Studio) is published
// here, in process, in the change request's execute transaction: policystudio.Publisher signs
// the tenant's next policy version with the P-256 key of WORKER_POLICY_SIGNING_KEY_FILE (one
// PKCS#8 or SEC 1 PEM block; the key id is derived from the key). This is the only process that
// holds that private key. Unset, the publisher is still composed and refuses every publish
// (signing_unavailable): the change ends execution_state=failed, the draft is reopened and no
// version is written. WORKER_POLICY_PUBLIC_KEY_FILE is the installation's policy public
// keys, the same one to eight PKIX PEM blocks as CONTROL_API_POLICY_PUBLIC_KEY_FILE and
// TOOLGW_POLICY_PUBLIC_KEY_FILE, and must hold the signing key's public half: with it the
// publisher verifies the signature of every stored version it checks (the current version and a
// rollback's source), whatever key signed it. Without it (a WARN at start) a version signed with
// a key the worker does not hold is held to its digests only. It is a start error without the
// signing key.
//
// Every incomplete or malformed setting, and every governance setting set while its workflow
// is not requested, is a start error naming the variable; no error carries file bytes.
//
// The resumed Tool Gateway call is sent only in local and ci (hitlGatewayAuthorizer): tool-gw
// admits agent SVIDs only and the worker has none, so elsewhere an approved call is minted,
// revoked and finished resume_failed with its audit row (coordinator ruling 2). The local demo
// can give the worker the local issuer's key (WORKER_HITL_LOCAL_ISSUER_KEY_FILE with
// WORKER_HITL_SPIFFE_TRUST_DOMAIN and WORKER_HITL_SPIFFE_JWT_ISSUER; TEMPORAL_ENVIRONMENT=local
// only, a start error anywhere else): the resumed call of an approval an agent filed then
// carries a 60 s SVID of that agent; any other approval's does not (hitl_local_issuer.go).

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// sodExecutorPrincipal is the fixed service principal the in-process executors act as. It is
	// distinct from the sod workflow principal (…4172) and from every human checker, so the kill
	// operator rule still applies.
	sodExecutorPrincipal = "00000000-0000-7000-8000-000000004173"
	// sodExecutorRole is a kill operator.
	sodExecutorRole = "operator"
	// maxSecretFileBytes bounds every governance file read (64 KiB).
	maxSecretFileBytes = 64 << 10
	// minTokenKeyBytes is the HMAC key floor hitl.Tokens and tool-gw enforce.
	minTokenKeyBytes = 32
	// defaultKillTTLSeconds is the kill snapshot TTL when WORKER_KILL_TTL_SECONDS is unset.
	defaultKillTTLSeconds = 30
	// toolGatewayTimeout bounds one resumed Tool Gateway call.
	toolGatewayTimeout = 30 * time.Second
)

// Governance variables, by the workflow that may read them (stray settings are refused).
var (
	hitlVariables = []string{"WORKER_HITL_TOKEN_KEY_FILE", "WORKER_HITL_TOOLGW_URL"}
	// sodVariables are the maker-checker workflow's settings, the kill settings included (its kill-recovery
	// executor reads them); since the kill names are checked against killUsers, the rest against the
	// maker-checker workflow (governanceStray).
	sodVariables = []string{
		"WORKER_MAKER_CHECKER_FILE",
		"WORKER_KILL_SIGNING_KEY_FILE", "WORKER_KILL_KEY_ID", "WORKER_KILL_FALLBACK_DIR", "WORKER_KILL_TTL_SECONDS",
		"WORKER_POLICY_SIGNING_KEY_FILE", "WORKER_POLICY_PUBLIC_KEY_FILE",
	}
	// killVariables serve the maker-checker kill-recovery executor and the deprovision sponsor kills
	// (killUsers).
	killVariables   = []string{"WORKER_KILL_SIGNING_KEY_FILE", "WORKER_KILL_KEY_ID", "WORKER_KILL_FALLBACK_DIR", "WORKER_KILL_TTL_SECONDS"}
	valkeyVariables = []string{"WORKER_VALKEY_ADDR", "WORKER_VALKEY_PASSWORD_FILE", "WORKER_VALKEY_USERNAME", "WORKER_VALKEY_TLS",
		"WORKER_VALKEY_TLS_CA_FILE", "WORKER_VALKEY_TLS_SERVER_NAME", "WORKER_VALKEY_POOL_SIZE"}
)

var (
	// errNoToolGatewayIdentity: outside local/ci the worker has no caller identity tool-gw admits,
	// so no resumed request is sent (the resume ends failed, token revoked).
	errNoToolGatewayIdentity = errors.New("hitl resume: no Tool Gateway caller identity for the worker")

	killTTLPattern = regexp.MustCompile(`^[1-9][0-9]?$`)
)

// governanceConfig is the validated governance configuration (paths and plain settings only;
// secret bytes are read again when the dependencies are built).
type governanceConfig struct {
	tokenKeyFile, toolGatewayURL    string
	valkeyAddr, valkeyPasswordFile  string
	valkey                          valkey.Options // WORKER_VALKEY_USERNAME, _TLS*, _POOL_SIZE
	capFile                         string
	kill                            bool
	killKeyFile, killKeyID, killDir string
	killTTL                         time.Duration
	// localIssuer is the local resume credential (hitl_local_issuer.go; zero: none).
	localIssuer hitlLocalIssuerConfig
	// policySigning: WORKER_POLICY_SIGNING_KEY_FILE is set and holds a usable key.
	policySigning bool
	// policyKeyring: WORKER_POLICY_PUBLIC_KEY_FILE is set, valid and holds the signing key.
	policyKeyring bool
}

// killUsers: the kill settings serve the maker-checker kill-recovery executor and the deprovision sponsor kills.
func killUsers(p pluginConfig) bool {
	if p.deprovisionCascade {
		return true
	}
	return p.sod
}

// governanceStray refuses every governance variable set while its workflow is not requested
// (no silently ignored credential or setting). WORKER_KILL_* is stray unless the maker-checker
// or the deprovision workflows are requested (killUsers); WORKER_VALKEY_* unless the HITL
// workflow or a kill user is; with a kill user alone it is refused by loadGovernanceConfig
// unless the kill settings use it.
func governanceStray(p pluginConfig) error {
	check := func(names []string, requested bool, workflow string) error {
		if requested {
			return nil
		}
		for _, name := range names {
			if os.Getenv(name) != "" {
				return fmt.Errorf("%s is set but %s is not requested in TEMPORAL_WORKFLOWS", name, workflow)
			}
		}
		return nil
	}
	if err := check(hitlVariables, p.hitl, hitlwf.WorkflowName); err != nil {
		return err
	}
	if err := check(valkeyVariables, p.hitl || killUsers(p), hitlwf.WorkflowName+", "+sodwf.WorkflowName+" or "+deprovisionwf.CascadeWorkflowName); err != nil {
		return err
	}
	if err := check(killVariables, killUsers(p), sodwf.WorkflowName+" or "+deprovisionwf.CascadeWorkflowName); err != nil {
		return err
	}
	return check(withoutKillVariables(sodVariables), p.sod, sodwf.WorkflowName)
}

// withoutKillVariables is names without the kill settings (which killUsers governs).
func withoutKillVariables(names []string) []string {
	var out []string
	for _, name := range names {
		if !slices.Contains(killVariables, name) {
			out = append(out, name)
		}
	}
	return out
}

// readBoundedFile reads at most maxSecretFileBytes from path.
func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- operator-set *_FILE path from the pod spec, not request input
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSecretFileBytes {
		return nil, errors.New("file too large")
	}
	return raw, nil
}

// readGovernanceFile reads the file named by env: set, readable, at most 64 KiB, trimmed and
// non-empty. Errors name the variable only.
func readGovernanceFile(env string) ([]byte, error) {
	path := os.Getenv(env)
	if path == "" {
		return nil, fmt.Errorf("%s is not set", env)
	}
	raw, err := readBoundedFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s unreadable (at most 64 KiB)", env)
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s is empty", env)
	}
	return raw, nil
}

func anySet(names []string) bool {
	for _, name := range names {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

// loadGovernanceConfig validates the governance settings of the requested workflows.
func loadGovernanceConfig(c config, p pluginConfig) (governanceConfig, error) {
	var g governanceConfig
	// Local-only settings are refused first, whatever else is set (hitl_local_issuer.go).
	if err := hitlLocalIssuerPrecheck(c, p); err != nil {
		return g, err
	}
	if err := governanceStray(p); err != nil {
		return g, err
	}
	if p.hitl {
		var err error
		if g.localIssuer, err = loadHITLLocalIssuer(c); err != nil {
			return g, err
		}
		g.tokenKeyFile = os.Getenv("WORKER_HITL_TOKEN_KEY_FILE")
		key, err := readGovernanceFile("WORKER_HITL_TOKEN_KEY_FILE")
		if err != nil {
			return g, err
		}
		if len(key) < minTokenKeyBytes {
			return g, fmt.Errorf("WORKER_HITL_TOKEN_KEY_FILE must hold at least %d bytes", minTokenKeyBytes)
		}
		g.toolGatewayURL = os.Getenv("WORKER_HITL_TOOLGW_URL")
		if g.toolGatewayURL == "" {
			return g, errors.New("WORKER_HITL_TOOLGW_URL required by " + hitlwf.WorkflowName)
		}
		if _, err := hitl.NewHTTPGateway(g.toolGatewayURL, nil, func(*http.Request) error { return nil }); err != nil {
			return g, errors.New("WORKER_HITL_TOOLGW_URL must be an absolute http(s) URL ending in /v1/tool-gateway/invoke without user info, query or fragment")
		}
		if u, err := url.Parse(g.toolGatewayURL); err != nil || (u.Scheme != "https" && !localOrCI(c.environment)) {
			return g, errors.New("WORKER_HITL_TOOLGW_URL must be https outside local/ci")
		}
	}
	if p.sod {
		if path := os.Getenv("WORKER_MAKER_CHECKER_FILE"); path != "" {
			if _, err := readBoundedFile(path); err != nil {
				return g, errors.New("WORKER_MAKER_CHECKER_FILE unreadable (at most 64 KiB)")
			}
			g.capFile = path
		}
		if os.Getenv("WORKER_POLICY_SIGNING_KEY_FILE") != "" {
			if _, err := policySigner(); err != nil {
				return g, err
			}
			warnPolicySigningKeyMode()
			g.policySigning = true
		}
		switch {
		case os.Getenv("WORKER_POLICY_PUBLIC_KEY_FILE") != "" && !g.policySigning:
			return g, errors.New("WORKER_POLICY_PUBLIC_KEY_FILE is set without WORKER_POLICY_SIGNING_KEY_FILE: only the publisher that signs checks stored versions with it")
		case os.Getenv("WORKER_POLICY_PUBLIC_KEY_FILE") != "":
			if err := checkPolicyKeyring(); err != nil {
				return g, err
			}
			g.policyKeyring = true
		case g.policySigning:
			slog.Default().Warn("worker.policy_public_keys_unset", "setting", "WORKER_POLICY_PUBLIC_KEY_FILE",
				"effect", "a stored version signed with another key is checked against its digests only")
		}
	}
	// The kill settings serve the kill-recovery executor and the deprovision sponsor kills.
	if killUsers(p) && anySet(killVariables) {
		if err := loadKillConfig(&g); err != nil {
			return g, err
		}
	}
	if !p.hitl && !g.kill {
		for _, name := range valkeyVariables {
			if os.Getenv(name) != "" {
				return g, fmt.Errorf("%s is set but neither %s nor the worker's kill executors use it", name, hitlwf.WorkflowName)
			}
		}
		return g, nil
	}
	g.valkeyAddr = os.Getenv("WORKER_VALKEY_ADDR")
	if g.valkeyAddr == "" {
		return g, errors.New("WORKER_VALKEY_ADDR required by the HITL token store and the worker's kill executors")
	}
	host, port, err := net.SplitHostPort(g.valkeyAddr)
	if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return g, errors.New("WORKER_VALKEY_ADDR must be host:port with a numeric port")
	}
	g.valkeyPasswordFile = os.Getenv("WORKER_VALKEY_PASSWORD_FILE")
	if _, err := readGovernanceFile("WORKER_VALKEY_PASSWORD_FILE"); err != nil {
		return g, err
	}
	if g.valkey, err = valkey.OptionsFromEnv(os.Getenv, "WORKER_"); err != nil {
		return g, err
	}
	return g, nil
}

// valkeyClient returns the process's shared client for WORKER_VALKEY_*: the HITL token store and the kill
// publisher share one pool.
func (g governanceConfig) valkeyClient(password string) (*valkey.Client, error) {
	vc, err := g.valkey.Config(g.valkeyAddr, password)
	if err != nil {
		return nil, err
	}
	return valkey.Shared(vc)
}

// pingValkeyAtBoot sends one PING on the worker's shared client; a failure only logs valkey.boot_ping_failed.
func (g governanceConfig) pingValkeyAtBoot(ctx context.Context, password string, logger *slog.Logger) {
	if client, err := g.valkeyClient(password); err == nil {
		valkey.PingAtBoot(ctx, client, logger, "WORKER_")
	}
}

// loadKillConfig validates the kill settings of the kill-recovery executor and the deprovision sponsor kills (any
// WORKER_KILL_* set).
func loadKillConfig(g *governanceConfig) error {
	g.killKeyFile = os.Getenv("WORKER_KILL_SIGNING_KEY_FILE")
	if g.killKeyFile == "" {
		return errors.New("WORKER_KILL_SIGNING_KEY_FILE required when any WORKER_KILL_* is set")
	}
	key, err := killSigningKey()
	if err != nil {
		return err
	}
	g.killKeyID = os.Getenv("WORKER_KILL_KEY_ID")
	if g.killKeyID == "" {
		return errors.New("WORKER_KILL_KEY_ID required when any WORKER_KILL_* is set")
	}
	if _, err := kill.NewSigner(g.killKeyID, key); err != nil {
		return errors.New("WORKER_KILL_KEY_ID must be a plain key id (1..64 of A-Za-z0-9._-)")
	}
	g.killDir = os.Getenv("WORKER_KILL_FALLBACK_DIR")
	if g.killDir == "" {
		return errors.New("WORKER_KILL_FALLBACK_DIR required when any WORKER_KILL_* is set")
	}
	if !filepath.IsAbs(g.killDir) || filepath.Clean(g.killDir) != g.killDir {
		return errors.New("WORKER_KILL_FALLBACK_DIR must be an absolute clean path")
	}
	if info, err := os.Stat(g.killDir); err != nil || !info.IsDir() {
		return errors.New("WORKER_KILL_FALLBACK_DIR must be an existing directory")
	}
	ttl := defaultKillTTLSeconds
	if raw := os.Getenv("WORKER_KILL_TTL_SECONDS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if !killTTLPattern.MatchString(raw) || err != nil || n > 30 {
			return errors.New("WORKER_KILL_TTL_SECONDS must be whole seconds 1..30")
		}
		ttl = n
	}
	g.killTTL = time.Duration(ttl) * time.Second
	g.kill = true
	return nil
}

// killSigningKey reads and parses WORKER_KILL_SIGNING_KEY_FILE (one P-256 PEM).
func killSigningKey() (*ecdsa.PrivateKey, error) {
	raw, err := readGovernanceFile("WORKER_KILL_SIGNING_KEY_FILE")
	if err != nil {
		return nil, err
	}
	key, err := kill.ParsePrivateKeyPEM(raw)
	if err != nil {
		return nil, errors.New("WORKER_KILL_SIGNING_KEY_FILE must hold one P-256 private key PEM")
	}
	return key, nil
}

// policySigner reads and parses WORKER_POLICY_SIGNING_KEY_FILE (one P-256 PEM) into the
// in-process signer of policy versions. No error carries file bytes.
func policySigner() (*policyversion.Signer, error) {
	raw, err := readGovernanceFile("WORKER_POLICY_SIGNING_KEY_FILE")
	if err != nil {
		return nil, err
	}
	key, err := policyversion.ParsePrivateKeyPEM(raw)
	if err != nil {
		return nil, errors.New("WORKER_POLICY_SIGNING_KEY_FILE must hold one P-256 private key PEM")
	}
	signer, err := policyversion.NewSigner(key)
	if err != nil {
		return nil, errors.New("WORKER_POLICY_SIGNING_KEY_FILE must hold one P-256 private key PEM")
	}
	return signer, nil
}

// policyPublicKeys reads and parses WORKER_POLICY_PUBLIC_KEY_FILE (one to eight P-256 PUBLIC KEY
// PEM blocks) into the publisher's verifier of stored versions. No error carries file bytes.
func policyPublicKeys() (*policyversion.Verifier, error) {
	const shape = "WORKER_POLICY_PUBLIC_KEY_FILE must hold one to eight P-256 PUBLIC KEY PEM blocks and nothing else"
	raw, err := readGovernanceFile("WORKER_POLICY_PUBLIC_KEY_FILE")
	if err != nil {
		return nil, err
	}
	keys, err := policyversion.ParsePublicKeysPEM(raw)
	if err != nil {
		return nil, errors.New(shape)
	}
	verifier, err := policyversion.NewVerifier(keys...)
	if err != nil {
		return nil, errors.New(shape)
	}
	return verifier, nil
}

// checkPolicyKeyring requires the signing key's public half among the public keys: otherwise
// the versions this worker signs would verify at no control plane and no gateway.
func checkPolicyKeyring() error {
	signer, err := policySigner()
	if err != nil {
		return err
	}
	verifier, err := policyPublicKeys()
	if err != nil {
		return err
	}
	for _, id := range verifier.KeyIDs() {
		if id == signer.KeyID() {
			return nil
		}
	}
	return errors.New("WORKER_POLICY_PUBLIC_KEY_FILE does not hold the public half of WORKER_POLICY_SIGNING_KEY_FILE: the versions this worker signs would not verify")
}

// warnPolicySigningKeyMode reports a policy signing key file open to group or others with one
// WARN line naming the setting and the mode (compose mounts secret files that way), never the
// path or the key. The key is used all the same. It is called once, when the configuration is
// read at start.
func warnPolicySigningKeyMode() {
	if info, err := os.Stat(os.Getenv("WORKER_POLICY_SIGNING_KEY_FILE")); err == nil && info.Mode().Perm()&0o077 != 0 {
		slog.Default().Warn("worker.policy_signing_key_mode", "setting", "WORKER_POLICY_SIGNING_KEY_FILE", "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	}
}

// fileSecrets is a secrets.SecretProvider over mounted files: every Get re-reads the mapped
// file (rotation without restart), bounded and trimmed; an unmapped name, an unreadable or
// empty file is an error that carries no bytes.
type fileSecrets map[string]string

func (f fileSecrets) Get(_ context.Context, name string) ([]byte, error) {
	path, ok := f[name]
	if !ok || path == "" {
		return nil, errors.New("secret not found")
	}
	raw, err := readBoundedFile(path)
	if err != nil {
		return nil, errors.New("secret unavailable")
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return nil, errors.New("secret unavailable")
	}
	return []byte(v), nil
}

var _ secrets.SecretProvider = fileSecrets{}

// Compile-time pins: the governance services and the exec workflows agree on their method sets.
var (
	_ hitlwf.Activities = hitl.WorkflowActivities{}
	_ sodwf.Activities  = sod.WorkflowActivities{}
	_ sod.Executor      = killRecoveryExecutor{}
)

// hitlGatewayAuthorizer attaches the worker's caller identity to a resumed Tool Gateway call.
// local and ci add nothing (the development gateway authenticates the call by its token);
// everywhere else there is no identity tool-gw admits, so the request is never sent.
func hitlGatewayAuthorizer(environment string) func(*http.Request) error {
	if localOrCI(environment) {
		return func(*http.Request) error { return nil }
	}
	return func(*http.Request) error { return errNoToolGatewayIdentity }
}

// governanceMetrics are the governance series on the worker registry.
type governanceMetrics struct {
	resumes   *prometheus.CounterVec
	executes  *prometheus.CounterVec
	executors *prometheus.GaugeVec
}

func newGovernanceMetrics(reg prometheus.Registerer, p pluginConfig) (*governanceMetrics, error) {
	m := &governanceMetrics{}
	if p.hitl {
		m.resumes = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "worker_hitl_resume_total",
			Help: "HITL resume activity outcomes (resumed, failed, error)."}, []string{"outcome"})
		for _, o := range []string{"resumed", "failed", "error"} {
			m.resumes.WithLabelValues(o)
		}
		if err := reg.Register(m.resumes); err != nil {
			return nil, err
		}
	}
	if p.sod {
		m.executes = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "worker_sod_execute_total",
			Help: "Maker-checker execute activity outcomes (executed, recorded, failed, error)."}, []string{"outcome"})
		for _, o := range []string{"executed", "recorded", "failed", "error"} {
			m.executes.WithLabelValues(o)
		}
		m.executors = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "worker_sod_executor_composed",
			Help: "1 when the in-process maker-checker executor of the kind is composed."}, []string{"kind"})
		for _, k := range []sod.Kind{sod.KindKillRecovery} {
			m.executors.WithLabelValues(string(k)).Set(0)
		}
		for _, c := range []prometheus.Collector{m.executes, m.executors} {
			if err := reg.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

// countingHITL counts resume outcomes.
type countingHITL struct {
	hitlwf.Activities
	resumes *prometheus.CounterVec
}

func (a countingHITL) ResumeApproval(ctx context.Context, tenantID, approvalID string) (string, error) {
	outcome, err := a.Activities.ResumeApproval(ctx, tenantID, approvalID)
	label := "failed"
	switch {
	case err != nil:
		label = "error"
	case outcome == hitlwf.ResumeResumed:
		label = "resumed"
	}
	a.resumes.WithLabelValues(label).Inc()
	return outcome, err
}

// countingSoD counts execute outcomes.
type countingSoD struct {
	sodwf.Activities
	executes *prometheus.CounterVec
}

func (a countingSoD) ExecuteChange(ctx context.Context, tenantID, changeID string) (string, error) {
	outcome, err := a.Activities.ExecuteChange(ctx, tenantID, changeID)
	label := "failed"
	switch {
	case err != nil:
		label = "error"
	case outcome == sodwf.ExecExecuted:
		label = "executed"
	case outcome == sodwf.ExecRecorded:
		label = "recorded"
	}
	a.executes.WithLabelValues(label).Inc()
	return outcome, err
}

// governanceDeps are the governance workflows' activities (executors kept for the composition
// test only).
type governanceDeps struct {
	hitlActs  hitlwf.Activities
	sodActs   sodwf.Activities
	executors map[sod.Kind]sod.Executor
	// policySigning reports whether the policy version publisher holds a signing key.
	policySigning bool
	// policyKeyring reports whether it verifies stored versions with every installation key.
	policyKeyring bool
}

// buildGovernanceDeps composes the requested governance activities over the worker's database,
// the shared tenant ObjectStore and the worker's one pack reader (buildPluginDeps).
func buildGovernanceDeps(c config, db *sql.DB, objects object.ObjectStore, packs tenantPackReader, metrics prometheus.Registerer) (governanceDeps, error) {
	var d governanceDeps
	p, g := c.plugins, c.plugins.governance
	if !p.hitl && !p.sod {
		return d, nil
	}
	m, err := newGovernanceMetrics(metrics, p)
	if err != nil {
		return d, err
	}
	var valkeyPassword string
	if p.hitl || g.kill {
		raw, err := readGovernanceFile("WORKER_VALKEY_PASSWORD_FILE")
		if err != nil {
			return d, err
		}
		valkeyPassword = string(raw)
		g.pingValkeyAtBoot(context.Background(), valkeyPassword, slog.Default())
	}
	if p.hitl {
		if objects == nil {
			return d, errors.New("WORKER_S3_* required by " + hitlwf.WorkflowName)
		}
		client, err := g.valkeyClient(valkeyPassword)
		if err != nil {
			return d, errors.New("WORKER_VALKEY_ADDR/WORKER_VALKEY_PASSWORD_FILE: token store rejected")
		}
		store, err := hitl.NewValkeyTokenStoreWithClient(client)
		if err != nil {
			return d, errors.New("WORKER_VALKEY_ADDR/WORKER_VALKEY_PASSWORD_FILE: token store rejected")
		}
		tokens, err := hitl.NewTokens(fileSecrets{hitl.TokenKeySecretName: g.tokenKeyFile}, store)
		if err != nil {
			return d, errors.New("WORKER_HITL_TOKEN_KEY_FILE: token minter rejected")
		}
		gw, err := hitlResumeGateway(c, g)
		if err != nil {
			return d, err
		}
		// a resume mints no token for a call a live kill covers (kill_records, as control-api reads them).
		hitlKill, err := kill.NewGuard(kill.PostgresChecker{DB: db})
		if err != nil {
			return d, err
		}
		svc := hitl.NewService(db, hitl.WithPack(packs.on(hitlwf.Pack, exectemporal.PackID)),
			hitl.WithObjects(objects), hitl.WithTokens(tokens), hitl.WithGateway(gw), hitl.WithKillGuard(hitlKill))
		d.hitlActs = countingHITL{Activities: hitl.WorkflowActivities{Service: svc}, resumes: m.resumes}
	}
	if p.sod {
		capCfg := sod.CapConfig{ChainGapDays: sod.DefaultChainGapDays}
		if g.capFile != "" {
			raw, err := readBoundedFile(g.capFile)
			if err != nil {
				return d, errors.New("WORKER_MAKER_CHECKER_FILE unreadable (at most 64 KiB)")
			}
			capCfg = sod.ParseCapFragment(raw)
		}
		d.executors = map[sod.Kind]sod.Executor{}
		if g.kill {
			pub, err := killPublisher(db, g, valkeyPassword)
			if err != nil {
				return d, err
			}
			d.executors[sod.KindKillRecovery] = killRecoveryExecutor{svc: kill.NewService(db, pub)}
		}
		// the policy_overlay target publishes signed policy versions. The publisher is
		// always composed; without a key it refuses (fail closed).
		publisherOpts := []policystudio.PublisherOption{policystudio.WithPublisherPack(packs.on(policystudio.Pack))}
		if g.policySigning {
			signer, err := policySigner()
			if err != nil {
				return d, err
			}
			publisherOpts = append(publisherOpts, policystudio.WithSigner(signer))
			d.policySigning = true
		}
		if g.policyKeyring {
			keyring, err := policyPublicKeys()
			if err != nil {
				return d, err
			}
			publisherOpts = append(publisherOpts, policystudio.WithPublicKeys(keyring))
			d.policyKeyring = true
		}
		opts := []sod.Option{sod.WithPack(packs.on(sodwf.Pack, exectemporal.PackID)), sod.WithCapConfig(capCfg),
			sod.WithOverlayPublisher(policystudio.NewPublisher(publisherOpts...))}
		for kind, executor := range d.executors {
			opts = append(opts, sod.WithExecutor(kind, executor))
			m.executors.WithLabelValues(string(kind)).Set(1)
		}
		svc := sod.NewService(db, opts...)
		d.sodActs = countingSoD{Activities: sod.WorkflowActivities{Service: svc}, executes: m.executes}
	}
	return d, nil
}

// killPublisher is the worker's own kill snapshot publisher on control-api's signing key and
// Valkey (no heartbeat here: control-api runs it; the per-tenant advisory lock keeps versions
// monotonic across both publishers).
func killPublisher(db *sql.DB, g governanceConfig, valkeyPassword string) (*kill.Publisher, error) {
	key, err := killSigningKey()
	if err != nil {
		return nil, err
	}
	signer, err := kill.NewSigner(g.killKeyID, key)
	if err != nil {
		return nil, errors.New("WORKER_KILL_KEY_ID rejected")
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{g.killKeyID: &key.PublicKey})
	if err != nil {
		return nil, errors.New("WORKER_KILL_SIGNING_KEY_FILE rejected")
	}
	client, err := g.valkeyClient(valkeyPassword)
	if err != nil {
		return nil, errors.New("WORKER_VALKEY_ADDR/WORKER_VALKEY_PASSWORD_FILE: kill store rejected")
	}
	primary, err := kill.NewValkeyStoreWithClient(client)
	if err != nil {
		return nil, errors.New("WORKER_VALKEY_ADDR/WORKER_VALKEY_PASSWORD_FILE: kill store rejected")
	}
	fallback, err := kill.NewFileStore(g.killDir)
	if err != nil {
		return nil, errors.New("WORKER_KILL_FALLBACK_DIR rejected")
	}
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: db}, Primary: primary, Fallback: fallback,
		Signer: signer, Verifier: verifier, TTL: g.killTTL})
	if err != nil {
		return nil, errors.New("WORKER_KILL_*: kill publisher rejected")
	}
	return pub, nil
}

// executorActor is one fresh request identity of the executor service principal.
type executorActor struct{ requestID, traceID, spanID string }

func randomNonZeroHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	s := hex.EncodeToString(buf)
	if strings.Trim(s, "0") == "" {
		return "", errors.New("zero trace id")
	}
	return s, nil
}

func newExecutorActor() (executorActor, error) {
	id, err := types.NewUUIDv7()
	if err != nil {
		return executorActor{}, sod.ErrUnavailable
	}
	trace, err1 := randomNonZeroHex(16)
	span, err2 := randomNonZeroHex(8)
	if err1 != nil || err2 != nil {
		return executorActor{}, sod.ErrUnavailable
	}
	return executorActor{requestID: id, traceID: trace, spanID: span}, nil
}

// payloadString reads one string payload field of a change.
func payloadString(change sod.ChangeRequest, key string) string {
	v, _ := change.Payload[key].(string)
	return v
}

// killRecoverer is kill.Service's recovery (acknowledge, then re-enable).
type killRecoverer interface {
	Acknowledge(ctx context.Context, id string) (kill.KillRecoveryViewV1, error)
	Reenable(ctx context.Context, id string, in kill.ReenableInput) (kill.KillRecoveryViewV1, bool, error)
}

// killRecoveryExecutor applies an approved kill_recovery in process: acknowledge with key
// sod-exec:<id>:ack, then re-enable with the payload's scope and scope_id and key
// sod-exec:<id>:reenable; a failed acknowledge skips the re-enable.
type killRecoveryExecutor struct {
	svc killRecoverer
}

func (e killRecoveryExecutor) actor(ctx context.Context, key string) (context.Context, error) {
	a, err := newExecutorActor()
	if err != nil {
		return nil, err
	}
	return kill.WithActor(ctx, kill.Actor{PrincipalID: sodExecutorPrincipal, Role: sodExecutorRole, RequestID: a.requestID,
		TraceID: a.traceID, SpanID: a.spanID, IdempotencyKey: key}), nil
}

func (e killRecoveryExecutor) Execute(ctx context.Context, change sod.ChangeRequest) error {
	if change.Kind != sod.KindKillRecovery || change.State != sod.StateApproved || change.CheckerPrincipalID == nil {
		return sod.ErrPrecondition
	}
	id := payloadString(change, "kill_id")
	if !types.Valid(types.PrincipalID(id)) {
		return sod.ErrInvalid
	}
	key := "sod-exec:" + change.ID
	actx, err := e.actor(ctx, key+":ack")
	if err != nil {
		return err
	}
	if _, err := e.svc.Acknowledge(actx, id); err != nil {
		return err
	}
	if actx, err = e.actor(ctx, key+":reenable"); err != nil {
		return err
	}
	scope, scopeID := payloadString(change, "scope"), payloadString(change, "scope_id")
	_, _, err = e.svc.Reenable(actx, id, kill.ReenableInput{Scope: &scope, ScopeID: &scopeID})
	return err
}
