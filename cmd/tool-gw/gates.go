package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// Gate wiring. Modules (risk, hitl) are composed into the exec gates
// only here, in cmd/tool-gw; internal/exec never imports internal/modules.
//
//	AGP_A2A_ENABLED            "true": the Postgres PeerCallGuard and the agp.a2a pack on;
//	                           otherwise the pack is off and peer hops never reach a guard
//	AGP_IDENTITY_HITL_ENABLED  "true" (mirrors agp.identity.hitl.enabled): the HITL approval
//	                           gate wraps the risk gate; otherwise risk only
//	TOOLGW_RISK_MAP_FILE       risk_map.rego (default /etc/agent-guard/policy/risk_map.rego);
//	                           unreadable or invalid is a boot error with identity on
//	TOOLGW_SECRET_DIR          SecretProvider directory holding hitl/capability-token-key
//	                           (>= 32 bytes; required with HITL on, unless TOOLGW_SECRET_BACKEND=vault
//	                           holds it: secret_backend.go)
//	TOOLGW_HITL_VALKEY_ADDR    the Valkey the control API mints tokens into (required with HITL on)
//	TOOLGW_HITL_VALKEY_PASSWORD  its AUTH password, or ..._PASSWORD_FILE naming a file with it (required with HITL on)
//	AGP_AUTONOMY_L4_ENABLED    "true" (mirrors agp.autonomy.l4.enabled): the
//	                           autonomy gate (a second OPA evaluation of
//	                           data.platform.autonomy.decision) runs after approval and
//	                           before peer_call; needs AGP_IDENTITY_ENABLED and a database,
//	                           otherwise a boot error. Off: no autonomy gate and no label.
//	TOOLGW_AUTONOMY_POLICY_FILE autonomy.rego (default /etc/agent-guard/policy/autonomy.rego);
//	                           unreadable or invalid is a boot error with the switch on
//	AGP_RISK_CONTEXT           "enabled": the risk gate scores with the
//	                           trusted governance risk context (riskcontext.Source over the
//	                           gateway's database); otherwise toolgw.FailClosedRiskContext
//
//	TOOLGW_VALKEY_ADDR         (the limiter's Valkey, with TOOLGW_VALKEY_PASSWORD or its
//	                           _FILE form) also holds the counters of capped pre-approvals
//	                           (toolgw/preapproval.go). Unset: nothing is counted, so
//	                           no pre-approval ever releases a call and the approve band holds
//
// The run-taint stage (toolgw/runtaint_register.go) is installed whenever
// agp.tools is on, identity on or off:
//
//	TOOLGW_RUN_TAINT_VALKEY_ADDR      the Valkey control-api starts each created run's taint in
//	                                  (CONTROL_API_RUN_TAINT); read at every agent call that
//	                                  names a run. Unset (with the password): no store, and such
//	                                  a call answers 503
//	TOOLGW_RUN_TAINT_VALKEY_PASSWORD  its AUTH password, or ..._PASSWORD_FILE naming a file with
//	                                  it; set together with the address, or a boot error
//	TOOLGW_REQUIRE_RUN_BINDING        "true" or "false": whether an agent call must name a run
//	                                  (require_run_binding). Unset: true in staging, prod-saas,
//	                                  dedicated, airgap and hybrid-control (TOOLGW_ENVIRONMENT),
//	                                  false elsewhere
//	TOOLGW_REQUIRE_RUN_BINDING_EXCEPT the tenants that get the opposite of that default: distinct
//	                                  lowercase UUIDv7 ids, comma-separated, at most 256
//	TOOLGW_OUTPUT_TAINT_ENFORCE       "true" or "false" (output_taint.go): whether a tenant
//	                                  enforces the output taint stamp and the taint flow rule. Unset:
//	                                  true in every environment except local (ci, hybrid-dp and an
//	                                  unset TOOLGW_ENVIRONMENT included), false in local
//	TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT the tenants that get the opposite of that default: distinct
//	                                  lowercase UUIDv7 ids, comma-separated, at most 256
//
// With identity on and AGP_RISK_CONTEXT unset the risk gate scores with
// toolgw.FailClosedRiskContext (blast radius 5, trust 0): every call lands in the approve or
// deny band. With it enabled, blast radius and trust come from approved two-person
// governance values read at invoke time; any miss, error or timeout is the same worst case
// for that factor (rollback: unset the variable).

const (
	envHITLEnabled        = "AGP_IDENTITY_HITL_ENABLED"
	envA2AEnabled         = "AGP_A2A_ENABLED"
	envRiskMapFile        = "TOOLGW_RISK_MAP_FILE"
	envSecretDir          = "TOOLGW_SECRET_DIR" // #nosec G101 -- environment-variable name, not a credential
	envHITLValkeyAddr     = "TOOLGW_HITL_VALKEY_ADDR"
	envHITLValkeyPassword = "TOOLGW_HITL_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential
	envRiskContext        = "AGP_RISK_CONTEXT"
	riskContextEnabled    = "enabled"
	envAutonomyEnabled    = "AGP_AUTONOMY_L4_ENABLED"
	envAutonomyPolicy     = "TOOLGW_AUTONOMY_POLICY_FILE"
	envValkeyAddr         = "TOOLGW_VALKEY_ADDR"
	envValkeyPassword     = "TOOLGW_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential

	envRunTaintValkeyAddr     = "TOOLGW_RUN_TAINT_VALKEY_ADDR"
	envRunTaintValkeyPassword = "TOOLGW_RUN_TAINT_VALKEY_PASSWORD" // #nosec G101 -- environment-variable name, not a credential
	envRequireRunBinding      = "TOOLGW_REQUIRE_RUN_BINDING"
	envRunBindingExcept       = "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT"
	// maxRunBindingExcept bounds TOOLGW_REQUIRE_RUN_BINDING_EXCEPT.
	maxRunBindingExcept = 256

	defaultAutonomyPolicyFile = "/etc/agent-guard/policy/autonomy.rego"

	defaultRiskMapFile = "/etc/agent-guard/policy/risk_map.rego"
	// minTokenKeyBytes is hitl's minimum HMAC key length (hitl.Tokens refuses shorter keys
	// on every mint and redeem; boot refuses them up front).
	minTokenKeyBytes = 32
)

// gateOrder is the gate order of the gateway (B8), pinned by TestGateOrderPinned. "kill" decides
// right after the limiter and before OPA: a caller killed then reaches no later gate, so
// it is never held for approval and spends no token. The second "kill" is the re-check before
// "observe": a kill seen while the call was in the later gates still stops it. A one-shot approval
// token is consumed at "approval": a later deny (autonomy, peer_call, bundle, the kill re-check,
// observe) has already spent it, and the approver must re-approve (fails closed). "autonomy" is the
// second OPA evaluation (option A); with agp.autonomy.l4 off it is absent
// (gateOrderAutonomyOff).
var gateOrder = []string{"limiter", "kill", "opa", "delegation", "identity", "risk", "approval", "autonomy", "peer_call", "bundle", "kill", "observe", "execute"}

// gateOrderAutonomyOff is the order with agp.autonomy.l4 off (the order before).
var gateOrderAutonomyOff = []string{"limiter", "kill", "opa", "delegation", "identity", "risk", "approval", "peer_call", "bundle", "kill", "observe", "execute"}

// productionRiskContext is the risk context source while AGP_RISK_CONTEXT is not enabled.
var productionRiskContext toolgw.RiskContextSource = toolgw.FailClosedRiskContext{}

// trustedRiskContext adapts riskcontext.Source (plain types only; governance never imports
// internal/exec) to toolgw.RiskContextSource. Trust is looked up only for an agent
// principal (the identity gate has already bound it to the verified SVID); any other
// principal passes an empty agent ID and gets trust 0. It never returns an error: Resolve
// already yields the worst case for anything it cannot read.
type trustedRiskContext struct{ source *riskcontext.Source }

func (t trustedRiskContext) RiskContext(ctx context.Context, call toolgw.Call, envelope *platformv1.ActionEnvelopeV1) (toolgw.RiskContext, error) {
	agentID := ""
	if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		agentID = p.GetId()
	}
	blast, trust := t.source.Resolve(ctx, call.TenantID, agentID, call.Capability, call.ToolVersion)
	return toolgw.RiskContext{BlastRadius: blast, TrustScore: trust}, nil
}

// gateConfig is the gate environment.
type gateConfig struct {
	Identity           bool
	HITL               bool
	A2A                bool
	RiskMapFile        string
	SecretDir          string
	HITLValkeyAddr     string
	HITLValkeyPassword string
	// RiskContext is AGP_RISK_CONTEXT=enabled: the trusted governance risk context.
	RiskContext bool
	// Autonomy is AGP_AUTONOMY_L4_ENABLED=true: the autonomy gate.
	Autonomy           bool
	AutonomyPolicyFile string
	// ValkeyAddr and ValkeyPassword are the limiter's Valkey (TOOLGW_VALKEY_ADDR), where the
	// risk gate counts capped pre-approvals. No address: no pre-approval.
	ValkeyAddr     string
	ValkeyPassword string

	// raw: newRunTaintHook validates them. RunTaintValkeyAddr and
	// RunTaintValkeyPassword are the run-taint store (the Valkey control-api starts run taint in);
	// Environment is TOOLGW_ENVIRONMENT, which the run-binding default comes from;
	// RequireRunBinding overrides that default (true or false); RunBindingExcept lists the tenants
	// that get the opposite of the default.
	RunTaintValkeyAddr     string
	RunTaintValkeyPassword string
	Environment            string
	RequireRunBinding      string
	RunBindingExcept       string
	// OutputTaintEnforce and OutputTaintExcept are TOOLGW_OUTPUT_TAINT_ENFORCE and
	// TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT, raw: outputTaintRule validates them, with the
	// default from Environment.
	OutputTaintEnforce string
	OutputTaintExcept  string

	// Valkey is TOOLGW_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE, set by
	// loadBootConfig: every Valkey endpoint above (and the kill poller's) uses them through sharedValkey.
	Valkey valkey.Options
}

func loadGateConfig(getenv func(string) string) gateConfig {
	cfg := gateConfig{
		Identity: getenv(envIdentityEnabled) == "true", HITL: getenv(envHITLEnabled) == "true", A2A: getenv(envA2AEnabled) == "true",
		RiskMapFile: getenv(envRiskMapFile), SecretDir: getenv(envSecretDir),
		HITLValkeyAddr: getenv(envHITLValkeyAddr), HITLValkeyPassword: getenv(envHITLValkeyPassword),
		RiskContext: getenv(envRiskContext) == riskContextEnabled,
		Autonomy:    getenv(envAutonomyEnabled) == "true", AutonomyPolicyFile: getenv(envAutonomyPolicy),
		ValkeyAddr: getenv(envValkeyAddr), ValkeyPassword: getenv(envValkeyPassword),
		RunTaintValkeyAddr: getenv(envRunTaintValkeyAddr), RunTaintValkeyPassword: getenv(envRunTaintValkeyPassword),
		Environment: getenv(envEnvironment), RequireRunBinding: getenv(envRequireRunBinding), RunBindingExcept: getenv(envRunBindingExcept),
		OutputTaintEnforce: getenv(envOutputTaintEnforce), OutputTaintExcept: getenv(envOutputTaintExcept),
	}
	if cfg.RiskMapFile == "" {
		cfg.RiskMapFile = defaultRiskMapFile
	}
	if cfg.AutonomyPolicyFile == "" {
		cfg.AutonomyPolicyFile = defaultAutonomyPolicyFile
	}
	return cfg
}

// loadValkeyOptions reads TOOLGW_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE. They
// apply to every Valkey endpoint of tool-gw (limiter, kill poller, HITL tokens, run taint) and need one of their
// addresses.
func loadValkeyOptions(getenv func(string) string) (valkey.Options, error) {
	opts, err := valkey.OptionsFromEnv(getenv, "TOOLGW_")
	if err != nil {
		return valkey.Options{}, fmt.Errorf("tool-gw: %w", err)
	}
	if !opts.IsZero() && getenv(envValkeyAddr) == "" && getenv("TOOLGW_KILL_VALKEY_ADDR") == "" && getenv(envHITLValkeyAddr) == "" && getenv(envRunTaintValkeyAddr) == "" {
		return valkey.Options{}, errors.New("tool-gw: TOOLGW_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE need a TOOLGW_*VALKEY_ADDR")
	}
	return opts, nil
}

// sharedValkey returns the process's shared client for one tool-gw Valkey endpoint; endpoints with the same address
// and password share one pool.
func sharedValkey(opts valkey.Options, addr, password string) (*valkey.Client, error) {
	cfg, err := opts.Config(addr, password)
	if err != nil {
		return nil, err
	}
	return valkey.Shared(cfg)
}

// pingValkeysAtBoot sends one PING on each distinct client of the limiter, HITL and run-taint endpoints; a failure
// only logs (the kill poller logs its own failures).
func pingValkeysAtBoot(ctx context.Context, cfg gateConfig, logger *slog.Logger) {
	seen := map[*valkey.Client]bool{}
	for _, ep := range [][2]string{{cfg.ValkeyAddr, cfg.ValkeyPassword}, {cfg.HITLValkeyAddr, cfg.HITLValkeyPassword}, {cfg.RunTaintValkeyAddr, cfg.RunTaintValkeyPassword}} {
		if ep[0] == "" {
			continue
		}
		client, err := sharedValkey(cfg.Valkey, ep[0], ep[1])
		if err != nil || seen[client] {
			continue
		}
		seen[client] = true
		valkey.PingAtBoot(ctx, client, logger, "TOOLGW_")
	}
}

// gateRegistrars are the toolgw registration calls; tests record them instead of writing
// the process-wide registry.
type gateRegistrars struct {
	InstallPeerCallGuard func(*sql.DB) error
	RegisterA2APack      func(func(context.Context) bool) error
	InstallRiskGate      func(toolgw.RiskGateHook) error
	InstallApprovalGate  func(toolgw.ApprovalGateHook) error
	InstallAutonomyGate  func(toolgw.AutonomyGateHook) error
	InstallRunTaint      func(toolgw.RunTaintHook) error
}

func toolgwRegistrars() *gateRegistrars {
	return &gateRegistrars{
		InstallPeerCallGuard: toolgw.InstallPeerCallGuard,
		RegisterA2APack:      toolgw.RegisterA2APack,
		InstallRiskGate:      toolgw.InstallRiskGate,
		InstallApprovalGate:  toolgw.InstallApprovalGate,
		InstallAutonomyGate:  toolgw.InstallAutonomyGate,
		InstallRunTaint:      toolgw.InstallRunTaint,
	}
}

// gateOptions are the test seams of the gate wiring; production uses the zero value.
type gateOptions struct {
	Registrars *gateRegistrars
	// RiskContext replaces productionRiskContext (integration tests that need a call to get
	// past the risk gate to a later gate).
	RiskContext toolgw.RiskContextSource
}

// Boot gate states reported on toolgw_boot_gates{gate,state}.
const (
	gateInstalled = "installed"
	gateOff       = "off"
)

// riskScorer is risk.Score adapted to toolgw.RiskScorer (RiskFactors mirrors RiskInput).
func riskScorer(f toolgw.RiskFactors) int {
	return risk.Score(risk.RiskInput{ToolName: f.ToolName, BaseRisk: f.BaseRisk, Labels: f.Labels, Environment: f.Environment,
		BlastRadius: f.BlastRadius, Reversible: f.Reversible, TrustScore: f.TrustScore, ChainDepth: f.ChainDepth}).Score
}

// hitlRedeemer adapts hitl Tokens.RedeemApproval (verify + atomic one-shot consume) to the
// gate. A key or Valkey failure is an error, which the approval gate answers 503. A token it
// accepted names its approval (the verified claims' approval id) for the decision log
// a refused token names nothing.
func hitlRedeemer(tokens *hitl.Tokens) toolgw.TokenRedeemer {
	return func(ctx context.Context, token string, b toolgw.TokenBinding) (string, error) {
		reason, approvalID, err := tokens.RedeemApproval(ctx, token, hitl.Binding{TenantID: b.TenantID, PrincipalID: b.PrincipalID, ActionID: b.ActionID,
			Capability: b.Capability, ToolVersion: b.ToolVersion, ResourceType: b.ResourceType, ResourceID: b.ResourceID,
			Environment: b.Environment, Arguments: b.Arguments})
		if err == nil && reason == "" {
			toolgw.RecordApproval(ctx, approvalID)
		}
		return reason, err
	}
}

// installGates validates every gate's configuration first and registers nothing unless all
// of it is valid; it returns the boot state of each gate.
func installGates(ctx context.Context, cfg gateConfig, db *sql.DB, provider secrets.SecretProvider, opts gateOptions) (map[string]string, error) {
	reg := opts.Registrars
	if reg == nil {
		reg = toolgwRegistrars()
	}
	states := map[string]string{"identity": gateOff, "peer_call": gateOff, "risk": gateOff, "approval": gateOff, "autonomy": gateOff, "pre_approval": gateOff,
		"run_taint": gateOff, "run_binding": gateOff, "output_taint": gateOff}
	if cfg.Identity {
		states["identity"] = gateInstalled
	}
	var (
		riskHook toolgw.RiskGateHook
		redeem   toolgw.TokenRedeemer
	)
	if cfg.Identity {
		source, err := os.ReadFile(cfg.RiskMapFile)
		if err != nil {
			return nil, fmt.Errorf("tool-gw: risk map %s unreadable: %w", envRiskMapFile, err)
		}
		if len(source) == 0 {
			return nil, fmt.Errorf("tool-gw: risk map %s is empty", envRiskMapFile)
		}
		riskMap, err := toolgw.NewRiskMap(string(source))
		if err != nil {
			return nil, fmt.Errorf("tool-gw: risk map %s invalid: %w", envRiskMapFile, err)
		}
		riskContext := opts.RiskContext
		if riskContext == nil {
			riskContext = productionRiskContext
			if cfg.RiskContext {
				riskContext = trustedRiskContext{source: riskcontext.NewSource(db)}
			}
		}
		riskHook = toolgw.RiskGateHook{Scorer: riskScorer, Explain: riskExplainer, Map: riskMap, Context: riskContext, Emitter: toolgw.PostgresRiskEmitter{DB: db}}
		// capped pre-approvals are counted in the limiter's Valkey. Without it the
		// hook has no counter and the approve band always holds.
		if cfg.ValkeyAddr != "" {
			client, err := sharedValkey(cfg.Valkey, cfg.ValkeyAddr, cfg.ValkeyPassword)
			if err != nil {
				return nil, fmt.Errorf("tool-gw: pre-approval counter: %w", err)
			}
			counter, err := ratelimit.NewValkeyCounterWithClient(client)
			if err != nil {
				return nil, fmt.Errorf("tool-gw: pre-approval counter: %w", err)
			}
			if riskHook.PreApprovals, err = toolgw.NewPreApprovals(counter, nil, nil); err != nil {
				return nil, fmt.Errorf("tool-gw: pre-approval counter: %w", err)
			}
			states["pre_approval"] = gateInstalled
		}
		if cfg.HITL {
			if redeem, err = newHITLRedeemer(ctx, cfg, provider); err != nil {
				return nil, err
			}
		}
	}

	var autonomyHook *toolgw.AutonomyGateHook
	if cfg.Autonomy {
		hook, err := newAutonomyHook(cfg, db)
		if err != nil {
			return nil, err
		}
		if reg.InstallAutonomyGate == nil {
			return nil, fmt.Errorf("tool-gw: %s: no autonomy registrar", envAutonomyEnabled)
		}
		autonomyHook = &hook
	}

	// the run-taint stage and require_run_binding, validated with the other gates.
	runTaint, runTaintState, bindingDefault, err := newRunTaintHook(cfg)
	if err != nil {
		return nil, err
	}
	// toolgw_boot_gates{gate="output_taint"} is installed when the default enforces.
	_, outputDefault, _ := outputTaintRule(cfg) // already validated by newRunTaintHook
	if outputDefault {
		states["output_taint"] = gateInstalled
	}
	if reg.InstallRunTaint == nil {
		return nil, errors.New("tool-gw: no run-taint registrar")
	}

	// Configuration is valid: register. A2A first (independent of identity: with agp.a2a
	// on and identity off the gateway answers 412 a2a_requires_identity).
	if err := reg.InstallRunTaint(runTaint); err != nil {
		return nil, fmt.Errorf("tool-gw: run taint: %w", err)
	}
	states["run_taint"], states["run_binding"] = runTaintState, gateOff
	if bindingDefault {
		states["run_binding"] = gateInstalled
	}
	if err := reg.RegisterA2APack(func(context.Context) bool { return cfg.A2A }); err != nil {
		return nil, err
	}
	if cfg.A2A {
		if err := reg.InstallPeerCallGuard(db); err != nil {
			return nil, fmt.Errorf("tool-gw: peer call guard: %w", err)
		}
		states["peer_call"] = gateInstalled
	}
	if !cfg.Identity {
		return states, nil
	}
	if autonomyHook != nil {
		if err := reg.InstallAutonomyGate(*autonomyHook); err != nil {
			return nil, fmt.Errorf("tool-gw: autonomy gate: %w", err)
		}
		states["autonomy"] = gateInstalled
	}
	if cfg.HITL {
		// B2: only InstallApprovalGate; it registers the hitl risk wrapper itself, and a
		// later InstallRiskGate would overwrite that wrapper.
		if err := reg.InstallApprovalGate(toolgw.ApprovalGateHook{Risk: riskHook, Redeem: redeem}); err != nil {
			return nil, fmt.Errorf("tool-gw: approval gate: %w", err)
		}
		states["risk"], states["approval"] = gateInstalled, gateInstalled
		return states, nil
	}
	if err := reg.InstallRiskGate(riskHook); err != nil {
		return nil, fmt.Errorf("tool-gw: risk gate: %w", err)
	}
	states["risk"] = gateInstalled
	return states, nil
}

// runBindingRule is require_run_binding per tenant: the default is
// TOOLGW_REQUIRE_RUN_BINDING (true or false) or, unset, true in staging, prod-saas, dedicated, airgap
// and hybrid-control and false in every other environment (local, ci, hybrid-dp, ...); hybrid-dp
// stays off until its data plane has run taint. Each tenant listed in
// TOOLGW_REQUIRE_RUN_BINDING_EXCEPT (distinct lowercase UUIDv7 ids, comma-separated, at most 256) gets
// the opposite. It returns the rule and the default. A malformed setting is a boot error naming the
// variable, never its value.
func runBindingRule(cfg gateConfig) (func(tenantID string) bool, bool, error) {
	def := slices.Contains([]string{wim.EnvStaging, wim.EnvProdSaaS, wim.EnvDedicated, wim.EnvAirgap, wim.EnvHybridControl}, cfg.Environment)
	switch cfg.RequireRunBinding {
	case "":
	case "true":
		def = true // TOOLGW_REQUIRE_RUN_BINDING=true
	case "false":
		def = false // TOOLGW_REQUIRE_RUN_BINDING=false
	default:
		return nil, false, fmt.Errorf("tool-gw: %s must be true or false", envRequireRunBinding)
	}
	except := map[string]bool{}
	if cfg.RunBindingExcept != "" {
		for _, id := range strings.Split(cfg.RunBindingExcept, ",") {
			if !types.Valid(types.TenantID(id)) || except[id] {
				return nil, false, fmt.Errorf("tool-gw: %s must list distinct lowercase UUIDv7 tenant ids, comma-separated", envRunBindingExcept)
			}
			except[id] = true
		}
	}
	if len(except) > maxRunBindingExcept {
		return nil, false, fmt.Errorf("tool-gw: %s lists at most %d tenants", envRunBindingExcept, maxRunBindingExcept)
	}
	return func(tenantID string) bool { return def != except[tenantID] }, def, nil
}

// newRunTaintHook validates the run-taint settings. Without a store the stage is still
// installed, with no reader: an agent call that names a run then answers 503. An address without a
// password, or a password without an address, is a boot error. It returns the hook, the run_taint
// boot-gate state (installed with a store, off without) and the run-binding default.
func newRunTaintHook(cfg gateConfig) (toolgw.RunTaintHook, string, bool, error) {
	required, bindingDefault, err := runBindingRule(cfg)
	if err != nil {
		return toolgw.RunTaintHook{}, "", false, err
	}
	enforce, _, err := outputTaintRule(cfg) // (output_taint.go)
	if err != nil {
		return toolgw.RunTaintHook{}, "", false, err
	}
	hook := toolgw.RunTaintHook{Required: required, Enforce: enforce}
	if cfg.RunTaintValkeyAddr == "" && cfg.RunTaintValkeyPassword == "" {
		return hook, gateOff, bindingDefault, nil
	}
	if cfg.RunTaintValkeyAddr == "" || cfg.RunTaintValkeyPassword == "" {
		return toolgw.RunTaintHook{}, "", false, fmt.Errorf("tool-gw: %s and %s are set together", envRunTaintValkeyAddr, envRunTaintValkeyPassword)
	}
	client, err := sharedValkey(cfg.Valkey, cfg.RunTaintValkeyAddr, cfg.RunTaintValkeyPassword)
	if err != nil {
		return toolgw.RunTaintHook{}, "", false, fmt.Errorf("tool-gw: run taint store: %w", err)
	}
	store, err := taint.NewValkeyRunStoreWithClient(client)
	if err != nil {
		return toolgw.RunTaintHook{}, "", false, fmt.Errorf("tool-gw: run taint store: %w", err)
	}
	hook.Reader, hook.Merger = store, store
	return hook, gateInstalled, bindingDefault, nil
}

// newHITLRedeemer checks the token key and Valkey settings and builds the redeemer.
func newHITLRedeemer(ctx context.Context, cfg gateConfig, provider secrets.SecretProvider) (toolgw.TokenRedeemer, error) {
	if provider == nil {
		return nil, fmt.Errorf("tool-gw: %s or %s=vault is required with %s (hitl token key)", envSecretDir, envBackend, envHITLEnabled)
	}
	key, err := provider.Get(ctx, hitl.TokenKeySecretName)
	if err != nil || len(key) < minTokenKeyBytes {
		return nil, fmt.Errorf("tool-gw: hitl token key %s missing or shorter than %d bytes", hitl.TokenKeySecretName, minTokenKeyBytes)
	}
	if cfg.HITLValkeyAddr == "" {
		return nil, fmt.Errorf("tool-gw: %s is required with %s", envHITLValkeyAddr, envHITLEnabled)
	}
	if cfg.HITLValkeyPassword == "" {
		return nil, fmt.Errorf("tool-gw: %s is required with %s", envHITLValkeyPassword, envHITLEnabled)
	}
	client, err := sharedValkey(cfg.Valkey, cfg.HITLValkeyAddr, cfg.HITLValkeyPassword)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: hitl token store: %w", err)
	}
	store, err := hitl.NewValkeyTokenStoreWithClient(client)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: hitl token store: %w", err)
	}
	tokens, err := hitl.NewTokens(provider, store)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: hitl tokens: %w", err)
	}
	return hitlRedeemer(tokens), nil
}

// registerBootGates publishes toolgw_boot_gates{gate,state}: 1 for each gate's state.
func registerBootGates(registerer prometheus.Registerer, states map[string]string) error {
	gauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "toolgw_boot_gates", Help: "Gate wiring at boot (1 for the gate's state: installed or off)."},
		[]string{"gate", "state"})
	if err := registerer.Register(gauge); err != nil {
		var already prometheus.AlreadyRegisteredError
		if !errors.As(err, &already) {
			return err
		}
		gauge = already.ExistingCollector.(*prometheus.GaugeVec)
	}
	for gate, state := range states {
		gauge.WithLabelValues(gate, state).Set(1)
	}
	return nil
}

// newAutonomyHook validates the autonomy switch: it needs the agp.identity
// gates (the label is computed from the risk and HITL outcomes) and the gateway database (the
// high_consequence registry and the two-approver lookup), and a readable, compilable
// autonomy.rego. Any of these missing with the switch on is a boot error.
func newAutonomyHook(cfg gateConfig, db *sql.DB) (toolgw.AutonomyGateHook, error) {
	if !cfg.Identity {
		return toolgw.AutonomyGateHook{}, fmt.Errorf("tool-gw: %s requires %s", envAutonomyEnabled, envIdentityEnabled)
	}
	if db == nil {
		return toolgw.AutonomyGateHook{}, fmt.Errorf("tool-gw: %s requires the gateway database", envAutonomyEnabled)
	}
	source, err := os.ReadFile(cfg.AutonomyPolicyFile)
	if err != nil || len(source) == 0 {
		return toolgw.AutonomyGateHook{}, fmt.Errorf("tool-gw: autonomy policy %s unreadable or empty", envAutonomyPolicy)
	}
	compiled, err := toolgw.NewAutonomyPolicy(string(source))
	if err != nil {
		return toolgw.AutonomyGateHook{}, fmt.Errorf("tool-gw: autonomy policy %s invalid: %w", envAutonomyPolicy, err)
	}
	pack, err := autonomy.NewPack()
	if err != nil {
		return toolgw.AutonomyGateHook{}, err
	}
	return toolgw.AutonomyGateHook{
		Label:           autonomyLabel(pack),
		HighConsequence: sod.NewConsequenceSource(db).HighConsequence,
		MakerChecker:    makerCheckerLookup(hitl.NewMakerCheckerLookup(db), time.Now),
		Policy:          compiled,
	}, nil
}

// autonomyLabel adapts the l4-autonomy-v1 pack (governance never imports internal/exec).
func autonomyLabel(pack *autonomy.Pack) func(toolgw.AutonomyFactors) (toolgw.AutonomyLabel, error) {
	return func(f toolgw.AutonomyFactors) (toolgw.AutonomyLabel, error) {
		score, high := f.RiskScore, f.HighConsequence
		d, err := pack.Evaluate(autonomy.Input{RiskDecision: f.RiskDecision, RiskScore: &score, HITLDecision: f.HITLDecision,
			HighConsequence: &high, EnforcementPoint: autonomy.EnforcementToolGateway})
		if err != nil {
			return toolgw.AutonomyLabel{}, err
		}
		return toolgw.AutonomyLabel{Label: string(d.Label), Outcome: string(d.Outcome), MakerCheckerRequired: d.MakerCheckerRequired}, nil
	}
}

// makerCheckerLookup computes the call digest from this call only (tenant, the envelope's
// agent run, capability, pinned tool version and the canonical arguments digest) and looks
// the two-approver record up server-side. It never reads a decision from the envelope.
func makerCheckerLookup(lookup *hitl.MakerCheckerLookup, now func() time.Time) func(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) string {
	return func(ctx context.Context, call toolgw.Call, envelope *platformv1.ActionEnvelopeV1) string {
		run := envelope.GetLabels()["agent_run_id"]
		args, err := hitl.ArgumentsDigest(call.Arguments)
		if err != nil {
			return hitl.MakerCheckerAbsent
		}
		digest := hitl.CallDigest(call.TenantID, run, call.Capability, call.ToolVersion, args)
		return lookup.Decision(ctx, call.TenantID, digest, run, call.Capability, call.ToolVersion, args, now())
	}
}
