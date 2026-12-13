package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// gate wiring units: risk map and token key are boot requirements, the HITL
// approval gate is installed instead of (never after) the risk gate, the approval token is
// stripped before anything downstream sees it, and a Valkey outage during redeem is a
// dependency failure (503), never an allow or a deny.

// writeTokenKey writes the hitl token key under a fresh TOOLGW_SECRET_DIR.
func writeTokenKey(t *testing.T, key []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, filepath.FromSlash(hitl.TokenKeySecretName))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

var testTokenKey = []byte("0123456789abcdef0123456789abcdef-hitl-test-key")

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func hitlEnv(t *testing.T) {
	t.Helper()
	localFakeEnv(t)
	t.Setenv("AGP_IDENTITY_HITL_ENABLED", "true")
	t.Setenv("TOOLGW_SECRET_DIR", writeTokenKey(t, testTokenKey))
	t.Setenv("TOOLGW_HITL_VALKEY_ADDR", closedAddr(t))
	t.Setenv("TOOLGW_HITL_VALKEY_PASSWORD", "valkey-test-password")
}

// TestRiskMapRequired: identity on without a readable, compilable risk map is a boot error
// and no gate is registered (never a gateway without a risk gate).
func TestRiskMapRequired(t *testing.T) {
	invalid := filepath.Join(t.TempDir(), "risk_map.rego")
	if err := os.WriteFile(invalid, []byte("package governance.risk_map\n\ndecision := {{{ not rego\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.rego")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"default_path_absent": "",
		"missing":             filepath.Join(t.TempDir(), "absent.rego"),
		"invalid":             invalid,
		"empty":               empty,
	} {
		t.Run(name, func(t *testing.T) {
			localFakeEnv(t)
			t.Setenv("TOOLGW_RISK_MAP_FILE", path)
			reg := &recordingRegistrars{}
			_, err := boot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
			if err == nil || !strings.Contains(err.Error(), "risk map") {
				t.Fatalf("boot with risk map %s = %v, want a risk map boot error", name, err)
			}
			for _, call := range reg.calls {
				if call == "risk_gate" || call == "approval_gate" {
					t.Fatalf("%s registered despite the risk map error", call)
				}
			}
		})
	}
	t.Run("hitl_mode_too", func(t *testing.T) {
		hitlEnv(t)
		t.Setenv("TOOLGW_RISK_MAP_FILE", invalid)
		if _, err := boot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}}); err == nil || !strings.Contains(err.Error(), "risk map") {
			t.Fatalf("hitl boot with invalid risk map = %v", err)
		}
	})
}

// TestTokenKeyRequired: HITL on without the token key (no secret dir, no key file, a key
// shorter than hitl's 32-byte minimum) or without its Valkey is a boot error.
func TestTokenKeyRequired(t *testing.T) {
	cases := map[string]func(*testing.T){
		"secret_dir_unset": func(t *testing.T) { t.Setenv("TOOLGW_SECRET_DIR", "") },
		"key_file_missing": func(t *testing.T) { t.Setenv("TOOLGW_SECRET_DIR", t.TempDir()) },
		"key_too_short": func(t *testing.T) {
			t.Setenv("TOOLGW_SECRET_DIR", writeTokenKey(t, []byte("0123456789abcdef0123456789abcde")))
		},
		"key_empty":         func(t *testing.T) { t.Setenv("TOOLGW_SECRET_DIR", writeTokenKey(t, []byte("\n"))) },
		"valkey_addr_unset": func(t *testing.T) { t.Setenv("TOOLGW_HITL_VALKEY_ADDR", "") },
		"valkey_password":   func(t *testing.T) { t.Setenv("TOOLGW_HITL_VALKEY_PASSWORD", "") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			hitlEnv(t)
			mutate(t)
			reg := &recordingRegistrars{}
			_, err := boot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
			if err == nil {
				t.Fatalf("HITL boot accepted %s", name)
			}
			if len(reg.approval) != 0 || len(reg.risk) != 0 {
				t.Fatalf("%s: gates registered despite the boot error: %v", name, reg.calls)
			}
		})
	}
	t.Run("valid_key_boots", func(t *testing.T) {
		hitlEnv(t)
		reg := &recordingRegistrars{}
		p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		if len(reg.approval) != 1 {
			t.Fatalf("approval gate not installed with a valid key: %v", reg.calls)
		}
		if got := bootGateState(t, p.metrics, "approval"); got != "installed" {
			t.Fatalf("toolgw_boot_gates approval = %q", got)
		}
	})
}

// TestApprovalInstallOrder (B2): with HITL on only InstallApprovalGate is called (it
// registers the hitl risk wrapper itself; a later InstallRiskGate would overwrite it). The
// wrapped risk hook is the production one: risk.Score, the real risk map, the fail-closed
// worst-case context (B3) and the Postgres emitter. Risk-only mode is the mirror image.
func TestApprovalInstallOrder(t *testing.T) {
	t.Run("hitl_on_approval_only", func(t *testing.T) {
		hitlEnv(t)
		reg := &recordingRegistrars{}
		mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		if len(reg.risk) != 0 {
			t.Fatalf("InstallRiskGate called with HITL on (would overwrite the hitl wrapper): %v", reg.calls)
		}
		if len(reg.approval) != 1 {
			t.Fatalf("InstallApprovalGate calls = %d, want 1: %v", len(reg.approval), reg.calls)
		}
		hook := reg.approval[0]
		if hook.Redeem == nil {
			t.Fatal("approval gate has no redeemer")
		}
		inner, ok := hook.Risk.(toolgw.RiskGateHook)
		if !ok {
			t.Fatalf("approval gate wraps %T, want toolgw.RiskGateHook", hook.Risk)
		}
		assertProductionRiskHook(t, inner)
	})
	t.Run("hitl_off_risk_only", func(t *testing.T) {
		localFakeEnv(t)
		t.Setenv("AGP_IDENTITY_HITL_ENABLED", "false")
		reg := &recordingRegistrars{}
		p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		if len(reg.approval) != 0 || len(reg.risk) != 1 {
			t.Fatalf("risk-only mode calls = %v", reg.calls)
		}
		assertProductionRiskHook(t, reg.risk[0])
		if bootGateState(t, p.metrics, "risk") != "installed" || bootGateState(t, p.metrics, "approval") != "off" {
			t.Fatalf("boot gate states risk=%q approval=%q", bootGateState(t, p.metrics, "risk"), bootGateState(t, p.metrics, "approval"))
		}
	})
	t.Run("a2a_on_installs_peer_guard", func(t *testing.T) {
		localFakeEnv(t)
		t.Setenv("AGP_A2A_ENABLED", "true")
		reg := &recordingRegistrars{}
		p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		if !contains(reg.calls, "peer_call_guard") || reg.a2a == nil || !reg.a2a(context.Background()) {
			t.Fatalf("a2a on: calls=%v", reg.calls)
		}
		if got := bootGateState(t, p.metrics, "peer_call"); got != "installed" {
			t.Fatalf("toolgw_boot_gates peer_call = %q", got)
		}
	})
	t.Run("a2a_off_pack_off_no_guard", func(t *testing.T) {
		localFakeEnv(t)
		t.Setenv("AGP_A2A_ENABLED", "")
		reg := &recordingRegistrars{}
		mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		if contains(reg.calls, "peer_call_guard") || reg.a2a == nil || reg.a2a(context.Background()) {
			t.Fatalf("a2a off: calls=%v", reg.calls)
		}
	})
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func assertProductionRiskHook(t *testing.T, h toolgw.RiskGateHook) {
	t.Helper()
	if h.Map == nil || h.Scorer == nil || h.Emitter == nil {
		t.Fatalf("risk hook incomplete: %+v", h)
	}
	if _, ok := h.Context.(toolgw.FailClosedRiskContext); !ok {
		t.Fatalf("risk context is %T, want toolgw.FailClosedRiskContext, the fail-closed default", h.Context)
	}
	if _, ok := h.Emitter.(toolgw.PostgresRiskEmitter); !ok {
		t.Fatalf("risk emitter is %T, want toolgw.PostgresRiskEmitter", h.Emitter)
	}
	factors := toolgw.RiskFactors{ToolName: "dataset.read", BaseRisk: 1, Labels: []string{"dataset", "read"}, Environment: "local",
		BlastRadius: toolgw.MaxRiskBlastRadius, Reversible: true, TrustScore: 0, ChainDepth: 2}
	want := risk.Score(risk.RiskInput{ToolName: factors.ToolName, BaseRisk: factors.BaseRisk, Labels: factors.Labels, Environment: factors.Environment,
		BlastRadius: factors.BlastRadius, Reversible: factors.Reversible, TrustScore: factors.TrustScore, ChainDepth: factors.ChainDepth}).Score
	if got := h.Scorer(factors); got != want {
		t.Fatalf("scorer = %d, want risk.Score = %d", got, want)
	}
	// the production hook explains its score (the breakdown of a hitl_required 412).
	if h.Explain == nil {
		t.Fatal("risk hook has no explainer: a 412 hitl_required would carry no breakdown")
	}
	total := 0
	for _, p := range h.Explain(factors) {
		total += p.Points
	}
	if total != want {
		t.Fatalf("explainer lines add up to %d, want the score %d", total, want)
	}
	if got := h.Map.Decide(context.Background(), 80, true); got != toolgw.RiskApprove {
		t.Fatalf("risk map decides 80 as %q, want approve (not the real risk_map.rego?)", got)
	}
	rc, err := h.Context.RiskContext(context.Background(), toolgw.Call{}, &platformv1.ActionEnvelopeV1{})
	if err != nil || rc.BlastRadius != toolgw.MaxRiskBlastRadius || rc.TrustScore != 0 {
		t.Fatalf("risk context = %+v %v, want worst case", rc, err)
	}
}

// capturingRedeemer records the token the approval gate hands it.
type capturingRedeemer struct {
	mu     sync.Mutex
	tokens []string
}

func (c *capturingRedeemer) Redeem(_ context.Context, token string, _ toolgw.TokenBinding) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = append(c.tokens, token)
	return "", nil
}

// TestApprovalTokenStrippedDownstream (B1): the chain main() serves is
// tele.Wrap(auth.Wrap(WithApprovalToken(mux))): nothing behind it sees the
// X-Ent-Hitl-Capability-Token header, yet the approval gate still receives the token.
func TestApprovalTokenStrippedDownstream(t *testing.T) {
	localFakeEnv(t)
	issuer := newLocalFakeIssuer(t)
	p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: issuer}})
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	redeemer := &capturingRedeemer{}
	gate := toolgw.ApprovalGateHook{Risk: toolgw.RiskGateHook{}, Redeem: redeemer.Redeem}
	var seenHeader []string
	var gateErr error
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Values(toolgw.ApprovalTokenHeader)
		gateErr = gate.Authorize(r.Context(), toolgw.Call{}, &platformv1.ActionEnvelopeV1{})
		w.WriteHeader(http.StatusNoContent)
	})
	handler := handlerChain(tele.Wrap, p.identity.Auth, probe)
	const token = "hitl1.e30.c2lnbmF0dXJl"
	rec := serve(handler, http.MethodPost, invokePath, map[string]string{toolgw.ApprovalTokenHeader: token})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("probe status = %d", rec.Code)
	}
	if len(seenHeader) != 0 {
		t.Fatalf("approval token header reached downstream: %v", seenHeader)
	}
	if gateErr != nil || len(redeemer.tokens) != 1 || redeemer.tokens[0] != token {
		t.Fatalf("approval gate did not receive the stripped token: err=%v tokens=%v", gateErr, redeemer.tokens)
	}
	// The served process uses the same chain: a token on a real invoke never appears in
	// the response or the logs, and the request is still authenticated first (401 here).
	logs := &bytes.Buffer{}
	p2 := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: issuer, Logger: newBufferLogger(logs)}})
	rec = serve(p2.Handler, http.MethodPost, invokePath, map[string]string{toolgw.ApprovalTokenHeader: token})
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), token) || strings.Contains(logs.String(), token) {
		t.Fatalf("served chain leaked or mishandled the token: %d body=%s logs=%s", rec.Code, rec.Body.String(), logs.String())
	}
}

// memTokenStore is an in-memory hitl.TokenStore used only to mint a correctly signed token.
type memTokenStore struct{ digests map[string]string }

func (m *memTokenStore) Put(_ context.Context, jti, digest string, _ time.Duration) error {
	m.digests[jti] = digest
	return nil
}
func (m *memTokenStore) Consume(context.Context, string, string) (hitl.ConsumeResult, error) {
	return hitl.Unknown, errors.New("mint-only store")
}
func (m *memTokenStore) Revoke(context.Context, string) error { return nil }

// TestRedeemValkeyDown503: with HITL on and the token Valkey unreachable, redeeming a
// correctly signed token is a dependency error, which the approval gate turns into
// toolgw.ErrDependency (the gateway's 503 class; the end-to-end 503 is asserted in
// TestInvokeRiskAndApproval/valkey_down_503). It is never an allow and never a deny reason.
func TestRedeemValkeyDown503(t *testing.T) {
	hitlEnv(t)
	reg := &recordingRegistrars{}
	mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
	if len(reg.approval) != 1 {
		t.Fatalf("approval gate not installed: %v", reg.calls)
	}
	hook := reg.approval[0]
	minter, err := hitl.NewTokens(projectedSecrets{dir: os.Getenv("TOOLGW_SECRET_DIR")}, &memTokenStore{digests: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	args := json.RawMessage(`{"dataset_id":"ds_1"}`)
	binding := hitl.Binding{TenantID: testTenant, PrincipalID: testAgent, ActionID: "01999999-0000-7000-8000-000000000a03",
		Capability: "dataset.read", ToolVersion: 1, ResourceType: "dataset", ResourceID: "01999999-0000-7000-8000-000000000a04",
		Environment: "local", Arguments: args}
	token, _, err := minter.Mint(context.Background(), "01999999-0000-7000-8000-000000000a05", binding)
	if err != nil {
		t.Fatal(err)
	}
	reason, err := hook.Redeem(context.Background(), token, toolgw.TokenBinding(binding))
	if err == nil || reason != "" {
		t.Fatalf("redeem with Valkey down = (%q, %v), want a dependency error", reason, err)
	}
	var gateErr error
	handler := toolgw.WithApprovalToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envelope := &platformv1.ActionEnvelopeV1{TenantId: testTenant, ActionId: binding.ActionID,
			Principal: &platformv1.PrincipalRefV1{Id: testAgent, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
			Resource:  &platformv1.ResourceRefV1{Type: binding.ResourceType, Id: binding.ResourceID}}
		gateErr = hook.Authorize(r.Context(), toolgw.Call{TenantID: testTenant, ActionID: binding.ActionID, Capability: binding.Capability,
			ToolVersion: 1, Environment: "local", Arguments: args}, envelope)
	}))
	serve(handler, http.MethodPost, invokePath, map[string]string{toolgw.ApprovalTokenHeader: token})
	if !errors.Is(gateErr, toolgw.ErrDependency) {
		t.Fatalf("approval gate with Valkey down = %v, want toolgw.ErrDependency (503)", gateErr)
	}
}

// ---- autonomy switch ----------------------------------------------------

func autonomyPolicyPath() string { return "../../policies/platform/autonomy.rego" }

// unreachableDB is a *sql.DB whose every query fails (nothing listens on its address).
func unreachableDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "postgres://tenancy_app:x@"+closedAddr(t)+"/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func autonomyRegistrars(installed *[]toolgw.AutonomyGateHook) *gateRegistrars {
	reg := (&recordingRegistrars{}).registrars()
	reg.InstallAutonomyGate = func(h toolgw.AutonomyGateHook) error { *installed = append(*installed, h); return nil }
	return reg
}

// TestAutonomySwitchBoot: AGP_AUTONOMY_L4_ENABLED on with an invalid configuration (identity
// off, no database, a missing or invalid autonomy.rego) is a boot error and registers nothing;
// off installs no autonomy gate.
func TestAutonomySwitchBoot(t *testing.T) {
	invalid := filepath.Join(t.TempDir(), "autonomy.rego")
	if err := os.WriteFile(invalid, []byte("package platform.autonomy\n\ndecision := {{ nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := gateConfig{Identity: true, Autonomy: true, RiskMapFile: riskMapPath(t), AutonomyPolicyFile: autonomyPolicyPath()}
	for name, c := range map[string]struct {
		cfg gateConfig
		db  bool
	}{
		"identity_off": {cfg: gateConfig{Autonomy: true, RiskMapFile: riskMapPath(t), AutonomyPolicyFile: autonomyPolicyPath()}, db: true},
		"no_database":  {cfg: valid},
		"policy_missing": {cfg: gateConfig{Identity: true, Autonomy: true, RiskMapFile: riskMapPath(t),
			AutonomyPolicyFile: filepath.Join(t.TempDir(), "absent.rego")}, db: true},
		"policy_invalid": {cfg: gateConfig{Identity: true, Autonomy: true, RiskMapFile: riskMapPath(t), AutonomyPolicyFile: invalid}, db: true},
	} {
		t.Run(name, func(t *testing.T) {
			var installed []toolgw.AutonomyGateHook
			var db *sql.DB
			if c.db {
				db = unreachableDB(t)
			}
			if _, err := installGates(context.Background(), c.cfg, db, nil, gateOptions{Registrars: autonomyRegistrars(&installed)}); err == nil {
				t.Fatalf("%s booted", name)
			}
			if len(installed) != 0 {
				t.Fatal("autonomy gate registered despite the boot error")
			}
		})
	}
	var installed []toolgw.AutonomyGateHook
	states, err := installGates(context.Background(), valid, unreachableDB(t), nil, gateOptions{Registrars: autonomyRegistrars(&installed)})
	if err != nil || len(installed) != 1 || states["autonomy"] != gateInstalled {
		t.Fatalf("valid switch: %v installed=%d states=%v", err, len(installed), states)
	}
	off := valid
	off.Autonomy = false
	installed = nil
	if states, err = installGates(context.Background(), off, unreachableDB(t), nil, gateOptions{Registrars: autonomyRegistrars(&installed)}); err != nil ||
		len(installed) != 0 || states["autonomy"] != gateOff {
		t.Fatalf("switch off: %v installed=%d states=%v", err, len(installed), states)
	}
	t.Setenv("AGP_AUTONOMY_L4_ENABLED", "true")
	t.Setenv("TOOLGW_AUTONOMY_POLICY_FILE", "")
	if cfg := loadGateConfig(os.Getenv); !cfg.Autonomy || cfg.AutonomyPolicyFile != defaultAutonomyPolicyFile {
		t.Fatalf("config %+v", cfg)
	}
}

// TestGateOrderAutonomyPlacement: approval < autonomy < peer_call; with the switch off the
// order is exactly the previous one (the integration TestGateOrderPinned runs both).
func TestGateOrderAutonomyPlacement(t *testing.T) {
	idx := func(name string) int {
		for i, g := range gateOrder {
			if g == name {
				return i
			}
		}
		return -1
	}
	if !(idx("approval") < idx("autonomy") && idx("autonomy") < idx("peer_call")) || idx("opa") >= idx("autonomy") {
		t.Fatalf("gate order %v", gateOrder)
	}
	var without []string
	for _, g := range gateOrder {
		if g != "autonomy" {
			without = append(without, g)
		}
	}
	if strings.Join(without, ",") != strings.Join(gateOrderAutonomyOff, ",") {
		t.Fatalf("off order %v, want %v", gateOrderAutonomyOff, without)
	}
}

// TestFirstOPAGateUnaffected: with the switch on, the first opa gate (data.platform.authz,
// authz.rego unchanged) allows an otherwise-allowed call that has no autonomy input; the
// autonomy entrypoint, evaluated on the same input, denies it (it is a separate query).
func TestFirstOPAGateUnaffected(t *testing.T) {
	t.Setenv("AGP_AUTONOMY_L4_ENABLED", "true")
	if !loadGateConfig(os.Getenv).Autonomy {
		t.Fatal("switch not on")
	}
	authz, err := os.ReadFile("../../policies/platform/authz.rego")
	if err != nil {
		t.Fatal(err)
	}
	eval := policy.New("platform-authz", map[string]string{"authz.rego": string(authz)})
	envelope := &platformv1.ActionEnvelopeV1{Version: "1", Purpose: "evaluate", Capability: "dataset.read", Environment: "local",
		Classification: []string{"internal"}, Principal: &platformv1.PrincipalRefV1{Id: "01900000-0000-7000-8000-0000000000a2", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Resource: &platformv1.ResourceRefV1{Type: "dataset", Id: "01900000-0000-7000-8000-0000000000a3"}, Risk: &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}}
	input := policy.InputFromEnvelope(envelope)
	if input.Autonomy != nil {
		t.Fatal("first gate input carries autonomy")
	}
	if d := eval.Decide(context.Background(), input); d.Outcome != "allow" {
		t.Fatalf("first opa gate = %+v, want allow", d)
	}
	src, err := os.ReadFile(autonomyPolicyPath())
	if err != nil {
		t.Fatal(err)
	}
	second, err := toolgw.NewAutonomyPolicy(string(src))
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := second.Decide(context.Background(), input); ok || reason != "autonomy_input_invalid" {
		t.Fatalf("autonomy entrypoint on the first gate's input = %v %s", ok, reason)
	}
}

// TestHighConsequenceMissIsTrue: with the switch on, a registry read that fails (or misses) is
// high consequence, and the two-approver lookup of an unreachable store is absent.
func TestHighConsequenceMissIsTrue(t *testing.T) {
	hook, err := newAutonomyHook(gateConfig{Identity: true, Autonomy: true, AutonomyPolicyFile: autonomyPolicyPath()}, unreachableDB(t))
	if err != nil {
		t.Fatal(err)
	}
	tenant := "01900000-0000-7000-8000-0000000000a1"
	if !hook.HighConsequence(context.Background(), tenant, "refunds.issue", 1) {
		t.Fatal("registry read error is not high consequence")
	}
	call := toolgw.Call{TenantID: tenant, Capability: "refunds.issue", ToolVersion: 1, Arguments: json.RawMessage(`{"a":1}`)}
	env := &platformv1.ActionEnvelopeV1{Labels: map[string]string{"agent_run_id": "01900000-0000-7000-8000-0000000000a4", "maker_checker_decision": "approved"}}
	if got := hook.MakerChecker(context.Background(), call, env); got != hitl.MakerCheckerAbsent {
		t.Fatalf("lookup without a store = %q", got)
	}
}

// TestAutonomyGateWiring: the injected label is the real l4-autonomy-v1 pack.
func TestAutonomyGateWiring(t *testing.T) {
	hook, err := newAutonomyHook(gateConfig{Identity: true, Autonomy: true, AutonomyPolicyFile: autonomyPolicyPath()}, unreachableDB(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    toolgw.AutonomyFactors
		want toolgw.AutonomyLabel
	}{
		{toolgw.AutonomyFactors{RiskDecision: "allow", RiskScore: 10, HITLDecision: "not_requested"}, toolgw.AutonomyLabel{Label: "L4", Outcome: "allow"}},
		{toolgw.AutonomyFactors{RiskDecision: "approve", RiskScore: 75, HITLDecision: "approved", HighConsequence: true}, toolgw.AutonomyLabel{Label: "L3", Outcome: "allow", MakerCheckerRequired: true}},
		{toolgw.AutonomyFactors{RiskDecision: "allow", RiskScore: 30, HITLDecision: "not_requested"}, toolgw.AutonomyLabel{Label: "L3", Outcome: "hitl_required"}},
	} {
		got, err := hook.Label(c.f)
		if err != nil || got != c.want {
			t.Fatalf("%+v = %+v %v, want %+v", c.f, got, err, c.want)
		}
	}
	if _, err := hook.Label(toolgw.AutonomyFactors{RiskDecision: "allow", RiskScore: 95, HITLDecision: "not_requested"}); err == nil {
		t.Fatal("a score outside its band labeled")
	}
}

// runBindingTenant is the i-th distinct lowercase UUIDv7 tenant id of the run-binding tests.
func runBindingTenant(i int) string { return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0xb000+i) }

// TestRunBindingRule: require_run_binding defaults on in staging, prod-saas,
// dedicated, airgap and hybrid-control and off elsewhere; TOOLGW_REQUIRE_RUN_BINDING overrides
// the default; each listed tenant gets the opposite; a malformed setting is a boot error that
// names the variable and never the value.
func TestRunBindingRule(t *testing.T) {
	tenantA, tenantB := runBindingTenant(1), runBindingTenant(2)
	for _, c := range []struct {
		name      string
		cfg       gateConfig
		def, a, b bool
	}{
		{"staging", gateConfig{Environment: "staging"}, true, true, true},
		{"prod-saas", gateConfig{Environment: "prod-saas"}, true, true, true},
		{"dedicated", gateConfig{Environment: "dedicated"}, true, true, true},
		{"airgap", gateConfig{Environment: "airgap"}, true, true, true},
		{"hybrid-control", gateConfig{Environment: "hybrid-control"}, true, true, true},
		{"local", gateConfig{Environment: "local"}, false, false, false},
		{"ci", gateConfig{Environment: "ci"}, false, false, false},
		{"hybrid-dp", gateConfig{Environment: "hybrid-dp"}, false, false, false},
		{"unset", gateConfig{}, false, false, false},
		{"prod-saas override false", gateConfig{Environment: "prod-saas", RequireRunBinding: "false"}, false, false, false},
		{"local override true", gateConfig{Environment: "local", RequireRunBinding: "true"}, true, true, true},
		{"prod-saas except A", gateConfig{Environment: "prod-saas", RunBindingExcept: tenantA}, true, false, true},
		{"local except A", gateConfig{Environment: "local", RunBindingExcept: tenantA}, false, true, false},
	} {
		required, def, err := runBindingRule(c.cfg)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if def != c.def || required(tenantA) != c.a || required(tenantB) != c.b {
			t.Fatalf("%s: default %t, A %t, B %t; want %t %t %t", c.name, def, required(tenantA), required(tenantB), c.def, c.a, c.b)
		}
	}

	distinct := func(n int) string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = runBindingTenant(i)
		}
		return strings.Join(ids, ",")
	}
	if _, _, err := runBindingRule(gateConfig{Environment: "prod-saas", RunBindingExcept: distinct(256)}); err != nil {
		t.Fatalf("256 distinct tenants refused: %v", err)
	}
	for name, c := range map[string]struct {
		cfg      gateConfig
		variable string
		value    string
	}{
		"not a boolean": {gateConfig{RequireRunBinding: "yes"}, "TOOLGW_REQUIRE_RUN_BINDING", "yes"},
		"uppercase id":  {gateConfig{RunBindingExcept: strings.ToUpper(runBindingTenant(10))}, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", strings.ToUpper(runBindingTenant(10))},
		"uuidv4 id":     {gateConfig{RunBindingExcept: "01999999-0000-4000-8000-00000000b00a"}, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", "01999999-0000-4000-8000-00000000b00a"},
		"duplicate":     {gateConfig{RunBindingExcept: tenantA + "," + tenantA}, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", tenantA},
		"empty element": {gateConfig{RunBindingExcept: tenantA + ","}, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", tenantA},
		"257 tenants":   {gateConfig{RunBindingExcept: distinct(257)}, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", runBindingTenant(256)},
	} {
		_, _, err := runBindingRule(c.cfg)
		if err == nil || !strings.Contains(err.Error(), c.variable) || strings.Contains(err.Error(), c.value) {
			t.Fatalf("%s: %v, want an error naming %s and not the value", name, err, c.variable)
		}
	}
}

// TestNewRunTaintHook (F13): without a store the hook has no reader (state off); with both
// settings the reader is the Valkey run store (state installed); either alone, and a bad binding
// setting, is a boot error.
func TestNewRunTaintHook(t *testing.T) {
	hook, state, def, err := newRunTaintHook(gateConfig{Environment: "staging"})
	if err != nil || hook.Reader != nil || hook.Required == nil || state != gateOff || !def {
		t.Fatalf("no store: reader %v state %q default %t err %v", hook.Reader, state, def, err)
	}
	hook, state, def, err = newRunTaintHook(gateConfig{Environment: "local", RunTaintValkeyAddr: "127.0.0.1:6379", RunTaintValkeyPassword: "pw"})
	if _, ok := hook.Reader.(*taint.ValkeyRunStore); err != nil || !ok || state != gateInstalled || def {
		t.Fatalf("store: reader %T state %q default %t err %v", hook.Reader, state, def, err)
	}
	for name, cfg := range map[string]gateConfig{
		"address only":  {RunTaintValkeyAddr: "127.0.0.1:6379"},
		"password only": {RunTaintValkeyPassword: "pw"},
	} {
		if _, _, _, err := newRunTaintHook(cfg); err == nil || !strings.Contains(err.Error(), "TOOLGW_RUN_TAINT_VALKEY_ADDR") ||
			!strings.Contains(err.Error(), "TOOLGW_RUN_TAINT_VALKEY_PASSWORD") || strings.Contains(err.Error(), "pw") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, _, _, err := newRunTaintHook(gateConfig{RequireRunBinding: "maybe", RunTaintValkeyAddr: "127.0.0.1:6379", RunTaintValkeyPassword: "pw"}); err == nil ||
		!strings.Contains(err.Error(), "TOOLGW_REQUIRE_RUN_BINDING") {
		t.Fatalf("bad binding setting: %v", err)
	}
}

// TestRunTaintBootWiring (F13, F14): boot installs the stage exactly once whenever agp.tools is
// on, with a reader only when the store is configured (the password from its _FILE form too), and
// reports run_taint and run_binding on toolgw_boot_gates. No Valkey is contacted at boot.
func TestRunTaintBootWiring(t *testing.T) {
	bootWith := func(t *testing.T, env map[string]string) (*recordingRegistrars, *testProcess, error) {
		localFakeEnv(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		reg := &recordingRegistrars{}
		p, err := boot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		return reg, p, err
	}
	t.Run("no store", func(t *testing.T) {
		reg, p, err := bootWith(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(reg.runTaint) != 1 || reg.runTaint[0].Reader != nil {
			t.Fatalf("installs %d, reader %v", len(reg.runTaint), reg.runTaint)
		}
		if a, b := bootGateState(t, p.metrics, "run_taint"), bootGateState(t, p.metrics, "run_binding"); a != "off" || b != "off" {
			t.Fatalf("run_taint %q run_binding %q", a, b)
		}
	})
	t.Run("store from a password file", func(t *testing.T) {
		reg, p, err := bootWith(t, map[string]string{"TOOLGW_RUN_TAINT_VALKEY_ADDR": "127.0.0.1:6379",
			"TOOLGW_RUN_TAINT_VALKEY_PASSWORD_FILE": writeTemp(t, "run-taint-password", []byte("run-taint-pw\n"))})
		if err != nil {
			t.Fatal(err)
		}
		if len(reg.runTaint) != 1 {
			t.Fatalf("installs %d", len(reg.runTaint))
		}
		if _, ok := reg.runTaint[0].Reader.(*taint.ValkeyRunStore); !ok {
			t.Fatalf("reader %T", reg.runTaint[0].Reader)
		}
		if state := bootGateState(t, p.metrics, "run_taint"); state != "installed" {
			t.Fatalf("run_taint %q", state)
		}
	})
	t.Run("binding required", func(t *testing.T) {
		_, p, err := bootWith(t, map[string]string{"TOOLGW_REQUIRE_RUN_BINDING": "true"})
		if err != nil {
			t.Fatal(err)
		}
		if state := bootGateState(t, p.metrics, "run_binding"); state != "installed" {
			t.Fatalf("run_binding %q", state)
		}
	})
	t.Run("address without password", func(t *testing.T) {
		reg, _, err := bootWith(t, map[string]string{"TOOLGW_RUN_TAINT_VALKEY_ADDR": "127.0.0.1:6379"})
		if err == nil || !strings.Contains(err.Error(), "TOOLGW_RUN_TAINT_VALKEY_ADDR") || !strings.Contains(err.Error(), "TOOLGW_RUN_TAINT_VALKEY_PASSWORD") {
			t.Fatalf("boot = %v", err)
		}
		if len(reg.runTaint) != 0 {
			t.Fatal("the stage was installed despite the boot error")
		}
	})
}
