package main

// the worker's deprovision cascade plugin. The two workflows come together;
// outside local the dedicated evidence key and its keyring are mandatory, and the key must
// be an active, platform-wide key of that keyring; both variables are stray without the
// workflows. The activity wrapper counts outcomes and errors.

import (
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/deprovision"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/kill"

	"github.com/prometheus/client_golang/prometheus"
)

const evidenceTenant = "01999999-0000-7000-8000-0000000000a1"

// evidenceKey writes a fresh Ed25519 seed (hex) and a keyring holding its public key with the
// given status and tenant scope, plus an unrelated active key; it returns both paths and the
// seed's hex (to prove no message carries it).
func evidenceKey(t *testing.T, status, tenant string) (seedPath, keyringPath, seedHex string) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := ""
	if tenant != "" {
		scope = `,"tenant_id":"` + tenant + `"`
	}
	keyring := `{"keys":[{"key_id":"` + signer.KeyID() + `","public_key":"` + hex.EncodeToString(signer.PublicKey()) + `","status":"` + status + `"` + scope + `},` +
		`{"key_id":"` + decisionlog.VerdictKeyID(other) + `","public_key":"` + hex.EncodeToString(other) + `","status":"active"}]}`
	seedHex = hex.EncodeToString(seed)
	return secretFile(t, "seed", seedHex+"\n"), secretFile(t, "keyring.json", keyring), seedHex
}

func deprovisionEnv(t *testing.T, environment string) map[string]string {
	t.Helper()
	baseEnv(t, environment)
	env := pluginEnv(t)
	env["TEMPORAL_WORKFLOWS"] = deprovisionwf.CascadeWorkflowName + "," + deprovisionwf.SweeperWorkflowName
	env["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"], env["WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"], _ = evidenceKey(t, "active", "")
	return env
}

// TestDeprovisionWorkerConfig (F32): every refused configuration names its variable (or the
// pair of workflows) and carries no file bytes; local without a key is accepted (unsigned).
func TestDeprovisionWorkerConfig(t *testing.T) {
	cases := []struct {
		name, environment, want string
		edit                    func(t *testing.T, e map[string]string) string
	}{
		{"cascade_alone_local", "local", "requested together", func(_ *testing.T, e map[string]string) string {
			e["TEMPORAL_WORKFLOWS"] = deprovisionwf.CascadeWorkflowName
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
			return ""
		}},
		{"sweep_alone_ci", "ci", "requested together", func(_ *testing.T, e map[string]string) string {
			e["TEMPORAL_WORKFLOWS"] = deprovisionwf.SweeperWorkflowName
			return ""
		}},
		{"no_key_outside_local", "staging", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(_ *testing.T, e map[string]string) string {
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
			return ""
		}},
		{"key_without_keyring", "ci", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE", func(_ *testing.T, e map[string]string) string {
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
			return ""
		}},
		{"keyring_without_key_local", "local", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(_ *testing.T, e map[string]string) string {
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE")
			return ""
		}},
		{"key_malformed", "ci", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(t *testing.T, e map[string]string) string {
			e["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"] = secretFile(t, "seed", "not-a-seed-zz")
			return "not-a-seed-zz"
		}},
		{"keyring_malformed", "ci", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE", func(t *testing.T, e map[string]string) string {
			e["WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"] = secretFile(t, "keyring.json", `{"keys":"sentinel-ring"}`)
			return "sentinel-ring"
		}},
		{"key_not_active", "ci", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(t *testing.T, e map[string]string) string {
			var seed string
			e["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"], e["WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"], seed = evidenceKey(t, "retired", "")
			return seed
		}},
		{"key_not_in_keyring", "ci", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(t *testing.T, e map[string]string) string {
			var seed string
			e["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"], _, seed = evidenceKey(t, "active", "")
			return seed
		}},
		{"key_tenant_scoped", "ci", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(t *testing.T, e map[string]string) string {
			var seed string
			e["WORKER_DEPROVISION_EVIDENCE_KEY_FILE"], e["WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"], seed = evidenceKey(t, "active", evidenceTenant)
			return seed
		}},
		{"key_stray", "ci", "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", func(_ *testing.T, e map[string]string) string {
			e["TEMPORAL_WORKFLOWS"] = hybridretention.WorkflowName
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
			return ""
		}},
		{"keyring_stray_nothing_requested", "ci", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE", func(_ *testing.T, e map[string]string) string {
			e["TEMPORAL_WORKFLOWS"] = ""
			dropVars(e, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE")
			return ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := deprovisionEnv(t, tc.environment)
			secret := tc.edit(t, env)
			setEnv(t, env)
			_, err := loadGov(t)
			if err == nil {
				t.Fatalf("accepted: %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
			if secret != "" && strings.Contains(err.Error(), secret) {
				t.Fatalf("error carries file bytes: %q", err)
			}
		})
	}
	// Accepted: local without a key (unsigned), and ci with both.
	for _, environment := range []string{"local", "ci"} {
		env := deprovisionEnv(t, environment)
		if environment == "local" {
			dropVars(env, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
		}
		setEnv(t, env)
		c, err := loadGov(t)
		if err != nil {
			t.Fatalf("%s: %v", environment, err)
		}
		if !c.plugins.deprovisionCascade || !c.plugins.deprovisionSweep || !c.plugins.any() {
			t.Fatalf("%s: plugins %+v", environment, c.plugins)
		}
		reg := prometheus.NewRegistry()
		deps, err := buildPluginDeps(c, reg)
		if err != nil {
			t.Fatalf("%s: build: %v", environment, err)
		}
		t.Cleanup(deps.close)
		if deps.deprovisionActs == nil || (environment == "ci") != deps.deprovisionSigned {
			t.Fatalf("%s: activities %v signed %v", environment, deps.deprovisionActs, deps.deprovisionSigned)
		}
		r, err := registry(c, deps)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Names(); !reflect.DeepEqual(got, []string{deprovisionwf.CascadeWorkflowName, deprovisionwf.SweeperWorkflowName}) {
			t.Fatalf("%s: registry %v", environment, got)
		}
	}
}

// fakeCascadeActivities fails the steps and completes with a fixed state.
type fakeCascadeActivities struct{ state string }

func (fakeCascadeActivities) BeginCascade(context.Context, string, string) (deprovisionwf.Begin, error) {
	return deprovisionwf.Begin{}, errors.New("begin failed")
}

func (fakeCascadeActivities) RunStepPage(context.Context, string, string, string, string) (deprovisionwf.Page, error) {
	return deprovisionwf.Page{}, errors.New("step failed")
}

func (f fakeCascadeActivities) CompleteCascade(context.Context, string, string, string) (string, error) {
	if f.state == "" {
		return "", errors.New("complete failed")
	}
	return f.state, nil
}

func (fakeCascadeActivities) PendingCascades(context.Context, string) ([]string, error) {
	return nil, errors.New("pending failed")
}

// ClaimSponsorKills and EngageSponsorKill fail without a state, and succeed with one.
func (f fakeCascadeActivities) ClaimSponsorKills(context.Context, string) ([]deprovisionwf.SponsorKill, error) {
	if f.state == "" {
		return nil, errors.New("claim failed")
	}
	return nil, nil
}

func (f fakeCascadeActivities) EngageSponsorKill(context.Context, string, string, string) error {
	if f.state == "" {
		return fmt.Errorf("deprovision: sponsor kill: %w", kill.ErrUnavailable)
	}
	return nil
}

func gathered(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if !strings.HasPrefix(f.GetName(), "worker_deprovision_") {
			continue
		}
		for _, m := range f.GetMetric() {
			if len(m.GetLabel()) == 0 {
				out[f.GetName()] = m.GetCounter().GetValue()
				continue
			}
			out[f.GetName()+"/"+m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
		}
	}
	return out
}

// TestDeprovisionWorkerMetrics (F34): completions count their outcome and each failing
// activity its name (claim and kill included); engaged sponsor kills count; every series exists at
// 0 after composition.
func TestDeprovisionWorkerMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := newDeprovisionMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		"worker_deprovision_cascades_total/completed": 0, "worker_deprovision_cascades_total/superseded": 0,
		"worker_deprovision_cascade_errors_total/begin": 0, "worker_deprovision_cascade_errors_total/step": 0,
		"worker_deprovision_cascade_errors_total/complete": 0, "worker_deprovision_cascade_errors_total/pending": 0,
		"worker_deprovision_cascade_errors_total/claim": 0, "worker_deprovision_cascade_errors_total/kill": 0,
		"worker_deprovision_sponsor_kills_total": 0,
	}
	if got := gathered(t, reg); !reflect.DeepEqual(got, want) {
		t.Fatalf("series after composition %v, want %v", got, want)
	}
	ctx := context.Background()
	completing := countingDeprovision{Activities: fakeCascadeActivities{state: deprovisionwf.StateCompleted}, m: m}
	superseding := countingDeprovision{Activities: fakeCascadeActivities{state: deprovisionwf.StateSuperseded}, m: m}
	failing := countingDeprovision{Activities: fakeCascadeActivities{}, m: m}
	if _, err := completing.CompleteCascade(ctx, evidenceTenant, evidenceTenant, deprovisionwf.StateCompleted); err != nil {
		t.Fatal(err)
	}
	if _, err := superseding.CompleteCascade(ctx, evidenceTenant, evidenceTenant, deprovisionwf.StateSuperseded); err != nil {
		t.Fatal(err)
	}
	if _, err := failing.CompleteCascade(ctx, evidenceTenant, evidenceTenant, deprovisionwf.StateCompleted); err == nil {
		t.Fatal("complete error swallowed")
	}
	if _, err := failing.RunStepPage(ctx, evidenceTenant, evidenceTenant, deprovisionwf.StepDelegations, ""); err == nil {
		t.Fatal("step error swallowed")
	}
	if _, err := failing.RunStepPage(ctx, evidenceTenant, evidenceTenant, deprovisionwf.StepApprovals, ""); err == nil {
		t.Fatal("step error swallowed")
	}
	if _, err := failing.BeginCascade(ctx, evidenceTenant, evidenceTenant); err == nil {
		t.Fatal("begin error swallowed")
	}
	if _, err := failing.PendingCascades(ctx, evidenceTenant); err == nil {
		t.Fatal("pending error swallowed")
	}
	if _, err := failing.ClaimSponsorKills(ctx, evidenceTenant); err == nil {
		t.Fatal("claim error swallowed")
	}
	if _, err := completing.ClaimSponsorKills(ctx, evidenceTenant); err != nil {
		t.Fatal(err)
	}
	if err := failing.EngageSponsorKill(ctx, evidenceTenant, evidenceTenant, evidenceTenant); err == nil {
		t.Fatal("kill error swallowed")
	}
	for range 2 {
		if err := completing.EngageSponsorKill(ctx, evidenceTenant, evidenceTenant, evidenceTenant); err != nil {
			t.Fatal(err)
		}
	}
	want = map[string]float64{
		"worker_deprovision_cascades_total/completed": 1, "worker_deprovision_cascades_total/superseded": 1,
		"worker_deprovision_cascade_errors_total/begin": 1, "worker_deprovision_cascade_errors_total/step": 2,
		"worker_deprovision_cascade_errors_total/complete": 1, "worker_deprovision_cascade_errors_total/pending": 1,
		"worker_deprovision_cascade_errors_total/claim": 1, "worker_deprovision_cascade_errors_total/kill": 1,
		"worker_deprovision_sponsor_kills_total": 2,
	}
	if got := gathered(t, reg); !reflect.DeepEqual(got, want) {
		t.Fatalf("series %v, want %v", got, want)
	}
}

// killEnv adds complete kill settings (control-api's P-256 signing key, a key id, an existing
// fallback directory, a TTL) and Valkey to env.
func killEnv(t *testing.T, env map[string]string) {
	t.Helper()
	env["WORKER_KILL_SIGNING_KEY_FILE"] = secretFile(t, "private-key.pem", p256PEM(t, elliptic.P256(), "kill"))
	env["WORKER_KILL_KEY_ID"] = "kill-key-1"
	env["WORKER_KILL_FALLBACK_DIR"] = t.TempDir()
	env["WORKER_KILL_TTL_SECONDS"] = "30"
	env["WORKER_VALKEY_ADDR"] = "127.0.0.1:6379"
	env["WORKER_VALKEY_PASSWORD_FILE"] = secretFile(t, "valkey-password", "valkey-pw")
}

// TestDeprovisionWorkerKillConfig: the deprovision workflows alone accept the kill
// settings and build the sponsor kills' kill.Service from them (no dial: Valkey and Postgres are
// reached only when a kill is engaged); without them the kill service is nil; the settings without
// the maker-checker or the deprovision workflows are stray.
func TestDeprovisionWorkerKillConfig(t *testing.T) {
	env := deprovisionEnv(t, "ci")
	killEnv(t, env)
	setEnv(t, env)
	c, err := loadGov(t)
	if err != nil {
		t.Fatalf("deprovision with kill settings: %v", err)
	}
	if !c.plugins.governance.kill || c.plugins.sod || c.plugins.hitl || !c.plugins.deprovisionCascade {
		t.Fatalf("plugins %+v", c.plugins)
	}
	kills, err := deprovisionKills(nil, c.plugins.governance)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kills.(*kill.Service); !ok || kills == nil {
		t.Fatalf("deprovisionKills = %T, want *kill.Service", kills)
	}
	deps, err := buildPluginDeps(c, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(deps.close)
	if deps.deprovisionActs == nil {
		t.Fatal("no deprovision activities")
	}

	// Without the kill settings: started, no kill service.
	env = deprovisionEnv(t, "ci")
	setEnv(t, env)
	if c, err = loadGov(t); err != nil {
		t.Fatal(err)
	}
	if kills, err = deprovisionKills(nil, c.plugins.governance); err != nil || kills != nil {
		t.Fatalf("without kill settings = %v %v, want nil", kills, err)
	}

	// The settings are stray without the maker-checker or the deprovision workflows.
	for _, name := range append(append([]string{}, killVariables...), valkeyVariables...) {
		env = deprovisionEnv(t, "ci")
		killEnv(t, env)
		env["TEMPORAL_WORKFLOWS"] = hybridretention.WorkflowName
		dropVars(env, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
		for _, other := range append(append([]string{}, killVariables...), valkeyVariables...) {
			if other != name {
				env[other] = ""
			}
		}
		if env[name] == "" { // killEnv leaves WORKER_VALKEY_* options empty ("1" stays a valid pool size after the loop)
			env[name] = "1"
		}
		setEnv(t, env)
		if _, err := loadGov(t); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("stray %s = %v", name, err)
		}
	}
	// The maker-checker workflow still accepts them.
	env = deprovisionEnv(t, "ci")
	killEnv(t, env)
	env["TEMPORAL_WORKFLOWS"] = sodwf.WorkflowName
	dropVars(env, "WORKER_DEPROVISION_EVIDENCE_KEY_FILE", "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE")
	setEnv(t, env)
	if c, err = loadGov(t); err != nil || !c.plugins.governance.kill {
		t.Fatalf("maker-checker with kill settings: %v", err)
	}
}

// TestKillErrorClass: each kill sentinel, wrapped as EngageSponsorKill wraps it, and
// an unclaimed pair map to their class; anything else is other.
func TestKillErrorClass(t *testing.T) {
	for err, want := range map[error]string{
		kill.ErrConflict:              "conflict",
		kill.ErrInvalid:               "invalid",
		deprovision.ErrInvalidRequest: "invalid",
		kill.ErrForbidden:             "forbidden",
		kill.ErrUnavailable:           "unavailable",
		kill.ErrNotFound:              "other",
		errors.New("database closed"): "other",
	} {
		wrapped := fmt.Errorf("deprovision: sponsor kill: %w", err)
		if got := killErrorClass(wrapped); got != want {
			t.Fatalf("killErrorClass(%v) = %s, want %s", err, got, want)
		}
		if got := killErrorClass(err); got != want {
			t.Fatalf("killErrorClass(%v) unwrapped = %s, want %s", err, got, want)
		}
	}
}
