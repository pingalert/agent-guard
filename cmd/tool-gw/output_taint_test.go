package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

const (
	outputTenantA = "01999999-0000-7000-8000-000000000001"
	outputTenantB = "01999999-0000-7000-8000-000000000002"
)

// TestOutputTaintRule: unset enforces every tenant in every environment except local, ci,
// hybrid-dp and an unset environment included, and observes every tenant in local; true enforces and false
// observes everywhere; the except list flips the default for the tenants it names; exactly 256 distinct
// ids are accepted; anything malformed is a boot error naming the variable and never the value.
func TestOutputTaintRule(t *testing.T) {
	type row struct {
		name, environment, enforce, except string
		def, wantA, wantB                  bool
	}
	rows := []row{
		{"local", "local", "", "", false, false, false},
		{"local, true", "local", "true", "", true, true, true},
		{"prod-saas, false", "prod-saas", "false", "", false, false, false},
		{"local, A excepted", "local", "", outputTenantA, false, true, false},
		{"prod-saas, A excepted", "prod-saas", "", outputTenantA, true, false, true},
	}
	for _, environment := range []string{"staging", "prod-saas", "dedicated", "airgap", "hybrid-control", "hybrid-dp", "ci", ""} {
		rows = append(rows, row{"unset in " + environment, environment, "", "", true, true, true})
	}
	for _, tc := range rows {
		rule, def, err := outputTaintRule(gateConfig{Environment: tc.environment, OutputTaintEnforce: tc.enforce, OutputTaintExcept: tc.except})
		if err != nil || def != tc.def || rule(outputTenantA) != tc.wantA || rule(outputTenantB) != tc.wantB {
			t.Fatalf("%s: default %v A %v B %v err %v, want %v %v %v", tc.name, def, rule != nil && rule(outputTenantA), rule != nil && rule(outputTenantB), err,
				tc.def, tc.wantA, tc.wantB)
		}
	}
	many := make([]string, 257)
	for i := range many {
		many[i] = fmt.Sprintf("01999999-0000-7000-8000-%012x", i+1)
	}
	if _, _, err := outputTaintRule(gateConfig{Environment: "prod-saas", OutputTaintExcept: strings.Join(many[:256], ",")}); err != nil {
		t.Fatalf("256 distinct tenants refused: %v", err)
	}
	for name, cfg := range map[string]gateConfig{
		"bad default":    {OutputTaintEnforce: "yes"},
		"bad tenant":     {OutputTaintExcept: "tenant-a"},
		"duplicate":      {OutputTaintExcept: outputTenantA + "," + outputTenantA},
		"257 exceptions": {OutputTaintExcept: strings.Join(many, ",")},
	} {
		_, _, err := outputTaintRule(cfg)
		want := envOutputTaintExcept
		if name == "bad default" {
			want = envOutputTaintEnforce
		}
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "tenant-a") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestRunTaintHookWiresTheOutputStamp (F13): the hook's merger is the run-taint store and its Enforce is the
// rule (with or without a store); a malformed setting fails newRunTaintHook.
func TestRunTaintHookWiresTheOutputStamp(t *testing.T) {
	hook, _, _, err := newRunTaintHook(gateConfig{Environment: "local", RunTaintValkeyAddr: "127.0.0.1:6379", RunTaintValkeyPassword: "pw",
		OutputTaintExcept: outputTenantA})
	if err != nil {
		t.Fatal(err)
	}
	store, ok := hook.Merger.(*taint.ValkeyRunStore)
	if !ok || hook.Reader != taint.RunReader(store) {
		t.Fatalf("merger %T, reader %T: want the one run-taint store", hook.Merger, hook.Reader)
	}
	if hook.Enforce == nil || !hook.Enforce(outputTenantA) || hook.Enforce(outputTenantB) {
		t.Fatal("Enforce is not the configured rule")
	}
	if _, _, _, err := newRunTaintHook(gateConfig{OutputTaintEnforce: "maybe"}); err == nil || !strings.Contains(err.Error(), envOutputTaintEnforce) {
		t.Fatalf("bad setting: %v", err)
	}
	for environment, want := range map[string]bool{"staging": true, "local": false} {
		hook, _, _, err := newRunTaintHook(gateConfig{Environment: environment})
		if err != nil || hook.Merger != nil || hook.Enforce == nil || hook.Enforce(outputTenantA) != want {
			t.Fatalf("no store in %s: merger %v err %v, want Enforce %v", environment, hook.Merger, err, want)
		}
	}
}

// TestOutputTaintBootWiring: boot reports toolgw_boot_gates{gate="output_taint"}: off where the
// default observes (local), installed where it enforces (TOOLGW_OUTPUT_TAINT_ENFORCE=true here); the
// installed hook carries the rule; a malformed setting is a boot error naming the variable, and nothing is
// installed.
func TestOutputTaintBootWiring(t *testing.T) {
	bootWith := func(t *testing.T, env map[string]string) (*recordingRegistrars, *testProcess, error) {
		localFakeEnv(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		reg := &recordingRegistrars{}
		p, err := boot(t, bootOptions{Identity: identityOptions{FakeIssuer: newLocalFakeIssuer(t)}, Gates: gateOptions{Registrars: reg.registrars()}})
		return reg, p, err
	}
	t.Run("local observes", func(t *testing.T) {
		reg, p, err := bootWith(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if state := bootGateState(t, p.metrics, "output_taint"); state != "off" {
			t.Fatalf("output_taint %q, want off", state)
		}
		if len(reg.runTaint) != 1 || reg.runTaint[0].Enforce == nil || reg.runTaint[0].Enforce(outputTenantA) {
			t.Fatalf("installs %d: want one hook that observes tenant A", len(reg.runTaint))
		}
	})
	t.Run("enforced", func(t *testing.T) {
		reg, p, err := bootWith(t, map[string]string{envOutputTaintEnforce: "true"})
		if err != nil {
			t.Fatal(err)
		}
		if state := bootGateState(t, p.metrics, "output_taint"); state != "installed" {
			t.Fatalf("output_taint %q, want installed", state)
		}
		if len(reg.runTaint) != 1 || reg.runTaint[0].Enforce == nil || !reg.runTaint[0].Enforce(outputTenantA) {
			t.Fatalf("installs %d: want one hook that enforces tenant A", len(reg.runTaint))
		}
	})
	t.Run("malformed", func(t *testing.T) {
		reg, _, err := bootWith(t, map[string]string{envOutputTaintEnforce: "maybe"})
		if err == nil || !strings.Contains(err.Error(), envOutputTaintEnforce) || strings.Contains(err.Error(), "maybe") {
			t.Fatalf("boot = %v, want an error naming %s and not the value", err, envOutputTaintEnforce)
		}
		if len(reg.runTaint) != 0 {
			t.Fatal("the stage was installed despite the boot error")
		}
	})
}
