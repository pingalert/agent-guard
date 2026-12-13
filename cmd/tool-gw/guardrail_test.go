package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	guardTenantA = "01999999-0000-7000-8000-00000000a0f1"
	guardTenantB = "01999999-0000-7000-8000-00000000a0f2"
)

// guardEnv is a getenv over vars, with the classifier configured unless vars sets it.
func guardEnv(vars map[string]string) func(string) string {
	return func(name string) string {
		if v, ok := vars[name]; ok {
			return v
		}
		if name == envInjectionModel {
			return "https://control-api:8444"
		}
		return ""
	}
}

// TestLoadGuardrailStages: TOOLGW_GUARDRAIL_FAIL_MODE is closed unless set to open, and
// TOOLGW_GUARDRAIL_STAGES gives a tenant's kind its own fail mode and timeout; anything else is refused with an error
// naming the variable and holding neither the value nor a tenant id.
func TestLoadGuardrailStages(t *testing.T) {
	cfg, err := loadGuardrailStages(guardEnv(nil))
	if err != nil || cfg.Default != guardrail.FailClosed || len(cfg.Counts) != 0 ||
		cfg.Stage(guardTenantA, guardrail.KindToolOutput) != (guardrail.StageConfig{FailMode: guardrail.FailClosed}) {
		t.Fatalf("unset: %+v %v", cfg, err)
	}
	if cfg, err = loadGuardrailStages(guardEnv(map[string]string{envInjectionModel: ""})); err != nil || cfg.Default != guardrail.FailClosed {
		t.Fatalf("unset without a classifier: %+v %v", cfg, err)
	}
	if cfg, err = loadGuardrailStages(guardEnv(map[string]string{envGuardrailFailMode: "open"})); err != nil || cfg.Default != guardrail.FailOpen ||
		cfg.Stage(guardTenantB, guardrail.KindRetrieval) != (guardrail.StageConfig{FailMode: guardrail.FailOpen}) {
		t.Fatalf("open default: %+v %v", cfg, err)
	}
	cfg, err = loadGuardrailStages(guardEnv(map[string]string{envGuardrailStages: guardTenantA + "/tool_output=closed:4s," + guardTenantA + "/retrieval=open," +
		guardTenantB + "/retrieval=open:250ms"}))
	if err != nil || cfg.Default != guardrail.FailClosed || cfg.Counts[guardrail.FailClosed] != 1 || cfg.Counts[guardrail.FailOpen] != 2 {
		t.Fatalf("entries: %+v %v", cfg, err)
	}
	for _, tc := range []struct {
		tenant string
		kind   guardrail.Kind
		want   guardrail.StageConfig
	}{
		{guardTenantA, guardrail.KindToolOutput, guardrail.StageConfig{Timeout: 4 * time.Second, FailMode: guardrail.FailClosed}},
		{guardTenantA, guardrail.KindRetrieval, guardrail.StageConfig{FailMode: guardrail.FailOpen}},
		{guardTenantB, guardrail.KindRetrieval, guardrail.StageConfig{Timeout: 250 * time.Millisecond, FailMode: guardrail.FailOpen}},
		{guardTenantB, guardrail.KindToolOutput, guardrail.StageConfig{FailMode: guardrail.FailClosed}},
		{"", guardrail.KindToolOutput, guardrail.StageConfig{FailMode: guardrail.FailClosed}},
	} {
		if got := cfg.Stage(tc.tenant, tc.kind); got != tc.want {
			t.Errorf("Stage(%q, %s) = %+v, want %+v", tc.tenant, tc.kind, got, tc.want)
		}
	}
	entries := func(n int) string {
		list := make([]string, n)
		for i := range list {
			kind := "tool_output"
			if i%2 == 1 {
				kind = "retrieval"
			}
			list[i] = fmt.Sprintf("01999999-0000-7000-8000-%012x/%s=open", i/2, kind)
		}
		return strings.Join(list, ",")
	}
	if cfg, err = loadGuardrailStages(guardEnv(map[string]string{envGuardrailStages: entries(256)})); err != nil || cfg.Counts[guardrail.FailOpen] != 256 {
		t.Fatalf("256 entries: %v", err)
	}
	for name, tc := range map[string]struct{ variable, value, secret string }{
		"Closed as the default":       {envGuardrailFailMode, "Closed", "Closed"},
		"an unknown default":          {envGuardrailFailMode, "verbose-7d1e", "verbose-7d1e"},
		"Closed in an entry":          {envGuardrailStages, guardTenantA + "/tool_output=Closed", "Closed"},
		"an unknown mode in an entry": {envGuardrailStages, guardTenantA + "/tool_output=loud-3c9f", "loud-3c9f"},
		"kind prompt":                 {envGuardrailStages, guardTenantA + "/prompt=open", "prompt"},
		"kind tool_args":              {envGuardrailStages, guardTenantA + "/tool_args=open", "tool_args"},
		"kind web":                    {envGuardrailStages, guardTenantA + "/web=open", "/web"},
		"a bad tenant id":             {envGuardrailStages, "acme-tenant-77/retrieval=open", "acme-tenant-77"},
		"an uppercase tenant id":      {envGuardrailStages, strings.ToUpper(guardTenantA) + "/retrieval=open", strings.ToUpper(guardTenantA)},
		"a duplicate tenant and kind": {envGuardrailStages, guardTenantA + "/retrieval=open," + guardTenantA + "/retrieval=closed", "retrieval=closed"},
		"timeout 0s":                  {envGuardrailStages, guardTenantA + "/retrieval=open:0s", "open:0s"},
		"timeout 31s":                 {envGuardrailStages, guardTenantA + "/retrieval=open:31s", "31s"},
		"timeout 10":                  {envGuardrailStages, guardTenantA + "/retrieval=open:10", "open:10"},
		"a missing =":                 {envGuardrailStages, guardTenantA + "/retrieval", "/retrieval"},
		"257 entries":                 {envGuardrailStages, entries(257), "01999999-0000-7000-8000-"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadGuardrailStages(guardEnv(map[string]string{tc.variable: tc.value}))
			if err == nil {
				t.Fatal("accepted")
			}
			if msg := err.Error(); !strings.Contains(msg, tc.variable) || strings.Contains(msg, tc.secret) || strings.Contains(msg, guardTenantA) ||
				strings.Contains(msg, "01999999-") {
				t.Fatalf("error %q must name %s and neither the value nor a tenant id", msg, tc.variable)
			}
		})
	}
	for _, variable := range []string{envGuardrailFailMode, envGuardrailStages} {
		value := map[string]string{envGuardrailFailMode: "open", envGuardrailStages: guardTenantA + "/retrieval=open"}[variable]
		_, err := loadGuardrailStages(guardEnv(map[string]string{envInjectionModel: "", variable: value}))
		if err == nil || !strings.Contains(err.Error(), variable) || !strings.Contains(err.Error(), envInjectionModel) || strings.Contains(err.Error(), guardTenantA) {
			t.Fatalf("%s without %s: %v", variable, envInjectionModel, err)
		}
	}
}

// TestLoadBootConfigRefusesGuardrailStages (F22): boot refuses an invalid guardrail setting, and accepts a valid one.
func TestLoadBootConfigRefusesGuardrailStages(t *testing.T) {
	classifier := func(t *testing.T) {
		identityEnv(t)
		t.Setenv(envInjectionModel, "https://control-api.platform.svc:8444")
		t.Setenv(envInjectionServerID, "spiffe://"+testTD+"/ns/platform/sa/control-api")
	}
	for name, tc := range map[string]struct {
		setup           func(*testing.T)
		variable, value string
	}{
		"an invalid default":         {classifier, envGuardrailFailMode, "Open"},
		"an invalid entry":           {classifier, envGuardrailStages, guardTenantA + "/web=open"},
		"a default without a model":  {validBaseEnv, envGuardrailFailMode, "open"},
		"an entry without a model":   {validBaseEnv, envGuardrailStages, guardTenantA + "/retrieval=open"},
		"an entry with a bad tenant": {classifier, envGuardrailStages, "tenant-a/retrieval=open"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.setup(t)
			t.Setenv(tc.variable, tc.value)
			_, err := loadBootConfig(getenvFromOS)
			if err == nil || !strings.Contains(err.Error(), tc.variable) || strings.Contains(err.Error(), guardTenantA) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	classifier(t)
	t.Setenv(envGuardrailFailMode, "open")
	t.Setenv(envGuardrailStages, guardTenantA+"/tool_output=closed:4s")
	if _, err := loadBootConfig(getenvFromOS); err != nil {
		t.Fatalf("a valid setting refused: %v", err)
	}
}

// TestBuildWiresGuardrailStages (F22): build, against the local fake classify route, gives the gateway the deployment
// fail mode and each tenant's own entry, and logs one boot line with counts and no tenant id.
func TestBuildWiresGuardrailStages(t *testing.T) {
	server := httptest.NewServer(&fakeClassifyRoute{})
	defer server.Close()
	validBaseEnv(t)
	t.Setenv("TOOLGW_ENVIRONMENT", "local")
	t.Setenv(envInjectionModel, server.URL)
	t.Setenv(envInjectionCredential, "local-mock")
	t.Setenv(envInjectionTimeout, "6s")
	t.Setenv(envGuardrailFailMode, "open")
	t.Setenv(envGuardrailStages, guardTenantA+"/tool_output=closed:4s")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	gw, db, err := build(prometheus.NewRegistry(), toolgw.RejectAll{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, tc := range []struct {
		tenant string
		kind   guardrail.Kind
		want   guardrail.StageConfig
	}{
		{guardTenantA, guardrail.KindToolOutput, guardrail.StageConfig{Timeout: 4 * time.Second, FailMode: guardrail.FailClosed}},
		{guardTenantA, guardrail.KindRetrieval, guardrail.StageConfig{Timeout: 6 * time.Second, FailMode: guardrail.FailOpen}},
		{guardTenantB, guardrail.KindToolOutput, guardrail.StageConfig{Timeout: 6 * time.Second, FailMode: guardrail.FailOpen}},
	} {
		if got := gw.GuardrailStage(tc.tenant, tc.kind); got != tc.want {
			t.Errorf("GuardrailStage(%s, %s) = %+v, want %+v", tc.tenant, tc.kind, got, tc.want)
		}
	}
	var lines []string
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.Contains(line, "guardrail") {
			lines = append(lines, line)
		}
	}
	const want = "tool-gw: guardrail fail mode open, overrides 1 closed, 0 open"
	if len(lines) != 1 || !strings.HasSuffix(lines[0], want) {
		t.Fatalf("boot lines %q, want one ending %q", lines, want)
	}
	if strings.Contains(logged.String(), guardTenantA) || strings.Contains(logged.String(), "01999999-") {
		t.Fatalf("the boot log names a tenant id: %s", logged.String())
	}
}
