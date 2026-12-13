package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

const (
	explainTenantA = "01999999-0000-7000-8000-00000000e001"
	explainTenantB = "01999999-0000-7000-8000-00000000e002"
	explainTenantC = "01999999-0000-7000-8000-00000000e003"
)

func explainEnv(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

// overrideList is n distinct UUIDv7 tenant ids, each at level.
func overrideList(n int, level string) string {
	entries := make([]string, n)
	for i := range entries {
		entries[i] = fmt.Sprintf("01999999-0000-7000-8000-%012x=%s", 0xe100+i, level)
	}
	return strings.Join(entries, ",")
}

// TestLoadExplainToAgent (F8): unset is safe; none and safe are accepted as the default and full is refused there;
// per-tenant overrides of each level are parsed and counted; 256 overrides are accepted and 257 refused; an unknown
// level, a level in another case, an entry without "=", an id that is not a lowercase UUIDv7, a duplicate id and an
// unknown override level are refused with an error naming the variable and never the value.
func TestLoadExplainToAgent(t *testing.T) {
	cfg, err := loadExplainToAgent(explainEnv(nil))
	if err != nil || cfg.Default != toolgw.ExplainSafe || cfg.Level(explainTenantA) != toolgw.ExplainSafe || cfg.Level("") != toolgw.ExplainSafe ||
		len(cfg.overrides) != 0 {
		t.Fatalf("unset = %+v, %v", cfg, err)
	}
	for _, def := range []string{"none", "safe"} {
		cfg, err := loadExplainToAgent(explainEnv(map[string]string{envExplainToAgent: def}))
		if err != nil || string(cfg.Default) != def || string(cfg.Level(explainTenantA)) != def || string(cfg.Level("")) != def {
			t.Fatalf("default %s = %+v, %v", def, cfg, err)
		}
	}
	cfg, err = loadExplainToAgent(explainEnv(map[string]string{envExplainToAgent: "none",
		envExplainToAgentTenants: explainTenantA + "=full," + explainTenantB + "=safe," + explainTenantC + "=none"}))
	if err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[string]toolgw.ExplainLevel{explainTenantA: toolgw.ExplainFull, explainTenantB: toolgw.ExplainSafe,
		explainTenantC: toolgw.ExplainNone, "01999999-0000-7000-8000-00000000e0ff": toolgw.ExplainNone, "": toolgw.ExplainNone} {
		if got := cfg.Level(tenant); got != want {
			t.Errorf("Level(%q) = %q, want %q", tenant, got, want)
		}
	}
	if cfg.Counts[toolgw.ExplainNone] != 1 || cfg.Counts[toolgw.ExplainSafe] != 1 || cfg.Counts[toolgw.ExplainFull] != 1 {
		t.Fatalf("counts = %v", cfg.Counts)
	}
	if cfg, err = loadExplainToAgent(explainEnv(map[string]string{envExplainToAgentTenants: overrideList(256, "full")})); err != nil || cfg.Counts[toolgw.ExplainFull] != 256 {
		t.Fatalf("256 overrides: %v %v", cfg.Counts, err)
	}
	const secretish = "verbose-7f3a"
	for name, tc := range map[string]struct{ variable, value string }{
		"full as the default":      {envExplainToAgent, "full"},
		"unknown default":          {envExplainToAgent, secretish},
		"default in another case":  {envExplainToAgent, "Safe"},
		"default with a space":     {envExplainToAgent, " safe"},
		"257 overrides":            {envExplainToAgentTenants, overrideList(257, "none")},
		"an entry without =":       {envExplainToAgentTenants, explainTenantA},
		"an empty entry":           {envExplainToAgentTenants, explainTenantA + "=full,"},
		"an id that is not a uuid": {envExplainToAgentTenants, "tenant-a=full"},
		"a UUIDv4 id":              {envExplainToAgentTenants, "01999999-0000-4000-8000-00000000e001=full"},
		"an uppercase id":          {envExplainToAgentTenants, strings.ToUpper(explainTenantA) + "=full"},
		"a duplicate id":           {envExplainToAgentTenants, explainTenantA + "=full," + explainTenantA + "=none"},
		"an unknown level":         {envExplainToAgentTenants, explainTenantA + "=" + secretish},
		"a level in another case":  {envExplainToAgentTenants, explainTenantA + "=Full"},
		"an empty level":           {envExplainToAgentTenants, explainTenantA + "="},
	} {
		_, err := loadExplainToAgent(explainEnv(map[string]string{tc.variable: tc.value}))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.variable) || strings.Contains(msg, secretish) || strings.Contains(msg, explainTenantA) ||
			strings.Contains(strings.ToLower(msg), "01999999-") {
			t.Errorf("%s: error %q must name %s and neither the value nor a tenant id", name, msg, tc.variable)
		}
	}
}
