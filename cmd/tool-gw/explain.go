package main

import (
	"fmt"
	"strings"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the explain_to_agent setting, as tool-gw configuration with per-tenant
// exceptions (the require_run_binding precedent, gates.go runBindingRule). A tenant-administered form is
//.
//
//	TOOLGW_EXPLAIN_TO_AGENT          the deployment default: none or safe; unset is safe. full is refused:
//	                                 it is never the default.
//	TOOLGW_EXPLAIN_TO_AGENT_TENANTS  comma-separated <tenant id>=<level> (none, safe or full), each id a
//	                                 distinct lowercase UUIDv7, at most 256 entries; unset is none. The
//	                                 only way to set a tenant to full: the platform operator sets it on the
//	                                 tenant's request, and this deployment configuration is the record.
//
// A malformed setting is a boot error naming the variable, never its value or a tenant id.
const (
	envExplainToAgent        = "TOOLGW_EXPLAIN_TO_AGENT"
	envExplainToAgentTenants = "TOOLGW_EXPLAIN_TO_AGENT_TENANTS"
	maxExplainOverrides      = 256
)

// explainConfig is the parsed setting: Level is Options.ExplainToAgent, Default the deployment default and
// Counts the overrides by level (the boot line). overrides is what Level reads.
type explainConfig struct {
	Level     func(tenantID string) toolgw.ExplainLevel
	Default   toolgw.ExplainLevel
	Counts    map[toolgw.ExplainLevel]int
	overrides map[string]toolgw.ExplainLevel
}

// explainLevel parses one level: exactly none, safe or full.
func explainLevel(value string) (toolgw.ExplainLevel, bool) {
	return toolgw.ParseExplainLevel(value)
}

// loadExplainToAgent reads the two variables.
func loadExplainToAgent(getenv func(string) string) (explainConfig, error) {
	def := toolgw.ExplainSafe
	if raw := getenv(envExplainToAgent); raw != "" {
		level, ok := explainLevel(raw)
		if !ok || level == toolgw.ExplainFull {
			return explainConfig{}, fmt.Errorf("tool-gw: %s must be none or safe (a tenant's own level is set in %s)", envExplainToAgent, envExplainToAgentTenants)
		}
		def = level
	}
	overrides := map[string]toolgw.ExplainLevel{}
	if raw := getenv(envExplainToAgentTenants); raw != "" {
		for _, entry := range strings.Split(raw, ",") {
			id, value, found := strings.Cut(entry, "=")
			level, ok := explainLevel(value)
			if !found || !ok || !types.Valid(types.TenantID(id)) {
				return explainConfig{}, fmt.Errorf("tool-gw: %s must list <tenant id>=<none|safe|full> entries, comma-separated, each id a lowercase UUIDv7", envExplainToAgentTenants)
			}
			if _, dup := overrides[id]; dup {
				return explainConfig{}, fmt.Errorf("tool-gw: %s must name each tenant once", envExplainToAgentTenants)
			}
			overrides[id] = level
		}
	}
	if len(overrides) > maxExplainOverrides {
		return explainConfig{}, fmt.Errorf("tool-gw: %s lists at most %d tenants", envExplainToAgentTenants, maxExplainOverrides)
	}
	counts := map[toolgw.ExplainLevel]int{}
	for _, level := range overrides {
		counts[level]++
	}
	return explainConfig{
		Level: func(tenantID string) toolgw.ExplainLevel {
			if level, ok := overrides[tenantID]; ok {
				return level
			}
			return def
		},
		Default: def, Counts: counts, overrides: overrides,
	}, nil
}
