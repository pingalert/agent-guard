package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the guardrail fail mode per tenant and kind, as tool-gw configuration (the explain_to_agent
// precedent, explain.go). The guardrail is the injection classifier (injection_model.go).
//
//	TOOLGW_GUARDRAIL_FAIL_MODE  the deployment default: closed or open; unset is closed. Closed denies a call
//	                            whose untrusted text of a kind the guardrail could not score; open scores it
//	                            with the heuristic alone and says so.
//	TOOLGW_GUARDRAIL_STAGES     comma-separated <tenant id>/<kind>=<closed|open>[:<timeout>]: each id a lowercase
//	                            UUIDv7, the kind tool_output or retrieval, each tenant and kind at most once, at
//	                            most 256 entries. The timeout (above 0, at most 30s) replaces
//	                            TOOLGW_INJECTION_CLASSIFY_TIMEOUT for that tenant and kind.
//
// Either one without TOOLGW_INJECTION_MODEL is refused. A malformed setting is a boot error naming the variable,
// never its value or a tenant id.
const (
	envGuardrailFailMode = "TOOLGW_GUARDRAIL_FAIL_MODE"
	envGuardrailStages   = "TOOLGW_GUARDRAIL_STAGES"
	maxGuardrailStages   = 256
)

type guardrailStageKey struct {
	tenant string
	kind   guardrail.Kind
}

// guardrailConfig is the parsed setting: Stage is Options.GuardrailStages (a zero Timeout is the deployment
// deadline), Default the deployment fail mode and Counts the entries by fail mode (the boot line).
type guardrailConfig struct {
	Stage   func(tenantID string, kind guardrail.Kind) guardrail.StageConfig
	Default guardrail.FailMode
	Counts  map[guardrail.FailMode]int
}

// loadGuardrailStages reads the two variables.
func loadGuardrailStages(getenv func(string) string) (guardrailConfig, error) {
	rawDefault, rawStages := getenv(envGuardrailFailMode), getenv(envGuardrailStages)
	if (rawDefault != "" || rawStages != "") && getenv(envInjectionModel) == "" {
		return guardrailConfig{}, fmt.Errorf("tool-gw: %s and %s need %s", envGuardrailFailMode, envGuardrailStages, envInjectionModel)
	}
	def := guardrail.FailClosed
	if rawDefault != "" {
		mode, ok := guardrail.ParseFailMode(rawDefault)
		if !ok {
			return guardrailConfig{}, fmt.Errorf("tool-gw: %s must be closed or open", envGuardrailFailMode)
		}
		def = mode
	}
	entries := map[guardrailStageKey]guardrail.StageConfig{}
	if rawStages != "" {
		list := strings.Split(rawStages, ",")
		if len(list) > maxGuardrailStages {
			return guardrailConfig{}, fmt.Errorf("tool-gw: %s lists at most %d entries", envGuardrailStages, maxGuardrailStages)
		}
		for _, entry := range list {
			key, cfg, ok := guardrailStage(entry)
			if !ok {
				return guardrailConfig{}, fmt.Errorf("tool-gw: %s must list <tenant id>/<tool_output|retrieval>=<closed|open>[:<timeout up to 30s>] entries, comma-separated, each id a lowercase UUIDv7", envGuardrailStages)
			}
			if _, dup := entries[key]; dup {
				return guardrailConfig{}, fmt.Errorf("tool-gw: %s must name each tenant and kind once", envGuardrailStages)
			}
			entries[key] = cfg
		}
	}
	counts := map[guardrail.FailMode]int{}
	for _, cfg := range entries {
		counts[cfg.FailMode]++
	}
	return guardrailConfig{
		Stage: func(tenantID string, kind guardrail.Kind) guardrail.StageConfig {
			if cfg, ok := entries[guardrailStageKey{tenant: tenantID, kind: kind}]; ok {
				return cfg
			}
			return guardrail.StageConfig{FailMode: def}
		},
		Default: def, Counts: counts,
	}, nil
}

// guardrailStage parses one entry: <tenant id>/<kind>=<fail mode>[:<timeout>].
func guardrailStage(entry string) (guardrailStageKey, guardrail.StageConfig, bool) {
	target, setting, found := strings.Cut(entry, "=")
	tenant, rawKind, slashed := strings.Cut(target, "/")
	rawMode, rawTimeout, timed := strings.Cut(setting, ":")
	kind, kindOK := guardrail.ParseKind(rawKind)
	mode, modeOK := guardrail.ParseFailMode(rawMode)
	if !found || !slashed || !kindOK || !modeOK || !types.Valid(types.TenantID(tenant)) {
		return guardrailStageKey{}, guardrail.StageConfig{}, false
	}
	if kind != guardrail.KindToolOutput && kind != guardrail.KindRetrieval {
		return guardrailStageKey{}, guardrail.StageConfig{}, false
	}
	cfg := guardrail.StageConfig{FailMode: mode}
	if timed {
		timeout, err := time.ParseDuration(rawTimeout)
		if err != nil || timeout <= 0 || timeout > guardrail.MaxTimeout {
			return guardrailStageKey{}, guardrail.StageConfig{}, false
		}
		cfg.Timeout = timeout
	}
	return guardrailStageKey{tenant: tenant, kind: kind}, cfg, true
}
