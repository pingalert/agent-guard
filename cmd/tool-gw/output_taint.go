package main

import (
	"fmt"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// whether a tenant enforces the output taint and the taint flow rule (toolgw.RunTaintHook.Enforce),
// as tool-gw configuration with per-tenant exceptions (the require_run_binding precedent, runBindingRule).
// Enforced by default outside local (the user's answer to spec O-1 of, 2026-12-02):
//
//	TOOLGW_OUTPUT_TAINT_ENFORCE         the deployment default: true enforces for every tenant (local
//	                                    included), false observes for every tenant. Unset: enforce in every
//	                                    environment except local (TOOLGW_ENVIRONMENT), ci, hybrid-dp and an
//	                                    unset environment included, so a gateway that names no environment
//	                                    fails closed; observe in local.
//	TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT  comma-separated tenant ids that get the opposite of the default, each a
//	                                    distinct lowercase UUIDv7, at most 256.
//
// A malformed setting is a boot error naming the variable, never its value.
const (
	envOutputTaintEnforce = "TOOLGW_OUTPUT_TAINT_ENFORCE"
	envOutputTaintExcept  = "TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT"
	maxOutputTaintExcept  = 256
)

// outputTaintRule validates the two settings and returns the per-tenant rule and the default (the
// runBindingRule shape).
func outputTaintRule(cfg gateConfig) (func(tenantID string) bool, bool, error) {
	def := cfg.Environment != wim.EnvLocal // unset: enforce unless TOOLGW_ENVIRONMENT is exactly local
	switch cfg.OutputTaintEnforce {
	case "":
	case "true":
		def = true
	case "false":
		def = false
	default:
		return nil, false, fmt.Errorf("tool-gw: %s must be true or false", envOutputTaintEnforce)
	}
	except := map[string]bool{}
	if cfg.OutputTaintExcept != "" {
		for _, id := range strings.Split(cfg.OutputTaintExcept, ",") {
			if !types.Valid(types.TenantID(id)) || except[id] {
				return nil, false, fmt.Errorf("tool-gw: %s must list distinct lowercase UUIDv7 tenant ids, comma-separated", envOutputTaintExcept)
			}
			except[id] = true
		}
	}
	if len(except) > maxOutputTaintExcept {
		return nil, false, fmt.Errorf("tool-gw: %s lists at most %d tenants", envOutputTaintExcept, maxOutputTaintExcept)
	}
	return func(tenantID string) bool { return def != except[tenantID] }, def, nil
}
