package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// Tenant policy versions (toolgw/policy_version.go). The gateway reads the calling
// tenant's current policy version for every call that reaches the first gate and enforces it.
// There is no switch for the read: the gateway already reads the governance database on every
// call (the tool registry), and with AGP_IDENTITY_ENABLED off no caller is authenticated, so no
// call reaches the first gate and nothing is read.
//
//	TOOLGW_POLICY_PUBLIC_KEY_FILE     the policy signing keys this gateway trusts: one to
//	                                  eight PKIX "PUBLIC KEY" PEM blocks, ECDSA P-256 (the
//	                                  public half of the worker's WORKER_POLICY_SIGNING_KEY_FILE;
//	                                  the same file as CONTROL_API_POLICY_PUBLIC_KEY_FILE). An
//	                                  unreadable or malformed file is a boot error. Unset: no
//	                                  key is trusted, so a tenant that has a published version
//	                                  is refused (policy_version_invalid) and a tenant without
//	                                  one is decided by the platform default policy.
//	TOOLGW_POLICY_VERSION_CACHE_TTL   how long a resolved version is reused, a Go duration
//	                                  greater than zero and at most 10s (the default). Anything
//	                                  else is a boot error.
//	TOOLGW_POLICY_HISTORY_LIMIT       how many of the calling agent's last actions the first
//	                                  gate's policy input carries as input.history (
//	                                  toolgw/history.go): an integer from 1 to 128. Unset: 32.
//	                                  Anything else is a boot error.
//	TOOLGW_POLICY_HISTORY_WINDOW      how far back those actions are read, a Go duration from
//	                                  1m to 744h (31 days). Unset: 24h. Anything else is a
//	                                  boot error.
const (
	envPolicyPublicKeyFile = "TOOLGW_POLICY_PUBLIC_KEY_FILE"
	envPolicyVersionTTL    = "TOOLGW_POLICY_VERSION_CACHE_TTL"
	envPolicyHistoryLimit  = "TOOLGW_POLICY_HISTORY_LIMIT"
	envPolicyHistoryWindow = "TOOLGW_POLICY_HISTORY_WINDOW"
)

// policyVersionConfig is the validated policy version environment. Verifier is nil when no
// key file is configured.
type policyVersionConfig struct {
	Verifier *policyversion.Verifier
	Keys     int
	TTL      time.Duration
	// HistoryLimit and HistoryWindow bound the agent history of the policy input.
	HistoryLimit  int
	HistoryWindow time.Duration
}

// loadPolicyVersionConfig validates the two variables. No error carries file content.
func loadPolicyVersionConfig(getenv func(string) string) (policyVersionConfig, error) {
	cfg := policyVersionConfig{TTL: toolgw.MaxPolicyVersionCacheTTL, HistoryLimit: policy.DefaultHistory, HistoryWindow: policy.DefaultHistoryWindow}
	if raw := getenv(envPolicyHistoryWindow); raw != "" {
		window, err := time.ParseDuration(raw)
		if err != nil || window < policy.MinHistoryWindow || window > policy.MaxHistoryWindow {
			return policyVersionConfig{}, fmt.Errorf("tool-gw: %s must be a duration from %s to %s", envPolicyHistoryWindow, policy.MinHistoryWindow, policy.MaxHistoryWindow)
		}
		cfg.HistoryWindow = window
	}
	if raw := getenv(envPolicyHistoryLimit); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > policy.MaxHistory {
			return policyVersionConfig{}, fmt.Errorf("tool-gw: %s must be an integer from 1 to %d", envPolicyHistoryLimit, policy.MaxHistory)
		}
		cfg.HistoryLimit = limit
	}
	if raw := getenv(envPolicyVersionTTL); raw != "" {
		ttl, err := time.ParseDuration(raw)
		if err != nil || ttl <= 0 || ttl > toolgw.MaxPolicyVersionCacheTTL {
			return policyVersionConfig{}, fmt.Errorf("tool-gw: %s must be a duration greater than zero and at most %s", envPolicyVersionTTL, toolgw.MaxPolicyVersionCacheTTL)
		}
		cfg.TTL = ttl
	}
	path := getenv(envPolicyPublicKeyFile)
	if path == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_POLICY_PUBLIC_KEY_FILE, not request input
	if err != nil {
		return policyVersionConfig{}, fmt.Errorf("tool-gw: %s is unreadable", envPolicyPublicKeyFile)
	}
	keys, err := policyversion.ParsePublicKeysPEM(raw)
	if err != nil {
		return policyVersionConfig{}, fmt.Errorf("tool-gw: %s must hold one to eight PKIX P-256 public keys in PEM and nothing else", envPolicyPublicKeyFile)
	}
	if cfg.Verifier, err = policyversion.NewVerifier(keys...); err != nil {
		return policyVersionConfig{}, fmt.Errorf("tool-gw: %s must hold one to eight PKIX P-256 public keys in PEM and nothing else", envPolicyPublicKeyFile)
	}
	cfg.Keys = len(cfg.Verifier.KeyIDs())
	return cfg, nil
}

// errPolicyVersions wraps a tenant policy construction failure.
var errPolicyVersions = errors.New("tool-gw: tenant policy versions")
