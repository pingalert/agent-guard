package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
)

// the run-token keyring (internal/exec/toolgw/runtoken_register.go). The
// stage is installed whenever agp.tools is on:
//
//	TOOLGW_RUN_TOKEN_KEYRING_FILE  the run-token public keyring (JSON, runtoken.ParseKeyring): the file
//	                               control-api reads as CONTROL_API_RUN_TOKEN_KEYRING_FILE. Set, every
//	                               agent call's X-Ent-Run-Token is verified and bound to the caller's
//	                               SVID, and its run beats the agent_run_id label. Unset, a token is
//	                               ignored and the run is the label's, as before. Needs
//	                               AGP_TOOLS_ENABLED=true and AGP_IDENTITY_ENABLED=true; an unreadable,
//	                               non-regular, larger than 64 KiB or invalid file is a boot error.
//	TOOLGW_REQUIRE_RUN_TOKEN       "true" or "false" (unset: false): whether every agent call must carry
//	                               a run token (run_token_required). true needs the keyring.
//
// The gateway holds public keys only: it can verify run tokens and never issue one.
const (
	envRunKeyring = "TOOLGW_RUN_TOKEN_KEYRING_FILE"
	envRunRequire = "TOOLGW_REQUIRE_RUN_TOKEN"
	// maxRunKeyring bounds the keyring file.
	maxRunKeyring = 64 << 10
)

// runTokenConfig is the validated configuration: Verifier nil is off.
type runTokenConfig struct {
	Verifier *runtoken.Verifier
	Required bool
}

// loadRunTokenConfig validates the two variables and reads the keyring. No error carries file content.
func loadRunTokenConfig(getenv func(string) string, identity identityConfig) (runTokenConfig, error) {
	path, require := getenv(envRunKeyring), getenv(envRunRequire)
	var cfg runTokenConfig
	switch require {
	case "", "false":
	case "true":
		cfg.Required = true
	default:
		return runTokenConfig{}, fmt.Errorf("tool-gw: %s must be true or false", envRunRequire)
	}
	if path == "" {
		if cfg.Required {
			return runTokenConfig{}, fmt.Errorf("tool-gw: %s=true requires %s", envRunRequire, envRunKeyring)
		}
		return cfg, nil
	}
	if getenv("AGP_TOOLS_ENABLED") != "true" || !identity.Enabled {
		return runTokenConfig{}, fmt.Errorf("tool-gw: %s requires AGP_TOOLS_ENABLED=true and %s=true: run tokens are bound to agent SVIDs", envRunKeyring, envIdentityEnabled)
	}
	raw, err := readRunKeyring(path)
	if err != nil {
		return runTokenConfig{}, fmt.Errorf("tool-gw: %s is unreadable, not a regular file or larger than 64 KiB", envRunKeyring)
	}
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		return runTokenConfig{}, fmt.Errorf("tool-gw: %s: %w", envRunKeyring, err)
	}
	if cfg.Verifier, err = runtoken.NewVerifier(ring, nil); err != nil {
		return runTokenConfig{}, fmt.Errorf("tool-gw: %s: %w", envRunKeyring, err)
	}
	return cfg, nil
}

func readRunKeyring(path string) ([]byte, error) {
	info, err := os.Stat(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_RUN_TOKEN_KEYRING_FILE, not request input
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRunKeyring {
		return nil, errors.New("unreadable")
	}
	return os.ReadFile(path) // #nosec G304 G703 -- the same operator-set TOOLGW_RUN_TOKEN_KEYRING_FILE, after the regular-file and size checks
}

// installRunToken installs the stage and reports it on toolgw_boot_gates: run_token installed with a
// keyring, run_token_required installed when tokens are required.
func installRunToken(cfg runTokenConfig, states map[string]string, install func(toolgw.RunTokenHook) error) error {
	hook := toolgw.RunTokenHook{Verifier: cfg.Verifier}
	if cfg.Required {
		hook.Required = func(string) bool { return true }
	}
	if err := install(hook); err != nil {
		return fmt.Errorf("tool-gw: run token: %w", err)
	}
	states["run_token"], states["run_token_required"] = gateOff, gateOff
	if cfg.Verifier != nil {
		states["run_token"] = gateInstalled
	}
	if cfg.Required {
		states["run_token_required"] = gateInstalled
	}
	return nil
}
