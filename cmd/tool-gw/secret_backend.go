package main

import (
	"errors"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
)

// The gateway's SecretProvider backend: the webhook executor's URLs, signing keys and token-exchange
// secrets (toolgw.Options.Secrets) and the HITL token key (gates.go) come from one backend:
//
//	TOOLGW_SECRET_BACKEND  unset or "file": the files under TOOLGW_SECRET_DIR (projectedSecrets; unset dir: no
//	                       provider, so every secret is unavailable). "vault": HashiCorp Vault's KV version 2
//	                       engine, configured by TOOLGW_VAULT_* (vault.ConfigFromEnv); TOOLGW_SECRET_DIR must
//	                       then be unset. Anything else is a boot error.
//
// Each caller builds its own provider, so the call path and the HITL gate each hold their own Vault client and
// login. Neither logs in before its first secret: the HITL gate reads its key at boot, the call path at the
// first live call.
const (
	envBackend   = "TOOLGW_SECRET_BACKEND"
	backendFile  = "file"
	backendVault = "vault"
)

// secretProviderFromEnv is the configured SecretProvider, or nil when the file backend has no directory.
func secretProviderFromEnv(getenv func(string) string) (secrets.SecretProvider, error) {
	dir := getenv(envSecretDir)
	switch getenv(envBackend) {
	case "", backendFile:
		if dir == "" {
			return nil, nil
		}
		return projectedSecrets{dir: dir}, nil
	case backendVault:
		if dir != "" {
			return nil, errors.New("tool-gw: " + envSecretDir + " must be unset with " + envBackend + "=vault")
		}
		cfg, err := vault.ConfigFromEnv(getenv, webhook.EnvVaultPrefix)
		if err != nil {
			return nil, errors.New("tool-gw: " + envBackend + "=vault: " + err.Error())
		}
		client, err := vault.New(cfg)
		if err != nil {
			return nil, errors.New("tool-gw: " + envBackend + "=vault: " + err.Error())
		}
		return client, nil
	}
	return nil, errors.New("tool-gw: " + envBackend + " must be unset, file or vault")
}
