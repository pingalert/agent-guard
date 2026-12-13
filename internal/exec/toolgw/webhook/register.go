package webhook

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// Registration. The webhook executor plugs into the Tool Gateway only
// through toolgw.RegisterExecutor; gateway.go and hooks.go are not edited. init() reads
// the environment below when this package is linked into the tool-gw binary, installing
// with a nil metrics Registerer (so its own toolgw_webhook_* series never reach a shared
// registry on their own).
//
// wiring (decision, corrective): cmd/tool-gw/main.go imports this package and
// calls the exported InstallFromEnv(reg) below from its build path, passing the same
// prometheus.Registerer the rest of the gateway serves on /metrics, once TOOLGW_DATABASE_URL
// and the policy file are already loaded. That call runs after this file's init() (main()
// always runs after every package init()), so it is the one that actually takes effect in
// the real binary; init() alone would leave the executor's metrics unregistered. Nothing
// else in gateway.go, hooks.go or main.go's control flow changes.
//
//	AGP_TOOLS_ENABLED                     "true" enables agp.tools (otherwise nothing registers)
//	TOOLGW_WEBHOOK_ALLOWED_HOSTS          comma-separated lowercase host:port executor allowlist (required)
//	TOOLGW_WEBHOOK_TIMEOUT_SECONDS        per-attempt timeout, 1..30 (default 10)
//	TOOLGW_WEBHOOK_MAX_ATTEMPTS           attempts incl. the first, 1..5 (default 3)
//	TOOLGW_WEBHOOK_BACKOFF_MILLIS         base backoff, 10..10000 (default 200)
//	TOOLGW_WEBHOOK_MAX_BACKOFF_MILLIS     backoff cap, >= base, <= 60000 (default 2000)
//	TOOLGW_WEBHOOK_RETRY_BUDGET_SECONDS   no new attempt after this, 1..300 (default 60)
//	TOOLGW_WEBHOOK_BREAKER_FAILURES       consecutive failures that open the breaker, 1..100 (default 5)
//	TOOLGW_WEBHOOK_BREAKER_COOLDOWN_SECONDS  open -> half-open delay, 1..600 (default 30)
//	TOOLGW_WEBHOOK_MINT_TTL_SECONDS       the longest lifetime a minted credential may have, 1..300 (default 60)
//	TOOLGW_WEBHOOK_BROKER                 the credential of each tenant's tool (ParseCredentials): the JSON
//	                                      itself, or TOOLGW_WEBHOOK_BROKER_FILE naming a file that holds it
//	                                      (at most 64 KiB, toolgw.CredentialFromEnv). Unset: every tool is static.
//	TOOLGW_VAULT_*                        the Vault client of the dynamic_secret entries (
//	                                      vault.ConfigFromEnv with EnvVaultPrefix), required when one entry is
//	                                      dynamic_secret and read only then
//	TOOLGW_WEBHOOK_CA_FILE                optional PEM bundle replacing the system roots
//	TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP       "enabled" also accepts http:// executor URLs, to an
//	                                      allowlisted host:port that resolves to a private
//	                                      address (Config.AllowPlainHTTP). Local demo only:
//	                                      any value is refused unless TOOLGW_ENVIRONMENT is
//	                                      exactly "local" (nothing is registered here, and
//	                                      cmd/tool-gw refuses to boot). Unset: https only.
//	TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA  "true" checks each upstream MCP result against its pinned
//	                                      outputSchema (Config.CheckOutputSchema); unset or "false"
//	                                      is off (the default), any other value is invalid.
//	TOOLGW_WEBHOOK_CHECK_OUTPUT_SCHEMA    the same for a webhook tool's response and the output_schema approved for its
//	                                      version (Config.CheckWebhookOutputSchema); independent of the MCP one.
//
// Executor URLs and signing keys are never environment values: they are resolved per call
// through the SecretProvider under URLSecretName / SigningKeySecretName.
//
// Fail closed: with agp.tools on and this configuration missing or invalid, nothing is
// registered and the gateway keeps its in-process stub, which refuses every live call
// (503) while dry runs keep working.
const (
	EnvAllowedHosts           = "TOOLGW_WEBHOOK_ALLOWED_HOSTS"
	EnvTimeoutSeconds         = "TOOLGW_WEBHOOK_TIMEOUT_SECONDS"
	EnvMaxAttempts            = "TOOLGW_WEBHOOK_MAX_ATTEMPTS"
	EnvBackoffMillis          = "TOOLGW_WEBHOOK_BACKOFF_MILLIS"
	EnvMaxBackoffMillis       = "TOOLGW_WEBHOOK_MAX_BACKOFF_MILLIS"
	EnvRetryBudgetSeconds     = "TOOLGW_WEBHOOK_RETRY_BUDGET_SECONDS"
	EnvBreakerFailures        = "TOOLGW_WEBHOOK_BREAKER_FAILURES"
	EnvBreakerCooldownSeconds = "TOOLGW_WEBHOOK_BREAKER_COOLDOWN_SECONDS"
	EnvMintTTLSeconds         = "TOOLGW_WEBHOOK_MINT_TTL_SECONDS"
	EnvBroker                 = "TOOLGW_WEBHOOK_BROKER"
	EnvCAFile                 = "TOOLGW_WEBHOOK_CA_FILE"
	EnvAllowPlainHTTP         = "TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP"
	EnvMCPCheckOutputSchema   = "TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA"
	EnvCheckOutputSchema      = "TOOLGW_WEBHOOK_CHECK_OUTPUT_SCHEMA"
	// EnvVaultPrefix prefixes the Vault client's variables (vault.ConfigFromEnv): the dynamic_secret leases
	// here, and cmd/tool-gw's TOOLGW_SECRET_BACKEND=vault SecretProvider.
	EnvVaultPrefix = "TOOLGW_VAULT_"
	// EnvEnvironment is the process environment (cmd/tool-gw's TOOLGW_ENVIRONMENT); this
	// package reads it only to gate EnvAllowPlainHTTP.
	EnvEnvironment = "TOOLGW_ENVIRONMENT"

	plainHTTPEnabled = "enabled"
)

// PlainHTTPFromEnv reads TOOLGW_WEBHOOK_ALLOW_PLAIN_HTTP. Unset is off. Any value is an
// error unless TOOLGW_ENVIRONMENT is exactly "local" (ErrPlainHTTPNotLocal), and in local
// the only accepted value is "enabled". cmd/tool-gw calls it at boot, so the error stops
// the process; configFromEnv calls it too, so the executor is never registered on it.
func PlainHTTPFromEnv(getenv func(string) string) (bool, error) {
	value := getenv(EnvAllowPlainHTTP)
	if value == "" {
		return false, nil
	}
	if environment := getenv(EnvEnvironment); environment != wim.EnvLocal {
		return false, fmt.Errorf("%w: %s is refused unless %s=local (environment %q)", ErrPlainHTTPNotLocal, EnvAllowPlainHTTP, EnvEnvironment, environment)
	}
	if value != plainHTTPEnabled {
		return false, errors.New(EnvAllowPlainHTTP + ` must be unset or "enabled"`)
	}
	return true, nil
}

// Install builds an Executor from cfg and registers it with the gateway.
func Install(cfg Config) error {
	exec, err := New(cfg)
	if err != nil {
		return err
	}
	return toolgw.RegisterExecutor(exec)
}

// InstallFromEnv wires the webhook executor from TOOLGW_WEBHOOK_* exactly as init() does,
// but lets the caller supply the metrics Registerer that ends up in Config.Registerer.
// main.go's build path calls this with the shared gateway registry so toolgw_webhook_*
// series are actually exposed on /metrics (see the note above); init's own call
// always passes a nil Registerer, so a bare blank import registers the executor but not
// its metrics. With agp.tools off this returns nil and registers nothing (ok=false, no
// error); with a missing or invalid configuration it returns the reason and registers
// nothing, leaving the gateway's in-process stub in place (fail closed, live calls
// refused, dry runs unaffected).
func InstallFromEnv(reg prometheus.Registerer) error {
	return installFromEnvWithRegisterer(os.Getenv, reg)
}

func init() {
	if err := installFromEnvWithRegisterer(os.Getenv, nil); err != nil {
		slog.Default().Error("toolgw.webhook_config_invalid", "live_calls_refused", true, "reason", err.Error())
	}
}

func installFromEnvWithRegisterer(getenv func(string) string, reg prometheus.Registerer) error {
	cfg, ok, err := configFromEnv(getenv)
	if err != nil || !ok {
		return err
	}
	cfg.Registerer = reg
	return Install(cfg)
}

// configFromEnv returns ok=false with no error when agp.tools is off.
func configFromEnv(getenv func(string) string) (Config, bool, error) {
	if getenv("AGP_TOOLS_ENABLED") != "true" {
		return Config{}, false, nil
	}
	var hosts []string
	for _, h := range strings.Split(getenv(EnvAllowedHosts), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return Config{}, false, ErrNotConfigured
	}
	plainHTTP, err := PlainHTTPFromEnv(getenv)
	if err != nil {
		return Config{}, false, err
	}
	var errs []error
	intEnv := func(name string, def, lo, hi int) int {
		raw := getenv(name)
		if raw == "" {
			return def
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < lo || n > hi {
			errs = append(errs, errors.New(name+" must be an integer in "+strconv.Itoa(lo)+".."+strconv.Itoa(hi)))
			return def
		}
		return n
	}
	cfg := Config{
		AllowedHosts:   hosts,
		AllowPlainHTTP: plainHTTP,
		Timeout:        time.Duration(intEnv(EnvTimeoutSeconds, int(DefaultTimeout/time.Second), 1, int(MaxTimeout/time.Second))) * time.Second,
		Retry: RetryPolicy{
			MaxAttempts: intEnv(EnvMaxAttempts, DefaultMaxAttempts, 1, MaxAttempts),
			BaseBackoff: time.Duration(intEnv(EnvBackoffMillis, 200, 10, 10_000)) * time.Millisecond,
			MaxBackoff:  time.Duration(intEnv(EnvMaxBackoffMillis, 2000, 10, 60_000)) * time.Millisecond,
			MaxElapsed:  time.Duration(intEnv(EnvRetryBudgetSeconds, 60, 1, 300)) * time.Second,
		},
		Breaker: BreakerConfig{
			FailureThreshold: intEnv(EnvBreakerFailures, 5, 1, maxBreakerThreshold),
			Cooldown:         time.Duration(intEnv(EnvBreakerCooldownSeconds, 30, 1, int(maxBreakerCooldown/time.Second))) * time.Second,
		},
	}
	if plainHTTP {
		cfg.Environment = getenv(EnvEnvironment)
	}
	ttl := time.Duration(intEnv(EnvMintTTLSeconds, int(DefaultMintTTL/time.Second), 1, int(MaxMintTTL/time.Second))) * time.Second
	if path := getenv(EnvCAFile); path != "" {
		pem, err := os.ReadFile(path) // #nosec G304 -- path is the operator-set CA file env var, not request input
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			errs = append(errs, errors.New(EnvCAFile+" is unreadable or holds no certificate"))
		} else {
			cfg.RootCAs = pool
		}
	}
	cfg.MintTTL = ttl
	cfg.CheckOutputSchema = getenv(EnvMCPCheckOutputSchema) == "true" // off unless "true"
	if raw := getenv(EnvMCPCheckOutputSchema); raw != "" && raw != "true" && raw != "false" {
		errs = append(errs, errors.New(EnvMCPCheckOutputSchema+` must be unset, "true" or "false"`))
	}
	cfg.CheckWebhookOutputSchema = getenv(EnvCheckOutputSchema) == "true" // off unless "true"
	if raw := getenv(EnvCheckOutputSchema); raw != "" && raw != "true" && raw != "false" {
		errs = append(errs, errors.New(EnvCheckOutputSchema+` must be unset, "true" or "false"`))
	}
	if raw, err := toolgw.CredentialFromEnv(getenv, EnvBroker); err != nil {
		errs = append(errs, err)
	} else if raw != "" {
		if cfg.Credentials, err = ParseCredentials([]byte(raw)); err != nil {
			errs = append(errs, err)
		}
	}
	// a dynamic_secret entry leases its secret from Vault; the client logs in at the first lease.
	for _, entry := range cfg.Credentials {
		if entry.Mode != decisionlog.CredentialModeDynamicSecret {
			continue
		}
		vaultCfg, err := vault.ConfigFromEnv(getenv, EnvVaultPrefix)
		if err == nil {
			var client *vault.Client
			if client, err = vault.New(vaultCfg); err == nil {
				cfg.Leases = client
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
		break
	}
	if len(errs) > 0 {
		return Config{}, false, errors.Join(errs...)
	}
	if err = cfg.Retry.Validate(); err != nil {
		return Config{}, false, err
	}
	return cfg, true, nil
}
