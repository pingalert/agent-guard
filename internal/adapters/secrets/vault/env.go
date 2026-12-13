package vault

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The environment of a Vault client, each variable name the caller's prefix (tool-gw: TOOLGW_VAULT_) followed
// by:
//
//	ADDR                    Vault's https base URL (required)
//	NAMESPACE               the Vault Enterprise namespace (optional)
//	AUTH_METHOD             approle or kubernetes (required)
//	AUTH_MOUNT              the auth method's mount path (default: approle or kubernetes)
//	APPROLE_ROLE_ID         AppRole's role id (approle)
//	APPROLE_SECRET_ID_FILE  the file holding AppRole's secret id, re-read at each login (approle)
//	KUBERNETES_ROLE         the Kubernetes auth role (kubernetes)
//	KUBERNETES_TOKEN_FILE   the service account token file, re-read at each login (kubernetes; default
//	                        /var/run/secrets/kubernetes.io/serviceaccount/token)
//	KV_MOUNT                the KV version 2 mount (default secret)
//	KV_PREFIX               put before every secret name (optional)
//	CACHE_TTL_SECONDS       how long a KV answer is reused, 0..300 (default 30)
//	TIMEOUT_SECONDS         each request's bound, 1..30 (default 5)
//	CA_FILE                 a PEM bundle replacing the system roots (optional)
const (
	envAddr          = "ADDR"
	envNamespace     = "NAMESPACE"
	envAuthMethod    = "AUTH_METHOD"
	envAuthMount     = "AUTH_MOUNT"
	envRoleID        = "APPROLE_ROLE_ID"
	envRoleProofFile = "APPROLE_SECRET_ID_FILE"
	envKubeRole      = "KUBERNETES_ROLE"
	envKubeProofFile = "KUBERNETES_TOKEN_FILE"
	envKVMount       = "KV_MOUNT"
	envKVPrefix      = "KV_PREFIX"
	envCacheTTL      = "CACHE_TTL_SECONDS"
	envTimeout       = "TIMEOUT_SECONDS"
	envCAFile        = "CA_FILE"

	// DefaultKubernetesJWTFile is where Kubernetes mounts a pod's service account token.
	DefaultKubernetesJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

	maxCAFileBytes = 1 << 20
)

// ConfigFromEnv reads a Config from the variables prefix+NAME above. It reads the CA file; it reads no login
// file and makes no request. Its errors name the variable, never a value; New checks the rest.
func ConfigFromEnv(getenv func(string) string, prefix string) (Config, error) {
	cfg := Config{
		Address: getenv(prefix + envAddr), Namespace: getenv(prefix + envNamespace), Auth: getenv(prefix + envAuthMethod),
		AuthMount: getenv(prefix + envAuthMount), KVMount: getenv(prefix + envKVMount), KVPrefix: getenv(prefix + envKVPrefix),
	}
	switch cfg.Auth {
	case AuthAppRole:
		cfg.RoleID, cfg.RoleSecretFile = getenv(prefix+envRoleID), getenv(prefix+envRoleProofFile)
	case AuthKubernetes:
		cfg.Role, cfg.JWTFile = getenv(prefix+envKubeRole), getenv(prefix+envKubeProofFile)
		if cfg.JWTFile == "" {
			cfg.JWTFile = DefaultKubernetesJWTFile
		}
	}
	ttl, err := seconds(getenv, prefix+envCacheTTL, int(DefaultCacheTTL/time.Second), 0, int(MaxCacheTTL/time.Second))
	if err != nil {
		return Config{}, err
	}
	timeout, err := seconds(getenv, prefix+envTimeout, int(DefaultTimeout/time.Second), 1, int(MaxTimeout/time.Second))
	if err != nil {
		return Config{}, err
	}
	cfg.CacheTTL, cfg.Timeout = ttl, timeout
	if path := getenv(prefix + envCAFile); path != "" {
		pem, err := os.ReadFile(filepath.Clean(path))
		pool := x509.NewCertPool()
		if err != nil || len(pem) > maxCAFileBytes || !pool.AppendCertsFromPEM(pem) {
			return Config{}, errors.New("vault: " + prefix + envCAFile + " is unreadable or holds no certificate")
		}
		cfg.RootCAs = pool
	}
	if _, err = checkConfig(&cfg); err != nil {
		return Config{}, errors.New(err.Error() + " (" + prefix + "*)")
	}
	return cfg, nil
}

func seconds(getenv func(string) string, name string, def, lo, hi int) (time.Duration, error) {
	raw := getenv(name)
	if raw == "" {
		return time.Duration(def) * time.Second, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < lo || n > hi {
		return 0, errors.New("vault: " + name + " must be an integer in " + strconv.Itoa(lo) + ".." + strconv.Itoa(hi))
	}
	return time.Duration(n) * time.Second, nil
}
