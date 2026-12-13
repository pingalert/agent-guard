package toolgw

import (
	"errors"
	"io"
	"os"
	"strings"
)

// maxCredentialFileBytes bounds a *_FILE credential read (a DSN or a password).
const maxCredentialFileBytes = 64 << 10

// CredentialFromEnv resolves one tool-gw credential that may be given either as the
// environment value NAME or as the path of a file in NAME_FILE (a container secret under
// run/secrets). It is used for TOOLGW_DATABASE_URL, TOOLGW_VALKEY_PASSWORD,
// TOOLGW_KILL_VALKEY_PASSWORD and TOOLGW_HITL_VALKEY_PASSWORD.
//
//   - NAME_FILE unset: the value of NAME, exactly as before this variant existed (possibly "");
//   - both set: an error (the configuration is ambiguous);
//   - NAME_FILE set: the file content with surrounding white space trimmed (the trailing
//     newline a secret file usually ends with; the same rule control-api and the worker
//     apply to their *_FILE credentials, so one secret file reads the same in each process).
//     An unreadable, oversized or empty file is an error.
//
// Errors name the variable only: never the path's content and never the value.
func CredentialFromEnv(getenv func(string) string, name string) (string, error) {
	value, path := getenv(name), getenv(name+"_FILE")
	if path == "" {
		return value, nil
	}
	if value != "" {
		return "", errors.New(name + " and " + name + "_FILE are both set: set exactly one")
	}
	f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set NAME_FILE env var (a mounted secret), not request input
	if err != nil {
		return "", errors.New(name + "_FILE is unreadable")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxCredentialFileBytes+1))
	if err != nil {
		return "", errors.New(name + "_FILE is unreadable")
	}
	if len(raw) > maxCredentialFileBytes {
		return "", errors.New(name + "_FILE is too large")
	}
	if value = strings.TrimSpace(string(raw)); value == "" {
		return "", errors.New(name + "_FILE is empty")
	}
	return value, nil
}
