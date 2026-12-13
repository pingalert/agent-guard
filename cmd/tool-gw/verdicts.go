package main

import (
	"fmt"
	"os"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// Signed verdicts. The gateway signs every decision row it writes with a dedicated Ed25519
// verdict key (decisionlog.InsertSignedTx), never the qualification attestation key and never
// the policy signing key:
//
//	TOOLGW_VERDICT_SIGNING_KEY_FILE  the verdict key: an Ed25519 seed, 64 lowercase hex digits
//	                                 (one trailing newline allowed) or 32 raw bytes; the same
//	                                 file as control-api's CONTROL_API_VERDICT_SIGNING_KEY_FILE,
//	                                 which serves its public half and verifies the rows. An
//	                                 unreadable or malformed file is a boot error. Unset, with
//	                                 agp.tools and identity on (the only configuration in which
//	                                 the gateway records decisions: with identity off every call
//	                                 is refused before any gate), is a boot error unless
//	                                 TOOLGW_ENVIRONMENT is local: there the rows are written
//	                                 unsigned and verify as unsigned. ci is not exempt.
//	TOOLGW_VERDICT_PUBLIC_KEYRING_FILE
//	                                 the verdict public keyring (control-api's
//	                                 CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE, the same file):
//	                                 required with the key and refused without it. The gateway
//	                                 verifies nothing with it; it refuses to boot unless its key
//	                                 is an active, unexpired key of the keyring, so it never signs
//	                                 rows the verifiers would not accept (a retired key, after a
//	                                 rotation).
//
// Key scope. A customer-operated (hybrid) data plane must never hold the platform-wide
// key, which verifies rows of every tenant. With TOOLGW_ENVIRONMENT=hybrid-dp the key must be
// the data plane's own key: its keyring entry carries tenant_id equal to HYBRID_TENANT_ID (the
// control plane's keyring lists it the same way, so it verifies that tenant's rows only), and
// the signer then refuses to sign any other tenant's row. In every other environment the key
// must be platform-wide (no tenant_id). Either mismatch is a boot error.
const (
	envVerdictKeyFile     = "TOOLGW_VERDICT_SIGNING_KEY_FILE"
	envVerdictKeyringFile = "TOOLGW_VERDICT_PUBLIC_KEYRING_FILE"
)

// loadVerdictSigner validates the verdict key setting and returns the signer, nil when no key
// is configured where that is allowed. No error carries file content.
func loadVerdictSigner(getenv func(string) string, identity identityConfig) (*decisionlog.VerdictSigner, error) {
	path, ringPath := getenv(envVerdictKeyFile), getenv(envVerdictKeyringFile)
	if path == "" {
		environment := identity.Environment
		if getenv("AGP_TOOLS_ENABLED") == "true" && identity.Enabled && environment != wim.EnvLocal {
			return nil, fmt.Errorf("tool-gw: %s is required outside local (%s=%q): every decision the gateway records is signed", envVerdictKeyFile, envEnvironment, environment)
		}
		if ringPath != "" {
			return nil, fmt.Errorf("tool-gw: %s is set without %s: set both or neither", envVerdictKeyringFile, envVerdictKeyFile)
		}
		return nil, nil
	}
	raw, err := readVerdictFile(path, 4<<10)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s is unreadable or larger than 4 KiB", envVerdictKeyFile)
	}
	signer, err := decisionlog.ParseVerdictSeed(raw)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s must hold an Ed25519 seed: 64 lowercase hex digits or 32 raw bytes", envVerdictKeyFile)
	}
	if ringPath == "" {
		return nil, fmt.Errorf("tool-gw: %s is required with %s", envVerdictKeyringFile, envVerdictKeyFile)
	}
	raw, err = readVerdictFile(ringPath, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s is unreadable or larger than 64 KiB", envVerdictKeyringFile)
	}
	ring, err := decisionlog.ParseVerdictKeyring(raw)
	if err != nil {
		return nil, fmt.Errorf("tool-gw: %s must be a verdict public keyring: {\"keys\":[{key_id, public_key, status: active|retired, not_after?}]}, at least one active", envVerdictKeyringFile)
	}
	if err = ring.RequireActive(signer, time.Now()); err != nil {
		return nil, fmt.Errorf("tool-gw: %s is not an active key of %s", envVerdictKeyFile, envVerdictKeyringFile)
	}
	if getenv(envEnvironment) == wim.EnvHybridDP {
		tenant := getenv("HYBRID_TENANT_ID")
		if !types.Valid(types.TenantID(tenant)) {
			return nil, fmt.Errorf("tool-gw: %s in hybrid-dp needs HYBRID_TENANT_ID, the tenant its data plane key is scoped to", envVerdictKeyFile)
		}
		if err = ring.RequireScope(signer, tenant); err != nil {
			return nil, fmt.Errorf("tool-gw: in hybrid-dp %s must be this data plane's own key, scoped to HYBRID_TENANT_ID (tenant_id) in %s: a customer-operated plane never holds the platform-wide verdict key", envVerdictKeyFile, envVerdictKeyringFile)
		}
		return signer, nil
	}
	if err = ring.RequireScope(signer, ""); err != nil {
		return nil, fmt.Errorf("tool-gw: %s is a data plane's key (tenant_id in %s): only a hybrid-dp tool-gw signs with one", envVerdictKeyFile, envVerdictKeyringFile)
	}
	return signer, nil
}

func readVerdictFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path) // #nosec G304 G703 -- path is the operator-set TOOLGW_VERDICT_SIGNING_KEY_FILE or TOOLGW_VERDICT_PUBLIC_KEYRING_FILE, not request input
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("unreadable")
	}
	return os.ReadFile(path) // #nosec G304 G703 -- as above
}
