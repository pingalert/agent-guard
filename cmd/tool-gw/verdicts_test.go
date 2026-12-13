package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// verdictKeyPath writes a verdict key (an Ed25519 seed as 64 hex digits) and returns its path.
func verdictKeyPath(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "verdict-seed")
	if err := os.WriteFile(path, []byte(strings.Repeat("5a", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// verdictKeyringPath writes a verdict public keyring of the given seeds (64 hex each; default the
// verdictKeyPath seed), the first active and the rest retired, and returns its path.
func verdictKeyringPath(t testing.TB, seeds ...string) string {
	t.Helper()
	if len(seeds) == 0 {
		seeds = []string{strings.Repeat("5a", 32)}
	}
	keys := []map[string]string{}
	for i, seed := range seeds {
		signer, err := decisionlog.ParseVerdictSeed([]byte(seed))
		if err != nil {
			t.Fatal(err)
		}
		status := decisionlog.VerdictKeyRetired
		if i == 0 {
			status = decisionlog.VerdictKeyActive
		}
		keys = append(keys, map[string]string{"key_id": signer.KeyID(), "public_key": hex.EncodeToString(signer.PublicKey()), "status": status})
	}
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "verdict-keyring.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// planeTenant is the data plane tenant of the hybrid-dp test configurations.
const planeTenant = "01999999-0000-7000-8000-0000000000a7"

// planeKeyringPath writes a verdict public keyring whose only key, the verdictKeyPath seed, is
// active and scoped to tenant (a data plane's own key).
func planeKeyringPath(t testing.TB, tenant string) string {
	t.Helper()
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": signer.KeyID(), "public_key": hex.EncodeToString(signer.PublicKey()),
		"status": decisionlog.VerdictKeyActive, "tenant_id": tenant}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plane-keyring.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// verdictKeyFor makes identityEnv's verdict key valid for environment: in hybrid-dp the data
// plane's own key (scoped to HYBRID_TENANT_ID), elsewhere the platform-wide key it already is.
func verdictKeyFor(t *testing.T, environment string) {
	t.Helper()
	if environment == "hybrid-dp" {
		t.Setenv("HYBRID_TENANT_ID", planeTenant)
		t.Setenv(envVerdictKeyringFile, planeKeyringPath(t, planeTenant))
	}
}

// TestVerdictKeyScope: a hybrid-dp tool-gw boots only with its data plane's own key,
// scoped to HYBRID_TENANT_ID in the keyring, and signs that tenant's rows only; the platform-wide
// key, a key of another tenant or no HYBRID_TENANT_ID refuses boot there; a data plane's key
// refuses boot in every other environment.
func TestVerdictKeyScope(t *testing.T) {
	identityEnv(t)
	t.Setenv("TOOLGW_ENVIRONMENT", "hybrid-dp")
	t.Setenv("HYBRID_TENANT_ID", planeTenant)
	for name, c := range map[string]struct{ tenant, ring, want string }{
		"platform-wide key":    {planeTenant, verdictKeyringPath(t), "never holds the platform-wide verdict key"},
		"another tenant's key": {planeTenant, planeKeyringPath(t, "01999999-0000-7000-8000-0000000000a8"), "never holds the platform-wide verdict key"},
		"no HYBRID_TENANT_ID":  {"", planeKeyringPath(t, planeTenant), "needs HYBRID_TENANT_ID"},
		"malformed tenant":     {"tenant-a", planeKeyringPath(t, planeTenant), "needs HYBRID_TENANT_ID"},
	} {
		t.Setenv("HYBRID_TENANT_ID", c.tenant)
		t.Setenv(envVerdictKeyringFile, c.ring)
		if _, err := loadBootConfig(getenvFromOS); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	t.Setenv("HYBRID_TENANT_ID", planeTenant)
	t.Setenv(envVerdictKeyringFile, planeKeyringPath(t, planeTenant))
	if _, err := loadBootConfig(getenvFromOS); err != nil {
		t.Fatal(err)
	}
	signer, err := loadVerdictSigner(getenvFromOS, identityConfig{})
	if err != nil || signer == nil || signer.TenantScope() != planeTenant {
		t.Fatalf("plane signer %v err %v", signer, err)
	}
	at := time.Now()
	if _, err = signer.Sign(decisionlog.NewVerdict("01999999-0000-7000-8000-0000000000d1", planeTenant, at, nil, "p", "allowed", "", "").WithStage("policy")); err != nil {
		t.Fatalf("own tenant's row: %v", err)
	}
	if _, err = signer.Sign(decisionlog.NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a8", at, nil, "p", "allowed", "", "")); !errors.Is(err, decisionlog.ErrVerdictKeyTenant) {
		t.Fatalf("another tenant's row: %v", err)
	}
	// Elsewhere a data plane's key is refused.
	t.Setenv("TOOLGW_ENVIRONMENT", "staging")
	if _, err := loadBootConfig(getenvFromOS); err == nil || !strings.Contains(err.Error(), "only a hybrid-dp tool-gw signs with one") {
		t.Fatalf("plane key in staging: err = %v", err)
	}
}

// TestVerdictKeyBootRule: with identity on (the gateway records decisions) the verdict key
// is required outside local (ci included); a malformed key is refused everywhere; identity off
// reads no environment for it. The keyring is required with the key, and the key must be an
// active key of it.
func TestVerdictKeyBootRule(t *testing.T) {
	t.Run("staging_without_key", func(t *testing.T) {
		identityEnv(t)
		t.Setenv(envVerdictKeyFile, "")
		if _, err := loadBootConfig(getenvFromOS); err == nil || !strings.Contains(err.Error(), envVerdictKeyFile+" is required outside local") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("staging_with_key", func(t *testing.T) {
		identityEnv(t)
		if _, err := loadBootConfig(getenvFromOS); err != nil {
			t.Fatal(err)
		}
		signer, err := loadVerdictSigner(getenvFromOS, identityConfig{})
		if err != nil || signer == nil || !strings.HasPrefix(signer.KeyID(), "ed25519:") {
			t.Fatalf("signer %v err %v", signer, err)
		}
	})
	t.Run("ci_without_key", func(t *testing.T) {
		identityEnv(t)
		t.Setenv(envVerdictKeyFile, "")
		t.Setenv("AGP_TOOLS_ENABLED", "true")
		if _, err := loadVerdictSigner(getenvFromOS, identityConfig{Enabled: true, Environment: "ci"}); err == nil || !strings.Contains(err.Error(), "is required outside local") {
			t.Fatalf("ci without a key: err %v", err)
		}
		if signer, err := loadVerdictSigner(getenvFromOS, identityConfig{Enabled: true, Environment: "local"}); err == nil || signer != nil {
			t.Fatalf("local with a keyring and no key: signer %v err %v", signer, err)
		}
		t.Setenv(envVerdictKeyringFile, "")
		if signer, err := loadVerdictSigner(getenvFromOS, identityConfig{Enabled: true, Environment: "local"}); err != nil || signer != nil {
			t.Fatalf("local without a key: signer %v err %v", signer, err)
		}
	})
	t.Run("keyring", func(t *testing.T) {
		identityEnv(t)
		old, current := strings.Repeat("6b", 32), strings.Repeat("5a", 32)
		for name, c := range map[string]struct{ ring, want string }{
			"missing":            {"", envVerdictKeyringFile + " is required with"},
			"active key missing": {verdictKeyringPath(t, old), "is not an active key of"},
			"key retired":        {verdictKeyringPath(t, old, current), "is not an active key of"},
			"malformed":          {verdictKeyPath(t), "must be a verdict public keyring"},
		} {
			t.Setenv(envVerdictKeyringFile, c.ring)
			_, err := loadBootConfig(getenvFromOS)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), current) {
				t.Fatalf("%s: err = %v", name, err)
			}
		}
		t.Setenv(envVerdictKeyringFile, verdictKeyringPath(t, current, old))
		if signer, err := loadVerdictSigner(getenvFromOS, identityConfig{}); err != nil || signer == nil {
			t.Fatalf("rotated keyring: signer %v err %v", signer, err)
		}
	})
	t.Run("identity_off_without_key", func(t *testing.T) {
		validBaseEnv(t)
		t.Setenv("TOOLGW_ENVIRONMENT", "staging")
		if _, err := loadBootConfig(getenvFromOS); err != nil {
			t.Fatalf("identity off refused: %v", err)
		}
	})
	t.Run("malformed_key", func(t *testing.T) {
		validBaseEnv(t)
		path := filepath.Join(t.TempDir(), "bad")
		if err := os.WriteFile(path, []byte("not a seed"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envVerdictKeyFile, path)
		if _, err := loadBootConfig(getenvFromOS); err == nil || strings.Contains(err.Error(), "not a seed") {
			t.Fatalf("malformed key: err = %v", err)
		}
	})
}
