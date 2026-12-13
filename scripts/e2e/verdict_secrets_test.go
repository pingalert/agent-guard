//go:build kind || integration

package e2e

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// throwawayVerdictKey writes a fresh Ed25519 verdict seed (64 hex digits) and its one-key verdict
// public keyring (the seed's key, active) into dir, each 0600, and returns their paths. The seed
// is generated in the test, never committed, never printed; the kind setups create the Secrets
// the charts mount from these files (no topology but local is exempt from the verdict key).
func throwawayVerdictKey(t *testing.T, dir string) (seedPath, keyringPath string) {
	t.Helper()
	return throwawayScopedVerdictKey(t, dir, "")
}

// throwawayScopedVerdictKey is throwawayVerdictKey whose keyring scopes the key to tenant (a data
// plane's own key); "" is a platform-wide key.
func throwawayScopedVerdictKey(t *testing.T, dir, tenant string) (seedPath, keyringPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := decisionlog.VerdictKeyringKey{KeyID: decisionlog.VerdictKeyID(pub), PublicKey: hex.EncodeToString(pub), Status: decisionlog.VerdictKeyActive}
	if tenant != "" {
		key.TenantID = &tenant
	}
	ring, err := json.Marshal(map[string][]decisionlog.VerdictKeyringKey{"keys": {key}})
	if err != nil {
		t.Fatal(err)
	}
	seedPath, keyringPath = filepath.Join(dir, "verdict-seed"+tenant), filepath.Join(dir, "verdict-keyring"+tenant+".json")
	if err = os.WriteFile(seedPath, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyringPath, ring, 0o600); err != nil {
		t.Fatal(err)
	}
	return seedPath, keyringPath
}

// verdictSecretArgs are the two kubectl invocations (after "kubectl --context <ctx>") that create,
// in namespace ns, the Secrets the charts name by default: verdict-signing-key (item seed) and
// verdict-public-keyring (item keyring.json).
func verdictSecretArgs(t *testing.T, dir, ns string) [][]string {
	seed, ring := throwawayVerdictKey(t, dir)
	return [][]string{
		{"-n", ns, "create", "secret", "generic", "verdict-signing-key", "--from-file=seed=" + seed},
		{"-n", ns, "create", "secret", "generic", "verdict-public-keyring", "--from-file=keyring.json=" + ring},
	}
}

// planeVerdictSecretArgs are the kubectl invocations that create, in namespace ns, the Secrets the
// data-plane chart names by default: dataplane-verdict-key (item seed), the plane's own
// throwaway key, and dataplane-verdict-public-keyring (item keyring.json), which scopes it to
// tenant. The control plane trusts it for that tenant only when its keyring lists it the same way.
func planeVerdictSecretArgs(t *testing.T, dir, ns, tenant string) [][]string {
	seed, ring := throwawayScopedVerdictKey(t, dir, tenant)
	return [][]string{
		{"-n", ns, "create", "secret", "generic", "dataplane-verdict-key", "--from-file=seed=" + seed},
		{"-n", ns, "create", "secret", "generic", "dataplane-verdict-public-keyring", "--from-file=keyring.json=" + ring},
	}
}

// planeVerifyKeySecretArgs are the kubectl invocations that create, in namespace ns, the Secrets the
// data-plane chart's tool-gw mounts by default: policy-bundle-verify-keys (item cosign.pub)
// and kill-snapshot-verify-key (item kill.pub), each a throwaway ECDSA P-256 public key PEM
// generated here, never committed, never printed. Without them the tool-gw pod stays in
// ContainerCreating.
func planeVerifyKeySecretArgs(t *testing.T, dir, ns string) [][]string {
	t.Helper()
	write := func(name string) string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return [][]string{
		{"-n", ns, "create", "secret", "generic", "policy-bundle-verify-keys", "--from-file=cosign.pub=" + write("bundle-cosign.pub")},
		{"-n", ns, "create", "secret", "generic", "kill-snapshot-verify-key", "--from-file=kill.pub=" + write("kill-snapshot.pub")},
	}
}
