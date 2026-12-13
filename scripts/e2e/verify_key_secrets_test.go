//go:build kind || integration

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// TestPlaneVerifyKeySecretArgs pins: the fixture creates the two Secrets the data-plane
// tool-gw mounts, each holding a parseable ECDSA P-256 public key under the item the chart reads.
func TestPlaneVerifyKeySecretArgs(t *testing.T) {
	calls := planeVerifyKeySecretArgs(t, t.TempDir(), "ns")
	want := map[string]string{"policy-bundle-verify-keys": "cosign.pub", "kill-snapshot-verify-key": "kill.pub"}
	if len(calls) != len(want) {
		t.Fatalf("got %d calls, want %d", len(calls), len(want))
	}
	for _, args := range calls {
		item, ok := want[args[5]]
		if !ok || !strings.HasPrefix(args[6], "--from-file="+item+"=") {
			t.Fatalf("unexpected secret call %v", args)
		}
		raw, err := os.ReadFile(strings.SplitN(args[6], "=", 3)[2])
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatalf("%s: not PEM", args[5])
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if k, ok := pub.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
			t.Fatalf("%s: not a P-256 key", args[5])
		}
		delete(want, args[5])
	}
	if len(want) != 0 {
		t.Fatalf("missing secrets %v", want)
	}
}
