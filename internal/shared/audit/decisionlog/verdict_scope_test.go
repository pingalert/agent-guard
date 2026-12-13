package decisionlog

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestVerdictKeyTenantScope: a keyring key with tenant_id is a data plane's key. It
// verifies only that tenant's decision rows (key_tenant_mismatch for another tenant's, valid
// signature or not aside) and never a SignBytes signature; a platform-wide key verifies every
// tenant's rows. RequireScope accepts a signer only with the scope it must have and binds it: a
// plane signer refuses another tenant's verdict and SignBytes. A malformed tenant_id is refused.
func TestVerdictKeyTenantScope(t *testing.T) {
	platform, plane := mustSigner(t, verdictSeedA), mustSigner(t, verdictSeedB)
	tenant, other := "01999999-0000-7000-8000-0000000000a1", "01999999-0000-7000-8000-0000000000a2"
	planeEntry := ringEntry(plane, VerdictKeyActive, "")
	planeEntry.TenantID = &tenant
	ring, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(platform, VerdictKeyActive, ""), planeEntry))
	if err != nil {
		t.Fatal(err)
	}
	if scope, ok := ring.TenantScope(plane.KeyID()); !ok || scope != tenant {
		t.Fatalf("plane scope %q %v", scope, ok)
	}
	if _, ok := ring.TenantScope(platform.KeyID()); ok {
		t.Fatal("platform key scoped")
	}
	own := sampleVerdict() // tenant ...a1
	foreign := own
	foreign.TenantID = other
	ownSig, _ := plane.Sign(own.WithStage("policy"))
	foreignSig, _ := plane.Sign(foreign.WithStage("policy"))
	if reason, version := ring.VerifyRow(own, "policy", plane.KeyID(), ownSig); reason != VerdictVerified || version != 2 {
		t.Fatalf("plane key, own tenant = %s %d", reason, version)
	}
	if reason, _ := ring.VerifyRow(foreign, "policy", plane.KeyID(), foreignSig); reason != VerdictKeyTenantMismatch || VerdictValid(reason) {
		t.Fatalf("plane key, another tenant = %s", reason)
	}
	platformSig, _ := platform.Sign(foreign.WithStage("policy"))
	if reason, _ := ring.VerifyRow(foreign, "policy", platform.KeyID(), platformSig); reason != VerdictVerified {
		t.Fatalf("platform key, any tenant = %s", reason)
	}
	bytesSig, _ := plane.SignBytes("ent-harness/compliance-report/v1", []byte("{}"))
	if reason := ring.VerifyBytes("ent-harness/compliance-report/v1", []byte("{}"), plane.KeyID(), bytesSig, time.Now()); reason != VerdictKeyTenantMismatch {
		t.Fatalf("plane key over SignBytes = %s", reason)
	}
	// RequireScope binds the signer's scope.
	if err = ring.RequireScope(plane, ""); !errors.Is(err, ErrVerdictKeyScope) {
		t.Fatalf("plane key as platform signer: %v", err)
	}
	if err = ring.RequireScope(plane, other); !errors.Is(err, ErrVerdictKeyScope) {
		t.Fatalf("plane key for another tenant: %v", err)
	}
	if err = ring.RequireScope(platform, tenant); !errors.Is(err, ErrVerdictKeyScope) {
		t.Fatalf("platform key as a plane signer: %v", err)
	}
	if err = ring.RequireScope(platform, ""); err != nil || platform.TenantScope() != "" {
		t.Fatalf("platform signer: %v", err)
	}
	if err = ring.RequireScope(plane, tenant); err != nil || plane.TenantScope() != tenant {
		t.Fatalf("plane signer: %v", err)
	}
	if _, err = plane.Sign(own.WithStage("policy")); err != nil {
		t.Fatalf("plane signer, own tenant: %v", err)
	}
	if _, err = plane.Sign(foreign.WithStage("policy")); !errors.Is(err, ErrVerdictKeyTenant) {
		t.Fatalf("plane signer, another tenant: %v", err)
	}
	if _, err = plane.SignBytes("ent-harness/compliance-report/v1", []byte("{}")); !errors.Is(err, ErrVerdictKeyTenant) {
		t.Fatalf("plane signer, SignBytes: %v", err)
	}
	// The keyring lists the scope; a malformed tenant_id is refused.
	keys := ring.Keys(platform.KeyID())
	if len(keys) != 2 || keys[0].TenantID != nil || keys[1].TenantID == nil || *keys[1].TenantID != tenant {
		t.Fatalf("keys %+v", keys)
	}
	for _, bad := range []string{"", "tenant-a", strings.ToUpper(tenant), tenant + " "} {
		entry := ringEntry(plane, VerdictKeyActive, "")
		entry.TenantID = &bad
		if _, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(platform, VerdictKeyActive, ""), entry)); !errors.Is(err, ErrVerdictKeyring) {
			t.Fatalf("tenant_id %q accepted", bad)
		}
	}
	if _, err := ParseVerdictKeyring([]byte(`{"keys":[{"key_id":"` + platform.KeyID() + `","public_key":"` + ringEntry(platform, "", "").PublicKey +
		`","status":"active","tenant_id":null}]}`)); !errors.Is(err, ErrVerdictKeyring) {
		t.Fatal("null tenant_id accepted")
	}
}
