package verdicts

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

func testSigner(t *testing.T, seedByte string) *decisionlog.VerdictSigner {
	t.Helper()
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat(seedByte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// TestVerifyUnreadableInputReportsUnknownKeyFirst: a signed row whose stored input
// cannot be read reports unknown_key when its key is not in the keyring, and invalid_signature
// when the key is known.
func TestVerifyUnreadableInputReportsUnknownKeyFirst(t *testing.T) {
	known, stranger := testSigner(t, "11"), testSigner(t, "22")
	svc := NewService(nil, WithKey(known))
	row := decisionRow{ID: "0198f1a0-0000-7000-8000-000000000001", TenantID: "0198f1a0-0000-7000-8000-000000000002", Outcome: "denied",
		PolicyBundle: "bundle", OccurredAt: time.Date(2026, 10, 14, 9, 30, 0, 0, time.UTC),
		Input: sql.NullString{String: `[1,2]`, Valid: true}, PolicyOutcome: sql.NullString{String: "deny", Valid: true},
		Signature: sql.NullString{String: "AAAA", Valid: true}, KeyID: sql.NullString{String: stranger.KeyID(), Valid: true}}
	if got := svc.verify(row); got.Valid || got.Reason != VerifyUnknownKey {
		t.Fatalf("unknown key, unreadable input: %+v", got)
	}
	row.KeyID.String = known.KeyID()
	if got := svc.verify(row); got.Valid || got.Reason != VerifyInvalid {
		t.Fatalf("known key, unreadable input: %+v", got)
	}
}

// TestDataPlaneKeysAreScopedToTheirTenant: the public-key route lists the platform-wide
// keys and the caller's own data planes' keys only, each with its tenant_id; a row signed by a data
// plane's key verifies for that plane's tenant and is key_tenant_mismatch for any other.
func TestDataPlaneKeysAreScopedToTheirTenant(t *testing.T) {
	platform, planeA, planeB := testSigner(t, "31"), testSigner(t, "32"), testSigner(t, "33")
	tenantA, tenantB := "0198f1a0-0000-7000-8000-0000000000a1", "0198f1a0-0000-7000-8000-0000000000b1"
	entry := func(s *decisionlog.VerdictSigner, tenant string) map[string]string {
		e := map[string]string{"key_id": s.KeyID(), "public_key": hex.EncodeToString(s.PublicKey()), "status": "active"}
		if tenant != "" {
			e["tenant_id"] = tenant
		}
		return e
	}
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{entry(platform, ""), entry(planeA, tenantA), entry(planeB, tenantB)}})
	ring, err := decisionlog.ParseVerdictKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithKey(platform), WithKeyring(ring))
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithActor(ctx, Actor{PrincipalID: "0198f1a0-0000-7000-8000-0000000000c1", Role: "auditor", RequestID: "0198f1a0-0000-7000-8000-0000000000c2"})
	pk, err := svc.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pk.Keys) != 2 || pk.Keys[0].KeyID != platform.KeyID() || pk.Keys[0].TenantID != nil || pk.Keys[1].KeyID != planeA.KeyID() ||
		pk.Keys[1].TenantID == nil || *pk.Keys[1].TenantID != tenantA {
		t.Fatalf("tenant A's keyring view %+v", pk.Keys)
	}
	input := []byte(`{"capability":"dataset.read"}`)
	row := func(tenant string, signer *decisionlog.VerdictSigner) decisionRow {
		r := decisionRow{ID: "0198f1a0-0000-7000-8000-000000000011", TenantID: tenant, Outcome: "allowed", PolicyBundle: "bundle", Stage: "policy",
			OccurredAt: time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC), Input: sql.NullString{String: string(input), Valid: true},
			PolicyOutcome: sql.NullString{String: "allow", Valid: true}, KeyID: sql.NullString{String: signer.KeyID(), Valid: true}}
		sig, err := signer.Sign(r.verdict(input).WithStage(r.Stage))
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = sql.NullString{String: sig, Valid: true}
		return r
	}
	if got := svc.verify(row(tenantA, planeA)); !got.Valid || got.Reason != VerifyVerified || !got.StageSigned {
		t.Fatalf("plane A's row of tenant A: %+v", got)
	}
	if got := svc.verify(row(tenantB, planeA)); got.Valid || got.Reason != VerifyKeyTenantMismatch {
		t.Fatalf("plane A's key over tenant B's row: %+v", got)
	}
	if got := svc.verify(row(tenantB, platform)); !got.Valid {
		t.Fatalf("platform key over tenant B's row: %+v", got)
	}
}
