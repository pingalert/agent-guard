package deprovision

// F38: the evidence document is canonical JSON of Evidence, its digest is
// the SHA-256 of those bytes, and its signature is the dedicated evidence key's Ed25519 signature
// over EvidenceDomain, a NUL byte and the bytes. A signer error never yields unsigned evidence.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/compliance"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// katSeed derives the known-answer vector's seed (no key material is stored in testdata).
func katSeed() []byte {
	sum := sha256.Sum256([]byte("ent-harness/deprovision-evidence/kat/v1"))
	return sum[:]
}

func katEvidence() Evidence {
	login := "01999999-0000-7000-8000-0000000000d1"
	return Evidence{
		Version: "1", CascadeID: "01999999-0000-7000-8000-0000000000e1", TenantID: "01999999-0000-7000-8000-0000000000a1",
		SCIMPrincipalID: "01999999-0000-7000-8000-0000000000c1", LoginPrincipalID: &login,
		DeactivatedAt: evidenceTime(time.Date(2026, 11, 27, 9, 30, 0, 123456789, time.UTC)),
		CompletedAt:   evidenceTime(time.Date(2026, 11, 27, 9, 31, 5, 0, time.FixedZone("x", 3600))),
		Outcome:       "completed", SessionsRevoked: 3,
		Steps: map[string][]EvidenceItem{
			"delegations": {{ID: "01999999-0000-7000-8000-0000000000f1", Result: "revoked"}},
			"approvals": {{ID: "01999999-0000-7000-8000-0000000000f2", Result: "cancelled"},
				{ID: "01999999-0000-7000-8000-0000000000f3", Result: "in_flight"}},
		},
	}
}

type kat struct {
	PublicKey    string `json:"public_key"`
	KeyID        string `json:"key_id"`
	CanonicalHex string `json:"canonical_hex"`
	SHA256       string `json:"sha256"`
	Signature    string `json:"signature"`
}

// TestEvidenceCanonicalAndSigned: sorted-key canonical JSON with microsecond UTC times and a null
// login; the known-answer vector; the signature verifies with the evidence keyring under
// EvidenceDomain and under no other domain; a nil signer gives no signature.
func TestEvidenceCanonicalAndSigned(t *testing.T) {
	ev := katEvidence()
	ev.LoginPrincipalID = nil
	ev.Outcome, ev.Steps = "superseded", map[string][]EvidenceItem{}
	canonical, err := canonicalEvidence(ev)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"cascade_id":"01999999-0000-7000-8000-0000000000e1","completed_at":"2026-11-27T08:31:05.000000Z",` +
		`"deactivated_at":"2026-11-27T09:30:00.123456Z","login_principal_id":null,"outcome":"superseded",` +
		`"scim_principal_id":"01999999-0000-7000-8000-0000000000c1","sessions_revoked":3,"steps":{},` +
		`"tenant_id":"01999999-0000-7000-8000-0000000000a1","version":"1"}`
	if string(canonical) != want {
		t.Fatalf("canonical\n got %s\nwant %s", canonical, want)
	}

	raw, err := os.ReadFile("testdata/evidence_kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector kat
	if err = json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	signer, err := decisionlog.ParseVerdictSeed(katSeed())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(signer.PublicKey()) != vector.PublicKey || signer.KeyID() != vector.KeyID {
		t.Fatalf("kat key %s %s", hex.EncodeToString(signer.PublicKey()), signer.KeyID())
	}
	canonical, err = canonicalEvidence(katEvidence())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(canonical) != vector.CanonicalHex {
		t.Fatalf("kat canonical %s", canonical)
	}
	s, err := seal(signer, canonical)
	if err != nil {
		t.Fatal(err)
	}
	if s.digest != vector.SHA256 || s.signature != vector.Signature || s.keyID != vector.KeyID || string(s.canonical) != string(canonical) {
		t.Fatalf("kat sealed digest %s signature %s key %s", s.digest, s.signature, s.keyID)
	}
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	at := time.Date(2026, 11, 27, 9, 31, 5, 0, time.UTC)
	if reason := ring.VerifyBytes(EvidenceDomain, canonical, s.keyID, s.signature, at); !decisionlog.VerdictValid(reason) {
		t.Fatalf("evidence signature: %s", reason)
	}
	if reason := ring.VerifyBytes(compliance.SignatureDomain, canonical, s.keyID, s.signature, at); decisionlog.VerdictValid(reason) {
		t.Fatal("the evidence signature verifies under the compliance report domain")
	}
	if ed25519.Verify(signer.PublicKey(), canonical, mustBase64(t, s.signature)) {
		t.Fatal("the signature covers the bare document, not the domain-separated bytes")
	}
	unsigned, err := seal(nil, canonical)
	if err != nil || unsigned.signature != "" || unsigned.keyID != "" || unsigned.digest != vector.SHA256 {
		t.Fatalf("nil signer: %+v %v", unsigned, err)
	}
}

// TestEvidenceSignerFailure (F38): a signer made tenant-scoped through RequireScope refuses
// SignBytes; seal returns that error and no sealed value, never unsigned evidence.
func TestEvidenceSignerFailure(t *testing.T) {
	signer, err := decisionlog.ParseVerdictSeed(katSeed())
	if err != nil {
		t.Fatal(err)
	}
	tenant := "01999999-0000-7000-8000-0000000000a1"
	ring, err := decisionlog.ParseVerdictKeyring([]byte(`{"keys":[{"key_id":"` + signer.KeyID() + `","public_key":"` +
		hex.EncodeToString(signer.PublicKey()) + `","status":"active","tenant_id":"` + tenant + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = ring.RequireScope(signer, tenant); err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalEvidence(katEvidence())
	if err != nil {
		t.Fatal(err)
	}
	s, err := seal(signer, canonical)
	if err == nil || !errors.Is(err, decisionlog.ErrVerdictKeyTenant) {
		t.Fatalf("seal with a failing signer = %v", err)
	}
	if s.digest != "" || s.signature != "" || s.keyID != "" || s.canonical != nil {
		t.Fatalf("seal returned a sealed value with its error: %+v", s)
	}
}

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
