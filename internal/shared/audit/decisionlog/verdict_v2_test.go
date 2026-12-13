package decisionlog

import (
	"strings"
	"testing"
	"time"
)

// TestVerdictV2SignsTheStage: a v2 verdict is the v1 object plus "stage", under the v2
// domain (golden bytes); the v1 bytes of the same row are unchanged; neither version's signature
// verifies as the other, nor over another stage; SignBytes refuses both verdict domains.
func TestVerdictV2SignsTheStage(t *testing.T) {
	v1 := sampleVerdict()
	v2 := v1.WithStage("approval")
	if v1.Version() != 1 || v2.Version() != 2 || v2.WithoutStage().Version() != 1 {
		t.Fatalf("versions %d %d", v1.Version(), v2.Version())
	}
	v1Bytes, err := v1.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	v2Bytes, err := v2.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	want := "ent-harness/verdict/v2\x00" + `{"alternative":null,"decided_at":"2026-10-14T09:30:00.123456Z","decision_id":"01999999-0000-7000-8000-0000000000d1",` +
		`"input_sha256":"` + InputDigest([]byte(`{"capability":"dataset.read","environment":"staging"}`)) + `","outcome":"allowed","policy_outcome":"allow",` +
		`"policy_version_digest":"tool-access-v3@sha256:` + strings.Repeat("ab", 32) + `","stage":"approval","tenant_id":"01999999-0000-7000-8000-0000000000a1"}`
	if string(v2Bytes) != want {
		t.Fatalf("v2 signed bytes = %q\nwant %q", v2Bytes, want)
	}
	if !strings.HasPrefix(string(v1Bytes), "ent-harness/verdict/v1\x00") || strings.Contains(string(v1Bytes), "stage") {
		t.Fatalf("v1 signed bytes changed: %q", v1Bytes)
	}
	signer := mustSigner(t, verdictSeedA)
	sig2, err := signer.Sign(v2)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := signer.Sign(v1)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey()
	if !VerifyVerdict(pub, v2, sig2) || !VerifyVerdict(pub, v1, sig1) {
		t.Fatal("own signatures do not verify")
	}
	if VerifyVerdict(pub, v1, sig2) || VerifyVerdict(pub, v2, sig1) || VerifyVerdict(pub, v1.WithStage("policy"), sig2) {
		t.Fatal("a signature verifies across versions or over another stage")
	}
	// The v1 signature of a row never verifies as a v2 verdict of any stage, so a v1 row cannot be
	// relabelled as stage-signed.
	for _, stage := range []string{"", "policy", "approval"} {
		if VerifyVerdict(pub, v1.WithStage(stage), sig1) {
			t.Fatalf("v1 signature verifies as v2 stage %q", stage)
		}
	}
	for _, domain := range []string{VerdictDomain, VerdictDomainV2} {
		if _, err := signer.SignBytes(domain, []byte("{}")); err == nil {
			t.Fatalf("SignBytes accepted the verdict domain %s", domain)
		}
		if VerifyBytes(pub, domain, []byte("{}"), sig2) {
			t.Fatalf("VerifyBytes accepted the verdict domain %s", domain)
		}
	}
}

// TestVerifyRowVersionsAndTheV1Window: VerifyRow verifies a v2 row over its stage
// (version 2) and a row signed before v2 as v1 (version 1); a v2 row whose stage was rewritten is
// invalid_signature; once the v1 window is closed a v1 row decided after it is
// verdict_v1_retired, one decided before it still verifies; an unknown key is version 0.
func TestVerifyRowVersionsAndTheV1Window(t *testing.T) {
	signer := mustSigner(t, verdictSeedA)
	ring := OneKeyVerdictKeyring(signer.PublicKey())
	row := sampleVerdict() // decided 2026-10-14T09:30:00.123456Z
	sig2, _ := signer.Sign(row.WithStage("approval"))
	if reason, version := ring.VerifyRow(row, "approval", signer.KeyID(), sig2); reason != VerdictVerified || version != 2 {
		t.Fatalf("v2 row = %s %d", reason, version)
	}
	if reason, version := ring.VerifyRow(row, "policy", signer.KeyID(), sig2); reason != VerdictInvalid || version != 0 {
		t.Fatalf("v2 row with its stage rewritten = %s %d", reason, version)
	}
	// A v2 row given a stage-less verdict (the caller's form) still checks the stage it is told.
	if reason, version := ring.VerifyRow(row.WithStage("policy"), "approval", signer.KeyID(), sig2); reason != VerdictVerified || version != 2 {
		t.Fatalf("v2 row from a staged verdict = %s %d", reason, version)
	}
	sig1, _ := signer.Sign(row)
	if reason, version := ring.VerifyRow(row, "policy", signer.KeyID(), sig1); reason != VerdictVerified || version != 1 {
		t.Fatalf("v1 row (window open) = %s %d", reason, version)
	}
	changed := row
	changed.Outcome = OutcomeDenied
	if reason, version := ring.VerifyRow(changed, "policy", signer.KeyID(), sig1); reason != VerdictInvalid || version != 0 {
		t.Fatalf("changed v1 row = %s %d", reason, version)
	}
	if reason, version := ring.VerifyRow(row, "policy", "ed25519:"+strings.Repeat("0", 32), sig1); reason != VerdictUnknownKey || version != 0 {
		t.Fatalf("unknown key = %s %d", reason, version)
	}
	decided := time.Date(2026, 10, 14, 9, 30, 0, 123456000, time.UTC)
	ring.SetV1NotAfter(decided.Add(-time.Second))
	if reason, version := ring.VerifyRow(row, "policy", signer.KeyID(), sig1); reason != VerdictV1Retired || version != 1 || VerdictValid(reason) {
		t.Fatalf("v1 row after the window = %s %d", reason, version)
	}
	if reason, version := ring.VerifyRow(row, "approval", signer.KeyID(), sig2); reason != VerdictVerified || version != 2 {
		t.Fatalf("v2 row after the v1 window = %s %d", reason, version)
	}
	ring.SetV1NotAfter(decided)
	if reason, _ := ring.VerifyRow(row, "policy", signer.KeyID(), sig1); reason != VerdictVerified {
		t.Fatalf("v1 row decided at the window's end = %s", reason)
	}
	if !ring.V1NotAfter().Equal(decided) {
		t.Fatalf("V1NotAfter = %v", ring.V1NotAfter())
	}
}
