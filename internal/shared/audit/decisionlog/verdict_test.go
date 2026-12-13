package decisionlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	verdictSeedA = "1111111111111111111111111111111111111111111111111111111111111111"
	verdictSeedB = "2222222222222222222222222222222222222222222222222222222222222222"
)

func mustSigner(t *testing.T, seed string) *VerdictSigner {
	t.Helper()
	s, err := ParseVerdictSeed([]byte(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sampleVerdict() Verdict {
	at := time.Date(2026, 10, 14, 9, 30, 0, 123456789, time.UTC)
	return NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", at,
		[]byte(`{"capability":"dataset.read","environment":"staging"}`), "tool-access-v3@sha256:"+strings.Repeat("ab", 32), OutcomeAllowed, "allow", "")
}

// TestVerdictMessageIsCanonical pins the signed bytes: sorted keys, no white space, decided_at
// truncated to microseconds, the input as its digest, alternative null.
func TestVerdictMessageIsCanonical(t *testing.T) {
	msg, err := sampleVerdict().Message()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"alternative":null,"decided_at":"2026-10-14T09:30:00.123456Z","decision_id":"01999999-0000-7000-8000-0000000000d1",` +
		`"input_sha256":"` + InputDigest([]byte(`{"capability":"dataset.read","environment":"staging"}`)) + `","outcome":"allowed","policy_outcome":"allow",` +
		`"policy_version_digest":"tool-access-v3@sha256:` + strings.Repeat("ab", 32) + `","tenant_id":"01999999-0000-7000-8000-0000000000a1"}`
	if string(msg) != want {
		t.Fatalf("message = %s\nwant      %s", msg, want)
	}
	noInput := sampleVerdict()
	noInput.InputSHA256, noInput.PolicyOutcome = nil, nil
	if msg, err = noInput.Message(); err != nil || !bytes.Contains(msg, []byte(`"input_sha256":null`)) || !bytes.Contains(msg, []byte(`"policy_outcome":null`)) {
		t.Fatalf("no input: %s %v", msg, err)
	}
	// A steered row signs its alternative tool (golden bytes).
	at := time.Date(2026, 10, 14, 9, 30, 0, 123456789, time.UTC)
	steered := NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", at,
		[]byte(`{"capability":"crm.export"}`), "tool-access-v3@sha256:"+strings.Repeat("ab", 32), OutcomeSteered, "steer", "crm.export_summary")
	steeredBytes, err := steered.SignedBytes()
	wantSteered := "ent-harness/verdict/v1\x00" + `{"alternative":{"tool":"crm.export_summary"},"decided_at":"2026-10-14T09:30:00.123456Z",` +
		`"decision_id":"01999999-0000-7000-8000-0000000000d1","input_sha256":"` + InputDigest([]byte(`{"capability":"crm.export"}`)) + `",` +
		`"outcome":"steered","policy_outcome":"steer","policy_version_digest":"tool-access-v3@sha256:` + strings.Repeat("ab", 32) + `",` +
		`"tenant_id":"01999999-0000-7000-8000-0000000000a1"}`
	if err != nil || string(steeredBytes) != wantSteered {
		t.Fatalf("steered signed bytes = %q %v\nwant %q", steeredBytes, err, wantSteered)
	}
	// The signed bytes are the verdict domain, one NUL byte and the canonical JSON.
	signed, err := sampleVerdict().SignedBytes()
	if err != nil || string(signed) != "ent-harness/verdict/v1\x00"+want {
		t.Fatalf("signed bytes = %q %v", signed, err)
	}
}

// TestVerdictAndSignBytesDomainsAreSeparate: a verdict signature does not verify as a
// SignBytes signature (domain) over the same canonical JSON, nor the other way round;
// SignBytes refuses the verdict domain, a domain outside domainPrefix and one with a NUL byte.
func TestVerdictAndSignBytesDomainsAreSeparate(t *testing.T) {
	const s9 = "ent-harness/compliance-report/v1"
	signer := mustSigner(t, verdictSeedA)
	v := sampleVerdict()
	msg, _ := v.Message()
	verdictSig, err := signer.Sign(v)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyBytes(signer.PublicKey(), s9, msg, verdictSig) {
		t.Fatal("a verdict signature verifies under the compliance report domain")
	}
	reportSig, err := signer.SignBytes(s9, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyBytes(signer.PublicKey(), s9, msg, reportSig) {
		t.Fatal("a SignBytes signature does not verify under its domain")
	}
	if VerifyVerdict(signer.PublicKey(), v, reportSig) {
		t.Fatal("a compliance report signature verifies as a verdict")
	}
	if VerifyBytes(signer.PublicKey(), s9+"x", msg, reportSig) || VerifyBytes(signer.PublicKey(), VerdictDomain, msg, verdictSig) {
		t.Fatal("a signature verifies under another domain")
	}
	for _, bad := range []string{VerdictDomain, "", "ent-harness/", "other/report/v1", "ent-harness/a\x00b"} {
		if _, err := signer.SignBytes(bad, msg); !errors.Is(err, ErrDomain) {
			t.Fatalf("SignBytes(%q) err = %v", bad, err)
		}
	}
}

// TestVerdictSignatureVerifiesAndFailsAfterOneByte: the signature verifies with the public key;
// changing one byte of the signature, of any signed field, or using another key fails it.
func TestVerdictSignatureVerifiesAndFailsAfterOneByte(t *testing.T) {
	signer := mustSigner(t, verdictSeedA)
	v := sampleVerdict()
	sig, err := signer.Sign(v)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyVerdict(signer.PublicKey(), v, sig) {
		t.Fatal("a fresh signature does not verify")
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	for i := range raw {
		flipped := append([]byte(nil), raw...)
		flipped[i] ^= 0x01
		if VerifyVerdict(signer.PublicKey(), v, base64.StdEncoding.EncodeToString(flipped)) {
			t.Fatalf("signature with byte %d changed verifies", i)
		}
	}
	msg, _ := v.SignedBytes()
	for i := range msg {
		flipped := append([]byte(nil), msg...)
		flipped[i] ^= 0x01
		if ed25519.Verify(signer.PublicKey(), flipped, raw) {
			t.Fatalf("message with byte %d changed verifies", i)
		}
	}
	altered := map[string]func(*Verdict){
		"decision_id":       func(v *Verdict) { v.DecisionID = "01999999-0000-7000-8000-0000000000d2" },
		"tenant_id":         func(v *Verdict) { v.TenantID = "01999999-0000-7000-8000-0000000000a2" },
		"decided_at":        func(v *Verdict) { v.DecidedAt = "2026-10-14T09:30:00.123457Z" },
		"input":             func(v *Verdict) { d := InputDigest([]byte(`{}`)); v.InputSHA256 = &d },
		"no_input":          func(v *Verdict) { v.InputSHA256 = nil },
		"policy":            func(v *Verdict) { v.PolicyVersionDigest = "tool-access-v4@sha256:" + strings.Repeat("ab", 32) },
		"outcome":           func(v *Verdict) { v.Outcome = OutcomeDenied },
		"policy_outcome":    func(v *Verdict) { o := "deny"; v.PolicyOutcome = &o },
		"no_policy_outcome": func(v *Verdict) { v.PolicyOutcome = nil },
		"alternative":       func(v *Verdict) { v.Alternative = []byte(`{"tool":"kb.search"}`) },
	}
	for name, alter := range altered {
		changed := v
		alter(&changed)
		if VerifyVerdict(signer.PublicKey(), changed, sig) {
			t.Fatalf("%s changed: still verifies", name)
		}
	}
	if VerifyVerdict(mustSigner(t, verdictSeedB).PublicKey(), v, sig) {
		t.Fatal("another key verifies the signature")
	}
	for _, bad := range []string{"", "not base64", sig[:len(sig)-4]} {
		if VerifyVerdict(signer.PublicKey(), v, bad) {
			t.Fatalf("signature %q verifies", bad)
		}
	}
}

// TestParseVerdictSeed: 64 lowercase hex (one trailing newline allowed) or 32 raw bytes; the key
// id is the attestation keyrings' scheme.
func TestParseVerdictSeed(t *testing.T) {
	a := mustSigner(t, verdictSeedA)
	if b := mustSigner(t, verdictSeedA+"\n"); b.KeyID() != a.KeyID() {
		t.Fatal("a trailing newline changes the key")
	}
	raw := bytes.Repeat([]byte{0x11}, 32)
	if c, err := ParseVerdictSeed(raw); err != nil || c.KeyID() != a.KeyID() {
		t.Fatalf("raw seed: %v", err)
	}
	if !strings.HasPrefix(a.KeyID(), "ed25519:") || len(a.KeyID()) != len("ed25519:")+32 || a.KeyID() != VerdictKeyID(a.PublicKey()) {
		t.Fatalf("key id = %q", a.KeyID())
	}
	for _, bad := range []string{"", "11", strings.Repeat("AB", 32), verdictSeedA + "\n\n", verdictSeedA[:63] + "g", " " + verdictSeedA} {
		if _, err := ParseVerdictSeed([]byte(bad)); err == nil {
			t.Fatalf("seed %q accepted", bad)
		}
	}
}

// TestNormalizeKeepsTheInputOnlyWhole: an input is kept canonical and only with a policy outcome;
// one that is not an object, too large or without an outcome is dropped, never a refusal.
func TestNormalizeKeepsTheInputOnlyWhole(t *testing.T) {
	base := Entry{AuditEventID: "01999999-0000-7000-8000-0000000000e1", OccurredAt: time.Now(), Outcome: OutcomeAllowed, Stage: "policy",
		Reason: "policy_allow", Capability: "dataset.read", Environment: "staging", PrincipalType: PrincipalUser, RequestID: "r"}
	keep := base
	keep.Input, keep.PolicyOutcome = []byte(`{ "risk": {"score": 10}, "capability": "dataset.read" }`), "allow"
	got, err := normalize(keep)
	if err != nil || string(got.Input) != `{"capability":"dataset.read","risk":{"score":10}}` || got.PolicyOutcome != "allow" {
		t.Fatalf("kept input = %s %q %v", got.Input, got.PolicyOutcome, err)
	}
	for name, e := range map[string]Entry{
		"no outcome":      {Input: []byte(`{"a":"b"}`)},
		"unknown outcome": {Input: []byte(`{"a":"b"}`), PolicyOutcome: "maybe"},
		"not an object":   {Input: []byte(`["a"]`), PolicyOutcome: "deny"},
		"too large":       {Input: []byte(`{"a":"` + strings.Repeat("x", MaxInputBytes) + `"}`), PolicyOutcome: "deny"},
		"outcome only":    {PolicyOutcome: "deny"},
	} {
		entry := base
		entry.Input, entry.PolicyOutcome = e.Input, e.PolicyOutcome
		got, err := normalize(entry)
		if err != nil || got.Input != nil || got.PolicyOutcome != "" {
			t.Fatalf("%s: input %s outcome %q err %v", name, got.Input, got.PolicyOutcome, err)
		}
	}
}

// TestVerdictSignsSteerArgsAndReason: the steer's canonical arguments (as a digest) and
// reason are in the signed set when the row stores them, and absent when it does not, so a row
// signed before the change (tool only) signs the same bytes as before; changing or dropping
// either invalidates the signature.
func TestVerdictSignsSteerArgsAndReason(t *testing.T) {
	signer := mustSigner(t, verdictSeedA)
	at := time.Date(2026, 10, 14, 9, 30, 0, 123456789, time.UTC)
	input := []byte(`{"capability":"crm.export"}`)
	label := "tool-access-v3@sha256:" + strings.Repeat("ab", 32)
	args, ok := CanonicalArgs([]byte(`{ "limit": 5, "fields": ["b","a"], "note": "x<y&z" }`))
	if !ok || string(args) != `{"fields":["b","a"],"limit":5,"note":"x<y&z"}` {
		t.Fatalf("canonical args = %q %v", args, ok)
	}
	build := func(a Alternative) Verdict {
		return NewVerdictWithAlternative("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", at, input, label, OutcomeSteered, "steer", a)
	}
	toolOnly := build(Alternative{Tool: "crm.export_summary"})
	legacy := NewVerdict("01999999-0000-7000-8000-0000000000d1", "01999999-0000-7000-8000-0000000000a1", at, input, label, OutcomeSteered, "steer", "crm.export_summary")
	a, _ := toolOnly.SignedBytes()
	b, _ := legacy.SignedBytes()
	if !bytes.Equal(a, b) || !bytes.Contains(a, []byte(`"alternative":{"tool":"crm.export_summary"}`)) {
		t.Fatalf("a tool-only alternative does not sign as before: %s", a)
	}
	full := build(Alternative{Tool: "crm.export_summary", Args: args, Reason: "Use the summary."})
	msg, err := full.Message()
	want := `"alternative":{"args_sha256":"` + InputDigest(args) + `","reason":"Use the summary.","tool":"crm.export_summary"}`
	if err != nil || !bytes.Contains(msg, []byte(want)) {
		t.Fatalf("message = %s %v\nwant it to hold %s", msg, err, want)
	}
	sig, err := signer.Sign(full)
	if err != nil || !VerifyVerdict(signer.PublicKey(), full, sig) {
		t.Fatalf("full alternative does not verify: %v", err)
	}
	other, _ := CanonicalArgs([]byte(`{"limit":6}`))
	for name, changed := range map[string]Alternative{
		"args changed":   {Tool: "crm.export_summary", Args: other, Reason: "Use the summary."},
		"args dropped":   {Tool: "crm.export_summary", Reason: "Use the summary."},
		"reason changed": {Tool: "crm.export_summary", Args: args, Reason: "Use another."},
		"reason dropped": {Tool: "crm.export_summary", Args: args},
		"tool changed":   {Tool: "crm.export", Args: args, Reason: "Use the summary."},
		"all dropped":    {Tool: "crm.export_summary"},
	} {
		if VerifyVerdict(signer.PublicKey(), build(changed), sig) {
			t.Fatalf("%s: still verifies", name)
		}
	}
	// A pre-change row (tool only) verifies with its signature, and not once args are added.
	oldSig, err := signer.Sign(toolOnly)
	if err != nil || !VerifyVerdict(signer.PublicKey(), legacy, oldSig) || VerifyVerdict(signer.PublicKey(), full, oldSig) {
		t.Fatalf("legacy signature: %v", err)
	}
}

// TestCanonicalArgs: one object only, sorted, compact, no HTML escaping, numbers as written,
// idempotent, bounded.
func TestCanonicalArgs(t *testing.T) {
	for _, bad := range []string{``, `[]`, `"x"`, `null`, `{"a":1} {}`, `{"a":`, `{"a":1}x`, "{\"a\":\"" + strings.Repeat("x", MaxAlternativeArgsBytes) + "\"}"} {
		if got, ok := CanonicalArgs([]byte(bad)); ok {
			t.Fatalf("CanonicalArgs(%.20q) = %q", bad, got)
		}
	}
	once, ok := CanonicalArgs([]byte("{\n \"b\": 1.50, \"a\": {\"d\": null, \"c\": [1, 2]}\n}"))
	if !ok || string(once) != `{"a":{"c":[1,2],"d":null},"b":1.50}` {
		t.Fatalf("canonical = %q %v", once, ok)
	}
	twice, ok := CanonicalArgs(once)
	if !ok || !bytes.Equal(once, twice) {
		t.Fatalf("not idempotent: %q", twice)
	}
}
