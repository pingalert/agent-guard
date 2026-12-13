package decisionlog

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func keyringJSON(t *testing.T, keys ...VerdictKeyringKey) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ringEntry(s *VerdictSigner, status string, notAfter string) VerdictKeyringKey {
	k := VerdictKeyringKey{KeyID: s.KeyID(), PublicKey: hex.EncodeToString(s.PublicKey()), Status: status}
	if notAfter != "" {
		k.NotAfter = &notAfter
	}
	return k
}

// TestVerdictKeyringRotation (rotation): a row signed by the retired key still verifies (as
// retired_key), the active key's as verified, a key outside the keyring is unknown_key, a changed
// row invalid_signature, and a row decided after the retired key's not_after key_expired.
func TestVerdictKeyringRotation(t *testing.T) {
	oldKey, newKey, stranger := mustSigner(t, verdictSeedA), mustSigner(t, verdictSeedB), mustSigner(t, strings.Repeat("33", 32))
	v := sampleVerdict() // decided 2026-10-14T09:30
	ring, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(newKey, VerdictKeyActive, ""), ringEntry(oldKey, VerdictKeyRetired, "2026-10-15T00:00:00Z")))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s *VerdictSigner, v Verdict) string {
		sig, err := s.Sign(v)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	if got := ring.Verify(v, oldKey.KeyID(), sign(oldKey, v)); got != VerdictRetiredKey || !VerdictValid(got) {
		t.Fatalf("retired key: %s", got)
	}
	if got := ring.Verify(v, newKey.KeyID(), sign(newKey, v)); got != VerdictVerified {
		t.Fatalf("active key: %s", got)
	}
	if got := ring.Verify(v, stranger.KeyID(), sign(stranger, v)); got != VerdictUnknownKey || VerdictValid(got) {
		t.Fatalf("stranger: %s", got)
	}
	changed := v
	changed.Outcome = OutcomeDenied
	if got := ring.Verify(changed, oldKey.KeyID(), sign(oldKey, v)); got != VerdictInvalid {
		t.Fatalf("changed row: %s", got)
	}
	late := sampleVerdict()
	late.DecidedAt = "2026-10-16T00:00:00.000000Z"
	if got := ring.Verify(late, oldKey.KeyID(), sign(oldKey, late)); got != VerdictKeyExpired || VerdictValid(got) {
		t.Fatalf("after not_after: %s", got)
	}
	// The current key leads the served list.
	if keys := ring.Keys(oldKey.KeyID()); len(keys) != 2 || keys[0].KeyID != oldKey.KeyID() || keys[1].KeyID != newKey.KeyID() {
		t.Fatalf("order: %+v", keys)
	}
	// Only an active, unexpired key may sign.
	now := time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)
	if err = ring.RequireActive(newKey, now); err != nil {
		t.Fatalf("active key refused: %v", err)
	}
	for name, s := range map[string]*VerdictSigner{"retired": oldKey, "absent": stranger} {
		if err = ring.RequireActive(s, now); err == nil {
			t.Fatalf("%s key accepted as signer", name)
		}
	}
	expiring, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(newKey, VerdictKeyActive, "2026-10-13T00:00:00Z")))
	if err != nil {
		t.Fatal(err)
	}
	if err = expiring.RequireActive(newKey, now); err == nil {
		t.Fatal("an active key past its not_after accepted as signer")
	}
	// The not_after RequireActive accepted binds the signer: past it, nothing is signed.
	bounded, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(oldKey, VerdictKeyActive, "2020-01-01T00:00:00Z")))
	if err != nil {
		t.Fatal(err)
	}
	if err = bounded.RequireActive(oldKey, time.Date(2019, 12, 31, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("active before its not_after: %v", err)
	}
	if _, err = oldKey.Sign(v); !errors.Is(err, ErrVerdictKeyExpired) {
		t.Fatalf("sign after not_after: %v", err)
	}
	if _, err = oldKey.SignBytes("ent-harness/compliance-report/v1", []byte("{}")); !errors.Is(err, ErrVerdictKeyExpired) {
		t.Fatalf("sign bytes after not_after: %v", err)
	}
	if one := OneKeyVerdictKeyring(newKey.PublicKey()); one.RequireActive(newKey, now) != nil || one.Verify(v, newKey.KeyID(), sign(newKey, v)) != VerdictVerified {
		t.Fatal("one-key keyring")
	}
}

// TestParseVerdictKeyringRefuses: malformed keyrings are refused, and no message carries bytes.
func TestParseVerdictKeyringRefuses(t *testing.T) {
	a, b := mustSigner(t, verdictSeedA), mustSigner(t, verdictSeedB)
	good := ringEntry(a, VerdictKeyActive, "")
	// White space is free.
	pretty := "{\n  \"keys\": [\n    {\"key_id\": \"" + good.KeyID + "\", \"public_key\": \"" + good.PublicKey + "\", \"status\": \"active\"}\n  ]\n}\n"
	if _, err := ParseVerdictKeyring([]byte(pretty)); err != nil {
		t.Fatalf("pretty-printed keyring refused: %v", err)
	}
	wrongID := ringEntry(a, VerdictKeyActive, "")
	wrongID.KeyID = b.KeyID()
	for name, raw := range map[string][]byte{
		"empty":       []byte(`{"keys":[]}`),
		"not json":    []byte(`keys`),
		"trailing":    append(keyringJSON(t, good), []byte(` {}`)...),
		"unknown":     []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":"active","extra":1}]}`),
		"no active":   keyringJSON(t, ringEntry(a, VerdictKeyRetired, "")),
		"duplicate":   keyringJSON(t, good, good),
		"wrong id":    keyringJSON(t, wrongID),
		"bad status":  keyringJSON(t, ringEntry(a, "revoked", "")),
		"bad time":    keyringJSON(t, ringEntry(a, VerdictKeyActive, "yesterday")),
		"upper hex":   []byte(strings.Replace(string(keyringJSON(t, good)), good.PublicKey, strings.ToUpper(good.PublicKey), 1)),
		"seed inside": []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + verdictSeedA + `","status":"active"}]}`),
		// encoding/json alone would accept these: names in another case, a duplicate member (the
		// last wins), and a null not_after.
		"name case":       []byte(`{"KEYS":[{"KEY_ID":"` + good.KeyID + `","Public_Key":"` + good.PublicKey + `","STATUS":"active"}]}`),
		"dup status":      []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":"retired","status":"active"}]}`),
		"dup keys":        []byte(`{"keys":[],"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":"active"}]}`),
		"bad member type": []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":7}]}`),
		"too many keys":   []byte(`{"keys":[` + strings.Repeat(`{"key_id":"x"},`, MaxVerdictKeyringKeys) + `{"key_id":"x"}]}`),
		"extra top":       []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":"active"}],"extra":1}`),
		"null not_after":  []byte(`{"keys":[{"key_id":"` + good.KeyID + `","public_key":"` + good.PublicKey + `","status":"active","not_after":null}]}`),
	} {
		_, err := ParseVerdictKeyring(raw)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if strings.Contains(err.Error(), verdictSeedA) || strings.Contains(err.Error(), good.PublicKey) {
			t.Fatalf("%s: error carries key bytes", name)
		}
	}
}

// TestParseVerdictKeyringAnyMemberOrder: a keyring written with sorted members (jq -S,
// Python sort_keys) or in any other member order parses, with a not_after, and means the same
// as the documented order; unknown fields, duplicate members and duplicate ids stay refused.
func TestParseVerdictKeyringAnyMemberOrder(t *testing.T) {
	a, b := mustSigner(t, verdictSeedA), mustSigner(t, verdictSeedB)
	active, retired := ringEntry(b, VerdictKeyActive, ""), ringEntry(a, VerdictKeyRetired, "2026-10-15T00:00:00Z")
	// A sort_keys serialisation: top level and every key object sorted by member name.
	sorted := `{"keys": [{"key_id": "` + active.KeyID + `", "public_key": "` + active.PublicKey + `", "status": "active"}, ` +
		`{"key_id": "` + retired.KeyID + `", "not_after": "2026-10-15T00:00:00Z", "public_key": "` + retired.PublicKey + `", "status": "retired"}]}`
	reversed := `{"keys":[{"status":"retired","public_key":"` + retired.PublicKey + `","not_after":"2026-10-15T00:00:00Z","key_id":"` + retired.KeyID + `"},` +
		`{"status":"active","public_key":"` + active.PublicKey + `","key_id":"` + active.KeyID + `"}]}`
	want, err := ParseVerdictKeyring(keyringJSON(t, active, retired))
	if err != nil {
		t.Fatal(err)
	}
	v := sampleVerdict()
	sig, err := a.Sign(v)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{"sorted": sorted, "reversed": reversed} {
		ring, err := ParseVerdictKeyring([]byte(raw))
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
		if got := ring.Verify(v, a.KeyID(), sig); got != want.Verify(v, a.KeyID(), sig) || got != VerdictRetiredKey {
			t.Fatalf("%s: retired key verifies as %s", name, got)
		}
		if at := ring.notAfter[a.KeyID()]; !at.Equal(time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("%s: not_after %s", name, at)
		}
	}
	for name, raw := range map[string]string{
		"unknown field":    strings.Replace(sorted, `"status": "active"`, `"status": "active", "zzz": "x"`, 1),
		"duplicate member": strings.Replace(sorted, `"status": "active"`, `"status": "active", "status": "retired"`, 1),
		"duplicate id":     `{"keys":[{"status":"active","public_key":"` + active.PublicKey + `","key_id":"` + active.KeyID + `"},{"key_id":"` + active.KeyID + `","public_key":"` + active.PublicKey + `","status":"active"}]}`,
	} {
		if _, err := ParseVerdictKeyring([]byte(raw)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestVerdictKeyringVerifyBytes (verify route): the same reasons as Verify for a SignBytes
// signature, with the key's not_after checked against the time the thing was signed.
func TestVerdictKeyringVerifyBytes(t *testing.T) {
	const domain = "ent-harness/compliance-report/v1"
	oldKey, newKey, stranger := mustSigner(t, verdictSeedA), mustSigner(t, verdictSeedB), mustSigner(t, strings.Repeat("33", 32))
	ring, err := ParseVerdictKeyring(keyringJSON(t, ringEntry(newKey, VerdictKeyActive, ""), ringEntry(oldKey, VerdictKeyRetired, "2026-10-15T00:00:00Z")))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"version":"compliance-report/v1"}`)
	sign := func(s *VerdictSigner, d string, p []byte) string {
		sig, err := s.SignBytes(d, p)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	at := time.Date(2026, 10, 14, 9, 30, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		keyID, sig string
		payload    []byte
		domain     string
		at         time.Time
		want       string
	}{
		"active key":      {newKey.KeyID(), sign(newKey, domain, payload), payload, domain, at, VerdictVerified},
		"retired key":     {oldKey.KeyID(), sign(oldKey, domain, payload), payload, domain, at, VerdictRetiredKey},
		"past not_after":  {oldKey.KeyID(), sign(oldKey, domain, payload), payload, domain, at.Add(48 * time.Hour), VerdictKeyExpired},
		"unknown key":     {stranger.KeyID(), sign(stranger, domain, payload), payload, domain, at, VerdictUnknownKey},
		"changed payload": {newKey.KeyID(), sign(newKey, domain, payload), []byte(`{"version":"x"}`), domain, at, VerdictInvalid},
		"other domain":    {newKey.KeyID(), sign(newKey, domain, payload), payload, "ent-harness/other/v1", at, VerdictInvalid},
		"not base64":      {newKey.KeyID(), "***", payload, domain, at, VerdictInvalid},
	} {
		if got := ring.VerifyBytes(c.domain, c.payload, c.keyID, c.sig, c.at); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if got := (*VerdictKeyring)(nil).VerifyBytes(domain, payload, newKey.KeyID(), "", at); got != VerdictUnknownKey {
		t.Errorf("nil keyring: %s", got)
	}
}
