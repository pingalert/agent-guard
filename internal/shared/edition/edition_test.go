package edition

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const testLicenceID = "01938a6e-1f00-7c00-8a00-000000000001"

var testNotBefore = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func keyID(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	id, err := KeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func ringOf(t *testing.T, key *ecdsa.PrivateKey) Keyring {
	t.Helper()
	return Keyring{keyID(t, key): &key.PublicKey}
}

// sampleLicence is a valid enterprise licence of three features, 365 days from testNotBefore.
func sampleLicence() Licence {
	return Licence{LicenceID: testLicenceID, Licensee: "Acme Corp", Edition: "enterprise",
		Features:  []Feature{HybridDataPlanes, OversightMakerChecker, SIEMSinks},
		NotBefore: testNotBefore, ExpiresAt: testNotBefore.Add(365 * 24 * time.Hour), MaxTenants: 5}
}

func mustSign(t *testing.T, l Licence, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, err := Sign(l, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// forge signs the wire form of l as given, bypassing Sign's validation, over SHA-256 of prefix and the canonical body.
// It is how a test builds a correctly signed document that breaks the grammar, or a signature of another domain.
func forge(t *testing.T, w wireLicence, key *ecdsa.PrivateKey, prefix []byte) []byte {
	t.Helper()
	body, err := json.Marshal(w.body())
	if err != nil {
		t.Fatal(err)
	}
	w.Schema = Schema
	sum := sha256.Sum256(append(append([]byte{}, prefix...), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	w.KeyID, w.Signature = keyID(t, key), base64.StdEncoding.EncodeToString(sig)
	raw, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func domainPrefix(domain string) []byte { return append([]byte(domain), 0) }

func TestFeatureIDsStable(t *testing.T) {
	got := make([]string, len(Features))
	for i, f := range Features {
		got[i] = string(f)
	}
	if !slices.Equal(got, featureIDs) {
		t.Fatalf("Features = %q, want %q", got, featureIDs)
	}
	in := slices.Clone(Features)
	asc := Ascending(in)
	if !slices.Equal(in, Features) || !slices.IsSorted(asc) || len(asc) != len(Features) {
		t.Fatalf("Ascending(%q) = %q (input after: %q)", Features, asc, in)
	}
	if Schema != "ent-harness.licence.v1" || Domain != "ent-harness/licence/v1" || MaxLicenceBytes != 8192 ||
		MaxSkew != 5*time.Minute || GracePeriod != 14*24*time.Hour || MaxValidity != 5*366*24*time.Hour {
		t.Fatal("a wire constant moved")
	}
}

func TestLicenceSignVerifyRoundTrip(t *testing.T) {
	key := newKey(t)
	l := sampleLicence()
	raw := mustSign(t, l, key)
	if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.Count(raw, []byte("\n")) != 1 {
		t.Fatalf("Sign wrote %q", raw)
	}
	want := `{"schema":"ent-harness.licence.v1","licence_id":"` + testLicenceID + `","licensee":"Acme Corp","edition":"enterprise",` +
		`"features":["hybrid.data_planes","oversight.maker_checker","siem.sinks"],"not_before":"2026-12-07T00:00:00Z",` +
		`"expires_at":"2027-12-07T00:00:00Z","max_tenants":5,"key_id":"` + keyID(t, key) + `","signature":"`
	if !strings.HasPrefix(string(raw), want) {
		t.Fatalf("Sign wrote\n%s\nwant prefix\n%s", raw, want)
	}
	for _, doc := range [][]byte{raw, bytes.TrimSuffix(raw, []byte("\n"))} {
		got, err := Verify(doc, ringOf(t, key))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if got.Schema != Schema || got.LicenceID != l.LicenceID || got.Licensee != l.Licensee || got.Edition != l.Edition ||
			!slices.Equal(got.Features, l.Features) || !got.NotBefore.Equal(l.NotBefore) || !got.ExpiresAt.Equal(l.ExpiresAt) ||
			got.MaxTenants != 5 || got.KeyID != keyID(t, key) || got.Signature == "" || got.NotBefore.Location() != time.UTC {
			t.Fatalf("Verify = %+v", got)
		}
	}
	if !strings.HasPrefix(keyID(t, key), "sha256-") || len(keyID(t, key)) != len("sha256-")+32 {
		t.Fatalf("KeyID = %q", keyID(t, key))
	}
	pub, err := ParsePublicKeyPEM(publicPEM(t, key))
	if err != nil || !pub.Equal(&key.PublicKey) {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	// Every feature, in Ascending order, signs and verifies (the development licence's list).
	all := sampleLicence()
	all.Features, all.Edition = Ascending(Features), "development"
	if _, err := Verify(mustSign(t, all, key), ringOf(t, key)); err != nil {
		t.Fatalf("all features: %v", err)
	}
}

func TestVerifyRefusesNonCanonical(t *testing.T) {
	key := newKey(t)
	ring := ringOf(t, key)
	raw := mustSign(t, sampleLicence(), key)
	text := string(bytes.TrimSuffix(raw, []byte("\n")))
	mutations := map[string]string{
		"leading space":       " " + text,
		"space after colon":   strings.Replace(text, `"schema":"`, `"schema": "`, 1),
		"pretty newline":      strings.Replace(text, `,"licence_id"`, ",\n\"licence_id\"", 1),
		"member order":        `{"licence_id":"` + testLicenceID + `","schema":"ent-harness.licence.v1"` + text[strings.Index(text, `,"licensee"`):],
		"unknown member":      strings.Replace(text, `,"key_id"`, `,"extra":1,"key_id"`, 1),
		"duplicate member":    strings.Replace(text, `"max_tenants":5`, `"max_tenants":5,"max_tenants":5`, 1),
		"case variant":        strings.Replace(text, `"licensee"`, `"Licensee"`, 1),
		"missing member":      strings.Replace(text, `,"max_tenants":5`, ``, 1),
		"escaped character":   strings.Replace(text, `Acme Corp`, `Acme\u0020Corp`, 1),
		"trailing data":       text + "{}",
		"two newlines":        text + "\n\n",
		"carriage return":     text + "\r\n",
		"not an object":       `[` + text + `]`,
		"fractional seconds":  strings.Replace(text, `2026-12-07T00:00:00Z`, `2026-12-07T00:00:00.000Z`, 1),
		"numeric as string":   strings.Replace(text, `"max_tenants":5`, `"max_tenants":"5"`, 1),
		"features not a list": strings.Replace(text, `"features":["hybrid.data_planes","oversight.maker_checker","siem.sinks"]`, `"features":"siem.sinks"`, 1),
	}
	for name, doc := range mutations {
		if doc == text {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := Verify([]byte(doc), ring); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Verify = %v, want ErrMalformed", name, err)
		}
	}
	// Correctly signed documents outside the grammar.
	base := wireOf(sampleLicence())
	grammar := map[string]func(*wireLicence){
		"unsorted features":       func(w *wireLicence) { w.Features = []Feature{SIEMSinks, HybridDataPlanes} },
		"duplicate feature":       func(w *wireLicence) { w.Features = []Feature{SIEMSinks, SIEMSinks} },
		"unknown feature":         func(w *wireLicence) { w.Features = []Feature{"siem.everything"} },
		"no feature":              func(w *wireLicence) { w.Features = []Feature{} },
		"null features":           func(w *wireLicence) { w.Features = nil },
		"bad uuid":                func(w *wireLicence) { w.LicenceID = "01938a6e-1f00-4c00-8a00-000000000001" },
		"upper-case uuid":         func(w *wireLicence) { w.LicenceID = strings.ToUpper(testLicenceID) },
		"expires at not before":   func(w *wireLicence) { w.ExpiresAt = w.NotBefore },
		"expires before":          func(w *wireLicence) { w.ExpiresAt = "2026-12-06T00:00:00Z" },
		"window over MaxValidity": func(w *wireLicence) { w.ExpiresAt = formatTime(testNotBefore.Add(MaxValidity + time.Second)) },
		"offset time":             func(w *wireLicence) { w.NotBefore = "2026-12-07T01:00:00+01:00" },
		"bad edition":             func(w *wireLicence) { w.Edition = "oss" },
		"licensee html":           func(w *wireLicence) { w.Licensee = "Acme <Corp>" },
		"licensee edge space":     func(w *wireLicence) { w.Licensee = "Acme " },
		"licensee empty":          func(w *wireLicence) { w.Licensee = "" },
		"negative max_tenants":    func(w *wireLicence) { w.MaxTenants = -1 },
		"max_tenants over cap":    func(w *wireLicence) { w.MaxTenants = 100001 },
	}
	for name, mutate := range grammar {
		w := base
		w.Features = slices.Clone(base.Features)
		mutate(&w)
		if _, err := Verify(forge(t, w, key, domainPrefix(Domain)), ring); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Verify = %v, want ErrMalformed", name, err)
		}
	}
	// The window at exactly MaxValidity is the longest accepted.
	w := base
	w.ExpiresAt = formatTime(testNotBefore.Add(MaxValidity))
	if _, err := Verify(forge(t, w, key, domainPrefix(Domain)), ring); err != nil {
		t.Fatalf("a MaxValidity window: %v", err)
	}
	if _, err := Verify(append(raw, bytes.Repeat([]byte(" "), MaxLicenceBytes)...), ring); !errors.Is(err, ErrSize) {
		t.Fatalf("oversized: %v", err)
	}
	if _, err := Verify(nil, ring); !errors.Is(err, ErrSize) {
		t.Fatalf("empty: %v", err)
	}
}

func TestVerifyRefusesWrongKeyOrSignature(t *testing.T) {
	key, other := newKey(t), newKey(t)
	ring := ringOf(t, key)
	raw := mustSign(t, sampleLicence(), key)
	if _, err := Verify(raw, ringOf(t, other)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key_id: %v", err)
	}
	if _, err := Verify(raw, Keyring{}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("empty keyring: %v", err)
	}
	tampered := bytes.Replace(raw, []byte(`"Acme Corp"`), []byte(`"Acme Corq"`), 1)
	if _, err := Verify(tampered, ring); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered body: %v", err)
	}
	moreTenants := bytes.Replace(raw, []byte(`"max_tenants":5`), []byte(`"max_tenants":0`), 1)
	if _, err := Verify(moreTenants, ring); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered max_tenants: %v", err)
	}
	w := wireOf(sampleLicence())
	for name, prefix := range map[string][]byte{
		"no domain":                nil,
		"domain without NUL":       []byte(Domain),
		"governance snapshot":      domainPrefix("ent-harness/governance-snapshot/v1"),
		"another version's domain": domainPrefix("ent-harness/licence/v2"),
		"NUL without domain":       {0},
	} {
		if _, err := Verify(forge(t, w, key, prefix), ring); !errors.Is(err, ErrSignature) {
			t.Errorf("signature over %s: %v", name, err)
		}
	}
	// The right domain verifies, so the refusals above are the domain's.
	if _, err := Verify(forge(t, w, key, domainPrefix(Domain)), ring); err != nil {
		t.Fatalf("forged with the domain: %v", err)
	}
	// Another key under the claimed key_id.
	if _, err := Verify(raw, Keyring{keyID(t, key): &other.PublicKey}); !errors.Is(err, ErrSignature) {
		t.Fatalf("another key under the key_id: %v", err)
	}
	// A non-canonical base64 signature: an escaped newline decodes to the same signature bytes.
	var doc wireLicence
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string]string{
		"embedded newline": doc.Signature[:8] + "\n" + doc.Signature[8:],
		"no padding":       strings.TrimRight(doc.Signature, "="),
		"url alphabet":     strings.NewReplacer("+", "-", "/", "_").Replace(doc.Signature),
		"not base64":       "!" + doc.Signature[1:],
		"empty":            "",
	} {
		if sig == doc.Signature {
			continue // the signature had no character of that alphabet
		}
		d := doc
		d.Signature = sig
		bad, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(bad, ring); !errors.Is(err, ErrSignature) {
			t.Errorf("%s signature: %v", name, err)
		}
	}
}

func TestSignRefusesUnsortedFeatures(t *testing.T) {
	key := newKey(t)
	for name, mutate := range map[string]func(*Licence){
		"unsorted":          func(l *Licence) { l.Features = []Feature{SIEMSinks, HybridDataPlanes} },
		"duplicate":         func(l *Licence) { l.Features = []Feature{SIEMSinks, SIEMSinks} },
		"unknown":           func(l *Licence) { l.Features = []Feature{"siem.everything"} },
		"empty":             func(l *Licence) { l.Features = nil },
		"edition":           func(l *Licence) { l.Edition = "oss" },
		"licence id":        func(l *Licence) { l.LicenceID = "not-a-uuid" },
		"fractional second": func(l *Licence) { l.NotBefore = l.NotBefore.Add(time.Millisecond) },
		"window":            func(l *Licence) { l.ExpiresAt = l.NotBefore },
		"long window":       func(l *Licence) { l.ExpiresAt = l.NotBefore.Add(MaxValidity + time.Second) },
		"max tenants":       func(l *Licence) { l.MaxTenants = 100001 },
	} {
		l := sampleLicence()
		mutate(&l)
		if raw, err := Sign(l, key); err == nil {
			t.Errorf("%s: Sign wrote %s", name, raw)
		}
	}
	// The licensee's character set: 1..128 printable ASCII, without " \ < > &, no edge space.
	for _, licensee := range []string{"", " Acme", "Acme ", `Acme "Corp"`, `Acme\Corp`, "Acme <Corp>", "Acme & Co", "Acme\tCorp",
		"Acme\nCorp", "Acme\x7f", "Acmé", strings.Repeat("a", 129)} {
		l := sampleLicence()
		l.Licensee = licensee
		if _, err := Sign(l, key); err == nil {
			t.Errorf("licensee %q signed", licensee)
		}
	}
	for _, licensee := range []string{"A", "Local development", "Acme Corp. (EMEA) #42 'x' ~!", strings.Repeat("a", 128)} {
		l := sampleLicence()
		l.Licensee = licensee
		raw := mustSign(t, l, key)
		if got, err := Verify(raw, ringOf(t, key)); err != nil || got.Licensee != licensee {
			t.Errorf("licensee %q: %v", licensee, err)
		}
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(sampleLicence(), p384); err == nil {
		t.Error("a P-384 key signed")
	}
	if _, err := Sign(sampleLicence(), nil); err == nil {
		t.Error("a nil key signed")
	}
	if _, err := KeyID(&p384.PublicKey); err == nil {
		t.Error("KeyID of a P-384 key")
	}
}

func TestParsePublicKeyPEM(t *testing.T) {
	key := newKey(t)
	good := publicPEM(t, key)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der384, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"empty":        nil,
		"not pem":      []byte("PUBLIC KEY"),
		"two blocks":   append(append([]byte{}, good...), good...),
		"wrong type":   bytes.Replace(good, []byte("PUBLIC KEY"), []byte("EC PUBLIC KEY"), 2),
		"p-384":        pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der384}),
		"trailing":     append(append([]byte{}, good...), "junk"...),
		"garbage body": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("nope")}),
	} {
		if _, err := ParsePublicKeyPEM(raw); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestProductionKeyringParses(t *testing.T) {
	ring, err := ProductionKeyring()
	if err != nil {
		t.Fatalf("the embedded keyring: %v", err)
	}
	if len(ring) != len(productionPublicKeys) {
		t.Fatalf("keyring has %d keys, the embedded list %d", len(ring), len(productionPublicKeys))
	}
	prev := productionPublicKeys
	t.Cleanup(func() { productionPublicKeys = prev })

	key := newKey(t)
	productionPublicKeys = []string{string(publicPEM(t, key))}
	ring, err = ProductionKeyring()
	if err != nil || ring[keyID(t, key)] == nil || len(ring) != 1 {
		t.Fatalf("an injected key: %v %v", ring, err)
	}
	dir := t.TempDir()
	file := writeTemp(t, dir, "licence.json", mustSign(t, sampleLicence(), key))
	now := func() time.Time { return testNotBefore.Add(time.Hour) }
	st := Load(LoadOptions{LicenceFile: file, Now: now})
	if st.Status() != StatusActive || st.Trust() != TrustProduction || !st.Enabled(SIEMSinks) {
		t.Fatalf("a production-signed licence: %s %s %s", st.Status(), st.Reason(), st.Trust())
	}

	productionPublicKeys = []string{string(publicPEM(t, key)), "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----\n"}
	if _, err := ProductionKeyring(); err == nil {
		t.Fatal("a malformed embedded key parsed")
	}
	st = Load(LoadOptions{LicenceFile: file, Now: now})
	if st.Status() != StatusInvalid || st.Reason() != "keyring" || st.Enabled(SIEMSinks) {
		t.Fatalf("a malformed keyring: %s %s", st.Status(), st.Reason())
	}
	// Without a licence file the keyring is not read: the installation is plain OSS.
	if st := Load(LoadOptions{Now: now}); st.Status() != StatusOSS || st.Reason() != "" {
		t.Fatalf("no file under a malformed keyring: %s %s", st.Status(), st.Reason())
	}
}
