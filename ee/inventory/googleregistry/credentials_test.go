package googleregistry

// the service-account key file, parsed strictly. Keys are generated at test time (one sync.Once per size)
// and key files assembled in memory: no PEM key, key id or token is ever a literal.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const testEmail = "inventory-reader@acme-demo.iam.gserviceaccount.com"

var (
	keyOnce  = map[int]*sync.Once{1024: {}, 2048: {}, 4096: {}, 4104: {}}
	keyBySz  = map[int]*rsa.PrivateKey{}
	keyMu    sync.Mutex
	poolOnce sync.Once
	keyPool  []*rsa.PrivateKey
)

// rsaKey returns the test key of the given size, generated once per binary.
func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	keyOnce[bits].Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			panic(err)
		}
		keyMu.Lock()
		keyBySz[bits] = k
		keyMu.Unlock()
	})
	keyMu.Lock()
	defer keyMu.Unlock()
	return keyBySz[bits]
}

// otherKeys are three further 2048-bit keys (key separation and rotation).
func otherKeys(t *testing.T) []*rsa.PrivateKey {
	t.Helper()
	poolOnce.Do(func() {
		for i := 0; i < 3; i++ {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			keyPool = append(keyPool, k)
		}
	})
	return keyPool
}

// keyID is a 40-hex key id derived at run time from seed.
func keyID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:20])
}

func pkcs8PEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// keyFields is a complete key file of key as Google issues it, as a map to mutate.
func keyFields(t *testing.T, key *rsa.PrivateKey, kid string) map[string]any {
	t.Helper()
	return map[string]any{
		"type": "service_account", "project_id": "acme-demo", "private_key_id": kid, "private_key": pkcs8PEM(t, key),
		"client_email": testEmail, "client_id": "104857600000000000001", "auth_uri": "https://accounts.google.com/o/oauth2/auth",
		"token_uri": "https://oauth2.googleapis.com/token", "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
		"client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/inventory-reader%40acme-demo.iam.gserviceaccount.com",
		"universe_domain":      "googleapis.com",
	}
}

func encode(t *testing.T, m map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// keyFile is a valid key file of key with key id kid.
func keyFile(t *testing.T, key *rsa.PrivateKey, kid string) []byte {
	t.Helper()
	return encode(t, keyFields(t, key, kid))
}

func with(t *testing.T, key *rsa.PrivateKey, edit func(m map[string]any)) []byte {
	t.Helper()
	m := keyFields(t, key, keyID("a"))
	edit(m)
	return encode(t, m)
}

func TestParseServiceAccount(t *testing.T) {
	k2048 := rsaKey(t, 2048)
	good := keyFile(t, k2048, keyID("a"))
	sa, err := ParseServiceAccount(good)
	if err != nil || sa.ClientEmail != testEmail || sa.PrivateKeyID != keyID("a") || sa.key == nil || sa.key.N.Cmp(k2048.N) != 0 {
		t.Fatalf("good 2048-bit key file: %+v %v", sa.ClientEmail, err)
	}
	if der, _ := x509.MarshalPKCS8PrivateKey(k2048); string(sa.der) != string(der) {
		t.Fatal("der is not the PKCS #8 DER of the parsed key")
	}
	if _, err := ParseServiceAccount(keyFile(t, rsaKey(t, 4096), keyID("a"))); err != nil {
		t.Fatalf("4096-bit key: %v", err)
	}
	// Absent universe_domain is accepted.
	if _, err := ParseServiceAccount(with(t, k2048, func(m map[string]any) { delete(m, "universe_domain") })); err != nil {
		t.Fatalf("no universe_domain: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(k2048)
	block := pkcs8PEM(t, k2048)
	padded := string(good)
	padded = "{" + strings.Repeat(" ", MaxKeyFileBytes+1-len(padded)) + padded[1:]
	cases := map[string][]byte{
		"1024-bit key": keyFile(t, rsaKey(t, 1024), keyID("a")),
		"4104-bit key": keyFile(t, rsaKey(t, 4104), keyID("a")),
		"EC key":       with(t, k2048, func(m map[string]any) { m["private_key"] = pkcs8PEM(t, ec) }),
		"PKCS #1 block": with(t, k2048, func(m map[string]any) {
			m["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k2048)}))
		}),
		"PKCS #8 under RSA PRIVATE KEY": with(t, k2048, func(m map[string]any) {
			m["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs8}))
		}),
		"two PEM blocks": with(t, k2048, func(m map[string]any) { m["private_key"] = block + block }),
		"leading text":   with(t, k2048, func(m map[string]any) { m["private_key"] = "key:\n" + block }),
		"trailing text":  with(t, k2048, func(m map[string]any) { m["private_key"] = block + "end\n" }),
		"PEM header": with(t, k2048, func(m map[string]any) {
			m["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: pkcs8}))
		}),
		"not PEM":               with(t, k2048, func(m map[string]any) { m["private_key"] = "abc" }),
		"email pattern":         with(t, k2048, func(m map[string]any) { m["client_email"] = "reader@acme-demo.iam.example.com" }),
		"email upper case":      with(t, k2048, func(m map[string]any) { m["client_email"] = "Reader@acme-demo.iam.gserviceaccount.com" }),
		"key id pattern":        with(t, k2048, func(m map[string]any) { m["private_key_id"] = strings.ToUpper(keyID("a")) }),
		"key id short":          with(t, k2048, func(m map[string]any) { m["private_key_id"] = keyID("a")[:39] }),
		"type other":            with(t, k2048, func(m map[string]any) { m["type"] = "authorized_user" }),
		"unknown key":           with(t, k2048, func(m map[string]any) { m["quota_project_id"] = "acme-demo" }),
		"Private_Key":           with(t, k2048, func(m map[string]any) { m["Private_Key"] = m["private_key"]; delete(m, "private_key") }),
		"non-string value":      with(t, k2048, func(m map[string]any) { m["client_id"] = 104857600000000000 }),
		"universe_domain other": with(t, k2048, func(m map[string]any) { m["universe_domain"] = "example.com" }),
		"no private_key":        with(t, k2048, func(m map[string]any) { delete(m, "private_key") }),
		"no client_email":       with(t, k2048, func(m map[string]any) { delete(m, "client_email") }),
		"no type":               with(t, k2048, func(m map[string]any) { delete(m, "type") }),
		"duplicate key":         []byte(strings.TrimSuffix(string(good), "}") + `,"type":"service_account"}`),
		"16 KiB + 1":            []byte(padded),
		"two values":            append(append([]byte{}, good...), good...),
		"array":                 []byte(`[]`),
		"null":                  []byte(`null`),
		"empty":                 nil,
		"not UTF-8":             []byte("{\"type\":\"service_account\xff\"}"),
	}
	if len(cases["16 KiB + 1"]) != MaxKeyFileBytes+1 {
		t.Fatalf("padded file is %d bytes", len(cases["16 KiB + 1"]))
	}
	for name, raw := range cases {
		if sa, err := ParseServiceAccount(raw); !errors.Is(err, shadow.ErrAuthenticationRequired) || sa.key != nil {
			t.Errorf("%s: %v, want ErrAuthenticationRequired", name, err)
		}
	}
}
