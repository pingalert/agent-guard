package awsregistry

// Signature Version 4 pinned by AWS's published Glacier example (a GET-free PUT with an x-amz header and
// an empty body) and by the POST regression vector of the spec (a JSON body with content-type), the non-S3 URI
// encoding, the refusal of a query string, and the session token header.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

// AWS's documented example key pair (precedent: internal/shared/storage/object/object_test.go). Every other
// credential-shaped value in these tests is built at run time.
const (
	exampleAccess = "AKIAIOSFODNN7EXAMPLE"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func exampleCredentials() Credentials {
	return Credentials{AccessKeyID: exampleAccess, SecretAccessKey: exampleSecret}
}

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestSigV4GlacierVector: AWS's published "Example Signature Calculation" (Amazon S3 Glacier developer guide): the
// canonical request text, its hash, the signature and the Authorization header.
func TestSigV4GlacierVector(t *testing.T) {
	const (
		wantCanonical = "PUT\n/-/vaults/examplevault\n\nhost:glacier.us-east-1.amazonaws.com\nx-amz-date:20120525T002453Z\n" +
			"x-amz-glacier-version:2012-06-01\n\nhost;x-amz-date;x-amz-glacier-version\n" +
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		wantHash      = "5f1da1a2d0feb614dd03d71e87928b8e449ac87614479332aced3a701f916743"
		wantSignature = "3ce5b2f2fffac9262b4da9256f8d086b4aaf42eba5f111c21681a65a127b7c2a"
	)
	now := time.Date(2012, 5, 25, 0, 24, 53, 0, time.UTC)
	build := func() *http.Request {
		req, err := http.NewRequest(http.MethodPut, "https://glacier.us-east-1.amazonaws.com/-/vaults/examplevault", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = ""
		req.Header.Set("x-amz-glacier-version", "2012-06-01")
		return req
	}
	req := build()
	req.Header.Set("X-Amz-Date", "20120525T002453Z")
	canonical, signed, err := canonicalRequest(req, hexSHA256(""))
	if err != nil || canonical != wantCanonical || signed != "host;x-amz-date;x-amz-glacier-version" {
		t.Fatalf("canonical request = %q signed %q %v, want %q", canonical, signed, err, wantCanonical)
	}
	if got := hexSHA256(canonical); got != wantHash {
		t.Fatalf("canonical request hash = %s, want %s", got, wantHash)
	}
	req = build()
	if err := Sign(req, nil, exampleCredentials(), "us-east-1", "glacier", now); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20120525/us-east-1/glacier/aws4_request, " +
		"SignedHeaders=host;x-amz-date;x-amz-glacier-version, Signature=" + wantSignature
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
	if req.Header.Get("X-Amz-Date") != "20120525T002453Z" || req.Header.Get("X-Amz-Security-Token") != "" {
		t.Fatalf("headers %v", req.Header)
	}
}

// TestSigV4POSTVector: the spec's POST regression vector (P-6) for a JSON body and content-type.
func TestSigV4POSTVector(t *testing.T) {
	const (
		body          = `{"filters":[{"name":"recordType","values":["AGENT"]}],"maxResults":100}`
		wantPayload   = "fbef3d5fb244eb25ba40301df7fb8e8c61652248ac4b3c91da4588fe0b2eb7a2"
		wantHash      = "77e77ac2c301d1cee0f4d0eaa185ca910daafdc90745efad7c0244632acba666"
		wantSignature = "2df35b73874cb091cdc0318548eb29bd44c421b05abd95918b6fb6305ca0c502"
	)
	wantCanonical := "POST\n/registries/abcdefghijkl/records-list\n\ncontent-type:application/json\n" +
		"host:agent-registry-control.us-east-1.api.aws\nx-amz-date:20261207T120000Z\n\ncontent-type;host;x-amz-date\n" + wantPayload
	build := func() *http.Request {
		req, err := http.NewRequest(http.MethodPost, "https://agent-registry-control.us-east-1.api.aws/registries/abcdefghijkl/records-list",
			strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = ""
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	if got := hexSHA256(body); got != wantPayload {
		t.Fatalf("payload hash %s", got)
	}
	req := build()
	req.Header.Set("X-Amz-Date", "20261207T120000Z")
	canonical, signed, err := canonicalRequest(req, wantPayload)
	if err != nil || canonical != wantCanonical || signed != "content-type;host;x-amz-date" || hexSHA256(canonical) != wantHash {
		t.Fatalf("canonical request = %q (hash %s) signed %q %v", canonical, hexSHA256(canonical), signed, err)
	}
	req = build()
	if err := Sign(req, []byte(body), exampleCredentials(), "us-east-1", SigningName, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/agent-registry/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, Signature=" + wantSignature
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
	// Header values are trimmed and inner runs of spaces collapsed before signing.
	spaced := build()
	spaced.Header.Set("Content-Type", "  application/json  ")
	if err := Sign(spaced, []byte(body), exampleCredentials(), "us-east-1", SigningName, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)); err != nil ||
		spaced.Header.Get("Authorization") != want {
		t.Fatalf("a padded header value signs differently: %q %v", spaced.Header.Get("Authorization"), err)
	}
}

// TestURIEncode: the non-S3 UriEncode of one path segment.
func TestURIEncode(t *testing.T) {
	for in, want := range map[string]string{
		"abcXYZ019-._~": "abcXYZ019-._~",
		"a b":           "a%20b",
		"a/b":           "a%2Fb",
		"a:b":           "a%3Ab",
		"a+b=c":         "a%2Bb%3Dc",
		"%2F":           "%252F",
		"é":             "%C3%A9",
		"\xab\xff":      "%AB%FF",
		"":              "",
	} {
		if got := uriEncode(in); got != want {
			t.Fatalf("uriEncode(%q) = %q, want %q", in, got, want)
		}
	}
	// The canonical URI encodes each segment of the escaped path once more (the path is not decoded first).
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/a%20b/c:d", nil)
	req.Host = ""
	req.Header.Set("X-Amz-Date", "20261207T120000Z")
	canonical, _, err := canonicalRequest(req, hexSHA256(""))
	if err != nil || !strings.HasPrefix(canonical, "GET\n/a%2520b/c%3Ad\n\n") {
		t.Fatalf("canonical request = %q %v", canonical, err)
	}
}

// TestSignRefusesQuery: a request with a query string is not signed (ErrInvalid); no header is set.
func TestSignRefusesQuery(t *testing.T) {
	for _, raw := range []string{"https://agent-registry-control.us-east-1.api.aws/registries-list?maxResults=1",
		"https://agent-registry-control.us-east-1.api.aws/registries-list?"} {
		req, _ := http.NewRequest(http.MethodPost, raw, strings.NewReader(`{}`))
		req.Host = ""
		if err := Sign(req, []byte(`{}`), exampleCredentials(), "us-east-1", SigningName, time.Now()); !errors.Is(err, shadow.ErrInvalid) ||
			req.Header.Get("Authorization") != "" {
			t.Fatalf("%s: %v %q, want ErrInvalid and no Authorization", raw, err, req.Header.Get("Authorization"))
		}
	}
}

// sessionCredentials is a temporary (ASIA) key pair with a session token, built at run time.
func sessionCredentials() Credentials {
	return Credentials{AccessKeyID: "ASIA" + exampleAccess[4:], SecretAccessKey: exampleSecret,
		SessionToken: "IQoJ" + strings.Repeat("b3JpZ2luX2Vj", 12)}
}

// TestSignSessionToken: a session token is sent as X-Amz-Security-Token and signed.
func TestSignSessionToken(t *testing.T) {
	c := sessionCredentials()
	req, _ := http.NewRequest(http.MethodPost, "https://agent-registry-control.us-east-1.api.aws/registries-list", strings.NewReader(`{}`))
	req.Host = ""
	req.Header.Set("Content-Type", "application/json")
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := Sign(req, []byte(`{}`), c, "us-east-1", SigningName, now); err != nil {
		t.Fatal(err)
	}
	auth := req.Header.Get("Authorization")
	if req.Header.Get("X-Amz-Security-Token") != c.SessionToken ||
		!strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,") ||
		!strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/20261207/us-east-1/agent-registry/aws4_request, ") {
		t.Fatalf("Authorization %q token %q", auth, req.Header.Get("X-Amz-Security-Token"))
	}
	plain, _ := http.NewRequest(http.MethodPost, "https://agent-registry-control.us-east-1.api.aws/registries-list", strings.NewReader(`{}`))
	plain.Host = ""
	plain.Header.Set("Content-Type", "application/json")
	without := c
	without.SessionToken = ""
	if err := Sign(plain, []byte(`{}`), without, "us-east-1", SigningName, now); err != nil {
		t.Fatal(err)
	}
	if plain.Header.Get("Authorization")[len(plain.Header.Get("Authorization"))-64:] == auth[len(auth)-64:] {
		t.Fatal("the session token is not part of the signature")
	}
}

// TestParseCredentials:.
func TestParseCredentials(t *testing.T) {
	token := sessionCredentials().SessionToken
	asia := "ASIA" + exampleAccess[4:]
	ok := map[string]Credentials{
		`{"access_key_id":"` + exampleAccess + `","secret_access_key":"` + exampleSecret + `"}`: exampleCredentials(),
		`{"access_key_id":"` + asia + `","secret_access_key":"` + exampleSecret + `","session_token":"` + token + `"}`: {
			AccessKeyID: asia, SecretAccessKey: exampleSecret, SessionToken: token},
		"\n {\"access_key_id\":\"" + exampleAccess + "\",\"secret_access_key\":\"" + exampleSecret + "\"}\n": exampleCredentials(),
	}
	for raw, want := range ok {
		got, err := ParseCredentials([]byte(raw))
		if err != nil || got != want {
			t.Fatalf("%q: %+v %v", raw, got, err)
		}
	}
	key := func(id, secret string, extra string) string {
		return `{"access_key_id":"` + id + `","secret_access_key":"` + secret + `"` + extra + `}`
	}
	for name, raw := range map[string]string{
		"ASIA without a token":    key(asia, exampleSecret, ""),
		"lower-case key id":       key(strings.ToLower(exampleAccess), exampleSecret, ""),
		"short key id":            key(exampleAccess[:19], exampleSecret, ""),
		"another key prefix":      key("ABIA"+exampleAccess[4:], exampleSecret, ""),
		"short secret":            key(exampleAccess, exampleSecret[:39], ""),
		"long secret":             key(exampleAccess, exampleSecret+"A", ""),
		"secret with a space":     key(exampleAccess, exampleSecret[:39]+" ", ""),
		"unknown field":           key(exampleAccess, exampleSecret, `,"region":"us-east-1"`),
		"empty token":             key(asia, exampleSecret, `,"session_token":""`),
		"token with a space":      key(asia, exampleSecret, `,"session_token":"a b"`),
		"token too long":          key(asia, exampleSecret, `,"session_token":"`+strings.Repeat("a", 4097)+`"`),
		"token not text":          key(asia, exampleSecret, `,"session_token":7`),
		"duplicate key":           `{"access_key_id":"` + exampleAccess + `","access_key_id":"` + exampleAccess + `","secret_access_key":"` + exampleSecret + `"}`,
		"trailing value":          key(exampleAccess, exampleSecret, "") + `{}`,
		"missing secret":          `{"access_key_id":"` + exampleAccess + `"}`,
		"key id not text":         `{"access_key_id":7,"secret_access_key":"` + exampleSecret + `"}`,
		"not an object":           `["` + exampleAccess + `"]`,
		"not JSON":                exampleAccess + ":" + exampleSecret,
		"empty":                   ``,
		"over 8 KiB":              key(exampleAccess, exampleSecret, "") + strings.Repeat(" ", 8<<10),
		"null":                    `null`,
		"a token under a AKIA id": key(exampleAccess, exampleSecret, `,"session_token":"a b"`),
	} {
		got, err := ParseCredentials([]byte(raw))
		if !errors.Is(err, shadow.ErrAuthenticationRequired) || got != (Credentials{}) {
			t.Fatalf("%s: %+v %v, want ErrAuthenticationRequired", name, got, err)
		}
		if err != nil && (strings.Contains(err.Error(), exampleSecret) || strings.Contains(err.Error(), exampleAccess)) {
			t.Fatalf("%s: the error carries the credential: %v", name, err)
		}
	}
}
