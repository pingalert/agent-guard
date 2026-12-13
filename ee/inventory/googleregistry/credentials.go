package googleregistry

// the service-account key file the SecretProvider holds for a google_agent_registry connector (by
// auth_ref, read and parsed at each pull): Google's JSON key, at most 16 KiB, strict JSON with a closed, case-sensitive
// key set of string values, an RSA key of 2048 to 4096 bits in one PKCS #8 PEM block. Every failure is
// shadow.ErrAuthenticationRequired and carries nothing of the value. The key file's token_uri and universe_domain
// never choose a host.

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"regexp"
	"strings"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

// MaxKeyFileBytes bounds the key file.
const MaxKeyFileBytes = 16 << 10

const (
	minKeyBits = 2048
	maxKeyBits = 4096
	pemType    = "PRIVATE KEY"
)

var (
	clientEmail  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}@[a-z0-9][a-z0-9.-]{0,62}\.gserviceaccount\.com$`)
	privateKeyID = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ServiceAccount is a parsed key file. The key and its DER never leave the package.
type ServiceAccount struct {
	ClientEmail  string
	PrivateKeyID string
	key          *rsa.PrivateKey
	der          []byte // PKCS #8 DER of key, for the cache key
}

// ParseServiceAccount applies. Errors are shadow.ErrAuthenticationRequired only.
func ParseServiceAccount(raw []byte) (ServiceAccount, error) {
	sa, ok := parseServiceAccount(raw)
	if !ok {
		return ServiceAccount{}, shadow.ErrAuthenticationRequired
	}
	return sa, nil
}

// keyFileField reports whether name is a key of Google's service-account key file (matched case-sensitively).
func keyFileField(name string) bool {
	switch name {
	case "type", "project_id", "private_key_id", "private_key", "client_email", "client_id", "auth_uri", "token_uri",
		"auth_provider_x509_cert_url", "client_x509_cert_url", "universe_domain":
		return true
	}
	return false
}

func parseServiceAccount(raw []byte) (ServiceAccount, bool) {
	if len(raw) > MaxKeyFileBytes {
		return ServiceAccount{}, false
	}
	var fields map[string]json.RawMessage
	if shadow.DecodeStrict(raw, &fields) != nil || fields == nil {
		return ServiceAccount{}, false
	}
	values := make(map[string]string, len(fields))
	for name, value := range fields {
		if !keyFileField(name) {
			return ServiceAccount{}, false // an unknown key (O-2)
		}
		var s string
		if trimmed := bytes.TrimSpace(value); len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &s) != nil {
			return ServiceAccount{}, false // every value is a JSON string
		}
		values[name] = s
	}
	if values["type"] != "service_account" {
		return ServiceAccount{}, false
	}
	if !clientEmail.MatchString(values["client_email"]) {
		return ServiceAccount{}, false
	}
	if !privateKeyID.MatchString(values["private_key_id"]) {
		return ServiceAccount{}, false
	}
	if domain, ok := values["universe_domain"]; ok && domain != "googleapis.com" {
		return ServiceAccount{}, false
	}
	key, der, ok := parsePrivateKey(values["private_key"])
	if !ok {
		return ServiceAccount{}, false
	}
	return ServiceAccount{ClientEmail: values["client_email"], PrivateKeyID: values["private_key_id"], key: key, der: der}, true
}

// parsePrivateKey: exactly one PEM block of type PRIVATE KEY with no headers and only whitespace around it, holding a
// PKCS #8 RSA key of 2048 to 4096 bits that validates.
func parsePrivateKey(text string) (*rsa.PrivateKey, []byte, bool) {
	if !strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "-----BEGIN ") {
		return nil, nil, false // text before the block
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, nil, false
	}
	if block.Type != pemType {
		return nil, nil, false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, false
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, false
	}
	if key.N.BitLen() < minKeyBits {
		return nil, nil, false
	}
	if key.N.BitLen() > maxKeyBits {
		return nil, nil, false
	}
	if key.Validate() != nil {
		return nil, nil, false
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, false
	}
	return key, der, true
}
