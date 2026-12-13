package runtoken

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"
)

// The run-token public keyring: the public keys a token's kid resolves against. It is a JSON file
// (CONTROL_API_RUN_TOKEN_KEYRING_FILE, TOOLGW_RUN_TOKEN_KEYRING_FILE, the same file):
//
//	{"keys":[{"key_id":"es256:<32 hex>","public_key":"<base64 of the PKIX DER>",
//	          "status":"active"|"retired","not_after":"<RFC 3339>"}]}
//
// key_id is KeyID(public_key). A rotation adds the new key as active, moves control-api to it, and marks
// the old one retired: tokens it signed keep verifying until they expire. not_after (optional) refuses a
// token issued after it under that key. The file holds public keys only, but it decides which tokens
// verify, so it needs the signing key's access control. The signing key must be an active, unexpired key
// of it (RequireActive): control-api never issues a token the gateways would refuse.

// Key statuses.
const (
	KeyActive  = "active"
	KeyRetired = "retired"
)

var (
	// ErrKeyring: the keyring is not a valid run-token public keyring. No message carries its bytes.
	ErrKeyring = errors.New(`runtoken: the run-token public keyring must be one JSON object {"keys":[{"key_id","public_key","status":"active"|"retired","not_after"?}]}: 1 to 16 keys, unique key ids, each key_id naming its ECDSA P-256 public key, at least one active`)
	// ErrKey: the signing key file is not one PEM "PRIVATE KEY" block (PKCS #8) holding an ECDSA P-256 key.
	ErrKey = errors.New(`runtoken: the run-token signing key must be one PEM "PRIVATE KEY" block (PKCS #8) holding an ECDSA P-256 key`)
	// ErrKeyNotActive: the signing key is not an active, unexpired key of the keyring.
	ErrKeyNotActive = errors.New("runtoken: the run-token signing key is not an active key of the run-token public keyring")
)

// Keyring is a parsed run-token public keyring.
type Keyring struct {
	keys map[string]ringKey
}

type ringKey struct {
	pub      *ecdsa.PublicKey
	active   bool
	notAfter time.Time // zero: none
}

// KeyID is "es256:" and the first 16 bytes (hex) of the SHA-256 of pub's PKIX DER encoding.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := publicDER(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "es256:" + hex.EncodeToString(sum[:16]), nil
}

// EncodePublicKey returns pub's keyring entry values: its key id and its public_key (standard base64 of
// the PKIX DER, what `openssl pkey -pubout -outform DER | base64` prints).
func EncodePublicKey(pub *ecdsa.PublicKey) (keyID, publicKey string, err error) {
	der, err := publicDER(pub)
	if err != nil {
		return "", "", err
	}
	keyID, err = KeyID(pub)
	return keyID, base64.StdEncoding.EncodeToString(der), err
}

func publicDER(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, ErrKey
	}
	return der, nil
}

// ParsePrivateKeyPEM reads exactly one PEM "PRIVATE KEY" block (PKCS #8), with no headers and nothing
// but white space around it, holding an ECDSA P-256 key. Errors never contain key material.
func ParsePrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrKey
	}
	if i := bytes.Index(raw, []byte("-----BEGIN")); i < 0 || len(bytes.TrimSpace(raw[:i])) != 0 {
		return nil, ErrKey
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrKey
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	return key, nil
}

// ParseKeyring parses the keyring strictly: one JSON object with the one member keys, an array of 1 to
// MaxKeys objects with exactly key_id, public_key and status and optionally not_after (no other member,
// none repeated, none null, nothing after the object), unique key ids, each key_id KeyID of its public
// key (standard base64 of a PKIX ECDSA P-256 key), each status active or retired, not_after RFC 3339,
// and at least one active key.
func ParseKeyring(raw []byte) (*Keyring, error) {
	top, ok := members(raw, []string{"keys"}, nil)
	if !ok {
		return nil, ErrKeyring
	}
	var entries []json.RawMessage
	if len(top["keys"]) == 0 || top["keys"][0] != '[' || json.Unmarshal(top["keys"], &entries) != nil {
		return nil, ErrKeyring
	}
	if len(entries) < 1 || len(entries) > MaxKeys {
		return nil, ErrKeyring
	}
	ring := &Keyring{keys: make(map[string]ringKey, len(entries))}
	active := 0
	for _, entry := range entries {
		m, ok := members(entry, []string{"key_id", "public_key", "status"}, []string{"not_after"})
		if !ok {
			return nil, ErrKeyring
		}
		id, ok1 := text(m["key_id"])
		encoded, ok2 := text(m["public_key"])
		status, ok3 := text(m["status"])
		if !ok1 || !ok2 || !ok3 || !keyIDPattern.MatchString(id) {
			return nil, ErrKeyring
		}
		if _, dup := ring.keys[id]; dup {
			return nil, ErrKeyring
		}
		der, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return nil, ErrKeyring
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, ErrKeyring
		}
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return nil, ErrKeyring
		}
		if want, err := KeyID(pub); err != nil || want != id { // KeyID refuses every curve but P-256
			return nil, ErrKeyring
		}
		k := ringKey{pub: pub}
		switch status {
		case KeyActive:
			k.active = true
			active++
		case KeyRetired:
		default:
			return nil, ErrKeyring
		}
		if rawAt, has := m["not_after"]; has {
			at, ok := text(rawAt)
			if !ok {
				return nil, ErrKeyring
			}
			parsedAt, err := time.Parse(time.RFC3339Nano, at)
			if err != nil {
				return nil, ErrKeyring
			}
			k.notAfter = parsedAt.UTC()
		}
		ring.keys[id] = k
	}
	if active == 0 {
		return nil, ErrKeyring
	}
	return ring, nil
}

// RequireActive returns nil when pub is an active key of the keyring whose not_after, if any, is after now.
func (k *Keyring) RequireActive(pub *ecdsa.PublicKey, now time.Time) error {
	id, err := KeyID(pub)
	if err != nil || k == nil {
		return ErrKeyNotActive
	}
	key, ok := k.keys[id]
	if !ok || !key.active || !key.pub.Equal(pub) || (!key.notAfter.IsZero() && !now.Before(key.notAfter)) {
		return ErrKeyNotActive
	}
	return nil
}

// key resolves kid for a token issued at iat: a key of the keyring, active or retired, whose not_after,
// if any, is not before iat.
func (k *Keyring) key(kid string, iat time.Time) (*ecdsa.PublicKey, bool) {
	if k == nil {
		return nil, false
	}
	key, ok := k.keys[kid]
	if !ok || (!key.notAfter.IsZero() && iat.After(key.notAfter)) {
		return nil, false
	}
	return key.pub, true
}
