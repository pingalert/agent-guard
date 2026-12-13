// Package policyversion is the signature contract of a published policy version (Policy
// Studio): the canonical bytes of the signed fields, the in-process ECDSA P-256
// signer the publisher uses, and the verifier the Tool Gateway uses. It has no dependency
// outside the standard library, so both sides can import it.
//
// A policy version is one row of policy_versions (governance migration 0019). Six of its
// columns are signed:
//
//	tenant_id, version, template_id, template_digest, overlay_digest, published_at
//
// The signed message is Signed.Canonical: seven lines of ASCII text, each ended by one "\n":
//
//	ent-harness/policy-version/v1
//	tenant_id=<the tenant's UUID, lower case>
//	version=<decimal, no sign, no leading zero>
//	template_id=<template id>
//	template_digest=sha256:<64 lower-case hex>
//	overlay_digest=sha256:<64 lower-case hex>
//	published_at=<UTC, exactly 2006-01-02T15:04:05.000000Z>
//
// The signature is standard base64 of an ASN.1 DER ECDSA signature over SHA-256(message) by a
// P-256 key (the scheme of internal/shared/bundle.Verify and of `cosign verify-blob --key`).
// The key id is the lower-case hex SHA-256 of the public key's PKIX DER encoding, so a key
// names itself and no key id has to be configured.
//
// overlay_digest is "sha256:" + hex(SHA-256(CanonicalJSON(overlay))). The row stores the
// overlay as jsonb, which keeps neither key order nor spacing, so a verifier never hashes the
// stored text: it canonicalises it again with CanonicalJSON (OverlayDigest does both) and
// compares the result with the signed overlay_digest.
package policyversion

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Domain is the first line of every signed message.
	Domain = "ent-harness/policy-version/v1"
	// ContentDomain is the first line of the content digest's message.
	ContentDomain = "ent-harness/policy-content/v1"
	// TimeLayout is the only form published_at is signed in (UTC, microseconds).
	TimeLayout = "2006-01-02T15:04:05.000000Z"
	// MaxVersion bounds a version number.
	MaxVersion = 1 << 30
	// MaxCanonicalBytes bounds the JSON CanonicalJSON accepts and produces.
	MaxCanonicalBytes = 64 << 10
	// maxDepth bounds the nesting CanonicalJSON accepts.
	maxDepth = 16
	// maxSignatureBytes bounds the base64 text of a signature (a P-256 DER signature is at
	// most 72 bytes, 96 in base64).
	maxSignatureBytes = 128
	// maxKeyFileBytes bounds a PEM file.
	maxKeyFileBytes = 64 << 10
	// maxPublicKeys bounds the keys of one verifier (the current key and rotations).
	maxPublicKeys = 8
)

var (
	// ErrInvalid: a signed field, an overlay or a key is malformed.
	ErrInvalid = errors.New("policyversion: invalid")
	// ErrUnknownKey: the version names a signing key the verifier does not trust.
	ErrUnknownKey = errors.New("policyversion: unknown signing key")
	// ErrBadSignature: the signature does not verify over the signed fields.
	ErrBadSignature = errors.New("policyversion: bad signature")

	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	templatePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	integerPattern  = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)
)

// ValidTemplateID reports whether id is a template id (also a sod change-request token).
func ValidTemplateID(id string) bool { return templatePattern.MatchString(id) }

// ValidDigest reports whether d is "sha256:" and 64 lower-case hex characters.
func ValidDigest(d string) bool { return digestPattern.MatchString(d) }

// ValidKeyID reports whether id has the form KeyID returns.
func ValidKeyID(id string) bool { return keyIDPattern.MatchString(id) }

// Signed are the signed fields of one policy version.
type Signed struct {
	TenantID       string
	Version        int
	TemplateID     string
	TemplateDigest string
	OverlayDigest  string
	PublishedAt    time.Time
}

// Canonical returns the signed message, or ErrInvalid when a field is not in its only
// accepted form (PublishedAt must already be truncated to microseconds).
func (s Signed) Canonical() ([]byte, error) {
	if !uuidPattern.MatchString(s.TenantID) || s.Version < 1 || s.Version > MaxVersion || !templatePattern.MatchString(s.TemplateID) ||
		!digestPattern.MatchString(s.TemplateDigest) || !digestPattern.MatchString(s.OverlayDigest) ||
		s.PublishedAt.IsZero() || !s.PublishedAt.Equal(s.PublishedAt.Truncate(time.Microsecond)) {
		return nil, ErrInvalid
	}
	var b strings.Builder
	b.WriteString(Domain + "\n")
	b.WriteString("tenant_id=" + s.TenantID + "\n")
	b.WriteString("version=" + strconv.Itoa(s.Version) + "\n")
	b.WriteString("template_id=" + s.TemplateID + "\n")
	b.WriteString("template_digest=" + s.TemplateDigest + "\n")
	b.WriteString("overlay_digest=" + s.OverlayDigest + "\n")
	b.WriteString("published_at=" + s.PublishedAt.UTC().Format(TimeLayout) + "\n")
	return []byte(b.String()), nil
}

// ContentDigest binds a template and an overlay: what a draft holds and what a change request
// approves. It is "sha256:" + hex(SHA-256(ContentDomain "\n" template_id "\n" template_digest
// "\n" overlay_digest "\n")). It is stored on the version row but is not a signed field: it
// is a function of three that are.
func ContentDigest(templateID, templateDigest, overlayDigest string) (string, error) {
	if !templatePattern.MatchString(templateID) || !digestPattern.MatchString(templateDigest) || !digestPattern.MatchString(overlayDigest) {
		return "", ErrInvalid
	}
	sum := sha256.Sum256([]byte(ContentDomain + "\n" + templateID + "\n" + templateDigest + "\n" + overlayDigest + "\n"))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// SourceDigest is "sha256:" + hex(SHA-256(source)): the digest of a template's policy module.
func SourceDigest(source []byte) string {
	sum := sha256.Sum256(source)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// OverlayDigest is "sha256:" + hex(SHA-256(CanonicalJSON(overlay))).
func OverlayDigest(overlay []byte) (string, error) {
	canonical, err := CanonicalJSON(overlay)
	if err != nil {
		return "", err
	}
	return SourceDigest(canonical), nil
}

// CanonicalJSON returns the one byte form of a JSON value that digests are taken over:
//
//   - objects: members sorted by key (byte order of the UTF-8 keys), no duplicates;
//   - no white space anywhere;
//   - strings: encoding/json's encoding without HTML escaping ("<", ">" and "&" stay literal);
//   - numbers: integers only, in decimal, at most 18 digits, no fraction, exponent, "+" or
//     leading zero ("-0" is refused);
//   - true, false and null as they are.
//
// It refuses (ErrInvalid) anything it cannot represent exactly: a duplicate key, a number
// that is not such an integer, a string holding U+0000 or invalid UTF-8 (jsonb stores
// neither), nesting deeper than 16, trailing data, or more than 64 KiB in or out.
func CanonicalJSON(raw []byte) ([]byte, error) {
	return CanonicalJSONWithin(raw, MaxCanonicalBytes, MaxCanonicalBytes)
}

// CanonicalJSONWithin is CanonicalJSON with its own bounds: at most maxIn bytes in and maxOut
// bytes out (: the decision log's stored policy input, decisionlog.CanonicalInput, is larger
// than an overlay, and its jsonb text form is read back with white space).
func CanonicalJSONWithin(raw []byte, maxIn, maxOut int) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxIn || !utf8.Valid(raw) {
		return nil, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	if err := canonicalValue(dec, &out, 0); err != nil {
		return nil, ErrInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	if out.Len() > maxOut {
		return nil, ErrInvalid
	}
	return out.Bytes(), nil
}

func canonicalValue(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return canonicalToken(dec, out, tok, depth)
}

func canonicalToken(dec *json.Decoder, out *bytes.Buffer, tok json.Token, depth int) error {
	switch v := tok.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return ErrInvalid
		}
		switch v {
		case '{':
			return canonicalObject(dec, out, depth)
		case '[':
			out.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := canonicalValue(dec, out, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			out.WriteByte(']')
			return nil
		}
		return ErrInvalid
	case string:
		return canonicalString(out, v)
	case json.Number:
		if !integerPattern.MatchString(string(v)) || string(v) == "-0" {
			return ErrInvalid
		}
		out.WriteString(string(v))
		return nil
	case bool:
		out.WriteString(strconv.FormatBool(v))
		return nil
	case nil:
		out.WriteString("null")
		return nil
	}
	return ErrInvalid
}

func canonicalObject(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	type member struct {
		key   string
		value []byte
	}
	var members []member
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
		var value bytes.Buffer
		if err = canonicalValue(dec, &value, depth+1); err != nil {
			return err
		}
		members = append(members, member{key: key, value: value.Bytes()})
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	slices.SortFunc(members, func(a, b member) int { return strings.Compare(a.key, b.key) })
	out.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			out.WriteByte(',')
		}
		if err := canonicalString(out, m.key); err != nil {
			return err
		}
		out.WriteByte(':')
		out.Write(m.value)
	}
	out.WriteByte('}')
	return nil
}

func canonicalString(out *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return ErrInvalid
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return ErrInvalid
	}
	out.Write(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")))
	return nil
}

// KeyID is the lower-case hex SHA-256 of the public key's PKIX (SubjectPublicKeyInfo) DER
// encoding. Only P-256 keys have one.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", ErrInvalid
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", ErrInvalid
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// Signer signs policy versions with one P-256 private key held in process.
type Signer struct {
	keyID string
	key   *ecdsa.PrivateKey
}

// NewSigner accepts only a P-256 private key.
func NewSigner(key *ecdsa.PrivateKey) (*Signer, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, ErrInvalid
	}
	id, err := KeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Signer{keyID: id, key: key}, nil
}

// KeyID names the signer's key (the version row's signing_key_id).
func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

// Public returns the verifying half of the signer's key.
func (s *Signer) Public() *ecdsa.PublicKey {
	if s == nil {
		return nil
	}
	return &s.key.PublicKey
}

// Sign returns the signature of v's canonical message. The result is verified with the
// signer's own public key before it is returned.
func (s *Signer) Sign(v Signed) (string, error) {
	if s == nil || s.key == nil {
		return "", ErrInvalid
	}
	message, err := v.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(message)
	der, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		return "", ErrInvalid
	}
	if !ecdsa.VerifyASN1(&s.key.PublicKey, sum[:], der) {
		return "", ErrBadSignature
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// Verifier holds the trusted public keys by key id.
type Verifier struct {
	keys map[string]*ecdsa.PublicKey
}

// NewVerifier trusts one to eight P-256 public keys (the current key and rotations).
func NewVerifier(keys ...*ecdsa.PublicKey) (*Verifier, error) {
	if len(keys) == 0 || len(keys) > maxPublicKeys {
		return nil, ErrInvalid
	}
	v := &Verifier{keys: make(map[string]*ecdsa.PublicKey, len(keys))}
	for _, key := range keys {
		id, err := KeyID(key)
		if err != nil {
			return nil, err
		}
		v.keys[id] = key
	}
	return v, nil
}

// KeyIDs lists the trusted key ids, sorted.
func (v *Verifier) KeyIDs() []string {
	if v == nil {
		return nil
	}
	ids := make([]string, 0, len(v.keys))
	for id := range v.keys {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// Verify checks signature over s's canonical message with the trusted key named keyID. The
// errors are ErrInvalid (a malformed field), ErrUnknownKey and ErrBadSignature; a caller that
// enforces policy treats every one of them as "no usable version" and fails closed.
func (v *Verifier) Verify(s Signed, keyID, signature string) error {
	if v == nil {
		return ErrUnknownKey
	}
	message, err := s.Canonical()
	if err != nil {
		return err
	}
	if !keyIDPattern.MatchString(keyID) {
		return ErrInvalid
	}
	key, ok := v.keys[keyID]
	if !ok {
		return ErrUnknownKey
	}
	if signature == "" || len(signature) > maxSignatureBytes {
		return ErrBadSignature
	}
	der, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(der) == 0 {
		return ErrBadSignature
	}
	sum := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(key, sum[:], der) {
		return ErrBadSignature
	}
	return nil
}

// ParsePrivateKeyPEM reads exactly one PEM block holding a P-256 private key, PKCS#8
// ("PRIVATE KEY") or SEC 1 ("EC PRIVATE KEY"). No error carries key bytes.
func ParsePrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	if len(raw) > maxKeyFileBytes {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	var key *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalid
		}
		key, _ = parsed.(*ecdsa.PrivateKey)
	case "EC PRIVATE KEY":
		parsed, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalid
		}
		key = parsed
	}
	if key == nil || key.Curve != elliptic.P256() {
		return nil, ErrInvalid
	}
	return key, nil
}

// ParsePublicKeysPEM reads one to eight PKIX "PUBLIC KEY" PEM blocks, each a P-256 key, and
// nothing else (a file may list the current key and the keys being rotated out).
func ParsePublicKeysPEM(raw []byte) ([]*ecdsa.PublicKey, error) {
	if len(raw) > maxKeyFileBytes {
		return nil, ErrInvalid
	}
	var keys []*ecdsa.PublicKey
	rest := raw
	for len(bytes.TrimSpace(rest)) != 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "PUBLIC KEY" || len(keys) == maxPublicKeys {
			return nil, ErrInvalid
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, ErrInvalid
		}
		key, ok := parsed.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			return nil, ErrInvalid
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, ErrInvalid
	}
	return keys, nil
}
