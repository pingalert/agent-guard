package kill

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
	"sort"
	"time"
)

// SnapshotSchema identifies KillSnapshotV1 documents.
const SnapshotSchema = "ent-harness.kill.snapshot.v1"

// KillSnapshotV1 is the signed per-tenant deny list (spec: digest, issued_at, ttl_seconds,
// entries[]). schema, tenant_id, version, key_id and signature are additive: version and
// issued_at drive gateway anti-rollback, tenant_id binds the snapshot to one tenant.
//
// digest is "sha256:<hex>" of the canonical body (every field before digest, compact JSON
// in this field order, UTC timestamps, entries sorted by id); signature is a base64
// ASN.1 ECDSA P-256 signature over SHA-256 of that body — the same in-process ECDSA
// convention as the marketplace listing verifier.
//
// An agent_version entry active at issued_at carries agent_id. Every other entry is
// encoded exactly as before, so a snapshot without such an entry verifies on older
// gateways; one with it is refused by them (strict decoding), and they fail closed.
type KillSnapshotV1 struct {
	Schema     string       `json:"schema"`
	TenantID   string       `json:"tenant_id"`
	Version    int64        `json:"version"`
	IssuedAt   time.Time    `json:"issued_at"`
	TTLSeconds int          `json:"ttl_seconds"`
	Entries    []KillRecord `json:"entries"`
	Digest     string       `json:"digest"`
	KeyID      string       `json:"key_id"`
	Signature  string       `json:"signature"`
}

type snapshotBody struct {
	Schema     string       `json:"schema"`
	TenantID   string       `json:"tenant_id"`
	Version    int64        `json:"version"`
	IssuedAt   time.Time    `json:"issued_at"`
	TTLSeconds int          `json:"ttl_seconds"`
	Entries    []KillRecord `json:"entries"`
}

// ErrBadSnapshot is any snapshot that is malformed, for another tenant, or does not verify.
var ErrBadSnapshot = errors.New("kill: snapshot rejected")

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func normalize(s KillSnapshotV1) KillSnapshotV1 {
	s.IssuedAt = s.IssuedAt.UTC()
	entries := make([]KillRecord, len(s.Entries))
	for i, e := range s.Entries {
		e.CreatedAt = e.CreatedAt.UTC()
		if e.ExpiresAt != nil {
			at := e.ExpiresAt.UTC()
			e.ExpiresAt = &at
		}
		if !e.ActiveAt(s.IssuedAt) {
			// only a kill active at issue carries its agent, so a gateway built before
			// which refuses the field, is affected only while such a kill is live
			// (docs/operator/kill-publisher.md, "Version kills and the upgrade order").
			e.AgentID = ""
		}
		entries[i] = e
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	s.Entries = entries
	return s
}

func (s KillSnapshotV1) body() ([]byte, error) {
	return json.Marshal(snapshotBody{Schema: s.Schema, TenantID: s.TenantID, Version: s.Version, IssuedAt: s.IssuedAt, TTLSeconds: s.TTLSeconds, Entries: s.Entries})
}

// validateContent checks everything but the signature.
func (s KillSnapshotV1) validateContent(tenantID string) error {
	if s.Schema != SnapshotSchema || !uuidV7.MatchString(tenantID) || s.TenantID != tenantID || s.Version < 1 ||
		s.IssuedAt.IsZero() || s.TTLSeconds < 1 || time.Duration(s.TTLSeconds)*time.Second > MaxTTL || s.Entries == nil {
		return ErrBadSnapshot
	}
	seen := make(map[string]bool, len(s.Entries))
	for _, e := range s.Entries {
		if e.Validate(tenantID) != nil || seen[e.ID] {
			return ErrBadSnapshot
		}
		seen[e.ID] = true
	}
	return nil
}

// Signer signs snapshots with an ECDSA P-256 key supplied by configuration (a
// SecretProvider-resolved PEM in production, a key generated at test time in tests).
type Signer struct {
	keyID string
	key   *ecdsa.PrivateKey
}

// NewSigner accepts only P-256 keys and a plain key id.
func NewSigner(keyID string, key *ecdsa.PrivateKey) (*Signer, error) {
	if !keyIDPattern.MatchString(keyID) || key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("kill: signer needs a key id and a P-256 private key")
	}
	return &Signer{keyID: keyID, key: key}, nil
}

// Sign validates, normalizes and signs a snapshot (schema defaults to SnapshotSchema).
func (s *Signer) Sign(snap KillSnapshotV1) (KillSnapshotV1, error) {
	if s == nil {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	if snap.Schema == "" {
		snap.Schema = SnapshotSchema
	}
	if snap.Entries == nil {
		snap.Entries = []KillRecord{}
	}
	snap = normalize(snap)
	if err := snap.validateContent(snap.TenantID); err != nil {
		return KillSnapshotV1{}, err
	}
	body, err := snap.body()
	if err != nil {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	sum := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	snap.Digest = "sha256:" + hex.EncodeToString(sum[:])
	snap.KeyID = s.keyID
	snap.Signature = base64.StdEncoding.EncodeToString(sig)
	return snap, nil
}

// Encode is the wire form stored in Valkey and the fallback file.
func Encode(snap KillSnapshotV1) ([]byte, error) { return json.Marshal(snap) }

// Verifier holds the trusted public keys by key id.
type Verifier struct {
	keys map[string]*ecdsa.PublicKey
}

// NewVerifier requires at least one P-256 public key.
func NewVerifier(keys map[string]*ecdsa.PublicKey) (*Verifier, error) {
	if len(keys) == 0 {
		return nil, errors.New("kill: verifier needs at least one public key")
	}
	v := &Verifier{keys: make(map[string]*ecdsa.PublicKey, len(keys))}
	for id, key := range keys {
		if !keyIDPattern.MatchString(id) || key == nil || key.Curve != elliptic.P256() {
			return nil, errors.New("kill: verifier keys must be P-256 with a plain key id")
		}
		v.keys[id] = key
	}
	return v, nil
}

// ParsePublicKeyPEM reads a PKIX "PUBLIC KEY" PEM holding a P-256 ECDSA key.
func ParsePublicKeyPEM(raw []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("kill: public key must be one PEM PUBLIC KEY block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("kill: unparseable public key")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("kill: public key must be ECDSA P-256")
	}
	return key, nil
}

// ParsePrivateKeyPEM reads a PKCS#8 "PRIVATE KEY" or SEC1 "EC PRIVATE KEY" P-256 PEM.
func ParsePrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("kill: private key must be one PEM block")
	}
	var key *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("kill: unparseable private key")
		}
		key, _ = parsed.(*ecdsa.PrivateKey)
	case "EC PRIVATE KEY":
		parsed, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("kill: unparseable private key")
		}
		key = parsed
	}
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("kill: private key must be ECDSA P-256")
	}
	return key, nil
}

// Verify strictly decodes raw (unknown fields and trailing data rejected), checks it
// belongs to tenantID, recomputes the digest and verifies the signature. Every failure
// is ErrBadSnapshot: a caller must treat it as "no usable snapshot" and deny.
func (v *Verifier) Verify(raw []byte, tenantID string) (KillSnapshotV1, error) {
	if v == nil || len(raw) == 0 || len(raw) > maxSnapshotBytes {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	var snap KillSnapshotV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	if err := snap.validateContent(tenantID); err != nil {
		return KillSnapshotV1{}, err
	}
	key, ok := v.keys[snap.KeyID]
	if !ok {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	body, err := snap.body()
	if err != nil {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	sum := sha256.Sum256(body)
	if snap.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(snap.Signature)
	if err != nil || len(sig) == 0 || !ecdsa.VerifyASN1(key, sum[:], sig) {
		return KillSnapshotV1{}, ErrBadSnapshot
	}
	return snap, nil
}

// maxSnapshotBytes bounds what a gateway will parse from Valkey or the fallback file.
const maxSnapshotBytes = 4 << 20
