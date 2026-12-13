package marketplace

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Verifier checks a detached signature over a blob, with the semantics of
// `cosign verify-blob --key <trusted key> --signature <sig> <blob>`. Implementations
// return ErrUntrustedKey for a key id they do not hold and ErrBadSignature for anything
// else that does not verify; any other error is treated as ErrBadSignature.
type Verifier interface {
	VerifyBlob(keyID string, blob, signature []byte) error
}

// KeyRing verifies Cosign key-pair signatures in-process: `cosign generate-key-pair`
// keys are ECDSA P-256 and `cosign sign-blob --key` signs SHA-256(blob) as an ASN.1 DER
// ECDSA signature. Only that exact scheme is accepted. Keyless (Fulcio/Rekor) signatures
// are not accepted: without a transparency-log client they cannot be verified here, so
// they fail closed (no trusted key id).
type KeyRing struct {
	keys map[string]*ecdsa.PublicKey
}

// NewKeyRing parses trusted PEM "PUBLIC KEY" blocks by key id. Any key that is not a
// single ECDSA P-256 public key rejects the whole ring.
func NewKeyRing(pemByID map[string]string) (*KeyRing, error) {
	if len(pemByID) == 0 {
		return nil, errors.New("marketplace: no trusted signing keys")
	}
	ring := &KeyRing{keys: make(map[string]*ecdsa.PublicKey, len(pemByID))}
	for id, text := range pemByID {
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("marketplace: invalid signing key id %q", id)
		}
		block, rest := pem.Decode([]byte(text))
		if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
			return nil, fmt.Errorf("marketplace: key %s is not a single PEM public key", id)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("marketplace: key %s: %w", id, err)
		}
		key, ok := parsed.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("marketplace: key %s is not ECDSA P-256", id)
		}
		ring.keys[id] = key
	}
	return ring, nil
}

func (k *KeyRing) VerifyBlob(keyID string, blob, signature []byte) error {
	if k == nil {
		return ErrUntrustedKey
	}
	key, ok := k.keys[keyID]
	if !ok {
		return ErrUntrustedKey
	}
	sum := sha256.Sum256(blob)
	if len(signature) == 0 || !ecdsa.VerifyASN1(key, sum[:], signature) {
		return ErrBadSignature
	}
	return nil
}

type statement struct {
	Type           string   `json:"_type"`
	ArtifactDigest string   `json:"artifact_digest"`
	ConfigDigest   string   `json:"config_digest"`
	SBOMDigest     string   `json:"sbom_digest"`
	Components     []string `json:"components"`
}

// Statement is the exact blob a publisher signs for a listing: compact JSON binding the
// version pin, the SBOM digest and every component pin, in this field order:
//
//	{"_type":"https://ent-harness.example/marketplace/listing/v1","artifact_digest":"sha256:…",
//	 "config_digest":"sha256:…","sbom_digest":"sha256:…","components":["sha256:…"]}
//
// A listing without an SBOM has sbom_digest "" and can never be approved.
func Statement(l Listing) []byte {
	s := statement{Type: StatementType, ArtifactDigest: l.ArtifactDigest, ConfigDigest: l.ConfigDigest, Components: []string{}}
	if l.SBOMDigest != nil {
		s.SBOMDigest = *l.SBOMDigest
	}
	for _, c := range l.Components {
		s.Components = append(s.Components, c.ArtifactDigest)
	}
	raw, _ := json.Marshal(s) // digests are pattern-checked ASCII; no escaping can occur
	return raw
}

// validateApproveInput is the 400 layer: a signature and a key id travel together, the
// signature is canonical standard base64 and the key id is well-formed.
func validateApproveInput(in ApproveInput) ([]byte, error) {
	if (in.Signature == nil) != (in.SigningKeyID == nil) {
		return nil, ErrInvalid
	}
	if in.Signature == nil {
		return nil, nil
	}
	if !keyIDPattern.MatchString(*in.SigningKeyID) || len(*in.Signature) > 1024 {
		return nil, ErrInvalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(*in.Signature)
	if err != nil || len(raw) == 0 {
		return nil, ErrInvalid
	}
	return raw, nil
}

// approveListing is the approval decision. It fails closed: only a pending listing with
// an SBOM digest and a signature that verifies over Statement(l) under a trusted key
// becomes approved. It has no side effects.
func approveListing(l Listing, in ApproveInput, verifier Verifier, now time.Time) (Listing, error) {
	signature, err := validateApproveInput(in)
	if err != nil {
		return l, err
	}
	if l.State != StatePending {
		return l, ErrNotPending
	}
	if l.SBOMDigest == nil || !digestPattern.MatchString(*l.SBOMDigest) {
		return l, ErrSBOMRequired
	}
	if signature == nil {
		return l, ErrUnsigned
	}
	if verifier == nil {
		return l, ErrUntrustedKey
	}
	if err = verifier.VerifyBlob(*in.SigningKeyID, Statement(l), signature); err != nil {
		if errors.Is(err, ErrUntrustedKey) {
			return l, ErrUntrustedKey
		}
		return l, ErrBadSignature
	}
	approved := l
	sig, keyID := *in.Signature, *in.SigningKeyID
	approved.State, approved.Signature, approved.SigningKeyID, approved.ApprovedAt = StateApproved, &sig, &keyID, &now
	return approved, nil
}

// Approve verifies the listing's SBOM and signature and moves it pending -> approved
// with a compare-and-set; a lost race or a second approval is ErrNotPending.
func (s *Service) Approve(ctx context.Context, id string, in ApproveInput) (Listing, error) {
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.approve")
	defer span.End()
	scope, actor, err := s.authorize(ctx, actionApprove, true)
	if err != nil {
		return Listing{}, err
	}
	if _, err = validateApproveInput(in); err != nil {
		return Listing{}, err
	}
	if !validID(id) {
		return Listing{}, ErrNotFound
	}
	hash := requestHash("listing.approve", id, in)
	tx, err := s.store.begin(ctx, true, scope.TenantID+":"+actor.IdempotencyKey)
	if err != nil {
		return Listing{}, err
	}
	defer tx.rollback()
	if done, err := replayed(tx, actor.IdempotencyKey, eventApproved, hash); err != nil || done {
		if err != nil {
			return Listing{}, err
		}
		listing, err := tx.listing(id)
		if err != nil {
			return Listing{}, storeErr(err)
		}
		return s.present(listing), tx.commit()
	}
	listing, err := tx.listing(id)
	if err != nil {
		return Listing{}, storeErr(err)
	}
	now := s.clock()
	approved, err := approveListing(listing, in, s.verifier, now)
	if err != nil {
		return Listing{}, err
	}
	if s.beforeApproveCAS != nil {
		s.beforeApproveCAS()
	}
	won, err := tx.markApproved(id, *approved.Signature, *approved.SigningKeyID, now)
	if err != nil {
		return Listing{}, storeErr(err)
	}
	if !won {
		return Listing{}, ErrNotPending
	}
	if err = tx.emit(ctx, record{scope: scope, actor: actor, now: now, action: "agp.marketplace.listing.approve", resourceType: "marketplace_listing",
		resourceID: id, eventType: eventApproved, data: map[string]string{
			"state": StateApproved, "kind": approved.Kind, "artifact_digest": approved.ArtifactDigest, "sbom_digest": *approved.SBOMDigest,
			"signing_key_id": *approved.SigningKeyID, "request_sha256": hash,
		}}); err != nil {
		return Listing{}, err
	}
	return s.present(approved), tx.commit()
}
