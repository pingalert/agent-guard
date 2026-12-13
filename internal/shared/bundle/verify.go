package bundle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"time"
)

// CosignVersion is the only signing CLI this phase may invoke (the spec's toolchain pin).
const CosignVersion = "3.1.3"

// Verification errors. Every one of them is a deny: nothing that fails here may reach a
// privileged tool's side effect.
var (
	ErrMissingKey           = errors.New("bundle: verification key missing")
	ErrUnsupportedAlgorithm = errors.New("bundle: unsupported key algorithm")
	ErrUnsigned             = errors.New("bundle: signature missing")
	ErrBadSignature         = errors.New("bundle: signature does not verify")
	ErrExpired              = errors.New("bundle: stale (now >= expires_at)")
	ErrNotYetValid          = errors.New("bundle: not yet valid (now < not_before)")
)

// maxSignatureBytes bounds the detached signature file (a P-256 DER signature is at most
// 72 bytes, 96 in base64).
const maxSignatureBytes = 1024

// ParsePublicKey accepts exactly one PEM "PUBLIC KEY" block holding a PKIX ECDSA P-256 key:
// the key `cosign generate-key-pair` writes to cosign.pub. Anything else fails closed:
// no key is ErrMissingKey, any other algorithm, curve, PEM type or extra block is
// ErrUnsupportedAlgorithm.
func ParsePublicKey(publicKeyPEM []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(publicKeyPEM)
	if block == nil {
		return nil, ErrMissingKey
	}
	if block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrUnsupportedAlgorithm
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, ErrUnsupportedAlgorithm
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrUnsupportedAlgorithm
	}
	return key, nil
}

// Verify checks a detached signature over the exact manifest bytes with the semantics of
// `cosign verify-blob --key <publicKeyPEM> --signature <signature> <manifest>` (Cosign
// 3.1.3, key-pair mode, no transparency log): the signature file is standard base64 of an
// ASN.1 DER ECDSA signature over SHA-256(manifest) by a P-256 key. It is implemented in
// process so the data plane never shells out on the privileged path; cosign itself is the
// only signer (scripts/security/sign_policy_bundle.sh) and TestVerifyAcceptsCosignBlob
// proves the two agree in both directions. Only after the signature verifies is the
// manifest parsed; a validly signed but non-canonical manifest is ErrMalformed. On any
// error the returned bundle is the zero value.
func Verify(manifest, signature, publicKeyPEM []byte) (PolicyBundleV1, error) {
	key, err := ParsePublicKey(publicKeyPEM)
	if err != nil {
		return PolicyBundleV1{}, err
	}
	encoded := bytes.TrimSpace(signature)
	if len(encoded) == 0 {
		return PolicyBundleV1{}, ErrUnsigned
	}
	if len(encoded) > maxSignatureBytes {
		return PolicyBundleV1{}, ErrBadSignature
	}
	der, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || len(der) == 0 {
		return PolicyBundleV1{}, ErrBadSignature
	}
	sum := sha256.Sum256(manifest)
	if !ecdsa.VerifyASN1(key, sum[:], der) {
		return PolicyBundleV1{}, ErrBadSignature
	}
	b, err := ParseManifest(manifest)
	if err != nil {
		return PolicyBundleV1{}, err
	}
	return b, nil
}

// Fresh reports whether now is inside the bundle's window: now < not_before is
// ErrNotYetValid and now >= expires_at is ErrExpired (stale). There is no grace period.
func Fresh(b PolicyBundleV1, now time.Time) error {
	if now.Before(b.NotBefore) {
		return ErrNotYetValid
	}
	if !now.Before(b.ExpiresAt) {
		return ErrExpired
	}
	return nil
}

// VerifyFresh is Verify followed by Fresh; the signature is always checked first.
func VerifyFresh(manifest, signature, publicKeyPEM []byte, now time.Time) (PolicyBundleV1, error) {
	b, err := Verify(manifest, signature, publicKeyPEM)
	if err != nil {
		return PolicyBundleV1{}, err
	}
	if err = Fresh(b, now); err != nil {
		return PolicyBundleV1{}, err
	}
	return b, nil
}
