// Package airgap is the air-gap SKU installer contract: the offline license
// file, the signed image bundle (deploy/images.lock digests, Syft 1.52.0 SBOMs, the version
// contract and the P5 signed policy packs) and the disconnected upgrade plan. It is standard
// library plus internal/shared/bundle only, does no network I/O and imports nothing from
// internal/exec or internal/modules.
//
// Every signature here has the semantics of `cosign verify-blob --key <pub> --signature
// <sig> <blob>` (Cosign 3.1.3, key-pair mode, no transparency log): the P5 bundle contract.
// Signed policy packs are verified by bundle.VerifyFresh itself; licenses and the bundle
// manifest are verified by verifyBlob, which uses bundle.ParsePublicKey and bundle's error
// values and is pinned to bundle.Verify by TestBlobVerifierAgreesWithPolicyBundleVerify.
//
// Air-gap is its own SKU: a hybrid license is not an air-gap license.
package airgap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/bundle"
)

// SKU is the only license SKU this installer accepts.
const SKU = "airgap"

// MaxLicenseBytes bounds a license file.
const MaxLicenseBytes = 4096

// maxSignatureBytes mirrors the P5 bound on a detached signature file.
const maxSignatureBytes = 1024

// License errors. Each one is a deny: the installer stops before importing anything.
var (
	ErrLicenseMalformed      = errors.New("airgap: malformed license")
	ErrLicenseExpired        = errors.New("airgap: license expired (now >= expires_at)")
	ErrLicenseNotYetValid    = errors.New("airgap: license not yet valid (now < not_before)")
	ErrLicenseUnsigned       = errors.New("airgap: license signature missing")
	ErrLicenseBadSignature   = errors.New("airgap: license signature does not verify")
	ErrLicenseBundleMismatch = errors.New("airgap: license does not cover this bundle")
)

var (
	issuerRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,126}[a-z0-9])?$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// LicenseFile is the spec's LicenseFile{issuer,not_before,expires_at,sku,digest}. Digest is
// sha256 of the exact bundle-manifest.json bytes the license covers, so a license is bound to
// one signed bundle and cannot be replayed against another.
type LicenseFile struct {
	Issuer    string
	NotBefore time.Time
	ExpiresAt time.Time
	SKU       string
	Digest    string
}

// licenseWire is the canonical encoding; field order is the canonical key order.
type licenseWire struct {
	Issuer    *string `json:"issuer"`
	NotBefore *string `json:"not_before"`
	ExpiresAt *string `json:"expires_at"`
	SKU       *string `json:"sku"`
	Digest    *string `json:"digest"`
}

// Validate checks every field without normalizing.
func (l LicenseFile) Validate() error {
	switch {
	case !issuerRE.MatchString(l.Issuer):
		return fmt.Errorf("%w: issuer", ErrLicenseMalformed)
	case l.SKU != SKU:
		return fmt.Errorf("%w: sku must be %q", ErrLicenseMalformed, SKU)
	case !digestRE.MatchString(l.Digest):
		return fmt.Errorf("%w: digest must be sha256:<64 lowercase hex>", ErrLicenseMalformed)
	case !wholeSecondUTC(l.NotBefore), !wholeSecondUTC(l.ExpiresAt):
		return fmt.Errorf("%w: timestamps must be whole-second UTC", ErrLicenseMalformed)
	case !l.ExpiresAt.After(l.NotBefore):
		return fmt.Errorf("%w: expires_at must be after not_before", ErrLicenseMalformed)
	}
	return nil
}

func wholeSecondUTC(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0
}

// Canonical returns the exact bytes the licensing key signs.
func (l LicenseFile) Canonical() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	nb, ex := l.NotBefore.Format(bundle.TimeLayout), l.ExpiresAt.Format(bundle.TimeLayout)
	return json.Marshal(licenseWire{Issuer: &l.Issuer, NotBefore: &nb, ExpiresAt: &ex, SKU: &l.SKU, Digest: &l.Digest})
}

// ParseLicense decodes a canonical license. Absent, null or unknown fields, trailing data,
// and any non-canonical encoding (whitespace, reordering, duplicate or case-variant keys,
// which Go's decoder would otherwise fold) are ErrLicenseMalformed. Expiry is not checked
// here: an expired license parses and is denied by Check.
func ParseLicense(raw []byte) (LicenseFile, error) {
	if len(raw) == 0 || len(raw) > MaxLicenseBytes {
		return LicenseFile{}, fmt.Errorf("%w: size", ErrLicenseMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w licenseWire
	if err := dec.Decode(&w); err != nil {
		return LicenseFile{}, fmt.Errorf("%w: decode", ErrLicenseMalformed)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return LicenseFile{}, fmt.Errorf("%w: trailing data", ErrLicenseMalformed)
	}
	if w.Issuer == nil || w.NotBefore == nil || w.ExpiresAt == nil || w.SKU == nil || w.Digest == nil {
		return LicenseFile{}, fmt.Errorf("%w: missing field", ErrLicenseMalformed)
	}
	nb, err1 := time.Parse(bundle.TimeLayout, *w.NotBefore)
	ex, err2 := time.Parse(bundle.TimeLayout, *w.ExpiresAt)
	if err1 != nil || err2 != nil {
		return LicenseFile{}, fmt.Errorf("%w: timestamp", ErrLicenseMalformed)
	}
	l := LicenseFile{Issuer: *w.Issuer, NotBefore: nb.UTC(), ExpiresAt: ex.UTC(), SKU: *w.SKU, Digest: *w.Digest}
	canonical, err := l.Canonical()
	if err != nil {
		return LicenseFile{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return LicenseFile{}, fmt.Errorf("%w: not canonical", ErrLicenseMalformed)
	}
	return l, nil
}

// Check denies outside [not_before, expires_at). There is no grace period.
func (l LicenseFile) Check(now time.Time) error {
	if now.Before(l.NotBefore) {
		return ErrLicenseNotYetValid
	}
	if !now.Before(l.ExpiresAt) {
		return ErrLicenseExpired
	}
	return nil
}

// Covers reports whether the license is bound to exactly these bundle-manifest bytes.
func (l LicenseFile) Covers(bundleManifest []byte) error {
	if sha256Digest(bundleManifest) != l.Digest {
		return ErrLicenseBundleMismatch
	}
	return nil
}

// VerifyLicense checks the detached signature first, then parses, then checks the window.
// On any error the returned license is the zero value.
func VerifyLicense(raw, signature, publicKeyPEM []byte, now time.Time) (LicenseFile, error) {
	if err := verifyBlob(raw, signature, publicKeyPEM); err != nil {
		switch {
		case errors.Is(err, bundle.ErrUnsigned):
			return LicenseFile{}, fmt.Errorf("%w: %w", ErrLicenseUnsigned, err)
		case errors.Is(err, bundle.ErrBadSignature):
			return LicenseFile{}, fmt.Errorf("%w: %w", ErrLicenseBadSignature, err)
		}
		return LicenseFile{}, err
	}
	l, err := ParseLicense(raw)
	if err != nil {
		return LicenseFile{}, err
	}
	if err := l.Check(now); err != nil {
		return LicenseFile{}, err
	}
	return l, nil
}

// verifyBlob is cosign verify-blob (key-pair mode) over arbitrary bytes: the key is parsed by
// bundle.ParsePublicKey (PKIX P-256 only), the signature file is strict standard base64 of an
// ASN.1 DER ECDSA signature over SHA-256(blob). Errors are bundle's: ErrMissingKey,
// ErrUnsupportedAlgorithm, ErrUnsigned, ErrBadSignature.
func verifyBlob(blob, signature, publicKeyPEM []byte) error {
	key, err := bundle.ParsePublicKey(publicKeyPEM)
	if err != nil {
		return err
	}
	encoded := bytes.TrimSpace(signature)
	if len(encoded) == 0 {
		return bundle.ErrUnsigned
	}
	if len(encoded) > maxSignatureBytes {
		return bundle.ErrBadSignature
	}
	der, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || len(der) == 0 {
		return bundle.ErrBadSignature
	}
	sum := sha256.Sum256(blob)
	if !ecdsa.VerifyASN1(key, sum[:], der) {
		return bundle.ErrBadSignature
	}
	return nil
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
