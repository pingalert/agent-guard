// Package edition is the open-source licence check of the one agent-guard binary. Without a licence
// the installation is the open-source edition; a licence document signed by a trusted key, verified offline at start,
// turns on exactly the enterprise features it lists, within its window and grace period.
//
// The licence document (ent-harness.licence.v1) follows the governance snapshot's signing pattern
// (internal/shared/govsnapshot) under its own domain: ECDSA P-256 over SHA-256 of Domain, one NUL byte and the
// canonical body, as standard base64 of the ASN.1 DER signature, with key_id and signature outside the body. A
// document is accepted only when re-encoding it gives the same bytes, so no two parsers read one signed document
// differently. Standard library only: this package imports no module.
package edition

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
	"regexp"
	"slices"
	"time"
)

// Feature is a stable enterprise feature id.
type Feature string

const (
	InventoryCrossVendor     Feature = "inventory.cross_vendor"
	IdentityVendorConnectors Feature = "identity.vendor_connectors"
	OversightMakerChecker    Feature = "oversight.maker_checker"
	TenancyMultiTenant       Feature = "tenancy.multi_tenant"
	EvidenceSignedPacks      Feature = "evidence.signed_packs"
	SIEMSinks                Feature = "siem.sinks"
	AuditObjectLock          Feature = "audit.object_lock"
	HybridDataPlanes         Feature = "hybrid.data_planes"
	OpsFleetStatus           Feature = "ops.fleet_status"
	QuotaEditions            Feature = "quota.editions"
)

// Features is every feature id, in the display order of GET /v1/edition.
var Features = []Feature{InventoryCrossVendor, IdentityVendorConnectors, OversightMakerChecker, TenancyMultiTenant,
	EvidenceSignedPacks, SIEMSinks, AuditObjectLock, HybridDataPlanes, OpsFleetStatus, QuotaEditions}

// Ascending returns a sorted copy of fs: the order a licence must carry its features in.
func Ascending(fs []Feature) []Feature {
	out := slices.Clone(fs)
	slices.Sort(out)
	return out
}

const (
	Schema          = "ent-harness.licence.v1"
	Domain          = "ent-harness/licence/v1"
	MaxLicenceBytes = 8 << 10
	MaxSkew         = 5 * time.Minute
	GracePeriod     = 14 * 24 * time.Hour
	MaxValidity     = 5 * 366 * 24 * time.Hour
	// MaxTenantsLimit is the largest max_tenants a licence may carry (0 is no limit).
	MaxTenantsLimit = 100000
)

// The licence editions. A licence verified by the development key must be EditionDevelopment.
const (
	EditionEnterprise  = "enterprise"
	EditionEvaluation  = "evaluation"
	EditionDevelopment = "development"
)

var (
	ErrSize       = errors.New("edition: licence size out of bounds")
	ErrMalformed  = errors.New("edition: licence malformed")
	ErrUnknownKey = errors.New("edition: licence signed by an unknown key")
	ErrSignature  = errors.New("edition: licence signature invalid")
	errKey        = errors.New("edition: not a P-256 public key")
)

// Licence is one verified (or to-be-signed) licence document.
type Licence struct {
	Schema, LicenceID, Licensee, Edition string
	Features                             []Feature
	NotBefore, ExpiresAt                 time.Time
	MaxTenants                           int
	KeyID, Signature                     string
}

// Keyring maps a key id to its P-256 public key.
type Keyring map[string]*ecdsa.PublicKey

const timeLayout = "2006-01-02T15:04:05Z"

var (
	uuidV7    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	keyIDForm = regexp.MustCompile(`^sha256-[0-9a-f]{32}$`)
	// licensee: printable ASCII without " \ < > & (so json.Marshal's escaping never applies), no edge space.
	licenseeForm = regexp.MustCompile(`^[!#-%'-;=?-\[\]-~]([ !#-%'-;=?-\[\]-~]{0,126}[!#-%'-;=?-\[\]-~])?$`)
)

// wireLicence is the document's canonical member order; wireBody is the signed part.
type wireLicence struct {
	Schema     string    `json:"schema"`
	LicenceID  string    `json:"licence_id"`
	Licensee   string    `json:"licensee"`
	Edition    string    `json:"edition"`
	Features   []Feature `json:"features"`
	NotBefore  string    `json:"not_before"`
	ExpiresAt  string    `json:"expires_at"`
	MaxTenants int       `json:"max_tenants"`
	KeyID      string    `json:"key_id"`
	Signature  string    `json:"signature"`
}

type wireBody struct {
	Schema     string    `json:"schema"`
	LicenceID  string    `json:"licence_id"`
	Licensee   string    `json:"licensee"`
	Edition    string    `json:"edition"`
	Features   []Feature `json:"features"`
	NotBefore  string    `json:"not_before"`
	ExpiresAt  string    `json:"expires_at"`
	MaxTenants int       `json:"max_tenants"`
}

func (w wireLicence) body() wireBody {
	return wireBody{Schema: w.Schema, LicenceID: w.LicenceID, Licensee: w.Licensee, Edition: w.Edition, Features: w.Features,
		NotBefore: w.NotBefore, ExpiresAt: w.ExpiresAt, MaxTenants: w.MaxTenants}
}

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// parseTime accepts only the whole-second UTC form timeLayout writes.
func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(timeLayout, s)
	if err != nil || t.Format(timeLayout) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func wireOf(l Licence) wireLicence {
	return wireLicence{Schema: Schema, LicenceID: l.LicenceID, Licensee: l.Licensee, Edition: l.Edition, Features: slices.Clone(l.Features),
		NotBefore: formatTime(l.NotBefore), ExpiresAt: formatTime(l.ExpiresAt), MaxTenants: l.MaxTenants, KeyID: l.KeyID, Signature: l.Signature}
}

func knownFeature(f Feature) bool { return slices.Contains(Features, f) }

// valid checks the grammar of every body member (spec I-2) and returns the parsed window.
func (w wireLicence) valid() (notBefore, expiresAt time.Time, ok bool) {
	if w.Schema != Schema || !uuidV7.MatchString(w.LicenceID) || !licenseeForm.MatchString(w.Licensee) ||
		(w.Edition != EditionEnterprise && w.Edition != EditionEvaluation && w.Edition != EditionDevelopment) ||
		w.MaxTenants < 0 || w.MaxTenants > MaxTenantsLimit || len(w.Features) == 0 || len(w.Features) > len(Features) {
		return time.Time{}, time.Time{}, false
	}
	for i, f := range w.Features {
		if !knownFeature(f) || (i > 0 && w.Features[i-1] >= f) {
			return time.Time{}, time.Time{}, false
		}
	}
	nb, ok1 := parseTime(w.NotBefore)
	ea, ok2 := parseTime(w.ExpiresAt)
	if !ok1 || !ok2 || !nb.Before(ea) || ea.Sub(nb) > MaxValidity {
		return time.Time{}, time.Time{}, false
	}
	return nb, ea, true
}

// signedHash is SHA-256 of the domain, one NUL byte and the canonical body: what the signature covers.
func signedHash(domain string, body []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(domain), 0), body...))
	return sum[:]
}

func p256(k *ecdsa.PublicKey) bool {
	if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
		return false
	}
	_, err := k.ECDH()
	return err == nil
}

// KeyID is "sha256-" and the first 32 hex characters of SHA-256 over the key's PKIX DER (the marketplace verifier's
// form).
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	if !p256(pub) {
		return "", errKey
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", errKey
	}
	sum := sha256.Sum256(der)
	return "sha256-" + hex.EncodeToString(sum[:16]), nil
}

// ParsePublicKeyPEM parses exactly one PKIX "PUBLIC KEY" block of a P-256 key; anything after it but white space is
// refused.
func ParsePublicKeyPEM(raw []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errKey
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errKey
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || !p256(pub) {
		return nil, errKey
	}
	return pub, nil
}

// Sign validates l (refusing unsorted, duplicate or unknown features and every other grammar fault), sets Schema,
// KeyID and Signature, and returns the canonical file bytes followed by one "\n".
func Sign(l Licence, key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil || key.D == nil {
		return nil, errKey
	}
	id, err := KeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if !l.NotBefore.Equal(l.NotBefore.Truncate(time.Second)) || !l.ExpiresAt.Equal(l.ExpiresAt.Truncate(time.Second)) {
		return nil, ErrMalformed
	}
	w := wireOf(l)
	if _, _, ok := w.valid(); !ok {
		return nil, ErrMalformed
	}
	body, err := json.Marshal(w.body())
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := ecdsa.SignASN1(rand.Reader, key, signedHash(Domain, body))
	if err != nil {
		return nil, err
	}
	w.KeyID, w.Signature = id, base64.StdEncoding.EncodeToString(sig)
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, ErrMalformed
	}
	return append(raw, '\n'), nil
}

// Verify checks raw against ring and returns the licence. It reads no clock: the window is State's. Errors: ErrSize,
// ErrMalformed (not canonical, or outside the grammar), ErrUnknownKey, ErrSignature.
func Verify(raw []byte, ring Keyring) (Licence, error) {
	if len(raw) == 0 || len(raw) > MaxLicenceBytes {
		return Licence{}, ErrSize
	}
	doc := bytes.TrimSuffix(raw, []byte("\n"))
	var w wireLicence
	if json.Unmarshal(doc, &w) != nil {
		return Licence{}, ErrMalformed
	}
	wire, err := json.Marshal(w)
	if err != nil || !bytes.Equal(wire, doc) {
		return Licence{}, ErrMalformed
	}
	notBefore, expiresAt, ok := w.valid()
	if !ok || !keyIDForm.MatchString(w.KeyID) {
		return Licence{}, ErrMalformed
	}
	key, ok := ring[w.KeyID]
	if !ok || key == nil {
		return Licence{}, ErrUnknownKey
	}
	canonical, err := json.Marshal(w.body())
	if err != nil {
		return Licence{}, ErrMalformed
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(w.Signature)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != w.Signature {
		return Licence{}, ErrSignature
	}
	if !ecdsa.VerifyASN1(key, signedHash(Domain, canonical), sig) {
		return Licence{}, ErrSignature
	}
	return Licence{Schema: w.Schema, LicenceID: w.LicenceID, Licensee: w.Licensee, Edition: w.Edition, Features: slices.Clone(w.Features),
		NotBefore: notBefore, ExpiresAt: expiresAt, MaxTenants: w.MaxTenants, KeyID: w.KeyID, Signature: w.Signature}, nil
}
