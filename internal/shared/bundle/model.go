// Package bundle is the signed policy/entitlement bundle contract shared by
// the control-plane publisher (internal/modules/governance/bundle) and the data-plane Tool
// Gateway BundleGuard (internal/exec/toolgw/bundle_register.go). It is standard library
// only and imports nothing from internal/exec or internal/modules.
//
// A bundle is three objects under the P0 tenant prefix:
//
//	bundles/{tenant_id}/{bundle_id}/{version}.tar.zst      the policy archive (opaque here)
//	bundles/{tenant_id}/{bundle_id}/{version}.json         the PolicyBundleV1 manifest
//	bundles/{tenant_id}/{bundle_id}/{version}.json.sig     detached Cosign 3.1.3 signature
//
// The signature covers the exact manifest bytes, and the manifest binds the archive by its
// sha256 digest, the tenant, the version and the validity window, so the signature covers
// all of them. The manifest must be in canonical form (Canonical): compact JSON, the fixed
// field order below, whole-second UTC timestamps. Any other encoding of the same values --
// whitespace, a duplicate key, a key that differs only in case, an unknown field -- is
// rejected as malformed even when it is validly signed, so no two parsers can read one
// signed manifest differently.
package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TimeLayout is the only accepted manifest timestamp form: whole-second UTC.
const TimeLayout = "2006-01-02T15:04:05Z"

// Manifest limits.
const (
	MaxManifestBytes = 64 << 10
	MaxVersion       = 1_000_000_000
	MaxEntitlements  = 64
	MaxPolicyPaths   = 256
)

// ErrMalformed is a manifest that does not parse, is not canonical or fails validation.
var ErrMalformed = errors.New("bundle: malformed manifest")

var (
	uuidV7      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	digestRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	entitlement = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9_-]*){1,4}$`)
	policyPath  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,7}$`)
)

// PolicyBundleV1 is the spec's PolicyBundleV1{bundle_id,version,digest,not_before,
// expires_at,entitlements[],policy_paths[]} plus tenant_id, which binds a signed bundle to
// exactly one tenant (a bundle signed for tenant A is never valid for tenant B).
type PolicyBundleV1 struct {
	TenantID     string
	BundleID     string
	Version      int
	Digest       string
	NotBefore    time.Time
	ExpiresAt    time.Time
	Entitlements []string
	PolicyPaths  []string
}

// wire is the canonical manifest encoding; field order is the canonical key order.
type wire struct {
	TenantID     *string   `json:"tenant_id"`
	BundleID     *string   `json:"bundle_id"`
	Version      *int      `json:"version"`
	Digest       *string   `json:"digest"`
	NotBefore    *string   `json:"not_before"`
	ExpiresAt    *string   `json:"expires_at"`
	Entitlements *[]string `json:"entitlements"`
	PolicyPaths  *[]string `json:"policy_paths"`
}

// ObjectKey is the archive key relative to the tenant prefix.
func (b PolicyBundleV1) ObjectKey() string {
	return "bundles/" + b.TenantID + "/" + b.BundleID + "/" + strconv.Itoa(b.Version) + ".tar.zst"
}

// ManifestKey is the manifest key relative to the tenant prefix.
func (b PolicyBundleV1) ManifestKey() string {
	return "bundles/" + b.TenantID + "/" + b.BundleID + "/" + strconv.Itoa(b.Version) + ".json"
}

// SignatureKey is the detached signature key relative to the tenant prefix.
func (b PolicyBundleV1) SignatureKey() string { return b.ManifestKey() + ".sig" }

// Validate checks every field. It never normalizes: callers must pass canonical values.
func (b PolicyBundleV1) Validate() error {
	switch {
	case !uuidV7.MatchString(b.TenantID), !uuidV7.MatchString(b.BundleID):
		return fmt.Errorf("%w: tenant_id and bundle_id must be canonical UUIDv7", ErrMalformed)
	case b.Version < 1 || b.Version > MaxVersion:
		return fmt.Errorf("%w: version out of range", ErrMalformed)
	case !digestRE.MatchString(b.Digest):
		return fmt.Errorf("%w: digest must be sha256:<64 hex>", ErrMalformed)
	case !wholeSecondUTC(b.NotBefore), !wholeSecondUTC(b.ExpiresAt):
		return fmt.Errorf("%w: timestamps must be whole-second UTC", ErrMalformed)
	case !b.ExpiresAt.After(b.NotBefore):
		return fmt.Errorf("%w: expires_at must be after not_before", ErrMalformed)
	case !uniqueMatching(b.Entitlements, MaxEntitlements, entitlement.MatchString):
		return fmt.Errorf("%w: entitlements must be 1..%d unique pack ids", ErrMalformed, MaxEntitlements)
	case !uniqueMatching(b.PolicyPaths, MaxPolicyPaths, validPolicyPath):
		return fmt.Errorf("%w: policy_paths must be 1..%d unique relative paths", ErrMalformed, MaxPolicyPaths)
	}
	return nil
}

func wholeSecondUTC(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0
}

func validPolicyPath(p string) bool {
	if !policyPath.MatchString(p) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func uniqueMatching(values []string, max int, valid func(string) bool) bool {
	if len(values) < 1 || len(values) > max {
		return false
	}
	for i, v := range values {
		if !valid(v) || slices.Contains(values[:i], v) {
			return false
		}
	}
	return true
}

// Canonical returns the exact manifest bytes a signer signs for b.
func (b PolicyBundleV1) Canonical() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	notBefore, expiresAt := b.NotBefore.Format(TimeLayout), b.ExpiresAt.Format(TimeLayout)
	version := b.Version
	entitlements, paths := slices.Clone(b.Entitlements), slices.Clone(b.PolicyPaths)
	return json.Marshal(wire{TenantID: &b.TenantID, BundleID: &b.BundleID, Version: &version, Digest: &b.Digest,
		NotBefore: &notBefore, ExpiresAt: &expiresAt, Entitlements: &entitlements, PolicyPaths: &paths})
}

// ParseManifest decodes and validates a canonical manifest. Absent or null fields, unknown
// fields, trailing data and any non-canonical encoding are ErrMalformed.
func ParseManifest(raw []byte) (PolicyBundleV1, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return PolicyBundleV1{}, fmt.Errorf("%w: size", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w wire
	if err := dec.Decode(&w); err != nil {
		return PolicyBundleV1{}, fmt.Errorf("%w: decode", ErrMalformed)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return PolicyBundleV1{}, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	if w.TenantID == nil || w.BundleID == nil || w.Version == nil || w.Digest == nil || w.NotBefore == nil ||
		w.ExpiresAt == nil || w.Entitlements == nil || w.PolicyPaths == nil {
		return PolicyBundleV1{}, fmt.Errorf("%w: missing field", ErrMalformed)
	}
	notBefore, err1 := time.Parse(TimeLayout, *w.NotBefore)
	expiresAt, err2 := time.Parse(TimeLayout, *w.ExpiresAt)
	if err1 != nil || err2 != nil {
		return PolicyBundleV1{}, fmt.Errorf("%w: timestamp", ErrMalformed)
	}
	b := PolicyBundleV1{TenantID: *w.TenantID, BundleID: *w.BundleID, Version: *w.Version, Digest: *w.Digest,
		NotBefore: notBefore.UTC(), ExpiresAt: expiresAt.UTC(), Entitlements: *w.Entitlements, PolicyPaths: *w.PolicyPaths}
	canonical, err := b.Canonical()
	if err != nil {
		return PolicyBundleV1{}, err
	}
	// Duplicate keys, case-variant keys (Go's decoder matches case-insensitively and keeps
	// the last duplicate), whitespace and field reordering all fail here.
	if !bytes.Equal(canonical, raw) {
		return PolicyBundleV1{}, fmt.Errorf("%w: not canonical", ErrMalformed)
	}
	return b, nil
}

// Entitled reports whether the bundle grants the pack id.
func (b PolicyBundleV1) Entitled(pack string) bool { return slices.Contains(b.Entitlements, pack) }
