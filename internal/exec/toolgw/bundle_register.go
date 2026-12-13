package toolgw

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// signed policy/entitlement bundle guard, completed by (the
// hybrid data-plane bundle loader). SignedBundleGuard is the real agp.hybrid BundleGuard: it
// is installed only through RegisterBundleGuard (the registrar in
// hybridregister.go), so gateway.go, hybridhooks.go, hybridregister.go, hybridnoop.go and
// cmd/tool-gw/main.go are not edited. runHybrid hands it only privileged calls (base risk
// high or an irreversible effect, e.g. payments.refund.execute), only with agp.hybrid on,
// and only after the HITL gate has consumed any approval token.
//
// For every privileged call it loads the bound tenant's current signed bundle (manifest,
// detached signature and policy archive) from its BundleSource -- in production the
// HTTPBundleSource fetching over mTLS from the control plane (bundle_fetch.go) -- and
// checks, in this order, the first failure denying before any side effect:
//
//	1 signature against the trusted keys         403 bundle_unsigned / bundle_signature_invalid / bundle_malformed
//	2 tenant, agp.hybrid, configured bundle_id   403 bundle_tenant_mismatch / bundle_not_entitled / bundle_malformed
//	3 window                                     412 bundle_not_yet_valid / bundle_stale
//	4 maximum validity (expires_at - not_before) 412 bundle_validity_too_long
//	5 rollback floor per (tenant, bundle_id)      412 bundle_rollback; a corrupt floor file 503
//	6 archive digest                             403 bundle_digest_mismatch
//	7 bounded in-memory extraction               403 bundle_archive_invalid
//	8 policy_paths present, .rego compile        403 bundle_policy_missing / bundle_policy_invalid
//	9 data.entharness.bundle.allow == true        403 bundle_policy_denied (ANDed, deny-overrides)
//
// plus 412 bundle_missing (no bundle for this tenant) and 503 (unreadable source, no tenant
// bound, floor unreadable or unwritable; not audited). After step 8 succeeds the floor file
// is raised to the bundle version and the source caches the fully verified copy. The floor
// and the window are re-checked on every call, including when a cached copy is served.
//
// Process wiring (init, cmd/tool-gw/main.go untouched): with AGP_HYBRID_ENABLED=true,
//
//	TOOLGW_BUNDLE_DIR               absolute directory: the verified cache
//	                                ({tenant}.json, .json.sig, .tar.zst) and the floor files
//	                                ({tenant}.{bundle_id}.floor)
//	TOOLGW_BUNDLE_PUBLIC_KEY_FILES  comma-separated absolute paths, 1..4 PEM ECDSA P-256
//	                                public keys (cosign.pub; more than one only during a key
//	                                rotation overlap)
//	TOOLGW_BUNDLE_SOURCE_URL        https://<control> (hybrid.controlEndpoint; /v1/policy-bundles
//	                                is appended) on the control plane's data-plane listener
//	TOOLGW_BUNDLE_ID                the bundle this data plane loads (UUIDv7)
//	TOOLGW_BUNDLE_MAX_VALIDITY      Go duration, default 72h, 1h..720h
//	TOOLGW_BUNDLE_REFRESH           Go duration, default 60s, 10s..10m (per-tenant fetch rate)
//	HYBRID_TENANT_ID                the data plane's tenant (its certificate's tenant)
//	HYBRID_MTLS_CA_FILE / HYBRID_MTLS_CERT_FILE / HYBRID_MTLS_KEY_FILE
//	                                the data plane's mTLS client identity (hybrid.NewMTLSClient)
//
// install the guard. Missing or invalid configuration installs nothing, leaving the
// hybridnoop deny-closed default (every privileged call 503).

// BundlePack is the entitlement a data-plane bundle must grant for privileged calls.
const BundlePack = "agp.hybrid"

// Deny reasons (fixed strings; none contains a tenant, key or bundle identifier).
const (
	reasonBundleUnsigned       = "bundle_unsigned"
	reasonBundleSignature      = "bundle_signature_invalid"
	reasonBundleMalformed      = "bundle_malformed"
	reasonBundleTenantMismatch = "bundle_tenant_mismatch"
	reasonBundleNotEntitled    = "bundle_not_entitled"
	reasonBundleStale          = "bundle_stale"
	reasonBundleNotYetValid    = "bundle_not_yet_valid"
	reasonBundleMissing        = "bundle_missing"
	reasonBundleValidityLong   = "bundle_validity_too_long"
	reasonBundleRollback       = "bundle_rollback"
)

const (
	maxTrustedBundleKeys = 4
	maxBundleFileBytes   = bundle.MaxManifestBytes

	// DefaultBundleMaxValidity is the spec maximum validity window (bounded 1h..720h).
	DefaultBundleMaxValidity = 72 * time.Hour
	minBundleMaxValidity     = time.Hour
	maxBundleMaxValidity     = 720 * time.Hour
	maxFloorFileBytes        = 32
)

// ErrBundleMissing is returned by a BundleSource that holds no bundle for the tenant.
var ErrBundleMissing = errors.New("toolgw: no policy bundle for tenant")

var floorContent = regexp.MustCompile(`^[1-9][0-9]{0,9}\n?$`)

// SignedBundle is the manifest bytes, the detached signature and the policy archive exactly
// as stored.
type SignedBundle struct {
	Manifest  []byte
	Signature []byte
	Archive   []byte
}

// BundleSource returns the tenant's current signed bundle. A missing signature or archive
// is empty, never an error; a missing manifest is ErrBundleMissing.
type BundleSource interface {
	Load(ctx context.Context, tenantID string) (SignedBundle, error)
}

// verifiedBundleSink is implemented by sources that cache a copy once the guard has fully
// verified it (steps 1-8); only such copies may ever be served as a fallback.
type verifiedBundleSink interface {
	Verified(tenantID string, b SignedBundle)
}

// DirBundleSource reads {Dir}/{tenant_id}.json, {tenant_id}.json.sig and
// {tenant_id}.tar.zst. HTTPBundleSource uses it as its verified on-disk cache.
type DirBundleSource struct{ Dir string }

func (d DirBundleSource) Load(_ context.Context, tenantID string) (SignedBundle, error) {
	if !filepath.IsAbs(d.Dir) || !types.Valid(types.TenantID(tenantID)) {
		return SignedBundle{}, errors.New("toolgw: bundle source misconfigured")
	}
	manifest, err := readBounded(filepath.Join(d.Dir, tenantID+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return SignedBundle{}, ErrBundleMissing
	}
	if err != nil {
		return SignedBundle{}, err
	}
	out := SignedBundle{Manifest: manifest}
	if out.Signature, err = readOptional(filepath.Join(d.Dir, tenantID+".json.sig"), maxBundleFileBytes); err != nil {
		return SignedBundle{}, err
	}
	if out.Archive, err = readOptional(filepath.Join(d.Dir, tenantID+".tar.zst"), MaxArchiveBytes); err != nil {
		return SignedBundle{}, err
	}
	return out, nil
}

func readOptional(path string, limit int64) ([]byte, error) {
	raw, err := readLimited(path, limit)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

func readBounded(path string) ([]byte, error) { return readLimited(path, maxBundleFileBytes) }

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- callers pass an absolute operator-configured key path or {clean abs dir}/{UUIDv7 tenant}[.{UUIDv7 bundle}].<fixed suffix>
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("toolgw: bundle file too large")
	}
	return raw, nil
}

// writeAtomic replaces path with raw (temp file in the same directory, fsync, rename).
func writeAtomic(path string, raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".bundle-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(name, 0o600)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	return err
}

// BundleGuardConfig configures a SignedBundleGuard. Source, TrustedKeys, BundleID and
// FloorDir are required; MaxValidity 0 is DefaultBundleMaxValidity; Now nil is time.Now.
type BundleGuardConfig struct {
	Source      BundleSource
	TrustedKeys [][]byte
	BundleID    string
	FloorDir    string
	MaxValidity time.Duration
	Now         func() time.Time
}

// loadedBundle is the compiled policy of one verified (manifest, archive) pair.
type loadedBundle struct {
	manifestSum, archiveSum [sha256.Size]byte
	policy                  *bundlePolicy
}

// SignedBundleGuard is the agp.hybrid BundleGuard that enforces signed, digest-verified,
// non-rolled-back, bounded-validity bundles and their AND-ed bundle policy.
type SignedBundleGuard struct {
	source      BundleSource
	keys        [][]byte
	bundleID    string
	floorDir    string
	maxValidity time.Duration
	now         func() time.Time

	mu     sync.Mutex // serializes floor read-modify-write and the compiled-policy slot
	loaded *loadedBundle
}

// NewSignedBundleGuard validates the configuration up front: 1..4 PEM ECDSA P-256 public
// keys, every one parseable (an unusable key is a configuration error, never skipped), a
// canonical bundle id, a clean absolute floor directory and a bounded maximum validity.
func NewSignedBundleGuard(cfg BundleGuardConfig) (*SignedBundleGuard, error) {
	if cfg.Source == nil || len(cfg.TrustedKeys) == 0 || len(cfg.TrustedKeys) > maxTrustedBundleKeys {
		return nil, fmt.Errorf("toolgw: bundle guard needs a source and 1..%d trusted keys", maxTrustedBundleKeys)
	}
	if !types.Valid(types.PrincipalID(cfg.BundleID)) {
		return nil, errors.New("toolgw: bundle guard needs a canonical UUIDv7 bundle id")
	}
	if !filepath.IsAbs(cfg.FloorDir) || filepath.Clean(cfg.FloorDir) != cfg.FloorDir {
		return nil, errors.New("toolgw: bundle floor directory must be a clean absolute path")
	}
	maxValidity := cfg.MaxValidity
	if maxValidity == 0 {
		maxValidity = DefaultBundleMaxValidity
	}
	if maxValidity < minBundleMaxValidity || maxValidity > maxBundleMaxValidity {
		return nil, errors.New("toolgw: bundle maximum validity must be within 1h..720h")
	}
	keys := make([][]byte, 0, len(cfg.TrustedKeys))
	for _, key := range cfg.TrustedKeys {
		if _, err := bundle.ParsePublicKey(key); err != nil {
			return nil, fmt.Errorf("toolgw: trusted bundle key: %w", err)
		}
		keys = append(keys, append([]byte(nil), key...))
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &SignedBundleGuard{source: cfg.Source, keys: keys, bundleID: cfg.BundleID, floorDir: cfg.FloorDir,
		maxValidity: maxValidity, now: now}, nil
}

// Allow implements BundleGuard.
func (g *SignedBundleGuard) Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) error {
	err := g.allow(ctx, envelope)
	loaderMetrics.load(err)
	return err
}

func (g *SignedBundleGuard) allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) error {
	scope, ok := tenancy.FromContext(ctx)
	if g == nil || !ok || scope.TenantID != envelope.GetTenantId() {
		return ErrDependency
	}
	signed, err := g.source.Load(ctx, scope.TenantID)
	if errors.Is(err, ErrBundleMissing) {
		return &PreconditionError{Reason: reasonBundleMissing}
	}
	if err != nil {
		return ErrDependency
	}
	b, err := g.verify(signed) // 1
	if err != nil {
		return err
	}
	switch { // 2
	case b.TenantID != scope.TenantID:
		return deny(reasonBundleTenantMismatch)
	case !b.Entitled(BundlePack):
		return deny(reasonBundleNotEntitled)
	case b.BundleID != g.bundleID:
		return deny(reasonBundleMalformed)
	}
	switch err = bundle.Fresh(b, g.now().UTC()); { // 3
	case errors.Is(err, bundle.ErrExpired):
		return &PreconditionError{Reason: reasonBundleStale}
	case err != nil:
		return &PreconditionError{Reason: reasonBundleNotYetValid}
	}
	if b.ExpiresAt.Sub(b.NotBefore) > g.maxValidity { // 4
		return &PreconditionError{Reason: reasonBundleValidityLong}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	floor, err := g.readFloor(b.TenantID) // 5
	if err != nil {
		return ErrDependency
	}
	if b.Version < floor {
		return &PreconditionError{Reason: reasonBundleRollback}
	}
	if !archiveDigestMatches(signed.Archive, b.Digest) { // 6
		return deny(reasonDigestMismatch)
	}
	loaded, err := g.load(signed, b) // 7, 8
	if err != nil {
		return err
	}
	if b.Version > floor {
		if err = g.writeFloor(b.TenantID, b.Version); err != nil {
			return ErrDependency
		}
	}
	if sink, ok := g.source.(verifiedBundleSink); ok {
		sink.Verified(b.TenantID, signed)
	}
	if !loaded.policy.allow(ctx, envelope) { // 9
		return deny(reasonPolicyDenied)
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.Int("toolgw.bundle_version", b.Version))
	return nil
}

// load extracts and compiles the archive once per verified (manifest, archive) pair; the
// caller holds g.mu and has already checked the archive digest.
func (g *SignedBundleGuard) load(signed SignedBundle, b bundle.PolicyBundleV1) (*loadedBundle, error) {
	manifestSum, archiveSum := sha256.Sum256(signed.Manifest), sha256.Sum256(signed.Archive)
	if g.loaded != nil && g.loaded.manifestSum == manifestSum && g.loaded.archiveSum == archiveSum {
		return g.loaded, nil
	}
	files, err := extractArchive(signed.Archive)
	if err != nil {
		return nil, deny(reasonArchiveInvalid)
	}
	compiled, err := loadBundlePolicy(files, b.PolicyPaths)
	switch {
	case errors.Is(err, errPolicyMissing):
		return nil, deny(reasonPolicyMissing)
	case err != nil:
		return nil, deny(reasonPolicyInvalid)
	}
	g.loaded = &loadedBundle{manifestSum: manifestSum, archiveSum: archiveSum, policy: compiled}
	return g.loaded, nil
}

// floorPath is {floor dir}/{UUIDv7 tenant}.{UUIDv7 bundle}.floor.
func (g *SignedBundleGuard) floorPath(tenantID string) (string, error) {
	if !types.Valid(types.TenantID(tenantID)) {
		return "", errors.New("toolgw: floor needs a canonical tenant")
	}
	return filepath.Join(g.floorDir, tenantID+"."+g.bundleID+".floor"), nil
}

// readFloor returns 0 when no floor exists yet; a present but unreadable, oversized or
// non-canonical floor file is an error (503), never "no floor".
func (g *SignedBundleGuard) readFloor(tenantID string) (int, error) {
	path, err := g.floorPath(tenantID)
	if err != nil {
		return 0, err
	}
	raw, err := readLimited(path, maxFloorFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil || !floorContent.Match(raw) {
		return 0, errors.New("toolgw: bundle floor corrupt")
	}
	floor, err := strconv.Atoi(strings.TrimSuffix(string(raw), "\n"))
	if err != nil || floor < 1 || floor > bundle.MaxVersion {
		return 0, errors.New("toolgw: bundle floor corrupt")
	}
	return floor, nil
}

func (g *SignedBundleGuard) writeFloor(tenantID string, version int) error {
	path, err := g.floorPath(tenantID)
	if err != nil {
		return err
	}
	return writeAtomic(path, []byte(strconv.Itoa(version)+"\n"))
}

// verify accepts the bundle if any trusted key verifies it (a rotation overlap holds two).
func (g *SignedBundleGuard) verify(signed SignedBundle) (bundle.PolicyBundleV1, error) {
	var last error
	malformed := false
	for _, key := range g.keys {
		b, err := bundle.Verify(signed.Manifest, signed.Signature, key)
		if err == nil {
			return b, nil
		}
		// Malformed is only reported after a key verified the signature, so it wins over
		// another key's mismatch whatever the key order.
		malformed = malformed || errors.Is(err, bundle.ErrMalformed)
		last = err
	}
	switch {
	case errors.Is(last, bundle.ErrUnsigned):
		return bundle.PolicyBundleV1{}, deny(reasonBundleUnsigned)
	case malformed:
		return bundle.PolicyBundleV1{}, deny(reasonBundleMalformed)
	default:
		return bundle.PolicyBundleV1{}, deny(reasonBundleSignature)
	}
}

func init() {
	if err := InstallBundleGuardFromEnv(os.Getenv); err != nil {
		slog.Default().Error("toolgw: signed bundle guard not installed; privileged calls stay deny-closed", "error", err.Error())
	}
}

// boundedDuration parses an optional Go duration within [lo, hi]; empty is def.
func boundedDuration(raw string, def, lo, hi time.Duration) (time.Duration, bool) {
	if raw == "" {
		return def, true
	}
	d, err := time.ParseDuration(raw)
	return d, err == nil && d >= lo && d <= hi
}

// hybridClientFromEnv builds the data plane's mTLS client and returns its bound tenant
// (HYBRID_TENANT_ID and HYBRID_MTLS_*, the same settings the hybrid workers use).
func hybridClientFromEnv(getenv func(string) string, timeout time.Duration) (*hybridClient, error) {
	tenant := getenv("HYBRID_TENANT_ID")
	if !types.Valid(types.TenantID(tenant)) {
		return nil, errors.New("HYBRID_TENANT_ID must be a canonical UUIDv7")
	}
	var pems [3][]byte
	for i, name := range []string{"HYBRID_MTLS_CERT_FILE", "HYBRID_MTLS_KEY_FILE", "HYBRID_MTLS_CA_FILE"} {
		path := getenv(name)
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errors.New(name + " must be a clean absolute path")
		}
		raw, err := readBounded(path)
		if err != nil {
			return nil, errors.New(name + " is unreadable")
		}
		pems[i] = raw
	}
	client, err := hybrid.NewMTLSClient(hybrid.ClientCertificate{Cert: pems[0], Key: pems[1], CACert: pems[2]}, timeout)
	if err != nil {
		return nil, errors.New("HYBRID_MTLS_* do not form a usable mTLS client identity")
	}
	return &hybridClient{client: client, tenantID: tenant}, nil
}

// InstallBundleGuardFromEnv registers a SignedBundleGuard over an HTTPBundleSource from the
// TOOLGW_BUNDLE_* and HYBRID_* environment when AGP_HYBRID_ENABLED is "true". With the pack
// off it does nothing and returns nil; with the pack on and any setting missing or invalid it
// registers nothing (the deny-closed default stays: every privileged call 503) and returns
// the reason.
func InstallBundleGuardFromEnv(getenv func(string) string) error {
	if getenv("AGP_HYBRID_ENABLED") != "true" {
		return nil
	}
	dir := getenv("TOOLGW_BUNDLE_DIR")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("TOOLGW_BUNDLE_DIR must be a clean absolute path")
	}
	var keys [][]byte
	for _, path := range strings.Split(getenv("TOOLGW_BUNDLE_PUBLIC_KEY_FILES"), ",") {
		if !filepath.IsAbs(path) {
			return errors.New("TOOLGW_BUNDLE_PUBLIC_KEY_FILES must list absolute paths")
		}
		raw, err := readBounded(path)
		if err != nil {
			return errors.New("TOOLGW_BUNDLE_PUBLIC_KEY_FILES: unreadable key file")
		}
		keys = append(keys, raw)
	}
	maxValidity, ok := boundedDuration(getenv("TOOLGW_BUNDLE_MAX_VALIDITY"), DefaultBundleMaxValidity, minBundleMaxValidity, maxBundleMaxValidity)
	if !ok {
		return errors.New("TOOLGW_BUNDLE_MAX_VALIDITY must be a duration within 1h..720h")
	}
	refresh, ok := boundedDuration(getenv("TOOLGW_BUNDLE_REFRESH"), DefaultBundleRefresh, minBundleRefresh, maxBundleRefresh)
	if !ok {
		return errors.New("TOOLGW_BUNDLE_REFRESH must be a duration within 10s..10m")
	}
	hc, err := hybridClientFromEnv(getenv, bundleFetchTimeout)
	if err != nil {
		return err
	}
	source, err := NewHTTPBundleSource(HTTPBundleSourceConfig{Client: hc.client, BaseURL: getenv("TOOLGW_BUNDLE_SOURCE_URL"),
		TenantID: hc.tenantID, BundleID: getenv("TOOLGW_BUNDLE_ID"), CacheDir: dir, Refresh: refresh})
	if err != nil {
		return err
	}
	guard, err := NewSignedBundleGuard(BundleGuardConfig{Source: source, TrustedKeys: keys, BundleID: getenv("TOOLGW_BUNDLE_ID"),
		FloorDir: dir, MaxValidity: maxValidity})
	if err != nil {
		return err
	}
	return RegisterBundleGuard(guard)
}
