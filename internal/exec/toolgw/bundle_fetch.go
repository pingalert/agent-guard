package toolgw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/prometheus/client_golang/prometheus"
)

// HTTPBundleSource: the data plane's BundleSource. It fetches the bound
// tenant's current manifest, detached signature and policy archive from the control plane's
// data-plane mTLS listener (GET {TOOLGW_BUNDLE_SOURCE_URL}/{bundle_id}/current/{artifact},
// internal/modules/governance/bundle.NewFetchHandler) with the client hybrid.NewMTLSClient
// builds: https only, TLS 1.3, the pinned CA, no redirects. Size caps hold before anything is
// parsed: manifest bundle.MaxManifestBytes, signature 1 KiB, archive MaxArchiveBytes on the
// compressed bytes (a declared Content-Length over the cap is refused before reading). The
// three responses must carry one ETag (the manifest SHA-256), so a publish racing the fetch
// is a fetch error, never a mixed bundle.
//
// The source never verifies anything itself: the guard verifies every copy it is handed and
// reports fully verified copies back (Verified), which are then held in memory and written
// atomically to the cache directory. Fetches are rate-limited per tenant to one per refresh
// interval; within it the last fetched copy is handed out again (and re-verified). On a
// fetch error the last verified copy is served (from memory, or after a restart from the
// cache directory, re-verified in full); the guard re-checks its window and the rollback
// floor every time, so it is served only up to its signed expires_at. A 404 from the control
// plane (no published bundle, pack off) is authoritative: bundle_missing, no fallback.

const (
	// DefaultBundleRefresh is TOOLGW_BUNDLE_REFRESH's default (bounded 10s..10m).
	DefaultBundleRefresh = 60 * time.Second
	minBundleRefresh     = 10 * time.Second
	maxBundleRefresh     = 10 * time.Minute
	bundleFetchTimeout   = 30 * time.Second
	maxSignatureFetch    = 1 << 10
)

// bundleFetchPath is the fetch route's prefix on the control plane's data-plane listener.
const bundleFetchPath = "/v1/policy-bundles"

// controlRouteURL accepts the control plane's data-plane endpoint either bare
// (https://<host>[:port], exactly the chart's hybrid.controlEndpoint, the only form the P5
// conformance suite tolerates as an undeclared egress value) or already ending in route, and
// returns it ending in route. Anything but https with a host and no userinfo, query or
// fragment is refused.
func controlRouteURL(raw, route string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("not an https control-plane URL")
	}
	switch strings.TrimSuffix(u.Path, "/") {
	case "":
		u.Path = route
	case route:
		u.Path = route
	default:
		return "", errors.New("unexpected path")
	}
	return u.String(), nil
}

var (
	errBundleFetch        = errors.New("toolgw: bundle fetch failed")
	errBundleFetchRefused = errors.New("toolgw: bundle fetch refused")
)

// hybridClient is the data plane's mTLS client and the tenant its certificate carries.
type hybridClient struct {
	client   *http.Client
	tenantID string
}

// HTTPBundleSourceConfig configures an HTTPBundleSource; every field but Now is required
// (Refresh 0 is DefaultBundleRefresh).
type HTTPBundleSourceConfig struct {
	Client   *http.Client // built by hybrid.NewMTLSClient
	BaseURL  string       // https://<control>/v1/policy-bundles
	TenantID string
	BundleID string
	CacheDir string
	Refresh  time.Duration
	Now      func() time.Time
}

// HTTPBundleSource is the mTLS-fetching, verified-cache BundleSource.
type HTTPBundleSource struct {
	client   *http.Client
	base     string
	tenantID string
	bundleID string
	cache    DirBundleSource
	refresh  time.Duration
	now      func() time.Time

	mu         sync.Mutex
	lastFetch  time.Time
	lastOK     time.Time     // the last successful fetch: the moment the served copy was last confirmed current
	fetched    *SignedBundle // the last successful fetch (handed out until the next one)
	missing    bool          // the last fetch was an authoritative 404
	verified   *SignedBundle // the last fully verified copy
	verifiedAt time.Time
}

// NewHTTPBundleSource validates the configuration.
func NewHTTPBundleSource(cfg HTTPBundleSourceConfig) (*HTTPBundleSource, error) {
	base, err := controlRouteURL(cfg.BaseURL, bundleFetchPath)
	if err != nil {
		return nil, errors.New("TOOLGW_BUNDLE_SOURCE_URL must be https://<host>[:port][/v1/policy-bundles]")
	}
	if cfg.Client == nil || cfg.Client.CheckRedirect == nil {
		return nil, errors.New("toolgw: bundle source needs the hybrid mTLS client (redirects refused)")
	}
	if !types.Valid(types.TenantID(cfg.TenantID)) {
		return nil, errors.New("HYBRID_TENANT_ID must be a canonical UUIDv7")
	}
	if !types.Valid(types.PrincipalID(cfg.BundleID)) {
		return nil, errors.New("TOOLGW_BUNDLE_ID must be a canonical UUIDv7")
	}
	if !filepath.IsAbs(cfg.CacheDir) || filepath.Clean(cfg.CacheDir) != cfg.CacheDir {
		return nil, errors.New("TOOLGW_BUNDLE_DIR must be a clean absolute path")
	}
	refresh := cfg.Refresh
	if refresh == 0 {
		refresh = DefaultBundleRefresh
	}
	if refresh < minBundleRefresh || refresh > maxBundleRefresh {
		return nil, errors.New("TOOLGW_BUNDLE_REFRESH must be within 10s..10m")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &HTTPBundleSource{client: cfg.Client, base: base, tenantID: cfg.TenantID,
		bundleID: cfg.BundleID, cache: DirBundleSource{Dir: cfg.CacheDir}, refresh: refresh, now: now}, nil
}

// Load implements BundleSource for the bound tenant only.
func (s *HTTPBundleSource) Load(ctx context.Context, tenantID string) (SignedBundle, error) {
	if s == nil || tenantID != s.tenantID {
		return SignedBundle{}, ErrBundleMissing
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.lastFetch.IsZero() || now.Sub(s.lastFetch) >= s.refresh || now.Before(s.lastFetch) {
		s.lastFetch = now
		fetched, err := s.fetch(ctx)
		switch {
		case err == nil:
			s.fetched, s.missing, s.lastOK = &fetched, false, now
			loaderMetrics.fetch("ok")
			loaderMetrics.cacheAge.Set(0)
		case errors.Is(err, ErrBundleMissing):
			s.fetched, s.missing = nil, true
			loaderMetrics.fetch("not_found")
		case errors.Is(err, errBundleFetchRefused):
			s.fetched, s.missing = nil, false
			loaderMetrics.fetch("refused")
		default:
			s.fetched, s.missing = nil, false
			loaderMetrics.fetch("error")
		}
	}
	if s.fetched != nil {
		return cloneBundle(*s.fetched), nil
	}
	if s.missing {
		return SignedBundle{}, ErrBundleMissing
	}
	return s.fallback(ctx, now)
}

// fallback serves the last verified copy: memory first, then (after a restart) the cache
// directory. The guard re-verifies it in full; nothing unverified is ever cached.
func (s *HTTPBundleSource) fallback(ctx context.Context, now time.Time) (SignedBundle, error) {
	if s.verified != nil {
		since := s.verifiedAt
		if s.lastOK.After(since) {
			since = s.lastOK
		}
		loaderMetrics.cacheAge.Set(now.Sub(since).Seconds())
		return cloneBundle(*s.verified), nil
	}
	cached, err := s.cache.Load(ctx, s.tenantID)
	if errors.Is(err, ErrBundleMissing) {
		return SignedBundle{}, errBundleFetch // control unreachable and nothing verified: 503
	}
	if err != nil {
		return SignedBundle{}, err
	}
	return cached, nil
}

// Verified records a copy the guard fully verified (steps 1-8) and caches it on disk.
func (s *HTTPBundleSource) Verified(tenantID string, b SignedBundle) {
	if s == nil || tenantID != s.tenantID {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verified != nil && bytes.Equal(s.verified.Manifest, b.Manifest) && bytes.Equal(s.verified.Archive, b.Archive) &&
		bytes.Equal(s.verified.Signature, b.Signature) {
		return
	}
	copied := cloneBundle(b)
	s.verified, s.verifiedAt = &copied, s.now()
	loaderMetrics.cacheAge.Set(0)
	dir := s.cache.Dir
	// Archive and signature first, manifest last: a crash mid-write leaves a set that fails
	// verification (deny), never one that verifies against the wrong archive.
	for _, f := range []struct {
		name string
		raw  []byte
	}{{s.tenantID + ".tar.zst", b.Archive}, {s.tenantID + ".json.sig", b.Signature}, {s.tenantID + ".json", b.Manifest}} {
		if err := writeAtomic(filepath.Join(dir, f.name), f.raw); err != nil {
			loaderMetrics.fetch("cache_write_failed")
			return
		}
	}
}

func cloneBundle(b SignedBundle) SignedBundle {
	return SignedBundle{Manifest: bytes.Clone(b.Manifest), Signature: bytes.Clone(b.Signature), Archive: bytes.Clone(b.Archive)}
}

// fetch reads the three artifacts of the current version; all three must carry the same
// ETag, which must be the manifest's SHA-256.
func (s *HTTPBundleSource) fetch(ctx context.Context) (SignedBundle, error) {
	var out SignedBundle
	etag := ""
	for _, a := range []struct {
		name  string
		limit int64
		into  *[]byte
	}{{"manifest", bundle.MaxManifestBytes, &out.Manifest}, {"signature", maxSignatureFetch, &out.Signature}, {"archive", MaxArchiveBytes, &out.Archive}} {
		body, tag, err := s.get(ctx, a.name, a.limit)
		if err != nil {
			return SignedBundle{}, err
		}
		if etag != "" && tag != etag {
			return SignedBundle{}, errBundleFetch
		}
		etag, *a.into = tag, body
	}
	sum := sha256.Sum256(out.Manifest)
	if etag != `"`+hex.EncodeToString(sum[:])+`"` {
		return SignedBundle{}, errBundleFetch
	}
	return out, nil
}

func (s *HTTPBundleSource) get(ctx context.Context, artifact string, limit int64) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/"+s.bundleID+"/current/"+artifact, nil)
	if err != nil {
		return nil, "", errBundleFetch
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// A refused redirect or a non-https URL surfaces here (hybrid.ErrMTLSRequired).
		if errors.Is(err, hybrid.ErrMTLSRequired) {
			return nil, "", fmt.Errorf("%w: %s", errBundleFetchRefused, artifact)
		}
		return nil, "", errBundleFetch
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", ErrBundleMissing
	case resp.StatusCode != http.StatusOK:
		return nil, "", errBundleFetch
	case resp.ContentLength > limit:
		return nil, "", errBundleFetchRefused
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", errBundleFetch
	}
	if int64(len(body)) > limit {
		return nil, "", errBundleFetchRefused
	}
	return body, resp.Header.Get("ETag"), nil
}

// bundleLoaderMetrics are the spec's tenant-free loader metrics. They are created with the
// package and registered on a process registry by RegisterBundleLoaderMetrics.
type bundleLoaderMetrics struct {
	loads, fetches, killFetches *prometheus.CounterVec
	cacheAge                    prometheus.Gauge
	killSnapshotAge             prometheus.GaugeFunc
}

var loaderMetrics = &bundleLoaderMetrics{
	loads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_bundle_loads_total",
		Help: "Data-plane bundle guard decisions by result (allowed or the fixed deny reason)."}, []string{"result"}),
	fetches: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_bundle_fetch_total",
		Help: "Data-plane bundle fetches from the control plane by result."}, []string{"result"}),
	cacheAge: prometheus.NewGauge(prometheus.GaugeOpts{Name: "toolgw_bundle_cache_age_seconds",
		Help: "Age of the verified bundle copy served while the control plane is unreachable."}),
	killFetches: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_kill_fetch_total",
		Help: "Data-plane kill snapshot fetches by result."}, []string{"result"}),
	killSnapshotAge: prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "toolgw_kill_snapshot_age_seconds",
		Help: "Age of the newest verified kill snapshot this data plane stored (now minus its issued_at); 0 until one is stored."},
		killSnapshotAgeSeconds),
}

// RegisterBundleLoaderMetrics registers the loader metrics on a process registry.
func RegisterBundleLoaderMetrics(reg prometheus.Registerer) error {
	if reg == nil {
		return errors.New("toolgw: registry required")
	}
	for _, c := range []prometheus.Collector{loaderMetrics.loads, loaderMetrics.fetches, loaderMetrics.cacheAge, loaderMetrics.killFetches, loaderMetrics.killSnapshotAge} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

func (m *bundleLoaderMetrics) fetch(result string) { m.fetches.WithLabelValues(result).Inc() }

func (m *bundleLoaderMetrics) load(err error) {
	var denied *DeniedError
	var precondition *PreconditionError
	switch {
	case err == nil:
		m.loads.WithLabelValues("allowed").Inc()
	case errors.As(err, &denied):
		m.loads.WithLabelValues(denied.Reason).Inc()
	case errors.As(err, &precondition):
		m.loads.WithLabelValues(precondition.Reason).Inc()
	default:
		m.loads.WithLabelValues("unavailable").Inc()
	}
}
