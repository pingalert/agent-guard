package toolgw

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// data-plane kill snapshot delivery. The hybrid data plane has no
// path to the control plane's Valkey, so the fabric's signed KillSnapshotV1 reaches it over
// the control plane's data-plane mTLS listener: with TOOLGW_KILL_SOURCE_URL set, a KillFetcher
// polls GET /v1/kill/snapshot (internal/shared/kill.NewSnapshotHandler) every
// TOOLGW_KILL_TTL_SECONDS/3 with the hybrid mTLS client, verifies each response with
// kill.Verifier against the configured public key and the bound tenant BEFORE writing it
// atomically to TOOLGW_KILL_FALLBACK_DIR/{tenant}.json through kill.FileStore. Anything that
// does not verify is discarded and counted (toolgw_kill_fetch_total{result}). The existing
// gateway poller (installKillFromEnv, kill_register.go, unchanged) reads that directory as
// its signed file fallback, so a delivered snapshot is enforced exactly like one read from
// Valkey, and a stale one (control unreachable for longer than TTL + skew) denies (503).
//
//	TOOLGW_KILL_SOURCE_URL  https://<control> (hybrid.controlEndpoint; /v1/kill/snapshot is
//	                        appended) on the data-plane listener
//	HYBRID_TENANT_ID, HYBRID_MTLS_CA_FILE / _CERT_FILE / _KEY_FILE (as the bundle source)
//	TOOLGW_KILL_KEY_ID, TOOLGW_KILL_PUBLIC_KEY_FILE, TOOLGW_KILL_FALLBACK_DIR,
//	TOOLGW_KILL_TTL_SECONDS (the poller's settings, kill_register.go)

const (
	killSnapshotPath  = "/v1/kill/snapshot"
	maxKillFetchBytes = 4 << 20
	killFetchTimeout  = 10 * time.Second
)

var errKillFetch = errors.New("toolgw: kill snapshot fetch failed")

// lastKillIssued is the issued_at, in unix nanoseconds, of the newest snapshot this process's fetcher verified and
// stored (0: none yet). toolgw_kill_snapshot_age_seconds reads it at every scrape, so it keeps growing while the
// fetches fail. A gateway denies once its snapshot is older than TTL + skew (kill.Poller).
var lastKillIssued atomic.Int64

// killNow is the age gauge's clock; tests replace it.
var killNow = time.Now

// killSnapshotAgeSeconds is the value of toolgw_kill_snapshot_age_seconds.
func killSnapshotAgeSeconds() float64 {
	issued := lastKillIssued.Load()
	if issued == 0 {
		return 0
	}
	return killNow().Sub(time.Unix(0, issued)).Seconds()
}

// KillFetcherConfig configures a KillFetcher; every field is required.
type KillFetcherConfig struct {
	Client   *http.Client // built by hybrid.NewMTLSClient
	URL      string       // https://<control>/v1/kill/snapshot
	TenantID string
	Verifier *kill.Verifier
	Sink     kill.Sink // the poller's fallback kill.FileStore
	Interval time.Duration
}

// KillFetcher delivers verified kill snapshots into the poller's fallback directory.
type KillFetcher struct {
	client   *http.Client
	url      string
	tenantID string
	verifier *kill.Verifier
	sink     kill.Sink
	interval time.Duration
}

// NewKillFetcher validates the configuration.
func NewKillFetcher(cfg KillFetcherConfig) (*KillFetcher, error) {
	target, err := controlRouteURL(cfg.URL, killSnapshotPath)
	if err != nil {
		return nil, errors.New("TOOLGW_KILL_SOURCE_URL must be https://<host>[:port][/v1/kill/snapshot]")
	}
	switch {
	case cfg.Client == nil || cfg.Client.CheckRedirect == nil:
		return nil, errors.New("toolgw: kill fetcher needs the hybrid mTLS client (redirects refused)")
	case !types.Valid(types.TenantID(cfg.TenantID)):
		return nil, errors.New("HYBRID_TENANT_ID must be a canonical UUIDv7")
	case cfg.Verifier == nil || cfg.Sink == nil:
		return nil, errors.New("toolgw: kill fetcher needs a verifier and the fallback store")
	case cfg.Interval <= 0 || cfg.Interval > kill.MaxTTL:
		return nil, errors.New("toolgw: kill fetch interval must be within (0, 30s]")
	}
	return &KillFetcher{client: cfg.Client, url: target, tenantID: cfg.TenantID, verifier: cfg.Verifier, sink: cfg.Sink,
		interval: cfg.Interval}, nil
}

// FetchOnce polls the snapshot once. Only a response that verifies for the bound tenant is
// written; everything else is discarded, counted and returned as an error.
func (f *KillFetcher) FetchOnce(ctx context.Context) error {
	result, err := f.fetchOnce(ctx)
	loaderMetrics.killFetches.WithLabelValues(result).Inc()
	return err
}

func (f *KillFetcher) fetchOnce(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, killFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return "error", errKillFetch
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return "error", errKillFetch
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "unavailable", errKillFetch
	}
	if resp.ContentLength > maxKillFetchBytes {
		return "oversize", errKillFetch
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKillFetchBytes+1))
	if err != nil {
		return "error", errKillFetch
	}
	if len(raw) > maxKillFetchBytes {
		return "oversize", errKillFetch
	}
	snap, err := f.verifier.Verify(raw, f.tenantID)
	if err != nil {
		return "unverifiable", kill.ErrBadSnapshot
	}
	if err = f.sink.Store(ctx, f.tenantID, raw); err != nil {
		return "store_failed", err
	}
	if issued := snap.IssuedAt.UnixNano(); issued > lastKillIssued.Load() {
		lastKillIssued.Store(issued)
	}
	return "stored", nil
}

// Run polls immediately and then every interval until ctx ends.
func (f *KillFetcher) Run(ctx context.Context) {
	ticker := time.NewTicker(f.interval)
	defer ticker.Stop()
	for {
		if err := f.FetchOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Default().Warn("toolgw.kill_fetch_failed", "reason", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func init() {
	fetcher, err := killFetcherFromEnv(os.Getenv)
	if err != nil {
		slog.Default().Error("toolgw.kill_fetch_config_invalid", "reason", err.Error())
		return
	}
	if fetcher != nil {
		go fetcher.Run(context.Background())
	}
}

// killFetcherFromEnv builds the fetcher when agp.tools is on and TOOLGW_KILL_SOURCE_URL is
// set; otherwise it returns nil, nil (no data-plane delivery: platform tool-gw reads Valkey).
// An invalid configuration starts nothing; the poller then has no fresh snapshot and denies.
func killFetcherFromEnv(getenv func(string) string) (*KillFetcher, error) {
	if getenv("AGP_TOOLS_ENABLED") != "true" || getenv("TOOLGW_KILL_SOURCE_URL") == "" {
		return nil, nil
	}
	ttl := kill.MaxTTL
	if raw := getenv("TOOLGW_KILL_TTL_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds < 1 || time.Duration(seconds)*time.Second > kill.MaxTTL {
			return nil, errors.New("TOOLGW_KILL_TTL_SECONDS must be an integer in 1..30")
		}
		ttl = time.Duration(seconds) * time.Second
	}
	keyID, keyFile := getenv("TOOLGW_KILL_KEY_ID"), getenv("TOOLGW_KILL_PUBLIC_KEY_FILE")
	pemBytes, err := readBounded(keyFile)
	if keyID == "" || err != nil {
		return nil, errors.New("TOOLGW_KILL_KEY_ID and a readable TOOLGW_KILL_PUBLIC_KEY_FILE are required")
	}
	key, err := kill.ParsePublicKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{keyID: key})
	if err != nil {
		return nil, err
	}
	sink, err := kill.NewFileStore(getenv("TOOLGW_KILL_FALLBACK_DIR"))
	if err != nil {
		return nil, err
	}
	hc, err := hybridClientFromEnv(getenv, killFetchTimeout)
	if err != nil {
		return nil, err
	}
	return NewKillFetcher(KillFetcherConfig{Client: hc.client, URL: getenv("TOOLGW_KILL_SOURCE_URL"), TenantID: hc.tenantID,
		Verifier: verifier, Sink: sink, Interval: ttl / 3})
}
