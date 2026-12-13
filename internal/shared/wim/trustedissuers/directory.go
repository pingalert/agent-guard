// Package trustedissuers is the gateway's directory of per-tenant trusted issuers (
//): a wim.Federation over the approved registrations of governance 0041 and their
// JWKS.
//
// The registrations come from agp_trusted_issuer_directory(), a SECURITY DEFINER function the
// application role may execute: every tenant's approved registrations, with subject mappings
// only for live agents. The snapshot is re-read every RefreshEvery (30 s); a snapshot older
// than MaxDirectoryAge (5 min) answers nothing (issuer_unavailable), so a removed registration
// stops verifying within that bound even while Postgres is down.
//
// Keys are fetched from the registration's jwks_uri over https only, through a dialer whose
// Control refuses loopback, private, link-local and metadata addresses (netutil), with no
// proxy, no redirect, TLS 1.2 or later with the server certificate verified, a 5 s timeout
// and a 64 KiB, 32-key bound. A set is fresh for JWKSTTL (10 min); an unknown kid refetches
// at most once per JWKSMinRefresh (30 s) per registration; a set that cannot be refreshed is
// used until JWKSMaxAge (1 h), then the registration answers issuer_unavailable. A token whose
// kid is in a fresh set never waits on a fetch; one fetch runs at a time per registration
// (single flight) and other registrations never wait on it. A fetch is bounded by its own
// timeout, not by the caller's deadline. Only registrations of active tenants are read, except
// with Signals (the SSF receiver): agp_trusted_issuer_signal_directory (governance 0046)
// also returns suspended and offboarding tenants' registrations, so a revocation signal still acts
// while a tenant is suspended; tokens keep the active-only read.
// Nothing here logs a URL, a claim or a key.
package trustedissuers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
)

// Bounds and intervals.
const (
	DefaultRefresh  = 30 * time.Second
	MaxDirectoryAge = 5 * time.Minute
	JWKSTTL         = 10 * time.Minute
	JWKSMaxAge      = time.Hour
	JWKSMinRefresh  = 30 * time.Second
	FetchTimeout    = 5 * time.Second
	MaxJWKSBytes    = 64 << 10
	MaxJWKSKeys     = 32
	MaxRows         = 50000
	queryTimeout    = 5 * time.Second
)

// directoryQuery reads every approved registration of active tenants (governance 0041).
const directoryQuery = `SELECT id::text, tenant_id::text, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects::text
	FROM agp_trusted_issuer_directory()`

// signalDirectoryQuery reads the same rows of active, suspended and offboarding tenants (governance 0046),
// for revocation signals only.
const signalDirectoryQuery = `SELECT id::text, tenant_id::text, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects::text
	FROM agp_trusted_issuer_signal_directory()`

// Config configures a Directory. DB is required.
type Config struct {
	DB         *sql.DB
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	// RefreshEvery overrides DefaultRefresh (tests).
	RefreshEvery time.Duration
	// Now overrides time.Now (tests).
	Now func() time.Time
	// RootCAs and Dial are test seams (a cmd test serves its JWKS from httptest on loopback,
	// which the guarded dialer refuses by design). Production composes neither: nil RootCAs
	// is the system roots, nil Dial is the guarded dialer.
	RootCAs *x509.CertPool
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Signals reads agp_trusted_issuer_signal_directory() instead: suspended and offboarding tenants'
	// registrations too. Only the SSF receiver sets it; a token verifier never does.
	Signals bool
}

type pair struct{ issuer, audience string }

type snapshot struct {
	byPair   map[pair]wim.TrustedIssuer
	byID     map[string]wim.TrustedIssuer
	loadedAt time.Time
}

// keyEntry is one registration's key cache. mu guards the fields and is never held across a
// fetch; fetchMu serializes the fetches of the registration (single flight).
type keyEntry struct {
	mu        sync.Mutex
	fetchMu   sync.Mutex
	set       jwks.Set
	fetchedAt time.Time
	attemptAt time.Time
}

// Directory is the wim.Federation of one gateway. It is safe for concurrent use.
type Directory struct {
	db      *sql.DB
	query   string
	logger  *slog.Logger
	every   time.Duration
	now     func() time.Time
	rootCAs *x509.CertPool
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// resolve rewrites a dial address before the guarded dialer (package tests only).
	resolve func(addr string) string
	// fetchTimeout bounds one JWKS fetch (FetchTimeout; package tests shorten it).
	fetchTimeout time.Duration

	mu    sync.RWMutex
	snap  *snapshot
	keys  map[string]*keyEntry
	stop  context.CancelFunc
	done  chan struct{}
	start sync.Once

	refreshes *prometheus.CounterVec
	fetches   *prometheus.CounterVec
}

var _ wim.Federation = (*Directory)(nil)

// Refresh and fetch results (metric labels).
var (
	RefreshResults = []string{"ok", "failed"}
	FetchResults   = []string{"ok", "failed", "refused"}
)

// New validates cfg and registers the directory's metrics. It reads nothing yet.
func New(cfg Config) (*Directory, error) {
	if cfg.DB == nil {
		return nil, errors.New("trustedissuers: a database is required")
	}
	d := &Directory{db: cfg.DB, query: directoryQuery, logger: cfg.Logger, every: cfg.RefreshEvery, now: cfg.Now, rootCAs: cfg.RootCAs,
		dial: cfg.Dial, fetchTimeout: FetchTimeout, keys: map[string]*keyEntry{}, done: make(chan struct{})}
	if cfg.Signals {
		d.query = signalDirectoryQuery
	}
	if d.logger == nil {
		d.logger = slog.Default()
	}
	if d.every <= 0 {
		d.every = DefaultRefresh
	}
	if d.now == nil {
		d.now = time.Now
	}
	d.refreshes = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "wim_trusted_issuer_directory_refresh_total",
		Help: "Trusted-issuer directory reads by result."}, []string{"result"})
	d.fetches = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "wim_trusted_issuer_jwks_fetch_total",
		Help: "Trusted-issuer JWKS fetches by result (refused: the URL failed the egress guard)."}, []string{"result"})
	for _, r := range RefreshResults {
		d.refreshes.WithLabelValues(r)
	}
	for _, r := range FetchResults {
		d.fetches.WithLabelValues(r)
	}
	age := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "wim_trusted_issuer_directory_age_seconds",
		Help: "Seconds since the trusted-issuer directory was last read (-1 before the first read)."}, d.age)
	registrations := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "wim_trusted_issuer_directory_registrations",
		Help: "Registrations in the current trusted-issuer directory snapshot (0 before the first read)."}, d.registrations)
	if cfg.Registerer != nil {
		for _, c := range []prometheus.Collector{d.refreshes, d.fetches, age, registrations} {
			if err := cfg.Registerer.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return d, nil
}

func (d *Directory) age() float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.snap == nil {
		return -1
	}
	return d.now().Sub(d.snap.loadedAt).Seconds()
}

func (d *Directory) registrations() float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.snap == nil {
		return 0
	}
	return float64(len(d.snap.byID))
}

// Start reads the directory once (a failure is logged, not returned: SPIFFE tokens never wait
// on it) and then every RefreshEvery until ctx ends or Close.
func (d *Directory) Start(ctx context.Context) {
	d.start.Do(func() {
		ctx, d.stop = context.WithCancel(ctx)
		if err := d.Refresh(ctx); err != nil {
			d.logger.WarnContext(ctx, "wim.trusted_issuer_directory_failed")
		}
		go func() {
			defer close(d.done)
			ticker := time.NewTicker(d.every)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := d.Refresh(ctx); err != nil && ctx.Err() == nil {
						d.logger.WarnContext(ctx, "wim.trusted_issuer_directory_failed")
					}
				}
			}
		}()
	})
}

// Close stops the refresh loop and waits for it.
func (d *Directory) Close() {
	if d == nil || d.stop == nil {
		return
	}
	d.stop()
	<-d.done
}

// Refresh reads every approved registration and replaces the snapshot. A failure keeps the
// previous snapshot (Lookup refuses it once it is older than MaxDirectoryAge).
func (d *Directory) Refresh(ctx context.Context) error {
	next, err := d.read(ctx)
	if err != nil {
		d.refreshes.WithLabelValues("failed").Inc()
		return err
	}
	d.install(next)
	d.refreshes.WithLabelValues("ok").Inc()
	return nil
}

// install replaces the snapshot and drops the key caches of registrations it no longer holds, or
// whose jwks_uri changed.
func (d *Directory) install(next *snapshot) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.snap = next
	for key := range d.keys {
		id, uri, _ := strings.Cut(key, "\n")
		if reg, ok := next.byID[id]; !ok || reg.JWKSURI != uri {
			delete(d.keys, key)
		}
	}
}

func (d *Directory) read(ctx context.Context) (*snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := d.db.QueryContext(ctx, d.query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	next := &snapshot{byPair: map[pair]wim.TrustedIssuer{}, byID: map[string]wim.TrustedIssuer{}, loadedAt: d.now()}
	n := 0
	for rows.Next() {
		if n++; n > MaxRows {
			return nil, errors.New("trustedissuers: too many registrations")
		}
		var (
			reg      wim.TrustedIssuer
			seconds  int64
			subjects string
		)
		if err = rows.Scan(&reg.ID, &reg.TenantID, &reg.Issuer, &reg.Audience, &reg.JWKSURI, &reg.AgentClaim, &seconds, &subjects); err != nil {
			return nil, err
		}
		reg.MaxLifetime = time.Duration(seconds) * time.Second
		if err = d.add(ctx, next, reg, subjects); err != nil {
			return nil, err
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return next, nil
}

// add puts one directory row into next. A row that fails usable is skipped and logged by its
// id only; a second row of one (issuer, audience) pair fails the read.
func (d *Directory) add(ctx context.Context, next *snapshot, reg wim.TrustedIssuer, subjects string) error {
	if json.Unmarshal([]byte(subjects), &reg.Subjects) != nil || !usable(reg) {
		d.logger.WarnContext(ctx, "wim.trusted_issuer_skipped", "trusted_issuer_id", safeID(reg.ID))
		return nil
	}
	key := pair{reg.Issuer, reg.Audience}
	if _, dup := next.byPair[key]; dup {
		return errors.New("trustedissuers: duplicate issuer and audience")
	}
	next.byPair[key] = reg
	next.byID[reg.ID] = reg
	return nil
}

// usable re-checks a row the database already constrains (defence in depth).
func usable(reg wim.TrustedIssuer) bool {
	if !types.Valid(types.PrincipalID(reg.ID)) || !types.Valid(types.TenantID(reg.TenantID)) ||
		!wim.ValidIssuerURL(reg.Issuer, 512) || !wim.ValidIssuerURL(reg.JWKSURI, 2048) || reg.Audience == "" || reg.AgentClaim != "sub" ||
		reg.MaxLifetime < wim.MinFederatedLifetime || reg.MaxLifetime > wim.MaxFederatedLifetime {
		return false
	}
	for value, agent := range reg.Subjects {
		if value == "" || !types.Valid(types.AgentID(agent)) {
			return false
		}
	}
	return true
}

func safeID(id string) string {
	if types.Valid(types.PrincipalID(id)) {
		return id
	}
	return "invalid"
}

// current is the snapshot while it is younger than MaxDirectoryAge.
func (d *Directory) current() (*snapshot, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.snap == nil || d.now().Sub(d.snap.loadedAt) >= MaxDirectoryAge {
		return nil, false
	}
	return d.snap, true
}

// Lookup implements wim.Federation.
func (d *Directory) Lookup(issuer, audience string) (wim.TrustedIssuer, error) {
	snap, ok := d.current()
	if !ok {
		return wim.TrustedIssuer{}, wim.ErrIssuerUnavailable
	}
	reg, ok := snap.byPair[pair{issuer, audience}]
	if !ok {
		return wim.TrustedIssuer{}, wim.ErrWrongIssuer
	}
	return reg, nil
}

// Active implements wim.Federation: the registration is in a current snapshot and still maps
// a claim value to agentID.
func (d *Directory) Active(id, agentID string) bool {
	snap, ok := d.current()
	if !ok {
		return false
	}
	reg, ok := snap.byID[id]
	if !ok {
		return false
	}
	for _, mapped := range reg.Subjects {
		if mapped == agentID {
			return true
		}
	}
	return false
}

// Keys implements wim.Federation. A fresh set holding kid is returned without waiting on a
// fetch. Otherwise the caller takes the registration's fetchMu, so concurrent callers of one
// registration cause at most one fetch per JWKSMinRefresh and then read its result.
func (d *Directory) Keys(reg wim.TrustedIssuer, kid string) (jwks.Set, error) {
	e := d.entry(reg)
	if set, ok := e.fresh(d.now(), kid); ok {
		return set, nil
	}
	e.fetchMu.Lock()
	defer e.fetchMu.Unlock()
	now := d.now()
	if set, ok := e.fresh(now, kid); ok {
		return set, nil
	}
	e.mu.Lock()
	due := e.attemptAt.IsZero() || now.Sub(e.attemptAt) >= JWKSMinRefresh
	if due {
		e.attemptAt = now
	}
	e.mu.Unlock()
	if due {
		set, err := d.fetch(reg.JWKSURI)
		if err == nil {
			e.mu.Lock()
			e.set, e.fetchedAt = set, now
			e.mu.Unlock()
			return set, nil
		}
		d.logger.Warn("wim.trusted_issuer_jwks_failed", "trusted_issuer_id", safeID(reg.ID))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.set.Len() > 0 && now.Sub(e.fetchedAt) < JWKSMaxAge {
		return e.set, nil
	}
	return jwks.Set{}, wim.ErrIssuerUnavailable
}

// fresh returns the cached set while it is younger than JWKSTTL and holds kid.
func (e *keyEntry) fresh(now time.Time, kid string) (jwks.Set, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.set.Len() > 0 && now.Sub(e.fetchedAt) < JWKSTTL && e.set.Has(kid) {
		return e.set, true
	}
	return jwks.Set{}, false
}

// entry returns the registration's key cache, looking it up under the read lock first.
func (d *Directory) entry(reg wim.TrustedIssuer) *keyEntry {
	key := reg.ID + "\n" + reg.JWKSURI
	d.mu.RLock()
	e, ok := d.keys[key]
	d.mu.RUnlock()
	if ok {
		return e
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if e, ok = d.keys[key]; !ok {
		e = &keyEntry{}
		d.keys[key] = e
	}
	return e
}

// errRefused is a JWKS URL the egress guard refuses.
var errRefused = errors.New("trustedissuers: jwks_uri refused")

// fetch GETs one JWKS document under the egress guard.
func (d *Directory) fetch(uri string) (jwks.Set, error) {
	allow, err := guardFor(uri)
	if err != nil {
		d.fetches.WithLabelValues("refused").Inc()
		return jwks.Set{}, errRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		d.fetches.WithLabelValues("refused").Inc()
		return jwks.Set{}, errRefused
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := d.client(allow).Do(req)
	if err != nil {
		if errors.Is(err, netutil.ErrAddressBlocked) || errors.Is(err, netutil.ErrUnparseable) {
			d.fetches.WithLabelValues("refused").Inc()
			return jwks.Set{}, errRefused
		}
		d.fetches.WithLabelValues("failed").Inc()
		return jwks.Set{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBytes+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(body) > MaxJWKSBytes {
		d.fetches.WithLabelValues("failed").Inc()
		return jwks.Set{}, errors.New("trustedissuers: jwks fetch failed")
	}
	set, err := jwks.Parse(body, MaxJWKSKeys)
	if err != nil {
		d.fetches.WithLabelValues("failed").Inc()
		return jwks.Set{}, err
	}
	d.fetches.WithLabelValues("ok").Inc()
	return set, nil
}

// guardFor builds the egress allow-list of exactly the URL's host:port and checks the URL.
func guardFor(uri string) (*netutil.AllowList, error) {
	if !wim.ValidIssuerURL(uri, 2048) {
		return nil, errRefused
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" {
		return nil, errRefused
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	allow, err := netutil.New(netutil.Config{AllowedHosts: []string{strings.ToLower(net.JoinHostPort(u.Hostname(), port))}})
	if err != nil {
		return nil, errRefused
	}
	if allow.Permit(uri) != nil {
		return nil, errRefused
	}
	return allow, nil
}

// client is the guarded GET client: no proxy, no redirect, TLS 1.2 or later with the server
// certificate verified against RootCAs (nil: the system roots), every dial re-checked by the
// allow-list's Control.
func (d *Directory) client(allow *netutil.AllowList) *http.Client {
	dialer := &net.Dialer{Timeout: d.fetchTimeout, Control: allow.DialControl}
	dial := dialer.DialContext
	if d.resolve != nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, d.resolve(addr))
		}
	}
	if d.dial != nil {
		dial = d.dial
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    d.rootCAs,
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    d.fetchTimeout,
		ResponseHeaderTimeout:  d.fetchTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
	}
	return &http.Client{Transport: transport, Timeout: d.fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
