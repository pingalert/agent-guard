package shadow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// This file is the observe-only generic SaaS-agent inventory adapter.
//
// A SaaSInventoryAdapter pulls an InventoryFeedV1{agents[]} from a vendor's authenticated
// HTTPS inventory endpoint and normalizes it into http_inventory observations, which the
// shadow Service records as origin=discovered agents and ShadowItems (the
// connector protocol) that appear on the estate list. It is a Connector and
// nothing more: Descriptor, Pull and Normalize. It has no execute, invoke or vendor
// webhook method, its transport refuses every HTTP method but GET, the agents it reports
// can never QUALIFY (qualify.go), and vendor tool lists in the feed are validated and then
// dropped, never stored or called. Copilot/Agentforce control is out of scope.
//
// Egress is guarded by internal/shared/netutil: the endpoint must pass AllowList.Permit
// (https only, public host, exact host:port on the operator allow-list) and every
// connection passes AllowList.DialControl, so a name rebound to a private, loopback or
// metadata address is refused at dial time. Redirects are never followed, responses are
// bounded in size and time, and anything unparseable fails closed. The bearer credential
// is resolved through the SecretProvider per pull and only ever sent in the Authorization
// header; it is never logged, stored, audited or emitted, and no error carries it.

// SaaSInventoryPack gates SaaS inventory adapters (on top of agp.shadow): with it off no
// SaaS adapter is resolved and every SaaS inventory route is an indistinguishable 404.
const SaaSInventoryPack kernel.PackID = "agp.shadow.saas_inventory"

// SaaSFeedVersion is the only InventoryFeedV1 envelope version accepted.
const SaaSFeedVersion = "1"

const (
	defaultSaaSMaxBytes = 1 << 20
	defaultSaaSTimeout  = 15 * time.Second
	maxSaaSTimeout      = time.Minute
	defaultSaaSAttempts = 3
	maxSaaSAttempts     = 5
)

var (
	// ErrEgressNotAllowed is INVALID_ARGUMENT: the adapter endpoint does not pass the
	// netutil egress allow-list (scheme, host class, or host:port not listed).
	ErrEgressNotAllowed = fmt.Errorf("saas inventory endpoint is not on the egress allow-list: %w", ErrInvalid)
	// ErrEgressBlocked is UNAVAILABLE: the allow-listed name resolved to a blocked address
	// and the dial was refused (netutil DialControl). It is never retried.
	ErrEgressBlocked = fmt.Errorf("saas inventory egress blocked at dial time: %w", ErrUnavailable)
)

// SaaSInventoryAdapterV1 describes one observe-only SaaS-agent inventory feed. AuthRef names
// the credential in the SecretProvider; the credential itself is never part of it.
type SaaSInventoryAdapterV1 struct {
	ID          string `json:"id"`
	Endpoint    string `json:"endpoint"`
	AuthRef     string `json:"auth_ref"`
	ObserveOnly bool   `json:"observe_only"`
}

func (s SaaSInventoryAdapterV1) descriptor() ShadowConnectorV1 {
	return ShadowConnectorV1{ID: s.ID, Kind: KindHTTPInventory, Endpoint: s.Endpoint, AuthRef: s.AuthRef, ObserveOnly: s.ObserveOnly}
}

// Validate fails closed: observe_only=true, a canonical id, an https endpoint without
// credentials, query or fragment, and a SecretProvider reference.
func (s SaaSInventoryAdapterV1) Validate() error {
	return s.descriptor().Validate()
}

// SaaSConfig is operator configuration for SaaS inventory adapters.
type SaaSConfig struct {
	// Secrets resolves SaaSInventoryAdapterV1.AuthRef to the bearer credential; required.
	Secrets secrets.SecretProvider
	// Egress is the netutil SSRF allow-list the endpoint must pass; required.
	Egress *netutil.AllowList
	// RootCAs verifies the vendor's server certificate; nil means the system roots.
	RootCAs *x509.CertPool
	// Timeout bounds one request end to end (default 15s, at most 1m).
	Timeout time.Duration
	// MaxBytes bounds the response body (default 1 MiB, at most MaxFeedBytes).
	MaxBytes int64
	// MaxAttempts bounds retries of the idempotent GET on transport errors, 429 and 5xx
	// (default 3, at most 5).
	MaxAttempts int

	// testDial replaces the guarded dialer (package tests only: the live stub listens on
	// loopback, which DialControl refuses by design).
	testDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// testResolve rewrites the dial address before the guarded dialer runs (package tests
	// only: simulates DNS resolution, e.g. rebinding to a blocked address).
	testResolve func(addr string) string
}

// SaaSInventoryAdapter is the observe-only Connector for one SaaS inventory feed.
type SaaSInventoryAdapter struct {
	spec     SaaSInventoryAdapterV1
	secrets  secrets.SecretProvider
	egress   *netutil.AllowList
	client   *http.Client
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	maxBytes int64
	attempts int
}

var _ Connector = (*SaaSInventoryAdapter)(nil)

// NewSaaSInventoryAdapter validates the spec and configuration and builds the guarded
// GET-only HTTPS client. It never touches the network.
func NewSaaSInventoryAdapter(spec SaaSInventoryAdapterV1, cfg SaaSConfig) (*SaaSInventoryAdapter, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if cfg.Secrets == nil || cfg.Egress == nil {
		return nil, ErrInvalid
	}
	if err := cfg.Egress.Permit(spec.Endpoint); err != nil {
		return nil, ErrEgressNotAllowed
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSaaSTimeout
	} else if timeout > maxSaaSTimeout {
		timeout = maxSaaSTimeout
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultSaaSMaxBytes
	} else if maxBytes > MaxFeedBytes {
		maxBytes = MaxFeedBytes
	}
	attempts := cfg.MaxAttempts
	if attempts <= 0 {
		attempts = defaultSaaSAttempts
	} else if attempts > maxSaaSAttempts {
		attempts = maxSaaSAttempts
	}
	a := &SaaSInventoryAdapter{spec: spec, secrets: cfg.Secrets, egress: cfg.Egress, maxBytes: maxBytes, attempts: attempts}
	guarded := &net.Dialer{Timeout: 10 * time.Second, Control: cfg.Egress.DialControl}
	resolve := cfg.testResolve
	a.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if resolve != nil {
			addr = resolve(addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	dial := a.dial
	if cfg.testDial != nil {
		dial = cfg.testDial
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  timeout,
		DisableCompression:     true,
		MaxIdleConns:           2,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	a.client = &http.Client{
		Transport: observeOnlyTransport{base: transport},
		Timeout:   timeout,
		// Never follow a redirect, to another host or the same one: the credential stays
		// on the allow-listed endpoint and a 3xx fails closed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return a, nil
}

func (a *SaaSInventoryAdapter) Descriptor() ShadowConnectorV1 { return a.spec.descriptor() }

func (a *SaaSInventoryAdapter) Normalize(feed Feed) (Normalized, error) {
	return NormalizeSaaSFeed(feed.Raw)
}

// Pull resolves the credential first (a missing credential never reaches the network),
// re-checks the endpoint against the allow-list, then GETs the feed with bounded retries
// of transport errors, 429 and 5xx only. Egress, authentication and feed errors are final.
func (a *SaaSInventoryAdapter) Pull(ctx context.Context) (Feed, error) {
	token, err := (&HTTPSConnector{desc: a.spec.descriptor(), secrets: a.secrets}).credential(ctx)
	if err != nil {
		return Feed{}, ErrAuthenticationRequired
	}
	if a.egress.Permit(a.spec.Endpoint) != nil {
		return Feed{}, ErrEgressNotAllowed
	}
	for attempt := 1; ; attempt++ {
		feed, retry, err := a.pullOnce(ctx, token)
		if err == nil || !retry || attempt >= a.attempts {
			return feed, err
		}
		select {
		case <-ctx.Done():
			return Feed{}, ErrUnavailable
		case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
		}
	}
}

func (a *SaaSInventoryAdapter) pullOnce(ctx context.Context, token string) (Feed, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.spec.Endpoint, nil)
	if err != nil {
		return Feed{}, false, ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "agent-guard-saas-inventory/1")
	resp, err := a.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrObserveOnly):
			return Feed{}, false, ErrObserveOnly
		case errors.Is(err, netutil.ErrAddressBlocked) || errors.Is(err, netutil.ErrUnparseable):
			return Feed{}, false, ErrEgressBlocked
		case tlsAuthFailure(err):
			return Feed{}, false, ErrAuthenticationRequired
		case ctx.Err() != nil:
			return Feed{}, false, ErrUnavailable
		default:
			return Feed{}, true, ErrUnavailable
		}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return Feed{}, false, ErrAuthenticationRequired
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return Feed{}, true, ErrUnavailable
	case resp.StatusCode != http.StatusOK:
		// Redirects and every other status fail closed.
		return Feed{}, false, ErrInvalidFeed
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return Feed{}, false, ErrAuthenticationRequired
	}
	if media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return Feed{}, false, ErrInvalidFeed
	}
	if resp.ContentLength > a.maxBytes {
		return Feed{}, false, ErrInvalidFeed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, a.maxBytes+1))
	if err != nil {
		return Feed{}, false, ErrUnavailable
	}
	if int64(len(raw)) > a.maxBytes {
		return Feed{}, false, ErrInvalidFeed
	}
	peer := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	return Feed{Raw: raw, Transport: TransportHTTPS, TLSVersion: strings.ReplaceAll(tls.VersionName(resp.TLS.Version), " ", ""),
		PeerSHA256: hex.EncodeToString(peer[:])}, false, nil
}

// NormalizeSaaSFeed parses one InventoryFeedV1 envelope. The envelope is strict (exactly
// feed_version, source_feed and agents; no duplicate keys; bounded size and agent count)
// and any envelope problem rejects the whole feed with ErrInvalidFeed and one quarantine
// entry. Each agent needs id and name; vendor, platform and tools are validated when
// present and then dropped with every unknown field, so vendor tool data is never stored.
func NormalizeSaaSFeed(raw []byte) (Normalized, error) {
	reject := func(reason string) (Normalized, error) {
		return Normalized{Quarantined: []Quarantined{{Reason: reason, ItemSHA256: digest(raw)}}}, ErrInvalidFeed
	}
	if len(raw) > MaxFeedBytes || !utf8.Valid(raw) || duplicateKeys(raw) {
		return reject(ReasonInvalidFeed)
	}
	var envelope map[string]json.RawMessage
	if err := strictDecode(raw, &envelope); err != nil || envelope == nil || len(envelope) != 3 {
		return reject(ReasonInvalidFeed)
	}
	var version, source string
	var agents []json.RawMessage
	if !decodeString(envelope["feed_version"], &version) || version != SaaSFeedVersion ||
		!decodeString(envelope["source_feed"], &source) || !sourceFeed.MatchString(source) {
		return reject(ReasonInvalidFeed)
	}
	rawAgents, ok := envelope["agents"]
	if !ok || !bytes.HasPrefix(bytes.TrimSpace(rawAgents), []byte("[")) || json.Unmarshal(rawAgents, &agents) != nil {
		return reject(ReasonInvalidFeed)
	}
	if len(agents) > MaxFeedItems {
		return reject(ReasonTooManyItems)
	}
	out := Normalized{SourceFeed: source, Observations: []Observation{}, Quarantined: []Quarantined{}}
	seen := map[string]bool{}
	for _, item := range agents {
		obs, reason := normalizeSaaSAgent(item)
		if reason == "" && seen[obs.ExternalID] {
			reason = ReasonDuplicateItem
		}
		if reason != "" {
			out.Quarantined = append(out.Quarantined, Quarantined{Reason: reason, ItemSHA256: itemDigest(item)})
			continue
		}
		seen[obs.ExternalID] = true
		out.Observations = append(out.Observations, obs)
	}
	return out, nil
}

func normalizeSaaSAgent(raw json.RawMessage) (Observation, string) {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return Observation{}, ReasonInvalidField
	}
	f := &fieldCheck{fields: fields}
	obs := Observation{Kind: KindHTTPInventory, ExternalID: f.text("id", true), Name: f.text("name", true)}
	f.text("vendor", false)
	f.text("platform", false)
	f.textList("tools", 256)
	if f.reason != "" {
		return Observation{}, f.reason
	}
	return obs, ""
}

// SaaSAdapterSpec reports the SaaS adapter spec of c, if c is a SaaS inventory adapter.
func SaaSAdapterSpec(c Connector) (SaaSInventoryAdapterV1, bool) {
	a, ok := c.(*SaaSInventoryAdapter)
	if !ok || a == nil {
		return SaaSInventoryAdapterV1{}, false
	}
	return a.spec, true
}

// GateSaaSInventory wraps a ConnectorResolver so SaaS inventory adapters are resolved only
// while the agp.shadow.saas_inventory pack is on (a nil check means off). With it off a
// SaaS adapter's sync is the usual 404 and it is absent from the connector list; other
// connectors are unaffected.
func GateSaaSInventory(enabled func(context.Context) bool, resolve ConnectorResolver) ConnectorResolver {
	return func(ctx context.Context, tenantID string) ([]Connector, error) {
		if resolve == nil {
			return nil, nil
		}
		all, err := resolve(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if enabled != nil && enabled(ctx) {
			return all, nil
		}
		out := make([]Connector, 0, len(all))
		for _, c := range all {
			if _, saas := SaaSAdapterSpec(c); !saas {
				out = append(out, c)
			}
		}
		return out, nil
	}
}

const saasAdaptersPath = "/v1/shadow/saas-inventory/adapters"

// NewSaaSInventoryHandler mounts the read-only SaaS inventory API: one GET listing the
// tenant's adapter specs (no credentials). Sync goes through the shadow connector sync
// route. With agp.shadow or agp.shadow.saas_inventory off, and for every other method or
// path (edits, execute, invoke, webhook, tools), the answer is an indistinguishable 404.
func NewSaaSInventoryHandler(svc *Service, enabled func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) || enabled == nil || !enabled(r.Context()) ||
			r.Method != http.MethodGet || r.URL.Path != saasAdaptersPath {
			writeError(w, r, ErrNotFound)
			return
		}
		if !bodiless(w, r, svc, false) {
			return
		}
		items, err := svc.saasAdapters(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
}

func (s *Service) saasAdapters(ctx context.Context) ([]SaaSInventoryAdapterV1, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	all, err := s.tenantConnectors(ctx, scope)
	if err != nil {
		return nil, err
	}
	out := []SaaSInventoryAdapterV1{}
	for _, c := range all {
		if spec, ok := SaaSAdapterSpec(c); ok {
			out = append(out, spec)
		}
	}
	return out, nil
}
