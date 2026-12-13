package shadow

// the vendor-neutral kit a vendor registry connector is built from. A guarded read-only
// HTTP client (the SaaS adapter's egress, TLS, timeout, redirect and size guards plus a per-route allow-list), one
// bounded request loop with the shared status mapping, strict decoding, the envelope normaliser with a pluggable item
// step, the text rule of every stored field, and the KindBuilder extension point through which a connector kind
// implemented outside this package is built. Nothing here names a vendor: each vendor package supplies its routes,
// its request signing and its item step.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	guardedAttempts   = 3
	maxRetryAfter     = 5 * time.Second
	guardedHeaderMax  = 64 << 10
	guardedDialTimout = 10 * time.Second
)

// Route is one request shape a guarded vendor client may send. Every request must match one route.
type Route struct {
	Method      string         // http.MethodGet or http.MethodPost
	Host        string         // exact lower-case host name; the URL must be https with no explicit port, req.Host empty
	Path        *regexp.Regexp // anchored, matched against URL.EscapedPath()
	QueryKeys   []string       // allowed query keys; empty means no query
	ContentType string         // required media type of a body ("" means no body)
	MaxBody     int64          // body bound, 0 for none
	DenyHeaders []string       // headers that must be absent (canonical form)
}

// GuardedClientConfig configures NewGuardedClient.
type GuardedClientConfig struct {
	Egress  *netutil.AllowList // required
	RootCAs *x509.CertPool     // nil: system roots
	Timeout time.Duration      // default and maximum as the SaaS adapter (15 s, 1 m)
	Routes  []Route            // required, at least one
	// Dial replaces the egress-guarded dialer. Tests only: production code leaves it nil.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve rewrites the dial address; the guarded dialer and DialControl still run. Tests only.
	Resolve func(addr string) string
	// Transport replaces the network transport (recorded mode: an in-process RoundTripper). Routes still apply.
	Transport http.RoundTripper
}

// routeTransport admits a request only when it matches one route and its URL passes the allow-list, before any byte
// leaves the process.
type routeTransport struct {
	routes   []Route
	egress   *netutil.AllowList
	base     http.RoundTripper
	recorded bool
}

// NewGuardedClient builds the SaaS adapter's transport (no proxy, TLS 1.2+, Control: egress.DialControl, no
// redirects, header and handshake timeouts, 64 KiB headers, no compression) wrapped in a routeTransport that refuses
// (ErrObserveOnly) any request matching no Route, and checks egress.Permit on every request URL (ErrEgressNotAllowed).
func NewGuardedClient(cfg GuardedClientConfig) (*http.Client, error) {
	if cfg.Egress == nil || len(cfg.Routes) == 0 {
		return nil, ErrInvalid
	}
	routes := make([]Route, 0, len(cfg.Routes))
	for _, r := range cfg.Routes {
		if (r.Method != http.MethodGet && r.Method != http.MethodPost) || r.Host == "" || r.Host != strings.ToLower(r.Host) ||
			strings.Contains(r.Host, ":") || r.Path == nil || (r.ContentType == "") != (r.MaxBody == 0) || r.MaxBody < 0 {
			return nil, ErrInvalid
		}
		routes = append(routes, r)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSaaSTimeout
	} else if timeout > maxSaaSTimeout {
		timeout = maxSaaSTimeout
	}
	base := cfg.Transport
	if base == nil {
		guarded := &net.Dialer{Timeout: guardedDialTimout, Control: cfg.Egress.DialControl}
		resolve := cfg.Resolve
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if resolve != nil {
				addr = resolve(addr)
			}
			return guarded.DialContext(ctx, network, addr)
		}
		if cfg.Dial != nil {
			dial = cfg.Dial
		}
		base = &http.Transport{
			Proxy:                  nil,
			DialContext:            dial,
			TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    guardedDialTimout,
			ResponseHeaderTimeout:  timeout,
			DisableCompression:     true,
			MaxIdleConns:           2,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: guardedHeaderMax,
		}
	}
	return &http.Client{
		Transport: &routeTransport{routes: routes, egress: cfg.Egress, base: base, recorded: cfg.Transport != nil},
		Timeout:   timeout,
		// Never follow a redirect: a signed request stays on its route and a 3xx fails closed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (t *routeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.admits(req) {
		closeBody(req)
		return nil, ErrObserveOnly
	}
	if t.egress.Permit(req.URL.String()) != nil {
		closeBody(req)
		return nil, ErrEgressNotAllowed
	}
	return t.base.RoundTrip(req)
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

func (t *routeTransport) admits(req *http.Request) bool {
	u := req.URL
	if u == nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || req.Host != "" || u.Port() != "" ||
		strings.Contains(u.Host, ":") {
		return false
	}
	for _, r := range t.routes {
		if r.matches(req) {
			return true
		}
	}
	return false
}

func (r Route) matches(req *http.Request) bool {
	u := req.URL
	if req.Method != r.Method || u.Host != r.Host || !r.Path.MatchString(u.EscapedPath()) {
		return false
	}
	if u.RawQuery != "" || u.ForceQuery {
		if len(r.QueryKeys) == 0 {
			return false
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return false
		}
		for key := range q {
			if !containsString(r.QueryKeys, key) {
				return false
			}
		}
	}
	for _, h := range r.DenyHeaders {
		if len(req.Header.Values(h)) > 0 {
			return false
		}
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	if r.ContentType == "" {
		return !hasBody && req.ContentLength == 0 && req.Header.Get("Content-Type") == ""
	}
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	return err == nil && media == r.ContentType && req.ContentLength >= 0 && req.ContentLength <= r.MaxBody &&
		(hasBody || req.ContentLength == 0)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Response is one successful guarded response.
type Response struct {
	Body       []byte
	TLSVersion string // "" for a recorded transport
	PeerSHA256 string
}

// Do sends one request built by build (called again for each attempt, so a signer re-signs) with up to 3 attempts,
// mapping outcomes per Failure Modes; maxBytes bounds the body (at most MaxFeedBytes) whatever Content-Length says.
// sleep is the wait between attempts (time-based in production, recorded in tests).
func Do(ctx context.Context, client *http.Client, build func() (*http.Request, error), maxBytes int64,
	sleep func(context.Context, time.Duration) error) (Response, error) {
	if client == nil || build == nil {
		return Response{}, ErrInvalid
	}
	if maxBytes <= 0 || maxBytes > MaxFeedBytes {
		maxBytes = MaxFeedBytes
	}
	if sleep == nil {
		sleep = sleepContext
	}
	rt, _ := client.Transport.(*routeTransport)
	recorded := rt != nil && rt.recorded
	for attempt := 1; ; attempt++ {
		req, err := build()
		if err != nil {
			return Response{}, sentinel(err)
		}
		resp, wait, retry, err := doOnce(ctx, client, req.WithContext(ctx), maxBytes, recorded, attempt)
		if err == nil {
			return resp, nil
		}
		if !retry || attempt >= guardedAttempts {
			return Response{}, err
		}
		if sleep(ctx, wait) != nil {
			return Response{}, ErrUnavailable
		}
	}
}

// sentinel keeps a package sentinel and turns anything else into ErrInvalid, so no caller's detail is surfaced.
func sentinel(err error) error {
	for _, known := range []error{ErrAuthenticationRequired, ErrInvalidFeed, ErrObserveOnly, ErrEgressNotAllowed, ErrEgressBlocked,
		ErrUnavailable, ErrInvalid} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrInvalid
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// doOnce sends one attempt. It returns the response, or the error with whether (and after what wait) to retry.
func doOnce(ctx context.Context, client *http.Client, req *http.Request, maxBytes int64, recorded bool, attempt int) (Response, time.Duration, bool, error) {
	backoff := time.Duration(attempt) * 200 * time.Millisecond
	resp, err := client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrObserveOnly):
			return Response{}, 0, false, ErrObserveOnly
		case errors.Is(err, ErrEgressNotAllowed):
			return Response{}, 0, false, ErrEgressNotAllowed
		case errors.Is(err, netutil.ErrAddressBlocked) || errors.Is(err, netutil.ErrUnparseable):
			return Response{}, 0, false, ErrEgressBlocked
		case tlsAuthFailure(err):
			return Response{}, 0, false, ErrAuthenticationRequired
		case ctx.Err() != nil:
			return Response{}, 0, false, ErrUnavailable
		default:
			return Response{}, backoff, true, ErrUnavailable
		}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return Response{}, 0, false, ErrAuthenticationRequired // final: a refused credential is not retried
	case resp.StatusCode == http.StatusTooManyRequests:
		wait, ok := RetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return Response{}, wait, ok, ErrUnavailable
	case resp.StatusCode >= 500:
		return Response{}, backoff, true, ErrUnavailable
	case resp.StatusCode != http.StatusOK:
		// Redirects and every other status fail closed.
		return Response{}, 0, false, ErrInvalidFeed
	}
	if !recorded && (resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0) {
		return Response{}, 0, false, ErrAuthenticationRequired
	}
	if media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return Response{}, 0, false, ErrInvalidFeed
	}
	if resp.ContentLength > maxBytes {
		return Response{}, 0, false, ErrInvalidFeed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return Response{}, 0, false, ErrUnavailable
	}
	if int64(len(raw)) > maxBytes {
		return Response{}, 0, false, ErrInvalidFeed
	}
	out := Response{Body: raw}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		peer := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		out.TLSVersion = strings.ReplaceAll(tls.VersionName(resp.TLS.Version), " ", "")
		out.PeerSHA256 = hex.EncodeToString(peer[:])
	}
	return out, 0, false, nil
}

// RetryAfter parses a Retry-After value: integer seconds or an HTTP date relative to now; ok only for 0 to 5 s.
func RetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if value[0] >= '0' && value[0] <= '9' {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || time.Duration(n)*time.Second > maxRetryAfter {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	}
	at, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	d := at.Sub(now)
	if d < 0 {
		d = 0
	}
	if d > maxRetryAfter {
		return 0, false
	}
	return d, true
}

// DecodeStrict decodes one JSON value: valid UTF-8, no duplicate keys (duplicateKeys), nothing after it; else
// ErrInvalidFeed.
func DecodeStrict(raw []byte, into any) error {
	if !utf8.Valid(raw) || duplicateKeys(raw) || strictDecode(raw, into) != nil {
		return ErrInvalidFeed
	}
	return nil
}

// ItemNormalizer turns one raw item into an observation or a quarantine reason.
type ItemNormalizer func(raw json.RawMessage) (Observation, string)

// NormalizeEnvelope is NormalizeFeed's envelope logic with the item step supplied (NormalizeFeed calls it with
// normalizeItem bound to its kind); behaviour of the existing kinds is byte-for-byte unchanged. The envelope is strict
// (exactly feed_version, kind, source_feed and items; no duplicate keys; bounded size and item count) and any envelope
// problem rejects the whole feed with ErrInvalidFeed and one quarantine entry; a poison item is quarantined with a
// sanitized reason and the rest of the feed still normalizes.
func NormalizeEnvelope(kind string, raw []byte, item ItemNormalizer) (Normalized, error) {
	reject := func(reason string) (Normalized, error) {
		return Normalized{Quarantined: []Quarantined{{Reason: reason, ItemSHA256: digest(raw)}}}, ErrInvalidFeed
	}
	if len(raw) > MaxFeedBytes || !utf8.Valid(raw) || duplicateKeys(raw) {
		return reject(ReasonInvalidFeed)
	}
	var envelope map[string]json.RawMessage
	if err := strictDecode(raw, &envelope); err != nil || envelope == nil || len(envelope) != 4 {
		return reject(ReasonInvalidFeed)
	}
	var version, feedKind, source string
	var items []json.RawMessage
	if !decodeString(envelope["feed_version"], &version) || version != FeedVersion ||
		!decodeString(envelope["kind"], &feedKind) || !decodeString(envelope["source_feed"], &source) || !sourceFeed.MatchString(source) {
		return reject(ReasonInvalidFeed)
	}
	rawItems, ok := envelope["items"]
	if !ok || !bytes.HasPrefix(bytes.TrimSpace(rawItems), []byte("[")) || json.Unmarshal(rawItems, &items) != nil {
		return reject(ReasonInvalidFeed)
	}
	if !kinds[kind] || feedKind != kind || item == nil {
		return reject(ReasonKindMismatch)
	}
	if len(items) > MaxFeedItems {
		return reject(ReasonTooManyItems)
	}
	out := Normalized{SourceFeed: source, Observations: []Observation{}, Quarantined: []Quarantined{}}
	seen := map[string]bool{}
	for _, raw := range items {
		obs, reason := item(raw)
		if reason == "" && seen[obs.ExternalID] {
			reason = ReasonDuplicateItem
		}
		if reason != "" {
			out.Quarantined = append(out.Quarantined, Quarantined{Reason: reason, ItemSHA256: itemDigest(raw)})
			continue
		}
		seen[obs.ExternalID] = true
		out.Observations = append(out.Observations, obs)
	}
	return out, nil
}

// TextReason is fieldCheck.text's rule for one decoded string: "" if acceptable, else ReasonInvalidField or
// ReasonCredentialLikeContent. The value is judged after trimming surrounding space, as fieldCheck.text stores it.
func TextReason(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > 256 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return ReasonInvalidField
	}
	if keyLeak.MatchString(value) {
		return ReasonCredentialLikeContent
	}
	return ""
}

// KindBuilder builds a registry row of a kind implemented outside this package.
type KindBuilder struct {
	Kind  string
	Build func(c ConnectorConfig, rt RegistryRuntime) (Connector, error)
}
