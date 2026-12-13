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
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// Connector is the observe-only connector protocol. It has exactly three methods:
// Descriptor, Pull (read the feed) and Normalize (turn it into observations). There is no
// execute, invoke or write method, and TestConnectorInterfaceHasNoExecute pins that set
// by reflection, so adding one fails the build's tests.
type Connector interface {
	Descriptor() ShadowConnectorV1
	Pull(ctx context.Context) (Feed, error)
	Normalize(feed Feed) (Normalized, error)
}

var (
	_ Connector = (*RecordedConnector)(nil)
	_ Connector = (*HTTPSConnector)(nil)
)

// --- recorded feeds ---------------------------------------------------------------------

// RecordedConnector replays a recorded feed (fixtures and default CI). It never touches the
// network.
type RecordedConnector struct {
	desc ShadowConnectorV1
	raw  []byte
}

func NewRecordedConnector(desc ShadowConnectorV1, raw []byte) (*RecordedConnector, error) {
	if err := desc.Validate(); err != nil {
		return nil, err
	}
	return &RecordedConnector{desc: desc, raw: append([]byte(nil), raw...)}, nil
}

func (c *RecordedConnector) Descriptor() ShadowConnectorV1 { return c.desc }

func (c *RecordedConnector) Pull(context.Context) (Feed, error) {
	return Feed{Raw: append([]byte(nil), c.raw...), Transport: TransportRecorded}, nil
}

func (c *RecordedConnector) Normalize(feed Feed) (Normalized, error) {
	return NormalizeFeed(c.desc.Kind, feed.Raw)
}

// --- authenticated HTTPS feeds ----------------------------------------------------------

// HTTPSConfig is operator configuration for live connectors.
type HTTPSConfig struct {
	// Secrets resolves ShadowConnectorV1.AuthRef to the bearer credential.
	Secrets secrets.SecretProvider
	// RootCAs verifies the feed's server certificate; nil means the system roots.
	RootCAs *x509.CertPool
	// AllowedHosts is the operator allowlist of feed host names (SSRF guard); required.
	AllowedHosts []string
	Timeout      time.Duration
	// MaxAttempts bounds retries of the idempotent GET on transport errors, 429 and 5xx.
	MaxAttempts int
}

// HTTPSConnector pulls an inventory feed over verified HTTPS with a bearer credential
// resolved through the SecretProvider. Its transport refuses every method but GET, it
// never follows redirects, and every authentication or certificate failure fails closed
// with ErrAuthenticationRequired.
type HTTPSConnector struct {
	desc     ShadowConnectorV1
	endpoint string
	secrets  secrets.SecretProvider
	client   *http.Client
	attempts int
}

func NewHTTPSConnector(desc ShadowConnectorV1, cfg HTTPSConfig) (*HTTPSConnector, error) {
	if err := desc.Validate(); err != nil {
		return nil, err
	}
	endpoint, _ := endpointURL(desc.Endpoint)
	if cfg.Secrets == nil || !hostAllowed(endpoint.Hostname(), cfg.AllowedHosts) {
		return nil, ErrInvalid
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > time.Minute {
		timeout = 30 * time.Second
	}
	attempts := cfg.MaxAttempts
	if attempts <= 0 || attempts > 5 {
		attempts = 3
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	}
	client := &http.Client{
		Transport: observeOnlyTransport{base: transport},
		Timeout:   timeout,
		// Never follow a redirect: the credential stays on the allowlisted host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &HTTPSConnector{desc: desc, endpoint: endpoint.String(), secrets: cfg.Secrets, client: client, attempts: attempts}, nil
}

func hostAllowed(host string, allowed []string) bool {
	for _, candidate := range allowed {
		if candidate != "" && strings.EqualFold(host, candidate) {
			return true
		}
	}
	return false
}

func (c *HTTPSConnector) Descriptor() ShadowConnectorV1 { return c.desc }

func (c *HTTPSConnector) Normalize(feed Feed) (Normalized, error) {
	return NormalizeFeed(c.desc.Kind, feed.Raw)
}

// Pull resolves the credential first (a missing credential never reaches the network),
// then GETs the feed with bounded retries of transport errors, 429 and 5xx only.
func (c *HTTPSConnector) Pull(ctx context.Context) (Feed, error) {
	token, err := c.credential(ctx)
	if err != nil {
		return Feed{}, err
	}
	for attempt := 1; ; attempt++ {
		feed, retry, err := c.pullOnce(ctx, token)
		if err == nil || !retry || attempt >= c.attempts {
			return feed, err
		}
		select {
		case <-ctx.Done():
			return Feed{}, ErrUnavailable
		case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
		}
	}
}

func (c *HTTPSConnector) credential(ctx context.Context) (token string, err error) {
	defer func() {
		// A misbehaving provider (for example a typed nil) fails closed.
		if recover() != nil {
			token, err = "", ErrAuthenticationRequired
		}
	}()
	raw, err := c.secrets.Get(ctx, c.desc.AuthRef)
	if err != nil {
		return "", ErrAuthenticationRequired
	}
	value := string(bytes.TrimSpace(raw))
	if len(value) < 16 || len(value) > 4096 {
		return "", ErrAuthenticationRequired
	}
	for _, r := range value {
		if r <= 0x20 || r >= 0x7f {
			return "", ErrAuthenticationRequired
		}
	}
	return value, nil
}

func (c *HTTPSConnector) pullOnce(ctx context.Context, token string) (Feed, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return Feed{}, false, ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, ErrObserveOnly):
			return Feed{}, false, ErrObserveOnly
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxFeedBytes+1))
	if err != nil {
		return Feed{}, true, ErrUnavailable
	}
	if len(raw) > MaxFeedBytes {
		return Feed{}, false, ErrInvalidFeed
	}
	peer := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	return Feed{Raw: raw, Transport: TransportHTTPS, TLSVersion: strings.ReplaceAll(tls.VersionName(resp.TLS.Version), " ", ""),
		PeerSHA256: hex.EncodeToString(peer[:])}, false, nil
}

// tlsAuthFailure reports certificate and handshake failures: an unverifiable, expired or
// mismatched server certificate, a TLS alert, or a peer that does not speak TLS.
func tlsAuthFailure(err error) bool {
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	return errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) ||
		errors.As(err, &record) || errors.As(err, &alert) || strings.Contains(err.Error(), "tls: ") ||
		// net/http reports a plain-HTTP peer on an https URL with this fixed message.
		strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

// observeOnlyTransport is the only transport a connector uses. It refuses every HTTP
// method except GET before the request leaves the process.
type observeOnlyTransport struct {
	base http.RoundTripper
}

func (t observeOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.Body != nil && req.Body != http.NoBody {
		return nil, ErrObserveOnly
	}
	return t.base.RoundTrip(req)
}

// --- normalization ----------------------------------------------------------------------

// NormalizeFeed parses one feed envelope for a connector kind. The envelope is strict
// (exactly feed_version, kind, source_feed and items; no duplicate keys; bounded size and
// item count) and any envelope problem rejects the whole feed with ErrInvalidFeed and one
// quarantine entry. Items are validated per kind: a poison item is quarantined with a
// sanitized reason and the rest of the feed still normalizes. Unknown item fields are
// dropped, never stored.
func NormalizeFeed(kind string, raw []byte) (Normalized, error) {
	return NormalizeEnvelope(kind, raw, func(item json.RawMessage) (Observation, string) { return normalizeItem(kind, item) })
}

var unusualSignals = map[string]bool{"unused_key": true, "broad_scope": true, "new_external_access": true, "interactive_login": true, "dormant_reactivated": true}

func normalizeItem(kind string, raw json.RawMessage) (Observation, string) {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return Observation{}, ReasonInvalidField
	}
	f := &fieldCheck{fields: fields}
	obs := Observation{Kind: kind}
	switch kind {
	case KindCloudAgent:
		obs.ExternalID = f.text("resource_id", true)
		obs.Name = f.text("display_name", true)
		f.text("service", true)
		f.text("region", false)
	case KindUnusualSA:
		obs.ExternalID = f.text("principal", true)
		obs.Name = obs.ExternalID
		if signal := f.text("signal", true); f.reason == "" && !unusualSignals[signal] {
			f.fail(ReasonInvalidField)
		}
		f.text("project", false)
	case KindMCPList:
		obs.ExternalID = f.text("server_id", true)
		obs.Name = f.text("name", true)
		f.serverURL("url")
		f.textList("tools", 256)
	case KindHTTPInventory:
		obs.ExternalID = f.text("external_id", true)
		obs.Name = f.text("name", true)
	default:
		return Observation{}, ReasonKindMismatch
	}
	if f.reason != "" {
		return Observation{}, f.reason
	}
	return obs, ""
}

// fieldCheck carries the first failure; later checks are no-ops once one failed.
type fieldCheck struct {
	fields map[string]json.RawMessage
	reason string
}

func (c *fieldCheck) fail(reason string) {
	if c.reason == "" {
		c.reason = reason
	}
}

func (c *fieldCheck) text(name string, required bool) string {
	raw, ok := c.fields[name]
	if !ok {
		if required {
			c.fail(ReasonMissingField)
		}
		return ""
	}
	var value string
	if !decodeString(raw, &value) {
		c.fail(ReasonInvalidField)
		return ""
	}
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > 256 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		c.fail(ReasonInvalidField)
		return ""
	}
	if keyLeak.MatchString(value) {
		c.fail(ReasonCredentialLikeContent)
		return ""
	}
	return value
}

func (c *fieldCheck) serverURL(name string) {
	raw, ok := c.fields[name]
	if !ok {
		c.fail(ReasonMissingField)
		return
	}
	var value string
	if !decodeString(raw, &value) {
		c.fail(ReasonInvalidField)
		return
	}
	u, err := url.Parse(value)
	switch {
	case err != nil:
		c.fail(ReasonInvalidField)
	case u.User != nil || keyLeak.MatchString(u.RawQuery) || keyLeak.MatchString(value):
		c.fail(ReasonCredentialLikeContent)
	case u.Scheme != "https" || u.Hostname() == "" || len(value) > 2048:
		c.fail(ReasonInvalidField)
	}
}

func (c *fieldCheck) textList(name string, max int) {
	raw, ok := c.fields[name]
	if !ok {
		return
	}
	var values []json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) || json.Unmarshal(raw, &values) != nil || len(values) > max {
		c.fail(ReasonInvalidField)
		return
	}
	for _, value := range values {
		sub := &fieldCheck{fields: map[string]json.RawMessage{"v": value}}
		sub.text("v", true)
		if sub.reason != "" {
			c.fail(sub.reason)
			return
		}
	}
}

func decodeString(raw json.RawMessage, into *string) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '"' && json.Unmarshal(trimmed, into) == nil
}

func strictDecode(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// duplicateKeys walks the JSON token stream and reports any object with a repeated key
// (encoding/json would silently keep the last one). Unparseable input also reports true.
func duplicateKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return false
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				key, isString := keyTok.(string)
				if err != nil || !isString || keys[key] {
					return true
				}
				keys[key] = true
				if walk() {
					return true
				}
			}
		case '[':
			for dec.More() {
				if walk() {
					return true
				}
			}
		}
		_, err = dec.Token()
		return err != nil
	}
	return walk()
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func itemDigest(raw json.RawMessage) string {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return digest(raw)
	}
	return digest(compact.Bytes())
}
