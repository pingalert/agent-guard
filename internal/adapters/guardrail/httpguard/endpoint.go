// Package httpguard holds the guardrail adapters over HTTP: the generic guardrail contract
// (contract.go), which an operator-run classifier such as a Prompt Guard 2 sidecar answers, and Azure AI Content
// Safety Prompt Shields over its REST API (promptshields.go). Both implement guardrail.Guardrail: the
// caller runs them under guardrail.Run, whose deadline and fail mode (closed by default) decide a failure.
//
// Every failure is an error of this package with a fixed text: never the endpoint, the key, a segment or the
// server's answer. Reason names its class from a closed set, for the caller's log line. Neither adapter logs.
// Neither ever answers guardrail.ErrNotEntitled: a tenant's entitlement is the caller's concern, and a 404 is a
// failure like any other status but 200.
//
// Build each adapter once (per gateway, or per tenant and cached) and share it: it holds its own connection pool, so
// one built per call would leak connections.
package httpguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// MaxSegments bounds the segments of one Inspect (the Tool Gateway sends at most 16 of one kind).
const MaxSegments = 16

// maxKeyBytes bounds the credential the secret provider gives.
const maxKeyBytes = 512

var (
	// ErrConfig: the endpoint configuration is refused (scheme, URL shape, egress, credential reference).
	ErrConfig = errors.New("httpguard: endpoint configuration refused")

	errRequest           = errors.New("httpguard: request refused before sending")
	errCredential        = errors.New("httpguard: credential unavailable")
	errCredentialRefused = errors.New("httpguard: guardrail refused the credential")
	errThrottled         = errors.New("httpguard: guardrail throttled the request")
	errTransport         = errors.New("httpguard: guardrail unreachable")
	errStatus            = errors.New("httpguard: guardrail answered other than 200")
	errAnswer            = errors.New("httpguard: guardrail answer refused")
)

// Reason is the class of an error an adapter's Inspect returned, for the caller's log line: request,
// credential_unavailable, credential_refused, throttled, status, transport or answer; unknown for any other error.
// It never holds the error's text.
func Reason(err error) string {
	switch {
	case errors.Is(err, errRequest):
		return "request"
	case errors.Is(err, errCredential):
		return "credential_unavailable"
	case errors.Is(err, errCredentialRefused):
		return "credential_refused"
	case errors.Is(err, errThrottled):
		return "throttled"
	case errors.Is(err, errStatus):
		return "status"
	case errors.Is(err, errTransport):
		return "transport"
	case errors.Is(err, errAnswer):
		return "answer"
	}
	return "unknown"
}

// Endpoint is where an adapter posts: operator configuration, never request input.
type Endpoint struct {
	// URL is absolute, with a host and no user info, query or fragment: https, or http with PlainHTTP and no KeyRef.
	URL string
	// PlainHTTP admits an http URL: local and ci only (the caller decides; tool-gw's plainHTTPEnvironment).
	PlainHTTP bool
	// Egress, when set, must permit URL (netutil Permit, at construction) and checks every address dialled
	// (DialControl), so a name rebound to a private, loopback or metadata address is refused. Without it, every
	// address dialled still passes dialGuard (no link-local, metadata, unspecified or multicast address).
	Egress *netutil.AllowList
	// Secrets resolves KeyRef at the start of every Inspect; KeyRef "" sends no credential.
	Secrets secrets.SecretProvider
	KeyRef  string
	// RootCAs verifies the server; nil is the system roots.
	RootCAs *x509.CertPool

	// testDial replaces the guarded dialer and testResolve rewrites the address before it (package tests only:
	// httptest listens on loopback, which DialControl refuses by design).
	testDial    func(ctx context.Context, network, addr string) (net.Conn, error)
	testResolve func(addr string) string
}

// check validates the endpoint: the URL shape, the scheme, the egress rule and the credential reference. A key is
// never sent over http.
func (e Endpoint) check() error {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return ErrConfig
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !e.PlainHTTP) {
		return ErrConfig
	}
	if u.Scheme == "http" && e.KeyRef != "" {
		return ErrConfig
	}
	if e.Egress != nil && e.Egress.Permit(e.URL) != nil {
		return ErrConfig
	}
	if e.KeyRef != "" && e.Secrets == nil {
		return ErrConfig
	}
	return nil
}

// awsMetadataV6 is AWS's IPv6 instance metadata address: a unique local address, which dialGuard otherwise admits.
var awsMetadataV6 = netip.MustParseAddr("fd00:ec2::254")

// dialGuard checks every address dialled when the endpoint has no allow-list (an in-cluster sidecar, spec O4):
// private and loopback addresses stay reachable, but link-local addresses (cloud instance metadata answers at
// 169.254.169.254), AWS's IPv6 metadata address, unspecified and multicast addresses are refused before connecting.
func dialGuard(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errTransport
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errTransport
	}
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || ip == awsMetadataV6 {
		return errTransport
	}
	return nil
}

// client never follows a redirect, never uses an environment proxy, and checks every address dialled: through the
// egress allow-list when set, else through dialGuard.
func (e Endpoint) client() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: dialGuard}
	if e.Egress != nil {
		dialer.Control = e.Egress.DialControl
	}
	resolve := e.testResolve
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if resolve != nil {
			addr = resolve(addr)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	if e.testDial != nil {
		dial = e.testDial
	}
	return &http.Client{
		Timeout:       guardrail.MaxTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            dial,
			TLSClientConfig:        &tls.Config{RootCAs: e.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  guardrail.MaxTimeout,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 64 << 10,
			MaxIdleConnsPerHost:    4,
			IdleConnTimeout:        90 * time.Second,
		},
	}
}

// key resolves the credential: "" when KeyRef is "", else 1 to 512 visible ASCII bytes (no space or control byte, so
// it cannot split a header). Each Inspect calls it once, at its start, so a rotated key is used by the next Inspect.
func (e Endpoint) key(ctx context.Context) (string, error) {
	if e.KeyRef == "" {
		return "", nil
	}
	raw, err := e.Secrets.Get(ctx, e.KeyRef)
	if err != nil || len(raw) == 0 || len(raw) > maxKeyBytes {
		return "", errCredential
	}
	for _, b := range raw {
		if b < 0x21 || b > 0x7e {
			return "", errCredential
		}
	}
	return string(raw), nil
}

// post sends body to target with the header named authHeader carrying the credential (value prefix + key), and
// returns the answer's body: a 200 with a JSON media type and at most limit bytes, else an error.
func post(ctx context.Context, client *http.Client, target string, body []byte, authHeader, prefix, key string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, errRequest
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if key != "" {
		req.Header.Set(authHeader, prefix+key)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errTransport
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, statusError(res.StatusCode)
	}
	if media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return nil, errAnswer
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, readError(ctx, err)
	}
	// A body that ends cleanly after the caller's context has ended, and is not even valid JSON, is a body the
	// deadline cut: the transport may report it as a clean end. The guardrail did not answer in time (transport),
	// whatever the bytes are. A whole JSON value read late is a complete answer and is judged as any other.
	if ctx.Err() != nil && !json.Valid(raw) {
		return nil, errTransport
	}
	if int64(len(raw)) > limit {
		return nil, errAnswer
	}
	return raw, nil
}

// readError classes a failed read of the answer: transport when a deadline cut it short (a stall after the headers:
// the guardrail did not answer in time), whether it is the caller's context, a deadline error from the client or a
// network timeout; else answer (a connection cut early, which is not a deadline).
func readError(ctx context.Context, err error) error {
	var timeout net.Error
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return errTransport
	}
	return errAnswer
}

// statusError classes a status other than 200: a refused key (401, 403), throttling (429), or any other status.
func statusError(code int) error {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errCredentialRefused
	case http.StatusTooManyRequests:
		return errThrottled
	}
	return errStatus
}
