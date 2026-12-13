// Package hybrid implements the data-plane side of the P5 hybrid split
//: the data-plane chart (deploy/helm/dataplane, customer-operated) pulls
// work from and pushes heartbeats to the SaaS control chart (deploy/helm/control) only over
// mandatory mutual TLS, and the payload-local option keeps object payload bytes in the
// customer-operated object store, syncing only the declared metadata fields named in
// the data-placement matrix. There is no plaintext fallback: every request in
// this package goes through requireMTLSClient, which refuses a non-https endpoint and any
// *http.Client whose transport does not carry a validated client certificate, a pinned CA
// pool (no system roots) and TLS 1.3 minimum with verification on (no InsecureSkipVerify) --
// whether that client came from NewMTLSClient or was handed in some other way. Everything in
// this package is standard library only (crypto/tls, net/http): Envoy, ClickHouse, SPIRE and
// Temporal appear only as chart/container concerns in this change, never as Go dependencies.
package hybrid

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ClientCertificate is the data-plane's mTLS identity for talking to control. Cert and Key
// are PEM-encoded and CACert is the PEM bundle the data plane trusts to verify the control
// plane's server certificate. All three are required.
type ClientCertificate struct {
	Cert   []byte
	Key    []byte
	CACert []byte
}

// ErrMTLSRequired is returned when a client certificate, its key or the CA bundle is
// missing or does not parse, when a *http.Client that reaches requireMTLSClient is not
// mTLS-configured, when an endpoint is not https://, or when a request fails a TLS/x509
// handshake or verification step. There is no plaintext fallback and no retry path for any
// of these: a caller that receives this error must not retry without correcting it.
var ErrMTLSRequired = errors.New("hybrid: mTLS client certificate required")

// mtlsTransport is an unexported marker type: requireMTLSClient
// accepts only a *http.Client whose Transport is exactly this type, which only
// NewMTLSClient in this package can construct. A caller outside this package cannot name
// this type, so it cannot hand-assemble a transport (a custom DialTLSContext/DialTLS that
// ignores TLSClientConfig entirely, or a RootCAs pointed at the system pool) that passes
// the gate: whatever *http.Transport it wraps is provably the one NewMTLSClient built.
type mtlsTransport struct {
	*http.Transport
}

// RoundTrip refuses every request whose URL is not https before anything is dialed (F23).
// requireMTLSClient checks the endpoint and that CheckRedirect is set,
// but an in-process caller can copy a genuine client and swap in a permissive CheckRedirect;
// this check in the transport itself means a followed redirect to http:// still never leaves
// the process in plaintext.
func (t *mtlsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host == "" {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		target := ""
		if req != nil && req.URL != nil {
			target = req.URL.Redacted()
		}
		return nil, fmt.Errorf("%w: request URL must be https://, got %q", ErrMTLSRequired, target)
	}
	return t.Transport.RoundTrip(req)
}

// refuseRedirect is the CheckRedirect NewMTLSClient installs: a 3xx
// response could point anywhere, including a plaintext http:// URL, and the standard
// library's default CheckRedirect (nil) would silently follow it and re-send the request
// body without mTLS. Returning an error here stops http.Client.Do before any request ever
// reaches the redirect target.
func refuseRedirect(*http.Request, []*http.Request) error {
	return fmt.Errorf("%w: redirects are refused on the control<->data-plane channel", ErrMTLSRequired)
}

// NewMTLSClient builds an http.Client that presents cert as its client identity and
// verifies the control plane's server certificate only against cert.CACert (no system root
// fallback, no InsecureSkipVerify, TLS 1.3 minimum). The returned client refuses every
// redirect and wraps its transport in the unexported mtlsTransport
// marker so requireMTLSClient can prove any client it is handed was
// really built here.
func NewMTLSClient(cert ClientCertificate, timeout time.Duration) (*http.Client, error) {
	if len(cert.Cert) == 0 || len(cert.Key) == 0 || len(cert.CACert) == 0 {
		return nil, ErrMTLSRequired
	}
	pair, err := tls.X509KeyPair(cert.Cert, cert.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: client certificate: %v", ErrMTLSRequired, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cert.CACert) {
		return nil, fmt.Errorf("%w: ca bundle does not parse", ErrMTLSRequired)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{pair},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		},
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     &mtlsTransport{Transport: transport},
		CheckRedirect: refuseRedirect,
	}, nil
}

// requireMTLSClient is the single fail-closed gate every exported call in this package runs
// before it does anything else:
// it refuses a non-https endpoint, any client that does not refuse redirects, and any client
// whose Transport is not the unexported mtlsTransport marker only NewMTLSClient can
// construct -- so a hand-built *http.Transport (a custom DialTLSContext that ignores
// TLSClientConfig entirely and dials plaintext, or RootCAs pointed at the system pool) is
// rejected outright, whatever its fields claim, because it can never be that marker type.
// The field-level checks below are then defense in depth against a mutated NewMTLSClient,
// not the primary defense against an external hand-built client.
func requireMTLSClient(client *http.Client, endpoint string) error {
	if client == nil {
		return fmt.Errorf("%w: no client", ErrMTLSRequired)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: endpoint must be an https:// URL, got %q", ErrMTLSRequired, endpoint)
	}
	if client.CheckRedirect == nil {
		return fmt.Errorf("%w: client must refuse redirects (CheckRedirect is nil)", ErrMTLSRequired)
	}
	wrapped, ok := client.Transport.(*mtlsTransport)
	if !ok || wrapped == nil || wrapped.Transport == nil {
		return fmt.Errorf("%w: client was not built by NewMTLSClient", ErrMTLSRequired)
	}
	transport := wrapped.Transport
	if transport.DialTLSContext != nil || transport.DialTLS != nil { //nolint:staticcheck // DialTLS is checked for defense in depth, not use
		return fmt.Errorf("%w: a custom TLS dialer is never permitted", ErrMTLSRequired)
	}
	cfg := transport.TLSClientConfig
	switch {
	case cfg == nil:
		return fmt.Errorf("%w: client is not mTLS-configured (no TLSClientConfig)", ErrMTLSRequired)
	case cfg.InsecureSkipVerify:
		return fmt.Errorf("%w: InsecureSkipVerify is never permitted", ErrMTLSRequired)
	case cfg.MinVersion < tls.VersionTLS13:
		return fmt.Errorf("%w: TLS 1.3 minimum is required", ErrMTLSRequired)
	case len(cfg.Certificates) == 0:
		return fmt.Errorf("%w: a client certificate is required", ErrMTLSRequired)
	case cfg.RootCAs == nil:
		return fmt.Errorf("%w: a pinned CA pool is required (no system roots)", ErrMTLSRequired)
	}
	return nil
}

// RequireMTLSClient is requireMTLSClient for the executor sub-package's result reporter
//: the same fail-closed gate, unchanged, for the same control channel.
func RequireMTLSClient(client *http.Client, endpoint string) error {
	return requireMTLSClient(client, endpoint)
}

// classifyTransportError distinguishes a terminal TLS/x509 failure (wrong CA, foreign
// client cert, expired or mismatched server certificate, TLS-version negotiation failure)
// from a transient one. TLS/x509 failures are never retryable: retrying a
// handshake control itself refused cannot succeed and only burns the bounded retry budget.
func classifyTransportError(err error) error {
	if errors.Is(err, ErrMTLSRequired) {
		// Already correctly classified (e.g. refuseRedirect's error, surfaced through
		// http.Client.Do wrapped in a *url.Error): preserve it rather than re-wrapping or
		// falling through to the string-matching heuristic below.
		return err
	}
	var certVerify *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	switch {
	case errors.As(err, &certVerify), errors.As(err, &unknownAuthority), errors.As(err, &hostnameErr),
		errors.As(err, &certInvalid), errors.As(err, &recordErr):
		return fmt.Errorf("%w: %v", ErrMTLSRequired, err)
	}
	// url.Error wraps the underlying dial/handshake error, and a TLS alert from the remote
	// side (e.g. "remote error: tls: bad certificate") is surfaced as a plain string, not a
	// typed Go error; check the rendered message for the same markers before falling back
	// to retryable.
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"tls:", "x509:", "certificate", "remote error"} {
		if strings.Contains(msg, marker) {
			return fmt.Errorf("%w: %v", ErrMTLSRequired, err)
		}
	}
	return fmt.Errorf("%w: %v", errRetryable, err)
}

// WorkItem is one unit of work control assigned to this data plane. Descriptor (the
// payload-free work definition: IDs and tenant-prefixed object keys only), ExpiresAt (the
// item's lease end) and PayloadRef are present only when control's item carries them
// (api/openapi/fragments/p5-hybrid.yaml). The descriptor is kept verbatim; the
// executor executes no item in this build.
type WorkItem struct {
	ID          string          `json:"id"`
	Capability  string          `json:"capability"`
	Environment string          `json:"environment"`
	IssuedAt    time.Time       `json:"issued_at"`
	Descriptor  json.RawMessage `json:"descriptor,omitempty"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	PayloadRef  string          `json:"payload_ref,omitempty"`
}

// ErrWorkItemMalformed is a pulled item that fails the strict decode: an unknown, duplicate or
// non-exact-case key, a missing required field or a null where a value is required.
var ErrWorkItemMalformed = errors.New("hybrid: work pull item malformed")

var (
	workItemRequired = []string{"id", "capability", "environment", "issued_at"}
	workItemOptional = []string{"descriptor", "expires_at", "payload_ref"}
)

// decodeWorkItems decodes the items array strictly: every item is an
// object holding exactly the required exact-case keys plus any of the optional ones, each once
// and non-null; anything else is ErrWorkItemMalformed, never a silently zero-valued field.
func decodeWorkItems(raw json.RawMessage) ([]WorkItem, error) {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || elems == nil {
		return nil, ErrWorkItemMalformed
	}
	out := make([]WorkItem, 0, len(elems))
	for _, e := range elems {
		if err := exactKeys(e); err != nil {
			return nil, err
		}
		var it WorkItem
		dec := json.NewDecoder(bytes.NewReader(e))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&it); err != nil {
			return nil, ErrWorkItemMalformed
		}
		if it.Descriptor != nil && (len(it.Descriptor) == 0 || it.Descriptor[0] != '{') {
			return nil, ErrWorkItemMalformed
		}
		out = append(out, it)
	}
	return out, nil
}

func exactKeys(raw []byte) error {
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, workItemRequired...), workItemOptional...) {
		allowed[k] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ErrWorkItemMalformed
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return ErrWorkItemMalformed
		}
		seen[key] = true
		var v json.RawMessage
		if err = dec.Decode(&v); err != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return ErrWorkItemMalformed
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return ErrWorkItemMalformed
	}
	for _, k := range workItemRequired {
		if !seen[k] {
			return ErrWorkItemMalformed
		}
	}
	return nil
}

// WorkPuller pulls the next batch of work for this data plane. Pull is safe to retry: a
// repeated pull that reuses the last-returned cursor must return the same items, never
// duplicate or silently drop them. Control (not this client) is the isolation boundary for
// the response: the client only ever advances its cursor after a successful pull.
type WorkPuller interface {
	Pull(ctx context.Context) ([]WorkItem, error)
}

// ErrWorkPullNotConfigured reports a puller missing a required field.
var ErrWorkPullNotConfigured = errors.New("hybrid: work puller not configured")

// ErrWorkPullFailed wraps a pull that exhausted its bounded retries.
var ErrWorkPullFailed = errors.New("hybrid: work pull failed")

// ErrWorkPullMalformedResponse is a presence-checked decode failure: a 200 response missing
// items or next_cursor is never silently treated as an empty batch or a reset cursor.
var ErrWorkPullMalformedResponse = errors.New("hybrid: work pull response missing items or next_cursor")

// HTTPWorkPuller pulls work over Client (built by NewMTLSClient in production; requireMTLSClient
// re-validates it on every call) from control's public HTTP work-pull endpoint. It is
// tenant-scoped: TenantID and DataplaneID travel in the request body per
// api/openapi/fragments/p5-hybrid.yaml, and control cross-checks them against the identity
// bound into the caller's mTLS client certificate (never trusting the body alone).
type HTTPWorkPuller struct {
	Client       *http.Client
	Endpoint     string
	TenantID     string
	DataplaneID  string
	MaxRetries   int
	RetryBackoff time.Duration

	mu     sync.Mutex
	cursor string
}

type workPullRequest struct {
	TenantID    string `json:"tenant_id"`
	DataplaneID string `json:"dataplane_id"`
	Cursor      string `json:"cursor"`
}

type workPullResponse struct {
	Items      []WorkItem `json:"items"`
	NextCursor string     `json:"next_cursor"`
}

// Pull requests the next batch. The Idempotency-Key header (api/openapi/fragments/p5-hybrid.yaml)
// is derived from the dataplane id and the cursor being advanced from, so every retry of one
// logical pull reuses the same key and a true replay of that key (control's responsibility)
// returns the same response instead of issuing the same work twice.
func (p *HTTPWorkPuller) Pull(ctx context.Context) ([]WorkItem, error) {
	if p.Client == nil || p.Endpoint == "" || p.TenantID == "" || p.DataplaneID == "" {
		return nil, ErrWorkPullNotConfigured
	}
	if err := requireMTLSClient(p.Client, p.Endpoint); err != nil {
		return nil, err
	}
	p.mu.Lock()
	cursor := p.cursor
	p.mu.Unlock()
	req := workPullRequest{TenantID: p.TenantID, DataplaneID: p.DataplaneID, Cursor: cursor}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	idempotencyKey := p.DataplaneID + ":" + cursor
	retries := p.MaxRetries
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			if err = sleepOrDone(ctx, p.RetryBackoff); err != nil {
				return nil, err
			}
		}
		resp, pullErr := p.doPull(ctx, body, idempotencyKey)
		if pullErr == nil {
			p.mu.Lock()
			p.cursor = resp.NextCursor
			p.mu.Unlock()
			return resp.Items, nil
		}
		lastErr = pullErr
		if !errors.Is(pullErr, errRetryable) {
			return nil, pullErr
		}
	}
	return nil, fmt.Errorf("%w: %v", ErrWorkPullFailed, lastErr)
}

func (p *HTTPWorkPuller) doPull(ctx context.Context, body []byte, idempotencyKey string) (workPullResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(body))
	if err != nil {
		return workPullResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Idempotency-Key", idempotencyKey)
	resp, err := p.Client.Do(httpReq)
	if err != nil {
		return workPullResponse{}, classifyTransportError(err)
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusOK:
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return workPullResponse{}, err
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			return workPullResponse{}, err
		}
		itemsRaw, hasItems := fields["items"]
		cursorRaw, hasCursor := fields["next_cursor"]
		if !hasItems || !hasCursor {
			return workPullResponse{}, ErrWorkPullMalformedResponse
		}
		var out workPullResponse
		if out.Items, err = decodeWorkItems(itemsRaw); err != nil {
			return workPullResponse{}, err
		}
		if err = json.Unmarshal(cursorRaw, &out.NextCursor); err != nil {
			return workPullResponse{}, err
		}
		return out, nil
	case resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests:
		return workPullResponse{}, fmt.Errorf("%w: status %d", errRetryable, resp.StatusCode)
	default:
		return workPullResponse{}, fmt.Errorf("hybrid: work pull: status %d", resp.StatusCode)
	}
}

// errRetryable marks an error as safe to retry (bounded, below).
var errRetryable = errors.New("hybrid: retryable")

func sleepOrDone(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
