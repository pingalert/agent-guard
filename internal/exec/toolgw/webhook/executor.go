// Package webhook is the Tool Gateway webhook executor: it performs a
// live tool call by sending an HMAC-signed callback to the customer's executor.
//
// It is reached only through toolgw.RegisterExecutor (register.go), so the gateway's
// order is untouched: authn -> limiter -> capability -> kill -> OPA -> kill re-check ->
// observe -> pre-execute reservation (audit row keyed by the envelope idempotency key) ->
// Execute.
// A denied, dry-run or already-reserved call never reaches this package.
//
// Per call, Execute:
//
//  1. checks the call against the authenticated tenant, refuses dry runs and unsafe names;
//  2. fails closed with ErrCircuitOpen while the (tenant, capability) breaker is open;
//  3. resolves the executor URL and the signing key through the gateway-bound P0
//     SecretProvider (toolgw.Call.Secret) on every call — never cached, so rotation is a
//     provider write — and refuses any URL that is not https to an allowlisted host:port
//     (the one exception is the local demo's plain-HTTP mode, see Config.AllowPlainHTTP);
//  4. gives the call its credential through the credential broker (mint.go, exchange.go, lease.go): a
//     token minted for this call by an RFC 8693 token exchange, a secret Vault leases for this call (
//     revoked once the call is over), or the static label of a standing credential the executor holds itself;
//     a failed mint fails the call before anything is sent, and a minted credential is never sent to a
//     plain-HTTP executor;
//  5. POSTs the signed callback with a per-attempt timeout, retrying only per retry.go.
//
// The gateway asks CredentialMode before the call's allowed row, so the decision rows record the mode.
//
// The URL, key, minted token, signature, nonce and response body are never logged; errors returned to
// the gateway are fixed sentinels (mapped to 503) that carry none of them. The gateway
// sanitizes the output and scrubs every secret value it handed out before anything is
// model-visible, and owns the audit + outbox records for the call.
package webhook

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	// DefaultTimeout is the per-attempt timeout.
	DefaultTimeout = 10 * time.Second
	// MaxTimeout caps the per-attempt timeout.
	MaxTimeout = 30 * time.Second
	// DefaultMaxAttempts is the default attempt budget (first attempt included).
	DefaultMaxAttempts = 3

	maxResponseBytes = 1 << 20
	userAgent        = "agent-guard-tool-gw/webhook-v1"
)

var (
	// ErrURLNotAllowed: the executor URL is not https to an allowlisted host:port, or the
	// destination address is blocked (SSRF guard). Nothing is sent.
	ErrURLNotAllowed = errors.New("webhook: executor url not allowed")
	// ErrTenantMismatch: the call's tenant is not the authenticated tenant.
	ErrTenantMismatch = errors.New("webhook: tenant mismatch")
	// ErrDryRun: dry runs never leave the gateway.
	ErrDryRun = errors.New("webhook: dry run is never delivered")
	// ErrInvalidCall: missing idempotency key/action or an unsafe tenant/capability name.
	ErrInvalidCall = errors.New("webhook: invalid call")
	// ErrRetryBudgetExhausted: every allowed attempt was refused or undeliverable.
	ErrRetryBudgetExhausted = errors.New("webhook: retry budget exhausted")
	// ErrExecutorRejected: the executor answered a non-retryable 3xx/4xx (e.g. 401 for a
	// signature it does not accept).
	ErrExecutorRejected = errors.New("webhook: executor rejected the callback")
	// ErrExecutorFailed: the executor may have acted but did not return a usable result
	// (5xx, timeout after send, invalid response). Never retried.
	ErrExecutorFailed = errors.New("webhook: executor outcome unknown")
	// ErrNotConfigured: agp.tools is on but no executor allowlist is configured.
	ErrNotConfigured = errors.New("webhook: executor not configured")
	// ErrPlainHTTPNotLocal: plain-HTTP executor URLs were requested outside environment=local.
	ErrPlainHTTPNotLocal = errors.New("webhook: plain-HTTP executor URLs are local-only")

	errBlockedAddress = errors.New("webhook: destination address blocked")
)

var (
	tenantForm     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	capabilityForm = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	hostnameForm   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// URLSecretName is the SecretProvider name of the executor URL for one tenant's tool.
func URLSecretName(tenantID, capability string) string {
	return "toolgw/webhook/" + tenantID + "/" + capability + "/executor-url"
}

// SigningKeySecretName is the SecretProvider name of the current signing key.
func SigningKeySecretName(tenantID, capability string) string {
	return "toolgw/webhook/" + tenantID + "/" + capability + "/signing-key"
}

// PreviousSigningKeySecretName is where a receiver keeps the previous key during a
// rotation overlap (see SecretKeySource). The gateway always signs with the current key.
func PreviousSigningKeySecretName(tenantID, capability string) string {
	return SigningKeySecretName(tenantID, capability) + ".previous"
}

// Config configures an Executor. AllowedHosts, Timeout, Retry and Breaker are required.
type Config struct {
	// AllowedHosts are exact lowercase host:port entries executor URLs may target.
	AllowedHosts []string
	// AllowLoopback permits loopback destinations (local fake executor only; never set
	// from the environment).
	AllowLoopback bool
	// AllowPlainHTTP additionally accepts http:// executor URLs (: the
	// local demo's mock tools container). New refuses it unless Environment is exactly
	// "local". An http:// URL must still target an allowlisted host:port, and its resolved
	// address must be a private one (RFC 1918 or IPv6 unique local, the ranges a container
	// network uses): plain HTTP never leaves for a public address, and loopback, link-local,
	// multicast and unspecified destinations stay blocked as for https. https URLs are
	// handled exactly as without it.
	AllowPlainHTTP bool
	// Environment is the deployment environment of the process (TOOLGW_ENVIRONMENT). It is
	// read only to gate AllowPlainHTTP.
	Environment string
	// RootCAs overrides the system roots (nil: system roots).
	RootCAs *x509.CertPool
	Timeout time.Duration
	Retry   RetryPolicy
	Breaker BreakerConfig
	// Clock drives signing timestamps, backoff and the breaker (default: wall clock).
	Clock Clock
	// Credentials configures the credential of each tenant's tool (mint.go); a tool with no entry is
	// static. MintTTL caps a minted credential's lifetime (default DefaultMintTTL, at most MaxMintTTL).
	Credentials []CredentialEntry
	MintTTL     time.Duration
	// Leases issues and revokes the secrets of the dynamic_secret entries (lease.go); required when
	// an entry is dynamic_secret.
	Leases LeaseSource
	// CheckOutputSchema checks an upstream MCP tool's result against its pinned outputSchema (
	// toolgw.ValidateOutput; TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA). Off by default: the validator has no
	// work budget of its own and runs within static bounds only (up to about 3.5 s of CPU and 250 MB a call,
	// measured), so turn it on only for trusted upstream servers. Off, a result is returned unchecked.
	CheckOutputSchema bool
	// CheckWebhookOutputSchema checks a webhook tool's response body against the output_schema approved for its
	// version (enforced by; toolgw.ValidateOutput; TOOLGW_WEBHOOK_CHECK_OUTPUT_SCHEMA). It is a
	// setting of its own, with the semantics of CheckOutputSchema: off by default, the validator has no work budget
	// of its own, and off a response is returned unchecked, as before. Calls of upstream MCP tools never read it.
	CheckWebhookOutputSchema bool
	// Random is the nonce source (default crypto/rand).
	Random     io.Reader
	Logger     *slog.Logger
	Registerer prometheus.Registerer
}

// Executor implements toolgw.Executor.
type Executor struct {
	cfg      Config
	allowed  map[string]bool
	client   *http.Client
	breakers *breakers
	clock    Clock
	broker   CredentialBroker
	random   io.Reader
	logger   *slog.Logger
	metrics  *metrics

	// plainClient sends http:// callbacks; nil unless Config.AllowPlainHTTP (local only).
	plainClient *http.Client
}

var (
	_ toolgw.Executor          = (*Executor)(nil)
	_ toolgw.CredentialPlanner = (*Executor)(nil)
)

// New validates cfg and builds an Executor.
func New(cfg Config) (*Executor, error) {
	if cfg.AllowPlainHTTP && cfg.Environment != wim.EnvLocal {
		return nil, ErrPlainHTTPNotLocal
	}
	allowed, err := normalizeAllowlist(cfg.AllowedHosts)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 || cfg.Timeout > MaxTimeout {
		return nil, errors.New("webhook: timeout must be in (0, 30s]")
	}
	if err = cfg.Retry.Validate(); err != nil {
		return nil, err
	}
	b, err := newBreakers(cfg.Breaker)
	if err != nil {
		return nil, err
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	m, err := newMetrics(cfg.Registerer)
	if err != nil {
		return nil, err
	}
	allowLoopback := cfg.AllowLoopback
	dialer := &net.Dialer{Timeout: cfg.Timeout, Control: func(_, address string, _ syscall.RawConn) error {
		return checkDialAddress(address, allowLoopback)
	}}
	transport := &http.Transport{
		Proxy:                  nil, // never route callbacks through an environment proxy
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout:    cfg.Timeout,
		ResponseHeaderTimeout:  cfg.Timeout,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // redirects are never followed (SSRF)
	}}
	credentials, err := newBroker(cfg.Credentials, client, cfg.Clock, cfg.Random, cfg.MintTTL, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	if err = credentials.useLeases(cfg.Leases); err != nil {
		return nil, err
	}
	e := &Executor{cfg: cfg, allowed: allowed, client: client, breakers: b, clock: cfg.Clock, broker: credentials,
		random: cfg.Random, logger: cfg.Logger, metrics: m}
	if cfg.AllowPlainHTTP {
		e.plainClient = newPlainClient(cfg.Timeout, allowLoopback)
		cfg.Logger.Warn("toolgw.webhook.plain_http_enabled", "environment", cfg.Environment)
	}
	if cfg.CheckOutputSchema { // the operator opted in to a validator with no work budget of its own
		cfg.Logger.Warn("toolgw.mcp.output_schema_check_enabled", "validator", "unbudgeted, within static bounds only")
	}
	if cfg.CheckWebhookOutputSchema { // the same trade-off for the approved output_schema of webhook tools
		cfg.Logger.Warn("toolgw.webhook.output_schema_check_enabled", "validator", "unbudgeted, within static bounds only")
	}
	return e, nil
}

// newPlainClient is the client for http:// executor URLs (local only). It has its own
// transport so the private-address rule applies to plain HTTP alone, and it cannot open a
// TLS connection at all: https callbacks always use the ordinary client.
func newPlainClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{Timeout: timeout, Control: func(_, address string, _ syscall.RawConn) error {
		return checkPlainDialAddress(address, allowLoopback)
	}}
	transport := &http.Transport{
		Proxy:       nil, // never route callbacks through an environment proxy
		DialContext: dialer.DialContext,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errBlockedAddress
		},
		ResponseHeaderTimeout:  timeout,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // redirects are never followed (SSRF)
	}}
}

func normalizeAllowlist(hosts []string) (map[string]bool, error) {
	if len(hosts) == 0 {
		return nil, ErrNotConfigured
	}
	allowed := make(map[string]bool, len(hosts))
	for _, entry := range hosts {
		host, port, err := net.SplitHostPort(entry)
		if err != nil || host == "" || entry != strings.ToLower(entry) {
			return nil, errors.New("webhook: allowed host must be a lowercase host:port")
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, errors.New("webhook: allowed host has an invalid port")
		}
		if ip := net.ParseIP(host); ip != nil {
			if blockedIP(ip) {
				return nil, errors.New("webhook: allowed host is a blocked address")
			}
		} else if !hostnameForm.MatchString(host) {
			return nil, errors.New("webhook: allowed host is not a hostname")
		}
		allowed[net.JoinHostPort(host, port)] = true
	}
	return allowed, nil
}

// blockedIP: never a callback destination (cloud metadata, link-local, multicast,
// unspecified). Private ranges stay allowed for hybrid/customer-network executors, but
// only for an allowlisted host.
func blockedIP(ip net.IP) bool {
	return ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast()
}

func checkDialAddress(address string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddress
	}
	ip := net.ParseIP(host)
	if ip == nil || blockedIP(ip) || (ip.IsLoopback() && !allowLoopback) {
		return errBlockedAddress
	}
	return nil
}

// checkPlainDialAddress is the dial rule of the plain-HTTP client: everything
// checkDialAddress blocks stays blocked, and the destination must also be a private address
// (10/8, 172.16/12, 192.168/16, fc00::/7). Loopback passes only with the test-only
// AllowLoopback, as for https.
func checkPlainDialAddress(address string, allowLoopback bool) error {
	if err := checkDialAddress(address, allowLoopback); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddress
	}
	ip := net.ParseIP(host)
	if ip == nil || !(ip.IsPrivate() || ip.IsLoopback() && allowLoopback) {
		return errBlockedAddress
	}
	return nil
}

// checkURL enforces https to an allowlisted host:port with no userinfo or fragment. With
// the local-only plain-HTTP mode on (plainClient set) it also accepts http, under the same
// rules.
func (e *Executor) checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !(u.Scheme == "https" || u.Scheme == "http" && e.plainClient != nil) || u.Opaque != "" || u.User != nil || u.Host == "" || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, ErrURLNotAllowed
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	if !e.allowed[net.JoinHostPort(strings.ToLower(u.Hostname()), port)] {
		return nil, ErrURLNotAllowed
	}
	return u, nil
}

// callbackBody is the signed payload. Arguments were validated by the gateway against the
// pinned ToolVersion schema.
type callbackBody struct {
	Version        string          `json:"version"`
	TenantID       string          `json:"tenant_id"`
	ActionID       string          `json:"action_id"`
	RequestID      string          `json:"request_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Capability     string          `json:"capability"`
	ToolVersion    int             `json:"tool_version"`
	Environment    string          `json:"environment"`
	Arguments      json.RawMessage `json:"arguments"`
	Credential     Credential      `json:"credential"`
}

// Execute delivers one authorized live call. See the package comment for the order.
func (e *Executor) Execute(ctx context.Context, call toolgw.Call) (toolgw.Result, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || call.TenantID == "" || scope.TenantID != call.TenantID {
		return toolgw.Result{}, e.fail(ctx, call, "tenant_mismatch", 0, ErrTenantMismatch)
	}
	if call.DryRun {
		return toolgw.Result{}, e.fail(ctx, call, "dry_run", 0, ErrDryRun)
	}
	if !tenantForm.MatchString(call.TenantID) || !capabilityForm.MatchString(call.Capability) || call.IdempotencyKey == "" || call.ActionID == "" {
		return toolgw.Result{}, e.fail(ctx, call, "invalid_call", 0, ErrInvalidCall)
	}
	target := call.TenantID + "/" + call.Capability
	if e.breakers.isOpen(target, e.clock.Now()) {
		e.metrics.breakerOpen.Inc()
		return toolgw.Result{}, e.fail(ctx, call, "circuit_open", 0, ErrCircuitOpen)
	}
	if call.Upstream.Bound() {
		return e.executeMCP(ctx, call, target) // a pinned upstream MCP tool (mcp_executor.go)
	}
	rawURL, err := call.Secret(ctx, URLSecretName(call.TenantID, call.Capability))
	if err != nil {
		return toolgw.Result{}, e.fail(ctx, call, "executor_url_unavailable", 0, toolgw.ErrSecretUnavailable)
	}
	endpoint, err := e.checkURL(string(rawURL))
	if err != nil {
		return toolgw.Result{}, e.fail(ctx, call, "url_not_allowed", 0, err)
	}
	// a minted credential travels over TLS only, never to a plain-HTTP (local demo) executor.
	mode := e.broker.Mode(call)
	if endpoint.Scheme != "https" && mode != decisionlog.CredentialModeStatic {
		e.metrics.credentials.WithLabelValues(mode, "failed").Inc() // refused before the mint: a failed credential
		return toolgw.Result{}, e.fail(ctx, call, "credential_needs_https", 0, ErrURLNotAllowed)
	}
	key, err := call.Secret(ctx, SigningKeySecretName(call.TenantID, call.Capability))
	if err != nil {
		return toolgw.Result{}, e.fail(ctx, call, "signing_key_unavailable", 0, toolgw.ErrSecretUnavailable)
	}
	if len(key) < MinKeyBytes {
		return toolgw.Result{}, e.fail(ctx, call, "signing_key_weak", 0, ErrWeakKey)
	}
	credential, err := e.broker.Mint(ctx, call)
	defer e.release(ctx, call, credential) // a leased secret is revoked once the call is over
	if err != nil {
		reason := "credential_unavailable"
		var failed *CredentialError
		if errors.As(err, &failed) {
			reason = failed.Reason
		}
		e.metrics.credentials.WithLabelValues(mode, "failed").Inc()
		return toolgw.Result{}, e.fail(ctx, call, reason, 0, err)
	}
	e.metrics.credentials.WithLabelValues(credential.Mode, "minted").Inc()
	body, err := json.Marshal(callbackBody{
		Version: "1", TenantID: call.TenantID, ActionID: call.ActionID, RequestID: call.RequestID,
		IdempotencyKey: call.IdempotencyKey, Capability: call.Capability, ToolVersion: call.ToolVersion,
		Environment: call.Environment, Arguments: call.Arguments, Credential: credential,
	})
	if err != nil {
		return toolgw.Result{}, e.fail(ctx, call, "invalid_call", 0, ErrInvalidCall)
	}

	budget := newRetryBudget(e.cfg.Retry, e.clock.Now())
	for attempt := 1; ; attempt++ {
		if err = e.breakers.allow(target, e.clock.Now()); err != nil {
			e.metrics.breakerOpen.Inc()
			return toolgw.Result{}, e.fail(ctx, call, "circuit_open", attempt-1, ErrCircuitOpen)
		}
		started := time.Now()
		res := e.attempt(ctx, e.clientFor(endpoint), endpoint.String(), key, body, call.IdempotencyKey)
		if res.err == nil && e.cfg.CheckWebhookOutputSchema && len(call.OutputSchema) > 0 { // only when the operator opts in
			res = checkWebhookOutput(call.OutputSchema, res)
		}
		e.breakers.record(target, res.err == nil, e.clock.Now())
		e.metrics.observe(res.label(), time.Since(started))
		trace.SpanFromContext(ctx).AddEvent("toolgw.webhook.attempt", trace.WithAttributes(
			attribute.Int("toolgw.webhook.attempt", attempt), attribute.String("toolgw.webhook.outcome", res.label())))
		if res.err == nil {
			e.logger.InfoContext(ctx, "toolgw.webhook.delivered", "capability", call.Capability, "attempts", attempt)
			return toolgw.Result{Output: res.output}, nil
		}
		wait, again := budget.next(res.class, res.retryAfter, e.clock.Now())
		if !again {
			if res.class == failNotDelivered || res.class == failRefused {
				return toolgw.Result{}, e.fail(ctx, call, "retry_budget_exhausted", attempt, ErrRetryBudgetExhausted)
			}
			return toolgw.Result{}, e.fail(ctx, call, res.reason, attempt, res.err)
		}
		// the body carries the token minted once for this call; it is sent again only if the token
		// outlives the wait and the whole next attempt.
		if credential.ExpiresAt != nil && !e.clock.Now().Add(wait+e.cfg.Timeout).Before(*credential.ExpiresAt) {
			return toolgw.Result{}, e.fail(ctx, call, "credential_expired", attempt, ErrRetryBudgetExhausted)
		}
		if err = e.clock.Sleep(ctx, wait); err != nil {
			return toolgw.Result{}, e.fail(ctx, call, "canceled", attempt, ErrExecutorFailed)
		}
	}
}

// CredentialMode is the credential mode of call (toolgw.CredentialPlanner): the gateway records it on the
// call's allowed row and every later row. It does no I/O and never fails.
func (e *Executor) CredentialMode(_ context.Context, call toolgw.Call) (string, error) {
	return e.broker.Mode(call), nil
}

// fail logs one fixed, secret-free line and returns err.
func (e *Executor) fail(ctx context.Context, call toolgw.Call, reason string, attempts int, err error) error {
	e.logger.WarnContext(ctx, "toolgw.webhook.failed", "capability", call.Capability, "reason", reason, "attempts", attempts)
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(attribute.String("toolgw.webhook.failure", reason))
	return err
}

type attemptResult struct {
	output     json.RawMessage
	class      failureClass
	retryAfter time.Duration
	reason     string
	err        error
}

func (r attemptResult) label() string {
	if r.err == nil {
		return "ok"
	}
	return r.reason
}

// clientFor picks the client for a URL checkURL accepted: the plain-HTTP client for http
// (nil when that mode is off, which attempt refuses), the ordinary client otherwise.
func (e *Executor) clientFor(endpoint *url.URL) *http.Client {
	if endpoint.Scheme == "http" {
		return e.plainClient
	}
	return e.client
}

func (e *Executor) attempt(ctx context.Context, client *http.Client, endpoint string, key, body []byte, idempotencyKey string) attemptResult {
	if client == nil {
		return attemptResult{class: failPermanent, reason: "url_not_allowed", err: ErrURLNotAllowed}
	}
	nonce, err := NewNonce(e.random)
	if err != nil {
		return attemptResult{class: failPermanent, reason: "nonce_unavailable", err: ErrExecutorFailed}
	}
	attemptCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()
	var wrote atomic.Bool
	attemptCtx = httptrace.WithClientTrace(attemptCtx, &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		if info.Err == nil {
			wrote.Store(true)
		}
	}})
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return attemptResult{class: failPermanent, reason: "url_not_allowed", err: ErrURLNotAllowed}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set(HeaderIdempotencyKey, idempotencyKey)
	if err = SignRequest(req.Header, key, e.clock.Now(), nonce, body); err != nil {
		return attemptResult{class: failPermanent, reason: "signing_failed", err: ErrWeakKey}
	}
	resp, err := client.Do(req)
	if err != nil {
		return classifyTransportError(err, wrote.Load(), ctx.Err() != nil)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
	}()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil || len(out) == 0 || len(out) > maxResponseBytes || !json.Valid(out) {
			return attemptResult{class: failAmbiguous, reason: "response_invalid", err: ErrExecutorFailed}
		}
		return attemptResult{output: out}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return attemptResult{class: failRefused, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")), reason: "executor_refused", err: ErrExecutorFailed}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return attemptResult{class: failPermanent, reason: "redirect_refused", err: ErrExecutorRejected}
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return attemptResult{class: failPermanent, reason: "executor_rejected", err: ErrExecutorRejected}
	default:
		return attemptResult{class: failAmbiguous, reason: "executor_error", err: ErrExecutorFailed}
	}
}

// classifyTransportError decides whether a failed round trip may have reached the
// executor. Only a request that was never fully written is safe to repeat.
func classifyTransportError(err error, wrote, parentDone bool) attemptResult {
	var certErr *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(err, errBlockedAddress):
		return attemptResult{class: failPermanent, reason: "url_not_allowed", err: ErrURLNotAllowed}
	case errors.As(err, &certErr):
		return attemptResult{class: failPermanent, reason: "tls_failed", err: ErrExecutorFailed}
	case parentDone:
		return attemptResult{class: failAmbiguous, reason: "canceled", err: ErrExecutorFailed}
	case !wrote:
		return attemptResult{class: failNotDelivered, reason: "not_delivered", err: ErrExecutorFailed}
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		return attemptResult{class: failAmbiguous, reason: "timeout", err: ErrExecutorFailed}
	default:
		return attemptResult{class: failAmbiguous, reason: "delivery_ambiguous", err: ErrExecutorFailed}
	}
}

// parseRetryAfter accepts delay-seconds only; anything else means no hint.
func parseRetryAfter(v string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || seconds <= 0 || seconds > 3600 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

type metrics struct {
	attempts    *prometheus.CounterVec
	latency     prometheus.Histogram
	breakerOpen prometheus.Counter
	// credentials counts live calls by credential mode and outcome (minted or failed),: the coverage
	// of use-scoped credentials across every tool the gateway calls.
	credentials *prometheus.CounterVec
	// revocations counts the revocations of dynamic-secret leases after their call.
	revocations *prometheus.CounterVec
	// mcp counts calls to upstream MCP servers by outcome (mcp_executor.go): ok, definition_changed or
	// the fixed failure reason.
	mcp *prometheus.CounterVec
}

// newMetrics registers attempt, latency and breaker-open metrics; labels are fixed enums
// (never tenant, URL or payload values).
func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		attempts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_webhook_attempts_total",
			Help: "Webhook executor callback attempts by outcome."}, []string{"outcome"}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "toolgw_webhook_attempt_seconds",
			Help: "Webhook executor callback attempt latency.", Buckets: prometheus.DefBuckets}),
		breakerOpen: prometheus.NewCounter(prometheus.CounterOpts{Name: "toolgw_webhook_breaker_open_total",
			Help: "Calls refused because the executor circuit was open."}),
		credentials: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_webhook_credentials_total",
			Help: "Live webhook calls by credential mode (token_exchange, dynamic_secret, static) and outcome (minted, failed)."}, []string{"mode", "outcome"}),
		revocations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_webhook_lease_revocations_total",
			Help: "Revocations of dynamic-secret leases after their call, by outcome (revoked, failed)."}, []string{"outcome"}),
		mcp: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_mcp_upstream_calls_total",
			Help: "Live calls to upstream MCP servers by outcome (ok, definition_changed or a fixed failure reason)."}, []string{"outcome"}),
	}
	if reg != nil {
		for _, c := range []prometheus.Collector{m.attempts, m.latency, m.breakerOpen, m.credentials, m.revocations, m.mcp} {
			if err := reg.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

func (m *metrics) observe(outcome string, elapsed time.Duration) {
	m.attempts.WithLabelValues(outcome).Inc()
	m.latency.Observe(elapsed.Seconds())
}
