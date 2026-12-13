// Package vault is the HashiCorp Vault backend of the secrets adapter (as accepted it:
// Vault over its HTTP API, tested with fakes, no SDK; the cloud secret managers wait for a real cloud). It speaks
// Vault's HTTP API with the standard library only:
//
//   - Client.Get is a secrets.SecretProvider over the KV version 2 engine: the secret named n is the string
//     field "value" of the latest version at <KVMount>/data/<KVPrefix>/<n>, white space trimmed;
//   - Client.Issue and Client.Revoke are the dynamic secrets of the credential broker's dynamic_secret mode
//     (internal/exec/toolgw/webhook): a GET of a secrets engine path that answers a lease, and the revocation
//     of that lease at sys/leases/revoke.
//
// The client logs in with AppRole (a role id and the secret id read from a file at each login) or Kubernetes
// (a role and the service account token read from a file at each login), keeps the client token in memory
// only, and logs in again once two thirds of its lease have passed, or once when Vault answers 403 to a token
// at least reloginAfterDenial old (a revoked token). After a failed login it answers that login's error for
// loginBackoff without logging in again. There is no background goroutine: every login happens on a request's
// own path, bounded by Timeout.
//
// Each request carries X-Vault-Request and, when set, X-Vault-Namespace; it goes over TLS 1.2 or later, never
// through a proxy, never follows a redirect, ends at Timeout, and reads at most 1 MiB of answer. Errors are
// the three sentinels of package secrets only: they carry no secret, token, name, path or answer, and this
// package logs nothing. A secret name or lease path is checked before any request: segments of letters,
// digits, '.', '_' and '-', none starting with '.', so no name reaches another path than its own.
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	// AuthAppRole and AuthKubernetes are the login methods (Config.Auth).
	AuthAppRole    = "approle"
	AuthKubernetes = "kubernetes"

	// DefaultTimeout bounds each request (a login included); MaxTimeout caps it.
	DefaultTimeout = 5 * time.Second
	MaxTimeout     = 30 * time.Second
	// DefaultCacheTTL is how long a KV answer (a value, or its absence) is reused; MaxCacheTTL caps it.
	DefaultCacheTTL = 30 * time.Second
	MaxCacheTTL     = 5 * time.Minute

	maxAnswerBytes    = 1 << 20
	maxValueBytes     = 64 << 10
	maxLoginFileBytes = 64 << 10
	maxCacheEntries   = 4096
	maxPathBytes      = 512
	maxPathSegments   = 16

	// loginBackoff: after a failed login, requests fail with its error for this long without a new login, so
	// a silent Vault costs each waiting request at most the one login in flight, not one login each.
	loginBackoff = time.Second
	// reloginAfterDenial: a 403 drops the token and logs in again only when the token is at least this old; a
	// fresh token refused is the policy, not a revoked token, so a denied path costs at most one extra login
	// per client in this time, not one per request.
	reloginAfterDenial = 10 * time.Second
)

var (
	segmentForm   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	namespaceForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}(/[A-Za-z0-9_-]{1,64}){0,7}$`)
	roleForm      = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,256}$`)
	clientForm    = regexp.MustCompile(`^[A-Za-z0-9._+/=-]+$`)
)

// requests counts every request to Vault by operation (login, read, issue, revoke) and outcome (ok,
// not_found, denied, unavailable). Fixed labels only: never a name, path, tenant or lease.
var requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "secrets_vault_requests_total",
	Help: "Vault requests by operation (login, read, issue, revoke) and outcome (ok, not_found, denied, unavailable)."},
	[]string{"operation", "outcome"})

// RegisterMetrics registers secrets_vault_requests_total on reg (once per registry).
func RegisterMetrics(reg prometheus.Registerer) error {
	return reg.Register(requests)
}

func observe(operation string, err error) {
	outcome := "ok"
	switch {
	case err == nil:
	case errors.Is(err, secrets.ErrNotFound):
		outcome = "not_found"
	case errors.Is(err, secrets.ErrDenied):
		outcome = "denied"
	default:
		outcome = "unavailable"
	}
	requests.WithLabelValues(operation, outcome).Inc()
}

// Config configures a Client. Address, Auth and that method's settings are required.
type Config struct {
	// Address is Vault's https base URL: a scheme, a host and an optional port, nothing else.
	Address string
	// Namespace is the Vault Enterprise namespace (X-Vault-Namespace); empty for none.
	Namespace string
	// Auth is AuthAppRole or AuthKubernetes; AuthMount is its mount path (default: the method's name).
	Auth      string
	AuthMount string
	// RoleID and RoleSecretFile are AppRole's role id and the file holding its secret id.
	RoleID         string
	RoleSecretFile string
	// Role and JWTFile are the Kubernetes auth role and the file holding the service account token.
	Role    string
	JWTFile string
	// KVMount is the KV version 2 mount (default "secret"); KVPrefix, optional, is put before every name.
	KVMount  string
	KVPrefix string
	// CacheTTL is how long a KV answer is reused (0: never; at most MaxCacheTTL). Timeout bounds each request
	// (0: DefaultTimeout; at most MaxTimeout).
	CacheTTL time.Duration
	Timeout  time.Duration
	// RootCAs replaces the system roots (nil: system roots).
	RootCAs *x509.CertPool
	// Now is the clock of the token refresh and the cache (default time.Now).
	Now func() time.Time
}

// Client is a Vault client: a secrets.SecretProvider (Get) and the lease source of the dynamic_secret mode
// (Issue, Revoke). It is safe for concurrent use.
type Client struct {
	cfg  Config
	base string
	http *http.Client

	auth         sync.Mutex // held across a login, so concurrent requests log in once
	token        string
	loggedInAt   time.Time
	refreshAt    time.Time
	retryLoginAt time.Time // after a failed login: no new login before this (loginBackoff)
	loginErr     error     // that login's error

	cacheMu sync.Mutex
	cache   map[string]cached
}

var _ secrets.SecretProvider = (*Client)(nil)

type cached struct {
	value []byte
	found bool
	until time.Time
}

// New checks cfg and builds a Client. It does no I/O: the first request logs in.
func New(cfg Config) (*Client, error) {
	base, err := checkConfig(&cfg)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                  nil, // never through an environment proxy
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout:    cfg.Timeout,
		ResponseHeaderTimeout:  cfg.Timeout,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a redirect is never followed
	}}
	return &Client{cfg: cfg, base: base, http: client, cache: map[string]cached{}}, nil
}

// checkConfig validates cfg, fills its defaults and returns the base URL. Its errors name the field, never
// a value.
func checkConfig(cfg *Config) (string, error) {
	u, err := url.Parse(cfg.Address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(cfg.Address, "?#") {
		return "", errors.New("vault: address must be an https URL with no user, path, query or fragment")
	}
	if cfg.Namespace != "" && !namespaceForm.MatchString(cfg.Namespace) {
		return "", errors.New("vault: namespace invalid")
	}
	switch cfg.Auth {
	case AuthAppRole:
		if !roleForm.MatchString(cfg.RoleID) || cfg.RoleSecretFile == "" || cfg.Role != "" || cfg.JWTFile != "" {
			return "", errors.New("vault: approle needs a role id and a secret id file, and no kubernetes setting")
		}
	case AuthKubernetes:
		if !roleForm.MatchString(cfg.Role) || cfg.JWTFile == "" || cfg.RoleID != "" || cfg.RoleSecretFile != "" {
			return "", errors.New("vault: kubernetes needs a role and a token file, and no approle setting")
		}
	default:
		return "", errors.New("vault: auth must be approle or kubernetes")
	}
	if cfg.AuthMount == "" {
		cfg.AuthMount = cfg.Auth
	}
	if cfg.KVMount == "" {
		cfg.KVMount = "secret"
	}
	if !validPath(cfg.AuthMount) || !validPath(cfg.KVMount) || (cfg.KVPrefix != "" && !validPath(cfg.KVPrefix)) {
		return "", errors.New("vault: auth mount, kv mount or kv prefix invalid")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Timeout < 0 || cfg.Timeout > MaxTimeout {
		return "", errors.New("vault: timeout must be in (0, 30s]")
	}
	if cfg.CacheTTL < 0 || cfg.CacheTTL > MaxCacheTTL {
		return "", errors.New("vault: cache ttl must be in [0, 5m]")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return u.Scheme + "://" + u.Host, nil
}

// validPath reports whether p is 1 to 16 segments of segmentForm, at most 512 bytes in all.
func validPath(p string) bool {
	if p == "" || len(p) > maxPathBytes {
		return false
	}
	segments := strings.Split(p, "/")
	if len(segments) > maxPathSegments {
		return false
	}
	for _, segment := range segments {
		if !segmentForm.MatchString(segment) {
			return false
		}
	}
	return true
}

// currentToken is the client token, after a login when there is none or its refresh time has come.
func (c *Client) currentToken(ctx context.Context) (string, error) {
	c.auth.Lock()
	defer c.auth.Unlock()
	if c.token != "" && c.cfg.Now().Before(c.refreshAt) {
		return c.token, nil
	}
	if c.cfg.Now().Before(c.retryLoginAt) {
		return "", c.loginErr
	}
	c.token = ""
	token, ttl, err := c.login(ctx)
	observe("login", err)
	if err != nil {
		c.retryLoginAt, c.loginErr = c.cfg.Now().Add(loginBackoff), err
		return "", err
	}
	now := c.cfg.Now()
	c.token, c.loggedInAt, c.refreshAt = token, now, now.Add(ttl*2/3)
	return token, nil
}

// dropToken forgets token after Vault refused it with 403, so the next request logs in again, and reports
// whether the request is worth sending once more. It keeps a current token younger than reloginAfterDenial
// and reports false: a fresh token refused is the policy's answer, which another login would not change.
func (c *Client) dropToken(token string) bool {
	c.auth.Lock()
	defer c.auth.Unlock()
	if c.token != token {
		return true // already replaced (or dropped) by another request: send once more with the new one
	}
	if c.cfg.Now().Sub(c.loggedInAt) < reloginAfterDenial {
		return false
	}
	c.token = ""
	return true
}

// login authenticates with the configured method. A refusal (400, 401, 403) is ErrDenied.
func (c *Client) login(ctx context.Context) (string, time.Duration, error) {
	file, body := c.cfg.RoleSecretFile, map[string]string{"role_id": c.cfg.RoleID}
	if c.cfg.Auth == AuthKubernetes {
		file, body = c.cfg.JWTFile, map[string]string{"role": c.cfg.Role}
	}
	proof, err := readLoginFile(file)
	if err != nil {
		return "", 0, secrets.ErrUnavailable
	}
	if c.cfg.Auth == AuthKubernetes {
		body["jwt"] = proof
	} else {
		body["secret_id"] = proof
	}
	status, raw, err := c.send(ctx, http.MethodPost, "auth/"+c.cfg.AuthMount+"/login", "", body)
	switch {
	case err != nil:
		return "", 0, err
	case status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", 0, secrets.ErrDenied
	case status != http.StatusOK:
		return "", 0, secrets.ErrUnavailable
	}
	var answer struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if json.Unmarshal(raw, &answer) != nil || answer.Auth == nil || len(answer.Auth.ClientToken) < 8 || len(answer.Auth.ClientToken) > 4096 ||
		!clientForm.MatchString(answer.Auth.ClientToken) || answer.Auth.LeaseDuration < 1 || answer.Auth.LeaseDuration > 1<<31 {
		return "", 0, secrets.ErrUnavailable
	}
	return answer.Auth.ClientToken, time.Duration(answer.Auth.LeaseDuration) * time.Second, nil
}

// readLoginFile is the login proof in path (an AppRole secret id or a service account token), re-read at
// every login so a rotated file is used: at most 64 KiB, white space trimmed, not empty.
func readLoginFile(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxLoginFileBytes+1))
	if err != nil || len(raw) > maxLoginFileBytes {
		return "", errors.New("vault: login file unreadable")
	}
	proof := strings.TrimSpace(string(raw))
	if proof == "" {
		return "", errors.New("vault: login file empty")
	}
	return proof, nil
}

// call sends one authenticated request. A 403 drops the token and sends the request once more after a new
// login, unless the token is younger than reloginAfterDenial; a second 403 is returned as it is.
func (c *Client) call(ctx context.Context, method, path string, body any) (int, []byte, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.currentToken(ctx)
		if err != nil {
			return 0, nil, err
		}
		status, raw, err := c.send(ctx, method, path, token, body)
		if err != nil {
			return 0, nil, err
		}
		if status == http.StatusForbidden && attempt == 0 && c.dropToken(token) {
			continue
		}
		return status, raw, nil
	}
}

// send makes one request to <base>/v1/<path> within Timeout and reads at most 1 MiB of answer. Every failure
// is ErrUnavailable, whatever the transport said.
func (c *Client) send(ctx context.Context, method, path, token string, body any) (int, []byte, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, secrets.ErrUnavailable
		}
		payload = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, c.base+"/v1/"+path, payload)
	if err != nil {
		return 0, nil, secrets.ErrUnavailable
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.cfg.Namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, secrets.ErrUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil || len(raw) > maxAnswerBytes {
		return 0, nil, secrets.ErrUnavailable
	}
	return resp.StatusCode, raw, nil
}

// classify maps an answer other than success: 404 not found, 403 denied, anything else unavailable.
func classify(status int) error {
	switch status {
	case http.StatusNotFound:
		return secrets.ErrNotFound
	case http.StatusForbidden:
		return secrets.ErrDenied
	}
	return secrets.ErrUnavailable
}
