package googleregistry

// the access-token exchange (the JWT bearer grant at TokenURL, through the connector's guarded client
// and shadow.Do) and the per-process cache that serves every tenant. The cache key is SHA-256 over length-prefixed
// (auth_ref, client email, key id, PKCS #8 DER of the parsed key, scope), so a value is only ever returned for the key
// whose bytes produced it (F1). One exchange runs per key at a time; it runs under the leader's context without its
// cancellation and with its own deadline, and every caller returns on its own context. Memory only; never logged.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const (
	// RefreshSkew: a cached value is served only while clock() < expiry - RefreshSkew.
	RefreshSkew = 60 * time.Second
	// MaxCacheEntries bounds the cache.
	MaxCacheEntries = 1024
	// MaxTokenBytes bounds the token response.
	MaxTokenBytes = 64 << 10
)

const (
	grantTypeJWT  = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	formMediaType = "application/x-www-form-urlencoded"
	maxAccessLen  = 4096
	maxExpiresIn  = 3600
	// exchangeTimeout is 3 attempts of requestTimeout plus at most two 5 s retry waits.
	exchangeTimeout = 3*requestTimeout + 2*5*time.Second
)

// TokenCache holds access values per key. The zero value is not usable: use NewTokenCache.
type TokenCache struct {
	mu       sync.Mutex
	entries  map[[32]byte]cacheEntry
	inflight map[[32]byte]*exchange
	// sleep is the wait between attempts (nil: time-based); entered is called when a caller enters Token. Tests only.
	sleep   func(context.Context, time.Duration) error
	entered func()
}

type cacheEntry struct {
	value  string
	expiry time.Time
}

// exchange is one in-flight exchange; done is closed once value and err are set.
type exchange struct {
	done  chan struct{}
	value string
	err   error
}

// NewTokenCache returns an empty cache.
func NewTokenCache() *TokenCache {
	return &TokenCache{entries: map[[32]byte]cacheEntry{}, inflight: map[[32]byte]*exchange{}}
}

// Token returns a cached token for (authRef, sa, Scope) or exchanges one through client.
func (c *TokenCache) Token(ctx context.Context, client *http.Client, authRef string, sa ServiceAccount,
	clock func() time.Time) (string, error) {
	if c == nil || c.entries == nil || client == nil || clock == nil || sa.key == nil {
		return "", shadow.ErrInvalid
	}
	if c.entered != nil {
		c.entered()
	}
	key := cacheKey(authRef, sa, Scope)
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && clock().Before(e.expiry.Add(-RefreshSkew)) {
		c.mu.Unlock()
		return e.value, nil
	}
	x, running := c.inflight[key]
	if !running {
		x = &exchange{done: make(chan struct{})}
		c.inflight[key] = x
		go c.run(ctx, client, key, sa, clock, x)
	}
	c.mu.Unlock()
	select {
	case <-x.done:
		return x.value, x.err
	case <-ctx.Done():
		return "", shadow.ErrUnavailable
	}
}

// run performs one exchange for key under the leader's context without its cancellation, stores a success, and
// removes the in-flight record on every exit.
func (c *TokenCache) run(leader context.Context, client *http.Client, key [32]byte, sa ServiceAccount, clock func() time.Time, x *exchange) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(leader), exchangeTimeout)
	defer cancel()
	value, err := "", error(shadow.ErrUnavailable)
	defer func() {
		if recover() != nil {
			value, err = "", shadow.ErrUnavailable
		}
		c.mu.Lock()
		x.value, x.err = value, err
		delete(c.inflight, key)
		c.mu.Unlock()
		close(x.done)
	}()
	t0 := clock()
	var lifetime time.Duration
	value, lifetime, err = exchangeToken(ctx, client, sa, clock, c.sleep)
	if err != nil {
		value = ""
		return
	}
	c.mu.Lock()
	c.insert(key, cacheEntry{value: value, expiry: t0.Add(lifetime)}, clock())
	c.mu.Unlock()
}

// insert stores e under key; a full cache first drops its expired entries, then the entry with the earliest expiry.
// The caller holds mu.
func (c *TokenCache) insert(key [32]byte, e cacheEntry, now time.Time) {
	if _, ok := c.entries[key]; !ok && len(c.entries) >= MaxCacheEntries {
		c.evict(now)
	}
	c.entries[key] = e
}

func (c *TokenCache) evict(now time.Time) {
	for k, v := range c.entries {
		if !now.Before(v.expiry) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < MaxCacheEntries {
		return
	}
	var oldest [32]byte
	var at time.Time
	first := true
	for k, v := range c.entries {
		if first || v.expiry.Before(at) {
			oldest, at, first = k, v.expiry, false
		}
	}
	delete(c.entries, oldest)
}

// Invalidate drops the entry of (authRef, sa, Scope).
func (c *TokenCache) Invalidate(authRef string, sa ServiceAccount) {
	if c == nil {
		return
	}
	key := cacheKey(authRef, sa, Scope)
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// cacheKey is SHA-256 over the five fields, each a 4-byte big-endian length then the bytes.
func cacheKey(authRef string, sa ServiceAccount, scope string) [32]byte {
	h := sha256.New()
	for _, field := range [][]byte{[]byte(authRef), []byte(sa.ClientEmail), []byte(sa.PrivateKeyID), sa.der, []byte(scope)} {
		n := lengthPrefix(len(field))
		h.Write(n[:])
		h.Write(field)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// lengthPrefix is n as 4 bytes big-endian. Every field is bounded far below 4 GiB (the key file is at most 16 KiB).
func lengthPrefix(n int) [4]byte {
	var out [4]byte
	if n < 0 || n > math.MaxUint32 {
		panic("googleregistry: cache key field too long")
	}
	binary.BigEndian.PutUint32(out[:], uint32(n))
	return out
}

// exchangeToken posts a fresh assertion per attempt (iat from clock at that attempt) and applies response
// rules. On this route Do's ErrInvalidFeed (a 400 such as invalid_grant, a 3xx, a malformed answer) is
// ErrAuthenticationRequired; ErrUnavailable and the egress and observe-only sentinels pass unchanged.
func exchangeToken(ctx context.Context, client *http.Client, sa ServiceAccount, clock func() time.Time,
	sleep func(context.Context, time.Duration) error) (string, time.Duration, error) {
	build := func() (*http.Request, error) {
		assertion, err := Assertion(sa, clock())
		if err != nil {
			return nil, shadow.ErrAuthenticationRequired
		}
		form := url.Values{"grant_type": {grantTypeJWT}, "assertion": {assertion}}.Encode()
		req, err := http.NewRequest(http.MethodPost, TokenURL, strings.NewReader(form))
		if err != nil {
			return nil, shadow.ErrInvalid
		}
		req.Host = "" // the URL's host is the one sent
		req.Header.Set("Content-Type", formMediaType)
		return req, nil
	}
	resp, err := shadow.Do(ctx, client, build, MaxTokenBytes, sleep)
	if errors.Is(err, shadow.ErrInvalidFeed) {
		return "", 0, shadow.ErrAuthenticationRequired
	}
	if err != nil {
		return "", 0, err
	}
	value, lifetime, ok := parseGrant(resp.Body)
	if !ok {
		return "", 0, shadow.ErrAuthenticationRequired
	}
	return value, lifetime, nil
}

// parseGrant keeps access_token (1 to 4096 bytes of 0x21 to 0x7e), token_type (Bearer, any case) and expires_in (a
// JSON integer 1 to 3600); every other key is dropped. Keys match case-sensitively.
func parseGrant(raw []byte) (string, time.Duration, bool) {
	var fields map[string]json.RawMessage
	if shadow.DecodeStrict(raw, &fields) != nil || fields == nil {
		return "", 0, false
	}
	value, ok := jsonString(fields["access_token"])
	if !ok || !printable(value, maxAccessLen) {
		return "", 0, false
	}
	kind, ok := jsonString(fields["token_type"])
	if !ok || !strings.EqualFold(kind, "Bearer") {
		return "", 0, false
	}
	expires := bytes.TrimSpace(fields["expires_in"])
	if len(expires) == 0 || len(expires) > 4 {
		return "", 0, false
	}
	for _, b := range expires {
		if b < '0' || b > '9' {
			return "", 0, false
		}
	}
	n, err := strconv.Atoi(string(expires))
	if err != nil || n < 1 || n > maxExpiresIn {
		return "", 0, false
	}
	return value, time.Duration(n) * time.Second, true
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &s) != nil {
		return "", false
	}
	return s, true
}

// printable: 1 to max bytes of 0x21 to 0x7e.
func printable(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
