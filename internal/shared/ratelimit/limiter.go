// Package ratelimit is the shared, per-tenant Valkey-backed rate limiter
// consumed by control-api middleware (ingest/eval) and, once
// exists, by the Tool Gateway (gateway dimension). It owns
// only enforcement: quota assignment per edition is supplied by the caller.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// Dimension identifies one of the three rate-limited surfaces named by the
// task: ingest, eval, and gateway.
type Dimension string

const (
	DimensionIngest  Dimension = "ingest"
	DimensionEval    Dimension = "eval"
	DimensionGateway Dimension = "gateway"
)

// ErrUnavailable means the Valkey counter store could not be reached or
// returned a malformed response. The limiter fails closed on this error: an
// unreachable counter store must never silently let a tenant burst past its
// quota unmeasured. Callers map this to the P0 "retryable dependency
// failure" contract (ErrorV1 UNAVAILABLE / HTTP 503), which is distinct from
// a measured quota denial (RESOURCE_EXHAUSTED / HTTP 429).
var ErrUnavailable = errors.New("ratelimit: counter store unavailable")

// ErrUnknownDimension is returned for any dimension outside ingest/eval/gateway.
var ErrUnknownDimension = errors.New("ratelimit: unknown dimension")

// ErrTenantRequired is returned when no tenant id is supplied; tenant identity
// must come only from tenancy.FromContext, never from request input.
var ErrTenantRequired = errors.New("ratelimit: tenant id required")

// EditionLimits is the per-minute quota for each dimension under one edition.
// This package does not hardcode or own edition assignment for a tenant.
type EditionLimits struct {
	Ingest  int
	Eval    int
	Gateway int
}

func (l EditionLimits) forDimension(dim Dimension) (int, error) {
	switch dim {
	case DimensionIngest:
		return l.Ingest, nil
	case DimensionEval:
		return l.Eval, nil
	case DimensionGateway:
		return l.Gateway, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnknownDimension, dim)
	}
}

// Decision is the outcome of one Allow check.
type Decision struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

// Checker is the dependency contract callers (control-api middleware, and
// later the Tool Gateway) depend on; Limiter is the production
// implementation and a fake satisfies this interface in unit tests.
type Checker interface {
	Allow(ctx context.Context, tenantID string, dim Dimension) (Decision, error)
}

// Counter is the minimal counting primitive the Limiter needs from Valkey:
// increment-and-fetch within a fixed window, with the window's expiry armed
// exactly once at first creation (a bare INCR never expires, so the window
// would never reset).
type Counter interface {
	IncrWindow(ctx context.Context, key string, window time.Duration) (count int64, ttl time.Duration, err error)
}

// Limiter enforces a fixed-window-per-minute quota per tenant and dimension,
// backed by Valkey counters, scaled per tenant by Fairness. Every tenant owns
// a disjoint counter key (rl/{tenant_id}/{dim}), so tenants can never observe
// or affect one another's remaining quota.
type Limiter struct {
	counter   Counter
	limitsFor func(tenantID string) EditionLimits
	fairness  Fairness
	window    time.Duration
	namespace string
}

// Option customizes a Limiter constructed by NewLimiter.
type Option func(*Limiter)

// WithWindow overrides the default one-minute fixed window (tests use this to
// avoid waiting on a real minute boundary).
func WithWindow(d time.Duration) Option { return func(l *Limiter) { l.window = d } }

// WithNamespace prefixes every Valkey key, isolating concurrent test runs or
// environments sharing one Valkey instance.
func WithNamespace(ns string) Option { return func(l *Limiter) { l.namespace = ns } }

// NewLimiter builds a Limiter. limitsFor resolves a tenant's edition quota;
// this package does not own edition assignment (a tenant-lifecycle/
// entitlement concern), only enforcement of whatever quota it is given.
func NewLimiter(counter Counter, limitsFor func(string) EditionLimits, fairness Fairness, opts ...Option) *Limiter {
	l := &Limiter{counter: counter, limitsFor: limitsFor, fairness: fairness, window: time.Minute}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// FixedEditionLimits is a convenience limitsFor implementation for callers
// that already know each tenant's edition-derived limits (or want one
// fallback for every tenant not explicitly listed).
func FixedEditionLimits(byTenant map[string]EditionLimits, fallback EditionLimits) func(string) EditionLimits {
	return func(tenantID string) EditionLimits {
		if limits, ok := byTenant[tenantID]; ok {
			return limits
		}
		return fallback
	}
}

// Allow reports whether tenantID may perform one more action in dimension
// dim. tenantID must come from tenancy.FromContext; this method never
// inspects request input to select which tenant's counter to use.
func (l *Limiter) Allow(ctx context.Context, tenantID string, dim Dimension) (Decision, error) {
	if strings.TrimSpace(tenantID) == "" {
		return Decision{}, ErrTenantRequired
	}
	if l.limitsFor == nil {
		return Decision{}, errors.New("ratelimit: no edition limits configured")
	}
	base, err := l.limitsFor(tenantID).forDimension(dim)
	if err != nil {
		return Decision{}, err
	}
	capacity := l.fairness.Capacity(tenantID, base)
	if capacity <= 0 {
		return Decision{Allowed: false, Remaining: 0, RetryAfter: l.window}, nil
	}
	key := l.namespace + "rl/" + tenantID + "/" + string(dim)
	count, ttl, err := l.counter.IncrWindow(ctx, key, l.window)
	if err != nil {
		return Decision{}, ErrUnavailable
	}
	if count > int64(capacity) {
		retryAfter := ttl
		if retryAfter <= 0 {
			retryAfter = l.window
		}
		return Decision{Allowed: false, Remaining: 0, RetryAfter: retryAfter}, nil
	}
	return Decision{Allowed: true, Remaining: capacity - int(count), RetryAfter: 0}, nil
}

// ValkeyCounter counts on the shared Valkey client, with a bounded retry. Valkey here
// is a purely ephemeral counter store, never canonical data.
type ValkeyCounter struct {
	client *valkey.Client
}

// NewValkeyCounter builds a counter on a plain-TCP client for the given Valkey address (tests and
// local tools). password may be empty only for a local fixture that disables AUTH. Binaries use
// NewValkeyCounterWithClient.
func NewValkeyCounter(addr, password string) (*ValkeyCounter, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("ratelimit: valkey address required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, errors.New("ratelimit: valkey address required")
	}
	return NewValkeyCounterWithClient(client)
}

// NewValkeyCounterWithClient requires a client (AUTH optional, as for NewValkeyCounter).
func NewValkeyCounterWithClient(client *valkey.Client) (*ValkeyCounter, error) {
	if client == nil {
		return nil, errors.New("ratelimit: valkey client required")
	}
	return &ValkeyCounter{client: client}, nil
}

// IncrWindow implements Counter using INCR + EXPIRE key seconds NX + TTL.
// EXPIRE...NX only arms the window's expiry when the key has none yet, so a
// retried or racing increment on the same key can never reset an in-flight
// window.
func (c *ValkeyCounter) IncrWindow(ctx context.Context, key string, window time.Duration) (int64, time.Duration, error) {
	raw, err := c.call(ctx, "INCR", key)
	if err != nil {
		return 0, 0, err
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	windowSeconds := secondsCeil(window)
	if value == 1 {
		if _, err := c.call(ctx, "EXPIRE", key, strconv.Itoa(windowSeconds), "NX"); err != nil {
			return 0, 0, err
		}
	}
	ttlRaw, err := c.call(ctx, "TTL", key)
	if err != nil {
		return 0, 0, err
	}
	ttlSeconds, err := strconv.ParseInt(ttlRaw, 10, 64)
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	if ttlSeconds < 0 {
		// The key somehow has no expiry (e.g. a crash between INCR and the
		// first EXPIRE). Self-heal by forcing one rather than leaving an
		// unbounded counter; this never resets a healthy window because it
		// only triggers when TTL reports none is set.
		if _, err := c.call(ctx, "EXPIRE", key, strconv.Itoa(windowSeconds)); err != nil {
			return 0, 0, err
		}
		ttlSeconds = int64(windowSeconds)
	}
	return value, time.Duration(ttlSeconds) * time.Second, nil
}

func secondsCeil(d time.Duration) int {
	seconds := int(d / time.Second)
	if d%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

func (c *ValkeyCounter) call(ctx context.Context, args ...string) (string, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		value, err := c.callOnce(ctx, args...)
		if err == nil {
			return value, nil
		}
		last = err
		if ctx.Err() != nil {
			return "", ErrUnavailable
		}
	}
	if last == nil {
		last = ErrUnavailable
	}
	return "", last
}

func (c *ValkeyCounter) callOnce(ctx context.Context, args ...string) (string, error) {
	reply, err := c.client.Do(ctx, args...)
	if err != nil {
		return "", ErrUnavailable
	}
	switch reply.Kind {
	case valkey.KindSimple, valkey.KindInt:
		return reply.Str, nil
	case valkey.KindBulk:
		if reply.Null {
			return "-1", nil
		}
		if len(reply.Str) > 1<<20 {
			return "", ErrUnavailable
		}
		return reply.Str, nil
	}
	return "", ErrUnavailable
}
