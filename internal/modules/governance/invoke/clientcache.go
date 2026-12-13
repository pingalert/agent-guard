package invoke

// AGP qualification client cache. CachedVerifier sits in front of the public
// qualification client so repeated run starts of one agent version do not refetch the same
// evidence. It caches only verified, current evidence, keyed by everything the verification
// depended on (tenant, qualification, agent version, fingerprint, purpose, environment and
// coverage mode), for at most its TTL and never past the envelope's expires_at. A failure is
// never cached, so a denial or an outage is re-checked on the next start. The TTL bounds how
// long a revocation can take to reach run start (at most MaxCacheTTL).

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/qualification"
)

const (
	// DefaultCacheTTL is the cache lifetime of verified evidence.
	DefaultCacheTTL = 10 * time.Second
	// MaxCacheTTL bounds the revocation latency the cache may add.
	MaxCacheTTL = time.Minute
	// MaxCacheEntries bounds the cache; when it is full, expired entries are dropped first and
	// then the oldest entry is evicted.
	MaxCacheEntries = 4096
)

type cacheKey struct {
	tenant, qualification, version, fingerprint, purpose, environment, coverage string
}

type cacheEntry struct {
	evidence qualification.Evidence
	stored   time.Time
}

// CachedVerifier is an EvidenceVerifier over another one (the public client).
type CachedVerifier struct {
	next    EvidenceVerifier
	ttl     time.Duration
	now     func() time.Time
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
}

var _ EvidenceVerifier = (*CachedVerifier)(nil)

// NewCachedVerifier wraps next with a cache of the given TTL (0 means DefaultCacheTTL; it must
// not exceed MaxCacheTTL). now defaults to time.Now.
func NewCachedVerifier(next EvidenceVerifier, ttl time.Duration, now func() time.Time) (*CachedVerifier, error) {
	if next == nil {
		return nil, errors.New("attestation cache: verifier required")
	}
	if ttl == 0 {
		ttl = DefaultCacheTTL
	}
	if ttl < 0 || ttl > MaxCacheTTL {
		return nil, errors.New("attestation cache: ttl out of range")
	}
	if now == nil {
		now = time.Now
	}
	return &CachedVerifier{next: next, ttl: ttl, now: now, entries: map[cacheKey]cacheEntry{}}, nil
}

// Verify returns cached evidence that is still fresh and unexpired, and otherwise verifies
// through the wrapped verifier, caching only a success that answers exactly what was asked.
func (c *CachedVerifier) Verify(ctx context.Context, qualificationID string, want qualification.Expectation) (qualification.Evidence, error) {
	key := cacheKey{tenant: want.TenantID, qualification: qualificationID, version: want.AgentVersionID, fingerprint: want.Fingerprint,
		purpose: want.Purpose, environment: want.Environment, coverage: want.CoverageMode}
	now := c.now()
	c.mu.Lock()
	entry, ok := c.entries[key]
	if ok && !c.fresh(entry, now) {
		delete(c.entries, key)
		ok = false
	}
	c.mu.Unlock()
	if ok {
		return entry.evidence, nil
	}
	evidence, err := c.next.Verify(ctx, qualificationID, want)
	if err != nil {
		return qualification.Evidence{}, err
	}
	if evidence.QualificationID == qualificationID && evidence.AgentVersionID == want.AgentVersionID &&
		evidence.Envelope.Fingerprint == want.Fingerprint && evidence.Envelope.Purpose == want.Purpose &&
		evidence.Envelope.Environment == want.Environment && evidence.Envelope.CoverageMode == want.CoverageMode {
		c.store(key, cacheEntry{evidence: evidence, stored: now})
	}
	return evidence, nil
}

func (c *CachedVerifier) fresh(entry cacheEntry, now time.Time) bool {
	return now.Before(entry.stored.Add(c.ttl)) && entry.evidence.Envelope.ExpiresAt.After(now)
}

func (c *CachedVerifier) store(key cacheKey, entry cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= MaxCacheEntries {
		var oldest cacheKey
		var oldestAt time.Time
		for k, e := range c.entries {
			if !c.fresh(e, entry.stored) {
				delete(c.entries, k)
				continue
			}
			if oldestAt.IsZero() || e.stored.Before(oldestAt) {
				oldest, oldestAt = k, e.stored
			}
		}
		if len(c.entries) >= MaxCacheEntries {
			delete(c.entries, oldest)
		}
	}
	c.entries[key] = entry
}

// Len reports the number of cached entries (tests and diagnostics).
func (c *CachedVerifier) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
