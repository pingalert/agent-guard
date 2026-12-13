package siemsink

import (
	"sync"
	"time"
)

// maxTokens bounds the cache: one publisher serves one tenant, with at most 20 subscriptions.
const maxTokens = 64

// maxTokenSeconds bounds how long a token is kept, whatever expires_in says: a day (both vendors issue
// tokens for about an hour). A missing or fractional expires_in keeps nothing (a token per attempt).
const maxTokenSeconds = 24 * 60 * 60

// Tokens caches access tokens by sink and credential-document digest until refreshBefore ahead of their
// expiry, so a stream takes one token per hour rather than one per batch. It is safe for concurrent use; a
// nil *Tokens caches nothing. Tokens live in memory only.
type Tokens struct {
	mu      sync.Mutex
	entries map[[32]byte]cachedToken
}

type cachedToken struct {
	value string
	until time.Time
}

// NewTokens returns an empty cache.
func NewTokens() *Tokens {
	return &Tokens{entries: map[[32]byte]cachedToken{}}
}

// get returns the token of key while it is fresh at now.
func (t *Tokens) get(key [32]byte, now time.Time) (string, bool) {
	if t == nil {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok || !now.Before(e.until) {
		delete(t.entries, key)
		return "", false
	}
	return e.value, true
}

// put keeps value until until; a token that is not fresh at now is not kept. A full cache drops its stale
// entries first, and everything when none is stale.
func (t *Tokens) put(key [32]byte, value string, until, now time.Time) {
	if t == nil || !now.Before(until) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = map[[32]byte]cachedToken{}
	}
	if len(t.entries) >= maxTokens {
		for k, e := range t.entries {
			if !now.Before(e.until) {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= maxTokens {
			clear(t.entries)
		}
	}
	t.entries[key] = cachedToken{value: value, until: until}
}

// drop forgets the token of key.
func (t *Tokens) drop(key [32]byte) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}
