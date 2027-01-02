package rolemap

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"
)

// CacheTTL is how long a tenant's latest document is served from memory (P0-5). Other replicas converge within it.
const CacheTTL = 5 * time.Second

// Cache is the Resolver of the request path and the Store every writer of this replica goes through: a write
// clears the tenant's own entry. Without a store it resolves only the bootstrap admin group.
//
// One load per tenant runs at a time, detached from the request that started it and bounded by CacheTTL; concurrent
// misses wait for it (each bounded by its own context) and share its answer (an error included, never cached). Invalidate bumps the tenant's generation, so a load that started before a write never fills the entry
// after it, and later misses start a new load.
type Cache struct {
	store     Store
	bootstrap string
	ttl       time.Duration
	now       func() time.Time

	mu      sync.Mutex
	entries map[string]cacheEntry
	gen     map[string]uint64
	flights map[string]*flight
}

// flight is one tenant's load in progress.
type flight struct {
	gen   uint64
	done  chan struct{}
	doc   Document
	found bool
	err   error
}

type cacheEntry struct {
	doc      Document
	found    bool
	loadedAt time.Time
}

// NewCache builds the cache. store may be nil; now nil is time.Now.
func NewCache(store Store, bootstrapGroup string, ttl time.Duration, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{store: store, bootstrap: bootstrapGroup, ttl: ttl, now: now, entries: map[string]cacheEntry{},
		gen: map[string]uint64{}, flights: map[string]*flight{}}
}

// Resolve: the bootstrap admin group first, without a store read (P0-8); then the tenant's latest document. A
// tenant with no row resolves no role. A store error is returned and never cached.
func (c *Cache) Resolve(ctx context.Context, tenantID string, groups []string) (string, bool, error) {
	if IsBootstrapAdmin(groups, c.bootstrap) {
		return AdminRole, true, nil
	}
	doc, found, err := c.document(ctx, tenantID)
	if err != nil || !found {
		return "", false, err
	}
	role, ok := doc.Resolve(groups, c.bootstrap)
	return role, ok, nil
}

func (c *Cache) document(ctx context.Context, tenantID string) (Document, bool, error) {
	now := c.now()
	c.mu.Lock()
	e, ok := c.entries[tenantID]
	if ok && now.Sub(e.loadedAt) < c.ttl {
		c.mu.Unlock()
		return e.doc, e.found, nil
	}
	if c.store == nil {
		c.mu.Unlock()
		return Document{}, false, nil
	}
	gen := c.gen[tenantID]
	if f, ok := c.flights[tenantID]; ok && f.gen == gen {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.doc, f.found, f.err
		case <-ctx.Done():
			return Document{}, false, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
		}
	}
	f := &flight{gen: gen, done: make(chan struct{})}
	c.flights[tenantID] = f
	c.mu.Unlock()
	// The shared load is detached from the leader's request (its end or a client disconnect must not fail the
	// waiters) and bounded on its own by CacheTTL.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), CacheTTL)
	rev, found, err := c.store.Latest(lctx, tenantID)
	cancel()
	c.mu.Lock()
	if err == nil && c.gen[tenantID] == gen {
		c.entries[tenantID] = cacheEntry{doc: rev.Document, found: found, loadedAt: now}
	}
	if c.flights[tenantID] == f {
		delete(c.flights, tenantID)
	}
	f.doc, f.found, f.err = rev.Document, found, err
	c.mu.Unlock()
	close(f.done)
	return rev.Document, found, err
}

// Invalidate drops the tenant's entry and bumps its generation: the next Resolve reads the store, and a load
// already running cannot put its older answer back.
func (c *Cache) Invalidate(tenantID string) {
	c.mu.Lock()
	delete(c.entries, tenantID)
	c.gen[tenantID]++
	c.mu.Unlock()
}

// Latest reads the store, never the cache.
func (c *Cache) Latest(ctx context.Context, tenantID string) (Revision, bool, error) {
	if c.store == nil {
		return Revision{}, false, ErrUnavailable
	}
	return c.store.Latest(ctx, tenantID)
}

// History reads the store.
func (c *Cache) History(ctx context.Context, tenantID string, limit int, beforeRevision int64) ([]Revision, error) {
	if c.store == nil {
		return nil, ErrUnavailable
	}
	return c.store.History(ctx, tenantID, limit, beforeRevision)
}

// Append writes through the store and clears the tenant's entry whatever the outcome.
func (c *Cache) Append(ctx context.Context, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64) (Revision, error) {
	if c.store == nil {
		return Revision{}, ErrUnavailable
	}
	defer c.Invalidate(tenantID)
	return c.store.Append(ctx, tenantID, doc, source, changeID, actor, expectRevision)
}

// SeedIfEmpty writes through the store and clears the tenant's entry whatever the outcome.
func (c *Cache) SeedIfEmpty(ctx context.Context, tenantID string, doc Document) (bool, error) {
	if c.store == nil {
		return false, ErrUnavailable
	}
	defer c.Invalidate(tenantID)
	return c.store.SeedIfEmpty(ctx, tenantID, doc)
}

// AppendTx is PostgresStore.AppendTx with this cache's bootstrap group (Tasks 4 and 5 call it through
// deps.roleMappings()); without a store it is ErrUnavailable. The caller calls Invalidate after its commit.
func (c *Cache) AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64, now time.Time) (Revision, error) {
	if c.store == nil {
		return Revision{}, ErrUnavailable
	}
	return appendTx(ctx, tx, tenantID, doc, c.bootstrap, source, changeID, actor, expectRevision, now)
}
