package taint

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Lease renewal. A run's taint key lives for its lease plus RunTaintGrace, so a run
// that outlives its first lease must have the lease renewed while the key is still there. A
// Lease is the renewable binding of one AgentRun: the runtime that executes the run binds it
// (WithLease), every step reads the lease end current at that moment (RunFrom), and KeepAlive
// renews it through RunStore.Renew until the run ends. Renew never recreates a lost key, so a
// run whose key expired or was evicted between renewals stays lost (ErrRunTaintLost) and every
// later step is denied; KeepAlive then stops and the lease runs out.

// ErrLeaseConfig: a Lease or a KeepAlive was given an invalid tenant, run or interval.
var ErrLeaseConfig = errors.New("taint: lease needs a tenant, a run, an unexpired lease and a renewal interval shorter than the extension")

// Lease is a renewable run binding. The zero value is not usable; use NewLease.
type Lease struct {
	tenantID string
	id       string
	until    atomic.Int64 // UnixNano of the lease end; only ever moves forward
	mu       sync.Mutex   // serializes renewals
}

// NewLease returns the renewable binding of run in tenantID.
func NewLease(tenantID string, run Run) (*Lease, error) {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) || !run.LeaseUntil.After(time.Now()) {
		return nil, ErrLeaseConfig
	}
	l := &Lease{tenantID: tenantID, id: run.ID}
	l.until.Store(run.LeaseUntil.UnixNano())
	return l, nil
}

// WithLease binds l to the context (the renewable form of WithRun).
func WithLease(ctx context.Context, l *Lease) context.Context {
	return context.WithValue(ctx, runKey{}, l)
}

// Run is the run with the lease end current now.
func (l *Lease) Run() Run {
	return Run{ID: l.id, LeaseUntil: time.Unix(0, l.until.Load())}
}

// TenantID is the tenant the run belongs to.
func (l *Lease) TenantID() string { return l.tenantID }

// Renew extends the run's taint key to until plus RunTaintGrace through store.Renew and, when
// the store accepts, moves the lease end to until (never backwards). A store error leaves the
// lease as it was: ErrRunTaintLost and ErrRunTenantMismatch are final for this run.
func (l *Lease) Renew(ctx context.Context, store RunStore, until time.Time) error {
	if store == nil {
		return ErrLeaseConfig
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := store.Renew(ctx, l.tenantID, Run{ID: l.id, LeaseUntil: until}); err != nil {
		return err
	}
	if n := until.UnixNano(); n > l.until.Load() {
		l.until.Store(n)
	}
	return nil
}

// KeepAlive renews l every interval to now plus extend until ctx is done (nil). It stops with
// the store's error when the run's key is lost or owned by another tenant (final), and with
// ErrRunTaintLost when the lease ran out before a renewal succeeded; any other renewal error is
// retried at the next tick. interval must be positive and shorter than extend.
func KeepAlive(ctx context.Context, store RunStore, l *Lease, extend, interval time.Duration) error {
	if store == nil || l == nil || interval <= 0 || interval >= extend {
		return ErrLeaseConfig
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		err := l.Renew(ctx, store, time.Now().Add(extend))
		switch {
		case err == nil:
		case errors.Is(err, ErrRunTaintLost), errors.Is(err, ErrRunTenantMismatch):
			return err
		case ctx.Err() != nil:
			return nil
		case !l.Run().LeaseUntil.After(time.Now()):
			return ErrRunTaintLost
		}
	}
}
