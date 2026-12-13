package taint

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

// TestLeaseRenewalKeepsTheRunBound: a renewable binding reads the lease end current at
// each step; a renewal extends it only through Renew on a live key and never moves it back; a
// lost key fails the renewal, leaves the lease as it was and is never recreated.
func TestLeaseRenewalKeepsTheRunBound(t *testing.T) {
	ctx := context.Background()
	runs := newMemRuns()
	first := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	for name, bad := range map[string]func() (*Lease, error){
		"bad tenant": func() (*Lease, error) { return NewLease("tenant-a", first) },
		"bad run":    func() (*Lease, error) { return NewLease(tenantA, Run{ID: "run-1", LeaseUntil: first.LeaseUntil}) },
		"expired lease": func() (*Lease, error) {
			return NewLease(tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)})
		},
	} {
		if _, err := bad(); !errors.Is(err, ErrLeaseConfig) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	lease, err := NewLease(tenantA, first)
	if err != nil {
		t.Fatal(err)
	}
	bound := WithLease(ctx, lease)
	if got, ok := RunFrom(bound); !ok || got.ID != runA || !got.LeaseUntil.Equal(first.LeaseUntil) || lease.TenantID() != tenantA {
		t.Fatalf("RunFrom = %+v %v", got, ok)
	}
	// Never started: the renewal is refused and the lease is unchanged.
	if err = lease.Renew(ctx, runs, time.Now().Add(time.Hour)); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("renew of a run never started: %v", err)
	}
	if got, _ := RunFrom(bound); !got.LeaseUntil.Equal(first.LeaseUntil) {
		t.Fatal("refused renewal moved the lease")
	}
	if err = runs.Start(ctx, tenantA, first); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err = lease.Renew(ctx, runs, later); err != nil {
		t.Fatal(err)
	}
	if got, _ := RunFrom(bound); !got.LeaseUntil.Equal(later) {
		t.Fatalf("renewed lease = %v, want %v", got.LeaseUntil, later)
	}
	// A step joins with the renewed lease after the first one would have expired.
	if _, err = Propagate(ctx, runs, tenantA, lease.Run(), runEnvelope([]string{"secret"}, "pii")); err != nil {
		t.Fatal(err)
	}
	// A shorter renewal is accepted by the store but never moves the lease back.
	if err = lease.Renew(ctx, runs, time.Now().Add(time.Minute)); err != nil || !lease.Run().LeaseUntil.Equal(later) {
		t.Fatalf("lease moved back: %v %v", lease.Run().LeaseUntil, err)
	}
	// Another tenant's lease on the same run is refused.
	foreign, _ := NewLease(tenantB, first)
	if err = foreign.Renew(ctx, runs, later); !errors.Is(err, ErrRunTenantMismatch) {
		t.Fatalf("foreign renewal: %v", err)
	}
	// Lost key: the renewal fails and does not recreate the key, so the run stays lost.
	runs.drop(runA)
	if err = lease.Renew(ctx, runs, later.Add(time.Hour)); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("renew of a lost run: %v", err)
	}
	if _, err = Propagate(ctx, runs, tenantA, lease.Run(), runEnvelope([]string{"public"}, "")); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("renewal recreated a lost run: %v", err)
	}
	if err = lease.Renew(ctx, nil, later); !errors.Is(err, ErrLeaseConfig) {
		t.Fatalf("nil store: %v", err)
	}
	// A nil *Lease binds nothing.
	if _, ok := RunFrom(WithLease(ctx, nil)); ok {
		t.Fatal("nil lease bound a run")
	}
}

// TestKeepAliveRenewsUntilStoppedOrLost: KeepAlive renews at every tick, stops cleanly
// when its context ends, and stops with ErrRunTaintLost once the key is gone.
func TestKeepAliveRenewsUntilStoppedOrLost(t *testing.T) {
	runs := newMemRuns()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}
	if err := runs.Start(context.Background(), tenantA, run); err != nil {
		t.Fatal(err)
	}
	lease, _ := NewLease(tenantA, run)
	for _, bad := range [][2]time.Duration{{time.Minute, 0}, {time.Minute, time.Minute}, {time.Second, 2 * time.Second}} {
		if err := KeepAlive(context.Background(), runs, lease, bad[0], bad[1]); !errors.Is(err, ErrLeaseConfig) {
			t.Fatalf("KeepAlive(%v, %v) = %v", bad[0], bad[1], err)
		}
	}
	if err := KeepAlive(context.Background(), nil, lease, time.Minute, time.Millisecond); !errors.Is(err, ErrLeaseConfig) {
		t.Fatalf("nil store: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- KeepAlive(ctx, runs, lease, 2*time.Hour, 2*time.Millisecond) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		runs.mu.Lock()
		n := runs.renewals
		runs.mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("renewals = %d after 5s", n)
		}
		time.Sleep(time.Millisecond)
	}
	if !lease.Run().LeaseUntil.After(time.Now().Add(time.Hour)) {
		t.Fatalf("lease not extended: %v", lease.Run().LeaseUntil)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stopped KeepAlive = %v", err)
	}
	// Lost: KeepAlive returns the store's verdict at the next tick.
	runs.drop(runA)
	if err := KeepAlive(context.Background(), runs, lease, time.Hour, time.Millisecond); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("KeepAlive on a lost run = %v", err)
	}
	// An unavailable store is retried until the lease runs out, then the run is lost.
	down := newMemRuns()
	down.err = errors.New("valkey down")
	short, _ := NewLease(tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(20 * time.Millisecond)})
	if err := KeepAlive(context.Background(), down, short, time.Hour, 5*time.Millisecond); !errors.Is(err, ErrRunTaintLost) {
		t.Fatalf("KeepAlive with the store down = %v", err)
	}
}

// TestValkeyRunStoreRenew: Renew is one atomic EVAL of the renew script (existence, owner and
// started marker checked before the TTL is extended, never shortened); lost and foreign keys and
// error replies fail closed, and an expired lease is refused before the store.
func TestValkeyRunStoreRenew(t *testing.T) {
	ctx := context.Background()
	run := Run{ID: runA, LeaseUntil: time.Now().Add(time.Hour)}
	f := startFakeValkey(t, "+OK\r\n")
	store, _ := NewValkeyRunStore(f.ln.Addr().String(), "pw")
	if err := store.Renew(ctx, tenantA, run); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	c := f.commands[1]
	f.mu.Unlock()
	if c[0] != "EVAL" || c[1] != renewScript || c[2] != "1" || c[3] != RunKey(runA) || c[4] != "o:"+tenantA {
		t.Fatalf("renew command %q", c)
	}
	ttl, _ := strconv.ParseInt(c[5], 10, 64)
	if min := (time.Hour + RunTaintGrace - 5*time.Second).Milliseconds(); ttl < min || ttl > (time.Hour+RunTaintGrace).Milliseconds() {
		t.Fatalf("ttl %dms is not lease remaining plus grace", ttl)
	}
	for reply, want := range map[string]error{
		"-TAINT_LOST run taint key missing\r\n":        ErrRunTaintLost,
		"-TAINT_LOST run not started\r\n":              ErrRunTaintLost,
		"-TAINT_OWNER run owned by another tenant\r\n": ErrRunTenantMismatch,
		"-ERR boom\r\n": ErrRunStoreUnavailable,
		":1\r\n":        ErrRunStoreUnavailable,
	} {
		fb := startFakeValkey(t, reply)
		s, _ := NewValkeyRunStore(fb.ln.Addr().String(), "pw")
		if err := s.Renew(ctx, tenantA, run); !errors.Is(err, want) {
			t.Fatalf("renew %q: %v, want %v", reply, err, want)
		}
	}
	if err := store.Renew(ctx, tenantA, Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)}); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("renew with expired lease: %v", err)
	}
	if err := store.Renew(ctx, "tenant-a", run); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("renew with bad tenant: %v", err)
	}
}
