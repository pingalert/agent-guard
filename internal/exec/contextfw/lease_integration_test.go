//go:build integration

package contextfw

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// TestRunTaintLeaseRenewalOnValkey: against a real Valkey, a renewal extends a started
// run's key TTL to the new lease plus the grace and never shortens it; a renewal of a key that
// was deleted or expired fails as lost and leaves the key absent; another tenant's renewal is
// refused; KeepAlive keeps a run with a short first lease alive past it.
func TestRunTaintLeaseRenewalOnValkey(t *testing.T) {
	vk := startValkey(t)
	runs, err := taint.NewValkeyRunStore(vk.addr, vk.password)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const tenant = "01999999-0000-7000-8000-000000000001"
	const other = "01999999-0000-7000-8000-000000000002"
	pttl := func(runID string) int64 {
		n, _ := strconv.ParseInt(vk.do(t, "PTTL", taint.RunKey(runID))[0], 10, 64)
		return n
	}
	runID := "01999999-0000-7000-8000-0000000000d1"
	if err = runs.Renew(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Hour)}); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("renew of a run never started: %v", err)
	}
	if vk.do(t, "EXISTS", taint.RunKey(runID))[0] != "0" {
		t.Fatal("renewal created a run key")
	}
	if err = runs.Start(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got := pttl(runID); got > (time.Minute + taint.RunTaintGrace).Milliseconds() {
		t.Fatalf("start ttl %d", got)
	}
	if err = runs.Renew(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := pttl(runID); got < (time.Hour + taint.RunTaintGrace - 10*time.Second).Milliseconds() {
		t.Fatalf("renewed ttl %dms", got)
	}
	if err = runs.Renew(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got := pttl(runID); got < (time.Hour + taint.RunTaintGrace - 10*time.Second).Milliseconds() {
		t.Fatalf("a shorter renewal shortened the ttl to %dms", got)
	}
	if err = runs.Renew(ctx, other, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Hour)}); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("foreign renewal: %v", err)
	}
	vk.do(t, "DEL", taint.RunKey(runID))
	if err = runs.Renew(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Hour)}); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("renew of a deleted run: %v", err)
	}
	if vk.do(t, "EXISTS", taint.RunKey(runID))[0] != "0" {
		t.Fatal("renewal recreated a deleted run key")
	}

	// KeepAlive: a 1.5s first lease (TTL lease + grace in Valkey) whose lease the binding
	// extends; the bound run is still live after the first lease ends.
	short := "01999999-0000-7000-8000-0000000000d2"
	first := taint.Run{ID: short, LeaseUntil: time.Now().Add(1500 * time.Millisecond)}
	if err = runs.Start(ctx, tenant, first); err != nil {
		t.Fatal(err)
	}
	lease, err := taint.NewLease(tenant, first)
	if err != nil {
		t.Fatal(err)
	}
	kctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- taint.KeepAlive(kctx, runs, lease, 3*time.Second, 300*time.Millisecond) }()
	time.Sleep(2 * time.Second)
	bound, ok := taint.RunFrom(taint.WithLease(ctx, lease))
	if !ok || !bound.LeaseUntil.After(time.Now()) {
		t.Fatalf("lease not renewed past the first: %+v", bound)
	}
	env := testEnvelope(tenant)
	env.Classification = []string{"public"}
	if _, err = taint.Propagate(ctx, runs, tenant, bound, env); err != nil {
		t.Fatalf("step after the first lease: %v", err)
	}
	stop()
	if err = <-done; err != nil {
		t.Fatalf("KeepAlive = %v", err)
	}
}
