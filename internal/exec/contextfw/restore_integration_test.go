//go:build integration

package contextfw

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// TestRunTaintRestoreOnValkey: against a real Valkey, Stage writes a lost run's restored taint
// unarmed (no started marker, so Get, Merge and Renew keep answering lost), unions into an existing key of
// the same tenant without shortening its TTL, refuses another tenant's key and a union past the 128-member
// bound with nothing added; Arm adds the marker only to an existing key of the same tenant; Lease.Arm arms
// and moves the key's TTL and the lease end in one step, and leaves the lease as it was on a failure.
func TestRunTaintRestoreOnValkey(t *testing.T) {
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
	members := func(runID string) []string {
		m := vk.do(t, "SMEMBERS", taint.RunKey(runID))
		slices.Sort(m)
		return m
	}
	scard := func(runID string) int {
		n, _ := strconv.Atoi(vk.do(t, "SCARD", taint.RunKey(runID))[0])
		return n
	}
	mustTaint := func(levels, labels []string) taint.Taint {
		tt, err := taint.NewTaint(levels, labels)
		if err != nil {
			t.Fatal(err)
		}
		return tt
	}

	// Stage of a missing key: created with the owner, the levels and the labels, never started.
	runID := "01999999-0000-7000-8000-0000000001a1"
	hour := taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Hour)}
	if err = runs.Stage(ctx, tenant, hour, mustTaint([]string{"confidential"}, []string{"pii", "restored"})); err != nil {
		t.Fatal(err)
	}
	if got, want := members(runID), []string{"c:confidential", "l:pii", "l:restored", "o:" + tenant}; !slices.Equal(got, want) {
		t.Fatalf("staged members %q, want %q", got, want)
	}
	if got, lo := pttl(runID), (time.Hour + taint.RunTaintGrace - 10*time.Second).Milliseconds(); got < lo || got > (time.Hour+taint.RunTaintGrace).Milliseconds() {
		t.Fatalf("staged ttl %dms, want within 10 s of lease plus grace", got)
	}
	if _, err = runs.Get(ctx, tenant, runID); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("get of a staged key: %v, want lost", err)
	}
	if _, err = runs.Merge(ctx, tenant, hour, mustTaint([]string{"public"}, nil)); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("merge into a staged key: %v, want lost", err)
	}
	if err = runs.Renew(ctx, tenant, hour); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("renew of a staged key: %v, want lost", err)
	}

	// A second stage with other labels and a shorter lease: a union, the TTL not shortened.
	before := pttl(runID)
	if err = runs.Stage(ctx, tenant, taint.Run{ID: runID, LeaseUntil: time.Now().Add(time.Minute)}, mustTaint([]string{"internal"}, []string{"finance"})); err != nil {
		t.Fatal(err)
	}
	if got, want := members(runID), []string{"c:confidential", "c:internal", "l:finance", "l:pii", "l:restored", "o:" + tenant}; !slices.Equal(got, want) {
		t.Fatalf("members after a second stage %q, want %q", got, want)
	}
	if got := pttl(runID); got < before-10*time.Second.Milliseconds() {
		t.Fatalf("a shorter stage shortened the ttl from %dms to %dms", before, got)
	}

	// Another tenant: refused, nothing changed.
	snapshot := members(runID)
	if err = runs.Stage(ctx, other, hour, mustTaint([]string{"public"}, []string{"foreign"})); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("foreign stage: %v", err)
	}
	if err = runs.Arm(ctx, other, hour); !errors.Is(err, taint.ErrRunTenantMismatch) {
		t.Fatalf("foreign arm: %v", err)
	}
	if got := members(runID); !slices.Equal(got, snapshot) {
		t.Fatalf("a foreign stage or arm changed the key: %q, was %q", got, snapshot)
	}

	// Arm: the staged taint becomes readable.
	if err = runs.Arm(ctx, tenant, hour); err != nil {
		t.Fatal(err)
	}
	got, err := runs.Get(ctx, tenant, runID)
	if err != nil || !got.Equal(mustTaint([]string{"internal", "confidential"}, []string{"finance", "pii", "restored"})) {
		t.Fatalf("get after arm = %+v %v", got, err)
	}
	// Staging into an armed key (holding s:started) adds members but never extends its TTL.
	armed := "01999999-0000-7000-8000-0000000001a7"
	if err = runs.Stage(ctx, tenant, taint.Run{ID: armed, LeaseUntil: time.Now().Add(time.Hour)}, mustTaint([]string{"internal"}, nil)); err != nil {
		t.Fatal(err)
	}
	if err = runs.Arm(ctx, tenant, taint.Run{ID: armed, LeaseUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	vk.do(t, "PEXPIRE", taint.RunKey(armed), "2000")
	if err = runs.Stage(ctx, tenant, taint.Run{ID: armed, LeaseUntil: time.Now().Add(time.Minute)}, mustTaint([]string{"internal"}, []string{"late"})); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(members(armed), "s:started") {
		t.Fatalf("staging into an armed key dropped s:started: %q", members(armed))
	}
	if got := pttl(armed); got <= 0 || got > 2000 {
		t.Fatalf("staging into an armed key left ttl %dms, want at most 2000 (not extended to the lease)", got)
	}
	missing := "01999999-0000-7000-8000-0000000001a2"
	if err = runs.Arm(ctx, tenant, taint.Run{ID: missing, LeaseUntil: time.Now().Add(time.Hour)}); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("arm of a missing key: %v, want lost", err)
	}
	if vk.do(t, "EXISTS", taint.RunKey(missing))[0] != "0" {
		t.Fatal("arm created a key")
	}

	// Stage into a started key of the same tenant: a union that keeps it started.
	started := "01999999-0000-7000-8000-0000000001a3"
	if err = runs.Start(ctx, tenant, taint.Run{ID: started, LeaseUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err = runs.Stage(ctx, tenant, taint.Run{ID: started, LeaseUntil: time.Now().Add(time.Hour)}, mustTaint([]string{"internal"}, []string{"pii"})); err != nil {
		t.Fatal(err)
	}
	if got, want := members(started), []string{"c:internal", "l:pii", "o:" + tenant, "s:started"}; !slices.Equal(got, want) {
		t.Fatalf("members after a stage into a started key %q, want %q", got, want)
	}
	if got, err := runs.Get(ctx, tenant, started); err != nil || !got.Equal(mustTaint([]string{"internal"}, []string{"pii"})) {
		t.Fatalf("get of a started key after a stage = %+v %v", got, err)
	}

	// The member cap: owner and marker plus 126 staged members is 128 (accepted); one more is refused.
	full := "01999999-0000-7000-8000-0000000001a4"
	fullRun := taint.Run{ID: full, LeaseUntil: time.Now().Add(time.Hour)}
	if err = runs.Start(ctx, tenant, fullRun); err != nil {
		t.Fatal(err)
	}
	labels := make([]string, 125)
	for i := range labels {
		labels[i] = fmt.Sprintf("l%03d", i)
	}
	if err = runs.Stage(ctx, tenant, fullRun, mustTaint([]string{"internal"}, labels)); err != nil {
		t.Fatalf("stage to exactly 128 members: %v", err)
	}
	if n := scard(full); n != 128 {
		t.Fatalf("SCARD %d, want 128", n)
	}
	if err = runs.Stage(ctx, tenant, fullRun, mustTaint([]string{"internal"}, []string{"one-more"})); !errors.Is(err, taint.ErrInvalidTaint) {
		t.Fatalf("stage to 129 members: %v, want ErrInvalidTaint", err)
	}
	if n := scard(full); n != 128 {
		t.Fatalf("SCARD %d after a refused stage, want 128", n)
	}
	if vk.do(t, "SISMEMBER", taint.RunKey(full), "l:one-more")[0] != "0" {
		t.Fatal("a refused stage added its label")
	}

	// Lease.Arm over the real store: armed, the TTL and the lease end moved in one step.
	leased := "01999999-0000-7000-8000-0000000001a5"
	minute := taint.Run{ID: leased, LeaseUntil: time.Now().Add(time.Minute)}
	if err = runs.Stage(ctx, tenant, minute, mustTaint([]string{"internal"}, []string{"restored"})); err != nil {
		t.Fatal(err)
	}
	lease, err := taint.NewLease(tenant, minute)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(10 * time.Minute)
	if err = lease.Arm(ctx, runs, until); err != nil {
		t.Fatal(err)
	}
	if vk.do(t, "SISMEMBER", taint.RunKey(leased), "s:started")[0] != "1" {
		t.Fatal("Lease.Arm did not arm the key")
	}
	if got, lo := pttl(leased), (10*time.Minute + taint.RunTaintGrace - 10*time.Second).Milliseconds(); got < lo || got > (10*time.Minute+taint.RunTaintGrace).Milliseconds() {
		t.Fatalf("armed ttl %dms, want within 10 s of 10 min plus grace", got)
	}
	if !lease.Run().LeaseUntil.Equal(time.Unix(0, until.UnixNano())) {
		t.Fatalf("lease end %v, want %v", lease.Run().LeaseUntil, until)
	}
	gone := "01999999-0000-7000-8000-0000000001a6"
	goneRun := taint.Run{ID: gone, LeaseUntil: time.Now().Add(time.Minute)}
	goneLease, err := taint.NewLease(tenant, goneRun)
	if err != nil {
		t.Fatal(err)
	}
	if err = goneLease.Arm(ctx, runs, time.Now().Add(10*time.Minute)); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("Lease.Arm of a missing key: %v, want lost", err)
	}
	if !goneLease.Run().LeaseUntil.Equal(goneRun.LeaseUntil) {
		t.Fatalf("a failed Lease.Arm moved the lease end to %v", goneLease.Run().LeaseUntil)
	}
}
