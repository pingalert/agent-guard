package invoke

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// restoringRunStore is a fakeRunStore that can also restore (taint.RunRestorer): it records Stage, Arm
// and Renew in order, with settable Stage and Arm errors.
type restoringRunStore struct {
	fakeRunStore
	rmu      sync.Mutex
	calls    []string
	stages   []restoreCall
	arms     []restoreCall
	stageErr error
	armErr   error
}

type restoreCall struct {
	tenant string
	run    taint.Run
	taint  taint.Taint
}

func (r *restoringRunStore) Stage(_ context.Context, tenantID string, run taint.Run, restored taint.Taint) error {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	r.calls = append(r.calls, "stage")
	r.stages = append(r.stages, restoreCall{tenantID, run, restored})
	return r.stageErr
}

func (r *restoringRunStore) Arm(_ context.Context, tenantID string, run taint.Run) error {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	r.calls = append(r.calls, "arm")
	r.arms = append(r.arms, restoreCall{tenant: tenantID, run: run})
	return r.armErr
}

func (r *restoringRunStore) Renew(ctx context.Context, tenantID string, run taint.Run) error {
	r.rmu.Lock()
	r.calls = append(r.calls, "renew")
	r.rmu.Unlock()
	return r.fakeRunStore.Renew(ctx, tenantID, run)
}

func (r *restoringRunStore) recorded() []string {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	return append([]string(nil), r.calls...)
}

var _ taint.RunRestorer = (*restoringRunStore)(nil)

func within(got, want time.Time) bool {
	d := got.Sub(want)
	return d > -time.Second && d < time.Second
}

// TestRunTaintStageAndRevive (F16, F17): Stage stages through the store's restorer with a lease from now;
// Revive is one Lease.Arm (no Renew) that moves the lease end only when the arm succeeds; a store that
// cannot restore is ErrRunTaintUnavailable; the renewal interval is a third of the lease, at most 30 s.
func TestRunTaintStageAndRevive(t *testing.T) {
	ctx := context.Background()
	restored, err := taint.NewTaint([]string{"confidential"}, []string{"pii", "restored"})
	if err != nil {
		t.Fatal(err)
	}

	plain, err := NewRunTaint(&fakeRunStore{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = plain.Stage(ctx, types.TenantID(unitTenant), types.AgentRunID(unitRun), restored); !errors.Is(err, ErrRunTaintUnavailable) {
		t.Fatalf("Stage without a restorer = %v", err)
	}
	plainLease, err := taint.NewLease(unitTenant, taint.Run{ID: unitRun, LeaseUntil: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err = plain.Revive(ctx, plainLease); !errors.Is(err, ErrRunTaintUnavailable) {
		t.Fatalf("Revive without a restorer = %v", err)
	}

	store := &restoringRunStore{}
	rt, err := NewRunTaint(store, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = rt.Stage(ctx, types.TenantID(unitTenant), types.AgentRunID(unitRun), restored); err != nil {
		t.Fatal(err)
	}
	if len(store.stages) != 1 || store.stages[0].tenant != unitTenant || store.stages[0].run.ID != unitRun ||
		!within(store.stages[0].run.LeaseUntil, time.Now().Add(time.Hour)) || !store.stages[0].taint.Equal(restored) {
		t.Fatalf("stages %+v", store.stages)
	}

	first := time.Now().Add(time.Minute)
	lease, err := taint.NewLease(unitTenant, taint.Run{ID: unitRun, LeaseUntil: first})
	if err != nil {
		t.Fatal(err)
	}
	if err = rt.Revive(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if got := store.recorded(); len(got) != 2 || got[1] != "arm" {
		t.Fatalf("calls %v, want stage then exactly one arm (no renew)", got)
	}
	if len(store.arms) != 1 || store.arms[0].tenant != unitTenant || store.arms[0].run.ID != unitRun ||
		!within(store.arms[0].run.LeaseUntil, time.Now().Add(time.Hour)) {
		t.Fatalf("arms %+v", store.arms)
	}
	if !lease.Run().LeaseUntil.Equal(time.Unix(0, store.arms[0].run.LeaseUntil.UnixNano())) {
		t.Fatalf("lease end %v, want the armed end %v", lease.Run().LeaseUntil, store.arms[0].run.LeaseUntil)
	}

	failing := &restoringRunStore{armErr: taint.ErrRunTaintLost}
	rf, err := NewRunTaint(failing, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	failedLease, err := taint.NewLease(unitTenant, taint.Run{ID: unitRun, LeaseUntil: first})
	if err != nil {
		t.Fatal(err)
	}
	if err = rf.Revive(ctx, failedLease); !errors.Is(err, taint.ErrRunTaintLost) {
		t.Fatalf("Revive with a failing arm = %v", err)
	}
	if got := failing.recorded(); len(got) != 1 || got[0] != "arm" {
		t.Fatalf("calls %v after a failed arm, want one arm and no renew", got)
	}
	if !failedLease.Run().LeaseUntil.Equal(time.Unix(0, first.UnixNano())) {
		t.Fatalf("a failed arm moved the lease end to %v", failedLease.Run().LeaseUntil)
	}

	if err = lease.Arm(ctx, nil, time.Now().Add(time.Hour)); !errors.Is(err, taint.ErrLeaseConfig) {
		t.Fatalf("Lease.Arm with a nil restorer = %v", err)
	}

	for lease, want := range map[time.Duration]time.Duration{time.Hour: 30 * time.Second, 30 * time.Second: 10 * time.Second, time.Millisecond: time.Millisecond} {
		r, err := NewRunTaint(&fakeRunStore{}, lease)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.RenewInterval(); got != want {
			t.Fatalf("RenewInterval for a %s lease = %s, want %s", lease, got, want)
		}
	}
}
