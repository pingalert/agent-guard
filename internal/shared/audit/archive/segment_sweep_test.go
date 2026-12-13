package archive

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

type sweepStore struct {
	*memoryStore
	locked map[string]bool
	failOn string
	calls  []string
}

func (s *sweepStore) DeleteAllVersions(tenantID, key string) error {
	s.calls = append(s.calls, key)
	switch {
	case s.locked[key]:
		return object.ErrObjectLocked
	case key == s.failOn:
		return errors.New("store down")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objects, key)
	return nil
}

func records(created ...time.Time) []SegmentRecord {
	out := make([]SegmentRecord, len(created))
	for i, c := range created {
		out[i] = SegmentRecord{Index: int64(i), ObjectKey: "k" + string(rune('0'+i)), CreatedAt: c, RetainUntil: c.Add(365 * day)}
	}
	return out
}

func TestPlanSegmentSweep(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	old := now.Add(-366 * day)
	edge := now.Add(-365 * day) // retain_until == now: still retained
	young := now.Add(-10 * day)
	idx := func(plan []SegmentRecord) []int64 {
		var out []int64
		for _, r := range plan {
			out = append(out, r.Index)
		}
		return out
	}
	eq := func(got []SegmentRecord, want ...int64) {
		t.Helper()
		g := idx(got)
		if len(g) != len(want) {
			t.Fatalf("plan %v, want %v", g, want)
		}
		for i := range g {
			if g[i] != want[i] {
				t.Fatalf("plan %v, want %v", g, want)
			}
		}
	}
	rs := records(old, old, old, edge, young)
	eq(planSegmentSweep(rs, -1, now, false, 100), 0, 1, 2)
	eq(planSegmentSweep(rs, 0, now, false, 100), 1, 2)
	eq(planSegmentSweep(rs, 2, now, false, 100))
	eq(planSegmentSweep(rs, -1, now, false, 2), 0, 1)
	eq(planSegmentSweep(rs, -1, now, true, 100))
	eq(planSegmentSweep(records(young, old), -1, now, false, 100)) // stops at the first retained segment
	if DefaultSegmentSweepMax != 100 {
		t.Fatalf("DefaultSegmentSweepMax = %d, want 100", DefaultSegmentSweepMax)
	}
	many := make([]time.Time, 101)
	for i := range many {
		many[i] = old
	}
	var first100 []int64
	for i := int64(0); i < 100; i++ {
		first100 = append(first100, i)
	}
	eq(planSegmentSweep(records(many...), -1, now, false, DefaultSegmentSweepMax), first100...)
	later := records(old, old)
	later[1].RetainUntil = now.Add(day) // the row's own retain_until is later than created_at + 365 days
	eq(planSegmentSweep(later, -1, now, false, 100), 0)
}

func TestDeleteSegments(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	plan := records(now, now, now)
	store := func() *sweepStore {
		m := newMemoryStore()
		for _, r := range plan {
			m.objects[r.ObjectKey] = []byte("x")
		}
		return &sweepStore{memoryStore: m, locked: map[string]bool{}}
	}
	s := store()
	through, deleted, locked, err := deleteSegments(s, "t", -1, plan)
	if err != nil || locked || deleted != 3 || through != 2 || len(s.objects) != 0 {
		t.Fatalf("all deleted: through %d deleted %d locked %v err %v", through, deleted, locked, err)
	}
	s = store()
	s.locked["k1"] = true
	through, deleted, locked, err = deleteSegments(s, "t", -1, plan)
	if err != nil || !locked || deleted != 1 || through != 0 || len(s.calls) != 2 {
		t.Fatalf("locked at 1: through %d deleted %d locked %v err %v calls %v; a refusal is not an error and ends the run", through, deleted, locked, err, s.calls)
	}
	s = store()
	s.failOn = "k1"
	through, deleted, locked, err = deleteSegments(s, "t", 5, plan)
	if !errors.Is(err, ErrUnavailable) || locked || deleted != 1 || through != 0 {
		t.Fatalf("store down at 1: through %d deleted %d locked %v err %v", through, deleted, locked, err)
	}
	if through, deleted, _, err = deleteSegments(store(), "t", 7, nil); err != nil || deleted != 0 || through != 7 {
		t.Fatalf("empty plan moved the cursor: %d %d %v", through, deleted, err)
	}
}

func TestSegmentSweepOutcome(t *testing.T) {
	base := TenantOutcome{TenantID: "t", Outcome: FleetFailed}
	check := func(name string, got TenantOutcome, outcome, reason string) {
		t.Helper()
		if got.Outcome != outcome || got.Reason != reason {
			t.Fatalf("%s = %+v, want %s/%s", name, got, outcome, reason)
		}
	}
	check("ok", segmentSweepOutcome(base, SegmentSweepResult{Deleted: 3}, nil, false), FleetOK, "")
	if got := segmentSweepOutcome(base, SegmentSweepResult{Deleted: 3}, nil, false); got.Deleted != 3 {
		t.Fatalf("deleted = %d, want 3", got.Deleted)
	}
	check("held", segmentSweepOutcome(base, SegmentSweepResult{Held: true}, nil, false), FleetHeld, "")
	check("locked", segmentSweepOutcome(base, SegmentSweepResult{Locked: true, Deleted: 1}, nil, false), FleetLocked, "")
	check("no tenant row", segmentSweepOutcome(base, SegmentSweepResult{}, ErrNotFound, false), FleetSkipped, "no_tenant_row")
	check("store down", segmentSweepOutcome(base, SegmentSweepResult{}, ErrUnavailable, false), FleetFailed, "unavailable")
	check("spent", segmentSweepOutcome(base, SegmentSweepResult{}, ErrUnavailable, true), FleetFailed, "budget")
	if needsAction(TenantOutcome{Outcome: FleetLocked}) {
		t.Fatal("a locked outcome is routine, not an action")
	}
	if (&FleetReport{}).ExitCode() != 0 {
		t.Fatal("empty report exit")
	}
	r := FleetReport{}
	r.add(TenantOutcome{Outcome: FleetLocked})
	if r.ExitCode() != 0 || r.Failed != 0 {
		t.Fatalf("a locked tenant made the run fail: exit %d failed %d", r.ExitCode(), r.Failed)
	}
}

func TestFleetRunSegmentSweepNeedsStore(t *testing.T) {
	if _, err := (&FleetRunner{}).Run(nil, FleetSegmentSweep); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("segment-sweep without a store = %v, want ErrUnavailable", err)
	}
}

func TestVerifierExpiredSegments(t *testing.T) {
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	store, index, segments := archiveFixture(t, f)
	key, _ := segments[0].ObjectKey()
	delete(store.objects, key)
	through := int64(0)
	v := Verifier{Index: index, Store: store, Now: fixedNow(f.WindowEnd), Swept: func(context.Context) (int64, error) { return through, nil }}
	result, err := v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
	if err != nil || result.OK || result.BrokenAt != "segment:0" || result.Reason != "missing segment object" {
		t.Fatalf("a missing object inside its retention = %+v: %v, want broken missing segment object", result, err)
	}
	v.Now = fixedNow(f.WindowEnd.Add(366 * day))
	result, err = v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
	if err != nil || !result.OK || result.Expired != 1 || result.Segments != len(segments)-1 {
		t.Fatalf("a missing object past its retention = %+v: %v, want ok with 1 expired", result, err)
	}
	through = -1 // past its retention, but not recorded by the sweep (held tenant, or removed by another party)
	result, err = v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
	if err != nil || result.OK || result.BrokenAt != "segment:0" || result.Reason != "missing segment object" {
		t.Fatalf("a missing object the sweep did not record = %+v: %v, want broken missing segment object", result, err)
	}
	v.Swept = nil
	if result, err = v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd); err != nil || result.OK {
		t.Fatalf("without Swept = %+v: %v, want broken: no segment is expired", result, err)
	}
	v.Swept = func(context.Context) (int64, error) { return 0, errors.New("db down") }
	if _, err = v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unreadable sweep record = %v, want ErrUnavailable", err)
	}
	through = int64(len(segments) - 1)
	v.Swept = func(context.Context) (int64, error) { return through, nil }
	for i := range segments {
		k, _ := segments[i].ObjectKey()
		delete(store.objects, k)
	}
	result, err = v.Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
	if err != nil || !result.OK || result.Expired != len(segments) || result.Segments != 0 {
		t.Fatalf("every segment expired = %+v: %v, want ok", result, err)
	}
}
