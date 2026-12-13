package archive

// unit tests of the fleet mode (fleet.go). No Docker: fakes, a blocking database/sql
// driver and the memory store only. The Postgres-backed fleet tests are fleet_integration_test.go.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// ---- fakes ----

// fleetCalls records the tenant ids a fake tenant function was called with.
type fleetCalls struct {
	mu  sync.Mutex
	ids []string
}

func (c *fleetCalls) add(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, id)
	return len(c.ids)
}

func (c *fleetCalls) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ids...)
}

type fakeLister struct {
	ids []string
	err error
}

func (l fakeLister) TenantIDs(context.Context) ([]string, error) { return l.ids, l.err }

// blockingLister blocks until its context ends.
type blockingLister struct{}

func (blockingLister) TenantIDs(ctx context.Context) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// blockingDriver is a database/sql driver whose queries block until their context ends.
type blockingDriver struct{}

type blockingConn struct{}

func (blockingDriver) Open(string) (driver.Conn, error) { return blockingConn{}, nil }

func (blockingConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (blockingConn) Close() error                        { return nil }
func (blockingConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }
func (blockingConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

var registerBlocking sync.Once

func blockingDB(t *testing.T) *sql.DB {
	t.Helper()
	registerBlocking.Do(func() { sql.Register("archive-fleet-blocking", blockingDriver{}) })
	db, err := sql.Open("archive-fleet-blocking", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// unreachableDB is a lib/pq handle that never connects (nothing listens on port 1).
func unreachableDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "postgres://nobody:nothing@127.0.0.1:1/archive?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// fleetDay is a time whose UTC day number mod 3 is 1.
var fleetDay = time.Unix((3*20000+1)*86400+5*3600, 0).UTC()

func fixedNow(at time.Time) func() time.Time { return func() time.Time { return at } }

// within fails the test if fn has not returned within 5 seconds.
func within(t *testing.T, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return within 5 seconds", name)
	}
}

// ---- tests ----

func TestFleetOrder(t *testing.T) {
	got := FleetOrder([]string{"c", "a", "b", "a"}, fleetDay)
	if strings.Join(got, ",") != "b,c,a" {
		t.Fatalf("order on a day = 1 (mod 3) = %v", got)
	}
	got = FleetOrder([]string{"c", "a", "b", "a"}, fleetDay.Add(24*time.Hour))
	if strings.Join(got, ",") != "c,a,b" {
		t.Fatalf("order on the next day = %v", got)
	}
	if got := FleetOrder([]string{"x"}, fleetDay); len(got) != 1 || got[0] != "x" {
		t.Fatalf("one id = %v", got)
	}
	if got := FleetOrder(nil, fleetDay); len(got) != 0 {
		t.Fatalf("no id = %v", got)
	}
}

func TestFleetExitCode(t *testing.T) {
	cases := []struct {
		outcomes []TenantOutcome
		want     int
	}{
		{nil, 0},
		{[]TenantOutcome{{Outcome: FleetOK}}, 0},
		{[]TenantOutcome{{Outcome: FleetHeld}}, 0},
		{[]TenantOutcome{{Outcome: FleetEmpty}}, 0},
		{[]TenantOutcome{{Outcome: FleetSkipped}}, 0},
		{[]TenantOutcome{{Outcome: FleetPartial}}, 1},
		{[]TenantOutcome{{Outcome: FleetFailed}}, 1},
		{[]TenantOutcome{{Outcome: FleetNotReached}}, 1},
		{[]TenantOutcome{{Outcome: FleetOK, AuditFailed: true}}, 1},
		{[]TenantOutcome{{Outcome: FleetBroken}}, 3},
		{[]TenantOutcome{{Outcome: FleetBroken}, {Outcome: FleetFailed}}, 3},
	}
	for i, c := range cases {
		var r FleetReport
		for _, o := range c.outcomes {
			r.add(o)
		}
		if got := r.ExitCode(); got != c.want {
			t.Fatalf("case %d %+v: exit %d, want %d", i, c.outcomes, got, c.want)
		}
	}
}

func TestFleetOutcomes(t *testing.T) {
	base := TenantOutcome{TenantID: "t", Outcome: FleetFailed}
	check := func(name string, got TenantOutcome, outcome, reason string) {
		t.Helper()
		if got.Outcome != outcome || got.Reason != reason || got.TenantID != "t" {
			t.Fatalf("%s = %+v, want %s/%s", name, got, outcome, reason)
		}
	}
	check("export ok", exportOutcome(base, nil, false), FleetOK, "")
	check("export conflict", exportOutcome(base, ErrConflict, false), FleetBroken, "conflict")
	check("export conflict, spent", exportOutcome(base, ErrConflict, true), FleetBroken, "conflict")
	check("export unavailable, spent", exportOutcome(base, ErrUnavailable, true), FleetPartial, "budget")
	check("export unavailable", exportOutcome(base, ErrUnavailable, false), FleetFailed, "unavailable")
	check("sweep no tenant row", sweepOutcome(base, SweepResult{}, ErrNotFound, false), FleetSkipped, "no_tenant_row")
	check("sweep unavailable, spent", sweepOutcome(base, SweepResult{}, ErrUnavailable, true), FleetFailed, "budget")
	check("sweep unavailable", sweepOutcome(base, SweepResult{}, ErrUnavailable, false), FleetFailed, "unavailable")
	held := sweepOutcome(base, SweepResult{Held: true}, nil, false)
	check("sweep held", held, FleetHeld, "")
	if held.Deleted != 0 {
		t.Fatalf("held sweep deleted %d", held.Deleted)
	}
	swept := sweepOutcome(base, SweepResult{Deleted: 4}, nil, false)
	check("sweep ok", swept, FleetOK, "")
	if swept.Deleted != 4 {
		t.Fatalf("swept deleted %d", swept.Deleted)
	}
}

func TestFleetSummary(t *testing.T) {
	outcomes := []TenantOutcome{
		{TenantID: testUUID(0xa1), Outcome: FleetOK},
		{TenantID: testUUID(0xa2), Outcome: FleetHeld},
		{TenantID: testUUID(0xa3), Outcome: FleetEmpty},
		{TenantID: testUUID(0xa4), Outcome: FleetSkipped},
		{TenantID: testUUID(0xa5), Outcome: FleetFailed, Reason: "unavailable"},
		{TenantID: testUUID(0xa6), Outcome: FleetPartial, Reason: "budget"},
		{TenantID: testUUID(0xa7), Outcome: FleetNotReached},
		{TenantID: testUUID(0xa8), Outcome: FleetBroken, BrokenAt: "segment:1", Reason: "segment digest mismatch"},
		{TenantID: testUUID(0xa9), Outcome: FleetOK, AuditFailed: true},
	}
	r := FleetReport{Mode: FleetVerify}
	for _, o := range outcomes {
		r.Tenants++
		r.add(o)
	}
	s := r.Summary()
	want := map[string]int{"ok": 2, "held": 1, "empty": 1, "skipped": 1, "failed": 1, "partial": 1, "not_reached": 1, "broken": 1}
	if fmt.Sprint(s.Counts) != fmt.Sprint(want) {
		t.Fatalf("counts = %v, want %v", s.Counts, want)
	}
	var action []string
	for _, o := range s.Action {
		action = append(action, o.TenantID)
	}
	wantAction := []string{testUUID(0xa5), testUUID(0xa6), testUUID(0xa7), testUUID(0xa8), testUUID(0xa9)}
	if strings.Join(action, ",") != strings.Join(wantAction, ",") {
		t.Fatalf("action = %v, want %v", action, wantAction)
	}
	if s.Tenants != 9 || s.Broken != 1 || s.Failed != 4 || s.Mode != FleetVerify {
		t.Fatalf("summary = %+v", s)
	}
	body, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outcomes[:4] {
		if strings.Contains(string(body), o.TenantID) {
			t.Fatalf("routine tenant %s (%s) printed: %s", o.TenantID, o.Outcome, body)
		}
	}
}

func TestVerifyWindow(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	year := 365 * 24 * time.Hour
	day := 24 * time.Hour
	seg := func(index int64, created, first, last time.Time) SegmentRecord {
		return SegmentRecord{Index: index, CreatedAt: created, FirstOccurredAt: first, LastOccurredAt: last}
	}
	check := func(name string, from, to, wantFrom, wantTo time.Time) {
		t.Helper()
		if !from.Equal(wantFrom) || !to.Equal(wantTo) {
			t.Fatalf("%s: window [%s, %s], want [%s, %s]", name, from, to, wantFrom, wantTo)
		}
	}
	var zero time.Time

	// (a) the newest segment is a year old (events and creation): from is its first event.
	old := seg(0, now.Add(-year), now.Add(-year-time.Hour), now.Add(-year))
	from, to := VerifyWindow([]SegmentRecord{old}, now, 72*time.Hour, zero)
	check("newest segment a year old", from, to, old.FirstOccurredAt, now.Add(time.Second))

	// (b) a backfill: three segments created an hour ago with events from a year ago, after one created two years ago.
	records := []SegmentRecord{
		seg(0, now.Add(-2*year), now.Add(-2*year-time.Hour), now.Add(-2*year)),
		seg(1, now.Add(-time.Hour), now.Add(-year), now.Add(-year+time.Hour)),
		seg(2, now.Add(-time.Hour), now.Add(-year+day), now.Add(-year+day+time.Hour)),
		seg(3, now.Add(-time.Hour), now.Add(-year+2*day), now.Add(-year+2*day+time.Hour)),
	}
	from, to = VerifyWindow(records, now, 72*time.Hour, zero)
	check("backfill", from, to, records[1].FirstOccurredAt, now.Add(time.Second))

	// (c) the newest event is ten minutes after now: to is that event plus a second.
	ahead := seg(0, now.Add(-time.Hour), now.Add(-2*time.Hour), now.Add(10*time.Minute))
	from, to = VerifyWindow([]SegmentRecord{ahead}, now, 72*time.Hour, zero)
	check("event after now", from, to, now.Add(-72*time.Hour), ahead.LastOccurredAt.Add(time.Second))

	// (d) otherwise: from is the lookback before now, to now plus a second.
	recent := seg(0, now.Add(-time.Hour), now.Add(-2*time.Hour), now.Add(-time.Hour))
	from, to = VerifyWindow([]SegmentRecord{recent}, now, 72*time.Hour, zero)
	check("plain lookback", from, to, now.Add(-72*time.Hour), now.Add(time.Second))

	// (e) lookback 0 is 72 hours.
	from, to = VerifyWindow([]SegmentRecord{recent}, now, 0, zero)
	check("lookback 0", from, to, now.Add(-72*time.Hour), now.Add(time.Second))

	// (f) verified five days ago, a segment (not the newest) created four days ago with events from four days ago:
	// the window reaches back to the verified time, so that segment is in it.
	verified := now.Add(-5 * day)
	outage := []SegmentRecord{
		seg(0, now.Add(-4*day), now.Add(-4*day-time.Hour), now.Add(-4*day)),
		seg(1, now.Add(-time.Hour), now.Add(-2*time.Hour), now.Add(-time.Hour)),
	}
	from, to = VerifyWindow(outage, now, 72*time.Hour, verified)
	if from.After(verified) || from.After(outage[0].FirstOccurredAt) {
		t.Fatalf("outage: from %s is later than the verified time %s or the segment's first event %s", from, verified,
			outage[0].FirstOccurredAt)
	}
	check("outage", from, to, verified, now.Add(time.Second))
	// (f, older events) the same with that segment's events from six days ago: from is its first event.
	outage[0] = seg(0, now.Add(-4*day), now.Add(-6*day), now.Add(-6*day+time.Hour))
	from, to = VerifyWindow(outage, now, 72*time.Hour, verified)
	check("outage, older events", from, to, outage[0].FirstOccurredAt, now.Add(time.Second))

	// (g) verified an hour ago: a later verified run never narrows the window below the lookback.
	from, to = VerifyWindow([]SegmentRecord{recent}, now, 72*time.Hour, now.Add(-time.Hour))
	check("recent verified", from, to, now.Add(-72*time.Hour), now.Add(time.Second))
}

func TestFleetRunRefusals(t *testing.T) {
	db := unreachableDB(t)
	store := newMemoryStore()
	ids := []string{testUUID(0xb1), testUUID(0xb2)}
	cases := []struct {
		name   string
		runner FleetRunner
		mode   FleetMode
	}{
		{"export without a store", FleetRunner{DB: db, Tenants: fakeLister{ids: ids}}, FleetExport},
		{"verify without a store", FleetRunner{DB: db, Tenants: fakeLister{ids: ids}}, FleetVerify},
		{"unknown mode", FleetRunner{DB: db, Store: store, Tenants: fakeLister{ids: ids}}, FleetMode("rotate")},
		{"nil database", FleetRunner{Store: store, Tenants: fakeLister{ids: ids}}, FleetSweep},
		// A failed listing returns no ids, so a run that ignored the error would still succeed (with no tenant).
		{"failed listing", FleetRunner{DB: db, Store: store, Tenants: fakeLister{err: errors.New("listing failed")}}, FleetExport},
		{"failed listing with ids", FleetRunner{DB: db, Store: store, Tenants: fakeLister{ids: ids, err: errors.New("listing failed")}}, FleetExport},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := &fleetCalls{}
			runner := c.runner
			runner.tenant = func(_ context.Context, _ FleetMode, id string) TenantOutcome {
				calls.add(id)
				return TenantOutcome{TenantID: id, Outcome: FleetOK}
			}
			if _, err := runner.Run(context.Background(), c.mode); err == nil {
				t.Fatal("run accepted")
			}
			if got := calls.list(); len(got) != 0 {
				t.Fatalf("tenants called: %v", got)
			}
		})
	}
}

func TestFleetSetupBounded(t *testing.T) {
	saved := fleetSetupTimeout
	fleetSetupTimeout = 50 * time.Millisecond
	t.Cleanup(func() { fleetSetupTimeout = saved })
	db := blockingDB(t)

	var err error
	within(t, "CheckFleetBinding", func() { err = CheckFleetBinding(context.Background(), db) })
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrFleetBinding) {
		t.Fatalf("hung database: %v, want ErrUnavailable", err)
	}

	calls := &fleetCalls{}
	runner := FleetRunner{DB: db, Tenants: blockingLister{}, tenant: func(_ context.Context, _ FleetMode, id string) TenantOutcome {
		calls.add(id)
		return TenantOutcome{TenantID: id, Outcome: FleetOK}
	}}
	within(t, "Run(sweep)", func() { _, err = runner.Run(context.Background(), FleetSweep) })
	if err == nil {
		t.Fatal("hung listing accepted")
	}
	if got := calls.list(); len(got) != 0 {
		t.Fatalf("tenants called: %v", got)
	}
}

func TestFleetRunMarksUnreached(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ids := []string{testUUID(0xc1), testUUID(0xc2), testUUID(0xc3), testUUID(0xc4)}
	calls := &fleetCalls{}
	runner := FleetRunner{DB: unreachableDB(t), Tenants: fakeLister{ids: ids}, Now: fixedNow(fleetDay),
		tenant: func(_ context.Context, _ FleetMode, id string) TenantOutcome {
			if calls.add(id) == 2 {
				cancel() // the run budget or a signal ends the run while the second tenant runs
			}
			return TenantOutcome{TenantID: id, Outcome: FleetOK}
		}}
	report, err := runner.Run(ctx, FleetSweep)
	if err != nil {
		t.Fatal(err)
	}
	order := FleetOrder(ids, fleetDay)
	if got := calls.list(); strings.Join(got, ",") != strings.Join(order[:2], ",") {
		t.Fatalf("called %v, want %v", got, order[:2])
	}
	if report.Tenants != 4 || len(report.Outcomes) != 4 {
		t.Fatalf("report = %+v", report)
	}
	for i, o := range report.Outcomes[2:] {
		if o.Outcome != FleetNotReached || o.TenantID != order[2+i] {
			t.Fatalf("unreached outcome %d = %+v", 2+i, o)
		}
	}
	if report.ExitCode() != 1 {
		t.Fatalf("exit %d", report.ExitCode())
	}
}

func TestFleetRunContinuesAfterFailure(t *testing.T) {
	ids := []string{testUUID(0xd1), testUUID(0xd2), testUUID(0xd3)}
	order := FleetOrder(ids, fleetDay)
	calls := &fleetCalls{}
	runner := FleetRunner{DB: unreachableDB(t), Store: newMemoryStore(), Tenants: fakeLister{ids: ids}, Now: fixedNow(fleetDay),
		tenant: func(_ context.Context, _ FleetMode, id string) TenantOutcome {
			calls.add(id)
			if id == order[0] {
				return TenantOutcome{TenantID: id, Outcome: FleetFailed, Reason: "unavailable"}
			}
			return TenantOutcome{TenantID: id, Outcome: FleetOK}
		}}
	report, err := runner.Run(context.Background(), FleetExport)
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.list(); strings.Join(got, ",") != strings.Join(order, ",") {
		t.Fatalf("called %v, want %v", got, order)
	}
	if len(report.Outcomes) != 3 {
		t.Fatalf("outcomes = %+v", report.Outcomes)
	}
	for i, o := range report.Outcomes {
		if o.TenantID != order[i] {
			t.Fatalf("outcome %d is %s, want %s", i, o.TenantID, order[i])
		}
	}
	if report.Outcomes[0].Outcome != FleetFailed || report.Outcomes[1].Outcome != FleetOK || report.ExitCode() != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestFleetRunSurvivesPanic(t *testing.T) {
	ids := []string{testUUID(0xe1), testUUID(0xe2), testUUID(0xe3)}
	order := FleetOrder(ids, fleetDay)
	calls := &fleetCalls{}
	runner := FleetRunner{DB: unreachableDB(t), Tenants: fakeLister{ids: ids}, Now: fixedNow(fleetDay),
		tenant: func(_ context.Context, _ FleetMode, id string) TenantOutcome {
			if calls.add(id) == 2 {
				panic("driver said: password=secret")
			}
			return TenantOutcome{TenantID: id, Outcome: FleetOK}
		}}
	report, err := runner.Run(context.Background(), FleetSweep)
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.list(); strings.Join(got, ",") != strings.Join(order, ",") {
		t.Fatalf("called %v, want %v", got, order)
	}
	if o := report.Outcomes[1]; o.TenantID != order[1] || o.Outcome != FleetFailed || o.Reason != "internal" {
		t.Fatalf("panicked tenant = %+v", o)
	}
	body, _ := json.Marshal(report)
	if strings.Contains(string(body), "secret") {
		t.Fatalf("panic text reported: %s", body)
	}
	if report.ExitCode() != 1 {
		t.Fatalf("exit %d", report.ExitCode())
	}
}

func TestFleetTenantBudget(t *testing.T) {
	tenant := testUUID(0xf1)
	runner := &FleetRunner{DB: unreachableDB(t), Store: newMemoryStore(), TenantBudget: time.Nanosecond}
	export := runner.runTenant(context.Background(), FleetExport, tenant)
	if export.Outcome != FleetPartial || export.Reason != "budget" {
		t.Fatalf("export = %+v", export)
	}
	sweep := runner.runTenant(context.Background(), FleetSweep, tenant)
	if sweep.Outcome != FleetFailed || sweep.Reason != "budget" {
		t.Fatalf("sweep = %+v", sweep)
	}
	verify := runner.runTenant(context.Background(), FleetVerify, tenant)
	if verify.Outcome != FleetFailed || verify.Reason != "budget" || verify.AuditFailed || verify.TenantID != tenant {
		t.Fatalf("verify = %+v", verify)
	}
	var r FleetReport
	r.add(verify)
	if r.Failed != 1 {
		t.Fatalf("a verify cut by its budget counted %d failures", r.Failed)
	}
}

func TestArchivePrincipal(t *testing.T) {
	if ArchivePrincipalID != "00000000-0000-7000-8000-000000004176" {
		t.Fatalf("archive principal %s", ArchivePrincipalID)
	}
	for _, other := range []string{"00000000-0000-7000-8000-000000004171", "00000000-0000-7000-8000-000000004172",
		"00000000-0000-7000-8000-000000004173", "00000000-0000-7000-8000-000000004174", "00000000-0000-7000-8000-000000004175"} {
		if ArchivePrincipalID == other {
			t.Fatalf("archive principal equals the fixed principal %s", other)
		}
	}
	ctx := audit.WithVerifiedIdentity(context.Background(), ArchiveRole, ArchivePrincipalID)
	if role, principal, ok := audit.VerifiedIdentityFrom(ctx); !ok || role != ArchiveRole || principal != ArchivePrincipalID {
		t.Fatalf("identity not accepted: %s %s %v", role, principal, ok)
	}
	if !rbac.Allowed(ArchiveRole, AuditCapability) {
		t.Fatalf("%s lacks %s", ArchiveRole, AuditCapability)
	}
	capabilities := rbac.Capabilities(ArchiveRole)
	if len(capabilities) == 0 {
		t.Fatalf("%s holds no capability", ArchiveRole)
	}
	for _, c := range capabilities {
		if !strings.HasSuffix(c, ".read") {
			t.Fatalf("%s holds the write capability %s", ArchiveRole, c)
		}
	}
}

func TestFleetReason(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ErrNotFound, "not_found"},
		{ErrForbidden, "forbidden"},
		{ErrUnauthenticated, "forbidden"},
		{ErrInvalid, "invalid"},
		{fmt.Errorf("segment: %w", ErrNotFound), "not_found"},
		{fmt.Errorf("export: %w", ErrInvalid), "invalid"},
		{ErrUnavailable, "unavailable"},
		{ErrConflict, "unavailable"},
		{errors.New(`pq: password authentication failed for user "audit_archive_job"`), "unavailable"},
	}
	for _, c := range cases {
		if got := fleetReason(c.err); got != c.want {
			t.Fatalf("fleetReason(%v) = %s, want %s", c.err, got, c.want)
		}
	}
}
