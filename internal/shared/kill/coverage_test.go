package kill

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// unit tests: the coverage view, the Valkey reports and reads, the recorder and the poller's report.
// Every wait is bounded (L-0003): Drain takes a 5 s context, a call that must not come is a 500 ms channel
// receive, a blocked Note is caught by a 2 s watchdog, and every clock is stepped, never slept.

const tenantC = "01999999-0000-7000-8000-000000000003"

// coverageCall is one CoverageSink.Report call.
type coverageCall struct {
	tenant, point string
	at            time.Time
	hasDeadline   bool
	deadlineIn    time.Duration
}

// recordingSink records every report; fail makes each report fail; block holds each report until release
// is closed (it ignores its context, as a hung connection would).
type recordingSink struct {
	mu      sync.Mutex
	calls   []coverageCall
	fail    bool
	block   chan struct{}
	entered chan struct{}
}

func (s *recordingSink) Report(ctx context.Context, tenantID, point string, at time.Time) error {
	deadline, ok := ctx.Deadline()
	s.mu.Lock()
	s.calls = append(s.calls, coverageCall{tenant: tenantID, point: point, at: at, hasDeadline: ok, deadlineIn: time.Until(deadline)})
	fail, block, entered := s.fail, s.block, s.entered
	s.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	if fail {
		return ErrStoreUnavailable
	}
	return nil
}

func (s *recordingSink) reports() []coverageCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]coverageCall(nil), s.calls...)
}

func drain(t *testing.T, r *CoverageRecorder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

// jsonLines decodes a JSON slog buffer.
func jsonLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func messages(lines []map[string]any, msg string) []map[string]any {
	var out []map[string]any
	for _, line := range lines {
		if line["msg"] == msg {
			out = append(out, line)
		}
	}
	return out
}

// TestCoverageView (F6, F8, F9, F10, F11, F19): the fixed seven-point list, its statuses at the 60 s and 5 s
// bounds, unknown on a failed read, never_reported without a report, and applies per kill scope.
func TestCoverageView(t *testing.T) {
	now := t0
	if got := EnforcementPoints(); !reflect.DeepEqual(got, []string{"toolgw", "modelgw", "contextfw", "a2a", "run_start", "runtime", "hitl"}) {
		t.Fatalf("EnforcementPoints = %v", got)
	}
	points := EnforcementPoints()
	points[0] = "mutated"
	if EnforcementPoints()[0] != PointToolGW {
		t.Fatal("EnforcementPoints hands out its own slice")
	}
	byPoint := func(view []EnforcementPointV1) map[string]EnforcementPointV1 {
		t.Helper()
		if len(view) != 7 {
			t.Fatalf("view has %d entries: %+v", len(view), view)
		}
		out := map[string]EnforcementPointV1{}
		for i, entry := range view {
			if entry.Point != EnforcementPoints()[i] {
				t.Fatalf("entry %d is %q, want %q", i, entry.Point, EnforcementPoints()[i])
			}
			out[entry.Point] = entry
		}
		return out
	}

	t.Run("no_reports_never_reported", func(t *testing.T) {
		for _, entry := range coverageView(ScopeTenant, map[string]time.Time{}, nil, now) {
			if entry.Status != CoverageNever || entry.LastPollAt != nil || !entry.Applies {
				t.Fatalf("empty reports: %+v", entry)
			}
		}
	})
	t.Run("failed_read_unknown", func(t *testing.T) {
		read := map[string]time.Time{PointToolGW: now}
		for _, entry := range coverageView(ScopeTenant, read, ErrStoreUnavailable, now) {
			if entry.Status != CoverageUnknown || entry.LastPollAt != nil {
				t.Fatalf("failed read: %+v", entry)
			}
		}
	})
	t.Run("status_bounds", func(t *testing.T) {
		read := map[string]time.Time{
			PointToolGW:    now.Add(-CoverageFreshness),                    // 60 s old: current
			PointModelGW:   now.Add(-CoverageFreshness - time.Millisecond), // 60 s and 1 ms old: stale
			PointA2A:       now.Add(DefaultSkew),                           // 5 s ahead: current
			PointRunStart:  now.Add(DefaultSkew + time.Millisecond),        // 5 s and 1 ms ahead: ignored
			PointRuntime:   now.Add(-24 * time.Hour),                       // a day old: stale
			PointContextFW: now,                                            // just now: current
		}
		got := byPoint(coverageView(ScopeTenant, read, nil, now))
		want := map[string]string{PointToolGW: CoverageCurrent, PointModelGW: CoverageStale, PointA2A: CoverageCurrent,
			PointRunStart: CoverageNever, PointRuntime: CoverageStale, PointContextFW: CoverageCurrent, PointHITL: CoverageNever}
		for point, status := range want {
			entry := got[point]
			if entry.Status != status {
				t.Fatalf("%s = %s, want %s", point, entry.Status, status)
			}
			at, reported := read[point]
			switch {
			case status == CoverageNever && entry.LastPollAt != nil:
				t.Fatalf("%s never_reported with last_poll_at %v", point, entry.LastPollAt)
			case status != CoverageNever && (!reported || entry.LastPollAt == nil || !entry.LastPollAt.Equal(at)):
				t.Fatalf("%s last_poll_at = %v, want %v", point, entry.LastPollAt, at)
			}
		}
	})
	t.Run("applies_per_scope", func(t *testing.T) {
		read := map[string]time.Time{}
		for _, point := range EnforcementPoints() {
			read[point] = now.Add(-time.Second)
		}
		notApplicable := map[Scope][]string{
			ScopeTool:         {PointModelGW, PointRunStart, PointRuntime},
			ScopePurpose:      {PointA2A},
			ScopeTenant:       nil,
			ScopeAgent:        nil,
			ScopeAgentVersion: nil,
		}
		for scope, off := range notApplicable {
			for point, entry := range byPoint(coverageView(scope, read, nil, now)) {
				if entry.Applies == slices.Contains(off, point) {
					t.Fatalf("%s kill at %s: applies = %v", scope, point, entry.Applies)
				}
				if entry.Status != CoverageCurrent || entry.LastPollAt == nil {
					t.Fatalf("%s kill at %s: an entry that does not apply lost its coverage: %+v", scope, point, entry)
				}
				if CoverageApplies(scope, point) != entry.Applies {
					t.Fatalf("CoverageApplies(%s, %s) disagrees with the view", scope, point)
				}
			}
		}
		if CoverageApplies(ScopeTenant, "bogus") {
			t.Fatal("an unknown point applies")
		}
	})
	t.Run("latest_time_marshals", func(t *testing.T) {
		at, ok := parseCoverageValue("9999999999999")
		if !ok {
			t.Fatal("13 digits refused")
		}
		view := coverageView(ScopeTenant, map[string]time.Time{PointToolGW: at}, nil, at.Add(time.Second))
		if view[0].Status != CoverageCurrent || view[0].LastPollAt == nil {
			t.Fatalf("latest time: %+v", view[0])
		}
		raw, err := json.Marshal(KillDetailV1{KillRecoveryViewV1: KillRecoveryViewV1{ID: "x", Scope: ScopeTenant}, EnforcedAt: view})
		if err != nil || !strings.Contains(string(raw), `"enforced_at":[{"point":"toolgw","applies":true,"status":"current","last_poll_at":"2286-`) {
			t.Fatalf("marshal = %s, %v", raw, err)
		}
	})
}

// bulk is one RESP bulk string; nilBulk is a nil one.
func bulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }

const nilBulk = "$-1\r\n"

// TestValkeyCoverageStore (F1, F2, F8): Report's exact SET with its expiry and refusals, Coverage's one MGET,
// its reply checks and the value parser.
func TestValkeyCoverageStore(t *testing.T) {
	ctx := context.Background()
	at := time.UnixMilli(1764633600123).UTC()

	t.Run("report_sets_tenant_key_with_expiry", func(t *testing.T) {
		f := startStoreFake(t, func([]string) string { return "+OK\r\n" })
		store, err := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		if err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{tenantA, tenantB} {
			if err := store.Report(ctx, tenant, PointModelGW, at); err != nil {
				t.Fatal(err)
			}
		}
		set := f.named("SET")
		want := [][]string{
			{"SET", "killcov:" + tenantA + ":modelgw", "1764633600123", "EX", "86400"},
			{"SET", "killcov:" + tenantB + ":modelgw", "1764633600123", "EX", "86400"},
		}
		if !reflect.DeepEqual(set, want) {
			t.Fatalf("SET commands = %q, want %q", set, want)
		}
		if CoverageKey(tenantA, PointToolGW) == CoverageKey(tenantB, PointToolGW) {
			t.Fatal("two tenants share a key")
		}
	})
	t.Run("report_refuses_malformed_input", func(t *testing.T) {
		f := startStoreFake(t, func([]string) string { return "+OK\r\n" })
		store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		for _, c := range []struct {
			tenant, point string
			at            time.Time
		}{{"not-a-tenant", PointModelGW, at}, {tenantA, "bogus", at}, {tenantA, PointModelGW, time.Time{}}} {
			if err := store.Report(ctx, c.tenant, c.point, c.at); !errors.Is(err, ErrStoreUnavailable) {
				t.Fatalf("Report(%q, %q, %v) = %v", c.tenant, c.point, c.at, err)
			}
		}
		if set := f.named("SET"); len(set) != 0 {
			t.Fatalf("refused reports were sent: %q", set)
		}
	})
	t.Run("report_refused_by_valkey", func(t *testing.T) {
		f := startStoreFake(t, func([]string) string { return "-NOPERM this user has no permissions to access the key\r\n" })
		store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		if err := store.Report(ctx, tenantA, PointToolGW, at); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("NOPERM = %v", err)
		}
	})
	t.Run("coverage_one_mget_and_parse", func(t *testing.T) {
		items := []string{
			bulk("1764633600123"),  // toolgw
			nilBulk,                // modelgw: no key
			bulk("+5"),             // contextfw: signed
			bulk("0"),              // a2a: zero
			bulk("17646336001x3"),  // run_start: not digits
			bulk("9999999999999"),  // runtime: 13 digits
			bulk("10000000000000"), // hitl: 14 digits
		}
		f := startStoreFake(t, func([]string) string { return "*7\r\n" + strings.Join(items, "") })
		store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		got, err := store.Coverage(ctx, tenantA)
		if err != nil {
			t.Fatal(err)
		}
		latest := time.UnixMilli(9999999999999).UTC()
		if want := map[string]time.Time{PointToolGW: at, PointRuntime: latest}; !reflect.DeepEqual(got, want) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
		wantCmd := []string{"MGET"}
		for _, point := range EnforcementPoints() {
			wantCmd = append(wantCmd, "killcov:"+tenantA+":"+point)
		}
		if mget := f.named("MGET"); len(mget) != 1 || !reflect.DeepEqual(mget[0], wantCmd) {
			t.Fatalf("MGET = %q, want one %q", mget, wantCmd)
		}
	})
	t.Run("coverage_refuses_bad_replies", func(t *testing.T) {
		for name, reply := range map[string]string{
			"six_items": "*6\r\n" + strings.Repeat(nilBulk, 6),
			"not_array": bulk("1764633600123"),
			"error":     "-NOPERM no MGET\r\n",
		} {
			f := startStoreFake(t, func([]string) string { return reply })
			store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
			if got, err := store.Coverage(ctx, tenantA); !errors.Is(err, ErrStoreUnavailable) || got != nil {
				t.Fatalf("%s: coverage = %v, %v", name, got, err)
			}
		}
		f := startStoreFake(t, func([]string) string { return "*7\r\n" + strings.Repeat(nilBulk, 7) })
		store, _ := NewValkeyStoreWithClient(testClient(t, f.addr(), "pw"))
		if _, err := store.Coverage(ctx, "not-a-tenant"); !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("bad tenant: %v", err)
		}
		if got, err := store.Coverage(ctx, tenantA); err != nil || len(got) != 0 {
			t.Fatalf("seven nil items = %v, %v", got, err)
		}
		if mget := f.named("MGET"); len(mget) != 1 {
			t.Fatalf("a bad tenant was read: %q", mget)
		}
	})
	t.Run("parse_value", func(t *testing.T) {
		for in, ok := range map[string]bool{"1": true, "9999999999999": true, "10000000000000": false, "": false, "0": false,
			"-5": false, "+5": false, " 5": false, "5.0": false, "0x10": false} {
			if _, got := parseCoverageValue(in); got != ok {
				t.Fatalf("parseCoverageValue(%q) = %v, want %v", in, got, ok)
			}
		}
	})
}

func newRecorder(sink CoverageSink, clock *fakeClock, logger *slog.Logger) *CoverageRecorder {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	}
	return NewCoverageRecorder(sink, clock.Now, logger)
}

// TestCoverageRecorder (F1 to F5, F17): the rate limit per tenant and point, the key cap and its sweep, the
// in-flight cap, refusals, failure counting and its throttled log line, and the report deadline.
func TestCoverageRecorder(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		if NewCoverageRecorder(nil, nil, nil) != nil {
			t.Fatal("a nil sink built a recorder")
		}
		var r *CoverageRecorder
		r.Note(PointToolGW, tenantA)
		if r.Failures() != 0 || r.Skipped() != 0 || r.Drain(context.Background()) != nil {
			t.Fatal("nil recorder")
		}
	})
	t.Run("one_report_per_tenant_and_point_per_interval", func(t *testing.T) {
		sink, clock := &recordingSink{}, newClock(t0)
		r := newRecorder(sink, clock, nil)
		r.Note(PointModelGW, tenantA)
		drain(t, r)
		r.Note(PointModelGW, tenantA) // the same instant
		drain(t, r)
		if got := sink.reports(); len(got) != 1 || got[0] != (coverageCall{tenant: tenantA, point: PointModelGW, at: t0, hasDeadline: true, deadlineIn: got[0].deadlineIn}) {
			t.Fatalf("reports = %+v", got)
		}
		clock.Advance(CoverageReportInterval - time.Millisecond)
		r.Note(PointModelGW, tenantA)
		drain(t, r)
		if got := sink.reports(); len(got) != 1 {
			t.Fatalf("a second report 9.999 s later: %+v", got)
		}
		clock.Advance(time.Millisecond)
		r.Note(PointModelGW, tenantA)
		drain(t, r)
		if got := sink.reports(); len(got) != 2 || !got[1].at.Equal(t0.Add(CoverageReportInterval)) {
			t.Fatalf("reports after 10 s = %+v", got)
		}
	})
	t.Run("tenants_have_their_own_keys", func(t *testing.T) {
		sink, clock := &recordingSink{}, newClock(t0)
		r := newRecorder(sink, clock, nil)
		r.Note(PointModelGW, tenantA)
		drain(t, r)
		r.Note(PointModelGW, tenantB)
		drain(t, r)
		r.Note(PointToolGW, tenantA)
		drain(t, r)
		got := sink.reports()
		if len(got) != 3 || got[0].tenant != tenantA || got[1].tenant != tenantB || got[1].point != PointModelGW || got[2].point != PointToolGW {
			t.Fatalf("reports = %+v", got)
		}
	})
	t.Run("refuses_unknown_point_and_bad_tenant", func(t *testing.T) {
		sink, clock := &recordingSink{}, newClock(t0)
		r := newRecorder(sink, clock, nil)
		r.Note("bogus", tenantA)
		r.Note(PointModelGW, "not-a-tenant")
		r.Note(PointModelGW, "")
		drain(t, r)
		if got := sink.reports(); len(got) != 0 {
			t.Fatalf("refused notes reported: %+v", got)
		}
	})
	t.Run("key_cap_sweep_and_skip", func(t *testing.T) {
		sink, clock, buf := &recordingSink{}, newClock(t0), &bytes.Buffer{}
		r := newRecorder(sink, clock, slog.New(slog.NewJSONHandler(buf, nil)))
		r.maxKeys = 2
		r.Note(PointToolGW, tenantA)
		drain(t, r)
		r.Note(PointToolGW, tenantB)
		drain(t, r)
		r.Note(PointToolGW, tenantC) // full, and the sweep frees nothing: both entries are fresh
		drain(t, r)
		if got := sink.reports(); len(got) != 2 || r.Skipped() != 1 {
			t.Fatalf("full recorder: reports %+v, skipped %d", got, r.Skipped())
		}
		r.Note(PointModelGW, tenantC) // still full: skipped again, logged once a minute
		drain(t, r)
		if lines := messages(jsonLines(t, buf), "kill.coverage_report_skipped"); len(lines) != 1 || r.Skipped() != 2 || len(lines[0]) != 3 {
			t.Fatalf("skip lines = %v, skipped %d", lines, r.Skipped())
		}
		clock.Advance(CoverageReportInterval)
		r.Note(PointToolGW, tenantC) // the sweep deletes the two entries 10 s old
		drain(t, r)
		if got := sink.reports(); len(got) != 3 || got[2].tenant != tenantC || r.Skipped() != 2 {
			t.Fatalf("after the sweep: reports %+v, skipped %d", got, r.Skipped())
		}
	})
	t.Run("at_most_two_in_flight", func(t *testing.T) {
		release := make(chan struct{})
		sink := &recordingSink{block: release, entered: make(chan struct{}, 8)}
		r := newRecorder(sink, newClock(t0), nil)
		t.Cleanup(func() { close(release); drain(t, r) })
		r.Note(PointToolGW, tenantA)
		r.Note(PointToolGW, tenantB)
		for i := 0; i < 2; i++ {
			select {
			case <-sink.entered:
			case <-time.After(2 * time.Second):
				t.Fatalf("report %d never reached the sink", i+1)
			}
		}
		r.Note(PointToolGW, tenantC)
		select {
		case <-sink.entered:
			t.Fatalf("a third report while two are in flight: %+v", sink.reports())
		case <-time.After(500 * time.Millisecond):
		}
	})
	t.Run("failure_counted_and_slot_freed", func(t *testing.T) {
		sink, clock := &recordingSink{fail: true}, newClock(t0)
		r := newRecorder(sink, clock, nil)
		r.Note(PointToolGW, tenantA)
		drain(t, r)
		if r.Failures() != 1 {
			t.Fatalf("failures = %d", r.Failures())
		}
	})
	t.Run("in_flight_slots_return", func(t *testing.T) {
		sink, clock := &recordingSink{}, newClock(t0)
		r := newRecorder(sink, clock, nil)
		for i := 0; i < 10; i++ {
			r.Note(PointToolGW, tenantA)
			drain(t, r)
			clock.Advance(CoverageReportInterval)
		}
		if got := sink.reports(); len(got) != 10 {
			t.Fatalf("%d of ten reports reached the sink", len(got))
		}
		r.mu.Lock()
		inflight := r.inflight
		r.mu.Unlock()
		if inflight != 0 {
			t.Fatalf("inflight = %d", inflight)
		}
	})
	t.Run("failure_log_throttled_point_only", func(t *testing.T) {
		sink, clock, buf := &recordingSink{fail: true}, newClock(t0), &bytes.Buffer{}
		r := newRecorder(sink, clock, slog.New(slog.NewJSONHandler(buf, nil)))
		for _, step := range []time.Duration{0, 30 * time.Second, 31 * time.Second} { // failures at 0 s, 30 s and 61 s
			clock.Advance(step)
			r.Note(PointModelGW, tenantA)
			drain(t, r)
		}
		lines := messages(jsonLines(t, buf), "kill.coverage_report_failed")
		if r.Failures() != 3 || len(lines) != 2 {
			t.Fatalf("failures %d, lines %v", r.Failures(), lines)
		}
		for _, line := range lines {
			if len(line) != 4 || line["point"] != PointModelGW || line["level"] != "WARN" {
				t.Fatalf("line %v carries more than the point", line)
			}
		}
		if strings.Contains(buf.String(), tenantA) {
			t.Fatalf("log names the tenant: %s", buf.String())
		}
	})
	t.Run("report_has_a_deadline", func(t *testing.T) {
		sink := &recordingSink{}
		r := newRecorder(sink, newClock(t0), nil)
		r.Note(PointToolGW, tenantA)
		drain(t, r)
		got := sink.reports()
		if len(got) != 1 || !got[0].hasDeadline || got[0].deadlineIn <= 0 || got[0].deadlineIn > CoverageIOTimeout {
			t.Fatalf("report context = %+v", got)
		}
	})
}

// TestCoverageRecorderNeverBlocks (F3): Note returns while the sink hangs, and Drain ends with its context.
func TestCoverageRecorderNeverBlocks(t *testing.T) {
	release := make(chan struct{})
	sink := &recordingSink{block: release, entered: make(chan struct{}, 8)}
	r := newRecorder(sink, newClock(t0), nil)
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)

	returned := make(chan struct{})
	go func() { r.Note(PointToolGW, tenantA); close(returned) }()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Note blocked on a hung sink")
	}
	select {
	case <-sink.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the report never reached the sink")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := r.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain over a hung sink = %v, want context.DeadlineExceeded", err)
	}
	free()
	drain(t, r)
}

// TestCoverageRecorderConcurrent (F18): concurrent Note calls never race on the recorder's map, never report a
// key twice within an interval, and leave nothing in flight after Drain. Run under -race.
func TestCoverageRecorderConcurrent(t *testing.T) {
	sink, clock := &recordingSink{}, newClock(t0)
	r := newRecorder(sink, clock, nil)
	var calls atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		tenant := "01999999-0000-7000-8000-" + strings.Repeat("0", 10) + strconv.FormatInt(int64(10+g), 10)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				r.Note(EnforcementPoints()[i%7], tenant)
				if calls.Add(1)%50 == 0 {
					clock.Advance(time.Second)
				}
			}
		}()
	}
	wg.Wait()
	drain(t, r)
	byKey := map[string][]time.Time{}
	for _, c := range sink.reports() {
		byKey[c.tenant+"/"+c.point] = append(byKey[c.tenant+"/"+c.point], c.at)
	}
	if len(byKey) == 0 {
		t.Fatal("no report reached the sink")
	}
	for key, times := range byKey {
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		for i := 1; i < len(times); i++ {
			if times[i].Sub(times[i-1]) < CoverageReportInterval {
				t.Fatalf("%s reported at %v and %v", key, times[i-1], times[i])
			}
		}
	}
	r.mu.Lock()
	inflight := r.inflight
	r.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("inflight = %d after Drain", inflight)
	}
}

// sinkSource is a snapshot source that also takes coverage reports (as ValkeyStore does).
type sinkSource struct {
	*memSource
	sink *recordingSink
}

func (s sinkSource) Report(ctx context.Context, tenantID, point string, at time.Time) error {
	return s.sink.Report(ctx, tenantID, point, at)
}

// TestPollerReportsToolGWCoverage (F12): Check reports toolgw for the tenant after an allow and after a deny,
// at the poller's clock, never after a failed read; a primary that takes no reports builds no recorder.
func TestPollerReportsToolGWCoverage(t *testing.T) {
	ctx := context.Background()
	signer, verifier := testKey(t, "coverage-key")
	clock := newClock(t0)
	sink := &recordingSink{}
	primary := sinkSource{memSource: newMem(), sink: sink}
	primary.put(tenantA, signed(t, signer, tenantA, 1, t0, 30))
	killB := rec(ScopeTenant, tenantB)
	killB.TenantID = tenantB
	primary.put(tenantB, signed(t, signer, tenantB, 1, t0, 30, killB))
	p := newTestPoller(t, primary, newMem(), verifier, 2*time.Second, clock)
	if p.coverage == nil {
		t.Fatal("a primary that is a sink built no recorder")
	}

	allow := fullSubject()
	if d, err := p.Check(ctx, allow); err != nil || d.Denied {
		t.Fatalf("allow = %+v, %v", d, err)
	}
	drain(t, p.coverage) // one report at a time: two in flight would hide a third
	deny := fullSubject()
	deny.TenantID = tenantB
	if d, err := p.Check(ctx, deny); err != nil || !d.Denied {
		t.Fatalf("deny = %+v, %v", d, err)
	}
	drain(t, p.coverage) // one report at a time: two in flight would hide a third
	unread := fullSubject()
	unread.TenantID = tenantC // no snapshot anywhere
	if _, err := p.Check(ctx, unread); !errors.Is(err, ErrSnapshotUnavailable) {
		t.Fatalf("no snapshot = %v", err)
	}
	drain(t, p.coverage)
	got := sink.reports()
	if len(got) != 2 {
		t.Fatalf("reports = %+v, want one for the allow and one for the deny", got)
	}
	for i, tenant := range []string{tenantA, tenantB} {
		if got[i].tenant != tenant || got[i].point != PointToolGW || !got[i].at.Equal(clock.Now()) {
			t.Fatalf("report %d = %+v, want %s toolgw at %v", i, got[i], tenant, clock.Now())
		}
	}

	plain := newMem()
	plain.put(tenantA, signed(t, signer, tenantA, 1, t0, 30))
	q := newTestPoller(t, plain, newMem(), verifier, 2*time.Second, clock)
	if q.coverage != nil {
		t.Fatal("a primary that takes no reports built a recorder")
	}
	if d, err := q.Check(ctx, allow); err != nil || d.Denied {
		t.Fatalf("poller without a recorder = %+v, %v", d, err)
	}
}
