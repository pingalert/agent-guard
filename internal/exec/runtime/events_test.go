package runtime

// the Manager records every supervised event in its RunEventStore and replays
// the record when its adapter no longer knows a run. These unit tests use an in-memory event store
// keyed like agent_run_events (tenant from the context, run, seq).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

type eventKey struct {
	tenant string
	run    types.AgentRunID
	seq    int
}

// fakeEventStore mirrors the PostgresRunEventStore contract in memory. errs are returned by the
// next Append calls in order (nil means a normal append); always is returned by every Append once
// errs are used up; block makes Append wait until its context ends.
type fakeEventStore struct {
	mu       sync.Mutex
	j        *journal
	rows     map[eventKey]RuntimeEvent
	errs     []error
	always   error
	block    bool
	listErr  error
	attempts int
}

func newFakeEventStore(j *journal) *fakeEventStore {
	return &fakeEventStore{j: j, rows: map[eventKey]RuntimeEvent{}}
}

func (s *fakeEventStore) Append(ctx context.Context, event RuntimeEvent) (string, error) {
	s.j.add(fmt.Sprintf("events:append:%d:%s", event.Seq, event.Type))
	s.mu.Lock()
	s.attempts++
	block := s.block
	var err error
	if len(s.errs) > 0 {
		err, s.errs = s.errs[0], s.errs[1:]
	} else {
		err = s.always
	}
	s.mu.Unlock()
	if block {
		<-ctx.Done()
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return "", ErrUnauthenticated
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := eventKey{scope.TenantID, event.RunID, event.Seq}
	if prior, found := s.rows[key]; found {
		if prior.Type == event.Type && fmt.Sprint(prior.Data) == fmt.Sprint(event.Data) {
			return RecordReplayed, nil
		}
		return "", ErrConflict
	}
	s.rows[key] = event
	return RecordOK, nil
}

func (s *fakeEventStore) List(ctx context.Context, id types.AgentRunID, limit int) ([]RuntimeEvent, error) {
	s.j.add("events:list")
	if s.listErr != nil {
		return nil, s.listErr
	}
	scope, _ := tenancy.FromContext(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []RuntimeEvent
	for key, event := range s.rows {
		if key.tenant == scope.TenantID && key.run == id {
			out = append(out, event)
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Seq < out[k].Seq })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// recorded returns the run's rows of tenant in seq order.
func (s *fakeEventStore) recorded(tenant string, id types.AgentRunID) []RuntimeEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []RuntimeEvent
	for key, event := range s.rows {
		if key.tenant == tenant && key.run == id {
			out = append(out, event)
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Seq < out[k].Seq })
	return out
}

func (s *fakeEventStore) tries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

// observed counts the observer's results.
type observed struct {
	mu     sync.Mutex
	counts map[string]int
}

func (o *observed) add(result string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.counts == nil {
		o.counts = map[string]int{}
	}
	o.counts[result]++
}

func (o *observed) get() map[string]int {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]int{}
	for k, v := range o.counts {
		out[k] = v
	}
	return out
}

func newEventManager(t *testing.T, adapter Adapter, store RunStore, es RunEventStore, obs *observed, pack func(context.Context) bool) *Manager {
	t.Helper()
	registry := NewRegistry()
	if err := registry.Register("mock", func() (Adapter, error) { return adapter, nil }); err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithPack(pack)}
	if es != nil {
		opts = append(opts, WithEventStore(es))
	}
	if obs != nil {
		opts = append(opts, WithEventObserver(obs.add))
	}
	manager, err := registry.NewManager("mock", store, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

// waitManager fails the test at its own deadline if a supervisor does not finish.
func waitManager(t *testing.T, m *Manager, within time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { m.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatalf("supervision did not finish within %s", within)
	}
}

func indexOf(entries []string, entry string) int {
	for i, got := range entries {
		if got == entry {
			return i
		}
	}
	return -1
}

func eventTypes(events []RuntimeEvent) string {
	var types []string
	for _, e := range events {
		types = append(types, fmt.Sprintf("%d:%s", e.Seq, e.Type))
	}
	return strings.Join(types, ",")
}

// dataAdapter plays started, output and succeeded with data on Start, like the script adapter.
type dataAdapter struct{ *mockAdapter }

func (a dataAdapter) Start(_ context.Context, run AgentRun) error {
	a.j.add("adapter:start:" + string(run.ID))
	if err := a.log.Open(run.ID); err != nil {
		return err
	}
	for _, step := range []struct {
		typ  EventType
		data map[string]string
	}{{EventStarted, map[string]string{"phase": "plan"}}, {EventOutput, map[string]string{"step": "act"}}, {EventSucceeded, map[string]string{"result": "demo_complete"}}} {
		if _, err := a.log.Append(run.ID, step.typ, step.data); err != nil {
			return err
		}
	}
	return nil
}

// TestSupervisorRecordsEveryEventInOrder (F1): every supervised event is recorded once, in seq
// order, in the run's tenant, and a terminal event is recorded before the run's end is persisted.
func TestSupervisorRecordsEveryEventInOrder(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun)
	es := newFakeEventStore(j)
	obs := &observed{}
	manager := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, es, obs, packOn)
	ctx := testContext(t, testTenant, "operator")
	if _, err := manager.Start(ctx, startRequest("record-start")); err != nil {
		t.Fatal(err)
	}
	if err := manager.Resume(ctx, ResumeRequest{TenantID: testTenant, RunID: testRun, Input: map[string]string{"approval": "granted"}, IdempotencyKey: "record-resume"}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Cancel(ctx, CancelRequest{TenantID: testTenant, RunID: testRun, IdempotencyKey: "record-cancel"}); err != nil {
		t.Fatal(err)
	}
	waitManager(t, manager, 5*time.Second)
	rows := es.recorded(testTenant, testRun)
	if got := eventTypes(rows); got != "1:run.started,2:run.resumed,3:run.cancelled" {
		t.Fatalf("recorded = %s", got)
	}
	if rows[1].Data["input_keys"] != "1" || len(rows[1].Data) != 1 || rows[0].Data != nil || rows[0].RunID != testRun {
		t.Fatalf("recorded data = %+v", rows)
	}
	if other := es.recorded(otherTenant, testRun); len(other) != 0 {
		t.Fatalf("recorded in another tenant: %+v", other)
	}
	if got := obs.get(); got[RecordOK] != 3 || len(got) != 1 {
		t.Fatalf("observer = %v", got)
	}

	// Record, then end: the terminal event is in the record before the run's state is persisted.
	j2 := &journal{}
	store2 := newFakeStore(j2, testRun2)
	es2 := newFakeEventStore(j2)
	finished := newEventManager(t, &mockAdapter{j: j2, log: NewEventLog(), finish: EventSucceeded}, store2, es2, nil, packOn)
	if _, err := finished.Start(ctx, startRequest("record-finish")); err != nil {
		t.Fatal(err)
	}
	waitManager(t, finished, 5*time.Second)
	entries := j2.snapshot()
	appended, ended := indexOf(entries, "events:append:2:run.succeeded"), indexOf(entries, "store:end:succeeded")
	if appended < 0 || ended < 0 || appended > ended {
		t.Fatalf("terminal event not recorded before the end: %v", entries)
	}
	if got := eventTypes(es2.recorded(testTenant, testRun2)); got != "1:run.started,2:run.succeeded" {
		t.Fatalf("recorded = %s", got)
	}
}

// TestRecordResults (F3, F4, F5): only ErrUnavailable is retried, three attempts in all; every
// event yields exactly one result; a store that never recovers loses the event, not the run.
func TestRecordResults(t *testing.T) {
	ctx := testContext(t, testTenant, "operator")
	event := RuntimeEvent{RunID: testRun, Seq: 1, Type: EventStarted, At: time.Now().UTC()}
	for _, tc := range []struct {
		name     string
		errs     []error
		always   error
		attempts int
		result   string
	}{
		{"recovers", []error{ErrUnavailable, ErrUnavailable}, nil, 3, RecordOK},
		{"unavailable", nil, ErrUnavailable, 3, RecordFailed},
		{"conflict", nil, ErrConflict, 1, RecordConflict},
		{"not_found", nil, ErrNotFound, 1, RecordFailed},
		{"invalid", nil, ErrInvalid, 1, RecordFailed},
		{"unauthenticated", nil, ErrUnauthenticated, 1, RecordFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := &journal{}
			es := newFakeEventStore(j)
			es.errs, es.always = tc.errs, tc.always
			obs := &observed{}
			m := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, newFakeStore(j), es, obs, packOn)
			m.record(ctx, event)
			if es.tries() != tc.attempts {
				t.Fatalf("attempts = %d, want %d", es.tries(), tc.attempts)
			}
			if got := obs.get(); got[tc.result] != 1 || len(got) != 1 {
				t.Fatalf("observer = %v, want one %s", got, tc.result)
			}
		})
	}
	t.Run("run_still_ends", func(t *testing.T) {
		j := &journal{}
		store := newFakeStore(j, testRun)
		es := newFakeEventStore(j)
		es.always = ErrUnavailable
		obs := &observed{}
		m := newEventManager(t, &mockAdapter{j: j, log: NewEventLog(), finish: EventSucceeded}, store, es, obs, packOn)
		if _, err := m.Start(ctx, startRequest("record-down")); err != nil {
			t.Fatal(err)
		}
		waitManager(t, m, 5*time.Second)
		if store.state(testRun) != RunSucceeded || es.tries() != 6 {
			t.Fatalf("state = %s, attempts = %d", store.state(testRun), es.tries())
		}
		if got := obs.get(); got[RecordFailed] != 2 || len(got) != 1 {
			t.Fatalf("observer = %v", got)
		}
	})
	t.Run("no_store", func(t *testing.T) {
		j := &journal{}
		obs := &observed{}
		m := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, newFakeStore(j), nil, obs, packOn)
		m.record(ctx, event)
		if got := obs.get(); len(got) != 0 {
			t.Fatalf("observer without a store = %v", got)
		}
	})
}

// TestRecordSlowStoreDoesNotBlockEnd (F27): a store call that never returns is cut by the
// per-attempt timeout, so the run still ends; the event is counted failed.
func TestRecordSlowStoreDoesNotBlockEnd(t *testing.T) {
	prior := eventAppendTimeout
	eventAppendTimeout = 50 * time.Millisecond
	t.Cleanup(func() { eventAppendTimeout = prior })
	j := &journal{}
	store := newFakeStore(j, testRun)
	es := newFakeEventStore(j)
	es.block = true
	obs := &observed{}
	m := newEventManager(t, &mockAdapter{j: j, log: NewEventLog(), finish: EventSucceeded}, store, es, obs, packOn)
	if _, err := m.Start(testContext(t, testTenant, "operator"), startRequest("record-slow")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for j.count("store:end:succeeded") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("a hung event store kept the run from ending: %v", j.snapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitManager(t, m, 5*time.Second)
	if got := obs.get(); got[RecordFailed] != 2 || len(got) != 1 {
		t.Fatalf("observer = %v", got)
	}
}

// TestEventsReplayAfterRestart (F15, F16): a Manager whose adapter does not know a run replays the
// run's record in seq order and closes; the caller is authorized and the run read under its tenant
// before the event store is touched.
func TestEventsReplayAfterRestart(t *testing.T) {
	j := &journal{}
	store := newFakeStore(j, testRun, testRun2)
	es := newFakeEventStore(j)
	ctx := testContext(t, testTenant, "operator")
	first := newEventManager(t, dataAdapter{&mockAdapter{j: j, log: NewEventLog()}}, store, es, nil, packOn)
	if _, err := first.Start(ctx, startRequest("replay-start")); err != nil {
		t.Fatal(err)
	}
	waitManager(t, first, 5*time.Second)
	if store.state(testRun) != RunSucceeded {
		t.Fatalf("state = %s", store.state(testRun))
	}
	want := es.recorded(testTenant, testRun)
	if len(want) != 3 {
		t.Fatalf("recorded = %s", eventTypes(want))
	}

	// After a restart: a new Manager over a fresh adapter and the same stores.
	restarted := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, es, nil, packOn)
	events, err := restarted.Events(ctx, testRun)
	if err != nil {
		t.Fatal(err)
	}
	var got []RuntimeEvent
	for event := range events {
		got = append(got, event)
	}
	if len(got) != len(want) {
		t.Fatalf("replayed %s, want %s", eventTypes(got), eventTypes(want))
	}
	for i := range want {
		if got[i].RunID != testRun || got[i].Seq != want[i].Seq || got[i].Type != want[i].Type || fmt.Sprint(got[i].Data) != fmt.Sprint(want[i].Data) ||
			!got[i].At.Equal(want[i].At) {
			t.Fatalf("replayed event %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got[0].Data["phase"] != "plan" || got[2].Data["result"] != "demo_complete" {
		t.Fatalf("replayed data = %+v", got)
	}

	// A run the adapter does not know and nothing recorded: not found.
	plain := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, nil, nil, packOn)
	if _, err = plain.Start(ctx, startRequest("replay-unrecorded")); err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.Events(ctx, testRun2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unrecorded run = %v", err)
	}
	// A Manager without an event store: not found, as before.
	noStore := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, nil, nil, packOn)
	if _, err = noStore.Events(ctx, testRun); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no event store = %v", err)
	}

	// Refused before the event store is read.
	noActor, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	packOffManager := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, es, nil, packOff)
	for _, tc := range []struct {
		name    string
		manager *Manager
		ctx     context.Context
		want    error
	}{
		{"foreign_tenant", restarted, testContext(t, otherTenant, "operator"), ErrNotFound},
		{"forbidden_role", restarted, testContext(t, testTenant, "reviewer"), ErrForbidden},
		{"no_actor", restarted, noActor, ErrUnauthenticated},
		{"pack_off", packOffManager, ctx, ErrNotFound},
	} {
		lists := j.count("events:list")
		if _, err = tc.manager.Events(tc.ctx, testRun); !errors.Is(err, tc.want) {
			t.Fatalf("%s: Events = %v, want %v", tc.name, err, tc.want)
		}
		if j.count("events:list") != lists {
			t.Fatalf("%s: the event store was read before the caller was authorized", tc.name)
		}
	}

	// A store outage is unavailable, not a missing run.
	down := newFakeEventStore(j)
	down.listErr = ErrUnavailable
	outage := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, down, nil, packOn)
	if _, err = outage.Events(ctx, testRun); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("store outage = %v", err)
	}

	// The whole record of a run at the seq cap is replayed.
	full := newFakeEventStore(j)
	at := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	for seq := 1; seq <= MaxRunEventSeq; seq++ {
		full.rows[eventKey{testTenant, testRun, seq}] = RuntimeEvent{RunID: testRun, Seq: seq, Type: EventOutput, At: at.Add(time.Duration(seq) * time.Microsecond)}
	}
	capped := newEventManager(t, &mockAdapter{j: j, log: NewEventLog()}, store, full, nil, packOn)
	all, err := capped.Events(ctx, testRun)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for event := range all {
		n++
		if event.Seq != n {
			t.Fatalf("replay out of order at %d: seq %d", n, event.Seq)
		}
	}
	if n != MaxRunEventSeq || MaxRunEventSeq != MaxReplayEvents || MaxReplayEvents != 10000 {
		t.Fatalf("replayed %d of %d events", n, MaxRunEventSeq)
	}
}

// TestRecordableDataRedaction (F6, F23, F24): data that breaks the redaction rule is withheld;
// today's emitters' data is kept, as a copy.
func TestRecordableDataRedaction(t *testing.T) {
	entries := func(n int, value string) map[string]string {
		out := map[string]string{}
		for i := 0; i < n; i++ {
			out[fmt.Sprintf("k%02d", i)] = value
		}
		return out
	}
	// Credential-shaped sentinels are built at run time, so the source holds no
	// secret-shaped literal: a three-part JWT, an sk-proj- key and a github_pat_ token.
	jwt := strings.Join([]string{"ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}, ".")
	skProj := "sk" + "-proj-" + "abcdefghijklmnop"
	githubPAT := "github" + "_pat_" + "abcdefghijklmn"
	kept := map[string]map[string]string{
		"nil":                   nil,
		"phase":                 {"phase": "plan"},
		"32_entries":            entries(32, "x"),
		"256_bytes":             {"step": strings.Repeat("z", 256)},
		"dotted_key":            {"vendor.item-x": "y"},
		"32x256_quotes":         entries(32, strings.Repeat(`"`, 256)),
		"emitter_plan":          {"step": "plan"},
		"emitter_act":           {"step": "act"},
		"emitter_approval":      {"reason": "approval"},
		"emitter_demo_complete": {"result": "demo_complete"},
		"emitter_vendor_event":  {"vendor_event": "raw_response_event"},
		"emitter_delta":         {"vendor_data_type": "response.output_text.delta"},
		"emitter_recorded":      {"mode": "recorded"},
	}
	for name, data := range kept {
		got, ok := recordableData(data)
		if !ok {
			t.Errorf("%s: withheld", name)
			continue
		}
		if len(data) == 0 {
			if got != nil {
				t.Errorf("%s: empty data stored as %v", name, got)
			}
			continue
		}
		if fmt.Sprint(got) != fmt.Sprint(data) {
			t.Errorf("%s: kept %v, want %v", name, got, data)
		}
		for key := range data {
			got[key] = "changed"
			if data[key] == "changed" {
				t.Errorf("%s: kept data is not a copy", name)
			}
			break
		}
	}
	withheld := map[string]map[string]string{
		"33_entries":   entries(33, "x"),
		"257_bytes":    {"step": strings.Repeat("z", 257)},
		"key_upper":    {"Phase": "plan"},
		"key_digit":    {"1x": "y"},
		"key_space":    {"a b": "y"},
		"key_65":       {"a" + strings.Repeat("b", 64): "y"},
		"key_api_key":  {"api_key": "x"},
		"bearer":       {"auth_mode": "Bearer abc"},
		"password":     {"note": "the password is set"},
		"nul":          {"step": "a\x00"},
		"newline":      {"step": "a\nb"},
		"invalid_utf8": {"step": "\xff"},
		"uuid":         {"item": "01999999-0000-7000-8000-0000000000e1"},
		"hex32":        {"item": strings.Repeat("ab", 16)},
		"url":          {"item": "https://x.example/?a=b"},
		"email":        {"item": "a@b.example"},
		"jwt":          {"item": jwt},
		"sk_proj":      {"item": skProj},
		"github_pat":   {"item": githubPAT},
		"pem":          {"item": "-----BEGIN"},
	}
	for name, data := range withheld {
		if got, ok := recordableData(data); ok || got != nil {
			// The value is not printed: a failure output lands in evidence, and these are credential-shaped.
			t.Errorf("%s: kept (%d entries)", name, len(got))
		}
	}
}

// TestInsertErrorMapping (F25): a refused insert is ErrInvalid (never retried); anything else is
// an outage.
func TestInsertErrorMapping(t *testing.T) {
	for _, code := range []pq.ErrorCode{"22P05", "22001", "23514", "23505", "42501"} {
		if err := insertErr(&pq.Error{Code: code}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", code, err)
		}
	}
	for _, err := range []error{&pq.Error{Code: "57014"}, &pq.Error{Code: "08006"}, errors.New("connection reset")} {
		if got := insertErr(fmt.Errorf("insert: %w", err)); !errors.Is(got, ErrUnavailable) {
			t.Errorf("%v = %v, want ErrUnavailable", err, got)
		}
	}
}
