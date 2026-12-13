package modelgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

// streamProvider emits its events in order (before, when set, runs ahead of each), then returns end; with wait it
// first waits for its context's end, or at most ten seconds, so a stream nothing ends fails its test by assertion.
// It keeps the request and the error emit stopped it with.
type streamProvider struct {
	events  []StreamEvent
	end     error
	wait    bool
	before  func(i int)
	reqs    []ProviderRequest
	stopped error
}

func (p *streamProvider) Complete(context.Context, ProviderRequest) (ProviderResponse, error) {
	return ProviderResponse{}, errors.New("streamProvider: answers streamed requests only")
}

func (p *streamProvider) Stream(ctx context.Context, req ProviderRequest, emit func(StreamEvent) error) error {
	p.reqs = append(p.reqs, req)
	for i, ev := range p.events {
		if p.before != nil {
			p.before(i)
		}
		if err := emit(ev); err != nil {
			p.stopped = err
			return err
		}
	}
	if p.wait {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			return nil
		}
	}
	return p.end
}

// memSink keeps the chunks it receives; the write of chunk failAt (1-based) and every later one fails, and
// after, when set, runs after each kept chunk.
type memSink struct {
	chunks []StreamChunk
	failAt int
	after  func()
}

func (s *memSink) Chunk(c StreamChunk) error {
	if s.failAt > 0 && len(s.chunks)+1 >= s.failAt {
		return errors.New("memSink: the caller is gone")
	}
	s.chunks = append(s.chunks, c)
	if s.after != nil {
		s.after()
	}
	return nil
}

// entryBudget is an in-memory budget of tenantA that keeps every reservation and every adjustment; down makes a
// reservation after the first fail as an unreachable store, and settleDown every adjustment; a call for another
// tenant fails.
type entryBudget struct {
	mu         sync.Mutex
	reserves   []int64
	adjusts    []int64
	down       bool
	settleDown bool
}

func (b *entryBudget) spent() int64 {
	var total int64
	for _, v := range append(append([]int64(nil), b.reserves...), b.adjusts...) {
		total += v
	}
	return total
}

func (b *entryBudget) Reserve(_ context.Context, tenant string, micros, limit int64) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if tenant != tenantA || (b.down && len(b.reserves) > 0) {
		return 0, ErrBudgetUnavailable
	}
	if b.spent()+micros > limit {
		return b.spent(), ErrBudgetExceeded
	}
	b.reserves = append(b.reserves, micros)
	return b.spent(), nil
}

func (b *entryBudget) Adjust(_ context.Context, tenant string, delta int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if tenant != tenantA || b.settleDown {
		return ErrBudgetUnavailable
	}
	if delta != 0 {
		b.adjusts = append(b.adjusts, delta)
	}
	return nil
}

func (b *entryBudget) Spent(context.Context, string) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent(), nil
}

// streamGateway is chatGateway's gateway (reservation 5000, 10 and 30 micros per input and output token) with
// the tenant limit limit, the kill guard over checker and a metrics registry.
func streamGateway(t *testing.T, provider Provider, budget Budget, replay ReplayStore, limit int64, checker *snapshotChecker) (*Gateway, *prometheus.Registry) {
	t.Helper()
	guard, err := kill.NewGuard(checker)
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	gw, err := New(Options{
		Providers: map[string]Provider{"chat": provider},
		Models: map[string]ModelConfig{chatTestModel: {Provider: "chat", SecretName: "modelgw/chat/key", ReserveMicros: 5000,
			InputMicrosPerToken: 10, OutputMicrosPerToken: 30, Visibility: taint.VisibilityPrivate}},
		Secrets: secrets.NewLocalStub(map[string][]byte{"modelgw/chat/key": []byte(fakeProviderKey)}), Prompts: &memObjects{},
		Budget: budget, BudgetFor: func(string) int64 { return limit }, Recorder: &fakeRecorder{}, Registerer: reg,
		RunTaint: &RunTaint{Reader: &fakeRunReader{taint: taint.Taint{Classes: []taint.Classification{taint.Internal}}}}, Kill: guard, Replay: replay,
	})
	if err != nil {
		t.Fatal(err)
	}
	return gw, reg
}

const testStreamBody = `{"model":"chat-model","messages":[{"role":"user","content":"hi"}],"stream":true}`

// streamComplete sends testStreamBody as a streamed chat request of recAgent in recRun to sink (nil: not
// streamed) with the replay key key ("" none).
func streamComplete(gw *Gateway, sink StreamSink, key string) (ModelResponse, error) {
	return streamCompleteIn(context.Background(), gw, sink, key)
}

// streamCompleteIn is streamComplete under the caller's context parent.
func streamCompleteIn(parent context.Context, gw *Gateway, sink StreamSink, key string) (ModelResponse, error) {
	ctx, err := tenancy.WithTenant(parent, tenantA)
	if err != nil {
		return ModelResponse{}, err
	}
	ctx, ref := WithChat(ctx, ChatInput{Body: []byte(testStreamBody), ReplayKey: key, Stream: sink})
	idem := key
	if idem == "" {
		idem = "chat-stream-test"
	}
	return gw.Complete(WithAttribution(ctx, runAttribution), ModelRequest{TenantID: tenantA, Purpose: "agent.chat", Model: chatTestModel,
		PromptRef: ref, IdempotencyKey: idem})
}

func textDelta(text string) StreamEvent {
	return StreamEvent{StreamChunk: StreamChunk{Delta: json.RawMessage(`{"content":"` + text + `"}`)}, OutputBytes: int64(len(text))}
}

var finishEvent = StreamEvent{StreamChunk: StreamChunk{Delta: json.RawMessage(`{}`), FinishReason: "stop"}}

func usageEvent(in, out int64) StreamEvent {
	return StreamEvent{Usage: &Usage{InputTokens: in, OutputTokens: out}}
}

// onlyRecord is the gateway's one audit row.
func onlyRecord(t *testing.T, gw *Gateway) CompletionRecord {
	t.Helper()
	_, records := gw.recorder.(*fakeRecorder).snapshot()
	if len(records) != 1 {
		t.Fatalf("%d audit rows, want 1: %+v", len(records), records)
	}
	return records[0]
}

// costMetric is modelgw_cost_micros_total for the test model.
func costMetric(t *testing.T, reg *prometheus.Registry) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == "modelgw_cost_micros_total" {
			for _, m := range f.GetMetric() {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// TestStreamSettlesOnce: a streamed answer reaches the sink chunk by chunk, in order, and the
// reservation is settled exactly once when it ends: to the reported usage (one adjustment), or, without usage,
// to the reservation itself (no adjustment, the row says stream_unmetered and keeps the cost). One audit row
// per request, ledgered, and the provider receives the canonical body in the chat format.
func TestStreamSettlesOnce(t *testing.T) {
	for _, c := range []struct {
		name      string
		events    []StreamEvent
		cost      int64
		adjusts   int
		reason    string
		unmetered bool
	}{
		{"metered", []StreamEvent{textDelta("Hel"), textDelta("lo"), finishEvent, usageEvent(7, 3)}, 7*10 + 3*30, 1, "completed", false},
		{"unmetered", []StreamEvent{textDelta("Hel"), textDelta("lo"), finishEvent}, 5000, 0, resultStreamUnmetered, true},
		{"usage past any price", []StreamEvent{textDelta("Hel"), textDelta("lo"), finishEvent, usageEvent(1<<62, 1<<62)}, 5000, 0, resultStreamUnmetered, true},
		{"usage, then more output", []StreamEvent{textDelta("Hel"), usageEvent(1, 1), textDelta("lo"), finishEvent}, 5000, 0, resultStreamUnmetered, true},
	} {
		provider, budget, sink := &streamProvider{events: c.events}, &entryBudget{}, &memSink{}
		gw, reg := streamGateway(t, provider, budget, nil, 1_000_000, &snapshotChecker{})
		resp, err := streamComplete(gw, sink, "")
		if err != nil || resp.CostMicros != c.cost || resp.Unmetered != c.unmetered || resp.FinishReason != "stop" || resp.Chunks != nil {
			t.Fatalf("%s: %+v %v", c.name, resp, err)
		}
		if len(sink.chunks) != 3 || string(sink.chunks[0].Delta) != `{"content":"Hel"}` || string(sink.chunks[1].Delta) != `{"content":"lo"}` ||
			sink.chunks[2].FinishReason != "stop" {
			t.Fatalf("%s: chunks %+v", c.name, sink.chunks)
		}
		if len(budget.reserves) != 1 || len(budget.adjusts) != c.adjusts || budget.spent() != c.cost {
			t.Fatalf("%s: reserves %v adjusts %v", c.name, budget.reserves, budget.adjusts)
		}
		rec := onlyRecord(t, gw)
		if rec.Outcome != OutcomeSuccess || rec.Reason != c.reason || rec.CostMicros != c.cost || !ledgered(rec) {
			t.Fatalf("%s: record %+v", c.name, rec)
		}
		if got := costMetric(t, reg); got != float64(c.cost) {
			t.Fatalf("%s: cost metric %v", c.name, got)
		}
		if len(provider.reqs) != 1 || provider.reqs[0].Format != ChatFormat || string(provider.reqs[0].Prompt) != testStreamBody {
			t.Fatalf("%s: provider received %+v", c.name, provider.reqs)
		}
	}
}

// TestStreamEndsEarly: every way a stream ends early settles once and never leaves a reservation
// open. A stream the caller left, or whose provider failed after answering, keeps its cost (the reported usage,
// otherwise everything reserved) on a failed row with its stream reason, ledgered, and stops the provider; a
// provider that answered nothing usable keeps the reservation (provider_unusable); a provider that refused or
// failed before answering gets it all back and nothing is ledgered.
func TestStreamEndsEarly(t *testing.T) {
	two := []StreamEvent{textDelta("a"), textDelta("b"), finishEvent, usageEvent(7, 3)}
	for _, c := range []struct {
		name      string
		provider  *streamProvider
		failAt    int
		leave     bool // the caller leaves after the first chunk, while the provider is silent
		want      error
		delivered int
		reason    string
		cost      int64
		spent     int64
		ledger    bool
	}{
		{"caller gone", &streamProvider{events: two}, 2, false, ErrStreamClientGone, 1, resultStreamClientGone, 5000, 5000, true},
		{"caller left in silence", &streamProvider{events: two[:1], wait: true}, 0, true, ErrStreamClientGone, 1, resultStreamClientGone, 5000, 5000, true},
		{"upstream failed", &streamProvider{events: two[:2], end: ErrProviderUnusable}, 0, false, ErrProviderFailed, 2, resultStreamUpstream, 5000, 5000, true},
		{"failed after usage", &streamProvider{events: []StreamEvent{textDelta("a"), usageEvent(7, 3)}, end: ErrProviderUnusable}, 0, false,
			ErrProviderFailed, 1, resultStreamUpstream, 160, 160, true},
		{"nothing usable", &streamProvider{end: ErrProviderUnusable}, 0, false, ErrProviderFailed, 0, resultUnusable, 5000, 5000, true},
		{"ended without a chunk", &streamProvider{}, 0, false, ErrProviderFailed, 0, resultUnusable, 5000, 5000, true},
		{"rejected", &streamProvider{end: ErrProviderRejected}, 0, false, ErrProviderRejected, 0, "provider_rejected", 0, 0, false},
		{"failed before answering", &streamProvider{end: errors.New("connect refused")}, 0, false, ErrProviderFailed, 0, "provider_error", 0, 0, false},
	} {
		budget, sink := &entryBudget{}, &memSink{failAt: c.failAt}
		gw, reg := streamGateway(t, c.provider, budget, nil, 1_000_000, &snapshotChecker{})
		ctx, leave := context.WithCancel(context.Background())
		if c.leave {
			sink.after = leave
		}
		_, err := streamCompleteIn(ctx, gw, sink, "")
		leave()
		if !errors.Is(err, c.want) || len(sink.chunks) != c.delivered {
			t.Fatalf("%s: err %v, %d chunks delivered", c.name, err, len(sink.chunks))
		}
		if len(budget.reserves) != 1 || len(budget.adjusts) > 1 || budget.spent() != c.spent {
			t.Fatalf("%s: reserves %v adjusts %v", c.name, budget.reserves, budget.adjusts)
		}
		rec := onlyRecord(t, gw)
		if rec.Outcome != OutcomeFailed || rec.Reason != c.reason || rec.CostMicros != c.cost || ledgered(rec) != c.ledger {
			t.Fatalf("%s: record %+v", c.name, rec)
		}
		if got := costMetric(t, reg); got != float64(c.cost) {
			t.Fatalf("%s: cost metric %v", c.name, got)
		}
		if c.failAt > 0 && c.provider.stopped == nil {
			t.Fatalf("%s: the provider was not stopped", c.name)
		}
	}
}

// TestStreamBudgetTopUp: a stream whose delivered output's cost bound (one token per byte) passes what
// it reserved tops the reservation up against the tenant's limit before the chunk is delivered; a top-up the
// limit refuses ends the stream before that chunk (429 insufficient quota), and one the store cannot make ends
// it as unavailable. Either way the stream keeps exactly what it reserved, which never passes the limit.
func TestStreamBudgetTopUp(t *testing.T) {
	big := strings.Repeat("x", 200) // a bound of 6000 micros at 30 per byte
	for _, c := range []struct {
		name     string
		down     bool
		want     error
		reason   string
		reserves []int64
	}{
		{"limit", false, ErrBudgetExceeded, resultStreamBudget, []int64{5000, 5000}},
		{"store down", true, ErrBudgetUnavailable, resultStreamBudgetUnavailable, []int64{5000}},
	} {
		provider := &streamProvider{events: []StreamEvent{textDelta(big), textDelta(big), finishEvent, usageEvent(1, 1)}}
		budget, sink := &entryBudget{down: c.down}, &memSink{}
		gw, _ := streamGateway(t, provider, budget, nil, 12_000, &snapshotChecker{})
		_, err := streamComplete(gw, sink, "")
		var ended *StreamError
		if !errors.As(err, &ended) || ended.Reason != c.reason || !errors.Is(err, c.want) {
			t.Fatalf("%s: err %v", c.name, err)
		}
		wantDelivered := 1
		if c.down {
			wantDelivered = 0
		}
		if len(sink.chunks) != wantDelivered || provider.stopped == nil {
			t.Fatalf("%s: %d chunks delivered, provider stopped %v", c.name, len(sink.chunks), provider.stopped)
		}
		var reserved int64
		for _, r := range c.reserves {
			reserved += r
		}
		if len(budget.reserves) != len(c.reserves) || len(budget.adjusts) != 0 || budget.spent() != reserved || reserved > 12_000 {
			t.Fatalf("%s: reserves %v adjusts %v", c.name, budget.reserves, budget.adjusts)
		}
		if rec := onlyRecord(t, gw); rec.Reason != c.reason || rec.CostMicros != reserved || !ledgered(rec) {
			t.Fatalf("%s: record %+v", c.name, rec)
		}
	}
}

// TestStreamKillRecheck: a running stream asks the kill switch again when an event arrives at least
// streamKillRecheck after the last decision: a kill engaged meanwhile ends it before the next chunk (a denial,
// stream_killed), a guard that cannot decide ends it too (stream_kill_unavailable), and the switch is not asked
// again sooner than streamKillRecheck after its last answer.
func TestStreamKillRecheck(t *testing.T) {
	if streamKillRecheck != 5*time.Second {
		t.Fatalf("streamKillRecheck %s", streamKillRecheck)
	}
	type step struct {
		advance    time.Duration
		kill, down bool
	}
	for _, c := range []struct {
		name      string
		steps     map[int]step // before event i
		want      error
		delivered int
		reason    string
	}{
		{"killed", map[int]step{1: {streamKillRecheck, true, false}}, ErrDenied, 1, resultStreamKilled},
		{"guard down", map[int]step{1: {streamKillRecheck, true, true}}, ErrKillUnavailable, 1, resultStreamKillUnavailable},
		{"not yet asked again", map[int]step{1: {streamKillRecheck - time.Second, true, false}}, nil, 3, "completed"},
		{"asked, then not again", map[int]step{1: {streamKillRecheck, false, false}, 2: {time.Second, true, false}}, nil, 3, "completed"},
	} {
		checker := &snapshotChecker{}
		now := time.Unix(1764633600, 0)
		provider := &streamProvider{events: []StreamEvent{textDelta("a"), textDelta("b"), finishEvent, usageEvent(1, 1)}}
		gw, _ := streamGateway(t, provider, &entryBudget{}, nil, 1_000_000, checker)
		gw.now = func() time.Time { return now }
		provider.before = func(i int) {
			s, ok := c.steps[i]
			if !ok {
				return
			}
			now = now.Add(s.advance)
			checker.mu.Lock()
			if s.kill {
				checker.records = []kill.KillRecord{liveKill(kill.ScopeTenant, tenantA, "")}
			}
			if s.down {
				checker.err = errors.New("kill records unreadable")
			}
			checker.mu.Unlock()
		}
		sink := &memSink{}
		_, err := streamComplete(gw, sink, "")
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) || len(sink.chunks) != c.delivered {
			t.Fatalf("%s: err %v, %d chunks", c.name, err, len(sink.chunks))
		}
		if rec := onlyRecord(t, gw); rec.Reason != c.reason {
			t.Fatalf("%s: record %+v", c.name, rec)
		}
	}
	// A provider that sends nothing more after the kill (keep-alives, a reasoning phase) is ended by the timer,
	// not by its ten-second guard.
	checker := &snapshotChecker{}
	provider, budget := &streamProvider{events: []StreamEvent{textDelta("a")}, wait: true}, &entryBudget{}
	gw, _ := streamGateway(t, provider, budget, nil, 1_000_000, checker)
	gw.killRecheck = 20 * time.Millisecond
	sink := &memSink{after: func() {
		checker.mu.Lock()
		checker.records = []kill.KillRecord{liveKill(kill.ScopeTenant, tenantA, "")}
		checker.mu.Unlock()
	}}
	start := time.Now()
	_, err := streamComplete(gw, sink, "")
	var ended *StreamError
	if !errors.As(err, &ended) || ended.Reason != resultStreamKilled || !errors.Is(err, ErrDenied) || len(sink.chunks) != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("a silent killed stream: err %v, %d chunks, after %s", err, len(sink.chunks), time.Since(start))
	}
	if rec := onlyRecord(t, gw); rec.Reason != resultStreamKilled || rec.CostMicros != 5000 || !ledgered(rec) || budget.spent() != 5000 {
		t.Fatalf("a silent killed stream: record %+v, spent %d", rec, budget.spent())
	}
}

// TestStreamTooLong: a stream past the gateway's maximum duration is ended (stream_too_long) and
// keeps what it reserved; a silent provider is ended too, by the context deadline.
func TestStreamTooLong(t *testing.T) {
	provider, budget, sink := &streamProvider{events: []StreamEvent{textDelta("a")}, wait: true}, &entryBudget{}, &memSink{}
	gw, _ := streamGateway(t, provider, budget, nil, 1_000_000, &snapshotChecker{})
	gw.maxStream = 50 * time.Millisecond
	_, err := streamComplete(gw, sink, "")
	var ended *StreamError
	if !errors.As(err, &ended) || ended.Reason != resultStreamTooLong || !errors.Is(err, ErrStreamTooLong) || len(sink.chunks) != 1 {
		t.Fatalf("err %v, %d chunks", err, len(sink.chunks))
	}
	if budget.spent() != 5000 || len(budget.adjusts) != 0 {
		t.Fatalf("reserves %v adjusts %v", budget.reserves, budget.adjusts)
	}
	if rec := onlyRecord(t, gw); rec.Reason != resultStreamTooLong || rec.CostMicros != 5000 || !ledgered(rec) {
		t.Fatalf("record %+v", rec)
	}
	if MaxStreamDuration != 10*time.Minute {
		t.Fatalf("MaxStreamDuration %s", MaxStreamDuration)
	}
}

// TestStreamUnsupportedProvider: a streamed request for a model whose provider does not stream is
// refused before anything is read, claimed, reserved or audited.
func TestStreamUnsupportedProvider(t *testing.T) {
	provider, budget, replay := &chatProvider{}, &entryBudget{}, &mapReplay{entries: map[string]ReplayEntry{}}
	gw, _ := streamGateway(t, provider, budget, replay, 1_000_000, &snapshotChecker{})
	_, err := streamComplete(gw, &memSink{}, "stream-key")
	if status, _, _ := StatusFor(err); !errors.Is(err, ErrStreamUnsupported) || status != 400 {
		t.Fatalf("err %v, status %d", err, status)
	}
	if _, records := gw.recorder.(*fakeRecorder).snapshot(); len(records) != 0 || len(budget.reserves) != 0 || len(replay.entries) != 0 || len(provider.reqs) != 0 {
		t.Fatalf("records %d, reserves %v, claims %d, provider calls %d", len(records), budget.reserves, len(replay.entries), len(provider.reqs))
	}
}

// TestStreamReplay: a keyed stream that completed keeps its delivered chunks; a retry with the key is
// the same chunks again, without a provider call or a reservation, audited replayed; the same key and body
// asked for in one piece is a mismatch; a stream that ended early forgets its claim, and one whose chunks pass
// the entry's bound is answered but not kept.
func TestStreamReplay(t *testing.T) {
	provider := &streamProvider{events: []StreamEvent{textDelta("Hel"), textDelta("lo"), finishEvent, usageEvent(7, 3)}}
	budget, replay := &entryBudget{}, &mapReplay{entries: map[string]ReplayEntry{}}
	gw, _ := streamGateway(t, provider, budget, replay, 1_000_000, &snapshotChecker{})
	first, second := &memSink{}, &memSink{}
	if _, err := streamComplete(gw, first, "stream-key"); err != nil {
		t.Fatal(err)
	}
	if len(replay.entries) != 1 {
		t.Fatalf("%d entries", len(replay.entries))
	}
	for _, e := range replay.entries {
		if !e.Done || !e.Stream || len(e.Chunks) != 3 || e.Usage != (Usage{InputTokens: 7, OutputTokens: 3}) {
			t.Fatalf("entry %+v", e)
		}
	}
	resp, err := streamComplete(gw, second, "stream-key")
	if err != nil || !resp.Replayed || len(provider.reqs) != 1 || len(budget.reserves) != 1 {
		t.Fatalf("retry: %+v %v, %d provider calls, reserves %v", resp, err, len(provider.reqs), budget.reserves)
	}
	a, _ := json.Marshal(first.chunks)
	b, _ := json.Marshal(second.chunks)
	if string(a) != string(b) {
		t.Fatalf("replayed chunks %s, want %s", b, a)
	}
	if _, records := gw.recorder.(*fakeRecorder).snapshot(); len(records) != 2 || records[1].Reason != resultReplayed {
		t.Fatalf("records %+v", records)
	}
	if _, err := streamComplete(gw, nil, "stream-key"); !errors.Is(err, ErrReplayMismatch) {
		t.Fatalf("the key asked for in one piece: %v", err)
	}
	// While the first attempt streams, the key in the same form is in progress and in the other form a mismatch;
	// neither reaches the provider or the budget.
	busy := &streamProvider{events: []StreamEvent{textDelta("a"), finishEvent, usageEvent(1, 1)}}
	busyBudget := &entryBudget{}
	busyGW, _ := streamGateway(t, busy, busyBudget, &mapReplay{entries: map[string]ReplayEntry{}}, 1_000_000, &snapshotChecker{})
	var during, duringPlain error
	busy.before = func(i int) {
		if i == 0 {
			_, during = streamComplete(busyGW, &memSink{}, "busy-key")
			_, duringPlain = streamComplete(busyGW, nil, "busy-key")
		}
	}
	if _, err := streamComplete(busyGW, &memSink{}, "busy-key"); err != nil || !errors.Is(during, ErrReplayInProgress) ||
		!errors.Is(duringPlain, ErrReplayMismatch) || len(busy.reqs) != 1 || len(busyBudget.reserves) != 1 {
		t.Fatalf("while streaming: %v, same form %v, other form %v, %d provider calls, reserves %v", err, during, duringPlain, len(busy.reqs), busyBudget.reserves)
	}
	// A stream the caller left forgets its claim.
	gone := &streamProvider{events: []StreamEvent{textDelta("a"), textDelta("b")}}
	goneReplay := &mapReplay{entries: map[string]ReplayEntry{}}
	goneGW, _ := streamGateway(t, gone, &entryBudget{}, goneReplay, 1_000_000, &snapshotChecker{})
	if _, err := streamComplete(goneGW, &memSink{failAt: 2}, "gone-key"); !errors.Is(err, ErrStreamClientGone) || len(goneReplay.entries) != 0 {
		t.Fatalf("caller gone: %v, %d entries", err, len(goneReplay.entries))
	}
	// Chunks past the entry's bound are answered and not kept.
	large := &streamProvider{events: []StreamEvent{textDelta(strings.Repeat("y", replayMaxEntryBytes)), finishEvent, usageEvent(1, 1)}}
	largeReplay := &mapReplay{entries: map[string]ReplayEntry{}}
	largeGW, _ := streamGateway(t, large, &entryBudget{}, largeReplay, 1_000_000_000_000, &snapshotChecker{})
	if resp, err := streamComplete(largeGW, &memSink{}, "large-key"); err != nil || resp.Chunks != nil || len(largeReplay.entries) != 0 {
		t.Fatalf("oversize: %v, %d chunks kept, %d entries", err, len(resp.Chunks), len(largeReplay.entries))
	}
}

// TestValkeyReplayStreamClaim: a streamed attempt's claim lives ReplayStreamPendingTTL, which outlives
// MaxStreamDuration; any other claim keeps ReplayPendingTTL.
func TestValkeyReplayStreamClaim(t *testing.T) {
	f := startStoreFake(t, func([]string) string { return "+OK\r\n" })
	store, err := NewValkeyReplay(testClient(t, f.addr(), "pw"), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, pending := range []ReplayEntry{{Digest: "d1", Stream: true}, {Digest: "d2"}} {
		if _, claimed, err := store.Claim(context.Background(), "k", pending); err != nil || !claimed {
			t.Fatalf("claim %+v: %v %v", pending, claimed, err)
		}
	}
	set := f.named("SET")
	if len(set) != 2 || set[0][5] != "900000" || set[1][5] != "120000" || ReplayStreamPendingTTL <= MaxStreamDuration {
		t.Fatalf("claims %q", set)
	}
}

// TestStreamReservesThePrompt: the prompt's cost bound (one token per byte) is reserved before the
// provider call, so a stream that ends without usage keeps at least the prompt's cost; a limit that refuses it
// refuses the request (429) with the reservation returned, no provider call and nothing ledgered.
func TestStreamReservesThePrompt(t *testing.T) {
	prompt := int64(len(testStreamBody)) * 100 // at 100 micros per input byte: 8000, over the 5000 reserved
	for _, c := range []struct {
		name     string
		limit    int64
		want     error
		reserves []int64
		spent    int64
		calls    int
		reason   string
	}{
		{"covered", 1_000_000, ErrStreamClientGone, []int64{5000, 5000}, 10_000, 1, resultStreamClientGone},
		{"refused", 9_000, ErrBudgetExceeded, []int64{5000}, 0, 0, "budget_exceeded"},
	} {
		provider, budget := &streamProvider{events: []StreamEvent{textDelta("a"), textDelta("b"), finishEvent, usageEvent(7, 3)}}, &entryBudget{}
		gw, _ := streamGateway(t, provider, budget, nil, c.limit, &snapshotChecker{})
		model := gw.models[chatTestModel]
		model.InputMicrosPerToken = 100
		gw.models[chatTestModel] = model
		_, err := streamComplete(gw, &memSink{failAt: 2}, "")
		if !errors.Is(err, c.want) || len(provider.reqs) != c.calls {
			t.Fatalf("%s: err %v, %d provider calls", c.name, err, len(provider.reqs))
		}
		if len(budget.reserves) != len(c.reserves) || budget.reserves[0] != c.reserves[0] || budget.spent() != c.spent || (c.spent > 0 && c.spent < prompt) {
			t.Fatalf("%s: reserves %v adjusts %v", c.name, budget.reserves, budget.adjusts)
		}
		if rec := onlyRecord(t, gw); rec.Reason != c.reason || rec.CostMicros != c.spent || ledgered(rec) != (c.spent > 0) {
			t.Fatalf("%s: record %+v", c.name, rec)
		}
	}
}

// TestStreamSettleFails: a settlement the ledger cannot write never changes the answer: the stream
// completes, its row keeps the metered cost (what reconciliation reads), and the failure is logged with its delta.
func TestStreamSettleFails(t *testing.T) {
	provider, budget, sink := &streamProvider{events: []StreamEvent{textDelta("Hel"), finishEvent, usageEvent(7, 3)}}, &entryBudget{settleDown: true}, &memSink{}
	gw, _ := streamGateway(t, provider, budget, nil, 1_000_000, &snapshotChecker{})
	var logs bytes.Buffer
	gw.logger = slog.New(NewRedactingHandler(slog.NewJSONHandler(&logs, nil)))
	resp, err := streamComplete(gw, sink, "")
	if err != nil || resp.CostMicros != 160 || len(sink.chunks) != 2 || budget.spent() != 5000 {
		t.Fatalf("%+v %v, %d chunks, spent %d", resp, err, len(sink.chunks), budget.spent())
	}
	if rec := onlyRecord(t, gw); rec.Reason != "completed" || rec.CostMicros != 160 || !ledgered(rec) {
		t.Fatalf("record %+v", rec)
	}
	if !strings.Contains(logs.String(), `"msg":"modelgw.budget_settle_failed"`) || !strings.Contains(logs.String(), `"delta_micros":-4840`) {
		t.Fatalf("logs %s", logs.String())
	}
}
