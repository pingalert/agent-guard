package modelgw

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// chatProvider answers a chat request with out (or err) and records what it received.
type chatProvider struct {
	mu   sync.Mutex
	out  ProviderResponse
	err  error
	reqs []ProviderRequest
}

func (p *chatProvider) Complete(_ context.Context, req ProviderRequest) (ProviderResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, req)
	return p.out, p.err
}

const chatTestModel = "chat-model"

// chatGateway is a gateway with every stage over doubles; strip names one Options field to leave out.
func chatGateway(t *testing.T, provider Provider, budget *memBudget, replay ReplayStore, strip string) *Gateway {
	t.Helper()
	guard, err := kill.NewGuard(&snapshotChecker{})
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Providers: map[string]Provider{"chat": provider},
		Models: map[string]ModelConfig{chatTestModel: {Provider: "chat", SecretName: "modelgw/chat/key", ReserveMicros: 5000,
			InputMicrosPerToken: 10, OutputMicrosPerToken: 30, Visibility: taint.VisibilityPrivate}},
		Secrets: secrets.NewLocalStub(map[string][]byte{"modelgw/chat/key": []byte(fakeProviderKey)}), Prompts: &memObjects{},
		Budget: budget, BudgetFor: func(string) int64 { return 1_000_000 }, Recorder: &fakeRecorder{},
		RunTaint: &RunTaint{Reader: &fakeRunReader{taint: taint.Taint{Classes: []taint.Classification{taint.Internal}}}}, Kill: guard, Replay: replay,
	}
	switch strip {
	case "recorder":
		opts.Recorder = nil
	case "kill":
		opts.Kill = nil
	case "runtaint":
		opts.RunTaint = nil
	case "replay":
		opts.Replay = nil
	}
	gw, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

// chatComplete sends body as a chat request of recAgent in recRun with the replay key key ("" none).
func chatComplete(gw *Gateway, body, key string, attribution Attribution) (ModelResponse, error) {
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		return ModelResponse{}, err
	}
	ctx, ref := WithChat(ctx, ChatInput{Body: []byte(body), ReplayKey: key})
	idem := key
	if idem == "" {
		idem = "chat-test"
	}
	return gw.Complete(WithAttribution(ctx, attribution), ModelRequest{TenantID: tenantA, Purpose: "agent.chat", Model: chatTestModel,
		PromptRef: ref, IdempotencyKey: idem})
}

const testChatBody = `{"model":"chat-model","messages":[{"role":"user","content":"hi"}]}`

var runAttribution = Attribution{AgentID: recAgent, AgentRunID: recRun, RequestID: "01999999-2000-7000-8000-0000000000d1"}

// TestChatSeamNeedsEveryStage: a chat request is refused, before anything is spent, by a gateway without
// the recorder, the kill switch or the run taint, by one without a replay store when it carries a replay
// key, and when it is not attributed to an agent and a run.
func TestChatSeamNeedsEveryStage(t *testing.T) {
	cases := []struct {
		strip       string
		key         string
		attribution Attribution
		want        error
	}{
		{"recorder", "", runAttribution, ErrRecordUnavailable},
		{"kill", "", runAttribution, ErrKillUnavailable},
		{"runtaint", "", runAttribution, ErrRunTaintUnavailable},
		{"replay", "key-1", runAttribution, ErrReplayUnavailable},
		{"", "", Attribution{AgentID: recAgent}, ErrUnauthenticated},
		{"", "", Attribution{}, ErrUnauthenticated},
	}
	for _, c := range cases {
		provider, budget := &chatProvider{out: ProviderResponse{Output: "hello", Usage: Usage{InputTokens: 1, OutputTokens: 1}}}, &memBudget{}
		gw := chatGateway(t, provider, budget, &mapReplay{entries: map[string]ReplayEntry{}}, c.strip)
		if _, err := chatComplete(gw, testChatBody, c.key, c.attribution); !errors.Is(err, c.want) {
			t.Fatalf("strip %q attribution %+v: err %v, want %v", c.strip, c.attribution, err, c.want)
		}
		if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 || len(provider.reqs) != 0 {
			t.Fatalf("strip %q: spent %d, %d provider calls", c.strip, spent, len(provider.reqs))
		}
	}
	// The same gateway without a replay store still serves a chat request with no replay key.
	provider := &chatProvider{out: ProviderResponse{Output: "hello", Usage: Usage{InputTokens: 1, OutputTokens: 1}}}
	if _, err := chatComplete(chatGateway(t, provider, &memBudget{}, nil, "replay"), testChatBody, "", runAttribution); err != nil {
		t.Fatal(err)
	}
}

// TestChatProviderSeam: the provider receives the canonical body in the chat format; a text-only answer
// becomes an assistant message; a message that is not a JSON object fails the completion and keeps its
// metered cost (the provider was paid).
func TestChatProviderSeam(t *testing.T) {
	provider, budget := &chatProvider{out: ProviderResponse{Output: "hello", Usage: Usage{InputTokens: 2, OutputTokens: 3}}}, &memBudget{}
	resp, err := chatComplete(chatGateway(t, provider, budget, nil, ""), testChatBody, "", runAttribution)
	if err != nil {
		t.Fatal(err)
	}
	if len(provider.reqs) != 1 || provider.reqs[0].Format != ChatFormat || string(provider.reqs[0].Prompt) != testChatBody {
		t.Fatalf("provider received %+v", provider.reqs)
	}
	var msg map[string]string
	if err := json.Unmarshal(resp.Message, &msg); err != nil || msg["role"] != "assistant" || msg["content"] != "hello" || resp.FinishReason != "stop" {
		t.Fatalf("message %s finish %q", resp.Message, resp.FinishReason)
	}
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 2*10+3*30 {
		t.Fatalf("spent %d", spent)
	}
	bad, badBudget := &chatProvider{out: ProviderResponse{Message: []byte(`["not","an","object"]`), Usage: Usage{InputTokens: 2, OutputTokens: 3}}}, &memBudget{}
	if _, err := chatComplete(chatGateway(t, bad, badBudget, nil, ""), testChatBody, "", runAttribution); !errors.Is(err, ErrProviderFailed) {
		t.Fatalf("a non-object message: %v", err)
	}
	if spent, _ := badBudget.Spent(context.Background(), tenantA); spent != 2*10+3*30 {
		t.Fatalf("a paid, unusable chat answer kept %d, want its metered cost", spent)
	}
	// A plain completion is not a chat request: no format, no message.
	plain := &chatProvider{out: ProviderResponse{Output: "hello", Usage: Usage{InputTokens: 1, OutputTokens: 1}}}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	objects := &memObjects{}
	putPrompt(t, objects, tenantA, fixturePrompt{PromptRef: "prompts/plain.txt", Text: "hi"})
	gw := chatGateway(t, plain, &memBudget{}, nil, "")
	gw.prompts = objects
	out, err := gw.Complete(ctx, ModelRequest{TenantID: tenantA, Purpose: "eval.judge", Model: chatTestModel, PromptRef: "prompts/plain.txt", IdempotencyKey: "plain-1"})
	if err != nil || plain.reqs[0].Format != "" || out.Message != nil {
		t.Fatalf("plain completion: %v format %q message %s", err, plain.reqs[0].Format, out.Message)
	}
}

// mapReplay is an in-memory ReplayStore.
type mapReplay struct {
	mu      sync.Mutex
	entries map[string]ReplayEntry
}

func (m *mapReplay) Claim(_ context.Context, key string, pending ReplayEntry) (ReplayEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[key]; ok {
		return e, false, nil
	}
	m.entries[key] = pending
	return ReplayEntry{}, true, nil
}

func (m *mapReplay) Complete(_ context.Context, key string, done ReplayEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[key] = done
	return nil
}

func (m *mapReplay) Release(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

// TestChatReplayKeyAndDigest: the cache key names the tenant and the agent and never the raw key; the
// digest changes with the run, the model and the body. Both are pinned to known answers.
func TestChatReplayKeyAndDigest(t *testing.T) {
	key := chatReplayKey(tenantA, recAgent, "retry-0123456789abcdef")
	if key != "modelgw:replay:"+tenantA+":"+recAgent+":720a30389e6b3aac7f7d8c25a864191aa57d075d0f3dc508af98d0b23a357dfa" ||
		strings.Contains(key, "retry-0123456789abcdef") {
		t.Fatalf("key %q", key)
	}
	if d := chatReplayDigest(recRun, chatTestModel, []byte(testChatBody)); d != "00197d4491f27af0460a476f2e580df3338c0311492211cb2af1752cfb84d824" {
		t.Fatalf("digest %q", d)
	}
	if key == chatReplayKey(tenantA, "01999999-2000-7000-8000-0000000000a2", "retry-0123456789abcdef") ||
		key == chatReplayKey(tenantB, recAgent, "retry-0123456789abcdef") {
		t.Fatal("another agent or tenant shares the key")
	}
	d := chatReplayDigest(recRun, chatTestModel, []byte(testChatBody))
	for _, other := range []string{chatReplayDigest("01999999-2000-7000-8000-0000000000e2", chatTestModel, []byte(testChatBody)),
		chatReplayDigest(recRun, "other-model", []byte(testChatBody)), chatReplayDigest(recRun, chatTestModel, []byte(testChatBody+" "))} {
		if other == d {
			t.Fatal("the digest ignores the run, the model or the body")
		}
	}
}

// TestValkeyReplayCommands: Claim is SET NX PX (the pending lifetime) and reads an existing entry with GET;
// Complete is SET XX PX (ReplayTTL); Release is DEL; every key carries the namespace; a key gone between
// SET and GET is in progress, and any store failure is ErrReplayUnavailable.
func TestValkeyReplayCommands(t *testing.T) {
	if _, err := NewValkeyReplay(nil, ""); err == nil {
		t.Fatal("nil client accepted")
	}
	stored := `{"digest":"d1","done":true,"model":"chat-model","message":{"role":"assistant","content":"hi"},"finish_reason":"stop","usage":{"input_tokens":1,"output_tokens":2},"cost_micros":70}`
	var mu sync.Mutex
	exists, getNil, failSet := false, false, false
	f := startStoreFake(t, func(args []string) string {
		mu.Lock()
		defer mu.Unlock()
		switch strings.ToUpper(args[0]) {
		case "SET":
			switch {
			case failSet:
				return "-ERR fake failure\r\n"
			case args[3] == "NX" && exists:
				return "$-1\r\n"
			}
			return "+OK\r\n"
		case "GET":
			if getNil {
				return "$-1\r\n"
			}
			return "$" + strconv.Itoa(len(stored)) + "\r\n" + stored + "\r\n"
		case "DEL":
			return ":1\r\n"
		}
		return "-ERR unexpected\r\n"
	})
	store, err := NewValkeyReplay(testClient(t, f.addr(), "pw"), "ns:")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, claimed, err := store.Claim(ctx, "k1", ReplayEntry{Digest: "d1"}); err != nil || !claimed {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	set := f.named("SET")
	if len(set) != 1 || set[0][1] != "ns:k1" || set[0][3] != "NX" || set[0][4] != "PX" || set[0][5] != "120000" || !strings.Contains(set[0][2], `"digest":"d1"`) {
		t.Fatalf("claim command %q", set)
	}
	mu.Lock()
	exists = true
	mu.Unlock()
	got, claimed, err := store.Claim(ctx, "k1", ReplayEntry{Digest: "d1"})
	if err != nil || claimed || !got.Done || got.Digest != "d1" || got.CostMicros != 70 || string(got.Message) != `{"role":"assistant","content":"hi"}` {
		t.Fatalf("existing: %+v %v %v", got, claimed, err)
	}
	mu.Lock()
	getNil = true
	mu.Unlock()
	if _, _, err := store.Claim(ctx, "k1", ReplayEntry{Digest: "d1"}); !errors.Is(err, ErrReplayInProgress) {
		t.Fatalf("vanished key: %v", err)
	}
	if err := store.Complete(ctx, "k1", ReplayEntry{Digest: "d1", Done: true}); err != nil {
		t.Fatal(err)
	}
	set = f.named("SET")
	last := set[len(set)-1]
	if last[1] != "ns:k1" || last[3] != "XX" || last[4] != "PX" || last[5] != strconv.FormatInt(ReplayTTL.Milliseconds(), 10) {
		t.Fatalf("complete command %q", last)
	}
	if err := store.Release(ctx, "k1"); err != nil || len(f.named("DEL")) != 1 || f.named("DEL")[0][1] != "ns:k1" {
		t.Fatalf("release: %v %q", err, f.named("DEL"))
	}
	mu.Lock()
	failSet = true
	mu.Unlock()
	if _, _, err := store.Claim(ctx, "k2", ReplayEntry{Digest: "d2"}); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("failing store: %v", err)
	}
	if err := store.Complete(ctx, "k2", ReplayEntry{Digest: "d2", Done: true}); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("failing complete: %v", err)
	}
}

// TestChatPaidAnswersAreLedgered: an unusable answer the provider was paid for keeps its cost: the budget
// settles to the usage the answer reports (the whole reservation when it reports none), the failed audit
// row carries that cost and appends a ledger entry, the request fails ErrProviderFailed, and the replay
// claim is released so that a retry is a new attempt. A replay appends no ledger entry.
func TestChatPaidAnswersAreLedgered(t *testing.T) {
	for _, c := range []struct {
		name  string
		usage Usage
		want  int64
	}{
		{"reported usage", Usage{InputTokens: 2, OutputTokens: 3}, 2*10 + 3*30},
		{"no usage", Usage{}, 5000},
	} {
		provider := &chatProvider{out: ProviderResponse{Usage: c.usage}, err: ErrProviderUnusable}
		budget, replay := &memBudget{}, &mapReplay{entries: map[string]ReplayEntry{}}
		gw := chatGateway(t, provider, budget, replay, "")
		if _, err := chatComplete(gw, testChatBody, "unusable-key", runAttribution); !errors.Is(err, ErrProviderFailed) {
			t.Fatalf("%s: err %v", c.name, err)
		}
		if spent, _ := budget.Spent(context.Background(), tenantA); spent != c.want {
			t.Fatalf("%s: spent %d, want %d", c.name, spent, c.want)
		}
		_, records := gw.recorder.(*fakeRecorder).snapshot()
		if len(records) != 1 || records[0].Reason != resultUnusable || records[0].Outcome != OutcomeFailed || records[0].CostMicros != c.want ||
			!ledgered(records[0]) {
			t.Fatalf("%s: records %+v", c.name, records)
		}
		if len(replay.entries) != 0 {
			t.Fatalf("%s: the claim of an unusable answer was kept", c.name)
		}
	}
	link := Link{AgentID: recAgent, AgentRunID: recRun}
	for name, c := range map[string]struct {
		rec  CompletionRecord
		want bool
	}{
		"completed": {CompletionRecord{Outcome: OutcomeSuccess, Reason: "completed", Link: link}, true},
		"replayed":  {CompletionRecord{Outcome: OutcomeSuccess, Reason: resultReplayed, Link: link}, false},
		"unusable":  {CompletionRecord{Outcome: OutcomeFailed, Reason: resultUnusable, Link: link}, true},
		"failed":    {CompletionRecord{Outcome: OutcomeFailed, Reason: "provider_error", Link: link}, false},
		"no run":    {CompletionRecord{Outcome: OutcomeSuccess, Reason: "completed", Link: Link{AgentID: recAgent}}, false},
	} {
		if got := ledgered(c.rec); got != c.want {
			t.Fatalf("%s: ledgered %v, want %v", name, got, c.want)
		}
	}
}

// TestChatReplayEntryBound: an answer whose replay entry would exceed replayMaxEntryBytes is answered but
// not kept: its claim is released and a retry is a new attempt.
func TestChatReplayEntryBound(t *testing.T) {
	if replayMaxEntryBytes > valkey.MaxBulkBytes/2 {
		t.Fatalf("replayMaxEntryBytes %d is over half of Valkey's bulk limit %d", replayMaxEntryBytes, valkey.MaxBulkBytes)
	}
	large := `{"role":"assistant","content":"` + strings.Repeat("a", replayMaxEntryBytes) + `"}`
	provider := &chatProvider{out: ProviderResponse{Message: []byte(large), FinishReason: "stop", Usage: Usage{InputTokens: 1, OutputTokens: 1}}}
	replay := &mapReplay{entries: map[string]ReplayEntry{}}
	gw := chatGateway(t, provider, &memBudget{}, replay, "")
	for attempt := 1; attempt <= 2; attempt++ {
		resp, err := chatComplete(gw, testChatBody, "large-key", runAttribution)
		if err != nil || len(resp.Message) != len(large) || resp.Replayed {
			t.Fatalf("attempt %d: %v, %d bytes, replayed %v", attempt, err, len(resp.Message), resp.Replayed)
		}
	}
	if len(provider.reqs) != 2 || len(replay.entries) != 0 {
		t.Fatalf("%d provider calls, %d entries kept", len(provider.reqs), len(replay.entries))
	}
}
