package openai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// streamingProvider is the recorded provider (its refusals and its record of requests) that also streams: it
// reads its recorded upstream stream with ReadUpstreamStream, as control-api's adapter does, and a stream that
// ReadUpstreamStream refuses after the upstream answered is unusable.
type streamingProvider struct {
	*recordedProvider
	sse []byte
}

func (p *streamingProvider) Stream(_ context.Context, req modelgw.ProviderRequest, emit func(modelgw.StreamEvent) error) error {
	p.mu.Lock()
	p.requests = append(p.requests, req)
	fail, reject := p.fail, p.reject
	p.mu.Unlock()
	switch {
	case fail || string(req.APIKey) != chatProviderKey || req.Format != modelgw.ChatFormat:
		return errors.New("streaming provider: refused")
	case reject:
		return modelgw.ErrProviderRejected
	}
	err := ReadUpstreamStream(bytes.NewReader(p.sse), emit)
	if errors.Is(err, ErrUpstream) {
		return modelgw.ErrProviderUnusable
	}
	return err
}

// streamingSurface is a surface whose provider streams sse (the recorded fixture when nil).
func streamingSurface(t *testing.T, opts surfaceOptions, sse []byte) *surface {
	t.Helper()
	if sse == nil {
		var err error
		if sse, err = os.ReadFile("testdata/upstream-chat-stream.txt"); err != nil {
			t.Fatal(err)
		}
	}
	opts.provider = func(r *recordedProvider) modelgw.Provider { return &streamingProvider{recordedProvider: r, sse: sse} }
	return newSurface(t, opts)
}

// streamBody is chatBody streamed, with stream_options when options is not "".
func streamBody(options string) string {
	extra := `"stream":true`
	if options != "" {
		extra += `,"stream_options":` + options
	}
	return strings.Replace(chatBody, `"temperature":0}`, `"temperature":0,`+extra+`}`, 1)
}

type sseReply struct {
	status int
	header http.Header
	events []string // every data: payload, in order
	raw    string
}

// stream posts body as chatAgent with headers and reads the whole answer.
func (s *surface) stream(t *testing.T, body string, headers map[string][]string) sseReply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.server.URL+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Tenant", chatTenant)
	req.Header.Set("X-Test-Agent", chatAgent)
	for name, values := range headers {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	resp, err := s.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := sseReply{status: resp.StatusCode, header: resp.Header, raw: string(raw)}
	for _, block := range strings.Split(string(raw), "\n\n") {
		if payload, ok := strings.CutPrefix(block, "data: "); ok {
			out.events = append(out.events, payload)
		}
	}
	return out
}

// chatRequests reads modelgw_chat_requests_total{result}.
func (s *surface) chatRequests(t *testing.T, result string) float64 {
	t.Helper()
	families, err := s.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "modelgw_chat_requests_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	t.Fatalf("modelgw_chat_requests_total{result=%q} is not registered", result)
	return 0
}

// streamedDeltas are the fixture's deltas as a caller receives them: re-encoded from the accepted members only.
var streamedDeltas = []string{
	`{"role":"assistant","content":""}`,
	`{"content":"Refunding order 42 <now> & then."}`,
	`{"tool_calls":[{"index":0,"id":"call_fixture_1","type":"function","function":{"name":"refund","arguments":""}}]}`,
	`{"tool_calls":[{"index":0,"function":{"arguments":"{\"id\":"}}]}`,
	`{"tool_calls":[{"index":0,"function":{"arguments":"42}"}}]}`,
	`{}`,
}

// TestChatStreamThroughTheGateway: stream true answers text/event-stream: one chat.completion.chunk per
// upstream chunk with the same id, created and model (the gateway's, never the upstream's), the deltas
// re-encoded from the accepted members only, finish_reason null until the last; with include_usage a null usage
// on each chunk and a last chunk with no choices and the settled usage; then data: [DONE]. The provider receives
// the canonical body, the budget settles to the streamed usage, and the run's row says completed.
func TestChatStreamThroughTheGateway(t *testing.T) {
	s := streamingSurface(t, surfaceOptions{}, nil)
	got := s.stream(t, streamBody(`{"include_usage":true}`), s.withToken(t))
	if got.status != http.StatusOK || got.header.Get("Content-Type") != "text/event-stream" || got.header.Get("Cache-Control") != "no-store" ||
		got.header.Get("X-Request-Id") == "" || len(got.events) != 8 || got.events[7] != "[DONE]" {
		t.Fatalf("%d %v\n%s", got.status, got.header, got.raw)
	}
	wantID := "chatcmpl-" + strings.ReplaceAll(got.header.Get("X-Request-Id"), "-", "")
	for i, want := range streamedDeltas {
		var chunk map[string]json.RawMessage
		if err := json.Unmarshal([]byte(got.events[i]), &chunk); err != nil {
			t.Fatalf("chunk %d: %v %s", i, err, got.events[i])
		}
		var choices []map[string]json.RawMessage
		_ = json.Unmarshal(chunk["choices"], &choices)
		finish := "null"
		if i == len(streamedDeltas)-1 {
			finish = `"tool_calls"`
		}
		if string(chunk["id"]) != `"`+wantID+`"` || string(chunk["object"]) != `"chat.completion.chunk"` || string(chunk["created"]) != "1764633600" ||
			string(chunk["model"]) != `"gpt-test"` || string(chunk["usage"]) != "null" || len(choices) != 1 || string(choices[0]["delta"]) != want ||
			string(choices[0]["finish_reason"]) != finish || string(choices[0]["index"]) != "0" || string(choices[0]["logprobs"]) != "null" {
			t.Fatalf("chunk %d: %s", i, got.events[i])
		}
	}
	if got.events[6] != `{"id":"`+wantID+`","object":"chat.completion.chunk","created":1764633600,"model":"gpt-test","choices":[],"usage":{"prompt_tokens":57,"completion_tokens":21,"total_tokens":78}}` {
		t.Fatalf("usage chunk %s", got.events[6])
	}
	for _, upstream := range []string{"upstream_extra", "fp_fixture", "upstream-model-0", "chatcmpl-upstream-fixture"} {
		if strings.Contains(got.raw, upstream) {
			t.Fatalf("the answer carries the upstream's %q", upstream)
		}
	}
	calls := s.provider.calls()
	if len(calls) != 1 || calls[0].Format != modelgw.ChatFormat || string(calls[0].Prompt) != string(canonicalOf(t, streamBody(`{"include_usage":true}`))) {
		t.Fatalf("provider calls %+v", calls)
	}
	// Two reservations: chatReserve and the prompt's bound (the canonical body at 10 micros per byte passes it).
	if spent, reserves := s.budget.state(); spent != 57*10+21*30 || reserves != 2 {
		t.Fatalf("spent %d in %d reservations", spent, reserves)
	}
	records := s.recorder.all()
	if len(records) != 1 || records[0].Reason != "completed" || records[0].Usage != (modelgw.Usage{InputTokens: 57, OutputTokens: 21}) ||
		records[0].CostMicros != 57*10+21*30 || records[0].Link.AgentRunID != chatRun {
		t.Fatalf("records %+v", records)
	}
	// Without include_usage: no usage member and no usage chunk.
	plain := s.stream(t, streamBody(""), s.withToken(t))
	if plain.status != http.StatusOK || len(plain.events) != 7 || plain.events[6] != "[DONE]" || strings.Contains(plain.raw, `"usage"`) {
		t.Fatalf("without include_usage: %d\n%s", plain.status, plain.raw)
	}
	if s.chatRequests(t, resultOK) != 2 {
		t.Fatalf("ok requests %v", s.chatRequests(t, resultOK))
	}
	// A stream whose provider reports no usage: no usage chunk even with include_usage, the reservation kept,
	// the row stream_unmetered.
	fixture, err := os.ReadFile("testdata/upstream-chat-stream.txt")
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(string(fixture), "\n") {
		if !strings.Contains(line, `"choices":[],"usage"`) {
			kept = append(kept, line)
		}
	}
	u := streamingSurface(t, surfaceOptions{}, []byte(strings.Join(kept, "\n")))
	unmetered := u.stream(t, streamBody(`{"include_usage":true}`), u.withToken(t))
	if unmetered.status != http.StatusOK || len(unmetered.events) != 7 || unmetered.events[6] != "[DONE]" || strings.Contains(unmetered.raw, `"choices":[]`) {
		t.Fatalf("unmetered: %d\n%s", unmetered.status, unmetered.raw)
	}
	if spent, _ := u.budget.state(); spent != 2*chatReserve {
		t.Fatalf("unmetered: spent %d", spent)
	}
	if records := u.recorder.all(); len(records) != 1 || records[0].Reason != "stream_unmetered" || records[0].CostMicros != 2*chatReserve {
		t.Fatalf("unmetered: records %+v", records)
	}
}

// TestChatStreamInterrupted: a stream that fails after its first chunk ends with one event holding the
// OpenAI error object and no data: [DONE], keeps its reservation (no usage was reported) and is audited
// stream_upstream_failed; a stream refused or failed before its first chunk is an ordinary error answer with
// nothing spent.
func TestChatStreamInterrupted(t *testing.T) {
	fixture, err := os.ReadFile("testdata/upstream-chat-stream.txt")
	if err != nil {
		t.Fatal(err)
	}
	truncated := fixture[:bytes.Index(fixture, []byte("data: {\"id\":\"chatcmpl-upstream-fixture\",\"object\":\"chat.completion.chunk\",\"created\":1764633000,\"model\":\"upstream-model-0\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{"))]
	s := streamingSurface(t, surfaceOptions{}, truncated)
	got := s.stream(t, streamBody(`{"include_usage":true}`), s.withToken(t))
	if got.status != http.StatusOK || len(got.events) != 4 || strings.Contains(got.raw, "[DONE]") ||
		got.events[3] != `{"error":{"message":"unavailable","type":"server_error","param":null,"code":null}}` {
		t.Fatalf("%d\n%s", got.status, got.raw)
	}
	if spent, reserves := s.budget.state(); spent != 2*chatReserve || reserves != 2 {
		t.Fatalf("spent %d in %d reservations", spent, reserves)
	}
	if records := s.recorder.all(); len(records) != 1 || records[0].Reason != "stream_upstream_failed" || records[0].CostMicros != 2*chatReserve {
		t.Fatalf("records %+v", records)
	}
	if s.chatRequests(t, resultInterrupted) != 1 {
		t.Fatal("the interrupted stream is not counted")
	}
	for name, set := range map[string]func(p *recordedProvider){
		"failed":   func(p *recordedProvider) { p.fail = true },
		"rejected": func(p *recordedProvider) { p.reject = true },
	} {
		f := streamingSurface(t, surfaceOptions{}, nil)
		set(f.provider)
		got := f.stream(t, streamBody(""), f.withToken(t))
		var body ErrorBody
		if err := json.Unmarshal([]byte(got.raw), &body); err != nil || got.header.Get("Content-Type") != "application/json" || len(got.events) != 0 {
			t.Fatalf("%s: %d %s", name, got.status, got.raw)
		}
		if spent, _ := f.budget.state(); spent != 0 {
			t.Fatalf("%s: spent %d", name, spent)
		}
		want, code := http.StatusServiceUnavailable, ""
		if name == "rejected" {
			want, code = http.StatusBadRequest, "upstream_rejected"
		}
		if got.status != want || (code != "" && (body.Error.Code == nil || *body.Error.Code != code)) {
			t.Fatalf("%s: %d %s", name, got.status, got.raw)
		}
	}
}

// TestChatStreamReplay: with an Idempotency-Key a completed stream is replayed as the same events,
// byte for byte, without a provider call or a reservation; the key used for the request without stream is a
// mismatch (400 idempotency_key_reused); a pii run's stream is not kept (409 idempotency_not_replayable).
func TestChatStreamReplay(t *testing.T) {
	s := streamingSurface(t, surfaceOptions{}, nil)
	first := s.stream(t, streamBody(`{"include_usage":true}`), s.withKey(t, "stream-retry-1"))
	second := s.stream(t, streamBody(`{"include_usage":true}`), s.withKey(t, "stream-retry-1"))
	if first.status != http.StatusOK || first.raw != second.raw || len(first.events) != 8 {
		t.Fatalf("replay:\n%s\n%s", first.raw, second.raw)
	}
	if spent, reserves := s.budget.state(); len(s.provider.calls()) != 1 || reserves != 2 || spent != 57*10+21*30 {
		t.Fatalf("%d provider calls, spent %d in %d reservations", len(s.provider.calls()), spent, reserves)
	}
	if records := s.recorder.all(); len(records) != 2 || records[1].Reason != "replayed" {
		t.Fatalf("records %+v", records)
	}
	if entry := s.replay.only(t); !entry.Stream || len(entry.Chunks) != len(streamedDeltas) || entry.Message != nil {
		t.Fatalf("entry %+v", entry)
	}
	got := s.post(t, chatAgent, chatBody, s.withKey(t, "stream-retry-1"))
	if _, code := errorOf(t, got); got.status != http.StatusBadRequest || code != "idempotency_key_reused" {
		t.Fatalf("the key without stream: %d %s", got.status, got.raw)
	}
	pii := streamingSurface(t, surfaceOptions{taint: taint.Taint{Classes: []taint.Classification{taint.Internal}, Labels: []taint.Label{taint.PII}}}, nil)
	if got := pii.stream(t, streamBody(""), pii.withKey(t, "pii-stream")); got.status != http.StatusOK {
		t.Fatalf("pii stream: %d %s", got.status, got.raw)
	}
	retry := pii.stream(t, streamBody(""), pii.withKey(t, "pii-stream"))
	var body ErrorBody
	if err := json.Unmarshal([]byte(retry.raw), &body); err != nil || retry.status != http.StatusConflict || body.Error.Code == nil ||
		*body.Error.Code != "idempotency_not_replayable" {
		t.Fatalf("pii retry: %d %s", retry.status, retry.raw)
	}
	if entry := pii.replay.only(t); !entry.Withheld || entry.Chunks != nil {
		t.Fatalf("pii entry %+v", entry)
	}
}

// noUnwrap is a middleware whose writer hides the connection (no Unwrap): it cannot flush or move deadlines.
type noUnwrap struct{ http.ResponseWriter }

// TestChatStreamRequestShape: stream_options only with stream true and only include_usage; a stream
// for a model whose provider does not stream is 400 naming stream; a writer that cannot flush is 503. Nothing is
// spent or claimed by any of them.
func TestChatStreamRequestShape(t *testing.T) {
	s := streamingSurface(t, surfaceOptions{}, nil)
	for name, c := range map[string]struct{ body, param string }{
		"options without stream": {strings.Replace(chatBody, `"temperature":0}`, `"temperature":0,"stream_options":{"include_usage":true}}`, 1), "stream_options"},
		"options with false":     {strings.Replace(chatBody, `"temperature":0}`, `"temperature":0,"stream":false,"stream_options":{"include_usage":true}}`, 1), "stream_options"},
		"unknown option":         {streamBody(`{"include_usage":true,"chunk_size":5}`), ""},
	} {
		got := s.post(t, chatAgent, c.body, s.withKey(t, "shape-key"))
		e, _ := got.body["error"].(map[string]any)
		param, _ := e["param"].(string)
		if got.status != http.StatusBadRequest || e["code"] != "invalid_value" || param != c.param {
			t.Fatalf("%s: %d %s", name, got.status, got.raw)
		}
	}
	s.nothingSpent(t, "refused stream options")
	// A null stream_options is absent; include_usage false streams without usage.
	if got := s.stream(t, streamBody(`{"include_usage":false}`), s.withToken(t)); got.status != http.StatusOK || strings.Contains(got.raw, `"usage"`) {
		t.Fatalf("include_usage false: %d %s", got.status, got.raw)
	}
	if got := s.stream(t, strings.Replace(chatBody, `"temperature":0}`, `"temperature":0,"stream_options":null}`, 1), s.withToken(t)); got.status != http.StatusOK || len(got.events) != 0 {
		t.Fatalf("null stream_options: %d %s", got.status, got.raw)
	}
	// The recorded provider does not stream.
	plain := newSurface(t, surfaceOptions{})
	got := plain.post(t, chatAgent, streamBody(""), plain.withKey(t, "plain-key"))
	if e, _ := got.body["error"].(map[string]any); got.status != http.StatusBadRequest || e["code"] != "unsupported_parameter" || e["param"] != "stream" {
		t.Fatalf("provider without streaming: %d %s", got.status, got.raw)
	}
	plain.nothingSpent(t, "provider without streaming")
	if plain.replay.size() != 0 {
		t.Fatal("a refused stream left a claim")
	}
	// A chain whose writer cannot flush.
	hidden := streamingSurface(t, surfaceOptions{}, nil)
	mux := http.NewServeMux()
	mux.Handle(RoutePattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hidden.handler.ServeHTTP(noUnwrap{w}, r) }))
	server := httptest.NewServer(withTestIdentity(mux))
	t.Cleanup(server.Close)
	hidden.server = server
	if got := hidden.stream(t, streamBody(""), hidden.withToken(t)); got.status != http.StatusServiceUnavailable || len(got.events) != 0 {
		t.Fatalf("a writer that cannot flush: %d %s", got.status, got.raw)
	}
	hidden.nothingSpent(t, "a writer that cannot flush")
}

// deadlineWriter is a ResponseRecorder that keeps the deadlines a handler sets through http.ResponseController
// and counts its flushes.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	read, write []time.Time
	flushes     int
}

func (d *deadlineWriter) SetReadDeadline(t time.Time) error {
	d.read = append(d.read, t)
	return nil
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.write = append(d.write, t)
	return nil
}

func (d *deadlineWriter) Flush() {
	d.flushes++
	d.ResponseRecorder.Flush()
}

// TestChatStreamMovesDeadlines: a streamed request moves the request's read deadline past
// MaxStreamDuration before the gateway is called, and writes every event under its own write deadline of
// StreamWriteTimeout, flushing each one.
func TestChatStreamMovesDeadlines(t *testing.T) {
	s := streamingSurface(t, surfaceOptions{}, nil)
	mux := http.NewServeMux()
	mux.Handle(RoutePattern, s.handler)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(streamBody(`{"include_usage":true}`)))
	req.Header.Set("X-Test-Tenant", chatTenant)
	req.Header.Set("X-Test-Agent", chatAgent)
	req.Header.Set(runtoken.Header, s.tokens.token(t, chatAgent, chatVersion))
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	withTestIdentity(mux).ServeHTTP(w, req)
	end := time.Now()
	if w.Code != http.StatusOK || len(w.read) != 1 || w.read[0].Before(start.Add(modelgw.MaxStreamDuration)) {
		t.Fatalf("%d, read deadlines %v", w.Code, w.read)
	}
	if w.flushes != 8 || len(w.write) != 8 {
		t.Fatalf("%d flushes, %d write deadlines for 8 events", w.flushes, len(w.write))
	}
	for _, d := range w.write {
		if d.Before(start.Add(StreamWriteTimeout)) || d.After(end.Add(StreamWriteTimeout)) {
			t.Fatalf("write deadline %s outside [%s, %s] + %s", d, start, end, StreamWriteTimeout)
		}
	}
	if StreamWriteTimeout != 30*time.Second {
		t.Fatalf("StreamWriteTimeout %s", StreamWriteTimeout)
	}
}

// TestStreamErrorEvents: a stream the gateway ends after its first chunk ends with one event holding
// the OpenAI error object of its cause, the status's type and the code clients act on, and no data: [DONE];
// nothing is written for a caller that is gone; a refusal before the first chunk is an ordinary answer.
func TestStreamErrorEvents(t *testing.T) {
	h := &handler{now: time.Now, logger: slog.Default()}
	for name, c := range map[string]struct {
		cause error
		want  string
	}{
		"too long": {modelgw.ErrStreamTooLong, `{"error":{"message":"unavailable","type":"server_error","param":null,"code":"stream_too_long"}}`},
		"budget": {modelgw.ErrBudgetExceeded,
			`{"error":{"message":"model budget exceeded","type":"insufficient_quota","param":null,"code":"insufficient_quota"}}`},
		"killed":   {modelgw.ErrDenied, `{"error":{"message":"permission denied","type":"permission_error","param":null,"code":null}}`},
		"upstream": {modelgw.ErrProviderFailed, `{"error":{"message":"unavailable","type":"server_error","param":null,"code":null}}`},
		"gone":     {modelgw.ErrStreamClientGone, ""},
	} {
		w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		sink := &sseSink{w: w, rc: http.NewResponseController(w), id: "chatcmpl-x", model: "gpt-test", created: 1}
		if err := sink.Chunk(modelgw.StreamChunk{Delta: json.RawMessage(`{"content":"a"}`)}); err != nil {
			t.Fatal(err)
		}
		h.endStream(w, sink, modelgw.ModelResponse{}, &modelgw.StreamError{Reason: "stream_test", Cause: c.cause})
		events := strings.Split(strings.TrimSuffix(w.Body.String(), "\n\n"), "\n\n")
		last := strings.TrimPrefix(events[len(events)-1], "data: ")
		if c.want == "" {
			c.want = `{"id":"chatcmpl-x","object":"chat.completion.chunk","created":1,"model":"gpt-test","choices":[{"index":0,"delta":{"content":"a"},"finish_reason":null,"logprobs":null}]}`
		}
		if w.Code != http.StatusOK || last != c.want || strings.Contains(w.Body.String(), "[DONE]") {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	h.endStream(w, &sseSink{w: w, rc: http.NewResponseController(w)}, modelgw.ModelResponse{}, modelgw.ErrBudgetExceeded)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Content-Type") != "application/json" || strings.Contains(w.Body.String(), "data:") {
		t.Fatalf("a refusal before the first chunk: %d %s", w.Code, w.Body.String())
	}
}

// blockingProvider streams one chunk, then waits for its context's end (or ten seconds, then completes), and
// reports the error its call ended with.
type blockingProvider struct {
	*recordedProvider
	ended chan error
}

func (p *blockingProvider) Stream(ctx context.Context, _ modelgw.ProviderRequest, emit func(modelgw.StreamEvent) error) error {
	err := emit(modelgw.StreamEvent{StreamChunk: modelgw.StreamChunk{Delta: json.RawMessage(`{"content":"a"}`)}, OutputBytes: 1})
	if err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
	p.ended <- err
	return err
}

// TestChatStreamCallerDisconnects: a caller that closes its connection after the first event cancels
// the provider call at once (nothing more is bought); the attempt keeps what it reserved on a stream_client_gone
// row and is counted interrupted.
func TestChatStreamCallerDisconnects(t *testing.T) {
	ended := make(chan error, 1)
	s := newSurface(t, surfaceOptions{provider: func(r *recordedProvider) modelgw.Provider {
		return &blockingProvider{recordedProvider: r, ended: ended}
	}})
	req, err := http.NewRequest(http.MethodPost, s.server.URL+"/v1/chat/completions", strings.NewReader(streamBody("")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Tenant", chatTenant)
	req.Header.Set("X-Test-Agent", chatAgent)
	for name, values := range s.withToken(t) {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	resp, err := s.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first event: %q %v", line, err)
	}
	_ = resp.Body.Close()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the provider call ended with %v, want it cancelled", err)
	}
	for deadline := time.Now().Add(5 * time.Second); s.chatRequests(t, resultInterrupted) == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	records := s.recorder.all()
	if len(records) != 1 || records[0].Reason != "stream_client_gone" || records[0].CostMicros != 2*chatReserve || s.chatRequests(t, resultInterrupted) != 1 {
		t.Fatalf("records %+v, interrupted %v", records, s.chatRequests(t, resultInterrupted))
	}
	if spent, _ := s.budget.state(); spent != 2*chatReserve {
		t.Fatalf("spent %d", spent)
	}
}
