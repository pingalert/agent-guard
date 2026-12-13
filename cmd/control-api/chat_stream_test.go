package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// streamUpstreamFor is the upstream adapter for srv's path, its streaming client trusting srv's certificate, with
// the idle bound idle.
func streamUpstreamFor(srv *httptest.Server, path string, idle time.Duration) *upstreamProvider {
	p := newUpstreamProvider(srv.URL+path, "demo-chat-model")
	p.stream.Transport, p.idle = srv.Client().Transport, idle
	return p
}

// upstreamEvents is a short upstream stream: a role delta, a content delta, the finish chunk and the usage chunk.
var upstreamEvents = []string{
	`{"choices":[{"index":0,"delta":{"role":"assistant","content":"","extra":"dropped"},"finish_reason":null}]}`,
	`{"choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}`,
	`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
	`{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}`,
}

// TestUpstreamProviderStreams: a streamed chat request reaches the OpenAI-compatible upstream as its
// canonical body with the upstream model, stream true and stream_options asking for usage, the key in the
// Authorization header only, uncompressed; its events are emitted as they arrive. Before a 200 the upstream's
// refusal of the request is ErrProviderRejected and any other failure ErrProviderFailed; after it, emit's error
// is returned unchanged, and a truncated stream or one silent past the idle bound is ErrProviderUnusable, with
// no upstream text. A plain prompt is never streamed.
func TestUpstreamProviderStreams(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	var headers []http.Header
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies, headers = append(bodies, string(raw)), append(headers, r.Header.Clone())
		mu.Unlock()
		switch r.URL.Path {
		case "/reject":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"upstream-text-4b2d"}}`)
			return
		case "/down":
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		events := upstreamEvents
		if r.URL.Path != "/ok" {
			events = events[:1]
		}
		for _, e := range events {
			_, _ = io.WriteString(w, "data: "+e+"\n\n")
			w.(http.Flusher).Flush()
		}
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case "/keepalive":
			// Comments every 40 ms for 600 ms (three times the 200 ms idle bound in all), then the rest: bytes that
			// carry no event still show the upstream is alive.
			for i := 0; i < 15; i++ {
				time.Sleep(40 * time.Millisecond)
				_, _ = io.WriteString(w, ": keep-alive\n\n")
				w.(http.Flusher).Flush()
			}
			for _, e := range upstreamEvents[1:] {
				_, _ = io.WriteString(w, "data: "+e+"\n\n")
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case "/silent":
			// One keep-alive, then silent until the adapter gives up (it closes the connection), or ten seconds:
			// then the stream completes, and a test whose adapter never gave up fails on its result.
			_, _ = io.WriteString(w, ": keep-alive\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			case <-time.After(10 * time.Second):
				for _, e := range upstreamEvents[1:] {
					_, _ = io.WriteString(w, "data: "+e+"\n\n")
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}
		}
	}))
	t.Cleanup(srv.Close)
	canonical := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`
	stream := func(path string, emit func(modelgw.StreamEvent) error) ([]modelgw.StreamEvent, error) {
		var events []modelgw.StreamEvent
		err := streamUpstreamFor(srv, path, 200*time.Millisecond).Stream(context.Background(), modelgw.ProviderRequest{Model: "gpt-test",
			Prompt: []byte(canonical), APIKey: []byte(upstreamKey), IdempotencyKey: "k-1", Format: modelgw.ChatFormat},
			func(ev modelgw.StreamEvent) error {
				events = append(events, ev)
				if emit != nil {
					return emit(ev)
				}
				return nil
			})
		return events, err
	}
	events, err := stream("/ok", nil)
	if err != nil || len(events) != 4 || string(events[0].Delta) != `{"role":"assistant","content":""}` || string(events[1].Delta) != `{"content":"hello"}` ||
		events[2].FinishReason != "stop" || events[3].Usage == nil || *events[3].Usage != (modelgw.Usage{InputTokens: 7, OutputTokens: 3}) {
		t.Fatalf("stream: %+v %v", events, err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal([]byte(bodies[0]), &sent); err != nil || string(sent["model"]) != `"demo-chat-model"` || string(sent["stream"]) != "true" ||
		string(sent["stream_options"]) != `{"include_usage":true}` || strings.Contains(bodies[0], upstreamKey) {
		t.Fatalf("upstream body %s", bodies[0])
	}
	if h := headers[0]; h.Get("Authorization") != "Bearer "+upstreamKey || h.Get("Accept") != "text/event-stream" ||
		h.Get("Accept-Encoding") != "identity" || h.Get("Idempotency-Key") != "k-1" {
		t.Fatalf("upstream headers %v", h)
	}
	for path, want := range map[string]error{"/reject": modelgw.ErrProviderRejected, "/down": modelgw.ErrProviderFailed,
		"/truncated": modelgw.ErrProviderUnusable, "/silent": modelgw.ErrProviderUnusable} {
		events, err := stream(path, nil)
		wantEvents := 1
		if want != modelgw.ErrProviderUnusable {
			wantEvents = 0
		}
		if err != want || len(events) != wantEvents {
			t.Fatalf("%s: %d events, %v, want %v", path, len(events), err, want)
		}
	}
	if events, err := stream("/keepalive", nil); err != nil || len(events) != 4 {
		t.Fatalf("keep-alives: %d events, %v", len(events), err)
	}
	// An emit slower than the idle bound (a slow caller) is not upstream silence.
	if events, err := stream("/keepalive", func(modelgw.StreamEvent) error { time.Sleep(400 * time.Millisecond); return nil }); err != nil || len(events) != 4 {
		t.Fatalf("a slow emit: %d events, %v", len(events), err)
	}
	stop := errors.New("caller gone")
	if events, err := stream("/ok", func(modelgw.StreamEvent) error { return stop }); err != stop || len(events) != 1 {
		t.Fatalf("emit's error: %d events, %v", len(events), err)
	}
	plain := modelgw.ProviderRequest{Model: "gpt-test", Prompt: []byte("plain prompt"), APIKey: []byte(upstreamKey)}
	calls := len(bodies)
	if err := streamUpstreamFor(srv, "/ok", time.Second).Stream(context.Background(), plain, func(modelgw.StreamEvent) error { return nil }); err != modelgw.ErrProviderFailed || len(bodies) != calls {
		t.Fatalf("plain prompt: %v", err)
	}
	if p := newUpstreamProvider(srv.URL, "m"); p.stream.Timeout != 0 || p.idle != streamIdleTimeout ||
		p.stream.Transport.(*http.Transport).ResponseHeaderTimeout != upstreamTimeout {
		t.Fatalf("streaming client: timeout %s, idle %s", p.stream.Timeout, p.idle)
	}
}

// TestMockProviderStreams: the local mock streams its answer as one assistant delta, the finish chunk
// and its usage.
func TestMockProviderStreams(t *testing.T) {
	var events []modelgw.StreamEvent
	req := modelgw.ProviderRequest{Model: mockModelName, Prompt: []byte(`{"model":"mock-echo"}`), Format: modelgw.ChatFormat}
	if err := (mockProvider{}).Stream(context.Background(), req, func(ev modelgw.StreamEvent) error {
		events = append(events, ev)
		return nil
	}); err != nil || len(events) != 3 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	answer, _ := (mockProvider{}).Complete(context.Background(), req)
	var delta struct{ Role, Content string }
	if err := json.Unmarshal(events[0].Delta, &delta); err != nil || delta.Role != "assistant" || delta.Content != answer.Output ||
		events[0].OutputBytes != int64(len(answer.Output)) || events[1].FinishReason != "stop" || events[2].Usage == nil || *events[2].Usage != answer.Usage {
		t.Fatalf("events %+v", events)
	}
}

// TestReplayClaimOutlivesTheStream: a streamed attempt's claim outlives the longest streamed attempt:
// three Valkey commands, the reservation, the prompt's and one more top-up and the settlement on the ledger (its
// 3 s bound), the upstream's response header (upstreamTimeout), the stream itself (MaxStreamDuration) and the last
// write to the caller (StreamWriteTimeout).
func TestReplayClaimOutlivesTheStream(t *testing.T) {
	const ledgerBound = 3 * time.Second
	attempt := 3*valkey.DefaultCommandTimeout + 4*ledgerBound + upstreamTimeout + modelgw.MaxStreamDuration + openai.StreamWriteTimeout
	if attempt >= modelgw.ReplayStreamPendingTTL {
		t.Fatalf("a streamed attempt may take %s, the claim lasts %s", attempt, modelgw.ReplayStreamPendingTTL)
	}
}

// TestStatusRecorderUnwraps: the request counter's writer lets the handler move the connection's
// deadlines and flush each event.
func TestStatusRecorderUnwraps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		rc := http.NewResponseController(rec)
		if rc.SetReadDeadline(time.Now().Add(time.Minute)) != nil || rc.SetWriteDeadline(time.Now().Add(time.Minute)) != nil {
			rec.WriteHeader(http.StatusTeapot)
			return
		}
		_, _ = io.WriteString(rec, "data: x\n\n")
		if rc.Flush() != nil {
			_, _ = io.WriteString(rec, "not flushed")
		}
	}))
	t.Cleanup(srv.Close)
	res, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(raw) != "data: x\n\n" {
		t.Fatalf("%d %q", res.StatusCode, raw)
	}
}
