package openai

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// readAll reads stream with ReadUpstreamStream and keeps every event.
func readAll(stream string) ([]modelgw.StreamEvent, error) {
	var events []modelgw.StreamEvent
	err := ReadUpstreamStream(strings.NewReader(stream), func(ev modelgw.StreamEvent) error {
		events = append(events, ev)
		return nil
	})
	return events, err
}

// chunkLine is one upstream event with the given choice (a JSON object, or "" for none) and usage ("" for none).
func chunkLine(choice, usage string) string {
	line := `data: {"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[` + choice + `]`
	if usage != "" {
		line += `,"usage":` + usage
	}
	return line + "}\n\n"
}

// TestUpstreamStreamParsing: the recorded upstream stream is read as its chunks, each delta re-encoded
// from the accepted members only (an upstream member dropped, < and & kept as sent), with the output bytes it
// carries, the finish reason on the last, and the usage chunk; comments are skipped, a chunk split over data
// lines is joined, data: without a space is read, and reading stops at data: [DONE] even with bytes after it.
// emit's error ends the read at once and is returned unchanged.
func TestUpstreamStreamParsing(t *testing.T) {
	fixture, err := os.ReadFile("testdata/upstream-chat-stream.txt")
	if err != nil {
		t.Fatal(err)
	}
	events, err := readAll(string(fixture) + "data: {not read}\n\n")
	if err != nil || len(events) != 7 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	var output int64
	for i, want := range streamedDeltas {
		if string(events[i].Delta) != want || events[i].Usage != nil {
			t.Fatalf("event %d: %s %+v", i, events[i].Delta, events[i].Usage)
		}
		output += events[i].OutputBytes
	}
	if events[5].FinishReason != "tool_calls" || events[4].FinishReason != "" || output != 47 {
		t.Fatalf("finish %q, output bytes %d", events[5].FinishReason, output)
	}
	if last := events[6]; last.Delta != nil || last.Usage == nil || *last.Usage != (modelgw.Usage{InputTokens: 57, OutputTokens: 21}) {
		t.Fatalf("usage event %+v", last)
	}
	split := "data: {\"choices\":[{\"index\":0,\n" + "data:\"delta\":{\"content\":\"x\"}}]}\n\n" + "data: [DONE]\n\n"
	if events, err := readAll(split); err != nil || len(events) != 1 || string(events[0].Delta) != `{"content":"x"}` || events[0].OutputBytes != 1 {
		t.Fatalf("split chunk: %+v %v", events, err)
	}
	stop := errors.New("caller gone")
	calls := 0
	err = ReadUpstreamStream(bytes.NewReader(fixture), func(modelgw.StreamEvent) error {
		calls++
		if calls == 2 {
			return stop
		}
		return nil
	})
	if err != stop || calls != 2 {
		t.Fatalf("emit's error: %v after %d events", err, calls)
	}
}

// TestUpstreamStreamRefusals: every stream the gateway cannot relay as it is read is ErrUpstream and
// carries no upstream text: an end before data: [DONE], an error object, two choices or another index, an
// unknown finish reason, a delta of another role or not an object, a tool call with a bad id, type or name, a
// usage that is negative or incomplete, malformed JSON, a line over MaxStreamLineBytes and a stream over
// MaxStreamBytes.
func TestUpstreamStreamRefusals(t *testing.T) {
	ok := `{"index":0,"delta":{"content":"fine"},"finish_reason":null}`
	done := "data: [DONE]\n\n"
	for name, stream := range map[string]string{
		"no done":         chunkLine(ok, ""),
		"error object":    `data: {"error":{"message":"upstream-text-4b2d"}}` + "\n\n" + done,
		"two choices":     chunkLine(ok+","+ok, "") + done,
		"other index":     chunkLine(`{"index":1,"delta":{"content":"x"}}`, "") + done,
		"finish reason":   chunkLine(`{"index":0,"delta":{},"finish_reason":"upstream-text-4b2d"}`, "") + done,
		"role":            chunkLine(`{"index":0,"delta":{"role":"user","content":"x"}}`, "") + done,
		"delta string":    chunkLine(`{"index":0,"delta":"upstream-text-4b2d"}`, "") + done,
		"tool call id":    chunkLine(`{"index":0,"delta":{"tool_calls":[{"index":0,"id":"bad id!","type":"function"}]}}`, "") + done,
		"tool call type":  chunkLine(`{"index":0,"delta":{"tool_calls":[{"index":0,"type":"code"}]}}`, "") + done,
		"tool call name":  chunkLine(`{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"bad name"}}]}}`, "") + done,
		"tool call index": chunkLine(`{"index":0,"delta":{"tool_calls":[{"index":128}]}}`, "") + done,
		"usage negative":  chunkLine("", `{"prompt_tokens":-1,"completion_tokens":2}`) + done,
		"usage partial":   chunkLine("", `{"prompt_tokens":1}`) + done,
		"malformed":       "data: {\"choices\":[\n\n" + done,
		"long line":       "data: " + strings.Repeat("a", MaxStreamLineBytes) + "\n\n" + done,
	} {
		if _, err := readAll(stream); err != ErrUpstream {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A valid event over MaxStreamLineBytes split into short data: lines (an ignored member padded with numbers).
	padded := `data: {"choices":[{"index":0,"delta":{"content":"x"}}],"pad":[0` + "\n" +
		strings.Repeat("data: "+strings.Repeat(",0", 512)+"\n", MaxStreamLineBytes/1024+1) + "data: ]}\n\n" + done
	if _, err := readAll(padded); err != ErrUpstream {
		t.Fatalf("an event over its bound in many lines: %v", err)
	}
	chunk := chunkLine(`{"index":0,"delta":{"content":"`+strings.Repeat("z", 64<<10)+`"}}`, "")
	if _, err := readAll(strings.Repeat(chunk, MaxStreamBytes/len(chunk)+1) + done); err != ErrUpstream {
		t.Fatalf("a stream over its bound: %v", err)
	}
}

// TestUpstreamStreamBody: the streamed upstream body is the canonical request with the upstream's
// model, stream true and stream_options asking for usage whatever the caller asked.
func TestUpstreamStreamBody(t *testing.T) {
	canonical := canonicalOf(t, streamBody(`{"include_usage":false}`))
	body, err := UpstreamStreamBody(canonical, "upstream-model-0")
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil || string(members["model"]) != `"upstream-model-0"` || string(members["stream"]) != "true" ||
		string(members["stream_options"]) != `{"include_usage":true}` || !bytes.Contains(body, []byte(`"content":"Refund order 42."`)) {
		t.Fatalf("upstream body %s", body)
	}
	if _, err := UpstreamStreamBody([]byte(`[]`), "m"); err != ErrUpstream {
		t.Fatalf("not an object: %v", err)
	}
}
