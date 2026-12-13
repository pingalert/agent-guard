package openai

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// a streamed answer, written as server-sent events in the OpenAI form: one chat.completion.chunk per
// delivered chunk (the same id, created and model on each; finish_reason null until the last), with
// stream_options.include_usage a last chunk with no choices and the usage the budget settled on, then
// data: [DONE]. A stream the gateway ends after its first chunk ends with one event holding the OpenAI error
// object and no data: [DONE]; a refusal before the first chunk is an ordinary answer with its status.

// StreamWriteTimeout bounds one write of a stream to the caller: a caller that does not read for that long is
// gone, and the stream ends.
const StreamWriteTimeout = 30 * time.Second

// streamReadSlack is how far past MaxStreamDuration the request's read deadline is moved: the stages before the
// provider call and the end of the stream.
const streamReadSlack = 2 * time.Minute

// ChatCompletionChunk is one chat.completion.chunk event.
type ChatCompletionChunk struct {
	ID      string          `json:"id"`
	Object  string          `json:"object"`
	Created int64           `json:"created"`
	Model   string          `json:"model"`
	Choices []ChunkChoice   `json:"choices"`
	Usage   json.RawMessage `json:"usage,omitempty"`
}

// ChunkChoice is a chunk's one choice: its delta, its finish reason (null until the last) and logprobs (null).
type ChunkChoice struct {
	Index        int             `json:"index"`
	Delta        json.RawMessage `json:"delta"`
	FinishReason *string         `json:"finish_reason"`
	Logprobs     *struct{}       `json:"logprobs"`
}

// sseSink writes one streamed answer to its caller (modelgw.StreamSink). The response starts with the first
// event; every event is flushed under StreamWriteTimeout.
type sseSink struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	id      string
	model   string
	created int64
	usage   bool
	started bool
}

var _ modelgw.StreamSink = (*sseSink)(nil)

// Chunk writes one delivered chunk.
func (s *sseSink) Chunk(c modelgw.StreamChunk) error {
	chunk := ChatCompletionChunk{ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []ChunkChoice{{Delta: c.Delta, FinishReason: optional(c.FinishReason)}}}
	if s.usage {
		chunk.Usage = json.RawMessage("null")
	}
	return s.event(chunk)
}

// event writes v as one data: event.
func (s *sseSink) event(v any) error {
	payload, err := encodeJSON(v)
	if err != nil {
		return err
	}
	return s.write(payload)
}

// write starts the response if needed, writes one event and flushes it.
func (s *sseSink) write(payload []byte) error {
	if !s.started {
		s.started = true
		h := s.w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Accel-Buffering", "no")
		s.w.WriteHeader(http.StatusOK)
	}
	if err := s.rc.SetWriteDeadline(time.Now().Add(StreamWriteTimeout)); err != nil {
		return err
	}
	event := make([]byte, 0, len(payload)+8)
	event = append(append(append(event, "data: "...), payload...), "\n\n"...)
	if _, err := s.w.Write(event); err != nil {
		return err
	}
	return s.rc.Flush()
}

// done ends a completed answer: the usage chunk when the caller asked for it and the provider reported usage,
// then data: [DONE].
func (s *sseSink) done(resp modelgw.ModelResponse) {
	if s.usage && !resp.Unmetered {
		usage, err := encodeJSON(CompletionUsage{PromptTokens: resp.Usage.InputTokens, CompletionTokens: resp.Usage.OutputTokens,
			TotalTokens: resp.Usage.InputTokens + resp.Usage.OutputTokens})
		if err != nil || s.event(ChatCompletionChunk{ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
			Choices: []ChunkChoice{}, Usage: usage}) != nil {
			return
		}
	}
	_ = s.write([]byte("[DONE]"))
}

// endStream answers a streamed request once Complete returns: a refusal before the first chunk as an ordinary
// error answer; a stream ended after it with the OpenAI error object as its last event (nothing when the caller
// is gone); a completed one with its usage chunk and data: [DONE].
func (h *handler) endStream(w http.ResponseWriter, s *sseSink, resp modelgw.ModelResponse, err error) {
	switch {
	case err != nil && !s.started:
		_ = s.rc.SetWriteDeadline(time.Now().Add(StreamWriteTimeout))
		h.refuse(w, err)
	case err != nil:
		h.count(resultInterrupted)
		if errors.Is(err, modelgw.ErrStreamClientGone) {
			return
		}
		status, _, message := modelgw.StatusFor(err)
		_ = s.event(ErrorBody{Error: ErrorDetail{Message: message, Type: errorType(status), Code: optional(gatewayCode(err))}})
	default:
		result := resultOK
		if resp.Replayed {
			result = resultReplayed
		}
		h.count(result)
		s.done(resp)
	}
}
