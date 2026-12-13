package openai

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// the OpenAI-compatible provider adapter's streamed chat request and the reading of its answer, an
// event stream of chat.completion.chunk objects ended by data: [DONE]. Each chunk's delta is re-encoded from the
// members below only, so nothing the upstream adds beyond them reaches a caller.

// Upstream stream bounds: one line, and the whole stream.
const (
	MaxStreamLineBytes = 1 << 20
	MaxStreamBytes     = 16 << 20
)

// UpstreamStreamBody is UpstreamBody for a streamed request: stream true, and stream_options asking for the
// usage chunk whatever the caller asked, because the budget settles on it.
func UpstreamStreamBody(canonical []byte, upstreamModel string) ([]byte, error) {
	body, err := UpstreamBody(canonical, upstreamModel)
	if err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return nil, ErrUpstream
	}
	members["stream"] = json.RawMessage(`true`)
	members["stream_options"] = json.RawMessage(`{"include_usage":true}`)
	out, err := encodeJSON(members)
	if err != nil {
		return nil, ErrUpstream
	}
	return out, nil
}

// deltaMessage is the only delta shape relayed to a caller.
type deltaMessage struct {
	Role      string      `json:"role,omitempty"`
	Content   *string     `json:"content,omitempty"`
	Refusal   *string     `json:"refusal,omitempty"`
	ToolCalls []deltaCall `json:"tool_calls,omitempty"`
}

// deltaCall is a fragment of a tool call; the id, type and name come on its first fragment.
type deltaCall struct {
	Index    int            `json:"index"`
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type,omitempty"`
	Function *deltaFunction `json:"function,omitempty"`
}

type deltaFunction struct {
	Name      *string `json:"name,omitempty"`
	Arguments *string `json:"arguments,omitempty"`
}

// upstreamChunk is the part of a chat.completion.chunk that is read.
type upstreamChunk struct {
	Choices []struct {
		Index        int             `json:"index"`
		Delta        json.RawMessage `json:"delta"`
		FinishReason *string         `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     *int64 `json:"prompt_tokens"`
		CompletionTokens *int64 `json:"completion_tokens"`
	} `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// ReadUpstreamStream reads an OpenAI-compatible event stream of chat.completion.chunk objects and emits each as
// a modelgw.StreamEvent: its one choice's delta re-encoded from the accepted members (with the output bytes it
// carries), its finish reason, and the usage the stream reports. It returns nil at data: [DONE], emit's error
// unchanged as soon as emit returns one, and ErrUpstream for anything else: a line or a stream over its bound,
// a chunk of another shape, an error object, or an end before data: [DONE]. It never returns upstream text.
func ReadUpstreamStream(body io.Reader, emit func(modelgw.StreamEvent) error) error {
	scanner := bufio.NewScanner(io.LimitReader(body, MaxStreamBytes))
	scanner.Buffer(make([]byte, 0, 64<<10), MaxStreamLineBytes)
	var data []byte
	pending := false
	for scanner.Scan() {
		line := scanner.Bytes()
		switch {
		case len(line) == 0 && pending:
			ev, ok, err := parseChunk(data)
			if err != nil {
				return ErrUpstream
			}
			if ok {
				if err := emit(ev); err != nil {
					return err
				}
			}
			data, pending = data[:0], false
		case bytes.HasPrefix(line, []byte("data:")):
			value := bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" "))
			if !pending && string(value) == "[DONE]" {
				return nil
			}
			if pending {
				data = append(data, '\n')
			}
			data, pending = append(data, value...), true
			if len(data) > MaxStreamLineBytes {
				return ErrUpstream // one event over its bound, however many data: lines carry it
			}
		}
		// Comments, event, id and retry fields carry nothing the gateway uses.
	}
	return ErrUpstream // ended, failed or passed its bound before data: [DONE]
}

// parseChunk reads one chunk; ok is false for a chunk that carries neither a choice nor usage.
func parseChunk(raw []byte) (modelgw.StreamEvent, bool, error) {
	var chunk upstreamChunk
	if err := json.Unmarshal(raw, &chunk); err != nil || len(chunk.Choices) > 1 ||
		(len(chunk.Error) > 0 && !bytes.Equal(bytes.TrimSpace(chunk.Error), []byte("null"))) {
		return modelgw.StreamEvent{}, false, ErrUpstream
	}
	var ev modelgw.StreamEvent
	if u := chunk.Usage; u != nil {
		if u.PromptTokens == nil || u.CompletionTokens == nil || *u.PromptTokens < 0 || *u.CompletionTokens < 0 {
			return modelgw.StreamEvent{}, false, ErrUpstream
		}
		ev.Usage = &modelgw.Usage{InputTokens: *u.PromptTokens, OutputTokens: *u.CompletionTokens}
	}
	if len(chunk.Choices) == 0 {
		return ev, ev.Usage != nil, nil
	}
	choice := chunk.Choices[0]
	if choice.Index != 0 || (choice.FinishReason != nil && !finishReasons[*choice.FinishReason]) {
		return modelgw.StreamEvent{}, false, ErrUpstream
	}
	var delta deltaMessage
	if len(choice.Delta) > 0 && !bytes.Equal(bytes.TrimSpace(choice.Delta), []byte("null")) {
		var object map[string]json.RawMessage
		if json.Unmarshal(choice.Delta, &object) != nil || object == nil || json.Unmarshal(choice.Delta, &delta) != nil {
			return modelgw.StreamEvent{}, false, ErrUpstream
		}
	}
	size, ok := delta.validate()
	if !ok {
		return modelgw.StreamEvent{}, false, ErrUpstream
	}
	encoded, err := encodeJSON(delta)
	if err != nil {
		return modelgw.StreamEvent{}, false, ErrUpstream
	}
	ev.Delta, ev.OutputBytes = encoded, size
	if choice.FinishReason != nil {
		ev.FinishReason = *choice.FinishReason
	}
	return ev, true, nil
}

// validate checks a delta and returns the bytes of output text it carries.
func (d deltaMessage) validate() (int64, bool) {
	if d.Role != "" && d.Role != "assistant" {
		return 0, false
	}
	var size int64
	if d.Content != nil {
		size += int64(len(*d.Content))
	}
	if d.Refusal != nil {
		size += int64(len(*d.Refusal))
	}
	for _, c := range d.ToolCalls {
		if c.Index < 0 || c.Index >= MaxTools || (c.ID != "" && !toolCallID.MatchString(c.ID)) || (c.Type != "" && c.Type != "function") {
			return 0, false
		}
		if f := c.Function; f != nil {
			if f.Name != nil {
				if !functionName.MatchString(*f.Name) {
					return 0, false
				}
				size += int64(len(*f.Name))
			}
			if f.Arguments != nil {
				size += int64(len(*f.Arguments))
			}
		}
	}
	return size, true
}
