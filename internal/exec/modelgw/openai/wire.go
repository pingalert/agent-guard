// Package openai is the model gateway's OpenAI-compatible surface (in): POST
// /v1/chat/completions in front of modelgw's Complete, answered in one piece or, with stream true, as
// server-sent chat.completion.chunk events. It owns the wire (a strict subset
// of the OpenAI Chat Completions request, the chat.completion answer and the OpenAI error shape), the
// caller's identity (an agent SVID principal and its holder-bound run token) and the upstream encoding the
// OpenAI-compatible provider adapter uses. Every decision about the completion (tenant, attribution, kill,
// run taint, visibility, key, budget, replay, audit) is modelgw's: this package adds no door of its own.
// No provider SDK is used.
package openai

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
)

// Wire limits.
const (
	// MaxBodyBytes bounds a request body and its canonical encoding (the gateway's prompt bound).
	MaxBodyBytes = 1 << 20
	// MaxMessages bounds messages (long agent loops; MaxBodyBytes already bounds their size); MaxTools
	// bounds tools (OpenAI's own limit); MaxStop bounds stop.
	MaxMessages = 2048
	MaxTools    = 128
	MaxStop     = 4
)

var (
	modelName    = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	functionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	toolCallID   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

// ChatRequest is the accepted subset of an OpenAI Chat Completions request. Any other member is refused
// (400 unsupported_parameter): a member this surface does not know is never forwarded to a provider.
type ChatRequest struct {
	Model               string          `json:"model"`
	Messages            []Message       `json:"messages"`
	Tools               []Tool          `json:"tools,omitempty"`
	ToolChoice          json.RawMessage `json:"tool_choice,omitempty"`
	ParallelToolCalls   *bool           `json:"parallel_tool_calls,omitempty"`
	Temperature         *float64        `json:"temperature,omitempty"`
	TopP                *float64        `json:"top_p,omitempty"`
	MaxTokens           *int64          `json:"max_tokens,omitempty"`
	MaxCompletionTokens *int64          `json:"max_completion_tokens,omitempty"`
	Stop                json.RawMessage `json:"stop,omitempty"`
	Seed                *int64          `json:"seed,omitempty"`
	PresencePenalty     *float64        `json:"presence_penalty,omitempty"`
	FrequencyPenalty    *float64        `json:"frequency_penalty,omitempty"`
	ResponseFormat      json.RawMessage `json:"response_format,omitempty"`
	// Stream true streams the answer; StreamOptions is accepted with it only. N may only be 1.
	Stream        *bool          `json:"stream,omitempty"`
	StreamOptions *StreamOptions `json:"stream_options,omitempty"`
	N             *int           `json:"n,omitempty"`
}

// StreamOptions is stream_options: include_usage asks for the usage chunk before data: [DONE].
type StreamOptions struct {
	IncludeUsage *bool `json:"include_usage,omitempty"`
}

// Streamed reports whether the answer is streamed.
func (r ChatRequest) Streamed() bool { return r.Stream != nil && *r.Stream }

// IncludeUsage reports whether a streamed answer ends with its usage chunk.
func (r ChatRequest) IncludeUsage() bool {
	return r.Streamed() && r.StreamOptions != nil && r.StreamOptions.IncludeUsage != nil && *r.StreamOptions.IncludeUsage
}

// Message is one conversation turn: system, developer, user, assistant or tool. Refusal is an assistant
// turn's own (an answer of this surface sent back in the conversation); null is absent.
type Message struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content,omitempty"`
	Refusal    *string         `json:"refusal,omitempty"`
	Name       string          `json:"name,omitempty"`
	ToolCalls  []ToolCall      `json:"tool_calls,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
}

// Tool is a function the model may call.
type Tool struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// FunctionDef is a tool's function.
type FunctionDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Strict      *bool           `json:"strict,omitempty"`
}

// ToolCall is an assistant's call of a function.
type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function FunctionCall `json:"function"`
}

// FunctionCall is a called function and its JSON-encoded arguments.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// textPart is the only accepted content part.
type textPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// namedTool is the object form of tool_choice.
type namedTool struct {
	Type     string `json:"type"`
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
}

// responseFormat is response_format.
type responseFormat struct {
	Type       string          `json:"type"`
	JSONSchema json.RawMessage `json:"json_schema,omitempty"`
}

// RequestError is a refused request: its param (a JSON path, or "") and its code, both fixed strings that
// never quote the request.
type RequestError struct {
	Param string
	Code  string
}

func (e *RequestError) Error() string { return "openai: invalid request: " + e.Param }

func invalid(param string) error { return &RequestError{Param: param, Code: "invalid_value"} }

func unsupported(param string) error {
	return &RequestError{Param: param, Code: "unsupported_parameter"}
}

var errCanonical = errors.New("openai: canonical encoding failed")

// requestMembers are the accepted top-level members, in the order DecodeRequest names a refused one.
var requestMembers = map[string]bool{"model": true, "messages": true, "tools": true, "tool_choice": true,
	"parallel_tool_calls": true, "temperature": true, "top_p": true, "max_tokens": true, "max_completion_tokens": true,
	"stop": true, "seed": true, "presence_penalty": true, "frequency_penalty": true, "response_format": true,
	"stream": true, "stream_options": true, "n": true}

var memberName = regexp.MustCompile(`^[a-z_]{1,64}$`)

// DecodeRequest reads one strict request from body: one JSON object of the accepted members only (an
// unknown top-level member is unsupported_parameter, named when it is a plain identifier), nothing after
// it, at most MaxBodyBytes; nested objects admit their own members only. An explicit null for stop,
// tool_choice or response_format is an absent member.
func DecodeRequest(body io.Reader) (ChatRequest, error) {
	raw, err := io.ReadAll(io.LimitReader(body, MaxBodyBytes+1))
	if err != nil || len(raw) > MaxBodyBytes {
		return ChatRequest{}, invalid("")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return ChatRequest{}, invalid("")
	}
	names := make([]string, 0, len(top))
	for name := range top {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !requestMembers[name] {
			if !memberName.MatchString(name) {
				name = ""
			}
			return ChatRequest{}, unsupported(name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var req ChatRequest
	if err := decoder.Decode(&req); err != nil {
		return ChatRequest{}, invalid("")
	}
	req.ToolChoice, req.Stop, req.ResponseFormat = absentIfNull(req.ToolChoice), absentIfNull(req.Stop), absentIfNull(req.ResponseFormat)
	return req, req.validate()
}

// absentIfNull is nil for an explicit null, which some clients send for a member they do not set.
func absentIfNull(raw json.RawMessage) json.RawMessage {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return raw
}

// validate checks every member's value; the first refusal names its param.
func (r ChatRequest) validate() error {
	if !modelName.MatchString(r.Model) {
		return invalid("model")
	}
	if r.StreamOptions != nil && !r.Streamed() {
		return invalid("stream_options")
	}
	if r.N != nil && *r.N != 1 {
		return unsupported("n")
	}
	if len(r.Messages) == 0 || len(r.Messages) > MaxMessages {
		return invalid("messages")
	}
	for i, m := range r.Messages {
		if err := m.validate("messages[" + strconv.Itoa(i) + "]"); err != nil {
			return err
		}
	}
	if len(r.Tools) > MaxTools {
		return invalid("tools")
	}
	for i, t := range r.Tools {
		at := "tools[" + strconv.Itoa(i) + "]"
		if t.Type != "function" || !functionName.MatchString(t.Function.Name) {
			return invalid(at)
		}
		if len(t.Function.Parameters) > 0 && !isObject(t.Function.Parameters) {
			return invalid(at + ".function.parameters")
		}
	}
	if len(r.ToolChoice) > 0 && !validToolChoice(r.ToolChoice) {
		return invalid("tool_choice")
	}
	if len(r.Stop) > 0 && !validStop(r.Stop) {
		return invalid("stop")
	}
	if len(r.ResponseFormat) > 0 && !validResponseFormat(r.ResponseFormat) {
		return invalid("response_format")
	}
	if r.MaxTokens != nil && *r.MaxTokens < 1 {
		return invalid("max_tokens")
	}
	if r.MaxCompletionTokens != nil && *r.MaxCompletionTokens < 1 {
		return invalid("max_completion_tokens")
	}
	return nil
}

func (m Message) validate(at string) error {
	switch m.Role {
	case "system", "developer", "user":
		if len(m.ToolCalls) > 0 || m.ToolCallID != "" || !validContent(m.Content, false) {
			return invalid(at)
		}
	case "assistant":
		if m.ToolCallID != "" || !validContent(m.Content, len(m.ToolCalls) > 0 || m.Refusal != nil) {
			return invalid(at)
		}
		for _, c := range m.ToolCalls {
			if !toolCallID.MatchString(c.ID) || c.Type != "function" || !functionName.MatchString(c.Function.Name) {
				return invalid(at + ".tool_calls")
			}
		}
	case "tool":
		if len(m.ToolCalls) > 0 || !toolCallID.MatchString(m.ToolCallID) || !validContent(m.Content, false) {
			return invalid(at)
		}
	default:
		return invalid(at + ".role")
	}
	if m.Refusal != nil && m.Role != "assistant" {
		return invalid(at)
	}
	if m.Name != "" && !functionName.MatchString(m.Name) {
		return invalid(at + ".name")
	}
	return nil
}

// contentValue is a content member's decoded value: nil for null or absent, a string, or a non-empty array
// of text parts; ok is false for anything else (images, audio and files are refused).
func contentValue(raw json.RawMessage) (any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	var text string
	if json.Unmarshal(trimmed, &text) == nil {
		return text, true
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var parts []textPart
	if decoder.Decode(&parts) != nil || len(parts) == 0 {
		return nil, false
	}
	for _, p := range parts {
		if p.Type != "text" {
			return nil, false
		}
	}
	return parts, true
}

// validContent: a string, or an array of text parts; null or absent only where nullable (an assistant
// turn with tool calls or a refusal).
func validContent(raw json.RawMessage, nullable bool) bool {
	value, ok := contentValue(raw)
	return ok && (value != nil || nullable)
}

func isObject(raw json.RawMessage) bool {
	var object map[string]json.RawMessage
	return json.Unmarshal(raw, &object) == nil && object != nil
}

// toolChoiceValue: "none", "auto", "required" or {"type":"function","function":{"name":...}}.
func toolChoiceValue(raw json.RawMessage) (any, bool) {
	var word string
	if json.Unmarshal(raw, &word) == nil {
		return word, word == "none" || word == "auto" || word == "required"
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var named namedTool
	if decoder.Decode(&named) != nil || named.Type != "function" || !functionName.MatchString(named.Function.Name) {
		return nil, false
	}
	return named, true
}

func validToolChoice(raw json.RawMessage) bool {
	_, ok := toolChoiceValue(raw)
	return ok
}

// stopValue: a non-empty string, or 1..MaxStop strings.
func stopValue(raw json.RawMessage) (any, bool) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one, one != ""
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || len(many) < 1 || len(many) > MaxStop {
		return nil, false
	}
	return many, true
}

func validStop(raw json.RawMessage) bool {
	_, ok := stopValue(raw)
	return ok
}

// responseFormatValue: {"type":"text"}, {"type":"json_object"} or {"type":"json_schema","json_schema":{...}}.
func responseFormatValue(raw json.RawMessage) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var format responseFormat
	if decoder.Decode(&format) != nil {
		return nil, false
	}
	switch format.Type {
	case "text", "json_object":
		return format, len(format.JSONSchema) == 0
	case "json_schema":
		return format, isObject(format.JSONSchema)
	}
	return nil, false
}

func validResponseFormat(raw json.RawMessage) bool {
	_, ok := responseFormatValue(raw)
	return ok
}

// Canonical is the request's canonical encoding: the members in this package's order, compact, without
// an absent member and without HTML escaping (<, > and & stay one byte each), with every nested value
// that is kept as raw JSON (content, tool_choice, response_format, stop) re-encoded from its decoded
// value, so a case-variant or duplicate nested member never reaches a provider as sent. It is what the
// provider receives and what the replay digest covers; the handler bounds it by MaxBodyBytes.
func (r ChatRequest) Canonical() ([]byte, error) {
	out := r
	out.Messages = append([]Message(nil), r.Messages...)
	var err error
	for i := range out.Messages {
		if out.Messages[i].Content, err = reencode(out.Messages[i].Content, contentValue); err != nil {
			return nil, err
		}
	}
	if out.ToolChoice, err = reencode(out.ToolChoice, toolChoiceValue); err != nil {
		return nil, err
	}
	if out.ResponseFormat, err = reencode(out.ResponseFormat, responseFormatValue); err != nil {
		return nil, err
	}
	if out.Stop, err = reencode(out.Stop, stopValue); err != nil {
		return nil, err
	}
	return encodeJSON(out)
}

// reencode is raw encoded again from the value decode reads; an absent member stays absent.
func reencode(raw json.RawMessage, decode func(json.RawMessage) (any, bool)) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	value, ok := decode(raw)
	if !ok {
		return nil, errCanonical
	}
	return encodeJSON(value)
}

// encodeJSON is v's compact JSON without HTML escaping. U+2028 and U+2029 are still escaped (six bytes
// each), which is why the canonical form is bounded again after encoding.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, errCanonical
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
