package openai

import (
	"encoding/json"
	"errors"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// The OpenAI-compatible provider adapter's encoding of a chat request (modelgw.ChatFormat): the canonical
// request with the gateway's model name replaced by the upstream's, and the upstream's answer reduced to
// one assistant message this package re-encodes, so nothing the upstream adds beyond it reaches a caller.

// ErrUpstream is every refusal of an upstream body; it carries no upstream text.
var ErrUpstream = errors.New("openai: unusable upstream answer")

// finishReasons are the finish reasons passed through.
var finishReasons = map[string]bool{"stop": true, "length": true, "tool_calls": true, "content_filter": true}

// UpstreamBody is the body posted upstream for a canonical chat request: model set to upstreamModel,
// encoded like the canonical form (compact, without HTML escaping).
func UpstreamBody(canonical []byte, upstreamModel string) ([]byte, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &members); err != nil || members == nil {
		return nil, ErrUpstream
	}
	model, err := encodeJSON(upstreamModel)
	if err != nil {
		return nil, ErrUpstream
	}
	members["model"] = model
	body, err := encodeJSON(members)
	if err != nil {
		return nil, ErrUpstream
	}
	return body, nil
}

// assistantMessage is the only message shape answered to a caller.
type assistantMessage struct {
	Role      string     `json:"role"`
	Content   *string    `json:"content"`
	Refusal   *string    `json:"refusal,omitempty"`
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
}

// ParseUpstream reads an OpenAI-compatible chat.completion answer: its first choice's assistant message
// (re-encoded without HTML escaping, tool calls validated), its finish reason and its usage. Anything else
// is ErrUpstream; an answer refused for its message or finish reason still returns the usage it reports,
// because the provider was paid for it (the adapter answers modelgw.ErrProviderUnusable with it).
func ParseUpstream(raw []byte) (modelgw.ProviderResponse, error) {
	var metered struct {
		Usage *struct {
			PromptTokens     *int64 `json:"prompt_tokens"`
			CompletionTokens *int64 `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &metered); err != nil || metered.Usage == nil || metered.Usage.PromptTokens == nil ||
		metered.Usage.CompletionTokens == nil || *metered.Usage.PromptTokens < 0 || *metered.Usage.CompletionTokens < 0 {
		return modelgw.ProviderResponse{}, ErrUpstream
	}
	usage := modelgw.Usage{InputTokens: *metered.Usage.PromptTokens, OutputTokens: *metered.Usage.CompletionTokens}
	refused := modelgw.ProviderResponse{Usage: usage}
	var answer struct {
		Choices []struct {
			Message      assistantMessage `json:"message"`
			FinishReason string           `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || len(answer.Choices) == 0 {
		return refused, ErrUpstream
	}
	choice := answer.Choices[0]
	msg := choice.Message
	if msg.Role != "assistant" || (msg.Content == nil && len(msg.ToolCalls) == 0 && msg.Refusal == nil) || !finishReasons[choice.FinishReason] {
		return refused, ErrUpstream
	}
	for _, c := range msg.ToolCalls {
		if !toolCallID.MatchString(c.ID) || c.Type != "function" || !functionName.MatchString(c.Function.Name) {
			return refused, ErrUpstream
		}
	}
	encoded, err := encodeJSON(msg)
	if err != nil {
		return refused, ErrUpstream
	}
	text := ""
	if msg.Content != nil {
		text = *msg.Content
	}
	return modelgw.ProviderResponse{Output: text, Message: encoded, FinishReason: choice.FinishReason, Usage: usage}, nil
}
