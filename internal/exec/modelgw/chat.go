package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// the chat surface's seam into Complete. The OpenAI-compatible route
// (internal/exec/modelgw/openai) hands Complete a canonical chat request in process, bound to ctx with
// WithChat, under the ModelRequest every completion has (ModelRequest stays the internal contract).
// Complete then decides it exactly as any other completion (tenant, attribution, kill, run taint,
// visibility, key, budget, audit) and, for a chat request only:
//
//   - refuses it unless every stage the surface relies on is installed (the recorder, the kill switch,
//     the run taint) and it is attributed to an agent and a run: a chat completion is never decided with
//     a stage missing (a gateway without a replay store refuses a replay key, replay.go);
//   - hands the provider the canonical body with Format ChatFormat, and answers with the provider's
//     assistant message;
//   - passes a provider's rejection of the request through (ErrProviderRejected, not retryable), and keeps
//     the cost of an answer the provider was paid for but the gateway cannot use (ErrProviderUnusable);
//   - with a replay key (the caller's Idempotency-Key), replays a completed answer instead of spending
//     again (replay.go), once every refusal above has been decided.

// ChatFormat is ProviderRequest.Format for a chat request: Prompt is then the canonical OpenAI Chat
// Completions request body of the openai package, and the provider answers with Message.
const ChatFormat = "openai.chat_completions.v1"

// chatPromptPrefix names a chat request's PromptRef; the body is passed in process and never stored.
const chatPromptPrefix = "modelgw/chat/inline/"

var (
	// ErrProviderRejected: the provider refused a chat request itself as invalid (an OpenAI-compatible
	// upstream's 400, 404, 413 or 422), so a retry cannot succeed. A provider returns it for a chat request
	// only; Complete returns the reservation and passes it through (400, not retryable).
	ErrProviderRejected = errors.New("modelgw: provider rejected the request")
	// ErrProviderUnusable: the provider answered a chat request, and was paid, with an answer the gateway
	// cannot use. The provider returns the usage the answer reports with it (none when it reports none);
	// Complete keeps that cost (settleUnusable) and answers ErrProviderFailed.
	ErrProviderUnusable = errors.New("modelgw: provider answer unusable")
)

// resultUnusable is the result label and the audit reason of an unusable answer the provider was paid for.
const resultUnusable = "provider_unusable"

// ChatInput is a chat request handed to Complete in process.
type ChatInput struct {
	// Body is the canonical chat request: the bytes the provider receives and the replay digest covers.
	Body []byte
	// ReplayKey is the caller's Idempotency-Key; "" means no replay.
	ReplayKey string
	// Stream, when set, streams the answer to the caller (stream.go); nil answers it in one piece.
	Stream StreamSink
}

type chatKey struct{}

type chatBinding struct {
	ref   string
	input ChatInput
}

// WithChat binds in to ctx and returns the PromptRef that names it: Complete reads the chat request only
// for a ModelRequest whose PromptRef is that ref.
func WithChat(ctx context.Context, in ChatInput) (context.Context, string) {
	sum := sha256.Sum256(in.Body)
	ref := chatPromptPrefix + hex.EncodeToString(sum[:])
	return context.WithValue(ctx, chatKey{}, chatBinding{ref: ref, input: in}), ref
}

// chatFor returns the chat request bound to ctx for ref.
func chatFor(ctx context.Context, ref string) (ChatInput, bool) {
	b, ok := ctx.Value(chatKey{}).(chatBinding)
	if !ok || b.ref != ref {
		return ChatInput{}, false
	}
	return b.input, true
}

// chatReady refuses a chat completion that a missing stage or a missing attribution would let through.
func (g *Gateway) chatReady(attribution Attribution) error {
	switch {
	case g.recorder == nil:
		return ErrRecordUnavailable
	case g.kill == nil:
		return ErrKillUnavailable
	case g.runTaint == nil:
		return ErrRunTaintUnavailable
	case attribution.AgentID == "" || attribution.AgentRunID == "":
		return ErrUnauthenticated
	}
	return nil
}

// chatAnswer is the provider's assistant message for a chat request: a JSON object, or, from a provider
// that answers with text only (the local mock), that text as an assistant message. The finish reason
// defaults to stop.
func chatAnswer(out ProviderResponse) ([]byte, string, error) {
	finish := out.FinishReason
	if finish == "" {
		finish = "stop"
	}
	if len(out.Message) == 0 {
		msg, err := json.Marshal(struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}{Role: "assistant", Content: out.Output})
		return msg, finish, err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(out.Message, &object); err != nil || object == nil {
		return nil, "", errors.New("modelgw: chat message is not a JSON object")
	}
	return out.Message, finish, nil
}

// settleUnusable keeps what an unusable chat answer cost: the provider answered and was paid, so the
// budget settles to the usage the answer reports, or keeps the whole reservation when it reports none
// (or a negative one), and the attempt's failed audit row carries that cost (record) and appends its
// ledger entry (ledgered). A retry is a new paid attempt, like the provider's own retry would be.
func (g *Gateway) settleUnusable(ctx context.Context, tenantID string, req ModelRequest, model ModelConfig, usage Usage) ModelResponse {
	cost := model.ReserveMicros
	if usage.InputTokens < 0 || usage.OutputTokens < 0 || usage.InputTokens+usage.OutputTokens == 0 {
		usage = Usage{}
	} else {
		cost = usage.InputTokens*model.InputMicrosPerToken + usage.OutputTokens*model.OutputMicrosPerToken
	}
	if delta := cost - model.ReserveMicros; delta != 0 {
		if err := g.budget.Adjust(ctx, tenantID, delta); err != nil {
			g.logger.ErrorContext(ctx, "modelgw.budget_settle_failed", "model", req.Model, "delta_micros", delta)
		}
	}
	g.logger.WarnContext(ctx, "modelgw.provider_unusable", "model", req.Model, "cost_micros", cost)
	return ModelResponse{Model: req.Model, Usage: usage, CostMicros: cost, IdempotencyKey: req.IdempotencyKey}
}
