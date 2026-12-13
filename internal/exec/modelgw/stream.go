package modelgw

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// a streamed chat answer. A chat request whose ChatInput carries a StreamSink is decided by Complete
// exactly as any chat request (tenant, attribution, kill, run taint, visibility, replay claim, key, reservation)
// and then, instead of one provider answer, its provider's StreamProvider relays the answer chunk by chunk:
//
//   - before the provider call the reservation is topped up to the prompt's cost bound (one token per byte of
//     the canonical body), which the provider bills once it reads it; a limit that refuses it refuses the request
//     with nothing paid;
//   - each chunk is checked (checkpoint) before the sink receives it: the kill switch is asked again every
//     streamKillRecheck, and the running cost bound of the prompt and the delivered output (one token per byte
//     of output text) must stay covered by what is reserved, topping the reservation up against the tenant's
//     limit when it is not; a refusal ends the stream before that chunk is delivered;
//   - the kill switch is also asked on a streamKillRecheck timer beside the provider call (watchKill), so an
//     upstream that sends no chunk cannot keep a killed stream open;
//   - the stream is bounded by MaxStreamDuration (Complete's context deadline) and ends when the caller is gone;
//   - the reservation and its top-ups are settled exactly once, when the stream ends (streamChat's one settle
//     call): to the usage the provider reports after its last delta, or, without one, to everything reserved,
//     which covers the prompt's and the delivered output's bound and never passes the tenant's limit; a provider
//     that refused or failed before answering gets the reservation back, as a non-streamed one does.
//
// The audit row (one per request) carries the settled usage and cost; a stream the gateway or the caller ended
// is a failed row with a stream_* reason that keeps its cost and appends its ledger entry (ledgered). The
// chunks are the canonical (OpenAI chat.completion.chunk) deltas of the chat surface; a surface of another wire
// format writes them its own way through its StreamSink, and a provider adapter of another format
// translates into them. A provider that fails before its first event is where a fallback adapter may be tried.

// MaxStreamDuration bounds one streamed answer, from the provider call to its last event.
const MaxStreamDuration = 10 * time.Minute

// streamKillRecheck is how often a running stream asks the kill switch again: on a timer beside the provider
// call, and when an event arrives that long after the last answer.
const streamKillRecheck = 5 * time.Second

// maxUsageTokens bounds a reported usage count: a larger one is not usage (its cost would overflow int64 and
// the settlement would credit the ledger), so the stream settles as if none was reported.
const maxUsageTokens = 1 << 32

var (
	// ErrStreamUnsupported: the model's provider does not stream: 400, refused before anything is spent.
	ErrStreamUnsupported = errors.New("modelgw: the model's provider does not stream")
	// ErrStreamTooLong: the stream passed MaxStreamDuration and was ended.
	ErrStreamTooLong = errors.New("modelgw: stream past its maximum duration")
	// ErrStreamClientGone: the caller could not be written to any more, or went away.
	ErrStreamClientGone = errors.New("modelgw: stream caller gone")
)

// Result labels and audit reasons of a streamed attempt the provider answered but that did not complete with
// usage. resultStreamUnmetered is a completed stream without reported usage (a success row); the others are
// failed rows. Each keeps its cost.
const (
	resultStreamUnmetered         = "stream_unmetered"
	resultStreamClientGone        = "stream_client_gone"
	resultStreamUpstream          = "stream_upstream_failed"
	resultStreamBudget            = "stream_budget_exceeded"
	resultStreamBudgetUnavailable = "stream_budget_unavailable"
	resultStreamTooLong           = "stream_too_long"
	resultStreamKilled            = "stream_killed"
	resultStreamKillUnavailable   = "stream_kill_unavailable"
)

// streamPaidResults are the failed stream results whose row carries the cost and appends a ledger entry.
var streamPaidResults = map[string]bool{resultStreamClientGone: true, resultStreamUpstream: true, resultStreamBudget: true,
	resultStreamBudgetUnavailable: true, resultStreamTooLong: true, resultStreamKilled: true, resultStreamKillUnavailable: true}

// StreamChunk is one delivered chunk of a streamed chat answer in the canonical form: its choice's delta (a JSON
// object) and, on the last one, its finish reason.
type StreamChunk struct {
	Delta        json.RawMessage `json:"delta"`
	FinishReason string          `json:"finish_reason,omitempty"`
}

// StreamEvent is one event a StreamProvider emits: a chunk (Delta nil for a usage-only event), the usage the
// provider reports (on its last event), and the bytes of output text the delta carries (content, refusal,
// tool-call names and arguments), the measure of the running cost bound.
type StreamEvent struct {
	StreamChunk
	Usage       *Usage
	OutputBytes int64
}

// StreamProvider is a Provider that streams a chat answer (ProviderRequest.Format ChatFormat). Stream calls emit
// once per event, in order, on its own goroutine, and returns nil after the provider's end-of-stream marker;
// emit's error, unchanged, as soon as emit returns one (and stops reading the provider); ErrProviderRejected or
// another error, with no event emitted, when the provider refused or failed before answering; and
// ErrProviderUnusable once the provider has answered (and is paid for) but the stream cannot be used.
type StreamProvider interface {
	Stream(ctx context.Context, req ProviderRequest, emit func(StreamEvent) error) error
}

// StreamSink receives a streamed chat answer's chunks for the caller (the chat surface's event-stream writer),
// on the goroutine that called Complete. An error means the caller cannot be written to any more.
type StreamSink interface {
	Chunk(c StreamChunk) error
}

// StreamError is a streamed attempt the gateway ended after the provider answered: Reason is its result label
// and audit reason, Cause the refusal it is answered as (StatusFor).
type StreamError struct {
	Reason string
	Cause  error
}

func (e *StreamError) Error() string { return "modelgw: stream ended: " + e.Reason }

func (e *StreamError) Unwrap() error { return e.Cause }

// streamAttempt is one streamed chat attempt once its reservation is made.
type streamAttempt struct {
	tenantID string
	req      ModelRequest
	model    ModelConfig
	preq     ProviderRequest
	sink     StreamSink
	link     Link
	limit    int64
	// keep collects the delivered chunks for the replay entry (a keyed request).
	keep bool
}

// streamRelay carries one streamed answer from the provider to the sink.
type streamRelay struct {
	g        *Gateway
	ctx      context.Context
	a        streamAttempt
	reserved int64 // the reservation and every top-up
	input    int64 // the prompt's cost bound (one token per byte), covered before the provider call
	output   int64 // bytes of delivered output text
	events   int   // chunks delivered
	usage    *Usage
	finish   string
	chunks   []StreamChunk
	kept     int
	dropped  bool
	checked  time.Time
	cut      *StreamError
}

// streamChat relays the streamed answer and settles it once. It returns the response to audit (its usage and
// cost) and nil for a completed stream; ErrProviderRejected or ErrProviderFailed when the provider refused or
// failed before answering (nothing paid: the reservation is returned); ErrProviderUnusable when it answered but
// delivered nothing usable; or a *StreamError for a stream that ended early.
func (g *Gateway) streamChat(ctx context.Context, a streamAttempt) (ModelResponse, error) {
	r := &streamRelay{g: g, ctx: ctx, a: a, reserved: a.model.ReserveMicros, checked: g.now()}
	provider, ok := g.providers[a.model.Provider].(StreamProvider)
	if !ok {
		// Complete refuses such a request before its reservation; were one to get here, it is returned.
		r.settle(-r.reserved)
		return ModelResponse{}, ErrStreamUnsupported
	}
	// The provider bills the prompt once it reads it, whether or not the stream reports usage: the prompt's cost
	// bound (one token per byte, as the output's) is reserved before the call; a limit that refuses it refuses
	// the request with the reservation returned and nothing paid.
	r.input = int64(len(a.preq.Prompt)) * a.model.InputMicrosPerToken
	if cut := r.cover(); cut != nil {
		r.settle(-r.reserved)
		return ModelResponse{}, cut.Cause
	}
	sctx, cancel := context.WithTimeout(ctx, g.maxStream)
	// The kill switch is also asked on a timer, so an upstream that sends no chunk (keep-alives, a reasoning
	// phase) cannot keep a killed stream open: a denial, or a guard that cannot decide, cancels the call.
	watch, unwatch := context.WithCancel(sctx)
	watched := make(chan *StreamError, 1)
	go func() { watched <- r.watchKill(watch, cancel) }()
	perr := provider.Stream(sctx, a.preq, r.emit)
	tooLong := errors.Is(sctx.Err(), context.DeadlineExceeded)
	unwatch()
	killed := <-watched
	cancel()

	paid, cost := true, r.reserved // a paid stream without reported usage keeps everything reserved
	var outcome error
	switch {
	case r.cut != nil:
		outcome = r.cut
	case perr == nil && r.events > 0:
		// completed
	case ctx.Err() != nil:
		outcome = &StreamError{Reason: resultStreamClientGone, Cause: ErrStreamClientGone}
	case killed != nil:
		outcome = killed
	case tooLong:
		outcome = &StreamError{Reason: resultStreamTooLong, Cause: ErrStreamTooLong}
	case perr == nil || (errors.Is(perr, ErrProviderUnusable) && r.events == 0):
		outcome = ErrProviderUnusable // answered (and paid) with nothing delivered
	case r.events == 0:
		// The provider refused or failed before answering: nothing was paid or delivered.
		paid, cost, outcome = false, 0, ErrProviderFailed
		if errors.Is(perr, ErrProviderRejected) {
			outcome = ErrProviderRejected
		}
	default:
		outcome = &StreamError{Reason: resultStreamUpstream, Cause: ErrProviderFailed}
	}
	usage := Usage{}
	if paid && r.usage != nil {
		usage = *r.usage
		cost = usage.InputTokens*a.model.InputMicrosPerToken + usage.OutputTokens*a.model.OutputMicrosPerToken
	}
	r.settle(cost - r.reserved)
	result := resultLabel(outcome)
	switch {
	case outcome == nil && r.usage == nil:
		result = resultStreamUnmetered
	case errors.Is(outcome, ErrProviderUnusable):
		result = resultUnusable
	}
	g.logger.InfoContext(ctx, "modelgw.stream_ended", "model", a.req.Model, "result", result, "events", r.events, "cost_micros", cost)
	if !paid {
		return ModelResponse{}, outcome
	}
	chunks := r.chunks
	if r.dropped {
		chunks = nil
	}
	return ModelResponse{Model: a.req.Model, Usage: usage, CostMicros: cost, IdempotencyKey: a.req.IdempotencyKey,
		FinishReason: r.finish, Chunks: chunks, Unmetered: r.usage == nil}, outcome
}

// settle is the stream's one settlement: the difference between what it cost and what it reserved. The caller
// may be gone, so it is written without the request's cancellation.
func (r *streamRelay) settle(delta int64) {
	if delta == 0 {
		return
	}
	if err := r.g.budget.Adjust(context.WithoutCancel(r.ctx), r.a.tenantID, delta); err != nil {
		r.g.logger.ErrorContext(r.ctx, "modelgw.budget_settle_failed", "model", r.a.req.Model, "delta_micros", delta)
	}
}

// emit receives one provider event: the usage is noted, and a chunk passes the checkpoint before the sink
// receives it. Once the stream is cut every later event is refused with the same error.
func (r *streamRelay) emit(ev StreamEvent) error {
	if r.cut != nil {
		return r.cut
	}
	if ev.Delta != nil {
		r.usage = nil // usage counts only when no output follows it: the provider's last word
	}
	if u := ev.Usage; u != nil && u.InputTokens >= 0 && u.OutputTokens >= 0 && u.InputTokens <= maxUsageTokens && u.OutputTokens <= maxUsageTokens {
		usage := *ev.Usage
		r.usage = &usage
	}
	if ev.Delta == nil {
		return nil // a usage-only event delivers nothing
	}
	r.output += ev.OutputBytes
	if cut := r.checkpoint(); cut != nil {
		r.cut = cut
		return cut
	}
	if err := r.a.sink.Chunk(ev.StreamChunk); err != nil {
		r.cut = &StreamError{Reason: resultStreamClientGone, Cause: ErrStreamClientGone}
		return r.cut
	}
	r.events++
	if ev.FinishReason != "" {
		r.finish = ev.FinishReason
	}
	r.keep(ev.StreamChunk)
	return nil
}

// checkpoint runs before a chunk is delivered: the caller must still be there, the kill switch is asked again
// every streamKillRecheck, and the cost bound must stay covered by what is reserved (cover).
func (r *streamRelay) checkpoint() *StreamError {
	if r.ctx.Err() != nil {
		return &StreamError{Reason: resultStreamClientGone, Cause: ErrStreamClientGone}
	}
	if now := r.g.now(); now.Sub(r.checked) >= streamKillRecheck {
		r.checked = now
		if cut := r.askKill(); cut != nil {
			return cut
		}
	}
	return r.cover()
}

// askKill asks the kill switch again: a denial is stream_killed, a guard that cannot decide
// stream_kill_unavailable.
func (r *streamRelay) askKill() *StreamError {
	if err := r.g.killStage(r.ctx, r.a.tenantID, r.a.link, r.a.req.Purpose); err != nil {
		if errors.Is(err, ErrKillUnavailable) {
			return &StreamError{Reason: resultStreamKillUnavailable, Cause: ErrKillUnavailable}
		}
		return &StreamError{Reason: resultStreamKilled, Cause: err}
	}
	return nil
}

// watchKill asks the kill switch every killRecheck until watch ends; a refusal cancels the provider call (stop)
// and is returned. It runs beside the provider call and touches only the relay's fixed fields.
func (r *streamRelay) watchKill(watch context.Context, stop context.CancelFunc) *StreamError {
	ticker := time.NewTicker(r.g.killRecheck)
	defer ticker.Stop()
	for {
		select {
		case <-watch.Done():
			return nil
		case <-ticker.C:
		}
		if cut := r.askKill(); cut != nil && watch.Err() == nil {
			stop() // cancels the provider call
			return cut
		}
	}
}

// cover tops the reservation up against the tenant's limit when the cost bound (the prompt's and the delivered
// output's, one token per byte) passes what is reserved.
func (r *streamRelay) cover() *StreamError {
	if bound := r.input + r.output*r.a.model.OutputMicrosPerToken; bound > r.reserved {
		step := r.a.model.ReserveMicros * ((bound-r.reserved)/r.a.model.ReserveMicros + 1)
		if _, err := r.g.budget.Reserve(r.ctx, r.a.tenantID, step, r.a.limit); err != nil {
			if errors.Is(err, ErrBudgetExceeded) {
				return &StreamError{Reason: resultStreamBudget, Cause: ErrBudgetExceeded}
			}
			return &StreamError{Reason: resultStreamBudgetUnavailable, Cause: ErrBudgetUnavailable}
		}
		r.reserved += step
	}
	return nil
}

// keep collects a delivered chunk for the replay entry while the chunks fit its bound; past it none is kept,
// and the answer is not replayable (completeReplay releases the claim).
func (r *streamRelay) keep(c StreamChunk) {
	if !r.a.keep || r.dropped {
		return
	}
	r.kept += len(c.Delta) + len(c.FinishReason) + 32
	if r.kept > replayMaxEntryBytes {
		r.chunks, r.dropped = nil, true
		return
	}
	r.chunks = append(r.chunks, c)
}

// replayStream sends a replayed stream's chunks to the sink; nothing is spent, so a caller gone meanwhile only
// stops the replay.
func replayStream(sink StreamSink, chunks []StreamChunk) {
	for _, c := range chunks {
		if sink.Chunk(c) != nil {
			return
		}
	}
}
