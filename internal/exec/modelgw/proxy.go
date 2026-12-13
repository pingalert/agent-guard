// Package modelgw is the in-process model gateway v0: a
// minimal Go proxy that runs inside cmd/control-api ahead of any Envoy AI
// Gateway. It resolves provider keys only through the P0 SecretProvider,
// debits a per-tenant micro-dollar budget held in Valkey, and keeps prompts
// and provider keys out of logs and traces.
//
// ModelGateway.Complete is the stable contract the later Envoy ext_proc
// adapter (P5-M02) calls unchanged. Envoy is not implemented here, and this
// package is not an extractable process.
package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// ModelRequest is the gateway input contract:
// {tenant_id, purpose, classification[], model, prompt_ref, idempotency_key}.
// It never carries a provider credential. PromptRef is a tenant-relative
// object key resolved through the P0 ObjectStore under the caller's tenant
// prefix.
type ModelRequest struct {
	TenantID       string   `json:"tenant_id"`
	Purpose        string   `json:"purpose"`
	Classification []string `json:"classification"`
	Model          string   `json:"model"`
	PromptRef      string   `json:"prompt_ref"`
	IdempotencyKey string   `json:"idempotency_key"`
}

// Usage is the token usage reported by the provider.
type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

// ModelResponse is deterministic for a given request and provider response
// (no clocks, no random ids), so the P5 Envoy path can prove byte-identical
// parity against Complete.
type ModelResponse struct {
	Model          string `json:"model"`
	Output         string `json:"output"`
	Usage          Usage  `json:"usage"`
	CostMicros     int64  `json:"cost_micros"`
	IdempotencyKey string `json:"idempotency_key"`
	// Message and FinishReason are a chat completion's assistant message and finish reason, and Replayed
	// marks an answer from the replay cache (chat.go); never on the completions route's wire.
	Message      []byte `json:"-"`
	FinishReason string `json:"-"`
	Replayed     bool   `json:"-"`
	// Chunks are a streamed answer's delivered chunks, kept for its replay entry, and Unmetered marks a
	// streamed answer whose provider reported no usage (stream.go).
	Chunks    []StreamChunk `json:"-"`
	Unmetered bool          `json:"-"`
}

// ModelGateway is the stable in-process interface; the P5 ext_proc server
// calls Complete unchanged.
type ModelGateway interface {
	Complete(ctx context.Context, req ModelRequest) (ModelResponse, error)
}

// ProviderRequest is what the gateway hands a provider adapter. APIKey is the
// short-lived value resolved from SecretProvider for this call only.
type ProviderRequest struct {
	Model          string
	Prompt         []byte
	APIKey         []byte
	IdempotencyKey string
	// Format is ChatFormat when Prompt is a canonical chat request; "" for a plain prompt.
	Format string
}

// ProviderResponse is a provider's answer.
type ProviderResponse struct {
	Output string
	Usage  Usage
	// Message is the assistant message (a JSON object) of a ChatFormat answer, and FinishReason its finish
	// reason; a provider that sets neither answers a chat request with Output as plain text.
	Message      []byte
	FinishReason string
}

// Provider is one upstream model provider. v0 ships no network provider:
// default CI uses the recorded fake provider only.
type Provider interface {
	Complete(ctx context.Context, req ProviderRequest) (ProviderResponse, error)
}

// ModelConfig allowlists one model. SecretName is the SecretProvider name of
// the provider key. ReserveMicros is debited before the provider call (an
// upper-bound estimate) and settled to the metered cost afterwards.
type ModelConfig struct {
	Provider             string
	SecretName           string
	ReserveMicros        int64
	InputMicrosPerToken  int64
	OutputMicrosPerToken int64
	// Visibility: private is a tenant-controlled model; public, or empty, is a
	// third-party or public one, which receives nothing classified secret and nothing labelled pii.
	Visibility taint.Visibility
}

// Errors map onto the P0 ErrorV1 contract in handler.go.
var (
	ErrUnauthenticated = errors.New("modelgw: authentication required")
	ErrInvalidRequest  = errors.New("modelgw: invalid request")
	ErrNotFound        = errors.New("modelgw: not found")
	ErrBudgetExceeded  = errors.New("modelgw: tenant budget exceeded")
	// ErrBudgetUnavailable means the Valkey counter could not be read or
	// written; the gateway fails closed rather than calling the provider
	// unmeasured.
	ErrBudgetUnavailable = errors.New("modelgw: budget store unavailable")
	ErrSecretUnavailable = errors.New("modelgw: provider key unavailable")
	ErrProviderFailed    = errors.New("modelgw: provider failed")
)

var (
	token          = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

const maxPromptBytes = 1 << 20

// Options configures a Gateway. Every dependency is required; there is no
// silent default provider, budget, or key source.
type Options struct {
	Providers map[string]Provider
	Models    map[string]ModelConfig
	Secrets   secrets.SecretProvider
	Prompts   object.ObjectStore
	Budget    Budget
	// BudgetFor returns the tenant's budget limit in micros. A tenant with no
	// configured budget (<= 0) is refused with ErrBudgetExceeded.
	BudgetFor func(tenantID string) int64
	// LogHandler is wrapped in the redacting handler; it cannot be bypassed.
	// nil uses slog.Default().Handler().
	LogHandler slog.Handler
	// Tracer defaults to the global OpenTelemetry tracer.
	Tracer trace.Tracer
	// Registerer receives the gateway metrics; nil disables them.
	Registerer prometheus.Registerer
	// Recorder writes the agp.model.complete audit row of every completion attempt, its
	// agent-run link and its ledger entry (record.go). nil records nothing (and then an
	// attribution is accepted and ignored).
	Recorder Recorder
	// RunTaint installs the run-taint stage (runtaint.go). nil: not installed, and a completion
	// is decided on the request's classification alone, as before.
	RunTaint *RunTaint
	// Kill installs the kill stage (kill.go): the shared kill guard every completion passes
	// once its attribution is resolved. nil: not installed; control-api always installs it.
	Kill *kill.Guard
	// Replay is the chat surface's replay cache (replay.go). nil: a chat request with a replay
	// key is 503 (noReplay); one without is a new attempt, as every other completion is.
	Replay ReplayStore
}

// Gateway is the in-process ModelGateway implementation.
type Gateway struct {
	providers map[string]Provider
	models    map[string]ModelConfig
	secrets   secrets.SecretProvider
	prompts   object.ObjectStore
	budget    Budget
	budgetFor func(string) int64
	logger    *slog.Logger
	tracer    trace.Tracer
	metrics   *metrics
	recorder  Recorder
	runTaint  *RunTaint
	kill      *kill.Guard
	replay    ReplayStore
	// now, maxStream and killRecheck are the streamed answer's clock, bound and kill timer (stream.go).
	now         func() time.Time
	maxStream   time.Duration
	killRecheck time.Duration
}

var _ ModelGateway = (*Gateway)(nil)

// New validates options and builds a Gateway.
func New(opts Options) (*Gateway, error) {
	if opts.Secrets == nil || opts.Prompts == nil || opts.Budget == nil || opts.BudgetFor == nil {
		return nil, errors.New("modelgw: secrets, prompts, budget and budgetFor are required")
	}
	if len(opts.Models) == 0 {
		return nil, errors.New("modelgw: at least one model must be allowlisted")
	}
	for name, m := range opts.Models {
		if !token.MatchString(name) {
			return nil, fmt.Errorf("modelgw: model name %q is not a safe token", name)
		}
		if _, ok := opts.Providers[m.Provider]; !ok || opts.Providers[m.Provider] == nil {
			return nil, fmt.Errorf("modelgw: model %q names unconfigured provider %q", name, m.Provider)
		}
		if strings.TrimSpace(m.SecretName) == "" || m.ReserveMicros <= 0 || m.InputMicrosPerToken < 0 || m.OutputMicrosPerToken < 0 {
			return nil, fmt.Errorf("modelgw: model %q needs a secret name, a positive reservation and non-negative prices", name)
		}
		if m.Visibility != "" && m.Visibility != taint.VisibilityPublic && m.Visibility != taint.VisibilityPrivate {
			return nil, fmt.Errorf("modelgw: model %q visibility must be public or private", name)
		}
	}
	handler := opts.LogHandler
	if handler == nil {
		handler = slog.Default().Handler()
	}
	tracer := opts.Tracer
	if tracer == nil {
		tracer = otel.Tracer("github.com/pingalert/agent-guard/internal/exec/modelgw")
	}
	m, err := newMetrics(opts.Registerer)
	if err != nil {
		return nil, err
	}
	return &Gateway{
		providers: opts.Providers, models: opts.Models, secrets: opts.Secrets, prompts: opts.Prompts,
		budget: opts.Budget, budgetFor: opts.BudgetFor, logger: slog.New(NewRedactingHandler(handler)),
		tracer: tracer, metrics: m, recorder: opts.Recorder, runTaint: opts.RunTaint,
		kill: opts.Kill, replay: replayOrNone(opts.Replay), now: time.Now, maxStream: MaxStreamDuration,
		killRecheck: streamKillRecheck,
	}, nil
}

// Logger returns the gateway's redacting logger.
func (g *Gateway) Logger() *slog.Logger { return g.logger }

// Complete resolves the prompt and provider key, reserves budget, calls the
// provider and settles the metered cost. Order matters: nothing is debited
// until the request is valid, the key exists and the prompt resolves, and the
// provider is never called unless a reservation succeeded.
func (g *Gateway) Complete(ctx context.Context, req ModelRequest) (resp ModelResponse, err error) {
	started := time.Now()
	ctx, span := g.tracer.Start(ctx, "modelgw.complete", trace.WithSpanKind(trace.SpanKindInternal))
	attribution := attributionFrom(ctx)
	var (
		link      Link
		audited   bool
		replayed  bool
		unusable  bool
		unmetered bool
	)
	defer func() {
		result := resultLabel(err)
		switch {
		case replayed:
			result = resultReplayed
		case unusable:
			result = resultUnusable
		case unmetered:
			result = resultStreamUnmetered
		}
		span.SetAttributes(attribute.String("modelgw.result", result))
		if err != nil {
			// Only the sentinel is recorded: wrapped provider errors can echo
			// prompts or keys.
			span.SetStatus(codes.Error, result)
		}
		span.End()
		g.metrics.observe(result, resp.Model, resp.CostMicros, time.Since(started))
		if audited {
			g.record(ctx, req, attribution, link, resp, result)
		}
	}()

	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ModelResponse{}, ErrUnauthenticated
	}
	if req.TenantID != scope.TenantID {
		// A request naming another tenant is indistinguishable from a
		// missing resource.
		return ModelResponse{}, ErrNotFound
	}
	model, err := g.validate(req)
	if err != nil {
		return ModelResponse{}, err
	}
	// a chat request (chat.go) is refused unless every stage it relies on is installed and it is
	// attributed to an agent and a run.
	chat, isChat := chatFor(ctx, req.PromptRef)
	if isChat {
		if err = g.chatReady(attribution); err != nil {
			return ModelResponse{}, err
		}
		// a streamed chat request needs a provider that streams; refused before anything is read or spent.
		if _, streams := g.providers[model.Provider].(StreamProvider); chat.Stream != nil && !streams {
			return ModelResponse{}, ErrStreamUnsupported
		}
	}
	span.SetAttributes(
		attribute.String("modelgw.model", req.Model),
		attribute.String("modelgw.purpose", req.Purpose),
	)
	key, err := object.TenantKey(scope.TenantID, req.PromptRef)
	if err != nil {
		return ModelResponse{}, fmt.Errorf("%w: prompt_ref rejected", ErrInvalidRequest)
	}
	// The attribution is resolved before anything is spent: an agent or a run the tenant
	// does not have, a run that is not running and a caller that may not attribute to it are
	// refused like any other missing resource. Only a completion that names an agent or a run
	// reads the audit store here, so only that one is refused (503) when the store is down;
	// one that names neither goes ahead. From here on the attempt is audited, whatever its
	// outcome.
	if g.recorder != nil {
		if !attribution.Valid() {
			return ModelResponse{}, fmt.Errorf("%w: attribution", ErrInvalidRequest)
		}
		if link, err = g.recorder.Resolve(ctx, attribution.AgentID, attribution.AgentRunID); err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidRequest) {
				return ModelResponse{}, err
			}
			g.logger.WarnContext(ctx, "modelgw.audit_unavailable", "model", req.Model)
			return ModelResponse{}, ErrRecordUnavailable
		}
		audited = true
	}

	// the kill switch decides once the attribution is resolved (the agent, and the version of
	// the run it names) and before the run taint, the provider key, the prompt and the budget are read.
	// A refusal is audited like any other failed attempt.
	if err = g.killStage(ctx, scope.TenantID, link, req.Purpose); err != nil {
		return ModelResponse{}, err
	}

	// the classification the completion is decided and logged by is the request's
	// joined with the server-side taint of the run it names (runtaint.go), and a public model receives
	// nothing classified secret and nothing labelled pii. Both are decided before anything is spent;
	// an attributed refusal is audited like any other failed attempt.
	classification, err := g.runTaintStage(ctx, scope.TenantID, attribution.AgentRunID, req.Classification)
	if err != nil {
		return ModelResponse{}, err
	}
	pii := classifiedPII(classification)
	span.SetAttributes(attribute.Bool("modelgw.classified_pii", pii))
	if reason := flowReason(model.Visibility, classification); reason != "" {
		g.logger.InfoContext(ctx, "modelgw.flow_denied", "model", req.Model, "reason", reason)
		return ModelResponse{}, &deniedError{reason: reason}
	}

	// a chat request with a replay key is answered from the cache once every refusal
	// above is decided, and before the key, the prompt or the budget is touched; otherwise it claims the
	// key, and a failure from here on releases the claim.
	var replayKey, replayDigest string
	if isChat && chat.ReplayKey != "" {
		replayKey, replayDigest = chatReplayKey(scope.TenantID, link.AgentID, chat.ReplayKey), chatReplayDigest(link.AgentRunID, req.Model, chat.Body)
		hit, ok, rerr := g.replayStage(ctx, replayKey, replayDigest, chat.Stream != nil)
		if rerr != nil {
			return ModelResponse{}, rerr
		}
		if ok {
			replayed = true
			hit.IdempotencyKey = req.IdempotencyKey
			if chat.Stream != nil {
				replayStream(chat.Stream, hit.Chunks) // the kept chunks, nothing spent
			}
			return hit, nil
		}
		defer func() {
			if err != nil {
				g.releaseReplay(ctx, replayKey)
			}
		}()
	}

	apiKey, err := g.secrets.Get(ctx, model.SecretName)
	if err != nil || len(apiKey) == 0 {
		g.logger.WarnContext(ctx, "modelgw.secret_unavailable", "model", req.Model)
		return ModelResponse{}, ErrSecretUnavailable
	}
	ctx = WithSensitive(ctx, apiKey)

	prompt, inline := inlinePromptFor(ctx, req.PromptRef)
	if isChat {
		prompt, inline = chat.Body, true
	}
	if !inline {
		_, prompt, err = g.prompts.Get(scope.TenantID, key)
		if errors.Is(err, object.ErrNotFound) {
			return ModelResponse{}, ErrNotFound
		}
		if err != nil {
			g.logger.WarnContext(ctx, "modelgw.prompt_unavailable", "model", req.Model)
			return ModelResponse{}, ErrProviderFailed
		}
	}
	if len(prompt) == 0 || len(prompt) > maxPromptBytes {
		return ModelResponse{}, fmt.Errorf("%w: prompt size", ErrInvalidRequest)
	}
	ctx = WithSensitive(ctx, prompt)

	limit := g.budgetFor(scope.TenantID)
	if limit <= 0 {
		return ModelResponse{}, ErrBudgetExceeded
	}
	if _, err := g.budget.Reserve(ctx, scope.TenantID, model.ReserveMicros, limit); err != nil {
		if errors.Is(err, ErrBudgetExceeded) {
			g.logger.InfoContext(ctx, "modelgw.budget_exceeded", "model", req.Model, "purpose", req.Purpose)
			return ModelResponse{}, ErrBudgetExceeded
		}
		g.logger.WarnContext(ctx, "modelgw.budget_unavailable", "model", req.Model)
		return ModelResponse{}, ErrBudgetUnavailable
	}

	// The provider call is never retried: it is not idempotent with respect
	// to spend. The idempotency key is forwarded for upstream deduplication.
	preq := ProviderRequest{Model: req.Model, Prompt: prompt, APIKey: apiKey, IdempotencyKey: req.IdempotencyKey}
	if isChat {
		preq.Format = ChatFormat
	}
	if isChat && chat.Stream != nil {
		// the answer is relayed to the caller as it arrives, and the reservation and its
		// top-ups are settled exactly once when it ends.
		resp, err = g.streamChat(ctx, streamAttempt{tenantID: scope.TenantID, req: req, model: model, preq: preq, sink: chat.Stream,
			link: link, limit: limit, keep: replayKey != ""})
		if errors.Is(err, ErrProviderUnusable) {
			unusable = true
			return resp, ErrProviderFailed
		}
		if err != nil {
			return resp, err
		}
		unmetered = resp.Unmetered
		if replayKey != "" {
			g.completeReplay(ctx, replayKey, replayDigest, resp, replayWithheld(classification), true)
		}
		return resp, nil
	}
	out, perr := g.providers[model.Provider].Complete(ctx, preq)
	if isChat && errors.Is(perr, ErrProviderUnusable) {
		// the provider answered and was paid; the answer is refused and its cost kept (chat.go).
		unusable = true
		return g.settleUnusable(ctx, scope.TenantID, req, model, out.Usage), ErrProviderFailed
	}
	if perr != nil {
		if aerr := g.budget.Adjust(ctx, scope.TenantID, -model.ReserveMicros); aerr != nil {
			g.logger.ErrorContext(ctx, "modelgw.budget_release_failed", "model", req.Model, "reserved_micros", model.ReserveMicros)
		}
		g.logger.WarnContext(ctx, "modelgw.provider_error", "model", req.Model, "classified_pii", pii, "error", perr)
		if isChat && errors.Is(perr, ErrProviderRejected) {
			// a chat request the provider refuses as invalid is not retryable (400).
			return ModelResponse{}, ErrProviderRejected
		}
		return ModelResponse{}, ErrProviderFailed
	}
	if out.Usage.InputTokens < 0 || out.Usage.OutputTokens < 0 {
		_ = g.budget.Adjust(ctx, scope.TenantID, -model.ReserveMicros)
		return ModelResponse{}, ErrProviderFailed
	}
	var (
		message []byte
		finish  string
	)
	if isChat {
		if message, finish, err = chatAnswer(out); err != nil {
			unusable = true
			return g.settleUnusable(ctx, scope.TenantID, req, model, out.Usage), ErrProviderFailed
		}
	}
	// Settlement is not re-checked against the limit: ReserveMicros is the
	// configured upper bound, so a provider that exceeds it can overshoot the
	// budget by at most that difference once; the next Reserve is refused.
	cost := out.Usage.InputTokens*model.InputMicrosPerToken + out.Usage.OutputTokens*model.OutputMicrosPerToken
	if delta := cost - model.ReserveMicros; delta != 0 {
		if err := g.budget.Adjust(ctx, scope.TenantID, delta); err != nil {
			// The provider already answered (and was paid); returning the
			// result beats discarding it. The miss is logged for reconciliation.
			g.logger.ErrorContext(ctx, "modelgw.budget_settle_failed", "model", req.Model, "delta_micros", delta)
		}
	}

	attrs := []any{"model", req.Model, "purpose", req.Purpose, "classified_pii", pii,
		"input_tokens", out.Usage.InputTokens, "output_tokens", out.Usage.OutputTokens, "cost_micros", cost}
	if !pii {
		sum := sha256.Sum256(prompt)
		attrs = append(attrs, "prompt_sha256", hex.EncodeToString(sum[:]), "prompt_bytes", len(prompt))
	}
	g.logger.InfoContext(ctx, "modelgw.complete", attrs...)
	span.SetAttributes(attribute.Int64("modelgw.cost_micros", cost))
	resp = ModelResponse{Model: req.Model, Output: out.Output, Usage: out.Usage, CostMicros: cost, IdempotencyKey: req.IdempotencyKey,
		Message: message, FinishReason: finish}
	if replayKey != "" {
		g.completeReplay(ctx, replayKey, replayDigest, resp, replayWithheld(classification), false)
	}
	return resp, nil
}

// record writes the completion's audit row. The provider may already have answered (and been
// paid), so a failed write never changes the result: the row is lost and the failure is logged
// for reconciliation with the request id, the model, the result and the cost, and never the
// prompt or the output. This is the only trace of a completion that named no agent or run
// while the audit store was down, because that completion is not checked against the store
// before the provider call.
func (g *Gateway) record(ctx context.Context, req ModelRequest, attribution Attribution, link Link, resp ModelResponse, result string) {
	rec := CompletionRecord{
		RequestID: attribution.RequestID, TraceID: attribution.TraceID, Model: req.Model, Purpose: req.Purpose,
		Outcome: OutcomeFailed, Reason: result, IdempotencyKey: req.IdempotencyKey, Link: link,
	}
	switch result {
	case "ok":
		rec.Outcome, rec.Reason, rec.Usage, rec.CostMicros = OutcomeSuccess, "completed", resp.Usage, resp.CostMicros
	case resultReplayed:
		// a replay spent nothing; its row names the replay, without usage or cost.
		rec.Outcome, rec.Reason = OutcomeSuccess, resultReplayed
	case resultUnusable:
		// the provider was paid for an answer the gateway refused; the failed row keeps its cost.
		rec.Usage, rec.CostMicros = resp.Usage, resp.CostMicros
	case resultStreamUnmetered:
		// a completed stream without reported usage keeps everything it reserved.
		rec.Outcome, rec.CostMicros = OutcomeSuccess, resp.CostMicros
	default:
		if streamPaidResults[result] {
			// a stream ended after the provider answered keeps its settled usage and cost.
			rec.Usage, rec.CostMicros = resp.Usage, resp.CostMicros
		}
	}
	if in, ok := ctx.Value(inlinePromptKey{}).(inlinePrompt); ok && in.ref == req.PromptRef {
		rec.SegmentSHA256 = in.segmentSHA256
		if score, err := injection.ParseModelAnswer(resp.Output); result == "ok" && err == nil {
			rec.InjectionScore = strconv.Itoa(score)
		}
	}
	if rec.TraceID == "" {
		if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() {
			rec.TraceID = sc.TraceID().String()
		}
	}
	// The request context may already be cancelled; the record must still be written.
	if err := g.recorder.Record(context.WithoutCancel(ctx), rec); err != nil {
		g.logger.ErrorContext(ctx, "modelgw.audit_failed", "request_id", rec.RequestID, "model", req.Model, "result", result, "cost_micros", rec.CostMicros)
	}
}

func (g *Gateway) validate(req ModelRequest) (ModelConfig, error) {
	if !token.MatchString(req.Purpose) {
		return ModelConfig{}, fmt.Errorf("%w: purpose", ErrInvalidRequest)
	}
	if len(req.Classification) > 16 {
		return ModelConfig{}, fmt.Errorf("%w: classification", ErrInvalidRequest)
	}
	for _, c := range req.Classification {
		if !token.MatchString(c) {
			return ModelConfig{}, fmt.Errorf("%w: classification", ErrInvalidRequest)
		}
	}
	if !idempotencyKey.MatchString(req.IdempotencyKey) {
		return ModelConfig{}, fmt.Errorf("%w: idempotency_key", ErrInvalidRequest)
	}
	if req.PromptRef == "" || len(req.PromptRef) > 512 {
		return ModelConfig{}, fmt.Errorf("%w: prompt_ref", ErrInvalidRequest)
	}
	model, ok := g.models[req.Model]
	if !ok {
		return ModelConfig{}, fmt.Errorf("%w: model", ErrInvalidRequest)
	}
	return model, nil
}

// classifiedPII reports whether the request is labeled as personal data.
func classifiedPII(labels []string) bool {
	for _, l := range labels {
		if l == "pii" || strings.HasPrefix(l, "pii.") || strings.HasPrefix(l, "pii-") || strings.HasPrefix(l, "pii_") {
			return true
		}
	}
	return false
}

func resultLabel(err error) string {
	var denied *deniedError
	var streamed *StreamError
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &streamed):
		// a stream ended after the provider answered (stream.go); checked first, its cause may be a denial.
		return streamed.Reason
	case errors.As(err, &denied):
		// run_taint_lost, secret_to_public, pii_to_public; kill_switch, killed_upstream,
		// version_unproven
		return denied.reason
	case errors.Is(err, ErrRunTaintUnavailable):
		return "run_taint_unavailable"
	case errors.Is(err, ErrKillUnavailable):
		return "kill_unavailable"
	case errors.Is(err, ErrBudgetExceeded):
		return "budget_exceeded"
	case errors.Is(err, ErrInvalidRequest):
		return "invalid"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrSecretUnavailable):
		return "secret_unavailable"
	case errors.Is(err, ErrBudgetUnavailable):
		return "budget_unavailable"
	case errors.Is(err, ErrRecordUnavailable):
		return "audit_unavailable"
	case errors.Is(err, ErrReplayInProgress):
		return "replay_in_progress"
	case errors.Is(err, ErrReplayMismatch):
		return "replay_mismatch"
	case errors.Is(err, ErrReplayNotReplayable):
		return "replay_not_replayable"
	case errors.Is(err, ErrReplayUnavailable):
		return "replay_unavailable"
	case errors.Is(err, ErrProviderRejected):
		return "provider_rejected"
	case errors.Is(err, ErrStreamUnsupported):
		return "stream_unsupported"
	default:
		return "provider_error"
	}
}

type metrics struct {
	requests *prometheus.CounterVec
	cost     *prometheus.CounterVec
	latency  prometheus.Histogram
	runTaint *prometheus.CounterVec
	// replay counts the chat replay store's failures by event (replay.go), under the result
	// label as every other series of the package.
	replay *prometheus.CounterVec
}

// newMetrics registers tenant-free, payload-free metrics. Labels are the
// fixed result set and allowlisted model names only.
func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_requests_total", Help: "Model gateway requests by result."}, []string{"result"}),
		cost:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_cost_micros_total", Help: "Metered model cost in micros by model."}, []string{"model"}),
		latency:  prometheus.NewHistogram(prometheus.HistogramOpts{Name: "modelgw_request_duration_seconds", Help: "Model gateway request latency.", Buckets: prometheus.DefBuckets}),
		runTaint: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_run_taint_total", Help: "Completions through the run-taint stage, by result."}, []string{"result"}),
		replay:   prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_replay_events_total", Help: "Chat replay-store failures by event."}, []string{"result"}),
	}
	for _, result := range runTaintResults {
		m.runTaint.WithLabelValues(result)
	}
	for _, event := range replayEvents {
		m.replay.WithLabelValues(event)
	}
	for _, c := range []prometheus.Collector{m.requests, m.cost, m.latency, m.runTaint, m.replay} {
		if err := reg.Register(c); err != nil {
			return nil, fmt.Errorf("modelgw: register metrics: %w", err)
		}
	}
	return m, nil
}

// countRunTaint counts one result of the run-taint stage.
func (m *metrics) countRunTaint(result string) {
	if m == nil {
		return
	}
	m.runTaint.WithLabelValues(result).Inc()
}

func (m *metrics) observe(result, model string, cost int64, elapsed time.Duration) {
	if m == nil {
		return
	}
	m.requests.WithLabelValues(result).Inc()
	if (result == "ok" || result == resultUnusable || result == resultStreamUnmetered || streamPaidResults[result]) && cost > 0 {
		m.cost.WithLabelValues(model).Add(float64(cost))
	}
	m.latency.Observe(elapsed.Seconds())
}
