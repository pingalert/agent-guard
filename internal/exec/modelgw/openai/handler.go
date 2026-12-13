package openai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

// RoutePattern is the route an OpenAI client reaches with base URL <control-api>/v1.
const RoutePattern = "POST /v1/chat/completions"

// Purpose is every chat completion's purpose: fixed, so a purpose kill of agent.chat stops the surface and
// a caller cannot choose another purpose to step around one.
const Purpose = "agent.chat"

// IdempotencyHeader names the optional replay key (modelgw's replay cache).
const IdempotencyHeader = "Idempotency-Key"

var idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Caller is the verified agent principal of a request: its tenant and agent, the version its SVID proves
// ("" when it proves none), and its agent SPIFFE ID (without a version segment), the run token's holder.
type Caller struct {
	TenantID       string
	AgentID        string
	AgentVersionID string
	SPIFFEID       string
}

// Options configures the handler. Caller and RunTokens are required: without either every request is 503.
type Options struct {
	// Caller returns the request's verified agent principal; false for any other identity.
	Caller func(ctx context.Context) (Caller, bool)
	// RunTokens verifies X-Ent-Run-Token against the run-token keyring.
	RunTokens *runtoken.Verifier
	// Now is the clock of the answer's created; nil is time.Now.
	Now func() time.Time
	// Logger receives the run-token refusals (never a token); nil is slog.Default().
	Logger *slog.Logger
	// Registerer receives modelgw_chat_requests_total; nil: no metrics.
	Registerer prometheus.Registerer
}

// Results of modelgw_chat_requests_total.
const (
	resultOK              = "ok"
	resultReplayed        = "replayed"
	resultUnauthenticated = "unauthenticated"
	resultNotAgent        = "not_agent"
	resultRunJWSRequired  = "run_token_required"
	resultRunJWSInvalid   = "run_token_invalid"
	resultRunJWSExpired   = "run_token_expired"
	resultRunJWSNotHolder = "run_token_not_holder"
	resultInvalid         = "invalid"
	resultRefused         = "refused"
	resultUnavailable     = "unavailable"
	// resultInterrupted is a streamed answer the gateway or the caller ended after its first chunk.
	resultInterrupted = "interrupted"
)

var chatResults = []string{resultOK, resultReplayed, resultUnauthenticated, resultNotAgent, resultRunJWSRequired,
	resultRunJWSInvalid, resultRunJWSExpired, resultRunJWSNotHolder, resultInvalid, resultRefused, resultUnavailable,
	resultInterrupted}

type handler struct {
	gw     modelgw.ModelGateway
	opts   Options
	now    func() time.Time
	logger *slog.Logger
	total  *prometheus.CounterVec
}

// NewHandler serves RoutePattern over gw. It expects the authentication chain to have bound the tenant
// (tenancy.WithTenant) and the verified identity Options.Caller reads.
func NewHandler(gw modelgw.ModelGateway, opts Options) (http.Handler, error) {
	h := &handler{gw: gw, opts: opts, now: opts.Now, logger: opts.Logger}
	if h.now == nil {
		h.now = time.Now
	}
	if h.logger == nil {
		h.logger = slog.Default()
	}
	if opts.Registerer != nil {
		h.total = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "modelgw_chat_requests_total",
			Help: "OpenAI-compatible chat completion requests by result."}, []string{"result"})
		for _, result := range chatResults {
			h.total.WithLabelValues(result)
		}
		if err := opts.Registerer.Register(h.total); err != nil {
			return nil, fmt.Errorf("openai: register metrics: %w", err)
		}
	}
	return h, nil
}

func (h *handler) count(result string) {
	if h.total != nil {
		h.total.WithLabelValues(result).Inc()
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID, err := types.NewUUIDv7()
	if err == nil {
		// Every answer carries the request id, the configuration refusal below included.
		w.Header().Set("X-Request-Id", requestID)
	}
	if err != nil || h.gw == nil || h.opts.Caller == nil || h.opts.RunTokens == nil {
		h.fail(w, resultUnavailable, http.StatusServiceUnavailable, "unavailable", "", "")
		return
	}
	scope, ok := tenancy.FromContext(r.Context())
	if !ok {
		h.fail(w, resultUnauthenticated, http.StatusUnauthorized, "authentication required", "", "")
		return
	}
	caller, ok := h.opts.Caller(r.Context())
	if !ok || caller.TenantID != scope.TenantID {
		h.fail(w, resultNotAgent, http.StatusForbidden, "this route serves agent workloads only", "", "")
		return
	}
	claims, status, code := h.runToken(r, caller)
	if status != 0 {
		h.logger.WarnContext(r.Context(), "modelgw.chat_run_token_refused", "reason", code)
		h.fail(w, code, status, "run token refused", "", code)
		return
	}
	key, ok := idempotency(r)
	if !ok {
		h.fail(w, resultInvalid, http.StatusBadRequest, "invalid request", IdempotencyHeader, "invalid_value")
		return
	}
	req, err := DecodeRequest(r.Body)
	if err != nil {
		param, code := "", "invalid_value"
		var refused *RequestError
		if errors.As(err, &refused) {
			param, code = refused.Param, refused.Code
		}
		h.fail(w, resultInvalid, http.StatusBadRequest, "invalid request", param, code)
		return
	}
	canonical, err := req.Canonical()
	if err != nil {
		h.fail(w, resultUnavailable, http.StatusServiceUnavailable, "unavailable", "", "")
		return
	}
	// The body bound holds for the canonical form too: encoding can grow a body (U+2028 and U+2029 become
	// six bytes each), and the gateway would refuse an oversize prompt only after the run, the kill switch,
	// the run taint and the replay claim.
	if len(canonical) > MaxBodyBytes {
		h.fail(w, resultInvalid, http.StatusBadRequest, "invalid request", "", "invalid_value")
		return
	}
	in := modelgw.ChatInput{Body: canonical, ReplayKey: key}
	var sink *sseSink
	if req.Streamed() {
		// a stream outlives the server's read and write timeouts, so the request's deadlines are moved;
		// a writer that cannot move them (a middleware without Unwrap) cannot flush either, and is refused before
		// anything is spent.
		rc := http.NewResponseController(w)
		if rc.SetReadDeadline(time.Now().Add(modelgw.MaxStreamDuration+streamReadSlack)) != nil {
			h.logger.ErrorContext(r.Context(), "modelgw.chat_stream_unwritable")
			h.fail(w, resultUnavailable, http.StatusServiceUnavailable, "unavailable", "", "")
			return
		}
		sink = &sseSink{w: w, rc: rc, id: completionID(scope.TenantID, caller.AgentID, key, requestID), model: req.Model,
			created: h.now().Unix(), usage: req.IncludeUsage()}
		in.Stream = sink
	}
	ctx, ref := modelgw.WithChat(r.Context(), in)
	// The agent is the SVID's and the run is the verified token's: neither is ever read from the body.
	ctx = modelgw.WithAttribution(ctx, modelgw.Attribution{AgentID: caller.AgentID, AgentRunID: claims.RunID, RequestID: requestID})
	// The gateway's and the upstream's Idempotency-Key is never the caller's: one provider credential
	// serves every tenant and agent, so a caller's key is bound to the tenant, the agent, the run and the
	// body (upstreamKey).
	gatewayKey := "chat-" + requestID
	if key != "" {
		gatewayKey = upstreamKey(scope.TenantID, caller.AgentID, claims.RunID, key, canonical)
	}
	resp, err := h.gw.Complete(ctx, modelgw.ModelRequest{TenantID: scope.TenantID, Purpose: Purpose, Model: req.Model,
		PromptRef: ref, IdempotencyKey: gatewayKey})
	if sink != nil {
		h.endStream(w, sink, resp, err)
		return
	}
	if err != nil {
		h.refuse(w, err)
		return
	}
	result := resultOK
	if resp.Replayed {
		result = resultReplayed
	}
	h.count(result)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ChatCompletion{ID: completionID(scope.TenantID, caller.AgentID, key, requestID), Object: "chat.completion",
		Created: h.now().Unix(), Model: resp.Model, Choices: []Choice{{Index: 0, Message: resp.Message, FinishReason: resp.FinishReason}},
		Usage: CompletionUsage{PromptTokens: resp.Usage.InputTokens, CompletionTokens: resp.Usage.OutputTokens,
			TotalTokens: resp.Usage.InputTokens + resp.Usage.OutputTokens}})
}

// runToken verifies the request's run token and binds it to caller: status 0 and the claims, or the
// refusal's status and code. Exactly one header value is accepted; the token is never logged.
func (h *handler) runToken(r *http.Request, caller Caller) (runtoken.Claims, int, string) {
	values := r.Header.Values(runtoken.Header)
	if len(values) == 0 {
		return runtoken.Claims{}, http.StatusUnauthorized, resultRunJWSRequired
	}
	if len(values) != 1 || len(values[0]) > runtoken.MaxBytes {
		return runtoken.Claims{}, http.StatusUnauthorized, resultRunJWSInvalid
	}
	claims, err := h.opts.RunTokens.Verify(values[0])
	switch {
	case errors.Is(err, runtoken.ErrExpired):
		return runtoken.Claims{}, http.StatusUnauthorized, resultRunJWSExpired
	case err != nil:
		return runtoken.Claims{}, http.StatusUnauthorized, resultRunJWSInvalid
	}
	if claims.SPIFFEID != caller.SPIFFEID || claims.TenantID != caller.TenantID || claims.AgentID != caller.AgentID {
		return runtoken.Claims{}, http.StatusForbidden, resultRunJWSNotHolder
	}
	// a caller whose SVID proves a version holds only the tokens of runs of that version.
	if caller.AgentVersionID != "" && claims.AgentVersionID != caller.AgentVersionID {
		return runtoken.Claims{}, http.StatusForbidden, resultRunJWSNotHolder
	}
	return claims, 0, ""
}

// idempotency returns the request's replay key ("" when absent); ok is false for more than one value or a
// value outside the gateway's key alphabet.
func idempotency(r *http.Request) (string, bool) {
	values := r.Header.Values(IdempotencyHeader)
	switch {
	case len(values) == 0:
		return "", true
	case len(values) > 1 || !idempotencyKey.MatchString(values[0]):
		return "", false
	}
	return values[0], true
}

// refuse answers a gateway refusal; a streamed request for a model that does not stream names stream.
func (h *handler) refuse(w http.ResponseWriter, err error) {
	if errors.Is(err, modelgw.ErrStreamUnsupported) {
		h.fail(w, resultInvalid, http.StatusBadRequest, "invalid request", "stream", "unsupported_parameter")
		return
	}
	status, _, message := modelgw.StatusFor(err)
	h.fail(w, resultRefused, status, message, "", gatewayCode(err))
}

// gatewayCode is the OpenAI error code of a gateway refusal that has one.
func gatewayCode(err error) string {
	switch {
	case errors.Is(err, modelgw.ErrBudgetExceeded):
		return "insufficient_quota"
	case errors.Is(err, modelgw.ErrReplayInProgress):
		return "idempotency_in_progress"
	case errors.Is(err, modelgw.ErrReplayMismatch):
		return "idempotency_key_reused"
	case errors.Is(err, modelgw.ErrReplayNotReplayable):
		return "idempotency_not_replayable"
	case errors.Is(err, modelgw.ErrProviderRejected):
		return "upstream_rejected"
	case errors.Is(err, modelgw.ErrStreamTooLong):
		return "stream_too_long"
	}
	return ""
}

// upstreamKey is the Idempotency-Key of a keyed request at the gateway and the upstream: "chat-" and 32
// hex digits of a digest of the tenant, the agent, the run, the caller's key and the canonical body, so an
// upstream that de-duplicates on it never answers one tenant, agent, run or body with another's answer.
func upstreamKey(tenantID, agentID, runID, key string, canonical []byte) string {
	body := sha256.Sum256(canonical)
	sum := sha256.Sum256([]byte("ent-harness/openai/upstream-key/v1:" + tenantID + ":" + agentID + ":" + runID + ":" + key + ":" +
		hex.EncodeToString(body[:])))
	return "chat-" + hex.EncodeToString(sum[:])[:32]
}

// completionID is the answer's id: derived from the replay key when there is one, so a replay answers with
// the same id, otherwise from the request id.
func completionID(tenantID, agentID, key, requestID string) string {
	if key == "" {
		return "chatcmpl-" + strings.ReplaceAll(requestID, "-", "")
	}
	sum := sha256.Sum256([]byte("ent-harness/openai/chat-id/v1:" + tenantID + ":" + agentID + ":" + key))
	return "chatcmpl-" + hex.EncodeToString(sum[:16])
}

// ChatCompletion is the chat.completion answer.
type ChatCompletion struct {
	ID      string          `json:"id"`
	Object  string          `json:"object"`
	Created int64           `json:"created"`
	Model   string          `json:"model"`
	Choices []Choice        `json:"choices"`
	Usage   CompletionUsage `json:"usage"`
}

// Choice is the answer's one choice; logprobs is always null.
type Choice struct {
	Index        int             `json:"index"`
	Message      json.RawMessage `json:"message"`
	FinishReason string          `json:"finish_reason"`
	Logprobs     *struct{}       `json:"logprobs"`
}

// CompletionUsage is the answer's token usage.
type CompletionUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

// ErrorBody is the OpenAI error shape; message, param and code are fixed strings, never request or
// upstream text.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is one error; Param and Code are null when empty.
type ErrorDetail struct {
	Message string  `json:"message"`
	Type    string  `json:"type"`
	Param   *string `json:"param"`
	Code    *string `json:"code"`
}

// errorType is the OpenAI error type of a status.
func errorType(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusConflict:
		return "conflict_error"
	case http.StatusTooManyRequests:
		return "insufficient_quota"
	}
	return "server_error"
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// fail writes the OpenAI error and counts the result.
func (h *handler) fail(w http.ResponseWriter, result string, status int, message, param, code string) {
	h.count(result)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorBody{Error: ErrorDetail{Message: message, Type: errorType(status), Param: optional(param), Code: optional(code)}})
}
