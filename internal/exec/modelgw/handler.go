package modelgw

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBodyBytes = 64 << 10

// completionBody is the HTTP request body. tenant_id is deliberately absent:
// the tenant comes only from authenticated context, and an unknown field
// (including tenant_id) is rejected. Its fields are pinned by the judge
// client's contract test (dataeval/graders/llmjudge).
type completionBody struct {
	Purpose        string   `json:"purpose"`
	Classification []string `json:"classification"`
	Model          string   `json:"model"`
	PromptRef      string   `json:"prompt_ref"`
	IdempotencyKey string   `json:"idempotency_key"`
}

// attributionBody is the optional part of the request body: it attributes
// the completion to an agent run so its audit row is linked to the run and its cost
// is recorded against it. Present values must be well formed (UUIDv7 ids, a 32-hex
// trace id) and must name an agent and a running run of the caller's tenant, and the
// caller must be that agent or hold agent.manage (Recorder.Resolve); anything else is
// the 404 of a missing run, answered before anything is spent.
type attributionBody struct {
	AgentID    string `json:"agent_id"`
	AgentRunID string `json:"agent_run_id"`
	TraceID    string `json:"trace_id"`
}

// completionRequest is everything the route accepts: the pinned body plus the
// optional attribution. Any other field is rejected.
type completionRequest struct {
	completionBody
	attributionBody
}

// NewHandler serves POST completions over a ModelGateway. It expects the P0
// authentication middleware to have bound the tenant with tenancy.WithTenant.
func NewHandler(gw ModelGateway) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID, err := types.NewUUIDv7()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", "")
			return
		}
		scope, ok := tenancy.FromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", requestID)
			return
		}
		var body completionRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes+1))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || decoder.More() {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request body", requestID)
			return
		}
		attribution := Attribution{AgentID: body.AgentID, AgentRunID: body.AgentRunID, TraceID: body.TraceID, RequestID: requestID}
		if !attribution.Valid() {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request body", requestID)
			return
		}
		resp, err := gw.Complete(WithAttribution(r.Context(), attribution), ModelRequest{
			TenantID: scope.TenantID, Purpose: body.Purpose, Classification: body.Classification,
			Model: body.Model, PromptRef: body.PromptRef, IdempotencyKey: body.IdempotencyKey,
		})
		if err != nil {
			status, code, message := StatusFor(err)
			writeError(w, status, code, message, requestID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// StatusFor maps gateway errors to the P0 ErrorV1 contract. Messages are
// fixed strings: wrapped detail (which can carry upstream text) never
// reaches a client.
func StatusFor(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrDenied):
		// one body for every reason, so a foreign run reads as a lost one.
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrInvalidRequest):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrBudgetExceeded):
		return http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "model budget exceeded"
	case errors.Is(err, ErrReplayInProgress):
		// the chat surface's replay cache (replay.go) and the provider's rejection (chat.go).
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", "request in progress"
	case errors.Is(err, ErrReplayNotReplayable):
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", "request not replayable"
	case errors.Is(err, ErrReplayMismatch):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "idempotency key reused"
	case errors.Is(err, ErrProviderRejected):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "request rejected by the provider"
	case errors.Is(err, ErrStreamUnsupported):
		// a streamed request for a model whose provider does not stream.
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "streaming not supported for this model"
	default:
		// Missing secret, unreachable budget store and provider failure are
		// retryable dependency failures.
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	}
}

func writeError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
