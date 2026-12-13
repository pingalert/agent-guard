package verdicts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// NewHandler serves Routes over svc. With the pack off every path, known or not, is an
// indistinguishable 404. Errors are ErrorV1 {code, message, request_id, details}; a refusal with
// a fixed reason carries it as the first detail (input_invalid, source_version_unverified,
// recorded_policy_unavailable, policy_version_not_found, draft_not_found,
// verdict_signing_unavailable, ...).
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PublicKeyRoute, func(w http.ResponseWriter, r *http.Request) {
		key, err := svc.PublicKey(r.Context())
		respond(w, r, key, err)
	})
	mux.HandleFunc(VerifyRoute, func(w http.ResponseWriter, r *http.Request) {
		result, err := svc.Verify(r.Context(), r.PathValue("id"))
		respond(w, r, result, err)
	})
	mux.HandleFunc(ReplayRoute, func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the body is parsed.
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in ReplayInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		result, err := svc.Replay(r.Context(), r.PathValue("id"), in)
		respond(w, r, result, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// decode is strict: no body, or one JSON object with no unknown fields and no trailing data.
func decode(r *http.Request, into any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, MaxBodyBytes))
	if err != nil {
		return ErrInvalid
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func respond(w http.ResponseWriter, r *http.Request, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "authentication required"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	details := []string{}
	var reason *ReasonError
	if errors.As(err, &reason) {
		details = append(details, reason.Reason)
	}
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
