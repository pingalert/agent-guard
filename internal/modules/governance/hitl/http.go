package hitl

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 1 << 20

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

// NewHandler mounts the HITL approval API (agp.identity + exec.temporal). With either
// pack off every path, known or not, is an indistinguishable 404. It is not mounted in
// cmd/control-api by this change (the control-API composition root is not in this
// task's boundary). No handler waits on a human.
//
//	POST /v1/approvals                create for one refused invoke (starts the wait)
//	GET  /v1/approvals[?state=...]    inbox list
//	GET  /v1/approvals/{id}           get (cross-tenant is the same 404 as missing)
//	GET  /v1/approvals/{id}/result    the resumed call's output (result.go)
//	POST /v1/approvals/{id}/approve   pending -> approved; signals the wait
//	POST /v1/approvals/{id}/deny      pending -> denied; emits policy.denied
//	POST /v1/approvals/{id}/co-approve  records a second approver; pending stays pending
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("GET /v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		state := query.Get("state")
		if len(query) > 1 || (len(query) == 1 && (len(query["state"]) != 1 || state == "")) {
			writeError(w, r, ErrInvalid)
			return
		}
		items, err := svc.List(r.Context(), state)
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Get(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/approvals/{id}/arguments", svc.argumentsRoute)
	mux.HandleFunc("GET /v1/approvals/{id}/result", svc.resultRoute)
	mux.HandleFunc("POST /v1/approvals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		reason, err := reasonBody(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.ApproveWithReason(r.Context(), pathID(r), reason)
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/approvals/{id}/deny", func(w http.ResponseWriter, r *http.Request) {
		reason, err := reasonBody(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.DenyWithReason(r.Context(), pathID(r), reason)
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/approvals/{id}/co-approve", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.CoApprove(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func pathID(r *http.Request) string {
	id, err := types.Parse[types.PrincipalID](r.PathValue("id"))
	if err != nil {
		return unmatchable
	}
	return string(id)
}

// decode is strict: one JSON object, no unknown fields (a maker-checker change or any
// other field is 400), no trailing data. Presence is checked by the service.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// emptyBody accepts no body or exactly {}.
func emptyBody(r *http.Request) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 64))
	if err != nil {
		return ErrInvalid
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) != 0 && string(trimmed) != "{}" {
		return ErrInvalid
	}
	return nil
}

// reasonBody accepts no body, {} or {"reason": "<text>"}: the optional decision reason.
// Unknown or duplicate-type fields are 400; the service bounds and screens the text.
func reasonBody(r *http.Request) (string, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 4096))
	if err != nil {
		return "", ErrInvalid
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil
	}
	if trimmed[0] != '{' {
		return "", ErrInvalid
	}
	var body struct {
		Reason string `json:"reason"`
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if err := decode(r, &body); err != nil {
		return "", err
	}
	return body.Reason, nil
}

func respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	var noResult *ResultError
	if message, _ := approverError(err); message != "" {
		return message
	}
	switch {
	case errors.As(err, &noResult):
		return noResult.Reason
	case errors.Is(err, errRiskUnderstated):
		return understatedMessage
	case errors.Is(err, errRunNotFound):
		return ReasonRunNotFound
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": errorDetails(err)})
}

// errorDetails is ErrorV1.details: empty, except for the three errors a requester acts on and the
// two an approver does, which name their reason as "reason=<reason>" (the Tool Gateway's 412 convention).
func errorDetails(err error) []string {
	var noResult *ResultError
	if _, reason := approverError(err); reason != "" {
		return []string{"reason=" + reason}
	}
	switch {
	case errors.As(err, &noResult):
		return []string{"reason=" + noResult.Reason}
	case errors.Is(err, errRiskUnderstated):
		return []string{"reason=" + understatedMessage}
	case errors.Is(err, errRunNotFound):
		return []string{"reason=" + ReasonRunNotFound}
	}
	return []string{}
}
