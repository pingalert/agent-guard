package sod

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 64 << 10

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

// Routes is the maker-checker API (mounted in cmd/control-api behind the full human chain).
var Routes = []string{
	"POST /v1/change-requests", "GET /v1/change-requests", "GET /v1/change-requests/{id}",
	"POST /v1/change-requests/{id}/approve", "POST /v1/change-requests/{id}/reject",
}

// NewHandler mounts the maker-checker API (agp.identity + exec.temporal). With the pack off
// every path, known or not, is an indistinguishable 404. No handler waits on a human.
//
//	POST /v1/change-requests                 maker proposes (starts the wait)
//	GET  /v1/change-requests[?state=&kind=]  auditor-visible list, with names
//	GET  /v1/change-requests/{id}            get with review and names (cross-tenant is the same 404 as missing)
//	POST /v1/change-requests/{id}/approve    independent checker approves; evidence written
//	POST /v1/change-requests/{id}/reject     independent checker rejects; evidence written
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/change-requests", func(w http.ResponseWriter, r *http.Request) {
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("GET /v1/change-requests", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		for key, values := range query {
			if (key != "state" && key != "kind") || len(values) != 1 || values[0] == "" {
				writeError(w, r, ErrInvalid)
				return
			}
		}
		page, err := svc.List(r.Context(), query.Get("state"), Kind(query.Get("kind")))
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("GET /v1/change-requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Detail(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/change-requests/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Approve(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/change-requests/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Reject(r.Context(), pathID(r))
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

// decode is strict: one JSON object, no unknown fields (a HITL approval, a capability token
// or any other field is 400), no trailing data. Numbers stay json.Number.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	dec.UseNumber()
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
	switch {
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

// writeError emits ErrorV1{code,message,request_id,details}; a separation-of-duties deny
// carries its fixed reason (self_approval, conflicting_roles, break_glass_renewal_cap).
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	if f, ok := edition.RequiredFeature(err); ok {
		edition.WriteRequired(w, requestID, f)
		return
	}
	details := []string{}
	if reason, ok := reasonFrom(err); ok {
		details = append(details, reason)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
