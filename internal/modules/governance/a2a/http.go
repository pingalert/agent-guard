package a2a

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

// NewHandler mounts the agp.a2a API. With the pack off every path, known or not, is an
// indistinguishable 404. It is not mounted in cmd/control-api by this change (the
// control-API composition root is not in this change's boundary).
//
//	POST /v1/a2a/peer-calls               create (idempotent via the trusted actor key)
//	GET  /v1/a2a/peer-calls               list
//	GET  /v1/a2a/peer-calls/{id}          get (cross-tenant is the same 404 as missing)
//	POST /v1/a2a/peer-calls/{id}/revoke   revoke (active -> revoked, terminal)
//	GET  /v1/a2a/coverage                 observe/enforce coverage of live peer calls (UI)
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/a2a/peer-calls", func(w http.ResponseWriter, r *http.Request) {
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("GET /v1/a2a/peer-calls", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		items, err := svc.List(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/a2a/peer-calls/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Get(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /v1/a2a/peer-calls/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Revoke(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /v1/a2a/coverage", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		coverage, err := svc.Coverage(r.Context())
		respond(w, r, http.StatusOK, coverage, err)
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

// decode is strict: one JSON object, no unknown fields, no trailing data. Presence of
// required fields is checked by the service (pointer fields), so null or absent is 400.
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
	case errors.Is(err, ErrDepthExceeded):
		return "a2a depth exceeded"
	case errors.Is(err, ErrTrustWidening):
		return "trust tier exceeds the caller's own"
	case errors.Is(err, ErrCalleeNotAdmitted):
		return "callee cannot receive this trust tier"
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
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": []string{}})
}
