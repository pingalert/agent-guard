package contextfw

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 1 << 20

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

// NewHandler mounts the agp.context API. With the pack off every path, known or not, is
// an indistinguishable 404 (before authentication). It is not mounted in cmd/control-api
// by this change (the control-API composition root is outside its boundary).
//
//	GET  /v1/context/sources/{source_id}/acl   read a source ACL
//	PUT  /v1/context/sources/{source_id}/acl   create or replace (version + 1); injection terms optional (70, deny)
//	POST /v1/context/retrievals                authorize a RetrievalRequest (201 allow, 403 deny)
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/context/sources/{source_id}/acl", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		acl, err := svc.GetACL(r.Context(), pathID(r))
		respond(w, r, http.StatusOK, acl, err)
	})
	mux.HandleFunc("PUT /v1/context/sources/{source_id}/acl", func(w http.ResponseWriter, r *http.Request) {
		var in ACLInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		acl, err := svc.PutACL(r.Context(), pathID(r), in)
		respond(w, r, http.StatusOK, acl, err)
	})
	mux.HandleFunc("POST /v1/context/retrievals", func(w http.ResponseWriter, r *http.Request) {
		var in RetrievalInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		retrieval, err := svc.Authorize(r.Context(), in)
		respond(w, r, http.StatusCreated, retrieval, err)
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
	id, err := types.Parse[types.PrincipalID](r.PathValue("source_id"))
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
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}. An ACL deny carries its
// fixed reason as the only detail; nothing else is ever detailed.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	details := []string{}
	var denied *DeniedError
	if errors.As(err, &denied) {
		details = []string{denied.Reason}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
