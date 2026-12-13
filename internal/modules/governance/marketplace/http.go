package marketplace

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// maxBody bounds a request: a base64 SBOM of MaxSBOMBytes plus the other fields.
const maxBody = 1 << 20

// NewHandler mounts the agp.marketplace API. With the pack off every path, known or
// not, is an indistinguishable 404 and nothing below the pack check runs. It is not
// mounted in cmd/control-api by this change.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/marketplace/listings", func(w http.ResponseWriter, r *http.Request) {
		// state=pending lists the tenant's listings awaiting approval; no parameter is the catalog (approved only).
		query := r.URL.Query()
		state := StateApproved
		if len(query) > 1 || (len(query) == 1 && len(query["state"]) != 1) {
			writeError(w, r, ErrInvalid)
			return
		}
		if len(query) == 1 {
			state = query.Get("state")
			if state != StatePending && state != StateApproved {
				writeError(w, r, ErrInvalid)
				return
			}
		}
		items, err := svc.ListState(r.Context(), state)
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("POST /v1/marketplace/listings", func(w http.ResponseWriter, r *http.Request) {
		var in ListingInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		listing, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, listing, err)
	})
	mux.HandleFunc("GET /v1/marketplace/listings/{id}", func(w http.ResponseWriter, r *http.Request) {
		listing, err := svc.Get(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, listing, err)
	})
	mux.HandleFunc("POST /v1/marketplace/listings/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		var in ApproveInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		listing, err := svc.Approve(r.Context(), r.PathValue("id"), in)
		respond(w, r, http.StatusOK, listing, err)
	})
	mux.HandleFunc("POST /v1/marketplace/listings/{id}/clone", func(w http.ResponseWriter, r *http.Request) {
		var in CloneInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		clone, err := svc.Clone(r.Context(), r.PathValue("id"), in)
		respond(w, r, http.StatusCreated, clone, err)
	})
	mux.HandleFunc("POST /v1/marketplace/compositions", func(w http.ResponseWriter, r *http.Request) {
		var in ComposeInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		listing, err := svc.Compose(r.Context(), in)
		respond(w, r, http.StatusCreated, listing, err)
	})
	// Everything else (including edits or deletes of listings) is an indistinguishable 404.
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

// decode is presence-checked: the body must be exactly one JSON object with known
// fields and no explicit nulls, so a missing or null value is never silently zeroed.
// Required fields that are absent fail the service's validation (400).
func decode(r *http.Request, into any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return ErrInvalid
	}
	var fields map[string]json.RawMessage
	if err = strictDecode(raw, &fields); err != nil || fields == nil {
		return ErrInvalid
	}
	for _, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInvalid
		}
	}
	return strictDecode(raw, into)
}

func strictDecode(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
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

// writeError emits ErrorV1{code,message,request_id}.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"code": code, "message": publicMessage(err), "request_id": requestID})
}
