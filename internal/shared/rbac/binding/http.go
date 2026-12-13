package binding

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// maxBody caps a request body at 64 KiB; a larger body is ErrInvalid (400, never 413).
const maxBody = 64 << 10

// Routes are the patterns NewHandler serves; cmd/control-api mounts them with no pack (core RBAC).
var Routes = []string{"POST /v1/rbac/role-bindings", "GET /v1/rbac/role-bindings", "GET /v1/rbac/role-bindings/{id}",
	"DELETE /v1/rbac/role-bindings/{id}", "GET /v1/rbac/effective"}

// NewHandler mounts the role-binding API. Every response carries Cache-Control: no-store; errors are ErrorV1.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/rbac/role-bindings", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		var in CreateInput
		if err := decode(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		b, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, b, err)
	})
	mux.HandleFunc("GET /v1/rbac/role-bindings", func(w http.ResponseWriter, r *http.Request) {
		limit, cursor, err := parseQuery(r.URL.Query())
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.List(r.Context(), limit, cursor)
		respond(w, r, http.StatusOK, page, err)
	})
	mux.HandleFunc("GET /v1/rbac/role-bindings/{id}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		b, err := svc.Get(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, b, err)
	})
	mux.HandleFunc("DELETE /v1/rbac/role-bindings/{id}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		if err := svc.Revoke(r.Context(), r.PathValue("id")); err != nil {
			writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// who may do what, explained (explain.go).
	mux.HandleFunc("GET /v1/rbac/effective", func(w http.ResponseWriter, r *http.Request) {
		// ParseQuery, not URL.Query: a bad escape or a ';' in a pair is 400, never silently dropped into "the caller".
		q, perr := url.ParseQuery(r.URL.RawQuery)
		if perr != nil {
			writeError(w, r, fmt.Errorf("%w: query", ErrInvalid))
			return
		}
		in, err := parseExplainQuery(q)
		if err != nil {
			writeError(w, r, err)
			return
		}
		out, err := svc.Explain(r.Context(), in)
		respond(w, r, http.StatusOK, out, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// parseQuery accepts only limit (1..MaxPage, canonical decimal) and cursor (a binding id); a repeated parameter,
// any other parameter or a bad value is ErrInvalid. An empty value is treated as absent.
func parseQuery(q url.Values) (int, string, error) {
	limit, cursor := DefaultPage, ""
	for key, given := range q {
		if (key != "limit" && key != "cursor") || len(given) != 1 {
			return 0, "", fmt.Errorf("%w: parameter", ErrInvalid)
		}
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxPage || strconv.Itoa(n) != raw {
			return 0, "", fmt.Errorf("%w: limit", ErrInvalid)
		}
		limit = n
	}
	if raw := q.Get("cursor"); raw != "" {
		if !uuidPattern.MatchString(raw) {
			return 0, "", fmt.Errorf("%w: cursor", ErrInvalid)
		}
		cursor = raw
	}
	return limit, cursor, nil
}

// parseExplainQuery accepts only principal (a canonical id), role (a matrix role) and action (a matrix action), each
// at most once; any other parameter, a repeat, an empty value or a bad value is ErrInvalid. An empty value is never
// absent: "?principal=" must not quietly explain the caller.
func parseExplainQuery(q url.Values) (ExplainQuery, error) {
	for key, given := range q {
		if (key != "principal" && key != "role" && key != "action") || len(given) != 1 {
			return ExplainQuery{}, fmt.Errorf("%w: parameter", ErrInvalid)
		}
		if given[0] == "" {
			return ExplainQuery{}, fmt.Errorf("%w: empty value", ErrInvalid)
		}
	}
	in := ExplainQuery{Principal: q.Get("principal"), Role: q.Get("role"), Action: q.Get("action")}
	if (in.Principal != "" && !uuidPattern.MatchString(in.Principal)) || (in.Role != "" && !slices.Contains(rbac.Roles(), in.Role)) ||
		(in.Action != "" && !slices.Contains(rbac.Actions(), in.Action)) {
		return ExplainQuery{}, fmt.Errorf("%w: value", ErrInvalid)
	}
	return in, nil
}

// decode is strict: one JSON object, no unknown fields, no trailing data, at most maxBody bytes.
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

// writeError emits ErrorV1{code, message, request_id}, mapped by StatusOf.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok && types.Valid(types.PrincipalID(actor.RequestID)) {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"code": code, "message": publicMessage(err), "request_id": requestID})
}
