package policyadvisor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// NewHandler mounts the advisor API (pack agp.policy). With the pack off every path, known or
// not, is an indistinguishable 404. Reads need agent.manage or audit.read; dismiss, convert and
// run need agent.manage and a human principal. Tenant and identity come only from the request
// context (the composition root's chain); nothing is read from headers.
//
//	GET  /v1/policy/advisor/proposals[?status=&rule=&limit=&cursor=]  the tenant's proposals, newest first
//	GET  /v1/policy/advisor/proposals/{id}                           one proposal
//	POST /v1/policy/advisor/proposals/{id}/dismiss                   close it with a reason
//	POST /v1/policy/advisor/proposals/{id}/convert                   add its change to the policy draft
//	GET  /v1/policy/advisor/status                                   the runner, the window, the last run
//	POST /v1/policy/advisor/run                                      run the rules for this tenant now
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy/advisor/proposals", func(w http.ResponseWriter, r *http.Request) {
		// Authorization precedes input validation, so a caller without access learns nothing
		// about the parameters.
		if _, _, err := svc.authorize(r.Context(), false); err != nil {
			writeError(w, r, err)
			return
		}
		filter, err := parseList(r.URL.RawQuery)
		if err != nil {
			writeError(w, r, err)
			return
		}
		page, err := svc.List(r.Context(), filter)
		respond(w, r, page, err)
	})
	mux.HandleFunc("GET /v1/policy/advisor/proposals/{id}", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Get(r.Context(), pathID(r))
		respond(w, r, view, err)
	})
	mux.HandleFunc("POST /v1/policy/advisor/proposals/{id}/dismiss", func(w http.ResponseWriter, r *http.Request) {
		// Identity, pack and RBAC refuse before the body is parsed.
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		var in struct {
			Reason *string `json:"reason"`
		}
		if err := decode(r, &in); err != nil || in.Reason == nil {
			writeError(w, r, ErrInvalid)
			return
		}
		view, err := svc.Dismiss(r.Context(), pathID(r), *in.Reason)
		respond(w, r, view, err)
	})
	mux.HandleFunc("POST /v1/policy/advisor/proposals/{id}/convert", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Convert(r.Context(), pathID(r))
		respond(w, r, view, err)
	})
	mux.HandleFunc("GET /v1/policy/advisor/status", func(w http.ResponseWriter, r *http.Request) {
		view, err := svc.Status(r.Context())
		respond(w, r, view, err)
	})
	mux.HandleFunc("POST /v1/policy/advisor/run", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorize(r.Context(), true); err != nil {
			writeError(w, r, err)
			return
		}
		if err := emptyBody(r); err != nil {
			writeError(w, r, err)
			return
		}
		view, err := svc.Run(r.Context())
		respond(w, r, view, err)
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

// listParams are the query parameters the list accepts. Anything else, or a parameter given
// twice, is a 400. A parameter given with an empty value is treated as absent, so a filter
// form may submit its blank fields.
var listParams = []string{"status", "rule", "limit", "cursor"}

func parseList(rawQuery string) (ListFilter, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ListFilter{}, ErrInvalid
	}
	values := map[string]string{}
	for key, given := range query {
		if !slices.Contains(listParams, key) || len(given) != 1 {
			return ListFilter{}, ErrInvalid
		}
		if given[0] != "" {
			values[key] = given[0]
		}
	}
	filter := ListFilter{Status: values["status"], Rule: values["rule"], Cursor: values["cursor"]}
	if raw, ok := values["limit"]; ok {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > MaxPage || strconv.Itoa(limit) != raw {
			return ListFilter{}, ErrInvalid
		}
		filter.Limit = limit
	}
	return filter, nil
}

// unmatchable is a canonical UUIDv7 no row uses: a malformed path ID becomes a plain 404.
const unmatchable = "00000000-0000-7000-8000-000000000000"

func pathID(r *http.Request) string {
	id, err := types.Parse[types.PrincipalID](r.PathValue("id"))
	if err != nil {
		return unmatchable
	}
	return string(id)
}

// decode is strict: one JSON object, no unknown fields, no trailing data.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBodyBytes))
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

func respond(w http.ResponseWriter, r *http.Request, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, body)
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
	case errors.Is(err, ErrRateLimited):
		return "rate limited"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}. A ReasonError's fixed reason is
// the first detail (not_open, not_convertible, ...); for an overlay the draft store refused,
// its JSON pointers follow (property names and indices only, never a value).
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
		details = append(details, reason.Pointers...)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
