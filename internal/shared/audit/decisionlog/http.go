package decisionlog

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// listParams and summaryParams are the query parameters each route accepts. Anything else, or
// a parameter given twice, is a 400. A parameter given with an empty value is treated as
// absent, so a filter form may submit its blank fields.
var (
	filterParams  = []string{"from", "to", "outcome", "reason", "capability", "agent_id", "run_id", "stage", "policy_bundle"}
	listParams    = append(append([]string(nil), filterParams...), "limit", "cursor")
	summaryParams = append(append([]string(nil), filterParams...), "group_by")
)

// queryValues returns the non-empty parameters of a request, refusing a query string that
// does not parse and unknown and repeated parameters.
func queryValues(rawQuery string, allowed []string) (map[string]string, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, ErrInvalid
	}
	values := map[string]string{}
	for key, given := range query {
		known := false
		for _, name := range allowed {
			known = known || name == key
		}
		if !known || len(given) != 1 {
			return nil, ErrInvalid
		}
		if given[0] != "" {
			values[key] = given[0]
		}
	}
	return values, nil
}

// parseFilter reads the shared filters. Value grammar is checked by the service (validate);
// here only what must be parsed is: the two timestamps.
func parseFilter(values map[string]string) (Filter, error) {
	f := Filter{Outcome: values["outcome"], Reason: values["reason"], Capability: values["capability"], AgentID: values["agent_id"],
		RunID: values["run_id"], Stage: values["stage"], PolicyBundle: values["policy_bundle"]}
	for name, target := range map[string]*time.Time{"from": &f.From, "to": &f.To} {
		raw, ok := values[name]
		if !ok {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil || at.IsZero() {
			return Filter{}, ErrInvalid
		}
		*target = at.UTC()
	}
	return f, nil
}

// NewHandler serves ListRoute and SummaryRoute over svc. Tenant and identity come only from
// the request context (the composition root's chain); nothing is read from headers. Every
// other path is the same 404 as a disabled pack.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ListRoute, func(w http.ResponseWriter, r *http.Request) {
		// Authorization precedes input validation, so a caller without access learns nothing
		// about the parameters.
		if _, _, err := svc.authorize(r.Context()); err != nil {
			writeError(w, r, err)
			return
		}
		values, err := queryValues(r.URL.RawQuery, listParams)
		if err != nil {
			writeError(w, r, err)
			return
		}
		filter, err := parseFilter(values)
		if err != nil {
			writeError(w, r, err)
			return
		}
		if raw, ok := values["limit"]; ok {
			limit, err := strconv.Atoi(raw)
			if err != nil || limit < 1 || limit > MaxPage || strconv.Itoa(limit) != raw {
				writeError(w, r, ErrInvalid)
				return
			}
			filter.Limit = limit
		}
		filter.Cursor = values["cursor"]
		page, err := svc.List(r.Context(), filter)
		respond(w, r, page, err)
	})
	mux.HandleFunc(SummaryRoute, func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := svc.authorize(r.Context()); err != nil {
			writeError(w, r, err)
			return
		}
		values, err := queryValues(r.URL.RawQuery, summaryParams)
		if err != nil {
			writeError(w, r, err)
			return
		}
		filter, err := parseFilter(values)
		if err != nil {
			writeError(w, r, err)
			return
		}
		raw, ok := values["group_by"]
		if !ok {
			writeError(w, r, ErrInvalid)
			return
		}
		summary, err := svc.Summarize(r.Context(), filter, strings.Split(raw, ","))
		respond(w, r, summary, err)
	})
	mux.HandleFunc(DetailRoute, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			if _, _, err := svc.authorize(r.Context()); err != nil {
				writeError(w, r, err)
				return
			}
			writeError(w, r, ErrInvalid)
			return
		}
		detail, err := svc.Detail(r.Context(), r.PathValue("id"))
		respond(w, r, detail, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return mux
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

// statusOf maps an error to ErrorV1. Messages are fixed strings; nothing from the request,
// the tenant or storage is echoed.
func statusOf(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrRangeTooLarge):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "time range exceeds 31 days"
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, message := statusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	writeJSON(w, status, map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
