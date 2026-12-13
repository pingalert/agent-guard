package compliance

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

var reportParams = map[string]bool{"from": true, "to": true, "format": true}

func parseQuery(raw string) (from, to time.Time, format string, err error) {
	q, perr := url.ParseQuery(raw)
	if perr != nil {
		return from, to, "", ErrInvalid
	}
	format = "json"
	for key, given := range q {
		if !reportParams[key] || len(given) != 1 {
			return from, to, "", ErrInvalid
		}
		if given[0] == "" {
			continue
		}
		switch key {
		case "format":
			format = given[0]
		case "from", "to":
			at, terr := time.Parse(time.RFC3339Nano, given[0])
			if terr != nil || at.IsZero() {
				return from, to, "", ErrInvalid
			}
			if key == "from" {
				from = at.UTC()
			} else {
				to = at.UTC()
			}
		}
	}
	if format != "json" && format != "csv" {
		return from, to, "", ErrInvalid
	}
	return from, to, format, nil
}

// NewHandler serves ReportRoute. Tenant and identity come only from the request context.
// Authorization precedes input validation; any other path is the same 404 as a disabled pack.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ReportRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, actor, err := svc.authorize(r.Context())
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				svc.refuse(r.Context(), scope, actor, "forbidden")
			}
			writeError(w, r, err)
			return
		}
		from, to, format, err := parseQuery(r.URL.RawQuery)
		if err != nil {
			svc.refuse(r.Context(), scope, actor, "invalid_query")
			writeError(w, r, err)
			return
		}
		report, err := svc.Report(r.Context(), from, to, format)
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if format == "csv" {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="compliance-report.csv"`)
			w.WriteHeader(http.StatusOK)
			_ = WriteCSV(csv.NewWriter(w), report)
			return
		}
		writeJSON(w, http.StatusOK, report)
	})
	// Authorization first, then the body. The body is a report the server returned earlier.
	mux.HandleFunc(VerifyRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, actor, err := svc.authorize(r.Context())
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				svc.refuse(r.Context(), scope, actor, "forbidden")
			}
			writeError(w, r, err)
			return
		}
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, MaxVerifyBody+1))
		if r.URL.RawQuery != "" || rerr != nil || len(raw) > MaxVerifyBody || !json.Valid(raw) {
			svc.refuse(r.Context(), scope, actor, "invalid_body")
			writeError(w, r, ErrInvalid)
			return
		}
		v, err := svc.Verify(r.Context(), raw)
		if err != nil {
			writeError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func statusOf(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrRangeTooLarge):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "time range exceeds 92 days"
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid argument"
	}
	return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, message := statusOf(err)
	requestID := ""
	if a, ok := actorFrom(r.Context()); ok {
		requestID = a.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	writeJSON(w, status, map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
