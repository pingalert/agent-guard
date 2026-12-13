package trustedissuer

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Routes are the patterns NewHandler serves; cmd/control-api mounts them behind Pack.
var Routes = []string{"GET /v1/trusted-issuers", "GET /v1/trusted-issuers/{name}"}

// NewHandler mounts the read routes. With the pack off every path is an indistinguishable 404.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/trusted-issuers", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		items, err := svc.List(r.Context())
		respond(w, r, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/trusted-issuers/{name}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		issuer, err := svc.Get(r.Context(), r.PathValue("name"))
		respond(w, r, issuer, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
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

// StatusOf maps an error to the HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

var publicMessages = map[int]string{http.StatusBadRequest: "invalid request", http.StatusUnauthorized: "unauthenticated",
	http.StatusForbidden: "permission denied", http.StatusNotFound: "not found", http.StatusServiceUnavailable: "unavailable"}

// writeError emits ErrorV1{code,message,request_id,details}; nothing is ever detailed.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessages[status], "request_id": requestID, "details": []string{}})
}
