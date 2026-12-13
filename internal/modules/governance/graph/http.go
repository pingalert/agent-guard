package graph

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// NewHandler mounts the agp.graph capability-graph API. With the pack off every path, known
// or not, is an indistinguishable 404. It is not mounted in cmd/control-api by this change
// (same precedent as internal/modules/governance/agent, tool and delegation).
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/agents/capability-graph", func(w http.ResponseWriter, r *http.Request) {
		// No query parameters are defined for this route; any given is presence-checked and
		// fails closed as 400 rather than being silently ignored.
		if r.URL.RawQuery != "" {
			writeError(w, r, ErrInvalid)
			return
		}
		g, err := svc.Graph(r.Context())
		respond(w, r, http.StatusOK, g, err)
	})
	// Everything else is an indistinguishable 404.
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
	default:
		return "unavailable"
	}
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
