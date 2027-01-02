package shadow

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// NewHandler mounts the agp.shadow API. With the pack off every path, known or not, is an
// indistinguishable 404 and nothing below the pack check runs. There is no route that
// edits or deletes an observation, and none that executes anything. The connector registry's
// routes record, list, read, rename, enable, disable and delete connectors.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/shadow/connectors", func(w http.ResponseWriter, r *http.Request) {
		if !bodiless(w, r, svc, false) {
			return
		}
		items, err := svc.Connectors(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("POST /v1/shadow/connectors/{id}/sync", func(w http.ResponseWriter, r *http.Request) {
		if !bodiless(w, r, svc, true) {
			return
		}
		result, err := svc.Sync(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, result, err)
	})
	mux.HandleFunc("GET /v1/shadow/items", func(w http.ResponseWriter, r *http.Request) {
		if !bodiless(w, r, svc, false) {
			return
		}
		items, err := svc.List(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/shadow/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !bodiless(w, r, svc, false) {
			return
		}
		item, err := svc.Get(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, item, err)
	})
	mux.HandleFunc("POST /v1/shadow/items/{id}/qualify", func(w http.ResponseWriter, r *http.Request) {
		if !bodiless(w, r, svc, true) {
			return
		}
		err := svc.Qualify(r.Context(), r.PathValue("id"))
		respond(w, r, http.StatusOK, map[string]string{"state": "qualification_requested"}, err)
	})
	// the connector registry (registry_service.go). Writes need entitlement.manage, reads agent.manage.
	mux.HandleFunc("POST /v1/shadow/connector-configs", svc.serveCreateConnector)
	mux.HandleFunc("GET /v1/shadow/connector-configs", svc.serveListConnectors)
	mux.HandleFunc("GET /v1/shadow/connector-configs/{id}", svc.serveGetConnector)
	mux.HandleFunc("PATCH /v1/shadow/connector-configs/{id}", svc.serveUpdateConnector)
	mux.HandleFunc("DELETE /v1/shadow/connector-configs/{id}", svc.serveDeleteConnector)
	// Everything else (edits or deletes of an observation, execute-shaped paths) is an indistinguishable 404.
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

// bodiless enforces that these routes take no query string and no body. Identity and
// authorization are checked first, so an unauthenticated caller still gets 401/403.
func bodiless(w http.ResponseWriter, r *http.Request, svc *Service, write bool) bool {
	if _, _, err := svc.authorize(r.Context(), write); err != nil {
		writeError(w, r, err)
		return false
	}
	if r.URL.RawQuery != "" {
		writeError(w, r, ErrInvalid)
		return false
	}
	if r.Body != nil {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1))
		if n > 0 {
			writeError(w, r, ErrInvalid)
			return false
		}
	}
	return true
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

// writeError emits ErrorV1{code,message,request_id,details} with a fixed, non-disclosing message; details is always a
// list (errorDetails), of fixed reasons and field names only.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": errorDetails(err)})
}
