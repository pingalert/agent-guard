package tool

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const maxBody = 1 << 20

// ArgsInput is the body of a validate-args call.
type ArgsInput struct {
	Args json.RawMessage `json:"args"`
}

// NewHandler mounts the agp.tools registry API. With the pack off every path, known or
// not, is an indistinguishable 404. It is not mounted in cmd/control-api by this change.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			writeError(w, r, ErrInvalid)
			return
		}
		items, err := svc.ListTools(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("POST /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		var in ToolInput
		if err := decodeStrict(r.Body, &in); err != nil {
			writeError(w, r, err)
			return
		}
		tool, err := svc.Create(r.Context(), in)
		respond(w, r, http.StatusCreated, tool, err)
	})
	mux.HandleFunc("GET /v1/tools/{name}", func(w http.ResponseWriter, r *http.Request) {
		tool, err := svc.Get(r.Context(), r.PathValue("name"))
		respond(w, r, http.StatusOK, tool, err)
	})
	mux.HandleFunc("PATCH /v1/tools/{name}", func(w http.ResponseWriter, r *http.Request) {
		expected, err := ifMatch(r)
		if err != nil {
			writeError(w, r, err)
			return
		}
		var in ToolUpdate
		if err = decodeStrict(r.Body, &in); err != nil {
			writeError(w, r, err)
			return
		}
		tool, err := svc.Update(r.Context(), r.PathValue("name"), expected, in)
		respond(w, r, http.StatusOK, tool, err)
	})
	mux.HandleFunc("DELETE /v1/tools/{name}", func(w http.ResponseWriter, r *http.Request) {
		expected, err := ifMatch(r)
		if err == nil {
			err = svc.Delete(r.Context(), r.PathValue("name"), expected)
		}
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/tools/{name}/versions", func(w http.ResponseWriter, r *http.Request) {
		var in VersionInput
		if err := decodeStrict(r.Body, &in); err != nil {
			writeError(w, r, err)
			return
		}
		version, err := svc.CreateVersion(r.Context(), r.PathValue("name"), in)
		respond(w, r, http.StatusCreated, version, err)
	})
	mux.HandleFunc("GET /v1/tools/{name}/versions", func(w http.ResponseWriter, r *http.Request) {
		items, err := svc.ListVersions(r.Context(), r.PathValue("name"))
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("GET /v1/tools/{name}/versions/{ordinal}", func(w http.ResponseWriter, r *http.Request) {
		version, err := svc.GetVersion(r.Context(), r.PathValue("name"), pathOrdinal(r))
		respond(w, r, http.StatusOK, version, err)
	})
	mux.HandleFunc("POST /v1/tools/{name}/versions/{ordinal}/validate-args", func(w http.ResponseWriter, r *http.Request) {
		var in ArgsInput
		if err := decodeStrict(r.Body, &in); err != nil {
			writeError(w, r, err)
			return
		}
		err := svc.ValidateCallArgs(r.Context(), r.PathValue("name"), pathOrdinal(r), in.Args)
		respond(w, r, http.StatusOK, map[string]bool{"valid": true}, err)
	})
	mux.HandleFunc("GET /v1/mcp-servers", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			writeError(w, r, ErrInvalid)
			return
		}
		items, err := svc.ListMCPServers(r.Context())
		respond(w, r, http.StatusOK, map[string]any{"items": items}, err)
	})
	mux.HandleFunc("POST /v1/mcp-servers", func(w http.ResponseWriter, r *http.Request) {
		var in MCPServerInput
		if err := decodeStrict(r.Body, &in); err != nil {
			writeError(w, r, err)
			return
		}
		server, err := svc.CreateMCPServer(r.Context(), in)
		respond(w, r, http.StatusCreated, server, err)
	})
	mux.HandleFunc("GET /v1/mcp-servers/{name}", func(w http.ResponseWriter, r *http.Request) {
		server, err := svc.GetMCPServer(r.Context(), r.PathValue("name"))
		respond(w, r, http.StatusOK, server, err)
	})
	// Everything else, including edits of immutable versions, is an indistinguishable 404.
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

// pathOrdinal returns 0 (never a stored ordinal, so a plain 404) for a malformed ordinal.
func pathOrdinal(r *http.Request) int {
	raw := r.PathValue("ordinal")
	ordinal, err := strconv.Atoi(raw)
	if err != nil || ordinal < 1 || strconv.Itoa(ordinal) != raw {
		return 0
	}
	return ordinal
}

func ifMatch(r *http.Request) (int, error) {
	raw := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
	if raw == "" {
		return 0, errIfMatchRequired
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version < 1 {
		return 0, ErrInvalid
	}
	return version, nil
}

// decodeStrict accepts exactly one JSON value with only known fields.
func decodeStrict(body io.Reader, into any) error {
	dec := json.NewDecoder(io.LimitReader(body, maxBody+1))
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

// publicMessage never echoes request data, argument values, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.As(err, new(*PendingError)):
		return "classification pending"
	case errors.Is(err, ErrUnknownEnvironment):
		return "unknown environment"
	case errors.Is(err, ErrInvalidSchema):
		return "invalid json schema"
	case errors.Is(err, ErrInvalidArgs):
		return "invalid arguments"
	case errors.Is(err, errIfMatchRequired):
		return "if-match required"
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

// writeError emits ErrorV1{code,message,request_id}; a *PendingError adds the details
// classification_pending and change_request_id=<id>.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	body := map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID}
	var pending *PendingError
	if errors.As(err, &pending) {
		body["details"] = []string{ReasonClassificationPending, "change_request_id=" + pending.ChangeRequestID}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, body)
}
