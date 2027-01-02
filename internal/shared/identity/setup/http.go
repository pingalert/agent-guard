package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Routes are the patterns NewHandler serves (human chain, no pack).
var Routes = []string{"GET /v1/setup", "POST /v1/setup/steps/{step}", "PUT /v1/setup/role-mapping", "POST /v1/setup/finish"}

// Actor is the verified caller, bound only by cmd/control-api's bridge (never from request input). BootstrapAdmin is
// true for a session whose groups hold the install's bootstrap admin group (rolemap.IsBootstrapAdmin).
type Actor struct {
	PrincipalID, Role, RequestID, IdempotencyKey string
	BootstrapAdmin                               bool
}

type actorKey struct{}

// WithActor binds the caller; the bridge is its only production entry.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || !types.Valid(types.PrincipalID(actor.PrincipalID)) {
		return Actor{}, false
	}
	return actor, true
}

var (
	safeKey = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
)

// validKey is the Idempotency-Key rule of the other admin writes (internal/shared/rbac/binding).
func validKey(key string) bool { return safeKey.MatchString(key) && !keyLeak.MatchString(key) }

// NewHandler mounts the setup routes. Every request is authorized (identity, role, then for writes the bootstrap
// admin flag and the Idempotency-Key) before its query, path value or body is read; every response carries
// Cache-Control: no-store; errors are ErrorV1 with fixed messages and, for a reason, details[0] (setup_incomplete
// adds "step:<name>" per missing step).
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/setup", func(w http.ResponseWriter, r *http.Request) {
		if !admitted(w, r, svc, false) {
			return
		}
		out, err := svc.Get(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /v1/setup/steps/{step}", func(w http.ResponseWriter, r *http.Request) {
		if !admitted(w, r, svc, true) {
			return
		}
		var in StepInput
		if err := decode(r, &in); err != nil {
			writeError(w, err)
			return
		}
		out, err := svc.MarkStep(r.Context(), r.PathValue("step"), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("PUT /v1/setup/role-mapping", func(w http.ResponseWriter, r *http.Request) {
		if !admitted(w, r, svc, true) {
			return
		}
		var in RoleMappingInput
		if err := decode(r, &in); err != nil {
			writeError(w, err)
			return
		}
		out, err := svc.SaveRoleMapping(r.Context(), in)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /v1/setup/finish", func(w http.ResponseWriter, r *http.Request) {
		if !admitted(w, r, svc, true) {
			return
		}
		if err := decodeEmpty(r); err != nil {
			writeError(w, err)
			return
		}
		out, err := svc.Finish(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// admitted authorizes the caller, then refuses any query string; it has answered when it returns false.
func admitted(w http.ResponseWriter, r *http.Request, svc *Service, write bool) bool {
	if _, _, err := svc.authorize(r.Context(), write); err != nil {
		writeError(w, err)
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, ErrInvalid)
		return false
	}
	return true
}

// decode is strict: one JSON object, no unknown field (at any depth), no trailing data, at most MaxBody bytes.
func decode(r *http.Request, into any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// decodeEmpty accepts no body or an empty JSON object.
func decodeEmpty(r *http.Request) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(raw) > MaxBody {
		return ErrInvalid
	}
	if len(raw) == 0 {
		return nil
	}
	var empty struct{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&empty); err != nil {
		return ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// StatusOf maps a setup error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	var reason *ReasonError
	switch {
	case errors.As(err, &reason):
		switch reason.Status {
		case http.StatusBadRequest:
			return reason.Status, "ERROR_CODE_V1_INVALID_ARGUMENT"
		case http.StatusConflict:
			return reason.Status, "ERROR_CODE_V1_ALREADY_EXISTS"
		default:
			return http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION"
		}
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

// message never echoes request data, tenant identity, group names or storage detail.
func message(err error) string {
	var reason *ReasonError
	switch {
	case errors.As(err, &reason):
		switch reason.Reason {
		case ReasonFinished:
			return "setup is finished"
		case ReasonIncomplete:
			return "setup is incomplete"
		case ReasonConflict:
			return "role mapping changed"
		case ReasonTooLarge:
			return "role mapping too large"
		case ReasonSuperseded:
			return "role mapping is managed by change requests"
		default:
			return "failed precondition"
		}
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

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// writeError emits ErrorV1{code, message, request_id[, details]} with a fresh UUIDv7 request id.
func writeError(w http.ResponseWriter, err error) {
	status, code := StatusOf(err)
	if status == http.StatusServiceUnavailable {
		// The 503 signal (as role_mapping.unavailable): one fixed Warn; no tenant, principal, path or error text.
		slog.Warn("setup.unavailable")
	}
	requestID, idErr := types.NewUUIDv7()
	if idErr != nil {
		requestID = ""
	}
	body := map[string]any{"code": code, "message": message(err), "request_id": requestID}
	var reason *ReasonError
	if errors.As(err, &reason) {
		details := []string{reason.Reason}
		for _, step := range reason.Steps {
			details = append(details, "step:"+step)
		}
		body["details"] = details
	}
	writeJSON(w, status, body)
}
