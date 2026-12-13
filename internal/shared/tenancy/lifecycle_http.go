package tenancy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const maxLifecycleBody = 16 << 10

// NewLifecycleHandler mounts the tenant lifecycle API. Every route requires a verified
// tenant context and LifecycleActor from upstream middleware; responses are ErrorV1.
func NewLifecycleHandler(l *Lifecycle) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/tenants", func(w http.ResponseWriter, r *http.Request) {
		var in OnboardInput
		if err := decodeLifecycle(r, &in, false); err != nil {
			WriteLifecycleError(w, r, authFirst(l, r, err))
			return
		}
		view, err := l.Onboard(r.Context(), in)
		respondLifecycle(w, r, http.StatusCreated, view, err)
	})
	mux.HandleFunc("POST /api/v1/tenants/{id}/suspend", func(w http.ResponseWriter, r *http.Request) {
		if err := decodeLifecycle(r, &struct{}{}, true); err != nil {
			WriteLifecycleError(w, r, authFirst(l, r, err))
			return
		}
		view, err := l.Suspend(r.Context(), r.PathValue("id"))
		respondLifecycle(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /api/v1/tenants/{id}/resume", func(w http.ResponseWriter, r *http.Request) {
		if err := decodeLifecycle(r, &struct{}{}, true); err != nil {
			WriteLifecycleError(w, r, authFirst(l, r, err))
			return
		}
		view, err := l.Resume(r.Context(), r.PathValue("id"))
		respondLifecycle(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /api/v1/tenants/{id}/offboard", func(w http.ResponseWriter, r *http.Request) {
		var in OffboardInput
		if err := decodeLifecycle(r, &in, false); err != nil {
			WriteLifecycleError(w, r, authFirst(l, r, err))
			return
		}
		view, err := l.Offboard(r.Context(), r.PathValue("id"), in)
		respondLifecycle(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("POST /api/v1/tenants/{id}/legal-hold", func(w http.ResponseWriter, r *http.Request) {
		var in LegalHoldInput
		if err := decodeLifecycle(r, &in, false); err != nil {
			WriteLifecycleError(w, r, authFirst(l, r, err))
			return
		}
		view, err := l.SetLegalHold(r.Context(), r.PathValue("id"), in)
		respondLifecycle(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("GET /api/v1/tenants/{id}/lifecycle", func(w http.ResponseWriter, r *http.Request) {
		view, err := l.Get(r.Context(), r.PathValue("id"))
		respondLifecycle(w, r, http.StatusOK, view, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		WriteLifecycleError(w, r, ErrNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		started := time.Now()
		mux.ServeHTTP(&notFoundFloorWriter{ResponseWriter: w, started: started}, r)
	})
}

// RequireActiveTenant rejects requests that would start new work for a tenant that is
// not active. Run owners must still call AdmitTx inside the run's transaction.
func RequireActiveTenant(l *Lifecycle, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := l.Admit(r.Context(), WorkAgentRun); err != nil {
			WriteLifecycleError(w, r, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authFirst keeps 401/403 ahead of body validation so unauthenticated callers learn nothing.
func authFirst(l *Lifecycle, r *http.Request, err error) error {
	if _, _, authErr := l.authorize(r.Context(), false); authErr != nil {
		return authErr
	}
	return err
}

func decodeLifecycle(r *http.Request, into any, optional bool) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxLifecycleBody))
	if err != nil {
		return ErrInvalid
	}
	if optional && len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func respondLifecycle(w http.ResponseWriter, r *http.Request, status int, body TenantLifecycle, err error) {
	if err != nil {
		WriteLifecycleError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func lifecycleStatus(err error) (int, string) {
	switch {
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrTenantContextRequired):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrFailedPrecondition):
		return http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION"
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// publicLifecycleMessage never echoes request data, legal-hold reasons or tenant identity.
func publicLifecycleMessage(err error) string {
	switch {
	case errors.Is(err, ErrLegalHold):
		return "legal hold blocks offboard"
	case errors.Is(err, ErrIllegalTransition):
		return "illegal lifecycle transition"
	case errors.Is(err, ErrTenantNotActive):
		return "tenant is not active"
	case errors.Is(err, errLegalHoldUnchanged):
		return "legal hold unchanged"
	case errors.Is(err, ErrFailedPrecondition):
		return "failed precondition"
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrTenantContextRequired):
		return "authentication required"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	default:
		return "unavailable"
	}
}

// WriteLifecycleError writes an ErrorV1 for lifecycle and admission failures.
func WriteLifecycleError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := lifecycleStatus(err)
	requestID := ""
	if actor, ok := LifecycleActorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := newUUIDv7(time.Now().UTC()); idErr == nil {
		requestID = id
	}
	if floor, ok := w.(*notFoundFloorWriter); ok && status == http.StatusNotFound {
		floor.wait()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": publicLifecycleMessage(err), "request_id": requestID})
}

// notFoundFloorWriter pads 404s to the P0 timing floor so foreign and absent tenants
// are indistinguishable by latency.
type notFoundFloorWriter struct {
	http.ResponseWriter
	started time.Time
}

func (f *notFoundFloorWriter) wait() {
	if remaining := notFoundFloor - time.Since(f.started); remaining > 0 {
		time.Sleep(remaining)
	}
}
