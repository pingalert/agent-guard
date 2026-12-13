package middleware

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// VerifiedMutation is supplied by upstream authenticated identity and tracing,
// including a server-bound tenant-scoped idempotency key, never unchecked HTTP input.
type VerifiedMutation func(context.Context) (entitlement.VerifiedMutation, bool)

// SetPack is not mounted on the production API until verified identity is wired upstream.
func SetPack(store *entitlement.Store, pack kernel.PackID, verified VerifiedMutation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := tenancy.FromContext(r.Context()); !ok {
			writeError(w, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if store == nil || !store.Known(pack) || !store.InstallEnabled(pack) {
			writeError(w, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		if verified == nil {
			writeError(w, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		mutation, ok := verified(r.Context())
		if !ok {
			writeError(w, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if r.Method != http.MethodPut {
			writeError(w, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		var body struct {
			State kernel.PackState `json:"state"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil {
			writeError(w, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			writeError(w, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		err := store.Set(r.Context(), mutation, pack, body.State)
		if errors.Is(err, entitlement.ErrInvalidState) {
			writeError(w, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "invalid state")
			return
		}
		if errors.Is(err, entitlement.ErrForbidden) {
			writeError(w, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
			return
		}
		if errors.Is(err, entitlement.ErrConflict) {
			writeError(w, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "idempotency conflict")
			return
		}
		if err != nil {
			writeError(w, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
}

// ResourceTenant must be backed by a trusted, tenant-scoped lookup, not request input.
type ResourceTenant func(context.Context, *http.Request) (string, error)

// PackResource rejects foreign or missing resources before calling the protected handler.
func PackResource(store *entitlement.Store, pack kernel.PackID, owner ResourceTenant, next http.Handler) http.Handler {
	return Pack(store, pack, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope, _ := tenancy.FromContext(r.Context())
		if owner == nil {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		id, err := owner(r.Context(), r)
		if err != nil || id != scope.TenantID {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// Pack wraps a protected handler; callers supply only registered pack IDs from trusted config.
// Do not mount this wrapper until verified upstream identity provides tenant context.
func Pack(store *entitlement.Store, pack kernel.PackID, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, ok := tenancy.FromContext(r.Context()); !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if pack == "" || store == nil {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		state, err := store.State(r.Context(), pack)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		if state != kernel.PackEnabled {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	millis := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		id[i] = byte(millis)
		millis >>= 8
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code": code, "message": message,
		"request_id": fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
	})
}
