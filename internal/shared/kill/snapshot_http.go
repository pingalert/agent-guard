package kill

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// kill snapshot delivery to the hybrid data plane, which cannot
// reach the control plane's Valkey. NewSnapshotHandler is mounted only on the control API's
// data-plane mTLS listener (cmd/control-api/mount_dataplane.go), whose guard binds the
// tenant from the client certificate; the composition also requires agp.tools.
//
//	GET /v1/kill/snapshot
//
// It returns the bound tenant's signed KillSnapshotV1 exactly as Source.Fetch reads it from
// the control plane's Valkey (kill:{tenant_id}). It never re-signs or re-encodes: the data
// plane verifies the signature itself (toolgw.KillFetcher) before writing its fallback
// file. No snapshot, a source error or an unusable value is 503; no bound tenant is 404.

// SnapshotRoute is the data-plane snapshot pattern.
const SnapshotRoute = "GET /v1/kill/snapshot"

// NewSnapshotHandler serves SnapshotRoute from src.
func NewSnapshotHandler(src Source) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(SnapshotRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, ok := tenancy.FromContext(r.Context())
		if !ok {
			snapshotError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		if len(r.URL.Query()) != 0 {
			snapshotError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		if src == nil {
			snapshotError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		raw, err := src.Fetch(r.Context(), scope.TenantID)
		if err != nil || len(raw) == 0 || len(raw) > maxSnapshotBytes {
			snapshotError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		snapshotError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// snapshotError writes ErrorV1 with a fresh request id and no tenant or snapshot detail.
func snapshotError(w http.ResponseWriter, status int, code, message string) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		requestID = ""
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": requestID, "details": []string{}})
}
