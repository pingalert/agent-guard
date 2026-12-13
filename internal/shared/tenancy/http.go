package tenancy

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const notFoundFloor = 30 * time.Millisecond

func NewHandler(store TenantStore) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tenants/{id}", func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		if _, ok := FromContext(r.Context()); !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		tenant, err := store.GetTenant(r.Context(), r.PathValue("id"))
		if errors.Is(err, ErrNotFound) {
			writeNotFound(w, started)
			return
		}
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(tenant)
	})
	return mux
}

func writeNotFound(w http.ResponseWriter, started time.Time) {
	if wait := notFoundFloor - time.Since(started); wait > 0 {
		time.Sleep(wait)
	}
	writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	id, err := newUUIDv7(time.Now().UTC())
	if err != nil {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message, "request_id": id})
}

func newUUIDv7(now time.Time) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		buf[i] = byte(millis)
		millis >>= 8
	}
	buf[6] = (buf[6] & 0x0f) | 0x70
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[:4], buf[4:6], buf[6:8], buf[8:10], buf[10:]), nil
}
