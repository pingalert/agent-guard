package scim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

type Config struct {
	Enabled     bool
	Environment string
	IssuerName  string
}

type SessionRevoker interface {
	Revoke(ctx context.Context, tenantID, principalID string) (int, error)
}

type AuditSink interface {
	Record(ctx context.Context, rec AuditRecord) error
}

type Metrics interface {
	Observe(kind, result string, revoked int)
}

type Log interface {
	Sync(kind, result string, revoked int)
}

type Deps struct {
	Secrets  secrets.SecretProvider
	Store    PrincipalStore
	Sessions SessionRevoker
	Audit    AuditSink
	Metrics  Metrics
	Log      Log
	Logins   LoginResolver
	Cascade  CascadeStarter
}

type cached struct {
	status int
	body   []byte
}

type handler struct {
	cfg  Config
	deps Deps
	mu   sync.Mutex
	idem map[string]cached
}

func NewHandler(cfg Config, deps Deps) http.Handler {
	h := &handler{cfg: cfg, deps: deps, idem: map[string]cached{}}
	if !cfg.Enabled {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.writeError(w, ErrDisabled)
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /scim/v2/Users", h.postUser)
	mux.HandleFunc("GET /scim/v2/Users/{id}", h.getUser)
	mux.HandleFunc("PUT /scim/v2/Users/{id}", h.putUser)
	mux.HandleFunc("PATCH /scim/v2/Users/{id}", h.patchUser)
	mux.HandleFunc("DELETE /scim/v2/Users/{id}", h.deleteUser)
	mux.HandleFunc("POST /scim/v2/Groups", h.postGroup)
	mux.HandleFunc("GET /scim/v2/Groups/{id}", h.getGroup)
	mux.HandleFunc("DELETE /scim/v2/Groups/{id}", h.deleteGroup)
	return mux
}

func (h *handler) postUser(w http.ResponseWriter, r *http.Request) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	raw, err := readLimited(r)
	if err != nil {
		observe(h.deps, "sync", "invalid", 0)
		h.writeError(w, ErrMalformed)
		return
	}
	user, err := ParseUser(raw)
	if err != nil {
		observe(h.deps, "sync", "invalid", 0)
		h.writeError(w, err)
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	if status, body, ok := h.replay(tenant, idem); ok {
		h.writeCached(w, status, body)
		return
	}
	principal, err := syncUser(r.Context(), h.deps, h.cfg, tenant, user, "", idem)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeResource(w, principal, http.StatusCreated, tenant, idem)
}

func (h *handler) putUser(w http.ResponseWriter, r *http.Request) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	raw, err := readLimited(r)
	if err != nil {
		h.writeError(w, ErrMalformed)
		return
	}
	user, err := ParseUser(raw)
	if err != nil {
		h.writeError(w, err)
		return
	}
	principal, err := syncUser(r.Context(), h.deps, h.cfg, tenant, user, r.PathValue("id"), r.Header.Get("Idempotency-Key"))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeResource(w, principal, http.StatusOK, tenant, r.Header.Get("Idempotency-Key"))
}

func (h *handler) patchUser(w http.ResponseWriter, r *http.Request) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	raw, err := readLimited(r)
	if err != nil {
		h.writeError(w, ErrMalformed)
		return
	}
	patch, err := ParsePatch(raw)
	if err != nil {
		observe(h.deps, "sync", "invalid", 0)
		h.writeError(w, err)
		return
	}
	current, err := h.deps.Store.Get(r.Context(), tenant, r.PathValue("id"))
	if err != nil || current.Kind != "user" {
		h.writeError(w, ErrNotFound)
		return
	}
	if patch.ActiveSet && !patch.Active {
		if err := deprovision(r.Context(), h.deps, h.cfg, tenant, current.ID, r.Header.Get("Idempotency-Key")); err != nil {
			h.writeError(w, err)
			return
		}
		current.Active = false
		h.writeResource(w, current, http.StatusOK, tenant, r.Header.Get("Idempotency-Key"))
		return
	}
	if patch.UserName != "" {
		current.UserName = patch.UserName
	}
	// active=true reactivates a deprovisioned user (as PUT does); a later deactivation
	// is then a new transition, audited again.
	if patch.ActiveSet && patch.Active {
		if err := completePendingDeprovision(r.Context(), h.deps, h.cfg, tenant, current); err != nil {
			h.writeError(w, err)
			return
		}
		current.Active = true
	}
	if err := h.deps.Store.Update(r.Context(), current); err != nil {
		h.writeError(w, err)
		return
	}
	observe(h.deps, "sync", "ok", 0)
	h.writeResource(w, current, http.StatusOK, tenant, r.Header.Get("Idempotency-Key"))
}

func (h *handler) getUser(w http.ResponseWriter, r *http.Request) {
	h.get(w, r, "user")
}

func (h *handler) getGroup(w http.ResponseWriter, r *http.Request) {
	h.get(w, r, "group")
}

func (h *handler) get(w http.ResponseWriter, r *http.Request, kind string) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	principal, err := h.deps.Store.Get(r.Context(), tenant, r.PathValue("id"))
	if err != nil || principal.Kind != kind {
		h.writeError(w, ErrNotFound)
		return
	}
	h.writeResource(w, principal, http.StatusOK, tenant, "")
}

func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	h.delete(w, r, "user")
}

func (h *handler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	h.delete(w, r, "group")
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, kind string) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	id := r.PathValue("id")
	// Only a key the client sent is cached or answered from the cache (fix
	// round, decision 2026-10-07): a DELETE without Idempotency-Key always reaches
	// deprovision, so a DELETE after a reactivation deprovisions again instead of replaying the
	// first 204. The deprovision itself still gets a stable key.
	clientKey := r.Header.Get("Idempotency-Key")
	idem := clientKey
	if idem == "" {
		idem = "delete:" + id
	}
	if status, body, ok := h.replay(tenant, clientKey); ok {
		h.writeCached(w, status, body)
		return
	}
	current, err := h.deps.Store.Get(r.Context(), tenant, id)
	if err != nil || current.Kind != kind {
		h.writeError(w, ErrNotFound)
		return
	}
	if err := deprovision(r.Context(), h.deps, h.cfg, tenant, id, idem); err != nil {
		h.writeError(w, err)
		return
	}
	h.remember(tenant, clientKey, http.StatusNoContent, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) postGroup(w http.ResponseWriter, r *http.Request) {
	tenant, err := h.tenant(r)
	if err != nil {
		h.writeError(w, err)
		return
	}
	raw, err := readLimited(r)
	if err != nil {
		h.writeError(w, ErrMalformed)
		return
	}
	group, err := ParseGroup(raw)
	if err != nil {
		observe(h.deps, "sync", "invalid", 0)
		h.writeError(w, err)
		return
	}
	principal, err := syncGroup(r.Context(), h.deps, tenant, group)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeResource(w, principal, http.StatusCreated, tenant, r.Header.Get("Idempotency-Key"))
}

func (h *handler) tenant(r *http.Request) (string, error) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		return "", ErrUnauthenticated
	}
	if h.deps.Secrets == nil {
		return "", ErrUnauthenticated
	}
	raw, err := h.deps.Secrets.Get(r.Context(), BearerSecretName(token))
	if err != nil || !uuidV7.MatchString(string(raw)) {
		return "", ErrUnauthenticated
	}
	return string(raw), nil
}

func bearerToken(header string) (string, bool) {
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" || strings.Contains(token, " ") {
		return "", false
	}
	return token, true
}

func readLimited(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, ErrMalformed
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 {
		return nil, ErrMalformed
	}
	return raw, nil
}

func (h *handler) writeResource(w http.ResponseWriter, principal Principal, status int, tenant, idem string) {
	var payload any
	if principal.Kind == "group" {
		members := make([]map[string]string, 0, len(principal.Members))
		for _, member := range principal.Members {
			members = append(members, map[string]string{"value": member, "type": "User"})
		}
		payload = map[string]any{
			"schemas": []string{schemaGroup}, "id": principal.ID, "externalId": principal.ExternalID,
			"displayName": principal.DisplayName, "members": members,
		}
	} else {
		payload = map[string]any{
			"schemas": []string{schemaUser}, "id": principal.ID, "externalId": principal.ExternalID,
			"userName": principal.UserName, "active": principal.Active,
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		h.writeError(w, ErrUnavailable)
		return
	}
	h.remember(tenant, idem, status, body)
	w.Header().Set("Content-Type", "application/scim+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h *handler) writeError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	code := "ERROR_CODE_V1_UNAVAILABLE"
	message := "unavailable"
	switch {
	case errors.Is(err, ErrMalformed):
		status = http.StatusBadRequest
		code = "ERROR_CODE_V1_INVALID_ARGUMENT"
		message = "invalid schema"
	case errors.Is(err, ErrUnauthenticated):
		status = http.StatusUnauthorized
		code = "ERROR_CODE_V1_UNAUTHENTICATED"
		message = "authentication required"
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDisabled):
		status = http.StatusNotFound
		code = "ERROR_CODE_V1_NOT_FOUND"
		message = "not found"
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		code = "ERROR_CODE_V1_ALREADY_EXISTS"
		message = "already exists"
	}
	id, idErr := newUUIDv7(time.Now().UTC())
	if idErr != nil {
		http.Error(w, "unavailable", status)
		return
	}
	body, err := json.Marshal(map[string]string{"code": code, "message": message, "request_id": id})
	if err != nil {
		http.Error(w, "unavailable", status)
		return
	}
	if _, err := contracts.ParseErrorJSON(body); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h *handler) replay(tenant, idem string) (int, []byte, bool) {
	if idem == "" {
		return 0, nil, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	item, ok := h.idem[tenant+"\x00"+idem]
	if !ok {
		return 0, nil, false
	}
	return item.status, append([]byte(nil), item.body...), true
}

func (h *handler) remember(tenant, idem string, status int, body []byte) {
	if idem == "" || status >= 500 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.idem[tenant+"\x00"+idem] = cached{status: status, body: append([]byte(nil), body...)}
}

func (h *handler) writeCached(w http.ResponseWriter, status int, body []byte) {
	if len(body) == 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
