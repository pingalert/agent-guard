package scim

import (
	"context"
	"crypto/sha256"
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

// SessionRevoker finds and ends login sessions by what the sessions hold. An error means that some may be missing, or
// still live.
type SessionRevoker interface {
	Find(ctx context.Context, tenantID string, match func(LiveSession) bool) ([]LiveSession, error)
	End(ctx context.Context, tenantID string, sessions []LiveSession) (int, error)
}

type AuditSink interface {
	Record(ctx context.Context, rec AuditRecord) error
	// RecordSessionsEnded records that a change of the principal's names ends so many sessions.
	RecordSessionsEnded(ctx context.Context, tenantID, principalID string, sessions int) error
	// Uncovered returns those of logins that no cascade of the principal's latest deactivation covers yet.
	Uncovered(ctx context.Context, tenantID, principalID string, logins []string) ([]string, error)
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
	// Synced, when set, is told of every SCIM request answered 2xx (identity health, console P0-7). Only an
	// authenticated request can be answered 2xx.
	Synced func(ctx context.Context)
}

type handler struct {
	cfg  Config
	deps Deps
	mu   sync.Mutex
	idem map[string][]byte // the answer to a POST that created a user, by replayKey
}

func NewHandler(cfg Config, deps Deps) http.Handler {
	h := &handler{cfg: cfg, deps: deps, idem: map[string][]byte{}}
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
	if deps.Synced == nil {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		mux.ServeHTTP(sw, r)
		if sw.status >= 200 && sw.status < 300 {
			deps.Synced(r.Context())
		}
	})
}

// statusWriter keeps the status a handler answered (200 when it wrote a body without one).
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (h *handler) postUser(w http.ResponseWriter, r *http.Request) {
	q, user, err := h.user(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	if body, ok := h.replay(q); ok {
		writeBody(w, http.StatusCreated, body)
		return
	}
	principal, err := q.syncUser(r.Context(), user, "")
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	h.remember(q, h.writeResource(w, principal, http.StatusCreated))
}

func (h *handler) putUser(w http.ResponseWriter, r *http.Request) {
	q, user, err := h.user(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	principal, err := q.syncUser(r.Context(), user, r.PathValue("id"))
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	h.writeResource(w, principal, http.StatusOK)
}

// user opens a request whose body is a whole User.
func (h *handler) user(r *http.Request) (*request, User, error) {
	q, raw, err := h.open(r)
	if err != nil {
		return q, User{}, err
	}
	user, err := ParseUser(raw)
	q.off = err == nil && !user.Active
	return q, user, err
}

func (h *handler) patchUser(w http.ResponseWriter, r *http.Request) {
	q, raw, err := h.open(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	patch, err := ParsePatch(raw)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	q.off = patch.ActiveSet && !patch.Active
	current, err := find(r.Context(), h.deps, q.tenant, r.PathValue("id"), "user")
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	next := current
	if patch.ActiveSet {
		next.Active = patch.Active
	}
	if patch.UserName != "" {
		next.UserName = patch.UserName
	}
	if patch.ExternalID != "" {
		next.ExternalID = patch.ExternalID
	}
	next.DisplayName = syncedName(current, next, patch.DisplayName)
	principal, err := q.change(r.Context(), current, next)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	h.writeResource(w, principal, http.StatusOK)
}

func (h *handler) getUser(w http.ResponseWriter, r *http.Request) {
	h.get(w, r, "user")
}

func (h *handler) getGroup(w http.ResponseWriter, r *http.Request) {
	h.get(w, r, "group")
}

func (h *handler) get(w http.ResponseWriter, r *http.Request, kind string) {
	q, err := h.request(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	principal, err := find(r.Context(), h.deps, q.tenant, r.PathValue("id"), kind)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	h.writeResource(w, principal, http.StatusOK)
}

func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	h.delete(w, r, "user")
}

func (h *handler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	h.delete(w, r, "group")
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, kind string) {
	q, err := h.request(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	// A DELETE is never answered from the replay cache, whatever Idempotency-Key it carries: the person may have been
	// activated since. A deprovision can be repeated.
	principal, err := find(r.Context(), h.deps, q.tenant, r.PathValue("id"), kind)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	if _, err := q.deprovision(r.Context(), principal, principal); err != nil {
		h.fail(w, r, q, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) postGroup(w http.ResponseWriter, r *http.Request) {
	q, raw, err := h.open(r)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	group, err := ParseGroup(raw)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	principal, err := q.syncGroup(r.Context(), group)
	if err != nil {
		h.fail(w, r, q, err)
		return
	}
	h.writeResource(w, principal, http.StatusCreated)
}

// request opens a request: its bearer names the tenant.
func (h *handler) request(r *http.Request) (*request, error) {
	tenant, err := h.tenant(r)
	return &request{deps: h.deps, cfg: h.cfg, tenant: tenant, idem: r.Header.Get("Idempotency-Key"), off: r.Method == http.MethodDelete}, err
}

// open is request with the body.
func (h *handler) open(r *http.Request) (*request, []byte, error) {
	q, err := h.request(r)
	if err != nil {
		return q, nil, err
	}
	raw, err := readLimited(r)
	q.body = sha256.Sum256(raw)
	return q, raw, err
}

// fail answers err. It counts the request once, so that an operator sees every deactivation that did not happen, and the
// sessions that ended before the failure. A read that finds nothing and a bearer that is refused are not counted here.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, q *request, err error) {
	kind, result := "sync", "unavailable"
	if q.off {
		kind = "deprovision"
	}
	switch {
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrNotFound):
		result = "invalid"
	case errors.Is(err, ErrConflict):
		result = "conflict"
	}
	if !errors.Is(err, ErrUnauthenticated) && (r.Method != http.MethodGet || result == "unavailable") {
		q.done(kind, result)
	}
	h.writeError(w, err)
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
	if errors.Is(err, ErrUnavailable) {
		return "", ErrUnavailable // nobody can tell whether the bearer is good: the provider tries again
	}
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

// writeResource answers principal and returns the body, nil when there is none.
func (h *handler) writeResource(w http.ResponseWriter, principal Principal, status int) []byte {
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
		return nil
	}
	writeBody(w, status, body)
	return body
}

func writeBody(w http.ResponseWriter, status int, body []byte) {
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
		var refused badRequest
		if errors.As(err, &refused) {
			message = refused.Error()
		}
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

// replayKey is the POST of a user that a client's Idempotency-Key stands for: the same body in the same tenant. It is ""
// without a key, and for a person who is to be inactive: a request that ends access is always carried out.
func replayKey(q *request) string {
	if q.idem == "" || q.off {
		return ""
	}
	return strings.Join([]string{q.tenant, q.idem, string(q.body[:])}, "\x00")
}

func (h *handler) replay(q *request) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	body, ok := h.idem[replayKey(q)]
	return body, ok
}

func (h *handler) remember(q *request, body []byte) {
	key := replayKey(q)
	if key == "" || body == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.idem[key] = body
}
