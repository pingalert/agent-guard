package identity

// Session records and the session routes (console P0-2, P0-3).
//
//	GET    /auth/sessions                        the caller's live sessions: {items: [SessionView]}
//	DELETE /auth/sessions/{ref}                  end one of them (X-CSRF-Token, Idempotency-Key): 204, 404 when not the caller's
//	POST   /auth/sessions/revoke-all             end every stored one, the current one last (X-CSRF-Token, Idempotency-Key): 204
//	GET    /v1/principals/{id}/sessions          session.manage: a person's live sessions
//	POST   /v1/principals/{id}/sessions/revoke   session.manage: end every stored one ({reason}, Idempotency-Key): {revoked: n}
//
// A session is named outside the server only by its ref (SessionRef): the id is the cookie's bearer secret and never
// leaves the server, and SessionView is the only shape a route returns. The /auth routes are served by NewHandler on
// the public chain and authenticate the cookie themselves exactly as GET /auth/session does (both expiries, the idle
// slide unless passive, Config.Admit), then check the CSRF token and the Idempotency-Key on a write. The admin routes
// are NewPrincipalSessionsHandler's, mounted behind the human chain (authenticate, bridge, CSRF): the tenant and the
// caller come only from that chain, and session.manage is checked before any input is read. Every ended session is
// audited (outcome session_revoked, with its ref) before it is deleted. Lists read ListSessions (capped at
// maxPrincipalSessions); revokes read EachSession (uncapped) and stop at the first failure, so a retry progresses.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Capabilities a session_revoked audit record names: the caller's own session (self routes) or another
// person's (admin routes, rbac.SessionManage).
const (
	capabilitySessionRevoke = "session.revoke"
	capabilitySessionManage = rbac.SessionManage
)

// maxReason is the longest admin revoke reason, in characters; maxRevokeBody bounds its request body;
// maxCookieLen is the longest session cookie value looked up (as the human chain's resolver).
const (
	maxReason     = 500
	maxRevokeBody = 4 << 10
	maxCookieLen  = 256
)

// ErrSessionsUnresolvable is a PrincipalResolver's answer when it cannot tell whether the person has sessions (no
// OIDC issuer configured, or no SCIM externalId): both admin routes answer 412 (console P0-2).
var ErrSessionsUnresolvable = errors.New("sessions not resolvable")

var (
	sessionRefPattern     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	idempotencyKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
)

// PrincipalSessionsRoutes are the patterns NewPrincipalSessionsHandler serves; cmd/control-api mounts them on the
// human chain with no pack (core identity).
var PrincipalSessionsRoutes = []string{"GET /v1/principals/{id}/sessions", "POST /v1/principals/{id}/sessions/revoke"}

// SessionRef names a session outside the server (console P0-2): the first 32 hex characters of SHA-256(id).
func SessionRef(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:32]
}

// SessionView is the only shape a session route returns (console P0-2): never the id, the CSRF token, the groups or
// the IdP subject. Times are UTC, whole seconds.
type SessionView struct {
	Ref               string    `json:"ref"`
	CreatedAt         time.Time `json:"created_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	IdleExpiresAt     time.Time `json:"idle_expires_at"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
	Browser           string    `json:"browser"`
	Current           bool      `json:"current"`
}

// sessionList is the body of both list routes.
type sessionList struct {
	Items []SessionView `json:"items"`
}

// PrincipalResolver resolves the {id} of the admin routes, a SCIM user principal of tenantID, to the login principal
// its sessions are kept under. found is false for an unknown id, another tenant's principal or a group; login is ""
// when the lookup ran and found no recorded login (never signed in), so no session can exist;
// ErrSessionsUnresolvable when the lookup cannot run (412); any other error is a store failure (503).
type PrincipalResolver func(ctx context.Context, tenantID, principalID string) (login string, found bool, err error)

func wholeSecondUTC(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

// live reports whether session is within both expiries at now.
func live(session Session, now time.Time) bool {
	return now.Before(session.AbsoluteExpiry) && now.Before(session.IdleExpiry)
}

// liveSessions keeps the sessions live at now, newest first (then by ref).
func liveSessions(sessions []Session, now time.Time) []Session {
	out := []Session{}
	for _, session := range sessions {
		if live(session, now) {
			out = append(out, session)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return SessionRef(out[i].ID) < SessionRef(out[j].ID)
	})
	return out
}

// viewOf is session's SessionView; current is the caller's own session id ("" on the admin routes).
func viewOf(session Session, current string) SessionView {
	lastSeen := session.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = session.CreatedAt
	}
	browser := session.Browser
	if browser == "" {
		browser = BrowserOther
	}
	return SessionView{Ref: SessionRef(session.ID), CreatedAt: wholeSecondUTC(session.CreatedAt), LastSeenAt: wholeSecondUTC(lastSeen),
		IdleExpiresAt: wholeSecondUTC(session.IdleExpiry), AbsoluteExpiresAt: wholeSecondUTC(session.AbsoluteExpiry),
		Browser: browser, Current: current != "" && session.ID == current}
}

func viewsOf(sessions []Session, current string) sessionList {
	list := sessionList{Items: []SessionView{}}
	for _, session := range sessions {
		list.Items = append(list.Items, viewOf(session, current))
	}
	return list
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeNotFound(w http.ResponseWriter) {
	writeErrorV1(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

func writeInvalid(w http.ResponseWriter) {
	writeErrorV1(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
}

func writeUnavailable(w http.ResponseWriter) {
	writeErrorV1(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
}

// writeListError answers a list failure: 503 either way; over maxPrincipalSessions it also logs
// session.list_over_cap, so the bound is told apart from an outage.
func writeListError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrSessionLimit) {
		slog.Warn("session.list_over_cap", "cap", maxPrincipalSessions)
	}
	writeUnavailable(w)
}

// validIdempotencyKey: 1 to 200 characters of [a-zA-Z0-9._:/-].
func validIdempotencyKey(key string) bool { return idempotencyKeyPattern.MatchString(key) }

// caller authenticates a self route as GET /auth/session does: the cookie's session with both expiries checked
// and the idle expiry slid unless the read is passive (currentSession), then Config.Admit. On a write the
// X-CSRF-Token header must equal the session's token (constant time) and the Idempotency-Key must be well formed.
// Every refusal is written here, before the route reads any other input.
func (s *service) caller(w http.ResponseWriter, r *http.Request, write bool) (Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" || len(cookie.Value) > maxCookieLen {
		writeAuthError(w, ErrUnauthenticated)
		return Session{}, false
	}
	session, err := s.currentSession(r.Context(), cookie.Value, IsPassive(r))
	if err != nil {
		writeAuthError(w, err)
		return Session{}, false
	}
	if !s.admit(w, r, session) {
		return Session{}, false
	}
	if write {
		got := r.Header.Get("X-CSRF-Token")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(session.CSRF)) != 1 {
			writeAuthError(w, ErrForbidden)
			return Session{}, false
		}
		if !validIdempotencyKey(r.Header.Get("Idempotency-Key")) {
			writeInvalid(w)
			return Session{}, false
		}
	}
	return session, true
}

// ownSessions lists the caller's live sessions; the current one is listed even if its index entry is missing. A
// store failure is ErrUnavailable, too many sessions ErrSessionLimit.
func (s *service) ownSessions(ctx context.Context, current Session) ([]Session, error) {
	stored, err := s.deps.Store.ListSessions(ctx, current.TenantID, current.PrincipalID)
	if errors.Is(err, ErrSessionLimit) {
		return nil, ErrSessionLimit
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	found := false
	for _, session := range stored {
		if session.ID == current.ID {
			found = true
		}
	}
	if !found {
		stored = append(stored, current)
	}
	return liveSessions(stored, s.now()), nil
}

// end audits one ended session, then deletes it (audit first: no session ends without its record). Without an
// audit sink nothing is ended (ErrUnavailable).
func (s *service) end(ctx context.Context, session Session, actorID, capability, reason, idem string) error {
	if s.deps.Audit == nil {
		return ErrUnavailable
	}
	if err := s.emitRevoked(ctx, session, actorID, capability, reason, idem+":"+SessionRef(session.ID)); err != nil {
		return ErrUnavailable
	}
	if err := s.deps.Store.DeleteSession(ctx, session.ID); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *service) listSessionsHTTP(w http.ResponseWriter, r *http.Request) {
	session, ok := s.caller(w, r, false)
	if !ok {
		return
	}
	sessions, err := s.ownSessions(r.Context(), session)
	if err != nil {
		writeListError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewsOf(sessions, session.ID))
}

// revokeSessionHTTP ends one of the caller's sessions by ref. A ref that is not one of the caller's live sessions,
// malformed or another principal's, is 404 and ends nothing (Review Focus 1). Ending the current session clears the
// cookies.
func (s *service) revokeSessionHTTP(w http.ResponseWriter, r *http.Request) {
	session, ok := s.caller(w, r, true)
	if !ok {
		return
	}
	ref := r.PathValue("ref")
	if !sessionRefPattern.MatchString(ref) {
		writeNotFound(w)
		return
	}
	sessions, err := s.ownSessions(r.Context(), session)
	if err != nil {
		writeListError(w, err)
		return
	}
	for _, target := range sessions {
		if SessionRef(target.ID) != ref {
			continue
		}
		if err := s.end(r.Context(), target, session.PrincipalID, capabilitySessionRevoke, "", r.Header.Get("Idempotency-Key")); err != nil {
			writeUnavailable(w)
			return
		}
		if target.ID == session.ID {
			clearCookie(w, sessionCookie)
			clearCookie(w, csrfCookie)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Not one of the caller's live sessions (Review Focus 1): nothing is ended.
	writeNotFound(w)
}

// revokeAllSessionsHTTP ends every stored session of the caller (EachSession: uncapped, expired ones included), the
// current one last, then clears the cookies. A failure stops the loop with 503 and the current session still usable,
// so a retry ends the rest.
func (s *service) revokeAllSessionsHTTP(w http.ResponseWriter, r *http.Request) {
	session, ok := s.caller(w, r, true)
	if !ok {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	err := s.deps.Store.EachSession(r.Context(), session.TenantID, session.PrincipalID, func(each Session) error {
		if each.ID == session.ID {
			return nil
		}
		return s.end(r.Context(), each, session.PrincipalID, capabilitySessionRevoke, "", key)
	})
	if err != nil {
		writeUnavailable(w)
		return
	}
	// The current session is ended last, only once every other one is.
	if err := s.end(r.Context(), session, session.PrincipalID, capabilitySessionRevoke, "", key); err != nil {
		writeUnavailable(w)
		return
	}
	// Every session is ended, the current one included: clear both cookies.
	clearCookie(w, sessionCookie)
	clearCookie(w, csrfCookie)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// NewPrincipalSessionsHandler serves PrincipalSessionsRoutes (console P0-2, P0-3) behind cmd/control-api's human
// chain. The caller needs session.manage (admin, security-lead); {id} is the SCIM principal id of the caller's
// tenant, which resolve maps to the login principal whose sessions are listed or ended. Any other method or path is
// a 404 ErrorV1.
func NewPrincipalSessionsHandler(cfg Config, deps Deps, resolve PrincipalResolver) http.Handler {
	if cfg.IssuerName == "" {
		cfg.IssuerName = "local"
	}
	svc := &service{cfg: cfg, deps: deps}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/principals/{id}/sessions", func(w http.ResponseWriter, r *http.Request) {
		svc.principalSessionsHTTP(w, r, resolve)
	})
	mux.HandleFunc("POST /v1/principals/{id}/sessions/revoke", func(w http.ResponseWriter, r *http.Request) {
		svc.revokePrincipalSessionsHTTP(w, r, resolve)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeNotFound(w) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// manager admits an admin route's caller: a verified identity bound to a tenant (401 otherwise) whose role holds
// session.manage (403 otherwise), and on a write a well-formed Idempotency-Key (400). It runs before any other input
// is read and writes every refusal.
func (s *service) manager(w http.ResponseWriter, r *http.Request, write bool) (tenantID, actorID string, ok bool) {
	scope, scoped := tenancy.FromContext(r.Context())
	role, actor, verified := audit.VerifiedIdentityFrom(r.Context())
	if !scoped || !verified || !uuidV7.MatchString(scope.TenantID) {
		writeAuthError(w, ErrUnauthenticated)
		return "", "", false
	}
	if !rbac.Allowed(role, rbac.SessionManage) {
		writeErrorV1(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		return "", "", false
	}
	if write && !validIdempotencyKey(r.Header.Get("Idempotency-Key")) {
		writeInvalid(w)
		return "", "", false
	}
	return scope.TenantID, actor, true
}

// person resolves {id} to its login principal; it writes 404 for an unknown, foreign or malformed id, 412 when the
// person's sessions cannot be resolved, and 503 when a store cannot answer. login is "" when no login was recorded.
func (s *service) person(w http.ResponseWriter, r *http.Request, tenantID string, resolve PrincipalResolver) (string, bool) {
	id := r.PathValue("id")
	if !uuidV7.MatchString(id) || resolve == nil {
		writeNotFound(w)
		return "", false
	}
	login, found, err := resolve(r.Context(), tenantID, id)
	if errors.Is(err, ErrSessionsUnresolvable) {
		writeErrorV1(w, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "sessions not resolvable")
		return "", false
	}
	if err != nil {
		writeUnavailable(w)
		return "", false
	}
	if !found {
		writeNotFound(w)
		return "", false
	}
	return login, true
}

func (s *service) principalSessionsHTTP(w http.ResponseWriter, r *http.Request, resolve PrincipalResolver) {
	tenantID, _, ok := s.manager(w, r, false)
	if !ok {
		return
	}
	login, ok := s.person(w, r, tenantID, resolve)
	if !ok {
		return
	}
	sessions := []Session{}
	if login != "" {
		stored, err := s.deps.Store.ListSessions(r.Context(), tenantID, login)
		if err != nil {
			writeListError(w, err)
			return
		}
		sessions = liveSessions(stored, s.now())
	}
	writeJSON(w, http.StatusOK, viewsOf(sessions, ""))
}

// revokeRequest is the admin revoke's body: exactly {reason}.
type revokeRequest struct {
	Reason *string `json:"reason"`
}

// validReason: 1 to maxReason characters of valid UTF-8, not only white space, no control (Cc) or format (Cf: bidi,
// zero-width) character and no line or paragraph separator.
func validReason(reason string) bool {
	if !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" || utf8.RuneCountInString(reason) > maxReason {
		return false
	}
	for _, c := range reason {
		if unicode.Is(unicode.Cc, c) || unicode.Is(unicode.Cf, c) || c == '\u2028' || c == '\u2029' {
			return false
		}
	}
	return true
}

// decodeRevoke reads one strict JSON object {reason} of at most maxRevokeBody bytes.
func decodeRevoke(r *http.Request) (string, error) {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxRevokeBody))
	dec.DisallowUnknownFields()
	var in revokeRequest
	if err := dec.Decode(&in); err != nil {
		return "", err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing data")
	}
	if in.Reason == nil || !validReason(*in.Reason) {
		return "", errors.New("reason")
	}
	return *in.Reason, nil
}

// revokePrincipalSessionsHTTP ends every stored session of {id}'s login principal in the caller's tenant
// (EachSession: uncapped, expired ones included) and answers how many it ended. Each is audited (capability
// session.manage, the admin as actor, the reason) before it is deleted; the first failure stops the loop with 503,
// and a retry ends the rest.
func (s *service) revokePrincipalSessionsHTTP(w http.ResponseWriter, r *http.Request, resolve PrincipalResolver) {
	tenantID, actorID, ok := s.manager(w, r, true)
	if !ok {
		return
	}
	reason, err := decodeRevoke(r)
	if err != nil {
		writeInvalid(w)
		return
	}
	login, ok := s.person(w, r, tenantID, resolve)
	if !ok {
		return
	}
	revoked := 0
	if login != "" {
		key := r.Header.Get("Idempotency-Key")
		err := s.deps.Store.EachSession(r.Context(), tenantID, login, func(person Session) error {
			if err := s.end(r.Context(), person, actorID, capabilitySessionManage, reason, key); err != nil {
				return err
			}
			revoked++
			return nil
		})
		if err != nil {
			writeUnavailable(w)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]int{"revoked": revoked})
}
