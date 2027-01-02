package identity

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"time"
)

const (
	sessionCookie = "ag_session"
	csrfCookie    = "ag_csrf"
)

func NewHandler(cfg Config, deps Deps) http.Handler {
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 15 * time.Minute
	}
	if cfg.AbsoluteTTL <= 0 {
		cfg.AbsoluteTTL = 8 * time.Hour
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = 10 * time.Minute
	}
	if cfg.IssuerName == "" {
		cfg.IssuerName = "local"
	}
	svc := &service{cfg: cfg, deps: deps}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", svc.login)
	mux.HandleFunc("GET /auth/callback", svc.callback)
	mux.HandleFunc("POST /auth/callback", svc.callback)
	mux.HandleFunc("POST /auth/logout", svc.logoutHTTP)
	mux.HandleFunc("GET /auth/session", svc.sessionHTTP)
	// Console P0-2: the caller's own sessions (sessions_http.go).
	mux.HandleFunc("GET /auth/sessions", svc.listSessionsHTTP)
	mux.HandleFunc("DELETE /auth/sessions/{ref}", svc.revokeSessionHTTP)
	mux.HandleFunc("POST /auth/sessions/revoke-all", svc.revokeAllSessionsHTTP)
	return mux
}

func (s *service) login(w http.ResponseWriter, r *http.Request) {
	location, err := s.begin(r.Context(), r.URL.Query().Get("protocol"), r.URL.Query().Get("return"))
	if err != nil {
		writeAuthError(w, err)
		return
	}
	http.Redirect(w, r, location, http.StatusFound) // #nosec G710 -- location is the configured IdP endpoint (OIDC discovery is same-origin-checked against the configured issuer; SAML SSOURL is config); protocol only selects oidc|saml; see TestLoginRedirectsOnlyToConfiguredIdP
}

func (s *service) callback(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	discardTenant(r)
	sessionID := ""
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		sessionID = cookie.Value
	}
	state := first(r.URL.Query().Get("state"), r.Form.Get("state"), r.Form.Get("RelayState"))
	session, returnPath, err := s.complete(r.Context(), callbackInput{
		Code: first(r.URL.Query().Get("code"), r.Form.Get("code")), State: state,
		SAMLResponse: r.Form.Get("SAMLResponse"), RelayState: r.Form.Get("RelayState"), SessionID: sessionID,
		UserAgent: r.UserAgent(),
		IdPError:  first(r.URL.Query().Get("error"), r.Form.Get("error")),
	})
	if errors.Is(err, ErrUnavailable) {
		// The login state is used up, so a reload cannot work, and the provider may be fine.
		writeErrorV1(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "sign-in is unavailable: start again from the sign-in page")
		return
	}
	if err != nil {
		writeAuthError(w, err)
		return
	}
	setCookies(w, session, int(s.cfg.AbsoluteTTL.Seconds()))
	// The page to return to comes only from the stored login state; a return parameter on the callback is ignored.
	http.Redirect(w, r, s.cfg.PublicBase()+returnPath, http.StatusFound)
}

func (s *service) logoutHTTP(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	id := ""
	if err == nil {
		id = cookie.Value
	}
	if err := s.logout(r.Context(), id, r.Header.Get("X-CSRF-Token"), r.Header.Get("Idempotency-Key")); err != nil {
		writeAuthError(w, err)
		return
	}
	clearCookie(w, sessionCookie)
	clearCookie(w, csrfCookie)
	w.WriteHeader(http.StatusNoContent)
}

func (s *service) sessionHTTP(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		writeAuthError(w, ErrUnauthenticated)
		return
	}
	session, err := s.currentSession(r.Context(), cookie.Value, IsPassive(r))
	if err != nil {
		writeAuthError(w, err)
		return
	}
	if !s.admit(w, r, session) {
		return
	}
	role := ""
	if s.cfg.RoleOf != nil {
		resolved, ok, err := s.cfg.RoleOf(r.Context(), session.TenantID, session.Groups)
		if err != nil {
			writeAuthError(w, ErrUnavailable)
			return
		}
		if ok {
			role = resolved
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	capabilities := []string{}
	if role != "" && s.cfg.CapabilitiesOf != nil {
		capabilities = append(capabilities, s.cfg.CapabilitiesOf(role)...)
		sort.Strings(capabilities)
	}
	body := map[string]any{
		"tenant_id": session.TenantID, "principal_id": session.PrincipalID, "role": role, "display_name": session.DisplayName,
		"capabilities": capabilities, "bootstrap_admin": s.cfg.BootstrapAdmin != nil && s.cfg.BootstrapAdmin(session.Groups),
		// Console P0-1: when the session ends if idle, and at the latest (RFC 3339, UTC, whole seconds).
		"idle_expires_at":     session.IdleExpiry.UTC().Format(time.RFC3339),
		"absolute_expires_at": session.AbsoluteExpiry.UTC().Format(time.RFC3339),
	}
	if s.cfg.TenantName != nil {
		if name := s.cfg.TenantName(r.Context(), session.TenantID); name != "" {
			body["tenant_name"] = name
		}
	}
	// The caller's own sign-in name (omitted when the IdP sent none) and the groups claim of this
	// session, sorted, so the setup checklist can show which claims arrived. Never another person's.
	if session.UserName != "" {
		body["user_name"] = session.UserName
	}
	body["groups"] = sessionGroups(session.Groups)
	_ = json.NewEncoder(w).Encode(body)
}

// sessionGroups is a sorted copy of a session's groups claim, [] when it carried none; the session is not changed.
func sessionGroups(groups []string) []string {
	out := append([]string{}, groups...)
	sort.Strings(out)
	return out
}

// admit applies Config.Admit (the SCIM login gate) to a resolved session and writes the refusal: ErrUnavailable
// answers 503 and keeps the session; any other error answers 401 and clears both session cookies. It reports whether
// the request may go on.
func (s *service) admit(w http.ResponseWriter, r *http.Request, session Session) bool {
	if s.cfg.Admit != nil {
		if err := s.cfg.Admit(r.Context(), session); err != nil {
			if errors.Is(err, ErrUnavailable) {
				writeAuthError(w, ErrUnavailable)
				return false
			}
			clearCookie(w, sessionCookie)
			clearCookie(w, csrfCookie)
			writeAuthError(w, ErrUnauthenticated)
			return false
		}
	}
	return true
}

func discardTenant(r *http.Request) {
	if r.Body != nil && r.Header.Get("Content-Type") == "application/json" {
		var body struct {
			TenantID string `json:"tenant_id"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(raw, &body)
		_ = body.TenantID
	}
	_ = r.Form.Get("tenant_id")
	_ = r.URL.Query().Get("tenant_id")
}

func setCookies(w http.ResponseWriter, session Session, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: session.ID, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: session.CSRF, Path: "/", MaxAge: maxAge, Secure: true, SameSite: http.SameSiteLaxMode})
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: name == sessionCookie, SameSite: http.SameSiteLaxMode})
}

func writeAuthError(w http.ResponseWriter, err error) {
	status := http.StatusUnauthorized
	code := "ERROR_CODE_V1_UNAUTHENTICATED"
	message := "authentication required"
	switch {
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		code = "ERROR_CODE_V1_PERMISSION_DENIED"
		message = "csrf required"
	case errors.Is(err, ErrUnavailable):
		status = http.StatusServiceUnavailable
		code = "ERROR_CODE_V1_UNAVAILABLE"
		message = "identity provider unavailable"
	}
	writeErrorV1(w, status, code, message)
}

// writeErrorV1 writes the ErrorV1 shape (code, message, request_id) with a fixed message: no request input is ever
// echoed.
func writeErrorV1(w http.ResponseWriter, status int, code, message string) {
	id, idErr := newUUIDv7(time.Now().UTC())
	if idErr != nil {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message, "request_id": id})
}

func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
