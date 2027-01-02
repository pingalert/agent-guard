package main

// Request authentication for the human listener (spec §1). The chain is fixed:
//
//	authenticate (401) -> bridge (tenant, actors) -> middleware.Pack (404) -> CSRF (403) -> module
//
// authenticate resolves exactly one identity per request: a P0 session (ag_session cookie),
// an allowlisted platform service (JWT-SVID, service_identity.go) or, only in
// CONTROL_API_MODE=local with CONTROL_API_MOCK_AUTH=enabled, the local mock headers. It never
// invents an identity: no valid credential is a 401 written here.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	sessionCookie = "ag_session"
	csrfHeader    = "X-CSRF-Token"
)

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// verified is the one identity a request carries after authenticate.
type verified struct {
	TenantID      string
	PrincipalID   string
	Role          string
	PrincipalType platformv1.PrincipalTypeV1
	// CSRF is the session's token (human sessions only); unsafe methods must echo it.
	CSRF string
	// Subject is the session's IdP subject (human sessions only; empty for a mock, service or agent identity):
	// binding.Covers matches the caller's SCIM user by external_id = Subject.
	Subject string
	// UserName is the session's login name (human sessions only). It reaches hitl.Actor alone, where it finds the
	// directory entries of an approver; it never gives a role and binding.Covers does not see it.
	UserName string
	// Mock marks the local mock identity (local mode only; no CSRF token exists).
	Mock bool
	// Service is set for an allowlisted workload identity.
	Service *serviceCaller
	// Agent marks an agent principal of the local issuer (local only, agent_identity.go): it
	// holds no role and reaches only the route templates of agentRoutes.
	Agent bool
	// Relay is the service that relayed an agent principal's run start or end (
	// run_relay.go; service listener only); nil for every other identity.
	Relay *serviceCaller
	// BootstrapAdmin marks a session whose groups hold CONTROL_API_BOOTSTRAP_ADMIN_GROUP (console P0-5): only such a
	// session may write first-run setup. Always false for every other identity.
	BootstrapAdmin bool
	// AgentVersionID is the version an agent principal's SVID proves ("" when it proves
	// none): the chat route holds such an agent to the run tokens of that version.
	AgentVersionID string
}

type verifiedKey struct{}

func withVerified(ctx context.Context, v verified) context.Context {
	return context.WithValue(ctx, verifiedKey{}, v)
}

func verifiedFrom(ctx context.Context) (verified, bool) {
	v, ok := ctx.Value(verifiedKey{}).(verified)
	return v, ok
}

// sessionAuth resolves ag_session through the P0 SessionStore and applies the same idle and
// absolute expiry rules as identity's own /auth/session (internal/shared/identity/service.go
// current): an expired session is deleted and refused; a live one slides its idle expiry. A passive read
// (identity.IsPassive: a GET or HEAD with X-AG-Passive: 1, console P0-1) passes the same checks but neither slides
// the idle expiry nor writes the session back.
type sessionAuth struct {
	store identity.SessionStore
	roles rolemap.Resolver // deps.roleResolver(): the tenant's stored mapping; nil resolves no session
	// bootstrapGroup is CONTROL_API_BOOTSTRAP_ADMIN_GROUP on the human listener (verified.BootstrapAdmin); "" marks nobody.
	bootstrapGroup string
	idleTTL        time.Duration
	now            func() time.Time
	// installTenant is CONTROL_API_INSTALL_TENANT_ID ("" when unset): a session or mock identity of any other
	// tenant is refused, and the session deleted.
	installTenant string
}

const defaultIdleTTL = 30 * time.Minute

// resolve returns the cookie's live session, errNoIdentity when there is none (no cookie, unknown, malformed,
// expired, wrong shape), or errSessionUnavailable when the session store cannot answer (: 503, the session
// kept, nothing deleted).
func (a sessionAuth) resolve(ctx context.Context, r *http.Request) (identity.Session, error) {
	if a.store == nil {
		return identity.Session{}, errNoIdentity
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" || len(cookie.Value) > 256 {
		return identity.Session{}, errNoIdentity
	}
	session, err := a.store.GetSession(ctx, cookie.Value)
	if err != nil {
		return identity.Session{}, sessionStoreFailure(err)
	}
	if session.ID != cookie.Value {
		return identity.Session{}, errNoIdentity
	}
	now := a.clock()
	if !now.Before(session.AbsoluteExpiry) || !now.Before(session.IdleExpiry) {
		_ = a.store.DeleteSession(ctx, session.ID)
		return identity.Session{}, errNoIdentity
	}
	if !uuidV7.MatchString(session.TenantID) || !uuidV7.MatchString(session.PrincipalID) || session.CSRF == "" {
		return identity.Session{}, errNoIdentity
	}
	if a.installTenant != "" && session.TenantID != a.installTenant {
		_ = a.store.DeleteSession(ctx, session.ID)
		return identity.Session{}, errNoIdentity
	}
	if identity.IsPassive(r) {
		return session, nil
	}
	session.LastSeenAt = now
	idle := a.idleTTL
	if idle <= 0 {
		idle = defaultIdleTTL
	}
	session.IdleExpiry = now.Add(idle)
	if session.IdleExpiry.After(session.AbsoluteExpiry) {
		session.IdleExpiry = session.AbsoluteExpiry
	}
	// RefreshSession, never PutSession: a session revoked since the GET above stays revoked (console P0-2;
	// identity.ErrSessionGone is errNoIdentity).
	if err = a.store.RefreshSession(ctx, session, session.AbsoluteExpiry.Sub(now)); err != nil {
		return identity.Session{}, sessionStoreFailure(err)
	}
	return session, nil
}

// sessionStoreFailure is resolve's answer to a session-store error: an outage (identity.ErrUnavailable) is
// errSessionUnavailable; anything else (not found, a malformed record) is errNoIdentity.
func sessionStoreFailure(err error) error {
	if errors.Is(err, identity.ErrUnavailable) {
		return errSessionUnavailable
	}
	return errNoIdentity
}

// sessionResolver is the request path's session resolver with the install's idle timeout
// (CONTROL_API_SESSION_IDLE_TTL, console P0-1). Every authenticator of this binary is built with it.
func (d *deps) sessionResolver() sessionAuth {
	return sessionAuth{store: d.sessions, roles: d.roleResolver(), idleTTL: d.cfg.sessionIdleTTL, bootstrapGroup: d.cfg.bootstrapAdminGroup,
		installTenant: d.cfg.installTenantID}
}

func (a sessionAuth) clock() time.Time {
	if a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

// authenticator is the first link of the human chain.
type authenticator struct {
	sessions sessionAuth
	services *serviceVerifier // nil: no workload identity configured
	// agents verifies agent bearers of the local issuer (nil unless configured, local only).
	// It never coexists with services: with both set every bearer is refused.
	agents *agentVerifier
	local  bool
	// bearer: the plaintext JWT-SVID path is honored (CONTROL_API_ENVIRONMENT explicitly
	// local or ci). Otherwise every Authorization header is 401 and counted ((iii)).
	bearer           bool
	plaintextRefused *prometheus.CounterVec // by credential: service, agent (agent_identity.go)
	// gate refuses a session whose principal SCIM deactivated (nil unless CONTROL_API_SCIM is
	// enabled). refusals counts control_api_scim_login_refusals_total.
	gate     loginGate
	refusals *prometheus.CounterVec
}

// csrfCookie is the CSRF cookie identity's /auth handlers set beside ag_session.
const csrfCookie = "ag_csrf"

var (
	errNoIdentity      = errors.New("no verified identity")
	errGateRefused     = errors.New("session principal deprovisioned")
	errGateUnavailable = errors.New("login gate unavailable")
	// errSessionUnavailable: the session store could not answer (console P0-1): 503 on every method.
	errSessionUnavailable = errors.New("session store unavailable")
	errRoleUnavailable    = errors.New("role mapping unavailable")
)

// Local mock identity headers (the existing local preview contract, cx_audit_register.go).
func (a authenticator) mock(r *http.Request) (verified, bool) {
	if !a.local {
		return verified{}, false
	}
	tenant, principal, role := r.Header.Get(localTenantHeader), r.Header.Get(localPrincipalHeader), r.Header.Get(localRoleHeader)
	if !uuidV7.MatchString(tenant) || !uuidV7.MatchString(principal) || !rbacRoles[role] {
		return verified{}, false
	}
	if a.sessions.installTenant != "" && tenant != a.sessions.installTenant {
		return verified{}, false
	}
	return verified{TenantID: tenant, PrincipalID: principal, Role: role, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, Mock: true}, true
}

// identify returns the request's single verified identity.
func (a authenticator) identify(r *http.Request) (verified, bool) {
	v, err := a.authenticate(r)
	return v, err == nil
}

// authenticate is identify with the reason: errNoIdentity (401), or, on the session path with
// a gate, errGateRefused (401, cookies cleared) or errGateUnavailable (503); errRoleUnavailable (503) when the
// tenant's role mapping cannot be read.
func (a authenticator) authenticate(r *http.Request) (verified, error) {
	// the relay's agent header is honoured on the service listener's run routes only.
	if len(r.Header.Values(serviceAgentHeader)) > 0 {
		return verified{}, errNoIdentity
	}
	if r.Header.Get("Authorization") != "" {
		// A bearer credential is only ever a workload identity; it is never combined with a
		// session or mock header. Over this plain-HTTP listener it is development-only.
		if !a.bearer {
			if a.plaintextRefused != nil {
				a.plaintextRefused.WithLabelValues(bearerRefusedService).Inc()
			}
			return verified{}, errNoIdentity
		}
		if a.agents != nil {
			if a.services != nil {
				return verified{}, a.agentRefused()
			}
			return a.agentFound(a.agents.identify(r))
		}
		if a.services == nil {
			return verified{}, errNoIdentity
		}
		return found(a.services.identify(r))
	}
	session, err := a.sessions.resolve(r.Context(), r)
	if errors.Is(err, errSessionUnavailable) {
		return verified{}, err
	}
	if err == nil {
		if a.sessions.roles == nil {
			return verified{}, errNoIdentity
		}
		role, ok, err := a.sessions.roles.Resolve(r.Context(), session.TenantID, session.Groups)
		if err != nil {
			slog.Warn("role_mapping.unavailable", "path", "request") // 503; no ids
			return verified{}, errRoleUnavailable
		}
		if !ok {
			return verified{}, errNoIdentity
		}
		if a.gate != nil {
			if err := a.checkGate(r.Context(), session); err != nil {
				return verified{}, err
			}
		}
		return verified{TenantID: session.TenantID, PrincipalID: session.PrincipalID, Role: role,
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, CSRF: session.CSRF, Subject: session.Subject, UserName: session.UserName,
			BootstrapAdmin: rolemap.IsBootstrapAdmin(session.Groups, a.sessions.bootstrapGroup)}, nil
	}
	return found(a.mock(r))
}

func found(v verified, ok bool) (verified, error) {
	if !ok {
		return verified{}, errNoIdentity
	}
	return v, nil
}

// checkGate applies the SCIM login gate to a verified session: a store
// error is 503 and keeps the session; a deprovisioned principal's session is deleted, the
// refusal audited (a failure is counted, never admits) and the request refused.
func (a authenticator) checkGate(ctx context.Context, session identity.Session) error {
	refused, match, err := a.gate.Deprovisioned(ctx, session)
	if err != nil {
		countRefusal(a.refusals, "unavailable")
		return errGateUnavailable
	}
	if !refused {
		return nil
	}
	_ = a.sessions.store.DeleteSession(ctx, session.ID)
	countRefusal(a.refusals, "refused")
	if err := a.gate.RecordRefusal(ctx, session, match); err != nil {
		countRefusal(a.refusals, "audit_failed")
	}
	return errGateRefused
}

// clearSessionCookies expires both session cookies with the attributes identity's /auth
// handlers set them with (internal/shared/identity/http.go).
func clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{sessionCookie, csrfCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: name == sessionCookie, SameSite: http.SameSiteLaxMode}) // #nosec G124 -- an empty, expiring deletion cookie; ag_csrf is the double-submit token identity sets without HttpOnly
	}
}

// Authenticate writes 401 for a request without a valid identity, and 503 when the login gate
// or the session store cannot decide, or the role mapping cannot be read.
func (a authenticator) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, err := a.authenticate(r)
		switch {
		case errors.Is(err, errGateUnavailable), errors.Is(err, errSessionUnavailable), errors.Is(err, errRoleUnavailable):
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		case errors.Is(err, errGateRefused):
			clearSessionCookies(w)
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		case err != nil:
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(withVerified(r.Context(), v)))
	})
}

// csrfGuard enforces X-CSRF-Token == Session.CSRF on unsafe methods (constant-time). It runs
// after Pack, so a disabled pack stays an indistinguishable 404. Services and agents carry no
// cookie (bearer only: an agent bearer that arrives with a session cookie is not an identity)
// and the mock identity exists only in local mode, so none of them has a token.
func csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		v, _ := verifiedFrom(r.Context())
		if v.Service == nil && !v.Mock && !v.Agent {
			got := r.Header.Get(csrfHeader)
			if v.CSRF == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(v.CSRF)) != 1 {
				writeError(w, r, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// writeError is the ErrorV1 shape middleware.Pack writes (code, message, request_id), so an
// unknown route and a disabled pack are indistinguishable apart from the request ID.
func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	requestID := ""
	if r != nil {
		if b, ok := bridgedFrom(r.Context()); ok {
			requestID = b.RequestID
		}
	}
	if requestID == "" {
		requestID = randomUUIDv7()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message, "request_id": requestID})
}

// randomUUIDv7 mirrors middleware.writeError's request-id construction.
func randomUUIDv7() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "00000000-0000-7000-8000-000000000000"
	}
	millis := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		id[i] = byte(millis)
		millis >>= 8
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
