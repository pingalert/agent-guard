package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type Config struct {
	IssuerName  string
	PublicBase  func() string
	IdleTTL     time.Duration
	AbsoluteTTL time.Duration
	StateTTL    time.Duration
	// RoleOf resolves a session's groups to its one role in its tenant, the same resolution the request
	// path applies; GET /auth/session reports "" when it is nil or resolves no role, and answers 503
	// (keeping the session) when it returns an error.
	RoleOf func(ctx context.Context, tenantID string, groups []string) (string, bool, error)
	// CapabilitiesOf lists what the resolved role may do; GET /auth/session reports the list
	// sorted (empty when it is nil or no role resolved). The UI only gates on it: the API
	// still authorizes every request.
	CapabilitiesOf func(role string) []string
	// Admit, when set, is the deployment's per-request session check (the SCIM login gate in
	// cmd/control-api) applied to GET /auth/session too, so a deprovisioned principal's session
	// is refused there exactly as on every gated route: ErrUnavailable answers 503 and
	// keeps the session; any other error answers 401 and clears both session cookies.
	Admit func(ctx context.Context, session Session) error
	// TenantName returns the tenant's display name (its organization's name); GET /auth/session
	// reports it as tenant_name and omits the field when it is nil or returns "".
	TenantName func(ctx context.Context, tenantID string) string
	// BootstrapAdmin reports whether a session's groups hold the install's bootstrap admin group (console P0-5);
	// GET /auth/session reports it as bootstrap_admin, false when it is nil.
	BootstrapAdmin func(groups []string) bool
	// Tenant decides which tenant a verified sign-in belongs to; nil is ClaimTenant (the token's
	// tenant_id claim). A self-hosted install sets InstallTenant.
	Tenant TenantResolver
}

type Deps struct {
	OIDC  LoginAdapter
	SAML  LoginAdapter
	Store SessionStore
	Clock Clock
	Audit AuditSink
	// Logins, when set, keeps in the database which principal each sign-in identity acts as (login_principals.go);
	// nil leaves it to the session store alone. A sign-in it cannot record is refused (503).
	Logins LoginRecords
	// LoginRecorded, when set, counts each sign-in that reached Logins, by one of LoginRecordResults.
	LoginRecorded func(result string)
	// Health, when set, lets a completed sign-in record whether a person signing in while setup is open is a
	// bootstrap admin (console P0-7); the other health facts are recorded without it.
	Health *HealthHooks
}

type service struct {
	cfg  Config
	deps Deps
}

func (s *service) now() time.Time {
	if s.deps.Clock == nil {
		return time.Now().UTC()
	}
	return s.deps.Clock.Now().UTC()
}

func (s *service) adapter(protocol string) (LoginAdapter, error) {
	switch protocol {
	case "", "oidc":
		if s.deps.OIDC == nil {
			return nil, ErrUnavailable
		}
		return s.deps.OIDC, nil
	case "saml":
		if s.deps.SAML == nil {
			return nil, ErrUnavailable
		}
		return s.deps.SAML, nil
	default:
		return nil, ErrUnauthenticated
	}
}

// begin starts a sign-in and stores its login state under the state token (OIDC state, SAML RelayState), with
// returnPath as SafeReturnPath leaves it: the callback reads the page to return to only from there.
func (s *service) begin(ctx context.Context, protocol, returnPath string) (string, error) {
	if protocol == "" {
		protocol = "oidc"
	}
	adapter, err := s.adapter(protocol)
	if err != nil {
		return "", err
	}
	state, err := randomToken()
	if err != nil {
		return "", ErrUnavailable
	}
	nonce, err := randomToken()
	if err != nil {
		return "", ErrUnavailable
	}
	redirectURI := s.cfg.PublicBase() + "/auth/callback"
	started, err := adapter.Begin(state, nonce, redirectURI)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return "", ErrUnauthenticated
		}
		return "", ErrUnavailable
	}
	pending := Pending{Nonce: nonce, RedirectURI: redirectURI, Protocol: protocol, ExpiresAt: s.now().Add(s.cfg.StateTTL), Verifier: started.Verifier,
		ReturnPath: SafeReturnPath(returnPath)}
	if err := s.deps.Store.SavePending(ctx, state, pending, s.cfg.StateTTL); err != nil {
		return "", ErrUnavailable
	}
	return started.Location, nil
}

type callbackInput struct {
	Code         string
	State        string
	SAMLResponse string
	RelayState   string
	SessionID    string
	// UserAgent is the callback request's User-Agent; only its BrowserFamily is kept (console P0-2).
	UserAgent string
	// IdPError is the OIDC callback's error parameter: the IdP refused the sign-in.
	IdPError string
}

// complete finishes a sign-in and returns the new session with the page to return to: the stored login state's
// return path, checked again with SafeReturnPath, never a value of the callback request.
func (s *service) complete(ctx context.Context, in callbackInput) (Session, string, error) {
	state := in.State
	if state == "" {
		state = in.RelayState
	}
	pending, err := s.deps.Store.ConsumePending(ctx, state)
	if err != nil {
		return Session{}, "", ErrUnauthenticated
	}
	if s.now().After(pending.ExpiresAt) || subtle.ConstantTimeCompare([]byte(state), []byte(state)) != 1 {
		return Session{}, "", ErrUnauthenticated
	}
	if in.IdPError != "" && (pending.Protocol == "" || pending.Protocol == "oidc") {
		logCallbackError(in.IdPError)
		return Session{}, "", ErrUnauthenticated
	}
	adapter, err := s.adapter(pending.Protocol)
	if err != nil {
		return Session{}, "", err
	}
	claims, err := adapter.Finish(ctx, FinishInput{
		Code: in.Code, SAMLResponse: in.SAMLResponse, Nonce: pending.Nonce, State: state,
		Verifier: pending.Verifier, RedirectURI: pending.RedirectURI,
	})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return Session{}, "", ErrUnavailable
		}
		return Session{}, "", ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(pending.Nonce)) != 1 || claims.Nonce == "" {
		return Session{}, "", ErrUnauthenticated
	}
	if claims.Subject == "" || claims.Issuer == "" {
		return Session{}, "", ErrUnauthenticated
	}
	tenant, err := s.tenants().ResolveTenant(ctx, claims)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return Session{}, "", ErrUnavailable
		}
		return Session{}, "", ErrUnauthenticated
	}
	if !uuidV7.MatchString(tenant) {
		return Session{}, "", ErrUnauthenticated
	}
	claims.TenantID = tenant
	if in.SessionID != "" {
		_ = s.deps.Store.DeleteSession(ctx, in.SessionID)
	}
	session, err := s.newSession(ctx, claims, pending.Protocol, BrowserFamily(in.UserAgent))
	if err != nil {
		return Session{}, "", err
	}
	if session.ID == in.SessionID {
		return Session{}, "", ErrUnauthenticated
	}
	if err := s.deps.Store.PutSession(ctx, session, s.cfg.AbsoluteTTL); err != nil {
		return Session{}, "", ErrUnavailable
	}
	if err := s.emit(ctx, "login", "ok", session, "identity.login", "session.create", session.ID); err != nil {
		_ = s.deps.Store.DeleteSession(ctx, session.ID)
		return Session{}, "", ErrUnavailable
	}
	s.recordLoginHealth(ctx, session)
	return session, SafeReturnPath(pending.ReturnPath), nil
}

func (s *service) newSession(ctx context.Context, claims IdentityClaims, protocol, browser string) (Session, error) {
	principal, err := s.principalID(ctx, claims, protocol)
	if err != nil {
		return Session{}, err
	}
	id, err := randomToken()
	if err != nil {
		return Session{}, ErrUnavailable
	}
	csrf, err := randomToken()
	if err != nil {
		return Session{}, ErrUnavailable
	}
	now := s.now()
	return Session{
		ID: id, TenantID: claims.TenantID, PrincipalID: principal, Issuer: claims.Issuer,
		Subject: claims.Subject, Groups: append([]string(nil), claims.Groups...), CSRF: csrf,
		CreatedAt: now, AbsoluteExpiry: now.Add(s.cfg.AbsoluteTTL), IdleExpiry: now.Add(s.cfg.IdleTTL),
		UserName: claims.UserName, DisplayName: claims.DisplayName, LastSeenAt: now, Browser: browser,
	}, nil
}

// LoginPrincipalKey is the session store's opaque key under which the login path keeps the
// principal id it minted for (issuer, subject): "principal:" and the hex SHA-256 of the claims
// issuer, a NUL byte and the subject (reads it back with LookupLoginPrincipal).
func LoginPrincipalKey(issuer, subject string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	return "principal:" + hex.EncodeToString(sum[:])
}

// LookupLoginPrincipal returns the login principal id minted for (issuer, subject), where issuer
// is the claims issuer (the OIDC discovery issuer with trailing "/" trimmed). found is false when
// none is recorded (the user never logged in, or not for 365 days) or the stored value is
// not a UUIDv7; an error is only a store failure (ErrUnavailable).
func LookupLoginPrincipal(ctx context.Context, store SessionStore, issuer, subject string) (string, bool, error) {
	if store == nil {
		return "", false, ErrUnavailable
	}
	raw, err := store.GetOpaque(ctx, LoginPrincipalKey(issuer, subject))
	if err == errNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, ErrUnavailable
	}
	if !uuidV7.MatchString(raw) {
		return "", false, nil
	}
	return raw, true, nil
}

// LoginRecordResults are the results LoginRecorded counts: recorded, refused because it could not be recorded, and
// recorded under another principal than the session store held.
var LoginRecordResults = []string{"ok", "failed", "differs"}

func (s *service) loginRecorded(result string) {
	if s.deps.LoginRecorded != nil {
		s.deps.LoginRecorded(result)
	}
}

// principalTTL is how long the session store keeps a sign-in's principal, renewed at each sign-in.
const principalTTL = 365 * 24 * time.Hour

// principalID returns the principal the sign-in acts as: the one recorded for its identity in its tenant, else the
// one the session store holds (recorded now), else a new one (recorded now). The id is never the directory entry's:
// it stands on requests, approvals and sessions, and a person whose id changed could approve their own request. The
// session store is written at every sign-in, so a release without the record finds the same id.
func (s *service) principalID(ctx context.Context, claims IdentityClaims, protocol string) (string, error) {
	key := LoginPrincipalKey(claims.Issuer, claims.Subject)
	stored, err := s.deps.Store.GetOpaque(ctx, key)
	if err != nil && err != errNotFound {
		return "", ErrUnavailable
	}
	held := err == nil && uuidV7.MatchString(stored)
	id := stored
	if !held {
		if id, err = newUUIDv7(s.now()); err != nil {
			return "", ErrUnavailable
		}
	}
	if s.deps.Logins != nil {
		if protocol == "" {
			protocol = "oidc"
		}
		login := LoginIdentity{TenantID: claims.TenantID, Protocol: protocol, Issuer: claims.Issuer, Subject: claims.Subject, UserName: claims.UserName}
		if !login.recordable() {
			slog.Warn("identity.login_identity_refused") // too long, or not text; no value in the log
			s.loginRecorded("failed")
			return "", ErrUnauthenticated
		}
		if id, err = s.deps.Logins.Record(ctx, login, id); err != nil || !uuidV7.MatchString(id) {
			slog.Warn("identity.login_record_unavailable", "op", "write", "cause", loginRecordCause(err))
			s.loginRecorded("failed")
			return "", ErrUnavailable
		}
		result := "ok"
		if held && id != stored {
			result = "differs"
			slog.Warn("identity.login_principal_differs") // the record wins; no ids in the log
		}
		s.loginRecorded(result)
	}
	if err := s.deps.Store.PutOpaque(ctx, key, id, principalTTL); err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

func (s *service) current(ctx context.Context, id string) (Session, error) {
	return s.currentSession(ctx, id, false)
}

// currentSession resolves a session id and enforces both expiries: an expired session is deleted, its expiry
// audited, and refused. A live session slides its idle expiry (capped at the absolute expiry) and is written
// back, unless passive (IsPassive, console P0-1): then it is returned as stored and nothing is written.
func (s *service) currentSession(ctx context.Context, id string, passive bool) (Session, error) {
	if id == "" {
		return Session{}, ErrUnauthenticated
	}
	session, err := s.deps.Store.GetSession(ctx, id)
	if err != nil {
		return Session{}, storeErr(err)
	}
	now := s.now()
	if !now.Before(session.AbsoluteExpiry) || !now.Before(session.IdleExpiry) {
		_ = s.deps.Store.DeleteSession(ctx, id)
		_ = s.emit(ctx, "session_expired", "expired", session, "identity.session_expire", "session.revoke", id)
		return Session{}, ErrUnauthenticated
	}
	if passive {
		return session, nil
	}
	session.LastSeenAt = now
	session.IdleExpiry = now.Add(s.cfg.IdleTTL)
	if session.IdleExpiry.After(session.AbsoluteExpiry) {
		session.IdleExpiry = session.AbsoluteExpiry
	}
	ttl := session.AbsoluteExpiry.Sub(now)
	// RefreshSession, never PutSession: a session revoked since the GET above stays revoked (ErrSessionGone, 401).
	if err := s.deps.Store.RefreshSession(ctx, session, ttl); err != nil {
		return Session{}, storeErr(err)
	}
	return session, nil
}

// storeErr is a session-store error as the /auth handler answers it (console P0-1): an outage
// (ErrUnavailable) stays ErrUnavailable, 503 with the session kept; anything else (not found, a malformed record)
// is ErrUnauthenticated.
func storeErr(err error) error {
	if errors.Is(err, ErrUnavailable) {
		return ErrUnavailable
	}
	return ErrUnauthenticated
}

func (s *service) logout(ctx context.Context, id, csrf, idempotency string) error {
	// A replay short-circuits only when it carries the CSRF token the original logout used
	// (the cached result is bound to that token) and presents no live session: the original
	// session is gone, so a live one means a different session that must pass its own CSRF check.
	if idempotency != "" && csrf != "" {
		if seen, err := s.deps.Store.GetOpaque(ctx, "idem:"+idempotency); err == nil &&
			subtle.ConstantTimeCompare([]byte(seen), []byte(logoutReplayValue(csrf))) == 1 {
			if _, live := s.deps.Store.GetSession(ctx, id); live != nil {
				return nil
			}
		}
	}
	session, err := s.deps.Store.GetSession(ctx, id)
	if err != nil {
		return ErrUnauthenticated
	}
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(session.CSRF)) != 1 {
		return ErrForbidden
	}
	if err := s.deps.Store.DeleteSession(ctx, id); err != nil {
		return ErrUnavailable
	}
	if err := s.emit(ctx, "logout", "ok", session, "identity.logout", "session.revoke", idempotency); err != nil {
		return ErrUnavailable
	}
	if idempotency != "" {
		_ = s.deps.Store.PutOpaque(ctx, "idem:"+idempotency, logoutReplayValue(csrf), 24*time.Hour)
	}
	return nil
}

// logoutReplayValue is the cached logout result bound to the CSRF token that produced it.
func logoutReplayValue(csrf string) string {
	sum := sha256.Sum256([]byte("logout-replay\x00" + csrf))
	return "204:" + hex.EncodeToString(sum[:])
}

func (s *service) emit(ctx context.Context, outcome, result string, session Session, purpose, capability, idem string) error {
	return s.emitRecord(ctx, outcome, result, session, purpose, capability, idem, revocation{})
}

// revocation is what a session_revoked record adds (console P0-2): who ended the session and why. The envelope's
// principal is the actor; the record keeps the session's principal too (AuditRecord).
type revocation struct {
	actorID, capability, reason, ref string
}

// emitRevoked audits one ended session (console P0-2): outcome session_revoked, before the session is deleted.
func (s *service) emitRevoked(ctx context.Context, session Session, actorID, capability, reason, idem string) error {
	return s.emitRecord(ctx, "session_revoked", "ok", session, "identity.session_revoke", capability, idem,
		revocation{actorID: actorID, capability: capability, reason: reason, ref: SessionRef(session.ID)})
}

func (s *service) emitRecord(ctx context.Context, outcome, result string, session Session, purpose, capability, idem string, rev revocation) error {
	if s.deps.Audit == nil {
		return nil
	}
	actor := session.PrincipalID
	if rev.actorID != "" {
		actor = rev.actorID
	}
	now := s.now()
	actionID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	eventID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	resourceID, err := newUUIDv7(now)
	if err != nil {
		return err
	}
	traceID, err := randomHex(16)
	if err != nil {
		return err
	}
	spanID, err := randomHex(8)
	if err != nil {
		return err
	}
	if idem == "" {
		idem = actionID
	}
	occurred := now.Format(time.RFC3339Nano)
	envelope := map[string]any{
		"version": actionID, "action_id": actionID, "tenant_id": session.TenantID,
		"principal": map[string]string{"id": actor, "type": "PRINCIPAL_TYPE_V1_USER"},
		"purpose":   purpose, "capability": capability,
		"resource":        map[string]string{"type": "session", "id": resourceID},
		"environment":     "local",
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 1},
		"policy":          map[string]string{"bundle_id": "unbound", "version": "0", "digest": "none"},
		"trace":           map[string]string{"trace_id": traceID, "span_id": spanID},
		"occurred_at":     occurred,
		"idempotency_key": idem,
	}
	envelope["version"] = "1"
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if _, err := contracts.ParseActionEnvelopeJSON(rawEnvelope); err != nil {
		return err
	}
	event := map[string]any{
		"specversion": "1.0", "id": eventID, "source": "urn:pingalert:agentguard:identity",
		"type": "identity.session." + outcomeLabel(outcome), "subject": "session", "time": occurred,
		"datacontenttype": "application/json",
		"dataschema":      "https://schemas.agentguard.pingalert.io/v1/identity-session-v1.json",
		"tenantid":        session.TenantID, "idempotencykey": idem,
		"traceparent": fmt.Sprintf("00-%s-%s-01", traceID, spanID),
		"data":        map[string]string{"result": result, "issuer": s.cfg.IssuerName},
	}
	rawEvent, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if _, err := contracts.ParseCloudEventJSON(rawEvent); err != nil {
		return err
	}
	return s.deps.Audit.Record(ctx, AuditRecord{
		Outcome: outcome, Result: result, IssuerName: s.cfg.IssuerName, TenantID: session.TenantID,
		RequestID: actionID, ActionID: actionID, EventID: eventID, TraceID: traceID, SpanID: spanID, IdempotencyKey: idem,
		PrincipalID: session.PrincipalID, ActorID: rev.actorID, Capability: rev.capability, Reason: rev.reason,
		SessionRef: rev.ref,
	})
}

func outcomeLabel(outcome string) string {
	switch outcome {
	case "login":
		return "created"
	case "logout", "session_revoked":
		return "revoked"
	default:
		return "expired"
	}
}

func randomToken() (string, error) { return randomHex(32) }

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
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
