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
	// RoleOf resolves a session's groups to its one role, the same resolution the request path
	// applies; GET /auth/session reports "" when it is nil or resolves no role.
	RoleOf func(groups []string) (string, bool)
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
}

type Deps struct {
	OIDC  LoginAdapter
	SAML  LoginAdapter
	Store SessionStore
	Clock Clock
	Audit AuditSink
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

func (s *service) begin(ctx context.Context, protocol string) (string, error) {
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
	pending := Pending{Nonce: nonce, RedirectURI: redirectURI, Protocol: protocol, ExpiresAt: s.now().Add(s.cfg.StateTTL), Verifier: started.Verifier}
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
}

func (s *service) complete(ctx context.Context, in callbackInput) (Session, error) {
	state := in.State
	if state == "" {
		state = in.RelayState
	}
	pending, err := s.deps.Store.ConsumePending(ctx, state)
	if err != nil {
		return Session{}, ErrUnauthenticated
	}
	if s.now().After(pending.ExpiresAt) || subtle.ConstantTimeCompare([]byte(state), []byte(state)) != 1 {
		return Session{}, ErrUnauthenticated
	}
	adapter, err := s.adapter(pending.Protocol)
	if err != nil {
		return Session{}, err
	}
	claims, err := adapter.Finish(ctx, FinishInput{
		Code: in.Code, SAMLResponse: in.SAMLResponse, Nonce: pending.Nonce, State: state,
		Verifier: pending.Verifier, RedirectURI: pending.RedirectURI,
	})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return Session{}, ErrUnavailable
		}
		return Session{}, ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(pending.Nonce)) != 1 || claims.Nonce == "" {
		return Session{}, ErrUnauthenticated
	}
	if !uuidV7.MatchString(claims.TenantID) || claims.Subject == "" || claims.Issuer == "" {
		return Session{}, ErrUnauthenticated
	}
	if in.SessionID != "" {
		_ = s.deps.Store.DeleteSession(ctx, in.SessionID)
	}
	session, err := s.newSession(ctx, claims)
	if err != nil {
		return Session{}, err
	}
	if session.ID == in.SessionID {
		return Session{}, ErrUnauthenticated
	}
	if err := s.deps.Store.PutSession(ctx, session, s.cfg.AbsoluteTTL); err != nil {
		return Session{}, ErrUnavailable
	}
	if err := s.emit(ctx, "login", "ok", session, "identity.login", "session.create", session.ID); err != nil {
		_ = s.deps.Store.DeleteSession(ctx, session.ID)
		return Session{}, ErrUnavailable
	}
	return session, nil
}

func (s *service) newSession(ctx context.Context, claims IdentityClaims) (Session, error) {
	principal, err := s.principalID(ctx, claims)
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
		UserName: claims.UserName, DisplayName: claims.DisplayName,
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
// none is recorded (the user never logged in, or the 365-day key expired) or the stored value is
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

func (s *service) principalID(ctx context.Context, claims IdentityClaims) (string, error) {
	key := LoginPrincipalKey(claims.Issuer, claims.Subject)
	existing, err := s.deps.Store.GetOpaque(ctx, key)
	if err == nil && uuidV7.MatchString(existing) {
		return existing, nil
	}
	if err != nil && err != errNotFound {
		return "", ErrUnavailable
	}
	id, err := newUUIDv7(s.now())
	if err != nil {
		return "", ErrUnavailable
	}
	if err := s.deps.Store.PutOpaque(ctx, key, id, 365*24*time.Hour); err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

func (s *service) current(ctx context.Context, id string) (Session, error) {
	if id == "" {
		return Session{}, ErrUnauthenticated
	}
	session, err := s.deps.Store.GetSession(ctx, id)
	if err != nil {
		return Session{}, ErrUnauthenticated
	}
	now := s.now()
	if !now.Before(session.AbsoluteExpiry) || !now.Before(session.IdleExpiry) {
		_ = s.deps.Store.DeleteSession(ctx, id)
		_ = s.emit(ctx, "session_expired", "expired", session, "identity.session_expire", "session.revoke", id)
		return Session{}, ErrUnauthenticated
	}
	session.IdleExpiry = now.Add(s.cfg.IdleTTL)
	if session.IdleExpiry.After(session.AbsoluteExpiry) {
		session.IdleExpiry = session.AbsoluteExpiry
	}
	ttl := session.AbsoluteExpiry.Sub(now)
	if err := s.deps.Store.PutSession(ctx, session, ttl); err != nil {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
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
	if s.deps.Audit == nil {
		return nil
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
		"principal": map[string]string{"id": session.PrincipalID, "type": "PRINCIPAL_TYPE_V1_USER"},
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
		PrincipalID: session.PrincipalID,
	})
}

func outcomeLabel(outcome string) string {
	switch outcome {
	case "login":
		return "created"
	case "logout":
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
