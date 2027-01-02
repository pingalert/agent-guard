package identity

import (
	"context"
	"errors"
	"net/http"
	"time"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	errNotFound        = errors.New("not found")
	// ErrSessionGone: RefreshSession found the session deleted since it was read (console P0-2); nothing was
	// written. Readers answer it as an unknown session (401).
	ErrSessionGone = errors.New("session gone")
	// ErrSessionLimit: a principal holds more than maxPrincipalSessions sessions, too many to list (console P0-2).
	// The list routes answer 503; the revoke paths are not capped.
	ErrSessionLimit = errors.New("too many sessions to list")
)

// PassiveHeader marks a background read, such as the console's polling (console P0-1): with the value "1" on a
// GET or HEAD the session is checked as on any request, but its idle expiry is not extended.
const PassiveHeader = "X-AG-Passive" // #nosec G101 -- HTTP header name, not a credential

// IsPassive reports whether r is a passive read: a GET or HEAD whose PassiveHeader is exactly "1". Any other
// method is activity whatever it carries, and the header never skips a check (CSRF included).
func IsPassive(r *http.Request) bool {
	return r != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get(PassiveHeader) == "1"
}

type IdentityClaims struct {
	Issuer   string
	Subject  string
	TenantID string
	Groups   []string
	Nonce    string
	Audience []string
	// UserName is the IdP's normalized login name (OIDC only: lower-cased, trimmed
	// preferred_username, else email; "" when absent or invalid). The SCIM login gate uses it
	// only to deny; an approval also finds the approver's directory entry by it (hitl).
	UserName string
	// DisplayName is the IdP's human-readable name for the UI (OIDC only: trimmed
	// name, else preferred_username; "" when absent or invalid). It is shown, never authorizes.
	DisplayName string
	// TenantClaimPresent is true when the token carries a tenant_id claim at all, whatever its
	// value or type (TenantID is then its string value, or "" when it is not a string). The
	// sign-in's tenant is decided by Config.Tenant, never by these fields alone.
	TenantClaimPresent bool
}

type Principal struct {
	ID   string
	Type string
}

type ExternalIdentity struct {
	Issuer  string
	Subject string
}

type Session struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id"`
	PrincipalID    string    `json:"principal_id"`
	Issuer         string    `json:"issuer"`
	Subject        string    `json:"subject"`
	Groups         []string  `json:"groups,omitempty"`
	CSRF           string    `json:"csrf"`
	CreatedAt      time.Time `json:"created_at"`
	AbsoluteExpiry time.Time `json:"absolute_expiry"`
	IdleExpiry     time.Time `json:"idle_expiry"`
	UserName       string    `json:"user_name,omitempty"`
	// DisplayName is the claims' display name; a session stored before it existed decodes as "".
	DisplayName string `json:"display_name,omitempty"`
	// LastSeenAt is when the session last made a request that counts as activity (console P0-2): set at login and by
	// every read that slides the idle expiry, never by a passive one (IsPassive). A session stored before it existed
	// decodes as the zero time, which the session list reports as CreatedAt.
	LastSeenAt time.Time `json:"last_seen_at"`
	// Browser is the BrowserFamily of the login request's User-Agent (console P0-2); never the header itself.
	Browser string `json:"browser,omitempty"`
}

type Pending struct {
	Nonce       string    `json:"nonce"`
	RedirectURI string    `json:"redirect_uri"`
	Protocol    string    `json:"protocol"`
	ExpiresAt   time.Time `json:"expires_at"`
	Verifier    string    `json:"verifier,omitempty"`
	// ReturnPath is the page the sign-in returns to, already SafeReturnPath-checked. It is kept only here, in the
	// stored login state, never in a URL; a state stored without it returns to "/".
	ReturnPath string `json:"return_path,omitempty"`
}

type BeginResult struct {
	Location string
	Verifier string
}

type FinishInput struct {
	Code         string
	SAMLResponse string
	Nonce        string
	State        string
	Verifier     string
	RedirectURI  string
}

type LoginAdapter interface {
	Begin(state, nonce, redirectURI string) (BeginResult, error)
	Finish(ctx context.Context, in FinishInput) (IdentityClaims, error)
}

type AuditRecord struct {
	Outcome        string
	Result         string
	IssuerName     string
	TenantID       string
	RequestID      string
	ActionID       string
	EventID        string
	TraceID        string
	SpanID         string
	IdempotencyKey string
	// PrincipalID is the session's principal: an audit sink derives its actor
	// digest from it and never stores it raw.
	PrincipalID string
	// ActorID, Capability and Reason are set only on a session_revoked record (console P0-2): ActorID is who ended
	// the session (the session's own principal on the self routes, the admin on the admin routes), Capability is
	// "session.revoke" (self) or "session.manage" (admin), Reason the admin's reason (empty on the self routes).
	ActorID    string
	Capability string
	Reason     string
	// SessionRef is the ended session's ref (SessionRef; not a secret under P0-2), set only on session_revoked.
	SessionRef string
}

type AuditSink interface {
	Record(ctx context.Context, rec AuditRecord) error
}

type Clock interface{ Now() time.Time }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func SystemClock() Clock { return systemClock{} }
