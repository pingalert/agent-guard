package identity

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	errNotFound        = errors.New("not found")
)

type IdentityClaims struct {
	Issuer   string
	Subject  string
	TenantID string
	Groups   []string
	Nonce    string
	Audience []string
	// UserName is the IdP's normalized login name (OIDC only: lower-cased, trimmed
	// preferred_username, else email; "" when absent or invalid). The SCIM login gate uses it
	// only to deny.
	UserName string
	// DisplayName is the IdP's human-readable name for the UI (OIDC only: trimmed
	// name, else preferred_username; "" when absent or invalid). It is shown, never authorizes.
	DisplayName string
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
}

type Pending struct {
	Nonce       string    `json:"nonce"`
	RedirectURI string    `json:"redirect_uri"`
	Protocol    string    `json:"protocol"`
	ExpiresAt   time.Time `json:"expires_at"`
	Verifier    string    `json:"verifier,omitempty"`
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
}

type AuditSink interface {
	Record(ctx context.Context, rec AuditRecord) error
}

type Clock interface{ Now() time.Time }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func SystemClock() Clock { return systemClock{} }
