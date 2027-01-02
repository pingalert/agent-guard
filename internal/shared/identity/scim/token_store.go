package scim

// SCIM bearer tokens minted by the control API (shared migration 0032 scim_tokens). The store resolves a
// bearer's digest to its tenant for cmd/control-api's bearer lookup; token_http.go mints, lists and revokes.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TokenPrefix marks a SCIM bearer the control API minted: "agscim_" and 43 base64url characters (32 random
// bytes). Only its SHA-256 hex digest is stored (scim_tokens.token_sha256, shared 0032).
const TokenPrefix = "agscim_"

// MaxLiveTokens bounds a tenant's live tokens; a create beyond it is ErrTokenLimit (429).
const MaxLiveTokens = 10

var (
	// ErrTokenUnknown: no scim_tokens row holds the digest; the caller may try the token directory.
	ErrTokenUnknown = errors.New("scim token unknown")
	// ErrTokenRevoked: the digest's row is revoked; the caller refuses and never tries the directory.
	ErrTokenRevoked   = errors.New("scim token revoked")
	ErrTokenInvalid   = errors.New("invalid request")
	ErrTokenForbidden = errors.New("permission denied")
	ErrTokenNotFound  = errors.New("not found")
	ErrTokenLimit     = errors.New("scim token limit reached")
)

var tokenDigestHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NewToken mints a bearer and its digest (the hex that BearerSecretName names).
func NewToken() (token, digest string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

// TokenStore resolves SCIM bearer digests over the tenancy_app pool.
type TokenStore struct{ db *sql.DB }

func NewTokenStore(db *sql.DB) *TokenStore { return &TokenStore{db: db} }

// Resolve maps a bearer digest to its tenant. The tenant comes from scim_token_tenant (no tenant is bound yet); the
// row is then read under that tenant's RLS binding in a read-only transaction, which alone decides (fail closed).
// A live row then records its use at most once a minute, best effort. The caller bounds ctx.
func (s *TokenStore) Resolve(ctx context.Context, digest string) (string, error) {
	if s == nil || s.db == nil {
		return "", ErrUnavailable
	}
	if !tokenDigestHex.MatchString(digest) {
		return "", ErrTokenUnknown
	}
	var tenant sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT scim_token_tenant($1)::text`, digest).Scan(&tenant); err != nil {
		return "", ErrUnavailable
	}
	if !tenant.Valid {
		return "", ErrTokenUnknown
	}
	tctx, err := tenancy.WithTenant(ctx, tenant.String)
	if err != nil {
		return "", ErrUnavailable
	}
	revoked, err := s.revoked(tctx, digest)
	if err != nil {
		return "", ErrUnavailable
	}
	if revoked {
		return "", ErrTokenRevoked
	}
	_ = s.touch(tctx, digest) // best effort: a failed or slow usage write never refuses a live token
	return tenant.String, nil
}

// revoked reads the digest's row under the tenant binding, read-only.
func (s *TokenStore) revoked(ctx context.Context, digest string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return false, err
	}
	var revoked bool
	if err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM scim_tokens WHERE token_sha256 = $1`, digest).Scan(&revoked); err != nil {
		return false, err
	}
	return revoked, tx.Commit()
}

// touch records a live token's use, at most once a minute, in its own bound transaction.
func (s *TokenStore) touch(ctx context.Context, digest string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE scim_tokens SET last_used_at = now() WHERE token_sha256 = $1 AND revoked_at IS NULL
		AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, digest); err != nil {
		return err
	}
	return tx.Commit()
}
