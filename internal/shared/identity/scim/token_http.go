package scim

// The SCIM token API: POST, GET and DELETE /v1/identity/scim-tokens on the human chain, entitlement.manage
// only (admin; a bootstrap admin resolves to admin). The token is shown once, in the create answer; only its digest
// is stored. Each create and revoke writes one audit row in its own transaction.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TokenRoutes are the patterns NewTokenHandler serves (human chain, no pack).
var TokenRoutes = []string{"POST /v1/identity/scim-tokens", "GET /v1/identity/scim-tokens", "DELETE /v1/identity/scim-tokens/{id}"}

// maxTokenBody caps a create body; a larger one is ErrTokenInvalid (400, never 413).
const maxTokenBody = 4096

// maxTokenList bounds GET: live tokens first, then the newest revoked ones.
const maxTokenList = 100

// TokenConfig: BaseURL is the SCIM base URL a create answer names ("" omits scim_base_url).
type TokenConfig struct{ BaseURL string }

type TokenCreateInput struct {
	Label    *string `json:"label"`
	Replaces *string `json:"replaces"`
}

type CreatedToken struct {
	ID          string    `json:"id"`
	Token       string    `json:"token"`
	CreatedAt   time.Time `json:"created_at"`
	SCIMBaseURL string    `json:"scim_base_url,omitempty"`
}

type TokenInfo struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	CreatedAt  time.Time  `json:"created_at"`
	CreatedBy  string     `json:"created_by"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

type TokenList struct {
	Items []TokenInfo `json:"items"` // never null
}

// TokenService mints, lists and revokes a tenant's SCIM tokens over the tenancy_app pool.
type TokenService struct {
	db  *sql.DB
	cfg TokenConfig
}

func NewTokenService(db *sql.DB, cfg TokenConfig) *TokenService {
	return &TokenService{db: db, cfg: cfg}
}

// tokenPermitted: every SCIM token route needs entitlement.manage (admin; a bootstrap admin resolves to admin).
func tokenPermitted(role string) bool { return rbac.Allowed(role, rbac.EntitlementManage) }

// authorize: identity, then role, before any input or database work.
func (s *TokenService) authorize(ctx context.Context) (tenancy.Scope, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, "", ErrUnauthenticated
	}
	role, principal, ok := audit.VerifiedIdentityFrom(ctx)
	if !ok {
		return tenancy.Scope{}, "", ErrUnauthenticated
	}
	if !tokenPermitted(role) {
		return tenancy.Scope{}, "", ErrTokenForbidden
	}
	return scope, principal, nil
}

const maxLabelRunes = 64

// validLabel: 1 to 64 characters of valid UTF-8, none of them a control or format character (no bidi or zero-width
// characters that let one label spoof another in the console list).
func validLabel(label string) bool {
	if label == "" || !utf8.ValidString(label) || utf8.RuneCountInString(label) > maxLabelRunes {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// begin opens a read-committed transaction bound to the caller's tenant (audit.AppendTx needs read committed).
func (s *TokenService) begin(ctx context.Context, readOnly bool) (*sql.Tx, error) {
	if s == nil || s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// Create mints a token. With Replaces, the named live token is revoked in the same transaction (a rotation); an
// unknown, foreign or revoked Replaces is ErrTokenNotFound and nothing changes.
func (s *TokenService) Create(ctx context.Context, in TokenCreateInput) (CreatedToken, error) {
	scope, principal, err := s.authorize(ctx)
	if err != nil {
		return CreatedToken{}, err
	}
	if in.Label == nil || !validLabel(*in.Label) || (in.Replaces != nil && !uuidV7.MatchString(*in.Replaces)) {
		return CreatedToken{}, ErrTokenInvalid
	}
	label := *in.Label
	tx, err := s.begin(ctx, false)
	if err != nil {
		return CreatedToken{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, scope.TenantID+":scim-tokens"); err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	rotation := "false"
	if in.Replaces != nil {
		res, err := tx.ExecContext(ctx, `UPDATE scim_tokens SET revoked_at = now(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL`,
			*in.Replaces, principal)
		if err != nil {
			return CreatedToken{}, ErrUnavailable
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return CreatedToken{}, ErrTokenNotFound
		}
		if err = tokenAudit(ctx, tx, scope.TenantID, principal, "identity.scim_token.revoke", map[string]string{"ref_sha256": tokenRef(*in.Replaces), "reason": "replaced"}); err != nil {
			return CreatedToken{}, ErrUnavailable
		}
		rotation = "true"
	}
	var live int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM scim_tokens WHERE revoked_at IS NULL`).Scan(&live); err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	if live >= MaxLiveTokens {
		return CreatedToken{}, ErrTokenLimit
	}
	token, digest, err := NewToken()
	if err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	var createdAt time.Time
	if err = tx.QueryRowContext(ctx, `INSERT INTO scim_tokens (id, tenant_id, token_sha256, label, created_by) VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at`, id, scope.TenantID, digest, label, principal).Scan(&createdAt); err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	if err = tokenAudit(ctx, tx, scope.TenantID, principal, "identity.scim_token.create", map[string]string{"ref_sha256": tokenRef(id), "rotation": rotation}); err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return CreatedToken{}, ErrUnavailable
	}
	return CreatedToken{ID: id, Token: token, CreatedAt: createdAt.UTC(), SCIMBaseURL: s.cfg.BaseURL}, nil
}

// List returns the tenant's tokens, live first, at most maxTokenList; never a token or its digest.
func (s *TokenService) List(ctx context.Context) (TokenList, error) {
	if _, _, err := s.authorize(ctx); err != nil {
		return TokenList{}, err
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return TokenList{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id, label, created_at, created_by, last_used_at, revoked_at FROM scim_tokens
		ORDER BY (revoked_at IS NULL) DESC, created_at DESC, id DESC LIMIT $1`, maxTokenList)
	if err != nil {
		return TokenList{}, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	out := TokenList{Items: []TokenInfo{}}
	for rows.Next() {
		var info TokenInfo
		var used, revoked sql.NullTime
		if err = rows.Scan(&info.ID, &info.Label, &info.CreatedAt, &info.CreatedBy, &used, &revoked); err != nil {
			return TokenList{}, ErrUnavailable
		}
		info.CreatedAt = info.CreatedAt.UTC()
		if used.Valid {
			t := used.Time.UTC()
			info.LastUsedAt = &t
		}
		if revoked.Valid {
			t := revoked.Time.UTC()
			info.RevokedAt = &t
		}
		out.Items = append(out.Items, info)
	}
	if rows.Err() != nil {
		return TokenList{}, ErrUnavailable
	}
	return out, nil
}

// Revoke revokes a live token. An already revoked token is nil with no new audit row; an absent or foreign id is
// ErrTokenNotFound.
func (s *TokenService) Revoke(ctx context.Context, id string) error {
	scope, principal, err := s.authorize(ctx)
	if err != nil {
		return err
	}
	if !uuidV7.MatchString(id) {
		return ErrTokenNotFound
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE scim_tokens SET revoked_at = now(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL`,
		id, principal)
	if err != nil {
		return ErrUnavailable
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return ErrUnavailable
	}
	if changed == 0 {
		var one int
		switch err = tx.QueryRowContext(ctx, `SELECT 1 FROM scim_tokens WHERE id = $1`, id).Scan(&one); {
		case err == nil:
			return nil // already revoked: 204 again, nothing written
		case errors.Is(err, sql.ErrNoRows):
			return ErrTokenNotFound
		default:
			return ErrUnavailable
		}
	}
	if err = tokenAudit(ctx, tx, scope.TenantID, principal, "identity.scim_token.revoke", map[string]string{"ref_sha256": tokenRef(id), "reason": "revoked"}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// tokenAudit appends a token write's audit row: the actor is a digest of the principal, the payload strings only,
// never the token, its digest, its label or an id (shared 0003/0012 payload_safe refuses keys naming a token).
func tokenAudit(ctx context.Context, tx *sql.Tx, tenantID, principalID, action string, payload map[string]string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return ErrUnavailable
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	actor := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + principalID))
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenantID, OccurredAt: time.Now().UTC(),
		Actor: "principal:" + hex.EncodeToString(actor[:]), Action: action, Resource: "scim_token", Outcome: "success",
		RequestID: requestID, PolicyBundle: rbac.BundleID(), Payload: raw}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// tokenRef is the audit payload's reference to a token: a digest of its id.
func tokenRef(id string) string {
	sum := sha256.Sum256([]byte("ent-harness/scim-token/v1:" + id))
	return hex.EncodeToString(sum[:])
}

// TokenStatusOf maps a token API error to its HTTP status and ErrorV1 code.
func TokenStatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrTokenInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrTokenForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrTokenNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrTokenLimit):
		return http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// tokenMessage never echoes request data, tenant identity or storage detail.
func tokenMessage(err error) string {
	switch {
	case errors.Is(err, ErrTokenInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrTokenForbidden):
		return "permission denied"
	case errors.Is(err, ErrTokenNotFound):
		return "not found"
	case errors.Is(err, ErrTokenLimit):
		return "scim token limit reached"
	default:
		return "unavailable"
	}
}

// NewTokenHandler mounts the SCIM token API. Every request is authorized (identity, then role) before its query,
// body or path id is read; every response carries Cache-Control: no-store; errors are ErrorV1.
func NewTokenHandler(svc *TokenService) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/identity/scim-tokens", func(w http.ResponseWriter, r *http.Request) {
		if !tokenAdmitted(w, r, svc) {
			return
		}
		var in TokenCreateInput
		if err := decodeToken(r, &in); err != nil {
			writeTokenError(w, err)
			return
		}
		out, err := svc.Create(r.Context(), in)
		if err != nil {
			writeTokenError(w, err)
			return
		}
		writeTokenJSON(w, http.StatusCreated, out)
	})
	mux.HandleFunc("GET /v1/identity/scim-tokens", func(w http.ResponseWriter, r *http.Request) {
		if !tokenAdmitted(w, r, svc) {
			return
		}
		out, err := svc.List(r.Context())
		if err != nil {
			writeTokenError(w, err)
			return
		}
		writeTokenJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("DELETE /v1/identity/scim-tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !tokenAdmitted(w, r, svc) {
			return
		}
		if err := svc.Revoke(r.Context(), r.PathValue("id")); err != nil {
			writeTokenError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeTokenError(w, ErrTokenNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// tokenAdmitted authorizes the caller, then refuses any query string; it has answered when it returns false.
func tokenAdmitted(w http.ResponseWriter, r *http.Request, svc *TokenService) bool {
	if _, _, err := svc.authorize(r.Context()); err != nil {
		writeTokenError(w, err)
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeTokenError(w, ErrTokenInvalid)
		return false
	}
	return true
}

// decodeToken is strict: one JSON object, no unknown fields, no trailing data, at most maxTokenBody bytes.
func decodeToken(r *http.Request, into *TokenCreateInput) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxTokenBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return ErrTokenInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrTokenInvalid
	}
	return nil
}

func writeTokenJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// writeTokenError emits ErrorV1{code, message, request_id} with a fresh UUIDv7 request id.
func writeTokenError(w http.ResponseWriter, err error) {
	status, code := TokenStatusOf(err)
	requestID, idErr := types.NewUUIDv7()
	if idErr != nil {
		requestID = ""
	}
	writeTokenJSON(w, status, map[string]string{"code": code, "message": tokenMessage(err), "request_id": requestID})
}
