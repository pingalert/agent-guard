package scim

// PostgresStore is the durable PrincipalStore over shared migration 0016_principals
// (2). Every call binds the tenant it is given (the bearer's tenant, never
// request input) with tenancy.WithTenant and tenancy.BindTx, runs one statement in its own
// transaction and commits, so FORCE RLS confines it to that tenant: another tenant's principal
// is simply not found. Errors map onto the package's sentinels: 23505 is ErrConflict, no row
// (or zero rows affected) is ErrNotFound, invalid input is ErrMalformed and everything else is
// ErrUnavailable. MemoryStore stays the unit harness.

import (
	"context"
	"database/sql"
	"errors"
	"regexp"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// lowerUUID is the only accepted group member form (the column is uuid[]).
var lowerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

const (
	maxPrincipalField = 256
	maxMembers        = 10000
)

type PostgresStore struct {
	db *sql.DB
}

func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db}
}

var _ PrincipalStore = (*PostgresStore)(nil)

// LoginStatus is what SCIM knows about a login's principal.
type LoginStatus int

const (
	LoginNoMatch LoginStatus = iota
	LoginActive
	LoginInactive
)

// LoginMatch is LoginState's answer: the status and which column decided it ("external_id",
// "user_name", or "" for no match).
type LoginMatch struct {
	Status LoginStatus
	By     string
}

func (s *PostgresStore) Create(ctx context.Context, p Principal) error {
	if err := validPrincipal(p); err != nil {
		return err
	}
	return s.inTenant(ctx, p.TenantID, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active, members, deactivated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::uuid[], CASE WHEN $7::boolean THEN NULL ELSE now() END)`,
			p.ID, p.TenantID, p.ExternalID, p.Kind, p.UserName, p.DisplayName, p.Active, pq.Array(members(p)))
		return err
	})
}

// Update writes every mutable column, but only over the row as read: state, audit mark, external id and both names. Zero
// rows is ErrUnavailable, because another request changed the row since then (or no such row exists), so a deactivation
// that commits in between is never undone, and an old display name is never written over a new one. It never sets audited
// (only MarkAudited does, and the MemoryStore keeps Audited the same way); an active-to-inactive transition records
// deactivated_at and clears audited, exactly as Disable does.
func (s *PostgresStore) Update(ctx context.Context, read, p Principal) error {
	if err := validPrincipal(p); err != nil {
		return err
	}
	err := s.inTenant(ctx, p.TenantID, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE principals SET external_id = $3, user_name = $4, display_name = $5, active = $6,
			deactivated_at = CASE WHEN active AND NOT $6::boolean THEN now() ELSE deactivated_at END,
			audited = CASE WHEN active AND NOT $6::boolean THEN false ELSE audited END,
			members = $7::uuid[], updated_at = now() WHERE id = $1 AND tenant_id = $2
			AND active = $8 AND audited = $9 AND external_id = $10 AND user_name = $11 AND display_name = $12`,
			p.ID, p.TenantID, p.ExternalID, p.UserName, p.DisplayName, p.Active, pq.Array(members(p)),
			read.Active, read.Audited, read.ExternalID, read.UserName, read.DisplayName)
		return oneRow(res, err)
	})
	if errors.Is(err, ErrNotFound) {
		return ErrUnavailable
	}
	return err
}

func (s *PostgresStore) Get(ctx context.Context, tenantID, id string) (Principal, error) {
	if !uuidV7.MatchString(id) {
		return Principal{}, ErrNotFound
	}
	var p Principal
	err := s.inTenant(ctx, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		var list []string
		if err := tx.QueryRowContext(ctx, `SELECT id, tenant_id, external_id, kind, user_name, display_name, active, members, audited
			FROM principals WHERE id = $1 AND tenant_id = $2`, id, tenantID).Scan(
			&p.ID, &p.TenantID, &p.ExternalID, &p.Kind, &p.UserName, &p.DisplayName, &p.Active, pq.Array(&list), &p.Audited); err != nil {
			return err
		}
		if len(list) > 0 {
			p.Members = list
		}
		return nil
	})
	if err != nil {
		return Principal{}, err
	}
	return p, nil
}

// FindByExternalID reads the tenant's principal of kind with externalID (the UNIQUE
// (tenant_id, kind, external_id) key), tenant-bound like Get.
func (s *PostgresStore) FindByExternalID(ctx context.Context, tenantID, kind, externalID string) (Principal, error) {
	if (kind != "user" && kind != "group") || externalID == "" || len(externalID) > maxPrincipalField {
		return Principal{}, ErrNotFound
	}
	var p Principal
	err := s.inTenant(ctx, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		var list []string
		if err := tx.QueryRowContext(ctx, `SELECT id, tenant_id, external_id, kind, user_name, display_name, active, members, audited
			FROM principals WHERE tenant_id = $1 AND kind = $2 AND external_id = $3`, tenantID, kind, externalID).Scan(
			&p.ID, &p.TenantID, &p.ExternalID, &p.Kind, &p.UserName, &p.DisplayName, &p.Active, pq.Array(&list), &p.Audited); err != nil {
			return err
		}
		if len(list) > 0 {
			p.Members = list
		}
		return nil
	})
	if err != nil {
		return Principal{}, err
	}
	return p, nil
}

// Disable sets active false. On the active-to-inactive transition it also records the
// deactivation instant (deactivated_at, which with the principal id keys the deprovision's
// audit and outbox event) and clears audited, because this deactivation is not audited yet; on
// an already-inactive principal (a retry) both stay as they are, so the retry finds the same key.
func (s *PostgresStore) Disable(ctx context.Context, tenantID, id string) error {
	return s.setFlag(ctx, tenantID, id, `UPDATE principals SET active = false,
		deactivated_at = CASE WHEN active THEN now() ELSE deactivated_at END,
		audited = CASE WHEN active THEN false ELSE audited END,
		updated_at = now() WHERE id = $1 AND tenant_id = $2`)
}

func (s *PostgresStore) MarkAudited(ctx context.Context, tenantID, id string) error {
	return s.setFlag(ctx, tenantID, id, `UPDATE principals SET audited = true, updated_at = now() WHERE id = $1 AND tenant_id = $2`)
}

func (s *PostgresStore) setFlag(ctx context.Context, tenantID, id, statement string) error {
	if !uuidV7.MatchString(id) {
		return ErrNotFound
	}
	return s.inTenant(ctx, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, statement, id, tenantID)
		return oneRow(res, err)
	})
}

// LoginState reports, read-only and tenant-bound, whether SCIM has deactivated a login's
// principal: the user whose external_id is the login subject decides first; otherwise, when
// userName is set, the users whose lower(user_name) equals lower(userName) decide (any inactive
// one refuses). A user name can only deny, never grant.
func (s *PostgresStore) LoginState(ctx context.Context, tenantID, subject, userName string) (LoginMatch, error) {
	var (
		byExternal             sql.NullBool
		nameRows, nameInactive int64
	)
	err := s.inTenant(ctx, tenantID, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT
			(SELECT active FROM principals WHERE tenant_id = $1 AND kind = 'user' AND external_id = $2),
			(SELECT count(*) FROM principals WHERE tenant_id = $1 AND kind = 'user' AND $3 <> '' AND lower(user_name) = lower($3)),
			(SELECT count(*) FROM principals WHERE tenant_id = $1 AND kind = 'user' AND $3 <> '' AND lower(user_name) = lower($3) AND NOT active)`,
			tenantID, subject, userName).Scan(&byExternal, &nameRows, &nameInactive)
	})
	if err != nil {
		return LoginMatch{}, err
	}
	if byExternal.Valid {
		if byExternal.Bool {
			return LoginMatch{Status: LoginActive, By: "external_id"}, nil
		}
		return LoginMatch{Status: LoginInactive, By: "external_id"}, nil
	}
	if userName != "" && nameRows > 0 {
		if nameInactive > 0 {
			return LoginMatch{Status: LoginInactive, By: "user_name"}, nil
		}
		return LoginMatch{Status: LoginActive, By: "user_name"}, nil
	}
	return LoginMatch{Status: LoginNoMatch}, nil
}

// inTenant runs fn in one tenant-bound transaction and commits it; errors are mapped.
func (s *PostgresStore) inTenant(ctx context.Context, tenantID string, fn func(context.Context, *sql.Tx) error) error {
	if !uuidV7.MatchString(tenantID) {
		return ErrNotFound
	}
	if s == nil || s.db == nil {
		return ErrUnavailable
	}
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err := fn(ctx, tx); err != nil {
		return mapStoreError(err)
	}
	if err := tx.Commit(); err != nil {
		return mapStoreError(err)
	}
	return nil
}

func oneRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func mapStoreError(err error) error {
	var pqErr *pq.Error
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case errors.As(err, &pqErr) && pqErr.Code == "23505":
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

// validPrincipal refuses, before any statement, what the table would refuse with a CHECK (a
// 503) and what SCIM must answer 400: an id or tenant that is not UUIDv7 is not found.
func validPrincipal(p Principal) error {
	if !uuidV7.MatchString(p.TenantID) || !uuidV7.MatchString(p.ID) {
		return ErrNotFound
	}
	if p.Kind != "user" && p.Kind != "group" {
		return ErrMalformed
	}
	if p.ExternalID == "" || len(p.ExternalID) > maxPrincipalField || len(p.UserName) > maxPrincipalField || len(p.DisplayName) > maxPrincipalField {
		return ErrMalformed
	}
	if p.Kind == "user" && (p.UserName == "" || len(p.Members) > 0) {
		return ErrMalformed
	}
	if len(p.Members) > maxMembers {
		return ErrMalformed
	}
	for _, member := range p.Members {
		if !lowerUUID.MatchString(member) {
			return ErrMalformed
		}
	}
	return nil
}

// members is never nil: a NULL array would violate NOT NULL.
func members(p Principal) []string {
	return append([]string{}, p.Members...)
}
