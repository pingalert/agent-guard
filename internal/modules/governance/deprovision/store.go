package deprovision

// The cascade store over governance 0033 and 0056 (principal_deprovision_cascades). Every statement runs
// in a tenant-bound transaction (tenancy.BindTx); FORCE RLS on app.tenant_id is the boundary.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
)

// sweepMinAge: the sweep leaves a cascade younger than this to its trigger's own run.
const sweepMinAge = 5 * time.Minute

// sweepBatch bounds one sweep run.
const sweepBatch = 50

// MaxLogins bounds the logins of one cascade, covered and unclear each (governance 0056).
const MaxLogins = 100

// ErrInvalidRequest is a malformed cascade row or argument.
var ErrInvalidRequest = errors.New("deprovision: invalid cascade request")

// Request is the cascade row the deprovision transaction records for a user.
type Request struct {
	ID              string
	TenantID        string
	SCIMPrincipalID string
	// DeactivatedAt is principals.deactivated_at of the transition (the insert guard checks it).
	DeactivatedAt time.Time
	// Logins are the person's proven logins, which the cascade settles, the surest first; none when none is recorded.
	Logins []string
	// UnclearLogins signed in as the entry but are not proven to be the person's: named in the evidence, never settled.
	UnclearLogins   []string
	SessionsRevoked int
	CreatedAt       time.Time
	// Further is true for logins that were proven after the deactivation was recorded: the row is its next part.
	Further bool
}

func (r Request) valid() bool {
	return types.Valid(types.PrincipalID(r.ID)) && types.Valid(types.TenantID(r.TenantID)) && types.Valid(types.PrincipalID(r.SCIMPrincipalID)) &&
		validLogins(r.Logins) && validLogins(r.UnclearLogins) && r.SessionsRevoked >= 0 &&
		!r.DeactivatedAt.IsZero() && !r.CreatedAt.IsZero()
}

func validLogins(ids []string) bool {
	for _, id := range ids {
		if !types.Valid(types.PrincipalID(id)) {
			return false
		}
	}
	return len(ids) <= MaxLogins
}

// InsertTx records r, pending, in the caller's tenant-bound deprovision transaction (control-api's
// SCIM audit sink). A second insert for the same transition does nothing, unless r is Further. The insert runs under a
// savepoint, so a refused insert leaves the caller's transaction usable and its error is the only
// thing that stops the deprovision: the caller must fail the whole transaction on any error.
func InsertTx(ctx context.Context, tx *sql.Tx, r Request) error {
	if tx == nil || !r.valid() {
		return ErrInvalidRequest
	}
	var login any
	if len(r.Logins) > 0 {
		login = r.Logins[0]
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT principal_deprovision_cascade`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at,
		login_principal_id, sessions_revoked, created_at, login_principal_ids, unclear_login_ids, part)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::uuid[], $9::uuid[], CASE WHEN $10 THEN (SELECT coalesce(max(part), 0) + 1
			FROM principal_deprovision_cascades WHERE scim_principal_id = $3 AND deactivated_at = $4) ELSE 1 END) ON CONFLICT DO NOTHING`,
		r.ID, r.TenantID, r.SCIMPrincipalID, r.DeactivatedAt, login, r.SessionsRevoked, r.CreatedAt.UTC(),
		pq.Array(append([]string{}, r.Logins...)), pq.Array(append([]string{}, r.UnclearLogins...)), r.Further)
	if err != nil {
		if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT principal_deprovision_cascade`); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT principal_deprovision_cascade`)
	return err
}

// uncoveredQuery lists those of $2 that no cascade of the latest deactivation of $1 covers, in their order: none for an
// entry that is active or whose deactivation has no recorded instant. An older row has only login_principal_id. A login
// that a cascade left alone, as its steps_done says from then on, is not covered by it: it may have to be settled after
// all, also when that is found out while the cascade is still pending.
const uncoveredQuery = `SELECT w.id::text FROM principals p, unnest($2::uuid[]) WITH ORDINALITY AS w(id, place)
	WHERE p.id = $1 AND p.kind = 'user' AND NOT p.active AND p.deactivated_at IS NOT NULL AND NOT EXISTS (
		SELECT 1 FROM principal_deprovision_cascades c WHERE c.tenant_id = p.tenant_id AND c.scim_principal_id = p.id
			AND c.deactivated_at = p.deactivated_at AND (c.login_principal_id = w.id OR w.id = ANY(c.login_principal_ids))
			AND NOT EXISTS (SELECT 1 FROM unnest(c.steps_done) AS e WHERE e LIKE 'left:%' AND strpos(e, w.id::text) > 0))
	ORDER BY w.place`

// UncoveredTx returns those of logins that no cascade of the SCIM principal's latest deactivation covers, in the
// caller's tenant-bound transaction.
func UncoveredTx(ctx context.Context, tx *sql.Tx, scimPrincipalID string, logins []string) ([]string, error) {
	if tx == nil || !types.Valid(types.PrincipalID(scimPrincipalID)) || !validLogins(logins) {
		return nil, ErrInvalidRequest
	}
	return queryIDs(ctx, tx, uncoveredQuery, scimPrincipalID, pq.Array(append([]string{}, logins...)))
}

// Uncovered is UncoveredTx in a read-only transaction of its own.
func Uncovered(ctx context.Context, db *sql.DB, tenantID, scimPrincipalID string, logins []string) ([]string, error) {
	if db == nil {
		return nil, errUnavailable
	}
	ctx, tx, err := bound(ctx, db, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return UncoveredTx(ctx, tx, scimPrincipalID, logins)
}

// settledQuery asks whether a cascade of a person's latest deactivation covers login $2, while the person is inactive.
const settledQuery = `SELECT EXISTS (SELECT 1 FROM principal_deprovision_cascades c
	JOIN principals p ON p.tenant_id = c.tenant_id AND p.id = c.scim_principal_id
	WHERE c.tenant_id = $1 AND (c.login_principal_id = $2 OR $2 = ANY(c.login_principal_ids))
		AND NOT p.active AND c.deactivated_at = p.deactivated_at)`

// Settled reports whether login belongs to a person who is deactivated now: a cascade of that deactivation covers it. An
// id that no cascade can name is not settled.
func Settled(ctx context.Context, db *sql.DB, tenantID, login string) (bool, error) {
	if db == nil {
		return false, errUnavailable
	}
	if !types.Valid(types.PrincipalID(login)) {
		return false, nil
	}
	ctx, tx, err := bound(ctx, db, tenantID, false)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var settled bool
	err = tx.QueryRowContext(ctx, settledQuery, tenantID, login).Scan(&settled)
	return settled, err
}

// returnedQuery lists those of $2 that belong to an active user of tenant $1 now, in their order. Two things must agree:
// the provider's subject of the sign-in is the user's external id, and the latest recorded sign-in belonged to that user.
// The record has no time of it, so it can be older than the deactivation: the user was there already. It is the proof by
// which that user's own deactivation would cover the login, so a login that is left alone here is settled then, if the
// external id is still the subject. A user name proves nothing, because it can pass to somebody else. Nor does an external
// id without a recorded sign-in of that user: what the login holds can then be from before its person left.
const returnedQuery = `SELECT w.id::text FROM unnest($2::uuid[]) WITH ORDINALITY AS w(id, place) WHERE EXISTS (
		SELECT 1 FROM login_principals l JOIN principals p ON p.tenant_id = l.tenant_id AND p.id = l.directory_id
		WHERE l.tenant_id = $1::uuid AND l.principal_id = w.id AND l.protocol = 'oidc'
			AND p.kind = 'user' AND p.active AND p.external_id = l.subject)
	ORDER BY w.place`

// returnedTx returns those of logins that belong to an active user now, in the caller's tenant-bound transaction.
func returnedTx(ctx context.Context, tx *sql.Tx, tenantID string, logins []string) ([]string, error) {
	if len(logins) == 0 {
		return nil, nil
	}
	return queryIDs(ctx, tx, returnedQuery, tenantID, pq.Array(logins))
}

// Besides the steps, steps_done holds one entry of leftPrefix and the ids of the logins that the cascade left alone. In a
// row that has one, a finished step is recorded as restPrefix and its name: done for the rest. A worker that does not
// know these entries finds the step not done, and cannot complete what this one left.
const (
	leftPrefix = "left:"
	restPrefix = "rest:"
)

func isLeft(entry string) bool { return strings.HasPrefix(entry, leftPrefix) }

// leftLogins are the logins that steps_done says were left alone.
func leftLogins(stepsDone []string) []string {
	i := slices.IndexFunc(stepsDone, isLeft)
	if i < 0 {
		return nil
	}
	return strings.Split(strings.TrimPrefix(stepsDone[i], leftPrefix), ",")
}

// Pending returns the pending cascade ids of one SCIM principal in the tenant, oldest first.
func Pending(ctx context.Context, db *sql.DB, tenantID, scimPrincipalID string) ([]string, error) {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.PrincipalID(scimPrincipalID)) {
		return nil, ErrInvalidRequest
	}
	return readIDs(ctx, db, tenantID, `SELECT id::text FROM principal_deprovision_cascades
		WHERE scim_principal_id = $1 AND state = 'pending' ORDER BY created_at, id`, scimPrincipalID)
}

// pendingCascades is the sweep query: at most sweepBatch pending cascades created at or before
// before, least recently attempted first (a cascade that keeps failing does not starve newer ones).
func pendingCascades(ctx context.Context, db *sql.DB, tenantID string, before time.Time) ([]string, error) {
	return readIDs(ctx, db, tenantID, `SELECT id::text FROM principal_deprovision_cascades
		WHERE state = 'pending' AND created_at <= $1
		ORDER BY coalesce(last_attempt_at, created_at), id LIMIT $2`, before.UTC(), sweepBatch)
}

func readIDs(ctx context.Context, db *sql.DB, tenantID, query string, args ...any) ([]string, error) {
	if db == nil {
		return nil, errUnavailable
	}
	ctx, tx, err := bound(ctx, db, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ids, err := queryIDs(ctx, tx, query, args...)
	if err != nil {
		return nil, err
	}
	return ids, tx.Commit()
}

// queryIDs runs a query whose rows are one text id each.
func queryIDs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

var errUnavailable = errors.New("deprovision: cascade store unavailable")

// bound opens a transaction bound to tenantID.
func bound(ctx context.Context, db *sql.DB, tenantID string, write bool) (context.Context, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, ErrInvalidRequest
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, nil, err
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, nil, err
	}
	return ctx, tx, nil
}

// cascadeRow is the locked row CompleteCascade and BeginCascade read.
type cascadeRow struct {
	state, scimPrincipalID string
	logins, unclear        []string
	stepsDone              []string
	deactivatedAt          time.Time
	sessionsRevoked        int
}

// loginColumns are a row's covered and unclear logins. A row that an older control API wrote has the one login it names,
// or none, and no unclear one.
const loginColumns = `coalesce(login_principal_ids, array_remove(ARRAY[login_principal_id], NULL))::text[], coalesce(unclear_login_ids, '{}')::text[]`

// lockCascade reads one row FOR UPDATE; sql.ErrNoRows when the tenant has none.
func lockCascade(ctx context.Context, tx *sql.Tx, id string) (cascadeRow, error) {
	var r cascadeRow
	err := tx.QueryRowContext(ctx, `SELECT state, scim_principal_id::text, `+loginColumns+`, steps_done, deactivated_at, sessions_revoked
		FROM principal_deprovision_cascades WHERE id = $1 FOR UPDATE`, id).
		Scan(&r.state, &r.scimPrincipalID, pq.Array(&r.logins), pq.Array(&r.unclear), pq.Array(&r.stepsDone), &r.deactivatedAt, &r.sessionsRevoked)
	return r, err
}
