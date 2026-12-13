package delegation

import (
	"context"
	"database/sql"
	"errors"
	"time"

	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx); RLS on app.tenant_id
// is the isolation boundary, so no query takes a tenant predicate from the caller.

const selectColumns = `SELECT id::text, tenant_id::text, grantor_principal_id::text, grantee_principal_id::text, coalesce(parent_id::text, ''),
	capabilities, environments, not_before, expires_at, chain_depth, sponsor_principal_id::text, state, created_at FROM delegations`

// listLimit bounds GET /v1/delegations.
const listLimit = 500

// grantsPageQuery locks one keyset page of the chain of $1's grants: every delegation $1 granted and every
// descendant of one, of any state (so descendants of a revoked root are reached), of which only the active
// rows and the rows carrying this cascade's key ($2 is the cascade id) are selected, after the cursor $3, at
// most $4. RLS confines it to the bound tenant.
const grantsPageQuery = `WITH RECURSIVE chain AS (
		SELECT id FROM delegations
		WHERE grantor_principal_id = $1::uuid
		UNION SELECT d.id FROM delegations d JOIN chain c ON d.parent_id = c.id
	)` + selectColumns + ` WHERE id IN (SELECT id FROM chain) AND id > $3::uuid
		AND (state = 'active' OR EXISTS (SELECT 1 FROM outbox_events o
			WHERE o.idempotency_key = 'deprovision:' || encode(sha256(convert_to($2::text || ':' || delegations.id::text, 'UTF8')), 'hex')))
		ORDER BY id LIMIT $4 FOR UPDATE`

// grantsByCascadeQuery reads one keyset page of the rows of $1's chain that carry this cascade's
// revocation: the event under the row's cascade key ($2 is the cascade id) is agp.delegation.revoked,
// its subject is the row and its request_sha256 is the cascade hash $4; after the cursor $3, at most $5.
const grantsByCascadeQuery = `WITH RECURSIVE tree AS (
		SELECT r.id FROM delegations r WHERE r.grantor_principal_id = $1::uuid
		UNION SELECT k.id FROM delegations k JOIN tree t ON k.parent_id = t.id
	)
	SELECT g.id::text FROM delegations g JOIN outbox_events o
		ON o.idempotency_key = 'deprovision:' || encode(sha256(convert_to($2::text || ':' || g.id::text, 'UTF8')), 'hex')
	WHERE g.id IN (SELECT id FROM tree) AND g.id > $3::uuid
		AND o.event_type = 'agp.delegation.revoked' AND o.aggregate_id = g.id::text AND o.payload->'data'->>'request_sha256' = $4
	ORDER BY g.id LIMIT $5`

type scanner interface{ Scan(...any) error }

func scanDelegation(row scanner) (shared.Delegation, error) {
	var d shared.Delegation
	var tenant, grantor, grantee, sponsor string
	err := row.Scan(&d.ID, &tenant, &grantor, &grantee, &d.ParentID, pq.Array(&d.Capabilities), pq.Array(&d.Environments),
		&d.NotBefore, &d.ExpiresAt, &d.ChainDepth, &sponsor, &d.State, &d.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.Delegation{}, ErrNotFound
	}
	if err != nil {
		return shared.Delegation{}, err
	}
	d.TenantID, d.GrantorPrincipalID, d.GranteePrincipalID, d.SponsorPrincipalID = types.TenantID(tenant), types.PrincipalID(grantor), types.PrincipalID(grantee), types.PrincipalID(sponsor)
	d.NotBefore, d.ExpiresAt, d.CreatedAt = d.NotBefore.UTC(), d.ExpiresAt.UTC(), d.CreatedAt.UTC()
	return d, nil
}

func insertDelegation(ctx context.Context, tx *sql.Tx, d shared.Delegation, key string) error {
	var parent any
	if d.ParentID != "" {
		parent = d.ParentID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
		environments, not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		d.ID, d.TenantID, d.GrantorPrincipalID, d.GranteePrincipalID, parent, pq.Array(d.Capabilities), pq.Array(d.Environments),
		d.NotBefore, d.ExpiresAt, d.ChainDepth, d.SponsorPrincipalID, d.State, d.CreatedAt, key)
	return err
}

func delegationByID(ctx context.Context, tx *sql.Tx, id string) (shared.Delegation, error) {
	if !types.Valid(types.PrincipalID(id)) {
		return shared.Delegation{}, ErrNotFound
	}
	return scanDelegation(tx.QueryRowContext(ctx, selectColumns+` WHERE id = $1::uuid`, id))
}

func delegationByKey(ctx context.Context, tx *sql.Tx, key string) (shared.Delegation, error) {
	return scanDelegation(tx.QueryRowContext(ctx, selectColumns+` WHERE idempotency_key = $1`, key))
}

func listDelegations(ctx context.Context, tx *sql.Tx) ([]shared.Delegation, error) {
	rows, err := tx.QueryContext(ctx, selectColumns+` ORDER BY created_at, id LIMIT $1`, listLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []shared.Delegation{}
	for rows.Next() {
		d, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, d)
	}
	return items, rows.Err()
}

// revokeDelegation is a compare-and-set on state: a concurrent revoke loses (no row).
func revokeDelegation(ctx context.Context, tx *sql.Tx, id string, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE delegations SET state = 'revoked', revoked_at = $1 WHERE id = $2::uuid AND state = 'active'`, at, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrPrecondition
	}
	return nil
}

// eventForKey returns the committed mutation for an idempotency key, if any.
func eventForKey(ctx context.Context, tx *sql.Tx, key string) (eventType, subject, hash string, found bool, err error) {
	var gotHash sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT event_type, aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&eventType, &subject, &gotHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return eventType, subject, gotHash.String, true, nil
}

// grantsPage locks one page of the chain (grantsPageQuery).
func grantsPage(ctx context.Context, tx *sql.Tx, principalID, cascadeID, cursor string, limit int) ([]shared.Delegation, error) {
	rows, err := tx.QueryContext(ctx, grantsPageQuery, principalID, cascadeID, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []shared.Delegation
	for rows.Next() {
		d, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, d)
	}
	return items, rows.Err()
}

// grantsByCascade reads one page of this cascade's revocations (grantsByCascadeQuery).
func grantsByCascade(ctx context.Context, tx *sql.Tx, principalID, cascadeID, cursor, hash string, limit int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, grantsByCascadeQuery, principalID, cascadeID, cursor, hash, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
