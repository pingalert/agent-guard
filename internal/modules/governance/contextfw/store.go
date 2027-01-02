package contextfw

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx); RLS on app.tenant_id
// is the isolation boundary, so no query takes a tenant predicate from the caller.

const aclColumns = `SELECT tenant_id::text, source_id::text, allow_principals::text[], allow_purposes, max_classification, allow_regions,
	injection_threshold, on_injection, version, updated_at FROM context_source_acls`

const retrievalColumns = `SELECT id::text, source_id::text, purpose, classification, destination_kind, destination_id, destination_region,
	decision, reason, max_classification, allow_regions, injection_threshold, on_injection, policy_digest, created_at FROM context_retrievals`

type rowScanner interface{ Scan(...any) error }

func scanACL(row rowScanner) (SourceACL, error) {
	var a SourceACL
	err := row.Scan(&a.TenantID, &a.SourceID, pq.Array(&a.AllowPrincipals), pq.Array(&a.AllowPurposes), &a.MaxClassification,
		pq.Array(&a.AllowRegions), &a.InjectionThreshold, &a.OnInjection, &a.Version, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SourceACL{}, ErrNotFound
	}
	if err != nil {
		return SourceACL{}, err
	}
	if a.AllowRegions == nil {
		a.AllowRegions = []string{}
	}
	a.UpdatedAt = a.UpdatedAt.UTC()
	a.PolicyDigest = a.Digest()
	return a, nil
}

// aclBySource reads one ACL; forUpdate locks the row for a replacing PUT.
func aclBySource(ctx context.Context, tx *sql.Tx, sourceID string, forUpdate bool) (SourceACL, error) {
	query := aclColumns + ` WHERE source_id = $1::uuid`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	return scanACL(tx.QueryRowContext(ctx, query, sourceID))
}

// listACLs reads up to limit ACLs after cursor ("" for the first page) in source_id order.
// uuid order is the order of the canonical lowercase text, so the cursor is stable.
func listACLs(ctx context.Context, tx *sql.Tx, cursor string, limit int) ([]SourceACL, error) {
	var after any
	if cursor != "" {
		after = cursor
	}
	rows, err := tx.QueryContext(ctx, aclColumns+` WHERE ($1::uuid IS NULL OR source_id > $1::uuid) ORDER BY source_id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SourceACL{}
	for rows.Next() {
		a, err := scanACL(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func insertACL(ctx context.Context, tx *sql.Tx, a SourceACL) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO context_source_acls (tenant_id, source_id, allow_principals, allow_purposes, max_classification,
		allow_regions, injection_threshold, on_injection, version, created_at, updated_at) VALUES ($1,$2,$3::uuid[],$4,$5,$6,$7,$8,$9,$10,$10)`,
		a.TenantID, a.SourceID, pq.Array(a.AllowPrincipals), pq.Array(a.AllowPurposes), a.MaxClassification, pq.Array(a.AllowRegions),
		a.InjectionThreshold, a.OnInjection, a.Version, a.UpdatedAt)
	return err
}

// updateACL is a compare-and-set on version: a lost race affects no row.
func updateACL(ctx context.Context, tx *sql.Tx, a SourceACL) error {
	result, err := tx.ExecContext(ctx, `UPDATE context_source_acls SET allow_principals = $1::uuid[], allow_purposes = $2, max_classification = $3,
		allow_regions = $4, injection_threshold = $8, on_injection = $9, version = $5, updated_at = $6 WHERE source_id = $7::uuid AND version = $5 - 1`,
		pq.Array(a.AllowPrincipals), pq.Array(a.AllowPurposes), a.MaxClassification, pq.Array(a.AllowRegions), a.Version, a.UpdatedAt, a.SourceID,
		a.InjectionThreshold, a.OnInjection)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}

type retrievalRow struct {
	Retrieval
	tenantID, principal, queryRef, key string
	aclVersion                         int
}

func insertRetrieval(ctx context.Context, tx *sql.Tx, r retrievalRow) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO context_retrievals (id, tenant_id, principal_id, purpose, source_id, query_ref, classification,
		destination_kind, destination_id, destination_region, decision, reason, max_classification, allow_regions, policy_digest, acl_version,
		created_at, idempotency_key, injection_threshold, on_injection) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		r.ID, r.tenantID, r.principal, r.Purpose, r.SourceID, r.queryRef, pq.Array(r.Classification), r.Destination.Kind, r.Destination.ID,
		r.Destination.Region, r.Decision, r.Reason, r.MaxClassification, pq.Array(r.AllowRegions), r.PolicyDigest, r.aclVersion, r.CreatedAt, r.key,
		r.InjectionThreshold, r.OnInjection)
	return err
}

func retrievalByKey(ctx context.Context, tx *sql.Tx, key string) (Retrieval, error) {
	var r Retrieval
	err := tx.QueryRowContext(ctx, retrievalColumns+` WHERE idempotency_key = $1`, key).Scan(&r.ID, &r.SourceID, &r.Purpose, pq.Array(&r.Classification),
		&r.Destination.Kind, &r.Destination.ID, &r.Destination.Region, &r.Decision, &r.Reason, &r.MaxClassification, pq.Array(&r.AllowRegions),
		&r.InjectionThreshold, &r.OnInjection, &r.PolicyDigest, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Retrieval{}, ErrNotFound
	}
	if err != nil {
		return Retrieval{}, err
	}
	if r.AllowRegions == nil {
		r.AllowRegions = []string{}
	}
	r.CreatedAt = r.CreatedAt.UTC()
	return r, nil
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

func lock(ctx context.Context, tx *sql.Tx, name string) error {
	_, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", name)
	return err
}
