package hybrid

import (
	"context"
	"database/sql"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Enqueue writes one item of work for one active data plane in the caller's transaction, which
// must be bound to item.TenantID (tenancy.BindTx). It is the producers' seam: capability
// follows the tool-registry name pattern, environment is in the closed enum, and payload_ref,
// when set, is an object key under the tenant prefix: payload bytes never cross planes in an
// item. The id is a UUIDv7 or a producer's deterministic UUIDv8. No capability defines a
// descriptor schema (the eval-run producer's left with the data plane), so an item
// carrying any descriptor is refused (fail closed) until a producer defines its own;
// expires_at, when set, must follow issued_at (unset: the item never expires). Invalid items
// are ErrInvalid before the transaction is touched; an unknown or retired data plane is
// ErrNotFound and writes nothing.
func Enqueue(ctx context.Context, tx *sql.Tx, item WorkItem) error {
	if err := validateItem(ctx, item); err != nil {
		return err
	}
	if tx == nil {
		return ErrUnavailable
	}
	var descriptor, expires any
	if item.Descriptor != nil {
		descriptor = []byte(item.Descriptor)
	}
	if !item.ExpiresAt.IsZero() {
		expires = item.ExpiresAt.UTC()
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO hybrid_work_items (tenant_id, id, dataplane_id, capability, environment, issued_at, payload_ref,
		descriptor, expires_at)
		SELECT $1, $2, $3, $4, $5, $6, nullif($7, ''), $8::jsonb, coalesce($9::timestamptz, 'infinity') WHERE EXISTS (
			SELECT 1 FROM hybrid_dataplanes WHERE tenant_id = $1 AND dataplane_id = $3 AND state = 'active')`,
		item.TenantID, item.ID, item.DataplaneID, item.Capability, item.Environment, item.IssuedAt.UTC(), item.PayloadRef,
		descriptor, expires)
	if err != nil {
		return storeErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return ErrUnavailable
	} else if n != 1 {
		return ErrNotFound
	}
	return nil
}

// validateItem is Enqueue's pure validation (no I/O).
func validateItem(ctx context.Context, item WorkItem) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrInvalid
	}
	switch {
	case !itemUUID.MatchString(item.ID), !uuidV7.MatchString(item.TenantID), item.TenantID != scope.TenantID,
		!ValidDataplaneID(item.DataplaneID), len(item.Capability) > maxCapability, !capability.MatchString(item.Capability),
		!environments[item.Environment], item.IssuedAt.IsZero():
		return ErrInvalid
	}
	if item.PayloadRef != "" && !validPayloadRef(item.TenantID, item.PayloadRef) {
		return ErrInvalid
	}
	if !item.ExpiresAt.IsZero() && !item.ExpiresAt.After(item.IssuedAt) {
		return ErrInvalid
	}
	if item.Descriptor != nil {
		return ErrInvalid
	}
	return nil
}

// validPayloadRef accepts only a key the P0 object store itself derives for this tenant
// (object.TenantKey) that round-trips unchanged: no traversal, encoding or other tenant.
func validPayloadRef(tenantID, ref string) bool {
	prefix := "tenants/" + tenantID + "/"
	if len(ref) > maxPayloadRef || !strings.HasPrefix(ref, prefix) {
		return false
	}
	key, err := object.TenantKey(tenantID, strings.TrimPrefix(ref, prefix))
	return err == nil && key == ref
}
