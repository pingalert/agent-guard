package testkit

import (
	"context"
	"database/sql"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
)

// ConsumerHarness uses a durable tenant-scoped uniqueness constraint, never process memory.
type ConsumerHarness struct{ DB *sql.DB }

// Consume reports whether the event became visible for the first time.
func (h ConsumerHarness) Consume(ctx context.Context, e *platformv1.PlatformCloudEventV1) (bool, error) {
	if h.DB == nil || e == nil {
		return false, errors.New("consumer unavailable")
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != e.Tenantid {
		return false, tenancy.ErrTenantContextRequired
	}
	if _, err := contracts.ParseCloudEventJSON([]byte(protojson.MarshalOptions{EmitUnpopulated: true}.Format(e))); err != nil {
		return false, errors.New("invalid consumer event")
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, errors.New("consumer storage unavailable")
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return false, errors.New("consumer scope unavailable")
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO consumer_events (tenant_id,idempotency_key,event_id) VALUES ($1,$2,$3) ON CONFLICT (tenant_id,idempotency_key) DO NOTHING", scope.TenantID, e.Idempotencykey, e.Id)
	if err != nil {
		return false, errors.New("consumer write failed")
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, errors.New("consumer write failed")
	}
	if err := tx.Commit(); err != nil {
		return false, errors.New("consumer commit failed")
	}
	return count == 1, nil
}
