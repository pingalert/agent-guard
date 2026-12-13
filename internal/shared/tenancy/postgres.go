package tenancy

import (
	"context"
	"database/sql"
	"errors"

	_ "github.com/lib/pq"
)

type PostgresStore struct {
	db       *sql.DB
	topology Topology
}

func NewPostgres(db *sql.DB, topology Topology) (*PostgresStore, error) {
	if err := knownTopology(topology); err != nil {
		return nil, err
	}
	return &PostgresStore{db: db, topology: topology}, nil
}

func (s *PostgresStore) Topology() Topology { return s.topology }

func (s *PostgresStore) GetTenant(ctx context.Context, id string) (Tenant, error) {
	if _, ok := FromContext(ctx); !ok {
		return Tenant{}, ErrTenantContextRequired
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Tenant{}, err
	}
	defer tx.Rollback()
	if err = BindTx(ctx, tx); err != nil {
		return Tenant{}, err
	}
	var result Tenant
	err = tx.QueryRowContext(ctx, "SELECT id, organization_id, slug, state FROM tenants WHERE id = $1", id).Scan(&result.ID, &result.OrganizationID, &result.Slug, &result.State)
	if errors.Is(err, sql.ErrNoRows) {
		return Tenant{}, ErrNotFound
	}
	if err != nil {
		return Tenant{}, err
	}
	if err = tx.Commit(); err != nil {
		return Tenant{}, err
	}
	return result, nil
}

func BindTx(ctx context.Context, tx *sql.Tx) error {
	scope, ok := FromContext(ctx)
	if !ok {
		return ErrTenantContextRequired
	}
	_, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", scope.TenantID)
	return err
}
