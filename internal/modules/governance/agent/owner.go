package agent

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// VersionOwner is the agent owner contract other products read in process: the sponsor
// principal of the live agent that owns agent version id, in the tenant of ctx. It is a
// system read for in-process consumers that act on no person's behalf (the DEP qualification
// notifier resolving a notification's recipient, cmd/control-api/qualification_notifier.go),
// so it needs the tenant scope and the agp.core pack but no actor. A malformed id, a version
// of another tenant (RLS) and a version of a deleted agent are ErrNotFound, and so is a tenant
// without agp.core (TestVersionOwnerDeniesBeforeDatabase). The read is scoped by RLS alone
// (tenancy.BindTx over FORCE ROW LEVEL SECURITY), never by an actor.: a consumer that
// cannot resolve an owner for any of these reasons cannot succeed on retry; the DEP notifier
// reports it as unavailable, the outbox retries a bounded number of times and then poisons
// the event, which is the operator-visible dead letter (never a silent drop).
func (s *Service) VersionOwner(ctx context.Context, id types.AgentVersionID) (types.PrincipalID, error) {
	if !s.enabled(ctx) {
		return "", ErrNotFound
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return "", ErrUnauthenticated
	}
	if !types.Valid(id) {
		return "", ErrNotFound
	}
	if s.db == nil {
		return "", ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", ErrUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return "", ErrUnavailable
	}
	var owner string
	err = tx.QueryRowContext(ctx, `SELECT a.sponsor_principal_id::text FROM agent_versions v
		JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id
		WHERE v.id = $1 AND a.deleted_at IS NULL`, string(id)).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", ErrUnavailable
	}
	if err = commit(tx); err != nil {
		return "", err
	}
	return types.PrincipalID(owner), nil
}
