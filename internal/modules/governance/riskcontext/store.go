package riskcontext

import (
	"context"
	"database/sql"
	"errors"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx); forced RLS on
// app.tenant_id is the isolation boundary, so no query takes a tenant predicate from the
// caller. A row of another tenant is invisible: it reads exactly like a missing row.

// committedEvent is the outbox record of an idempotency key.
type committedEvent struct {
	Type, Subject, Hash string
}

// txStore is one tenant-bound transaction (Postgres in production, a fake in unit tests).
type txStore interface {
	lock(ctx context.Context, name string) error
	eventForKey(ctx context.Context, key string) (committedEvent, bool, error)
	subjectExists(ctx context.Context, kind string, s Subject) (bool, error)
	insertProposal(ctx context.Context, tenantID string, p proposalRow) error
	proposalByID(ctx context.Context, id string, forUpdate bool) (proposalRow, error)
	// listProposals reads up to limit proposals after the given position, newest first (list.go).
	listProposals(ctx context.Context, tenantID, state string, after *proposalPosition, limit int) ([]proposalRow, error)
	// currentRevision is the subject's current value revision, 0 when it has none.
	currentRevision(ctx context.Context, kind string, s Subject) (int, error)
	// writeValue is a compare-and-set from revision-1 to revision (insert when revision is 1).
	writeValue(ctx context.Context, tenantID, kind string, s Subject, value, revision int, proposedBy, approvedBy string, at time.Time) error
	// decide moves a pending proposal to state; a proposal no longer pending is ErrPrecondition.
	decide(ctx context.Context, id, state, decidedBy string, at time.Time) error
	agentTrust(ctx context.Context, agentID string) (AgentTrust, error)
	toolBlast(ctx context.Context, name string, version int) (ToolBlast, error)
	emit(ctx context.Context, row audit.Event, event *platformv1.PlatformCloudEventV1) error
	// covers is binding.Covers for a proposal's subject.
	covers(ctx context.Context, tenantID, principalID, role, kind string, s Subject) (bool, error)
}

// store opens tenant-bound transactions. fn's nil error commits; keepError commits and then
// returns its wrapped error; any other error rolls back.
type store interface {
	inTx(ctx context.Context, write bool, fn func(txStore) error) error
}

// keepError commits the transaction and returns err (an expiry is recorded, then refused).
type keepError struct{ err error }

func (k *keepError) Error() string { return k.err.Error() }

// pgStore is the Postgres store.
type pgStore struct {
	db     *sql.DB
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

func (s pgStore) inTx(ctx context.Context, write bool, fn func(txStore) error) error {
	if s.db == nil {
		return ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	err = fn(pgTx{tx: tx, store: s})
	var keep *keepError
	if err != nil && !errors.As(err, &keep) {
		return storeErr(err)
	}
	if cerr := tx.Commit(); cerr != nil {
		return ErrUnavailable
	}
	if keep != nil {
		return keep.err
	}
	return nil
}

type pgTx struct {
	tx    *sql.Tx
	store pgStore
}

func (t pgTx) lock(ctx context.Context, name string) error {
	_, err := t.tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", name)
	return err
}

func (t pgTx) eventForKey(ctx context.Context, key string) (committedEvent, bool, error) {
	var ev committedEvent
	var hash sql.NullString
	err := t.tx.QueryRowContext(ctx, `SELECT event_type, aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&ev.Type, &ev.Subject, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return committedEvent{}, false, nil
	}
	if err != nil {
		return committedEvent{}, false, err
	}
	ev.Hash = hash.String
	return ev, true, nil
}

// covers is binding.Covers for a proposal's subject: a trust proposal's agent by its sponsor, read in
// this transaction from a live agent (a deleted or unknown agent has no owner). A blast-radius proposal names a
// tool, which no agent set holds: it is never covered.
func (t pgTx) covers(ctx context.Context, tenantID, principalID, role, kind string, s Subject) (bool, error) {
	if kind != KindTrust {
		return false, nil
	}
	var sponsor string
	err := t.tx.QueryRowContext(ctx, `SELECT sponsor_principal_id::text FROM agents WHERE id = $1::uuid AND deleted_at IS NULL`, s.AgentID).Scan(&sponsor)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	covered, err := binding.Covers(ctx, t.tx, tenantID, principalID, role, []string{sponsor})
	if err != nil {
		return false, ErrUnavailable
	}
	return covered, nil
}

func (t pgTx) subjectExists(ctx context.Context, kind string, s Subject) (bool, error) {
	var ok bool
	var err error
	switch kind {
	case KindTrust:
		err = t.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1::uuid AND deleted_at IS NULL)`, s.AgentID).Scan(&ok)
	case KindBlast:
		err = t.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
			WHERE t.name = $1 AND v.ordinal = $2 AND t.deleted_at IS NULL)`, s.Tool.ToolName, s.Tool.ToolVersion).Scan(&ok)
	default:
		return false, ErrInvalid
	}
	return ok, err
}

func (t pgTx) insertProposal(ctx context.Context, tenantID string, p proposalRow) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO risk_context_proposals (tenant_id, id, kind, subject, value, base_revision, state, proposed_by,
		created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9)`,
		tenantID, p.ID, p.Kind, p.Subject, p.Value, p.BaseRevision, p.ProposedBy, p.CreatedAt, p.ExpiresAt)
	return err
}

func (t pgTx) proposalByID(ctx context.Context, id string, forUpdate bool) (proposalRow, error) {
	query := `SELECT ` + proposalColumns + ` FROM risk_context_proposals WHERE id = $1::uuid`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	p, err := scanProposal(t.tx.QueryRowContext(ctx, query, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return proposalRow{}, ErrNotFound
	}
	return p, err
}

func (t pgTx) currentRevision(ctx context.Context, kind string, s Subject) (int, error) {
	var revision int
	var err error
	switch kind {
	case KindTrust:
		err = t.tx.QueryRowContext(ctx, `SELECT revision FROM agent_trust_scores WHERE agent_id = $1::uuid FOR UPDATE`, s.AgentID).Scan(&revision)
	case KindBlast:
		err = t.tx.QueryRowContext(ctx, `SELECT revision FROM tool_blast_radius WHERE tool_name = $1 AND tool_version = $2 FOR UPDATE`,
			s.Tool.ToolName, s.Tool.ToolVersion).Scan(&revision)
	default:
		return 0, ErrInvalid
	}
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return revision, err
}

func (t pgTx) writeValue(ctx context.Context, tenantID, kind string, s Subject, value, revision int, proposedBy, approvedBy string, at time.Time) error {
	var result sql.Result
	var err error
	switch {
	case kind == KindTrust && revision == 1:
		result, err = t.tx.ExecContext(ctx, `INSERT INTO agent_trust_scores (tenant_id, agent_id, trust_score, revision, updated_at, proposed_by, approved_by)
			VALUES ($1, $2, $3, 1, $4, $5, $6) ON CONFLICT DO NOTHING`, tenantID, s.AgentID, value, at, proposedBy, approvedBy)
	case kind == KindTrust:
		result, err = t.tx.ExecContext(ctx, `UPDATE agent_trust_scores SET trust_score = $1, revision = $2, updated_at = $3, proposed_by = $4, approved_by = $5
			WHERE agent_id = $6::uuid AND revision = $2 - 1`, value, revision, at, proposedBy, approvedBy, s.AgentID)
	case kind == KindBlast && revision == 1:
		result, err = t.tx.ExecContext(ctx, `INSERT INTO tool_blast_radius (tenant_id, tool_name, tool_version, blast_radius, revision, updated_at, proposed_by,
			approved_by) VALUES ($1, $2, $3, $4, 1, $5, $6, $7) ON CONFLICT DO NOTHING`,
			tenantID, s.Tool.ToolName, s.Tool.ToolVersion, value, at, proposedBy, approvedBy)
	case kind == KindBlast:
		result, err = t.tx.ExecContext(ctx, `UPDATE tool_blast_radius SET blast_radius = $1, revision = $2, updated_at = $3, proposed_by = $4, approved_by = $5
			WHERE tool_name = $6 AND tool_version = $7 AND revision = $2 - 1`,
			value, revision, at, proposedBy, approvedBy, s.Tool.ToolName, s.Tool.ToolVersion)
	default:
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return reasonErr(ErrConflict, ReasonRevisionConflict)
	}
	return nil
}

func (t pgTx) decide(ctx context.Context, id, state, decidedBy string, at time.Time) error {
	var by any
	if decidedBy != "" {
		by = decidedBy
	}
	result, err := t.tx.ExecContext(ctx, `UPDATE risk_context_proposals SET state = $1, decided_by = $2::uuid, decided_at = $3
		WHERE id = $4::uuid AND state = 'pending'`, state, by, at, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return reasonErr(ErrPrecondition, ReasonNotPending)
	}
	return nil
}

func (t pgTx) agentTrust(ctx context.Context, agentID string) (AgentTrust, error) {
	var v AgentTrust
	err := t.tx.QueryRowContext(ctx, `SELECT agent_id::text, trust_score, revision, updated_at, proposed_by::text, approved_by::text
		FROM agent_trust_scores WHERE agent_id = $1::uuid`, agentID).Scan(&v.AgentID, &v.TrustScore, &v.Revision, &v.UpdatedAt, &v.ProposedBy, &v.ApprovedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentTrust{}, ErrNotFound
	}
	v.UpdatedAt = v.UpdatedAt.UTC()
	return v, err
}

func (t pgTx) toolBlast(ctx context.Context, name string, version int) (ToolBlast, error) {
	var v ToolBlast
	err := t.tx.QueryRowContext(ctx, `SELECT tool_name, tool_version, blast_radius, revision, updated_at, proposed_by::text, approved_by::text
		FROM tool_blast_radius WHERE tool_name = $1 AND tool_version = $2`, name, version).
		Scan(&v.ToolName, &v.ToolVersion, &v.BlastRadius, &v.Revision, &v.UpdatedAt, &v.ProposedBy, &v.ApprovedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return ToolBlast{}, ErrNotFound
	}
	v.UpdatedAt = v.UpdatedAt.UTC()
	return v, err
}

func (t pgTx) emit(ctx context.Context, row audit.Event, event *platformv1.PlatformCloudEventV1) error {
	if _, err := t.store.audit.AppendTx(ctx, t.tx, row); err != nil {
		return ErrUnavailable
	}
	if err := t.store.outbox.AddTx(ctx, t.tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

// lookup is the invoke-time read of one call's factors in a tenant-bound read-only
// transaction. ok=false for a factor is a miss or an error: the caller uses the worst case.
// A value whose agent or tool version is no longer live in the registry is stale and is
// never returned.
type lookup func(ctx context.Context, agentID, capability string, toolVersion int) (trust int, trustOK bool, blast int, blastOK bool)

func pgLookup(db *sql.DB) lookup {
	return func(ctx context.Context, agentID, capability string, toolVersion int) (int, bool, int, bool) {
		if db == nil {
			return 0, false, 0, false
		}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return 0, false, 0, false
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return 0, false, 0, false
		}
		var trust, blast int
		trustOK, blastOK := false, false
		if agentID != "" {
			trustOK = tx.QueryRowContext(ctx, `SELECT s.trust_score FROM agent_trust_scores s
				JOIN agents a ON a.id = s.agent_id AND a.tenant_id = s.tenant_id
				WHERE s.agent_id = $1::uuid AND a.deleted_at IS NULL`, agentID).Scan(&trust) == nil
		}
		blastOK = tx.QueryRowContext(ctx, `SELECT b.blast_radius FROM tool_blast_radius b
			JOIN tools t ON t.tenant_id = b.tenant_id AND t.name = b.tool_name
			JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id AND v.ordinal = b.tool_version
			WHERE b.tool_name = $1 AND b.tool_version = $2 AND t.deleted_at IS NULL`, capability, toolVersion).Scan(&blast) == nil
		if tx.Commit() != nil {
			return 0, false, 0, false
		}
		return trust, trustOK, blast, blastOK
	}
}
