package archive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// RetentionClass is an audit object class with its own retention period.
type RetentionClass string

const (
	ClassAuditEvents         RetentionClass = "audit_events"
	ClassAgentTrail          RetentionClass = "agent_trail"
	ClassPrivilegedReadAlert RetentionClass = "privileged_read_alert"

	ActionRetentionSweep = "platform.audit.retention_sweep"
)

const day = 24 * time.Hour

var retentionPeriods = map[RetentionClass]time.Duration{
	ClassAuditEvents:         365 * day,
	ClassAgentTrail:          30 * day,
	ClassPrivilegedReadAlert: 365 * day,
}

// RetentionClasses lists the classes in stable (sorted) order.
func RetentionClasses() []RetentionClass {
	out := make([]RetentionClass, 0, len(retentionPeriods))
	for c := range retentionPeriods {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// RetentionPeriod is the minimum retention for a class; unknown classes are ErrInvalid.
func RetentionPeriod(class RetentionClass) (time.Duration, error) {
	period, ok := retentionPeriods[class]
	if !ok {
		return 0, fmt.Errorf("unknown retention class %q: %w", class, ErrInvalid)
	}
	return period, nil
}

// RetainUntil is the earliest time an object of the class created at createdAt may go.
func RetainUntil(class RetentionClass, createdAt time.Time) (time.Time, error) {
	period, err := RetentionPeriod(class)
	if err != nil {
		return time.Time{}, err
	}
	if createdAt.IsZero() {
		return time.Time{}, ErrInvalid
	}
	return createdAt.UTC().Add(period), nil
}

// TrailRetentionCutoff is the agent_trail boundary: links older than this may expire.
func TrailRetentionCutoff(now time.Time) time.Time {
	return now.UTC().Add(-retentionPeriods[ClassAgentTrail])
}

// Hold is the tenant legal hold (tenants.legal_hold).
type Hold struct{ Held bool }

// Decision is the retention verdict for one object.
type Decision struct {
	Class       RetentionClass
	RetainUntil time.Time
	Expired     bool
	Deletable   bool
	// Reason is retention_active, retention_elapsed or legal_hold.
	Reason string
}

// Decide applies class retention and legal hold. A legal hold always blocks deletion;
// nothing is deletable before its retention elapses.
func Decide(class RetentionClass, createdAt, now time.Time, hold Hold) (Decision, error) {
	until, err := RetainUntil(class, createdAt)
	if err != nil {
		return Decision{}, err
	}
	d := Decision{Class: class, RetainUntil: until}
	switch {
	case now.Before(until) || now.Equal(until):
		d.Reason = "retention_active"
	case hold.Held:
		d.Expired, d.Reason = true, "legal_hold"
	default:
		d.Expired, d.Deletable, d.Reason = true, true, "retention_elapsed"
	}
	return d, nil
}

// SweepResult reports one retention sweep of the caller tenant's agent trail links.
type SweepResult struct {
	Held    bool      `json:"held"`
	Deleted int64     `json:"deleted"`
	Cutoff  time.Time `json:"cutoff"`
}

// RetentionSweeper expires agent_trail links past 30 days unless the tenant is on legal
// hold. The P0 audit_events rows and archive segments are never deleted here (365-day
// WORM); the database trigger re-checks both conditions on every deleted row.
type RetentionSweeper struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *RetentionSweeper) Sweep(ctx context.Context) (SweepResult, error) {
	scope, _, principal, err := authorize(ctx)
	if err != nil {
		return SweepResult{}, err
	}
	if s.DB == nil {
		return SweepResult{}, ErrUnavailable
	}
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	now = now.Truncate(time.Microsecond)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return SweepResult{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return SweepResult{}, ErrUnavailable
	}
	held, err := legalHoldTx(ctx, tx, scope.TenantID)
	if err != nil {
		return SweepResult{}, err
	}
	result := SweepResult{Held: held, Cutoff: TrailRetentionCutoff(now)}
	outcome := "held"
	if !held {
		res, err := tx.ExecContext(ctx, "DELETE FROM agent_trail_events WHERE tenant_id = $1 AND occurred_at < $2", scope.TenantID, result.Cutoff)
		if err != nil {
			return SweepResult{}, ErrUnavailable
		}
		result.Deleted, _ = res.RowsAffected()
		outcome = "swept"
	}
	meta := callMetaFrom(ctx)
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, principal), Action: ActionRetentionSweep,
		Resource: "agent_trail", Outcome: outcome, RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(map[string]string{"retention_class": string(ClassAgentTrail), "cutoff": result.Cutoff.Format(time.RFC3339),
			"deleted": fmt.Sprint(result.Deleted), "legal_hold": fmt.Sprint(held)})}
	if err := appendAuditAndEvent(ctx, tx, e, nil); err != nil {
		return SweepResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return SweepResult{}, ErrUnavailable
	}
	return result, nil
}

// legalHoldTx reads the tenant legal hold owned by (migration 0006).
func legalHoldTx(ctx context.Context, tx *sql.Tx, tenantID string) (bool, error) {
	var held bool
	err := tx.QueryRowContext(ctx, "SELECT legal_hold FROM tenants WHERE id = $1", tenantID).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return held, nil
}
