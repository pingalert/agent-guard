package archive

// the 365-day segment sweep. For one tenant it deletes the archive segment objects whose retention has
// elapsed, oldest first, at most Max per run, unless the tenant is on legal hold. The first refusal of the object
// store (Object Lock) ends the tenant's run as "locked", not as a failure. Progress is a cursor kept in the
// tenant's own audit chain: a platform.audit.retention_sweep row with resource audit_archive and payload
// through_index, so a daily run never re-lists segments already gone. The index rows stay (they are immutable); the
// verifier treats a missing object past its retain_until as expired.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// DefaultSegmentSweepMax bounds the segments one tenant's run deletes.
const DefaultSegmentSweepMax = 100

// SegmentSweepResult reports one tenant's segment sweep.
type SegmentSweepResult struct {
	Held    bool  `json:"held"`
	Deleted int   `json:"deleted"`
	Locked  bool  `json:"locked"`
	Through int64 `json:"through_index"`
}

// planSegmentSweep picks the segments to delete: index above cursor, retention elapsed (Decide on the class and the
// row's created_at, so a legal hold blocks all), in index order, stopping at the first segment still retained, at
// most max.
func planSegmentSweep(records []SegmentRecord, cursor int64, now time.Time, held bool, max int) []SegmentRecord {
	var plan []SegmentRecord
	for _, r := range records {
		if r.Index <= cursor {
			continue
		}
		if !r.RetainUntil.Before(now) { // the row's own retain_until holds it too (the verifier judges by it)
			break
		}
		d, err := Decide(ClassAuditEvents, r.CreatedAt, now, Hold{Held: held})
		if err != nil || !d.Deletable || len(plan) >= max {
			break
		}
		plan = append(plan, r)
	}
	return plan
}

// deleteSegments deletes plan in order. through is the last index deleted (cursor when none). A refusal as
// object.ErrObjectLocked ends the run with locked true and no error; any other error ends it with that error.
func deleteSegments(store SegmentDeleter, tenantID string, cursor int64, plan []SegmentRecord) (through int64, deleted int, locked bool, err error) {
	through = cursor
	for _, r := range plan {
		switch derr := store.DeleteAllVersions(tenantID, r.ObjectKey); {
		case derr == nil:
			through, deleted = r.Index, deleted+1
		case errors.Is(derr, object.ErrObjectLocked):
			return through, deleted, true, nil
		default:
			return through, deleted, false, ErrUnavailable
		}
	}
	return through, deleted, false, nil
}

// SegmentSweeper deletes expired segment objects of the caller's tenant.
type SegmentSweeper struct {
	DB    *sql.DB
	Store SegmentDeleter
	Now   func() time.Time
	Max   int // zero: DefaultSegmentSweepMax
}

// Sweep reads the hold, the index and the cursor in one read-only transaction, deletes outside it, and appends the
// cursor row when anything was deleted.
func (s *SegmentSweeper) Sweep(ctx context.Context) (SegmentSweepResult, error) {
	scope, _, principal, err := authorize(ctx)
	if err != nil {
		return SegmentSweepResult{}, err
	}
	if s.DB == nil || s.Store == nil {
		return SegmentSweepResult{}, ErrUnavailable
	}
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	now = now.Truncate(time.Microsecond)
	max := s.Max
	if max <= 0 {
		max = DefaultSegmentSweepMax
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SegmentSweepResult{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return SegmentSweepResult{}, ErrUnavailable
	}
	held, err := legalHoldTx(ctx, tx, scope.TenantID)
	if err != nil {
		return SegmentSweepResult{}, err
	}
	result := SegmentSweepResult{Held: held, Through: -1}
	records, err := segmentsTx(ctx, tx, scope.TenantID)
	if err != nil {
		return SegmentSweepResult{}, err
	}
	cursor, err := sweepCursorTx(ctx, tx)
	if err != nil {
		return SegmentSweepResult{}, err
	}
	_ = tx.Rollback()
	result.Through = cursor
	through, deleted, locked, derr := deleteSegments(s.Store, scope.TenantID, cursor, planSegmentSweep(records, cursor, now, held, max))
	result.Through, result.Deleted, result.Locked = through, deleted, locked
	if deleted > 0 {
		if err := s.recordCursor(ctx, scope.TenantID, principal, now, result); err != nil {
			return result, err
		}
	}
	return result, derr
}

// SweptThrough is the Verifier's Swept over db: the through_index of the caller tenant's segment sweep, read in a
// tenant-bound read-only transaction. Only a segment the sweep recorded as deleted may be expired.
func SweptThrough(db *sql.DB) func(ctx context.Context) (int64, error) {
	return func(ctx context.Context) (int64, error) {
		if db == nil {
			return -1, ErrUnavailable
		}
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return -1, ErrUnavailable
		}
		defer tx.Rollback()
		if err := tenancy.BindTx(ctx, tx); err != nil {
			return -1, ErrUnavailable
		}
		return sweepCursorTx(ctx, tx)
	}
}

// sweepCursorTx is the highest through_index of the tenant's segment-sweep rows (resource audit_archive); -1 when
// none is readable (a restart from the first segment is safe: deleting a segment that is gone succeeds). It is the
// highest, not the newest: a restart after an unreadable cursor may record a lower index later, and the segments
// between the two are still gone.
func sweepCursorTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT coalesce(payload_redacted->>'through_index', '') FROM audit_events
        WHERE action = $1 AND resource = 'audit_archive' AND outcome = 'swept'`, ActionRetentionSweep)
	if err != nil {
		return -1, ErrUnavailable
	}
	defer rows.Close()
	through := int64(-1)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return -1, ErrUnavailable
		}
		if n, perr := strconv.ParseInt(raw, 10, 64); perr == nil && n > through {
			through = n
		}
	}
	if rows.Err() != nil {
		return -1, ErrUnavailable
	}
	return through, nil
}

func (s *SegmentSweeper) recordCursor(ctx context.Context, tenantID, principal string, now time.Time, r SegmentSweepResult) error {
	meta := callMetaFrom(ctx)
	e := audit.Event{TenantID: tenantID, OccurredAt: now, Actor: actorName(tenantID, principal), Action: ActionRetentionSweep,
		Resource: "audit_archive", Outcome: "swept", RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(map[string]string{"retention_class": string(ClassAuditEvents), "through_index": fmt.Sprint(r.Through),
			"deleted": fmt.Sprint(r.Deleted), "locked": fmt.Sprint(r.Locked)})}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err := appendAuditAndEvent(ctx, tx, e, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// segmentSweepOutcome classifies one tenant's segment sweep: an id without a tenants row is skipped, a held tenant
// held, a refusal of the store locked (routine), a spent budget or any other error failed.
func segmentSweepOutcome(out TenantOutcome, result SegmentSweepResult, err error, spent bool) TenantOutcome {
	out.Deleted = int64(result.Deleted)
	switch {
	case errors.Is(err, ErrNotFound):
		out.Outcome, out.Reason = FleetSkipped, "no_tenant_row"
	case err != nil && spent:
		out.Outcome, out.Reason = FleetFailed, "budget"
	case err != nil:
		out.Outcome, out.Reason = FleetFailed, fleetReason(err)
	case result.Held:
		out.Outcome = FleetHeld
	case result.Locked:
		out.Outcome = FleetLocked
	default:
		out.Outcome = FleetOK
	}
	return out
}
