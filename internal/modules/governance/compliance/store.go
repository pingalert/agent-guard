package compliance

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/audit"
)

// AttestationDeniedAction is the audit action of a denied run start (invoke.DeniedAction; a
// test pins the two together).
const AttestationDeniedAction = "agp.agent.run.attestation.denied"

func counts(ctx context.Context, tx *sql.Tx, query string, tenant string, w Window) (map[string]int64, int64, error) {
	rows, err := tx.QueryContext(ctx, query, tenant, w.From, w.To)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out, total := map[string]int64{}, int64(0)
	for rows.Next() {
		var key string
		var n int64
		if err = rows.Scan(&key, &n); err != nil {
			return nil, 0, err
		}
		out[key], total = n, total+n
	}
	return out, total, rows.Err()
}

// gather reads every fact of the report in tx, which is bound to tenant. Every query filters
// on tenant as well as relying on the row-level policy.
func gather(ctx context.Context, tx *sql.Tx, tenant string, w Window, chainCap int) (Body, error) {
	b := Body{Version: Version, TenantID: tenant, Window: w}
	var err error
	if b.Decisions.ByOutcome, b.Decisions.Total, err = counts(ctx, tx,
		`SELECT outcome, count(*) FROM policy_decisions WHERE tenant_id = $1 AND occurred_at >= $2 AND occurred_at < $3 GROUP BY outcome`, tenant, w); err != nil {
		return Body{}, err
	}
	for _, k := range outcomeOrder {
		b.Decisions.ByOutcome[k] += 0
	}
	states, _, err := counts(ctx, tx,
		`SELECT state, count(*) FROM hitl_approval_requests WHERE tenant_id = $1 AND decided_at >= $2 AND decided_at < $3 GROUP BY state`, tenant, w)
	if err != nil {
		return Body{}, err
	}
	b.Approvals = Approvals{Granted: states["approved"], Refused: states["denied"], Expired: states["expired"]}
	if b.KillEvents.ByScope, b.KillEvents.Total, err = counts(ctx, tx,
		`SELECT scope, count(*) FROM kill_records WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3 GROUP BY scope`, tenant, w); err != nil {
		return Body{}, err
	}
	for _, k := range scopeOrder {
		b.KillEvents.ByScope[k] += 0
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $4 AND occurred_at >= $2 AND occurred_at < $3`,
		tenant, w.From, w.To, AttestationDeniedAction).Scan(&b.AttestationFailures); err != nil {
		return Body{}, err
	}
	if b.AuditChain, err = verifyChain(ctx, tx, tenant, w, chainCap); err != nil {
		return Body{}, err
	}
	return b, nil
}

var zeroHash = strings.Repeat("0", 64)

// verifyChain re-derives the hash chain of the tenant's audit rows from the first to the last
// row whose time is in the window: every hash is recomputed with audit.HashEvent and every row
// must link to its predecessor. A broken chain is a result, not an error.
func verifyChain(ctx context.Context, tx *sql.Tx, tenant string, w Window, limit int) (AuditChain, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sequence, id::text, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle,
		payload_redacted::text, previous_hash, event_hash FROM audit_events
		WHERE tenant_id = $1 AND sequence BETWEEN
		  (SELECT min(sequence) FROM audit_events WHERE tenant_id = $1 AND occurred_at >= $2 AND occurred_at < $3) AND
		  (SELECT max(sequence) FROM audit_events WHERE tenant_id = $1 AND occurred_at >= $2 AND occurred_at < $3)
		ORDER BY sequence LIMIT $4`, tenant, w.From, w.To, limit+1)
	if err != nil {
		return AuditChain{}, err
	}
	defer func() { _ = rows.Close() }()
	result, previous, anchor, first := AuditChain{OK: true, Cap: int64(limit)}, "", "", true
	for rows.Next() {
		var (
			seq     int64
			payload string
			e       audit.Event
		)
		if err = rows.Scan(&seq, &e.ID, &e.OccurredAt, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID, &e.PolicyBundle,
			&payload, &e.PreviousHash, &e.EventHash); err != nil {
			return AuditChain{}, err
		}
		if result.Events >= int64(limit) {
			result.Truncated, result.Reason = true, "window exceeds the verification bound; only the first rows were checked"
			break
		}
		e.TenantID, e.Payload = tenant, json.RawMessage(payload)
		switch {
		case !first && e.PreviousHash != previous:
			return brokenAt(result, seq, "event chain link mismatch"), nil
		case audit.HashEvent(e, e.PreviousHash) != e.EventHash:
			return brokenAt(result, seq, "event hash mismatch"), nil
		}
		if first {
			anchor = e.PreviousHash
		}
		first, previous = false, e.EventHash
		result.Events++
		result.Head = e.EventHash
	}
	if err = rows.Err(); err != nil {
		return AuditChain{}, err
	}
	result.RowsChecked = result.Events
	if result.Events == 0 {
		result.Reason = "no audit events in window"
		return result, nil
	}
	if anchor != zeroHash {
		var n int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND event_hash = $2`, tenant, anchor).Scan(&n); err != nil {
			return AuditChain{}, err
		}
		if n != 1 {
			return brokenAt(result, 0, "first event does not link to a prior event"), nil
		}
	}
	return result, nil
}

func brokenAt(r AuditChain, seq int64, reason string) AuditChain {
	r.OK, r.BrokenA, r.Reason = false, seq, reason
	return r
}
