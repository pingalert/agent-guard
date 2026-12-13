package kill

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the kill package's side of the engage consumer. control-api's containment pass
// (cmd/control-api kill_contain.go) reads each tenant's live kills (LiveKills), expires the open
// approval requests and ends the live runs those kills cover (internal/modules/governance/hitl
// SettleKilledPage; the run store's End), and records what it did against each kill
// (RecordContainment): one kill.contain audit row per kill and pass that settled anything. PeerCalls
// are contained by the engage itself (suspendPeerCalls) and are not touched here.

// ContainmentPrincipal is the fixed service principal of every containment write: the approval
// settlements, the run ends and the kill.contain row (beside hitl's ...4171, sod's ...4172, the sod
// executor's ...4173, the deprovision cascade's ...4174, reclaim's ...4175, the archive's ...4176 and
// the taint watch's ...4178).
const ContainmentPrincipal = "00000000-0000-7000-8000-000000004177"

const (
	// actionContain is the audit action of a containment record.
	actionContain = "kill.contain"
	// containmentActor is the audit actor of a containment record.
	containmentActor = "service:kill-containment"
)

// Containment is what one containment pass did for one kill.
type Containment struct {
	ApprovalsExpired      int
	ApprovalResumesFailed int
	RunsCancelled         int
}

// Empty reports whether the pass settled nothing for the kill.
func (c Containment) Empty() bool {
	return c.ApprovalsExpired+c.ApprovalResumesFailed+c.RunsCancelled == 0
}

// ContainmentPrefix is the kill-to-target link of every containment key: "kill-contain:" and the hex
// SHA-256 of the kill id and the id of the approval request or run a containment write settles. The
// writes of one kill on one target are found by it (idempotency_key LIKE prefix || ':%').
func ContainmentPrefix(killID, targetID string) string {
	sum := sha256.Sum256([]byte("ent-harness/kill/contain/v1:" + killID + ":" + targetID))
	return "kill-contain:" + hex.EncodeToString(sum[:])
}

// ContainmentKey is the idempotency key of one containment write: ContainmentPrefix, ":" and 128 fresh
// random bits. It is never derivable from ids alone: the outbox key is unique for the whole tenant, so
// a key a client could compute could be pre-occupied to block the settlement or the run end (hitl's
// workflowKey). Retries stay idempotent through the compare-and-sets of the approval rows and
// the run store, not through the key. No randomness is ErrUnavailable.
func ContainmentKey(killID, targetID string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", ErrUnavailable
	}
	return ContainmentPrefix(killID, targetID) + ":" + hex.EncodeToString(nonce[:]), nil
}

// IDDigest is the hex SHA-256 of a kill id (kill_id_sha256): containment logs, audit rows and events
// name a kill by its digest, never by its id.
func IDDigest(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// ReasonOf names a deny decision as the Guard does: killed_upstream, version_unproven or kill_switch.
func ReasonOf(d Decision) string { return reasonOf(d) }

// LiveKills reads the live kills (neither re-enabled nor expired at at) of the tenant bound to ctx,
// under tenant RLS in a read-only transaction of its own, bounded by DefaultReadTimeout. A read that
// cannot be made is ErrUnavailable, never an empty list.
func LiveKills(ctx context.Context, db *sql.DB, at time.Time) ([]KillRecord, error) {
	scope, ok := tenancy.FromContext(ctx)
	if db == nil || !ok || scope.TenantID == "" {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultReadTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, liveRecords, scope.TenantID, at.UTC())
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	records := []KillRecord{}
	for rows.Next() {
		r, err := scanRecord(rows.Scan)
		if err != nil {
			return nil, ErrUnavailable
		}
		records = append(records, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return records, nil
}

// RecordContainment appends one kill.contain audit row in the kill's own tenant, which ctx must bind:
// the kill's scope, the digests of its scope id and of its id, and the counts as decimal strings (no
// raw id). An empty Containment writes nothing. No database, a ctx that does not bind the kill's
// tenant, or a row that cannot be written, is ErrUnavailable.
func RecordContainment(ctx context.Context, db *sql.DB, record KillRecord, c Containment, at time.Time) error {
	if c.Empty() {
		return nil
	}
	scope, ok := tenancy.FromContext(ctx)
	if db == nil || !ok || scope.TenantID != record.TenantID {
		return ErrUnavailable
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	var trace [16]byte
	if _, err = rand.Read(trace[:]); err != nil {
		return ErrUnavailable
	}
	scopeSum := sha256.Sum256([]byte("ent-harness/kill/scope/v1:" + record.TenantID + ":" + string(record.Scope) + ":" + record.ScopeID))
	payload, err := json.Marshal(map[string]string{
		"scope": string(record.Scope), "scope_id_sha256": hex.EncodeToString(scopeSum[:]), "kill_id_sha256": IDDigest(record.ID),
		"approvals_expired": strconv.Itoa(c.ApprovalsExpired), "approval_resumes_failed": strconv.Itoa(c.ApprovalResumesFailed),
		"runs_cancelled": strconv.Itoa(c.RunsCancelled),
	})
	if err != nil {
		return ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: record.TenantID, OccurredAt: at.UTC(), Actor: containmentActor, Action: actionContain, Resource: auditResource,
		Outcome: "success", RequestID: requestID, TraceID: hex.EncodeToString(trace[:]), PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
