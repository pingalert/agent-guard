package archive

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Results ExportWorker reports through Observe (control_api_siem_export_runs_total{result}).
const (
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
	RunBusy      = "busy"
	RunRetrying  = "retrying"
	RunLeaseLost = "lease_lost"
	RunError     = "error"
)

// RunResults are every result, for pre-initialised series.
var RunResults = []string{RunSucceeded, RunFailed, RunBusy, RunRetrying, RunLeaseLost, RunError}

// ErrLeaseLost: another worker (a later lease epoch) holds the operation, or it ended.
var ErrLeaseLost = errors.New("export lease lost")

const (
	// exportWorkerRole is the identity role the worker binds; it holds no RBAC capability, so no
	// authorize call can pass with it. Only the principal (the starter) is read, as the actor.
	exportWorkerRole = "siem-export-worker"
	// DefaultExportLease bounds one batch: SIEMExporter's attempts (at most 5 of 15 s) fit in it.
	DefaultExportLease = 2 * time.Minute
	// DefaultExportSliceBatches and DefaultExportSlice bound one claim's run, whichever ends first;
	// the worker then yields the lease (fairness across tenants and replicas).
	DefaultExportSliceBatches = 10
	DefaultExportSlice        = 60 * time.Second
	// DefaultExportRetryDelay is how long a batch whose attempts all failed waits for its retry.
	DefaultExportRetryDelay = 30 * time.Second
	// DefaultExportReadTimeout bounds the worker's event read (statement_timeout).
	DefaultExportReadTimeout = 30 * time.Second
	// DefaultExportScanRange bounds one read to that many chain sequences after the cursor:
	// audit_events has no occurred_at index, so an unbounded read of a recent window would scan the
	// chain from the cursor up to the window.
	DefaultExportScanRange = 50000
	claimBatch             = 10
)

// ExportWorker runs claimable operations of every tenant. Each claim takes a fenced lease (a new
// epoch) and runs one slice; every batch advances the cursor under that epoch, and a worker whose
// epoch is stale stops; so any replica resumes a crashed operation from its cursor, and the
// ledger's per-batch idempotency key keeps a batch delivered before a crash from being sent again.
type ExportWorker struct {
	DB       *sql.DB
	Exporter *SIEMExporter
	// WorkerID is a UUIDv7 unique to this process.
	WorkerID      string
	Now           func() time.Time
	LeaseTTL      time.Duration
	BatchSize     int
	MaxEvents     int
	SliceBatches  int
	SliceDuration time.Duration
	RetryDelay    time.Duration
	ReadTimeout   time.Duration
	ScanRange     int64
	Observe       func(result string)
}

func (w *ExportWorker) now() time.Time {
	if w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func (w *ExportWorker) observe(result string) {
	if w.Observe != nil {
		w.Observe(result)
	}
}

func (w *ExportWorker) lease() time.Duration {
	if w.LeaseTTL > 0 {
		return w.LeaseTTL
	}
	return DefaultExportLease
}

func (w *ExportWorker) batchSize() int {
	if w.BatchSize > 0 && w.BatchSize <= MaxTrailItems {
		return w.BatchSize
	}
	return DefaultExportBatch
}

func (w *ExportWorker) maxEvents() int64 {
	if w.MaxEvents > 0 && w.MaxEvents <= MaxExportEvents {
		return int64(w.MaxEvents)
	}
	return MaxExportEvents
}

func (w *ExportWorker) sliceBatches() int {
	if w.SliceBatches > 0 {
		return w.SliceBatches
	}
	return DefaultExportSliceBatches
}

func (w *ExportWorker) sliceDuration() time.Duration {
	if w.SliceDuration > 0 {
		return w.SliceDuration
	}
	return DefaultExportSlice
}

func (w *ExportWorker) retryDelay() time.Duration {
	if w.RetryDelay > 0 {
		return w.RetryDelay
	}
	return DefaultExportRetryDelay
}

func (w *ExportWorker) scanRange() int64 {
	if w.ScanRange > 0 {
		return w.ScanRange
	}
	return DefaultExportScanRange
}

func (w *ExportWorker) readTimeout() time.Duration {
	if w.ReadTimeout > 0 {
		return w.ReadTimeout
	}
	return DefaultExportReadTimeout
}

// Run calls Tick every interval until ctx ends.
func (w *ExportWorker) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _ = w.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type pendingExport struct{ tenant, id string }

// Tick lists claimable operations of every tenant (ids only, through the SECURITY DEFINER function
// audit_siem_exports_claimable, in its fair order) and runs one slice of each it can claim, one at a
// time.
func (w *ExportWorker) Tick(ctx context.Context) (int, error) {
	if w == nil || w.DB == nil || w.Exporter == nil || !uuidV7.MatchString(w.WorkerID) {
		return 0, ErrUnavailable
	}
	list, err := w.claimable(ctx)
	if err != nil {
		w.observe(RunError) // the list is the only way to any work: a failed list must be seen
		return 0, err
	}
	ran := 0
	for _, p := range list {
		if ctx.Err() != nil {
			break
		}
		if w.runOne(ctx, p.tenant, p.id) {
			ran++
		}
	}
	return ran, nil
}

// claimable reads the install-wide list; a query, scan or row error is ErrUnavailable.
func (w *ExportWorker) claimable(ctx context.Context) ([]pendingExport, error) {
	rows, err := w.DB.QueryContext(ctx, "SELECT tenant_id, export_id FROM audit_siem_exports_claimable($1)", claimBatch)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var list []pendingExport
	for rows.Next() {
		var p pendingExport
		if err := rows.Scan(&p.tenant, &p.id); err != nil {
			return nil, ErrUnavailable
		}
		if uuidV7.MatchString(p.tenant) && uuidV7.MatchString(p.id) {
			list = append(list, p)
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return list, nil
}

const (
	// exportClaim takes a new epoch; the guard trigger sets deadline_at at the first claim. The last
	// column is whether the deadline is still ahead, on the database's clock.
	exportClaim = `UPDATE audit_siem_exports SET worker_id = $2, lease_epoch = lease_epoch + 1, state = 'running',
        started_at = coalesce(started_at, now()), lease_expires_at = now() + make_interval(secs => $3::double precision)
        WHERE tenant_id = $4 AND id = $1 AND state IN ('queued', 'running') AND (lease_expires_at IS NULL OR lease_expires_at < now())
        RETURNING ` + exportColumns + `, lease_epoch, deadline_at > now()`
	exportTenantActive = `SELECT state = 'active' FROM tenants WHERE id = $1`
	exportAdvance      = `UPDATE audit_siem_exports SET cursor_sequence = $4, events_exported = events_exported + $5,
        batches_delivered = batches_delivered + 1, lease_expires_at = now() + make_interval(secs => $6::double precision)
        WHERE tenant_id = $7 AND id = $1 AND worker_id = $2 AND lease_epoch = $3 AND state = 'running' AND cursor_sequence < $4
        RETURNING ` + exportColumns + `, now() < deadline_at`
	// exportSkip moves the cursor past a sequence range that holds no event of the window; no batch
	// is counted. The guard lets the cursor move forward only, and never past the head.
	exportSkip = `UPDATE audit_siem_exports SET cursor_sequence = $4, lease_expires_at = now() + make_interval(secs => $5::double precision)
        WHERE id = $1 AND tenant_id = $6 AND state = 'running' AND worker_id = $2 AND lease_epoch = $3 AND cursor_sequence < $4
        RETURNING ` + exportColumns + `, deadline_at > now()`
	// exportYield ends a slice: the lease lapses now, so the next claim of any replica may serve a
	// waiting operation first.
	exportYield = `UPDATE audit_siem_exports SET lease_expires_at = now()
        WHERE tenant_id = $3 AND id = $1 AND worker_id = $2 AND lease_epoch = $4 AND state = 'running'`
	// exportRetryLater leaves a batch whose attempts all failed to a claim after the retry delay.
	exportRetryLater = `UPDATE audit_siem_exports SET lease_expires_at = now() + make_interval(secs => $5::double precision)
        WHERE tenant_id = $3 AND id = $1 AND lease_epoch = $4 AND worker_id = $2 AND state = 'running'`
	exportFinish = `UPDATE audit_siem_exports SET state = $4, failure_reason = nullif($5, ''), truncated = $6, finished_at = now(),
        worker_id = NULL, lease_expires_at = NULL
        WHERE tenant_id = $7 AND id = $1 AND lease_epoch = $3 AND worker_id = $2 AND state = 'running'
        RETURNING ` + exportColumns
	exportBatchEvents = `SELECT sequence, id, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle,
        payload_redacted::text, previous_hash, event_hash FROM audit_events
        WHERE tenant_id = $1 AND sequence > $2 AND sequence <= $3 AND occurred_at >= $4 AND occurred_at <= $5
        ORDER BY sequence LIMIT $6`
)

// claimed is one claim: the operation, its new epoch, whether its deadline is still ahead (on the
// database's clock), and whether its tenant is active.
type claimed struct {
	op     ExportOperation
	epoch  int64
	live   bool
	active bool
}

// runOne claims one operation and runs one slice of it: at most sliceBatches batches or
// sliceDuration, whichever ends first, after which it yields the lease. Each read covers at most
// scanRange sequences after the cursor, and a range with no event of the window moves the cursor
// to its end (exportSkip), so the operation ends only when the cursor reaches the head. A range is
// a pure function of the cursor (with ScanRange and BatchSize, which every replica shares), so a
// resumed or retried batch has the same ledger key and body. The slice ends earlier when
// the operation ends, its lease is lost, a batch waits for its retry, or a transient error leaves it
// to a later claim. It reports whether it claimed the operation.
func (w *ExportWorker) runOne(ctx context.Context, tenantID, id string) bool {
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return false
	}
	c, err := w.claim(tctx, tenantID, id)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			w.observe(RunError)
		}
		return false // claimed by another worker meanwhile, or unreadable
	}
	op, epoch, live := c.op, c.epoch, c.live
	scope, _ := tenancy.FromContext(tctx)
	wctx := withCallMeta(audit.WithVerifiedIdentity(tctx, exportWorkerRole, op.RequestedBy), callMetaFrom(context.Background()))
	if !c.active {
		w.finish(wctx, op, epoch, ExportFailed, ReasonTenantNotActive, false) // only an active tenant's chain leaves
		return true
	}
	sink := TrailExportSink{Kind: SinkSplunkHEC, Endpoint: op.Endpoint, SecretRef: op.SigningSecretRef, ObserveOnly: true, Index: op.Index, HECTokenRef: op.HECTokenRef}
	if w.Exporter.validateSink(sink) != nil {
		w.finish(wctx, op, epoch, ExportFailed, ReasonEndpointNotAllowed, false)
		return true
	}
	if !w.secretsResolve(wctx, op) {
		w.finish(wctx, op, epoch, ExportFailed, ReasonSecretUnavailable, false)
		return true
	}
	sliceEnd := time.Now().Add(w.sliceDuration()) // the monotonic clock, not w.now()
	for batches := 0; ; {
		if !live {
			w.finish(wctx, op, epoch, ExportFailed, ReasonDeadlineExceeded, false)
			return true
		}
		if batches >= w.sliceBatches() || !time.Now().Before(sliceEnd) {
			w.relet(wctx, "", exportYield, op.ID, w.WorkerID, op.tenantID, epoch)
			return true
		}
		limit := int64(w.batchSize())
		if room := w.maxEvents() - op.EventsExported; room < limit {
			limit = room
		}
		end := op.CursorSequence + w.scanRange() // the read's range: (cursor, end]
		if end > op.HeadSequence {
			end = op.HeadSequence
		}
		items, err := w.events(wctx, op, end, limit+1)
		if err != nil {
			w.observe(RunError)
			return true
		}
		more := int64(len(items)) > limit
		if more {
			items = items[:limit]
		}
		if len(items) == 0 && !more && op.CursorSequence < end {
			op, live, err = w.skip(wctx, op, epoch, end) // no event of the window in (cursor, end]
			if err != nil {
				if errors.Is(err, ErrLeaseLost) {
					w.observe(RunLeaseLost)
				} else {
					w.observe(RunError)
				}
				return true
			}
			continue
		}
		if len(items) == 0 {
			w.finish(wctx, op, epoch, ExportSucceeded, "", more)
			return true
		}
		trail := Trail{TenantID: tenantID, From: op.From, To: op.To, RetentionClass: string(ClassAuditEvents), Items: items}
		key := fmt.Sprintf("aex:%s:%d", op.ID, op.CursorSequence)
		res, err := w.Exporter.export(wctx, scope, ExportRequest{IdempotencyKey: key, Sink: sink, Trail: trail})
		switch {
		case err == nil:
		case errors.Is(err, ErrDeliveryRejected):
			w.finish(wctx, op, epoch, ExportFailed, ReasonDeliveryRejected, false)
			return true
		case errors.Is(err, ErrConflict):
			w.observe(RunBusy) // a crashed attempt still holds the batch's ledger key; the lease lapses and a later claim retries
			return true
		case errors.Is(err, ErrInvalid): // a secret vanished or emptied after secretsResolve: final if it is still gone
			if w.secretsResolve(wctx, op) {
				w.observe(RunError)
				return true
			}
			w.finish(wctx, op, epoch, ExportFailed, ReasonSecretUnavailable, false)
			return true
		case res.Result == ResultFailed || res.Result == ResultRetrying:
			w.relet(wctx, RunRetrying, exportRetryLater, op.ID, w.WorkerID, op.tenantID, epoch, w.retryDelay().Seconds()) // every attempt failed, or the delivery was cut: the same ledger key retries later
			return true
		default:
			w.observe(RunError)
			return true
		}
		next, ahead, err := w.advance(wctx, op, epoch, items[len(items)-1].Sequence, len(items))
		if err != nil {
			if errors.Is(err, ErrLeaseLost) {
				w.observe(RunLeaseLost)
			} else {
				w.observe(RunError)
			}
			return true
		}
		op, live = next, ahead
		batches++
	}
}

// secretsResolve: both references are in the operation's tenant namespace and resolve to a value.
func (w *ExportWorker) secretsResolve(ctx context.Context, op ExportOperation) bool {
	if w.Exporter.Secrets == nil {
		return false
	}
	for _, ref := range []string{op.HECTokenRef, op.SigningSecretRef} {
		if !ValidExportSecretRef(op.tenantID, ref) {
			return false
		}
		if v, err := w.Exporter.Secrets.Get(ctx, ref); err != nil || len(v) == 0 {
			return false
		}
	}
	return true
}

// claim takes the operation under a new epoch and reads its tenant's lifecycle state in the same
// transaction, at every claim (Q1).
func (w *ExportWorker) claim(ctx context.Context, tenantID, id string) (claimed, error) {
	tx, err := beginBound(ctx, w.DB, false)
	if err != nil {
		return claimed{}, err
	}
	defer tx.Rollback()
	var c claimed
	c.op, err = scanExport(tx.QueryRowContext(ctx, exportClaim, id, w.WorkerID, w.lease().Seconds(), tenantID), &c.epoch, &c.live)
	if err != nil {
		return claimed{}, err
	}
	if err := tx.QueryRowContext(ctx, exportTenantActive, tenantID).Scan(&c.active); err != nil {
		return claimed{}, ErrUnavailable
	}
	return c, commitOrUnavailable(tx)
}

// events reads the next events of the window in (cursor, end], where end is at most the head the
// start recorded, under a statement timeout.
func (w *ExportWorker) events(ctx context.Context, op ExportOperation, end, limit int64) ([]TrailItem, error) {
	tx, err := beginBound(ctx, w.DB, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", w.readTimeout().Milliseconds())); err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, exportBatchEvents, op.tenantID, op.CursorSequence, end, op.From, op.To, limit)
	if err != nil {
		return nil, ErrUnavailable // a statement timeout too
	}
	defer rows.Close()
	items := []TrailItem{}
	for rows.Next() {
		var se SegmentEvent
		var at time.Time
		if err := rows.Scan(&se.Sequence, &se.ID, &at, &se.Actor, &se.Action, &se.Resource, &se.Outcome, &se.RequestID, &se.TraceID,
			&se.PolicyBundle, &se.Payload, &se.PreviousHash, &se.EventHash); err != nil {
			return nil, ErrUnavailable
		}
		se.OccurredAt = at.UTC().Truncate(time.Microsecond).Format(timeLayout)
		e, _ := se.AuditEvent(op.tenantID)
		items = append(items, TrailItem{Sequence: se.Sequence, ID: se.ID, OccurredAt: se.OccurredAt, Action: se.Action, Resource: se.Resource,
			Outcome: se.Outcome, RequestID: se.RequestID, TraceID: se.TraceID, PreviousHash: se.PreviousHash, EventHash: se.EventHash,
			Payload: json.RawMessage(se.Payload), HashVerified: audit.HashEvent(e, se.PreviousHash) == se.EventHash})
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return items, commitOrUnavailable(tx)
}

// advance moves the cursor past a delivered batch under the worker's epoch and renews the lease. It
// also reports whether the deadline is still ahead, on the database's clock.
func (w *ExportWorker) advance(ctx context.Context, op ExportOperation, epoch, cursor int64, n int) (ExportOperation, bool, error) {
	tx, err := beginBound(ctx, w.DB, false)
	if err != nil {
		return ExportOperation{}, false, err
	}
	defer tx.Rollback()
	var ahead bool
	next, err := scanExport(tx.QueryRowContext(ctx, exportAdvance, op.ID, w.WorkerID, epoch, cursor, n, w.lease().Seconds(), op.tenantID), &ahead)
	if errors.Is(err, ErrNotFound) {
		return ExportOperation{}, false, ErrLeaseLost
	}
	if err != nil {
		return ExportOperation{}, false, err
	}
	return next, ahead, commitOrUnavailable(tx)
}

// skip moves the cursor to end under the worker's epoch and renews the lease; it reports whether
// the deadline is still ahead.
func (w *ExportWorker) skip(ctx context.Context, op ExportOperation, epoch, end int64) (ExportOperation, bool, error) {
	tx, err := beginBound(ctx, w.DB, false)
	if err != nil {
		return ExportOperation{}, false, err
	}
	defer tx.Rollback()
	var ahead bool
	next, err := scanExport(tx.QueryRowContext(ctx, exportSkip, op.ID, w.WorkerID, epoch, end, w.lease().Seconds(), op.tenantID), &ahead)
	if errors.Is(err, ErrNotFound) {
		return ExportOperation{}, false, ErrLeaseLost
	}
	if err != nil {
		return ExportOperation{}, false, err
	}
	return next, ahead, commitOrUnavailable(tx)
}

// relet runs one epoch-fenced lease update (exportYield or exportRetryLater). No row means the lease
// was lost; observed, when set, is reported on success.
func (w *ExportWorker) relet(ctx context.Context, observed, query string, args ...any) {
	tx, err := beginBound(ctx, w.DB, false)
	if err != nil {
		w.observe(RunError)
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		w.observe(RunError)
		return
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		w.observe(RunLeaseLost)
		return
	}
	if commitOrUnavailable(tx) != nil {
		w.observe(RunError)
		return
	}
	if observed != "" {
		w.observe(observed)
	}
}

// finish ends the operation under the worker's epoch and writes its audit row and event in the
// same transaction.
func (w *ExportWorker) finish(ctx context.Context, op ExportOperation, epoch int64, state, reason string, truncated bool) {
	result := RunSucceeded
	if state == ExportFailed {
		result = RunFailed
	}
	tx, err := beginBound(ctx, w.DB, false)
	if err != nil {
		w.observe(RunError)
		return
	}
	defer tx.Rollback()
	done, err := scanExport(tx.QueryRowContext(ctx, exportFinish, op.ID, w.WorkerID, epoch, state, reason, truncated, op.tenantID))
	if errors.Is(err, ErrNotFound) {
		w.observe(RunLeaseLost)
		return
	}
	if err != nil {
		w.observe(RunError)
		return
	}
	_, principal, _ := audit.VerifiedIdentityFrom(ctx)
	meta, now := callMetaFrom(ctx), w.now()
	data := map[string]string{"state": done.State, "failure_reason": done.FailureReason, "events_exported": fmt.Sprint(done.EventsExported),
		"batches_delivered": fmt.Sprint(done.BatchesDelivered), "cursor_sequence": fmt.Sprint(done.CursorSequence), "truncated": fmt.Sprint(done.Truncated)}
	ce, err := cloudEvent(op.tenantID, EventSIEMExportFinished, op.ID, "aex:finish:"+op.ID, meta, now, data)
	if err != nil {
		w.observe(RunError)
		return
	}
	e := audit.Event{TenantID: op.tenantID, OccurredAt: now, Actor: actorName(op.tenantID, principal), Action: ActionSIEMExportFinish,
		Resource: "audit_siem_export", Outcome: done.State, RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(data)}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		w.observe(RunError)
		return
	}
	if commitOrUnavailable(tx) != nil {
		w.observe(RunError)
		return
	}
	w.observe(result)
}
