package archive

// the all-tenants ("fleet") mode of cmd/audit-archive, which the ops-jobs CronJobs run
// (deploy/helm/platform/templates/ops-jobs.yaml). A run lists every tenant through the narrow SECURITY DEFINER
// kill.tenant_ids() (shared migration 0008) and runs export, sweep or verify for one tenant at a time, each under
// that tenant's row-level security and its own time budget, as the archive service principal: the fixed principal
// ArchivePrincipalID with the reviewed auditor role (audit.read; no write capability), on a database login whose
// only role is the NOLOGIN audit_archive_app (shared migration 0024). A tenant that fails, or panics, does not stop
// the others. The report names each tenant's outcome with a fixed word, never a driver or panic message.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	// ArchivePrincipalID is the archive service principal: fixed, distinct from the other fixed service
	// principals (...4171 to ...4175) and from every human. Audit rows carry only its per-tenant hash (actorName).
	ArchivePrincipalID = "00000000-0000-7000-8000-000000004176"
	// ArchiveRole is the reviewed role the archive principal acts with in each tenant: audit.read, no write.
	ArchiveRole = "auditor"
	// ArchiveDBRole is the NOLOGIN database role (shared migration 0024) whose members the fleet mode runs as.
	ArchiveDBRole = "audit_archive_app"

	ActionArchiveVerify = "platform.audit.archive_verify"
	EventArchiveVerify  = "platform.audit.archive-verify"

	// DefaultFleetTenantBudget bounds one tenant's part of a run.
	DefaultFleetTenantBudget = 15 * time.Minute
	// DefaultFleetVerifyLookback is how far back a fleet verify looks for segments created since earlier runs.
	DefaultFleetVerifyLookback = 72 * time.Hour
	// FleetExitIntegrity is a fleet run's exit status when an archive is broken or an export found a fork. It is not
	// 2, the status the Go runtime gives an unrecovered panic or fatal error, so a crash never reads as tampering.
	FleetExitIntegrity = 3
)

// fleetSetupTimeout bounds the binding check and the tenant listing (the unit tests shorten it).
var fleetSetupTimeout = 30 * time.Second

// ErrFleetBinding refuses a fleet run on a database login other than the archive role's narrow binding. It is a
// verdict on the login's roles only; a connection or query error is ErrUnavailable.
var ErrFleetBinding = errors.New("archive database binding refused")

// FleetMode is the job a fleet run performs for every tenant.
type FleetMode string

const (
	FleetExport FleetMode = "export"
	FleetSweep  FleetMode = "sweep"
	FleetVerify FleetMode = "verify"
	// FleetSegmentSweep deletes archive segment objects past their 365 days.
	FleetSegmentSweep FleetMode = "segment-sweep"
)

// Tenant outcomes of a fleet run.
const (
	FleetOK         = "ok"          // export or sweep done, or verify found the archive intact
	FleetHeld       = "held"        // sweep: the tenant is on legal hold; nothing deleted
	FleetEmpty      = "empty"       // verify: the tenant has no archived segment yet
	FleetSkipped    = "skipped"     // sweep: the id has no tenants row (kill_records only); nothing deleted
	FleetPartial    = "partial"     // export: the tenant budget ran out; the committed segments stay
	FleetFailed     = "failed"      // the tenant's part failed; Reason names how
	FleetBroken     = "broken"      // verify found tampering or a missing segment, or export found a fork
	FleetNotReached = "not_reached" // the run ended (run budget or signal) before this tenant
	FleetLocked     = "locked"      // segment-sweep: the object store refused a delete (Object Lock); routine, retried next run
)

// TenantOutcome is one tenant's line of a fleet report.
type TenantOutcome struct {
	TenantID    string `json:"tenant_id"`
	Outcome     string `json:"outcome"`
	Segments    int    `json:"segments,omitempty"`
	Events      int    `json:"events,omitempty"`
	Deleted     int64  `json:"deleted,omitempty"`
	BrokenAt    string `json:"broken_at,omitempty"`
	Reason      string `json:"reason,omitempty"`
	AuditFailed bool   `json:"audit_failed,omitempty"`
}

// FleetReport is a fleet run's result: every tenant's outcome, in run order.
type FleetReport struct {
	Mode     FleetMode
	Tenants  int
	Failed   int
	Broken   int
	Outcomes []TenantOutcome
}

func (r *FleetReport) add(o TenantOutcome) {
	r.Outcomes = append(r.Outcomes, o)
	switch {
	case o.Outcome == FleetBroken:
		r.Broken++
	case o.Outcome == FleetPartial, o.Outcome == FleetFailed, o.Outcome == FleetNotReached:
		r.Failed++
	}
	if o.AuditFailed {
		r.Failed++
	}
}

// ExitCode is FleetExitIntegrity (3) when any tenant's archive is broken, whatever else failed; else 1 when any
// tenant's part failed; else 0.
func (r FleetReport) ExitCode() int {
	if r.Broken > 0 {
		return FleetExitIntegrity
	}
	if r.Failed > 0 {
		return 1
	}
	return 0
}

// FleetSummary is what a fleet run prints: a count per outcome word, and tenant ids only in Action, the tenants an
// operator must act on, so a routine run puts no tenant id in the log pipeline.
type FleetSummary struct {
	Mode    FleetMode       `json:"mode"`
	Tenants int             `json:"tenants"`
	Failed  int             `json:"failed"`
	Broken  int             `json:"broken"`
	Counts  map[string]int  `json:"counts"`
	Action  []TenantOutcome `json:"action"`
}

// Summary is the printed form of r.
func (r FleetReport) Summary() FleetSummary {
	s := FleetSummary{Mode: r.Mode, Tenants: r.Tenants, Failed: r.Failed, Broken: r.Broken, Counts: map[string]int{}, Action: []TenantOutcome{}}
	for _, o := range r.Outcomes {
		s.Counts[o.Outcome]++
		if needsAction(o) {
			s.Action = append(s.Action, o)
		}
	}
	return s
}

// needsAction is true for every outcome but the routine ok, held, empty and skipped, and for any outcome whose
// verify audit row is missing.
func needsAction(o TenantOutcome) bool {
	routine := o.Outcome == FleetOK || o.Outcome == FleetHeld || o.Outcome == FleetEmpty || o.Outcome == FleetSkipped || o.Outcome == FleetLocked
	return !routine || o.AuditFailed
}

// FleetTenants lists every tenant id for a fleet run.
type FleetTenants interface {
	TenantIDs(ctx context.Context) ([]string, error)
}

// PostgresFleetTenants lists tenants through kill.tenant_ids() (shared migration 0008): tenant ids only, no other
// column, install-wide because its owner bypasses row-level security (CheckFleetBinding checks that).
type PostgresFleetTenants struct{ DB *sql.DB }

func (p PostgresFleetTenants) TenantIDs(ctx context.Context) ([]string, error) {
	if p.DB == nil {
		return nil, ErrUnavailable
	}
	rows, err := p.DB.QueryContext(ctx, "SELECT id::text FROM kill.tenant_ids() AS id")
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, ErrUnavailable
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return ids, nil
}

// fleetBindingQuery reads what CheckFleetBinding judges, for the session's login (session_user, so neither a role
// in the DSN's options nor ALTER ROLE ... SET role can hide a broader login behind audit_archive_app): whether the
// session switched role; the login's attributes; whether the closure of its granted roles (pg_auth_members,
// recursively) is exactly {audit_archive_app}; whether it owns the database or any schema, relation or function in
// it; and whether kill.tenant_ids() is owned by a role that bypasses row-level security.
const fleetBindingQuery = `WITH RECURSIVE me AS (
    SELECT r.oid, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication
    FROM pg_catalog.pg_roles r WHERE r.rolname = session_user
), granted(roleid) AS (
    SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN me ON m.member = me.oid
    UNION
    SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN granted g ON m.member = g.roleid
)
SELECT session_user = current_user, me.rolsuper, me.rolbypassrls, me.rolcreaterole, me.rolcreatedb, me.rolreplication,
    coalesce((SELECT pg_catalog.array_agg(r.rolname::text) FROM granted g JOIN pg_catalog.pg_roles r ON r.oid = g.roleid)
        = ARRAY['audit_archive_app']::text[], false),
    EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspowner = me.oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.relowner = me.oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p WHERE p.proowner = me.oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database() AND d.datdba = me.oid),
    coalesce((SELECT o.rolsuper OR o.rolbypassrls FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'kill' AND p.proname = 'tenant_ids' AND p.pronargs = 0), false)
FROM me`

// CheckFleetBinding refuses (ErrFleetBinding) unless the session's login is bound as the fleet mode requires: no role
// switch (session_user is current_user); not a superuser, not BYPASSRLS, no CREATEROLE, CREATEDB or REPLICATION; its
// granted roles, recursively, are exactly audit_archive_app (so not tenancy_app, the table owner, pg_read_all_data or
// any other role); it owns nothing in the database; and kill.tenant_ids() is owned by a role that bypasses row-level
// security, so its list is install-wide rather than silently empty. A connection or query error is ErrUnavailable,
// never a verdict; the check is bounded by fleetSetupTimeout.
func CheckFleetBinding(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrUnavailable
	}
	bctx, cancel := context.WithTimeout(ctx, fleetSetupTimeout)
	defer cancel()
	var same, super, bypass, createRole, createDB, replication, onlyArchive, owns, ownerBypass bool
	if err := db.QueryRowContext(bctx, fleetBindingQuery).Scan(&same, &super, &bypass, &createRole, &createDB, &replication,
		&onlyArchive, &owns, &ownerBypass); err != nil {
		return ErrUnavailable // a connection or query error is not a role verdict
	}
	if !same || super || bypass || createRole || createDB || replication || !onlyArchive || owns || !ownerBypass {
		return ErrFleetBinding
	}
	return nil
}

// FleetRunner runs one mode for every tenant.
type FleetRunner struct {
	DB             *sql.DB
	Store          object.ObjectStore // export and verify; sweep needs none
	Tenants        FleetTenants
	Now            func() time.Time
	SegmentSize    int
	Environment    string
	TenantBudget   time.Duration // zero: DefaultFleetTenantBudget
	VerifyLookback time.Duration // zero: DefaultFleetVerifyLookback
	// SegmentSweepMax bounds the segments one tenant's segment-sweep deletes; zero: DefaultSegmentSweepMax.
	SegmentSweepMax int
	// tenant runs one tenant's part; nil is runTenant (unit tests replace it).
	tenant func(ctx context.Context, mode FleetMode, tenantID string) TenantOutcome
}

func (f *FleetRunner) now() time.Time {
	if f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

// Run lists every tenant and runs mode for each, one at a time, in FleetOrder. An unknown mode, a missing store or
// database, or a failed listing (bounded by fleetSetupTimeout) is an error before any tenant runs. Once ctx ends
// (the run budget or a signal), the tenants not yet started are reported not_reached.
func (f *FleetRunner) Run(ctx context.Context, mode FleetMode) (FleetReport, error) {
	switch mode {
	case FleetExport, FleetVerify, FleetSegmentSweep:
		if f.Store == nil {
			return FleetReport{}, ErrUnavailable
		}
	case FleetSweep:
	default:
		return FleetReport{}, ErrInvalid
	}
	if f.DB == nil || f.Tenants == nil {
		return FleetReport{}, ErrUnavailable
	}
	lctx, cancel := context.WithTimeout(ctx, fleetSetupTimeout)
	ids, err := f.Tenants.TenantIDs(lctx)
	cancel()
	if err != nil { // no tenant runs on a failed listing
		return FleetReport{}, ErrUnavailable
	}
	run := f.tenant
	if run == nil {
		run = f.runTenant
	}
	report := FleetReport{Mode: mode, Outcomes: []TenantOutcome{}}
	for _, id := range FleetOrder(ids, f.now()) {
		report.Tenants++
		if ctx.Err() != nil { // the run budget or a signal ended the run
			report.add(TenantOutcome{TenantID: id, Outcome: FleetNotReached})
			continue
		}
		report.add(guarded(ctx, run, mode, id))
	}
	return report, nil
}

// guarded runs one tenant's part. A panic becomes that tenant's failed outcome with reason internal (the panic's
// text is not reported), so one tenant's crash neither ends the run nor exits with the runtime's status 2.
func guarded(ctx context.Context, run func(context.Context, FleetMode, string) TenantOutcome, mode FleetMode, tenantID string) (out TenantOutcome) {
	defer func() {
		if recover() != nil {
			out = TenantOutcome{TenantID: tenantID, Outcome: FleetFailed, Reason: "internal"}
		}
	}()
	return run(ctx, mode, tenantID)
}

// FleetOrder sorts and de-duplicates the ids, then rotates them by the UTC day number of now, so a run cut short
// does not starve the same tenants every day.
func FleetOrder(ids []string, now time.Time) []string {
	seen := map[string]bool{}
	sorted := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			sorted = append(sorted, id)
		}
	}
	sort.Strings(sorted)
	if len(sorted) < 2 {
		return sorted
	}
	start := int((now.UTC().Unix() / 86400) % int64(len(sorted)))
	out := make([]string, 0, len(sorted))
	out = append(out, sorted[start:]...)
	return append(out, sorted[:start]...)
}

// runTenant runs one tenant's part under its own tenant context, the archive identity and the tenant budget.
func (f *FleetRunner) runTenant(ctx context.Context, mode FleetMode, tenantID string) TenantOutcome {
	out := TenantOutcome{TenantID: tenantID, Outcome: FleetFailed}
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		out.Reason = "invalid_tenant_id"
		return out
	}
	tctx = audit.WithVerifiedIdentity(tctx, ArchiveRole, ArchivePrincipalID)
	budget := f.TenantBudget
	if budget <= 0 {
		budget = DefaultFleetTenantBudget
	}
	tctx, cancel := context.WithTimeout(tctx, budget)
	defer cancel()
	switch mode {
	case FleetExport:
		summary, err := (&Exporter{DB: f.DB, Store: f.Store, Now: f.Now, SegmentSize: f.SegmentSize, Environment: f.Environment}).Export(tctx)
		out.Segments, out.Events = len(summary.Segments), summary.Events
		return exportOutcome(out, err, tctx.Err() != nil)
	case FleetSweep:
		result, err := (&RetentionSweeper{DB: f.DB, Now: f.Now}).Sweep(tctx)
		return sweepOutcome(out, result, err, tctx.Err() != nil)
	case FleetSegmentSweep:
		deleter, ok := f.Store.(SegmentDeleter)
		if !ok {
			out.Reason = "internal"
			return out
		}
		result, err := (&SegmentSweeper{DB: f.DB, Store: deleter, Now: f.Now, Max: f.SegmentSweepMax}).Sweep(tctx)
		return segmentSweepOutcome(out, result, err, tctx.Err() != nil)
	}
	return f.verifyTenant(tctx, tenantID)
}

// exportOutcome classifies one tenant's export: a fork of the live chain (or other bytes under a segment key that
// are not an orphaned prefix, export.go adoptOrphan) is broken, a spent budget partial (the next run continues from
// the last committed segment), any other error failed.
func exportOutcome(out TenantOutcome, err error, spent bool) TenantOutcome {
	switch {
	case err == nil:
		out.Outcome = FleetOK
	case errors.Is(err, ErrConflict):
		out.Outcome, out.Reason = FleetBroken, "conflict"
	case spent:
		out.Outcome, out.Reason = FleetPartial, "budget"
	default:
		out.Outcome, out.Reason = FleetFailed, fleetReason(err)
	}
	return out
}

// sweepOutcome classifies one tenant's sweep: an id without a tenants row is skipped (its legal hold cannot be
// read, so nothing is deleted), a held tenant held, a spent budget or any other error failed.
func sweepOutcome(out TenantOutcome, result SweepResult, err error, spent bool) TenantOutcome {
	switch {
	case errors.Is(err, ErrNotFound):
		out.Outcome, out.Reason = FleetSkipped, "no_tenant_row"
	case err != nil && spent:
		out.Outcome, out.Reason = FleetFailed, "budget"
	case err != nil:
		out.Outcome, out.Reason = FleetFailed, fleetReason(err)
	case result.Held:
		out.Outcome = FleetHeld
	default:
		out.Outcome, out.Deleted = FleetOK, result.Deleted
	}
	return out
}

// verifyTenant verifies the segments VerifyWindow selects and records every result, a failure included (outcome
// failed with its reason word), as platform.audit.archive_verify. A tenant with no segment is empty, not broken.
// Once the tenant budget or the run has ended, no audit row is attempted: a failure then reads budget, and a
// finished check lacks its row (AuditFailed), as does one whose row cannot be written.
func (f *FleetRunner) verifyTenant(ctx context.Context, tenantID string) TenantOutcome {
	out := TenantOutcome{TenantID: tenantID, Outcome: FleetFailed}
	now := f.now()
	var from, to, verified time.Time
	index := PostgresSegmentIndex{DB: f.DB}
	records, err := index.Segments(ctx, tenantID)
	if err == nil && len(records) > 0 {
		verified, err = f.lastVerified(ctx)
	}
	switch {
	case err != nil:
		out.Reason = fleetReason(err)
	case len(records) == 0:
		out.Outcome = FleetEmpty
	default:
		from, to = VerifyWindow(records, now, f.VerifyLookback, verified)
		result, verr := (Verifier{Index: index, Store: f.Store, Now: f.Now, Swept: SweptThrough(f.DB)}).Verify(ctx, tenantID, from, to)
		switch {
		case verr != nil:
			out.Reason = fleetReason(verr)
		case result.OK:
			out.Outcome, out.Segments, out.Events = FleetOK, result.Segments, result.Events
		default:
			out.Segments, out.Events = result.Segments, result.Events
			out.Outcome, out.BrokenAt, out.Reason = FleetBroken, result.BrokenAt, result.Reason
		}
	}
	if ctx.Err() != nil { // the tenant budget or the run has ended: no audit row can be written now
		if out.Outcome == FleetFailed {
			out.Reason = "budget"
		} else {
			out.AuditFailed = true
		}
		return out
	}
	if f.recordVerify(ctx, out, from, to, now) != nil {
		out.AuditFailed = true
	}
	return out
}

// lastVerified is the to of the tenant's newest platform.audit.archive_verify row with outcome verified, read in a
// tenant-bound transaction; zero when there is none or its to is unreadable. VerifyWindow widens back to it, so
// segments created while verify failed or the jobs were off are still re-derived. VerifyWindow never narrows below the
// lookback, but a forged newer verified row can suppress the outage widening (residual risk).
func (f *FleetRunner) lastVerified(ctx context.Context) (time.Time, error) {
	tx, err := f.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return time.Time{}, ErrUnavailable
	}
	var to string
	err = tx.QueryRowContext(ctx, `SELECT coalesce(payload_redacted->>'to', '') FROM audit_events
        WHERE action = $1 AND outcome = 'verified' ORDER BY sequence DESC LIMIT 1`, ActionArchiveVerify).Scan(&to)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	at, perr := time.Parse(time.RFC3339, to)
	if perr != nil {
		return time.Time{}, nil
	}
	return at.UTC(), nil
}

// VerifyWindow is the window a fleet verify checks. It starts at the lookback before now, or at verified (the to of
// the tenant's last verified run) when that is earlier, widened back to the first event of every segment created
// since then and of the newest segment, so each segment is verified by the first verify run that succeeds after its
// creation (old-dated segments of a backfill and an outage longer than the lookback included); it ends a second
// after now, or after the newest event when that is later. records must not be empty.
func VerifyWindow(records []SegmentRecord, now time.Time, lookback time.Duration, verified time.Time) (time.Time, time.Time) {
	if lookback <= 0 {
		lookback = DefaultFleetVerifyLookback
	}
	since := now.Add(-lookback)
	if !verified.IsZero() && verified.Before(since) {
		since = verified
	}
	from, to := since, now
	newest := records[len(records)-1].Index
	for _, r := range records {
		if (r.CreatedAt.After(since) || r.Index == newest) && r.FirstOccurredAt.Before(from) {
			from = r.FirstOccurredAt
		}
		if r.LastOccurredAt.After(to) {
			to = r.LastOccurredAt
		}
	}
	return from, to.Add(time.Second)
}

// recordVerify writes platform.audit.archive_verify and its CloudEvent for one tenant's verify, in a tenant-bound
// transaction, as the archive principal (authorize refuses a context without audit.read).
func (f *FleetRunner) recordVerify(ctx context.Context, out TenantOutcome, from, to, now time.Time) error {
	scope, _, principal, err := authorize(ctx)
	if err != nil {
		return err
	}
	data := map[string]string{"outcome": verifyAuditOutcome(out.Outcome), "segments": fmt.Sprint(out.Segments),
		"events": fmt.Sprint(out.Events), "broken_at": out.BrokenAt, "reason": out.Reason}
	if !from.IsZero() {
		data["from"], data["to"] = from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339)
	}
	meta := callMetaFrom(ctx)
	ce, err := cloudEvent(scope.TenantID, EventArchiveVerify, "audit_archive", "verify:"+meta.requestID, meta, now, data)
	if err != nil {
		return err
	}
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, principal), Action: ActionArchiveVerify,
		Resource: "audit_archive", Outcome: verifyAuditOutcome(out.Outcome), RequestID: meta.requestID, TraceID: meta.traceID,
		PolicyBundle: rbac.BundleID(), Payload: stringPayload(data)}
	tx, err := f.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err := appendAuditAndEvent(ctx, tx, e, ce); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// verifyAuditOutcome is the audit outcome of a verify: verified, broken, empty or failed.
func verifyAuditOutcome(outcome string) string {
	if outcome == FleetOK {
		return "verified"
	}
	return outcome
}

// fleetReasons maps the package's errors to the fixed words a report carries.
var fleetReasons = []struct {
	err    error
	reason string
}{{ErrNotFound, "not_found"}, {ErrForbidden, "forbidden"}, {ErrUnauthenticated, "forbidden"}, {ErrInvalid, "invalid"}}

// fleetReason is the fixed word for err; anything else is unavailable.
func fleetReason(err error) string {
	for _, r := range fleetReasons {
		if errors.Is(err, r.err) {
			return r.reason
		}
	}
	return "unavailable"
}
