package policyadvisor

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Every statement runs in a tenant-bound transaction (tenancy.BindTx); forced RLS on
// app.tenant_id is the isolation boundary. A row of another tenant is invisible: it reads
// exactly like a missing row. A write names the tenant only as the bound setting itself.

const boundTenant = `nullif(current_setting('app.tenant_id', true), '')::uuid`

// row is one proposal as stored.
type row struct {
	ID, Status, Rule, Title, Summary, Capability, ActionKind string
	AgentID, AgentName, Reason, DelegationID                 sql.NullString
	MaxPerDay                                                sql.NullInt64
	From, To                                                 time.Time
	Counts                                                   Counts
	Samples                                                  []string
	DecisionsQuery                                           string
	CreatedAt, UpdatedAt                                     time.Time
	DismissedBy, DismissReason, ConvertedBy, DraftID         sql.NullString
	DismissedAt, ConvertedAt                                 sql.NullTime
}

// proposalColumns resolves the agent's name from the registry at read time (a soft-deleted
// agent keeps its name; an agent the registry does not know is null), naming the tenant in the
// join so the name never rests on RLS alone.
const proposalColumns = `SELECT p.id::text, p.status, p.rule, p.title, p.summary, p.capability, p.agent_id::text, a.name, p.reason, p.action_kind,
	p.delegation_id::text, p.max_per_day, p.evidence_from, p.evidence_to, p.calls, p.allowed, p.denied, p.held, p.approved,
	p.sample_decision_ids::text[], p.decisions_query, p.created_at, p.updated_at, p.dismissed_by::text, p.dismissed_at, p.dismiss_reason,
	p.converted_by::text, p.converted_at, p.draft_id::text
	FROM policy_advisor_proposals p LEFT JOIN agents a ON a.id = p.agent_id AND a.tenant_id = p.tenant_id`

type scanner interface{ Scan(...any) error }

func scanRow(sc scanner) (row, error) {
	var r row
	err := sc.Scan(&r.ID, &r.Status, &r.Rule, &r.Title, &r.Summary, &r.Capability, &r.AgentID, &r.AgentName, &r.Reason, &r.ActionKind,
		&r.DelegationID, &r.MaxPerDay, &r.From, &r.To, &r.Counts.Calls, &r.Counts.Allowed, &r.Counts.Denied, &r.Counts.Held, &r.Counts.Approved,
		pq.Array(&r.Samples), &r.DecisionsQuery, &r.CreatedAt, &r.UpdatedAt, &r.DismissedBy, &r.DismissedAt, &r.DismissReason,
		&r.ConvertedBy, &r.ConvertedAt, &r.DraftID)
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, ErrNotFound
	}
	return r, err
}

func nullText(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	return &v.String
}

func nullTime(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	at := v.Time.UTC()
	return &at
}

// view is the row as the routes return it. The action's params are built from the typed
// columns, in the order the contract lists them.
func (r row) view() Proposal {
	action := Action{Kind: r.ActionKind, Convertible: convertible(r.ActionKind)}
	switch r.ActionKind {
	case ActionCappedPreApproval:
		action.Params = PreApprovalParams{AgentID: r.AgentID.String, Capability: r.Capability, MaxPerDay: int(r.MaxPerDay.Int64)}
	case ActionOverlayDeny:
		action.Params = OverlayDenyParams{Capability: r.Capability, AgentID: nullText(r.AgentID)}
	default:
		action.Params = DelegationParams{DelegationID: r.DelegationID.String, Capability: r.Capability}
	}
	samples := r.Samples
	if samples == nil {
		samples = []string{}
	}
	return Proposal{ID: r.ID, Status: r.Status, Rule: r.Rule, Title: r.Title, Summary: r.Summary, Capability: r.Capability,
		AgentID: nullText(r.AgentID), AgentName: nullText(r.AgentName), Reason: nullText(r.Reason), Action: action,
		Evidence:  Evidence{From: r.From.UTC(), To: r.To.UTC(), Counts: r.Counts, SampleDecisionIDs: samples, DecisionsQuery: r.DecisionsQuery},
		CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC(),
		DismissedBy: nullText(r.DismissedBy), DismissedAt: nullTime(r.DismissedAt), DismissReason: nullText(r.DismissReason),
		ConvertedBy: nullText(r.ConvertedBy), ConvertedAt: nullTime(r.ConvertedAt), DraftID: nullText(r.DraftID)}
}

// rowByID reads one proposal; lock takes its row lock so two decisions serialise.
func rowByID(ctx context.Context, tx *sql.Tx, id string, lock bool) (row, error) {
	if !validUUID(id) {
		return row{}, ErrNotFound
	}
	query := proposalColumns + ` WHERE p.id = $1::uuid AND p.tenant_id = ` + boundTenant
	if lock {
		query += ` FOR UPDATE OF p`
	}
	return scanRow(tx.QueryRowContext(ctx, query, id))
}

// listRows reads one page of one status, newest first (created_at, then id, descending), and
// one row more than the page to know whether another follows.
func listRows(ctx context.Context, tx *sql.Tx, tenantID string, f ListFilter, limit int) (Page, error) {
	query, args := strings.Builder{}, []any{tenantID, f.Status}
	query.WriteString(proposalColumns + ` WHERE p.tenant_id = $1::uuid AND p.status = $2`)
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if f.Rule != "" {
		query.WriteString(` AND p.rule = ` + arg(f.Rule))
	}
	if f.Cursor != "" {
		at, id, err := decodeCursor(f.Cursor)
		if err != nil {
			return Page{}, err
		}
		query.WriteString(` AND (p.created_at, p.id) < (` + arg(at) + `, ` + arg(id) + `::uuid)`)
	}
	query.WriteString(` ORDER BY p.created_at DESC, p.id DESC LIMIT ` + arg(limit+1))
	rows, err := tx.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	page := Page{Items: []Proposal{}}
	var last row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return Page{}, err
		}
		if len(page.Items) == limit {
			next := encodeCursor(last.CreatedAt, last.ID)
			page.NextCursor = &next
			break
		}
		page.Items, last = append(page.Items, r.view()), r
	}
	return page, rows.Err()
}

// upsert writes one candidate of a run: a new open proposal, or the refreshed evidence of the
// open proposal with the same fingerprint. A dismissed or converted proposal with that
// fingerprint is left exactly as it is, and nothing is raised (written false).
func upsert(ctx context.Context, tx *sql.Tx, id string, c candidate, from, to, now time.Time) (inserted, written bool, err error) {
	optional := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	var perDay any
	if c.ActionKind == ActionCappedPreApproval {
		perDay = c.MaxPerDay
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO policy_advisor_proposals (id, tenant_id, fingerprint, status, rule, title, summary, capability, agent_id,
		reason, action_kind, delegation_id, max_per_day, evidence_from, evidence_to, calls, allowed, denied, held, approved, sample_decision_ids,
		decisions_query, created_at, updated_at)
		VALUES ($1, `+boundTenant+`, $2, 'open', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19::uuid[], $20, $21, $21)
		ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET title = EXCLUDED.title, summary = EXCLUDED.summary,
			delegation_id = EXCLUDED.delegation_id, max_per_day = EXCLUDED.max_per_day, evidence_from = EXCLUDED.evidence_from,
			evidence_to = EXCLUDED.evidence_to, calls = EXCLUDED.calls, allowed = EXCLUDED.allowed, denied = EXCLUDED.denied, held = EXCLUDED.held,
			approved = EXCLUDED.approved, sample_decision_ids = EXCLUDED.sample_decision_ids, decisions_query = EXCLUDED.decisions_query,
			updated_at = greatest(EXCLUDED.updated_at, policy_advisor_proposals.updated_at)
		WHERE policy_advisor_proposals.status = 'open'
		RETURNING (xmax = 0)`,
		id, c.fingerprint(), c.Rule, c.Title, c.Summary, c.Capability, optional(c.AgentID), optional(c.Reason), c.ActionKind, optional(c.DelegationID), perDay,
		from, to, c.Counts.Calls, c.Counts.Allowed, c.Counts.Denied, c.Counts.Held, c.Counts.Approved, pq.Array(c.Samples), c.DecisionsQuery, now).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return inserted, err == nil, err
}

func countOpen(ctx context.Context, tx *sql.Tx, tenantID string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1::uuid AND status = 'open'`, tenantID).Scan(&n)
	return n, err
}

// recordRun keeps the time and the counts of the tenant's latest run.
func recordRun(ctx context.Context, tx *sql.Tx, windowDays int, result RunResult) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO policy_advisor_runs (tenant_id, last_run_at, window_days, created, unchanged, open_proposals)
		VALUES (`+boundTenant+`, $1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET last_run_at = greatest(EXCLUDED.last_run_at, policy_advisor_runs.last_run_at),
			window_days = EXCLUDED.window_days, created = EXCLUDED.created, unchanged = EXCLUDED.unchanged, open_proposals = EXCLUDED.open_proposals`,
		result.RanAt, windowDays, result.Created, result.Unchanged, result.Open)
	return err
}

func lastRun(ctx context.Context, tx *sql.Tx) (*time.Time, error) {
	var at time.Time
	err := tx.QueryRowContext(ctx, `SELECT last_run_at FROM policy_advisor_runs WHERE tenant_id = `+boundTenant).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	at = at.UTC()
	return &at, nil
}

// one requires exactly one affected row: a proposal that changed under the caller is no longer
// open.
func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return reasonErr(ErrConflict, ReasonNotOpen)
	}
	return nil
}

func markDismissed(ctx context.Context, tx *sql.Tx, id, by, reason string, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_advisor_proposals SET status = 'dismissed', dismissed_by = $1::uuid, dismissed_at = $2,
		dismiss_reason = $3, updated_at = greatest($2, updated_at) WHERE id = $4::uuid AND tenant_id = `+boundTenant+` AND status = 'open'`, by, at, reason, id))
}

func markConverted(ctx context.Context, tx *sql.Tx, id, by, draftID string, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_advisor_proposals SET status = 'converted', converted_by = $1::uuid, converted_at = $2,
		draft_id = $3::uuid, updated_at = greatest($2, updated_at) WHERE id = $4::uuid AND tenant_id = `+boundTenant+` AND status = 'open'`, by, at, draftID, id))
}

// A cursor names the last row of a page: its creation time (microseconds, the column's
// precision) and its id. It is opaque to callers and carries nothing else.
const cursorVersion = "v1"

func encodeCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorVersion + "." + strconv.FormatInt(at.UnixMicro(), 10) + "." + id))
}

func decodeCursor(cursor string) (time.Time, string, error) {
	if len(cursor) > 128 {
		return time.Time{}, "", ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", ErrInvalid
	}
	parts := strings.Split(string(raw), ".")
	if len(parts) != 3 || parts[0] != cursorVersion || !validUUID(parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	micros, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || micros <= 0 || strconv.FormatInt(micros, 10) != parts[1] {
		return time.Time{}, "", ErrInvalid
	}
	return time.UnixMicro(micros).UTC(), parts[2], nil
}
