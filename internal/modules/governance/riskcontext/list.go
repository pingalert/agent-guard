package riskcontext

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// the tenant's proposals as a list, so the risk-context page can show what is waiting
// for a decision without anyone knowing an id. GET /v1/risk/context/proposals is exactly as
// open as the routes that decide a proposal (Service.authorize: pack agp.identity, a human
// principal, capability agent.manage) and returns the Proposal those routes return, nothing
// more. Like the two value reads it is a read-only transaction and writes nothing.

// Page sizes of the proposal list.
const (
	DefaultProposalPage = 50
	MaxProposalPage     = 200
)

// ProposalPage is one page of the tenant's proposals, newest first (created_at, then id,
// descending). NextCursor is null on the last page.
type ProposalPage struct {
	Items      []Proposal `json:"items"`
	NextCursor *string    `json:"next_cursor"`
}

// ProposalFilter narrows the list. Zero values mean no filter; Limit 0 means
// DefaultProposalPage. State is the stored state: a proposal past its expires_at stays
// "pending" until someone tries to decide it, which records it as "expired".
type ProposalFilter struct {
	State  string
	Limit  int
	Cursor string
}

// proposalPosition is the last row of the previous page.
type proposalPosition struct {
	at time.Time
	id string
}

// proposalListParams are the query parameters the list accepts. Anything else, or a
// parameter given twice, is a 400. A parameter given with an empty value is treated as
// absent (as the policy decision log does), so a filter form may submit its blank fields.
var proposalListParams = []string{"state", "limit", "cursor"}

func parseProposalQuery(rawQuery string) (ProposalFilter, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ProposalFilter{}, ErrInvalid
	}
	values := map[string]string{}
	for key, given := range query {
		known := false
		for _, name := range proposalListParams {
			known = known || name == key
		}
		if !known || len(given) != 1 {
			return ProposalFilter{}, ErrInvalid
		}
		if given[0] != "" {
			values[key] = given[0]
		}
	}
	f := ProposalFilter{State: values["state"], Cursor: values["cursor"]}
	if raw, ok := values["limit"]; ok {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > MaxProposalPage || strconv.Itoa(limit) != raw {
			return ProposalFilter{}, ErrInvalid
		}
		f.Limit = limit
	}
	return f, nil
}

func validProposalState(state string) bool {
	switch state {
	case "", StatePending, StateApproved, StateRejected, StateExpired:
		return true
	}
	return false
}

// ListProposals returns one page of the authenticated tenant's proposals. Refusals come in
// the order of every other route: pack (404), identity (401), human principal and RBAC
// (403), then the parameters (400).
func (s *Service) ListProposals(ctx context.Context, f ProposalFilter) (ProposalPage, error) {
	scope, _, err := s.authorize(ctx, capability, false)
	if err != nil {
		return ProposalPage{}, err
	}
	if !validProposalState(f.State) || f.Limit < 0 || f.Limit > MaxProposalPage {
		return ProposalPage{}, ErrInvalid
	}
	limit := f.Limit
	if limit == 0 {
		limit = DefaultProposalPage
	}
	var after *proposalPosition
	if f.Cursor != "" {
		at, id, err := decodeProposalCursor(scope.TenantID, f.Cursor)
		if err != nil {
			return ProposalPage{}, err
		}
		after = &proposalPosition{at: at, id: id}
	}
	var rows []proposalRow
	err = s.store.inTx(ctx, false, func(tx txStore) error {
		var err error
		// One row more than the page tells whether another page follows.
		rows, err = tx.listProposals(ctx, scope.TenantID, f.State, after, limit+1)
		return err
	})
	if err != nil {
		return ProposalPage{}, err
	}
	page := ProposalPage{Items: []Proposal{}}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		next := encodeProposalCursor(scope.TenantID, last.CreatedAt, last.ID)
		page.NextCursor = &next
	}
	for _, row := range rows {
		view, err := row.view()
		if err != nil {
			return ProposalPage{}, err
		}
		page.Items = append(page.Items, view)
	}
	return page, nil
}

// proposalColumns is the stored proposal as proposalByID and listProposals read it.
const proposalColumns = `id::text, kind, subject, value, base_revision, state, proposed_by::text, coalesce(decided_by::text, ''), created_at,
	expires_at, decided_at`

func scanProposal(scan func(...any) error) (proposalRow, error) {
	var p proposalRow
	var decided sql.NullTime
	if err := scan(&p.ID, &p.Kind, &p.Subject, &p.Value, &p.BaseRevision, &p.State, &p.ProposedBy, &p.DecidedBy, &p.CreatedAt, &p.ExpiresAt, &decided); err != nil {
		return proposalRow{}, err
	}
	if decided.Valid {
		at := decided.Time.UTC()
		p.DecidedAt = &at
	}
	p.CreatedAt, p.ExpiresAt = p.CreatedAt.UTC(), p.ExpiresAt.UTC()
	return p, nil
}

// listProposals reads up to limit proposals after the given position, newest first. Forced
// RLS is the isolation boundary, as for every query of this store; the tenant predicate
// (the authenticated scope's tenant, never a caller's value) is there so that the list does
// not rest on RLS alone and reads the (tenant_id, state, created_at, id) index.
func (t pgTx) listProposals(ctx context.Context, tenantID, state string, after *proposalPosition, limit int) ([]proposalRow, error) {
	args := []any{tenantID}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	query := `SELECT ` + proposalColumns + ` FROM risk_context_proposals WHERE tenant_id = $1::uuid`
	if state != "" {
		query += ` AND state = ` + arg(state)
	}
	if after != nil {
		query += ` AND (created_at, id) < (` + arg(after.at) + `, ` + arg(after.id) + `::uuid)`
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ` + arg(limit)
	rows, err := t.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proposalRow{}
	for rows.Next() {
		p, err := scanProposal(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// A cursor names the last row of a page: its created_at (microseconds, the column's
// precision), its id, and a digest binding both to the tenant the page was served to. It is
// opaque to callers. The digest is not a secret: a cursor is only a position in the caller's
// own tenant's list, and every page is read under that tenant whatever the cursor says. The
// binding only makes a cursor issued to another tenant a 400 instead of a position.
const proposalCursorVersion = "v1"

func proposalCursorBinding(tenantID, micros, id string) string {
	sum := sha256.Sum256([]byte("ent-harness/risk-context/proposal-cursor/v1:" + tenantID + ":" + micros + ":" + id))
	return hex.EncodeToString(sum[:8])
}

func encodeProposalCursor(tenantID string, at time.Time, id string) string {
	micros := strconv.FormatInt(at.UnixMicro(), 10)
	return base64.RawURLEncoding.EncodeToString([]byte(proposalCursorVersion + "." + micros + "." + id + "." + proposalCursorBinding(tenantID, micros, id)))
}

func decodeProposalCursor(tenantID, cursor string) (time.Time, string, error) {
	if len(cursor) > 160 {
		return time.Time{}, "", ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", ErrInvalid
	}
	parts := strings.Split(string(raw), ".")
	if len(parts) != 4 || parts[0] != proposalCursorVersion || !validUUID(parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	micros, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || micros <= 0 || strconv.FormatInt(micros, 10) != parts[1] {
		return time.Time{}, "", ErrInvalid
	}
	if parts[3] != proposalCursorBinding(tenantID, parts[1], parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	return time.UnixMicro(micros).UTC(), parts[2], nil
}
