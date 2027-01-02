package kill

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// the tenant's kills as a list, so the operator console can show what exists without
// anyone knowing an id. ListRoute is registered with the recovery routes
// (RegisterRecoveryRoutes) and is exactly as open as ViewRoute: the same authorizeRead (tenant,
// operator or admin; no Idempotency-Key, any given is ignored), the same tenant-bound read, the same
// item (KillRecoveryViewV1: when and by whom a kill was engaged, acknowledged and re-enabled, never
// the tenant, the idempotency key, a request digest or the evidence) and the same error envelope.
// Both reads append an audit.read row (: counts and a digest of the id, never a
// record) and write no event.
const ListRoute = "GET /v1/kill"

// Page sizes of ListRoute.
const (
	DefaultListPage = 50
	MaxListPage     = 200
)

// KillListV1 is one page of the tenant's kills, newest first (created_at, then id,
// descending). NextCursor is null on the last page.
type KillListV1 struct {
	Items      []KillRecoveryViewV1 `json:"items"`
	NextCursor *string              `json:"next_cursor"`
}

// ListFilter narrows ListRoute. Zero values mean no filter; Limit 0 means DefaultListPage.
// Status is one of the four recoveryStatus values.
type ListFilter struct {
	Status string
	Limit  int
	Cursor string
}

// listParams are the query parameters ListRoute accepts. Anything else, or a parameter given
// twice, is a 400. A parameter given with an empty value is treated as absent (as the policy
// decision log does), so a filter form may submit its blank fields.
var listParams = []string{"status", "limit", "cursor"}

func parseListQuery(rawQuery string) (ListFilter, error) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ListFilter{}, ErrInvalid
	}
	values := map[string]string{}
	for key, given := range query {
		known := false
		for _, name := range listParams {
			known = known || name == key
		}
		if !known || len(given) != 1 {
			return ListFilter{}, ErrInvalid
		}
		if given[0] != "" {
			values[key] = given[0]
		}
	}
	f := ListFilter{Status: values["status"], Cursor: values["cursor"]}
	if raw, ok := values["limit"]; ok {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > MaxListPage || strconv.Itoa(limit) != raw {
			return ListFilter{}, ErrInvalid
		}
		f.Limit = limit
	}
	return f, nil
}

// statusPredicate is the SQL form of recoveryStatus for one status, evaluated against the
// same instant the page's items are classified with, so a filtered page never holds an item
// of another status. arg binds a value and returns its placeholder.
func statusPredicate(status string, now time.Time, arg func(any) string) (string, bool) {
	switch status {
	case "":
		return "", true
	case "reenabled":
		return " AND reenabled_at IS NOT NULL", true
	case "expired":
		return " AND reenabled_at IS NULL AND expires_at IS NOT NULL AND expires_at <= " + arg(now), true
	case "acknowledged":
		return " AND reenabled_at IS NULL AND (expires_at IS NULL OR expires_at > " + arg(now) + ") AND ack_at IS NOT NULL", true
	case "engaged":
		return " AND reenabled_at IS NULL AND (expires_at IS NULL OR expires_at > " + arg(now) + ") AND ack_at IS NULL", true
	}
	return "", false
}

// List returns one page of the authenticated tenant's kills (401/403/400/503; never
// mutates; no Idempotency-Key needed). The read is bound to the tenant twice, as findByID
// is: forced RLS through tenancy.BindTx and an explicit tenant predicate.
func (s *Service) List(ctx context.Context, f ListFilter) (KillListV1, error) {
	scope, actor, err := s.authorizeRead(ctx)
	if err != nil {
		return KillListV1{}, err
	}
	if f.Limit < 0 || f.Limit > MaxListPage {
		return KillListV1{}, ErrInvalid
	}
	limit := f.Limit
	if limit == 0 {
		limit = DefaultListPage
	}
	// Microseconds: the columns' precision, so SQL and recoveryStatus agree on "expired".
	now := s.now().UTC().Truncate(time.Microsecond)
	args := []any{scope.TenantID}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	query := "SELECT " + recordColumns + " FROM kill_records WHERE tenant_id = $1"
	predicate, ok := statusPredicate(f.Status, now, arg)
	if !ok {
		return KillListV1{}, ErrInvalid
	}
	query += predicate
	if f.Cursor != "" {
		at, id, err := decodeListCursor(scope.TenantID, f.Cursor)
		if err != nil {
			return KillListV1{}, err
		}
		query += " AND (created_at, id) < (" + arg(at) + ", " + arg(id) + "::uuid)"
	}
	// One row more than the page tells whether another page follows.
	query += " ORDER BY created_at DESC, id DESC LIMIT " + arg(limit+1)
	if s.db == nil {
		return KillListV1{}, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KillListV1{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return KillListV1{}, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return KillListV1{}, ErrUnavailable
	}
	defer rows.Close()
	records := []KillRecord{}
	for rows.Next() {
		record, err := scanRecord(rows.Scan)
		if err != nil {
			return KillListV1{}, ErrUnavailable
		}
		records = append(records, record)
	}
	if rows.Err() != nil {
		return KillListV1{}, ErrUnavailable
	}
	page := KillListV1{Items: []KillRecoveryViewV1{}}
	if len(records) > limit {
		records = records[:limit]
		last := records[limit-1]
		next := encodeListCursor(scope.TenantID, last.CreatedAt, last.ID)
		page.NextCursor = &next
	}
	for _, record := range records {
		page.Items = append(page.Items, viewOf(record, now))
	}
	// the read is audited (counts and the filter name only); a read that cannot be
	// audited returns nothing.
	status := f.Status
	if status == "" {
		status = "any"
	}
	if err = s.appendRead(ctx, scope, actor, now, map[string]string{"items": strconv.Itoa(len(page.Items)),
		"more": strconv.FormatBool(page.NextCursor != nil), "status": status}); err != nil {
		return KillListV1{}, err
	}
	return page, nil
}

// A cursor names the last row of a page: its created_at (microseconds, the column's
// precision), its id, and a digest binding both to the tenant the page was served to. It is
// opaque to callers. The digest is not a secret: a cursor is only a position in the caller's
// own tenant's list, and every page is read under that tenant whatever the cursor says. The
// binding only makes a cursor issued to another tenant a 400 instead of a position.
const listCursorVersion = "v1"

func listCursorBinding(tenantID, micros, id string) string {
	sum := sha256.Sum256([]byte("ent-harness/kill/list-cursor/v1:" + tenantID + ":" + micros + ":" + id))
	return hex.EncodeToString(sum[:8])
}

func encodeListCursor(tenantID string, at time.Time, id string) string {
	micros := strconv.FormatInt(at.UnixMicro(), 10)
	return base64.RawURLEncoding.EncodeToString([]byte(listCursorVersion + "." + micros + "." + id + "." + listCursorBinding(tenantID, micros, id)))
}

func decodeListCursor(tenantID, cursor string) (time.Time, string, error) {
	if len(cursor) > 160 {
		return time.Time{}, "", ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", ErrInvalid
	}
	parts := strings.Split(string(raw), ".")
	if len(parts) != 4 || parts[0] != listCursorVersion || !uuidV7.MatchString(parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	micros, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || micros <= 0 || strconv.FormatInt(micros, 10) != parts[1] {
		return time.Time{}, "", ErrInvalid
	}
	if parts[3] != listCursorBinding(tenantID, parts[1], parts[2]) {
		return time.Time{}, "", ErrInvalid
	}
	return time.UnixMicro(micros).UTC(), parts[2], nil
}

// listHandler serves ListRoute with the span and error-mapping convention of the other kill
// routes. Authorization precedes input validation, so a caller without access learns nothing
// about the parameters.
func listHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), "kill.list")
		defer span.End()
		fail := func(err error) {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
		}
		if _, _, err := svc.authorizeRead(ctx); err != nil {
			fail(err)
			return
		}
		filter, err := parseListQuery(r.URL.RawQuery)
		if err != nil {
			fail(err)
			return
		}
		page, err := svc.List(ctx, filter)
		if err != nil {
			fail(err)
			return
		}
		span.SetAttributes(attribute.Int("kill.list.items", len(page.Items)), attribute.Bool("kill.list.more", page.NextCursor != nil))
		writeJSON(w, http.StatusOK, page)
	})
}
