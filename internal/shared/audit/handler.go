package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// auditReadCapability admits a read of the tenant audit log: every role the reviewed matrix
// grants audit.read (auditor and admin), never a role name compared by hand.
const auditReadCapability = "audit.read"

type verifiedIdentityKey struct{}
type verifiedIdentity struct{ role, principalID string }

var principalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// WithVerifiedIdentity is for server-side authenticated RBAC middleware only, never request input.
func WithVerifiedIdentity(ctx context.Context, role, principalID string) context.Context {
	return context.WithValue(ctx, verifiedIdentityKey{}, verifiedIdentity{role, principalID})
}

// NewHandler is intentionally not mounted in the production control API until authn/RBAC exists.
func NewHandler(db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/audit-events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		scope, ok := tenancy.FromContext(r.Context())
		identity, verified := r.Context().Value(verifiedIdentityKey{}).(verifiedIdentity)
		if !ok || !verified || !principalUUID.MatchString(identity.principalID) {
			auditError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if !rbac.Allowed(identity.role, auditReadCapability) {
			auditError(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
			return
		}
		// A query that does not parse is refused whole: url.URL.Query would drop the bad pair
		// silently, and a dropped filter widens the read.
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			auditErrorDetails(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid argument", []string{"field:query"})
			return
		}
		limit := 50
		if value := q.Get("limit"); value != "" {
			var err error
			limit, err = strconv.Atoi(value)
			if err != nil || limit < 1 || limit > 100 {
				auditError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid limit")
				return
			}
		}
		filter, err := ParseFilter(q, time.Now())
		if err != nil {
			auditErrorDetails(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid argument", errorDetails(err))
			return
		}
		tx, err := db.BeginTx(r.Context(), nil)
		if err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		defer tx.Rollback()
		if err := tenancy.BindTx(r.Context(), tx); err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		var before int64
		if cursor := q.Get("cursor"); cursor != "" {
			if err := tx.QueryRowContext(r.Context(), "SELECT sequence FROM audit_events WHERE id = $1 AND tenant_id = $2", cursor, scope.TenantID).Scan(&before); err != nil {
				auditError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
				return
			}
		}
		// The cursor is a position in the tenant's chain: the next page holds the matching
		// events before it, so a page read with other filters still neither skips nor repeats.
		conditions, args := filter.clause(scope.TenantID, []any{scope.TenantID, before})
		args = append(args, limit+1)
		rows, err := tx.QueryContext(r.Context(), `SELECT sequence, id, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle, previous_hash, event_hash
            FROM audit_events WHERE tenant_id = $1 AND ($2::bigint = 0 OR sequence < $2)`+conditions+` ORDER BY sequence DESC LIMIT $`+strconv.Itoa(len(args)), args...)
		if err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		type item struct {
			Sequence     int64  `json:"sequence"`
			ID           string `json:"id"`
			OccurredAt   string `json:"occurred_at"`
			Actor        string `json:"actor"`
			Action       string `json:"action"`
			Resource     string `json:"resource"`
			Outcome      string `json:"outcome"`
			RequestID    string `json:"request_id"`
			TraceID      string `json:"trace_id"`
			PolicyBundle string `json:"policy_bundle"`
			PreviousHash string `json:"previous_hash"`
			EventHash    string `json:"event_hash"`
		}
		items := make([]item, 0)
		for rows.Next() {
			var e item
			if err = rows.Scan(&e.Sequence, &e.ID, &e.OccurredAt, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID, &e.PolicyBundle, &e.PreviousHash, &e.EventHash); err != nil {
				break
			}
			items = append(items, e)
		}
		if err == nil {
			err = rows.Err()
		}
		_ = rows.Close()
		if err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		next := ""
		if len(items) > limit {
			items = items[:limit]
			next = items[len(items)-1].ID
		}
		// The read row names the filters used, never their values.
		payload, err := json.Marshal(map[string]string{"filters": filter.Names()})
		if err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		if _, err = (AuditWriter{}).AppendTx(r.Context(), tx, Event{Actor: auditReadActor(scope.TenantID, identity.principalID), Action: "audit.read", Resource: "audit_events", Outcome: "allowed", Payload: payload}); err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		if err = tx.Commit(); err != nil {
			auditError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Items      []item `json:"items"`
			NextCursor string `json:"next_cursor,omitempty"`
		}{items, next})
	})
	return mux
}

func auditError(w http.ResponseWriter, status int, code, message string) {
	auditErrorDetails(w, status, code, message, nil)
}

func auditErrorDetails(w http.ResponseWriter, status int, code, message string, details []string) {
	id, err := eventID()
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	body := map[string]any{"code": code, "message": message, "request_id": id}
	if len(details) > 0 {
		body["details"] = details
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
