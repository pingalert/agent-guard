package archive

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	// TrailRoute is the bounded per-agent evidence trail.
	TrailRoute = "GET /api/v1/agents/{id}/evidence-trail"
	// MaxTrailWindow bounds one trail request; it equals the agent_trail retention.
	MaxTrailWindow = 30 * 24 * time.Hour
	// MaxTrailItems bounds one response; larger trails are truncated and flagged.
	MaxTrailItems = 1000
	// clockSkew tolerates a caller clock slightly ahead of the server.
	clockSkew = 5 * time.Minute

	ActionTrailRead = "platform.audit.trail_read"
)

// ErrWindowTooLarge is a trail window longer than 30 days.
var ErrWindowTooLarge = fmt.Errorf("trail window exceeds 30 days: %w", ErrInvalid)

// ValidateWindow enforces the bounded trail: from < to, at most 30 days wide, not older
// than the 30-day agent_trail retention, and not in the future.
func ValidateWindow(from, to, now time.Time) error {
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		return fmt.Errorf("trail window must satisfy from < to: %w", ErrInvalid)
	}
	if to.Sub(from) > MaxTrailWindow {
		return ErrWindowTooLarge
	}
	if from.Before(TrailRetentionCutoff(now)) {
		return fmt.Errorf("trail window starts before the 30-day retention: %w", ErrInvalid)
	}
	if to.After(now.Add(clockSkew)) {
		return fmt.Errorf("trail window ends in the future: %w", ErrInvalid)
	}
	return nil
}

// AppendAgentTrailTx appends e through the P0 AuditWriter and links it to agentID in the
// same tenant-bound transaction. On error the transaction is rolled back (AppendTx rule).
func AppendAgentTrailTx(ctx context.Context, tx *sql.Tx, agentID string, e audit.Event) (audit.Event, error) {
	return AppendAgentRunTrailTx(ctx, tx, RunLink{AgentID: agentID}, e)
}

// RunLink names what one audit row belongs to. AgentID is required; the run, the agent
// version and the action are optional. Audit payloads may not carry UUIDs, so these ids are
// kept on the trail link (shared migration 0017) and never in the audit row itself.
type RunLink struct {
	AgentID        string
	AgentRunID     string
	AgentVersionID string
	ActionID       string
}

// Valid reports whether the link can be written: a UUIDv7 agent id and, where present,
// UUIDv7 run, version and action ids.
func (l RunLink) Valid() bool {
	if !uuidV7.MatchString(l.AgentID) {
		return false
	}
	for _, id := range []string{l.AgentRunID, l.AgentVersionID, l.ActionID} {
		if id != "" && !uuidV7.MatchString(id) {
			return false
		}
	}
	return true
}

// AppendAgentRunTrailTx appends e through the P0 AuditWriter and links it to the agent and,
// when the link names them, to the agent run, the agent version and the action, in the same
// tenant-bound transaction. On error the transaction is rolled back (AppendTx rule).
func AppendAgentRunTrailTx(ctx context.Context, tx *sql.Tx, link RunLink, e audit.Event) (audit.Event, error) {
	if tx == nil {
		return audit.Event{}, ErrUnavailable
	}
	if !link.Valid() {
		_ = tx.Rollback()
		return audit.Event{}, ErrInvalid
	}
	written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, e)
	if err != nil {
		return audit.Event{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_trail_events (tenant_id, agent_id, audit_event_id, occurred_at, agent_run_id, agent_version_id, action_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, written.TenantID, link.AgentID, written.ID, written.OccurredAt,
		nullID(link.AgentRunID), nullID(link.AgentVersionID), nullID(link.ActionID)); err != nil {
		_ = tx.Rollback()
		return audit.Event{}, err
	}
	return written, nil
}

// nullID maps an absent optional id to SQL NULL.
func nullID(id string) any {
	if id == "" {
		return nil
	}
	return id
}

// TrailItem is one audit event of the trail with its hash-chain proof.
type TrailItem struct {
	Sequence     int64           `json:"sequence"`
	ID           string          `json:"id"`
	OccurredAt   string          `json:"occurred_at"`
	Action       string          `json:"action"`
	Resource     string          `json:"resource"`
	Outcome      string          `json:"outcome"`
	RequestID    string          `json:"request_id"`
	TraceID      string          `json:"trace_id"`
	PreviousHash string          `json:"previous_hash"`
	EventHash    string          `json:"event_hash"`
	Payload      json.RawMessage `json:"payload_redacted"`
	HashVerified bool            `json:"hash_verified"`
}

// SegmentLink points at the WORM archive segment holding trail events.
type SegmentLink struct {
	Index     int64  `json:"segment_index"`
	ObjectKey string `json:"object_key"`
	SHA256    string `json:"sha256"`
}

// Trail is the bounded evidence trail of one agent in the caller's tenant.
type Trail struct {
	TenantID       string        `json:"-"`
	AgentID        string        `json:"agent_id"`
	From           time.Time     `json:"from"`
	To             time.Time     `json:"to"`
	RetentionClass string        `json:"retention_class"`
	RetentionDays  int           `json:"retention_days"`
	Items          []TrailItem   `json:"items"`
	Segments       []SegmentLink `json:"archive_segments"`
	Truncated      bool          `json:"truncated"`
}

// TrailService serves the trail from the tenant's RLS-bound audit chain.
type TrailService struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *TrailService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Trail returns agentID's events in [from, to]. Unknown, malformed and other-tenant
// agents are the same ErrNotFound. The read itself is audited (platform.audit.trail_read).
func (s *TrailService) Trail(ctx context.Context, agentID string, from, to time.Time) (Trail, error) {
	scope, _, principal, err := authorize(ctx)
	if err != nil {
		return Trail{}, err
	}
	if !uuidV7.MatchString(agentID) {
		return Trail{}, ErrNotFound
	}
	now := s.now()
	if err := ValidateWindow(from, to, now); err != nil {
		return Trail{}, err
	}
	if s == nil || s.DB == nil {
		return Trail{}, ErrUnavailable
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Trail{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return Trail{}, ErrUnavailable
	}
	var known bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM agent_trail_events WHERE tenant_id = $1 AND agent_id = $2)", scope.TenantID, agentID).Scan(&known); err != nil {
		return Trail{}, ErrUnavailable
	}
	if !known {
		return Trail{}, ErrNotFound
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.sequence, e.id, e.occurred_at, e.actor, e.action, e.resource, e.outcome, e.request_id, e.trace_id,
        e.policy_bundle, e.payload_redacted::text, e.previous_hash, e.event_hash
        FROM agent_trail_events t JOIN audit_events e ON e.id = t.audit_event_id AND e.tenant_id = t.tenant_id
        WHERE t.tenant_id = $1 AND t.agent_id = $2 AND t.occurred_at >= $3 AND t.occurred_at <= $4
        ORDER BY e.sequence LIMIT $5`, scope.TenantID, agentID, from.UTC(), to.UTC(), MaxTrailItems+1)
	if err != nil {
		return Trail{}, ErrUnavailable
	}
	trail := Trail{TenantID: scope.TenantID, AgentID: agentID, From: from.UTC(), To: to.UTC(), RetentionClass: string(ClassAgentTrail), RetentionDays: 30, Items: []TrailItem{}, Segments: []SegmentLink{}}
	for rows.Next() {
		var se SegmentEvent
		var at time.Time
		if err := rows.Scan(&se.Sequence, &se.ID, &at, &se.Actor, &se.Action, &se.Resource, &se.Outcome, &se.RequestID, &se.TraceID,
			&se.PolicyBundle, &se.Payload, &se.PreviousHash, &se.EventHash); err != nil {
			_ = rows.Close()
			return Trail{}, ErrUnavailable
		}
		se.OccurredAt = at.UTC().Truncate(time.Microsecond).Format(timeLayout)
		e, _ := se.AuditEvent(scope.TenantID)
		trail.Items = append(trail.Items, TrailItem{Sequence: se.Sequence, ID: se.ID, OccurredAt: se.OccurredAt, Action: se.Action,
			Resource: se.Resource, Outcome: se.Outcome, RequestID: se.RequestID, TraceID: se.TraceID, PreviousHash: se.PreviousHash,
			EventHash: se.EventHash, Payload: json.RawMessage(se.Payload), HashVerified: audit.HashEvent(e, se.PreviousHash) == se.EventHash})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return Trail{}, ErrUnavailable
	}
	_ = rows.Close()
	if len(trail.Items) > MaxTrailItems {
		trail.Items, trail.Truncated = trail.Items[:MaxTrailItems], true
	}
	if len(trail.Items) > 0 {
		links, err := tx.QueryContext(ctx, `SELECT segment_index, object_key, segment_sha256 FROM audit_archive_segments
            WHERE tenant_id = $1 AND last_sequence >= $2 AND first_sequence <= $3 ORDER BY segment_index`,
			scope.TenantID, trail.Items[0].Sequence, trail.Items[len(trail.Items)-1].Sequence)
		if err != nil {
			return Trail{}, ErrUnavailable
		}
		for links.Next() {
			var l SegmentLink
			if err := links.Scan(&l.Index, &l.ObjectKey, &l.SHA256); err != nil {
				_ = links.Close()
				return Trail{}, ErrUnavailable
			}
			trail.Segments = append(trail.Segments, l)
		}
		_ = links.Close()
	}
	meta := callMetaFrom(ctx)
	e := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: actorName(scope.TenantID, principal), Action: ActionTrailRead,
		Resource: "agent_trail", Outcome: "allowed", RequestID: meta.requestID, TraceID: meta.traceID, PolicyBundle: rbac.BundleID(),
		Payload: stringPayload(map[string]string{"retention_class": string(ClassAgentTrail), "window_from": trail.From.Format(time.RFC3339),
			"window_to": trail.To.Format(time.RFC3339), "items": fmt.Sprint(len(trail.Items)), "truncated": fmt.Sprint(trail.Truncated)})}
	if err := appendAuditAndEvent(ctx, tx, e, nil); err != nil {
		return Trail{}, err
	}
	if err := tx.Commit(); err != nil {
		return Trail{}, ErrUnavailable
	}
	return trail, nil
}

// NewTrailHandler serves TrailRoute. Tenant and identity come only from context.
func NewTrailHandler(svc *TrailService) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(TrailRoute, func(w http.ResponseWriter, r *http.Request) {
		ctx := withCallMeta(r.Context(), requestMeta(r))
		// Authentication precedes input validation so anonymous callers learn nothing.
		if _, _, _, err := authorize(ctx); err != nil {
			writeError(w, ctx, err)
			return
		}
		from, errFrom := time.Parse(time.RFC3339Nano, r.URL.Query().Get("from"))
		to, errTo := time.Parse(time.RFC3339Nano, r.URL.Query().Get("to"))
		if errFrom != nil || errTo != nil {
			writeError(w, ctx, fmt.Errorf("from and to must be RFC 3339 timestamps: %w", ErrInvalid))
			return
		}
		trail, err := svc.Trail(ctx, r.PathValue("id"), from, to)
		if err != nil {
			writeError(w, ctx, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(trail)
	})
	return mux
}

var requestIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)
var traceparentPattern = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)

// requestMeta takes only well-formed correlation IDs from the request; it never reads
// tenant or identity from headers.
func requestMeta(r *http.Request) callMeta {
	meta := callMetaFrom(context.Background())
	if id := r.Header.Get("X-Request-Id"); requestIDPattern.MatchString(id) {
		meta.requestID = id
	}
	if m := traceparentPattern.FindStringSubmatch(r.Header.Get("traceparent")); m != nil && m[1] != zeroHash[:32] && m[2] != zeroHash[:16] {
		meta.traceID, meta.spanID = m[1], m[2]
	}
	return meta
}

// writeError renders ErrorV1. Unknown and other-tenant resources share one 404 body.
func writeError(w http.ResponseWriter, ctx context.Context, err error) {
	status, code, message := http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"
	switch {
	case errors.Is(err, ErrUnauthenticated):
		status, code, message = http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required"
	case errors.Is(err, ErrForbidden):
		status, code, message = http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"
	case errors.Is(err, ErrNotFound):
		status, code, message = http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"
	case errors.Is(err, ErrWindowTooLarge):
		status, code, message = http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "trail window exceeds 30 days"
	case errors.Is(err, ErrInvalid):
		status, code, message = http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid trail window"
	case errors.Is(err, ErrConflict):
		status, code, message = http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": callMetaFrom(ctx).requestID, "details": []any{}})
}
