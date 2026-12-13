package agent

// The run timeline: one read that joins, under tenant RLS, a run, the audit rows the
// Tool Gateway and the model gateway linked to it at write time (agent_trail_events, shared
// migration 0017), its approvals (hitl_approval_requests.agent_run_id) and the kills in scope
// of the run that were engaged or re-enabled while it ran. The JSON shape is a contract with
// the run pages of the UI: fields are added, never renamed or removed. A tool.invoke event
// carries the risk score the gateway's risk gate computed for that decision, read from the
// decision row the gateway wrote with the audit row (policy_decisions, shared migration 0018).
// The run.output, run.awaiting_input and run.resumed events are the runtime events the control
// plane recorded while it supervised the run (agent_run_events, governance migration 0031,
//), so they survive a restart and read the same on every replica.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// MaxTimelineEvents caps one timeline; a run with more events is truncated (earliest kept)
	// and flagged. Totals always cover every recorded event.
	MaxTimelineEvents = 1000

	// actionTimelineRead is the audit row a timeline read appends, like every other audit read.
	actionTimelineRead   = "audit.read"
	resourceTimelineRead = "agent_run_timeline"
)

// Timeline event kinds (closed vocabulary).
const (
	KindRunStarted        = "run.started"
	KindToolInvoke        = "tool.invoke"
	KindToolExecute       = "tool.execute"
	KindModelComplete     = "model.complete"
	KindApprovalRequested = "approval.requested"
	KindApprovalDecided   = "approval.decided"
	KindApprovalResumed   = "approval.resumed"
	KindKillEngaged       = "kill.engaged"
	KindKillReenabled     = "kill.reenabled"
	KindRunEnded          = "run.ended"
	KindRunOutput         = "run.output"
	KindRunAwaitingInput  = "run.awaiting_input"
	KindRunResumed        = "run.resumed"
)

// auditKinds maps the linked audit actions the timeline shows to their kinds; rows with any
// other action (tool retries, risk threshold events) are not timeline events.
var auditKinds = map[string]string{
	"agp.tool.invoke":    KindToolInvoke,
	"agp.tool.execute":   KindToolExecute,
	"agp.model.complete": KindModelComplete,
}

// TimelineEvent is one event of a run. Every absent value is null.
type TimelineEvent struct {
	// ID is stable within the timeline: the audit event id for a recorded call, otherwise
	// "<kind>:<id of the run, approval or kill>"; a runtime event is "<kind>:<run id>:<seq>".
	ID   string    `json:"id"`
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
	// Outcome is allowed, denied, failed or flagged (tool.invoke); success (tool.execute);
	// success or failed (model.complete); pending (approval.requested); approved, denied or
	// expired (approval.decided); resumed or failed (approval.resumed); engaged; reenabled;
	// null for run.started, run.ended, run.output, run.awaiting_input and run.resumed.
	Outcome *string `json:"outcome"`
	// Reason is the recorded reason of a call (policy_allow, policy_risk_high, hitl_required,
	// kill_switch, ...), the kill's scope for a kill event and the run's final state for
	// run.ended.
	Reason       *string `json:"reason"`
	Capability   *string `json:"capability"`
	ToolVersion  *int    `json:"tool_version"`
	Model        *string `json:"model"`
	PolicyBundle *string `json:"policy_bundle"`
	CostMicros   *int64  `json:"cost_micros"`
	// RiskScore is the approval request's score on an approval event and, on a tool.invoke
	// event, the score the risk gate computed for that decision (null when the gate did not
	// run for it: decided earlier, agp.identity off, or a row older than the decision log).
	RiskScore    *int    `json:"risk_score"`
	ApprovalID   *string `json:"approval_id"`
	KillID       *string `json:"kill_id"`
	ActionID     *string `json:"action_id"`
	RequestID    *string `json:"request_id"`
	TraceID      *string `json:"trace_id"`
	AuditEventID *string `json:"audit_event_id"`

	// rank and seq are the stable tiebreak for events at the same instant.
	rank int
	seq  int64
}

// TimelineTotals are counted over every recorded row of the run, also beyond the event cap.
// ToolCalls is the number of tool calls the gateway decided (Allowed plus Denied), not the
// number of tool.invoke events: a flagged or failed row of a call is an event, not a call.
type TimelineTotals struct {
	ToolCalls  int   `json:"tool_calls"`
	Allowed    int   `json:"allowed"`
	Denied     int   `json:"denied"`
	Approvals  int   `json:"approvals"`
	ModelCalls int   `json:"model_calls"`
	CostMicros int64 `json:"cost_micros"`
}

// Timeline is the run and what happened in it, ordered by time.
type Timeline struct {
	Run       Run             `json:"run"`
	Events    []TimelineEvent `json:"events"`
	Totals    TimelineTotals  `json:"totals"`
	Truncated bool            `json:"truncated"`
}

func ptr[T any](v T) *T { return &v }

// optional maps an empty string to null.
func optional(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// payloadInt reads a decimal payload value (audit payload values are strings).
func payloadInt(payload map[string]string, key string) (int64, bool) {
	raw, ok := payload[key]
	if !ok || raw == "" || len(raw) > 18 {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// linkedRows is the join of a run's trail links and their audit rows. The agent predicate
// keeps a row out of a run of another agent: the run label of a gateway call is
// caller-asserted, the agent is authenticated.
const linkedRows = ` FROM agent_trail_events t JOIN audit_events e ON e.id = t.audit_event_id AND e.tenant_id = t.tenant_id
	WHERE t.agent_id = $1 AND t.agent_run_id = $2 AND e.action IN ('agp.tool.invoke', 'agp.tool.execute', 'agp.model.complete')`

// RunTimeline returns the run's timeline. An unknown, malformed or other-tenant run is
// ErrNotFound. The read appends an audit.read row in the same transaction.
func (s *Service) RunTimeline(ctx context.Context, id types.AgentRunID) (Timeline, error) {
	scope, actor, err := s.authorizeRunRead(ctx)
	if err != nil {
		return Timeline{}, err
	}
	if s.db == nil {
		return Timeline{}, ErrUnavailable
	}
	// Not read-only: the audit.read row is appended in this transaction.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Timeline{}, ErrUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return Timeline{}, ErrUnavailable
	}
	run, err := scanRunView(tx.QueryRowContext(ctx, runViewSelect+` WHERE r.id = $1`, string(id)))
	if err != nil {
		return Timeline{}, storeErr(err)
	}
	now := s.clock()
	until := now
	if run.EndedAt != nil {
		until = *run.EndedAt
	}
	events := []TimelineEvent{{ID: KindRunStarted + ":" + string(run.ID), At: run.StartedAt, Kind: KindRunStarted, rank: -1}}
	if run.EndedAt != nil {
		events = append(events, TimelineEvent{ID: KindRunEnded + ":" + string(run.ID), At: *run.EndedAt, Kind: KindRunEnded,
			Reason: ptr(run.State), rank: 1})
	}
	recorded, err := timelineAuditEvents(ctx, tx, run)
	if err != nil {
		return Timeline{}, err
	}
	approvals, requested, err := timelineApprovalEvents(ctx, tx, run)
	if err != nil {
		return Timeline{}, err
	}
	kills, err := timelineKillEvents(ctx, tx, run, until)
	if err != nil {
		return Timeline{}, err
	}
	runtimeEvents, err := timelineRuntimeEvents(ctx, tx, run)
	if err != nil {
		return Timeline{}, err
	}
	events = append(append(append(append(events, recorded...), approvals...), kills...), runtimeEvents...)
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		switch {
		case !a.At.Equal(b.At):
			return a.At.Before(b.At)
		case a.rank != b.rank:
			return a.rank < b.rank
		case a.seq != b.seq:
			return a.seq < b.seq
		default:
			return a.ID < b.ID
		}
	})
	timeline := Timeline{Run: run, Events: events}
	if len(events) > MaxTimelineEvents {
		timeline.Events, timeline.Truncated = events[:MaxTimelineEvents], true
	}
	if timeline.Totals, err = timelineTotals(ctx, tx, run); err != nil {
		return Timeline{}, err
	}
	timeline.Totals.Approvals = requested

	payload, err := json.Marshal(map[string]string{"events": strconv.Itoa(len(timeline.Events)), "truncated": strconv.FormatBool(timeline.Truncated),
		"state": run.State})
	if err != nil {
		return Timeline{}, ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionTimelineRead, Resource: resourceTimelineRead, Outcome: "allowed", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return Timeline{}, ErrUnavailable
	}
	return timeline, commit(tx)
}

// timelineAuditEvents reads the run's linked gateway and model-gateway rows in chain order,
// at most one more than the cap. The risk score of a gateway decision comes from its decision
// row (at most one per audit row: policy_decisions.audit_event_id is unique); only
// agp.tool.invoke rows have one.
func timelineAuditEvents(ctx context.Context, tx *sql.Tx, run Run) ([]TimelineEvent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT e.sequence, e.id::text, e.occurred_at, e.action, e.outcome, e.request_id, e.trace_id, e.policy_bundle,
		e.payload_redacted::text, coalesce(t.action_id::text, ''),
		(SELECT d.risk_score FROM policy_decisions d WHERE d.audit_event_id = e.id AND d.tenant_id = e.tenant_id)`+linkedRows+` ORDER BY e.sequence LIMIT $3`,
		string(run.AgentID), string(run.ID), MaxTimelineEvents+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var events []TimelineEvent
	for rows.Next() {
		var (
			e                                                    TimelineEvent
			action, outcome, requestID, traceID, bundle, raw, id string
			risk                                                 sql.NullInt64
		)
		if err = rows.Scan(&e.seq, &e.ID, &e.At, &action, &outcome, &requestID, &traceID, &bundle, &raw, &id, &risk); err != nil {
			return nil, ErrUnavailable
		}
		// Audit payload values are strings; anything else is ignored rather than failing the read.
		payload := map[string]string{}
		var decoded map[string]any
		if json.Unmarshal([]byte(raw), &decoded) == nil {
			for key, value := range decoded {
				if text, ok := value.(string); ok {
					payload[key] = text
				}
			}
		}
		e.At, e.Kind = e.At.UTC(), auditKinds[action]
		e.Outcome, e.Reason = optional(outcome), optional(payload["reason"])
		e.ActionID, e.RequestID, e.TraceID, e.AuditEventID = optional(id), optional(requestID), optional(traceID), ptr(e.ID)
		switch e.Kind {
		case KindModelComplete:
			e.Model = optional(payload["model"])
			if cost, ok := payloadInt(payload, "cost_micros"); ok {
				e.CostMicros = &cost
			}
		default:
			e.Capability, e.PolicyBundle = optional(payload["capability"]), optional(bundle)
			if version, ok := payloadInt(payload, "tool_version"); ok {
				e.ToolVersion = ptr(int(version))
			}
			if risk.Valid {
				e.RiskScore = ptr(int(risk.Int64))
			}
		}
		events = append(events, e)
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return events, nil
}

// timelineApprovalEvents returns the events of the run's approval requests and how many
// requests there are. A request is one to three events: requested, decided, resumed.
func timelineApprovalEvents(ctx context.Context, tx *sql.Tx, run Run) ([]TimelineEvent, int, error) {
	var requested int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM hitl_approval_requests WHERE agent_run_id = $1`, string(run.ID)).Scan(&requested); err != nil {
		return nil, 0, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, capability, tool_version, risk_score, state, created_at, decided_at, resume_state, resumed_at
		FROM hitl_approval_requests WHERE agent_run_id = $1 ORDER BY created_at, id LIMIT $2`, string(run.ID), MaxTimelineEvents+1)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	defer rows.Close()
	var events []TimelineEvent
	for rows.Next() {
		var (
			id, capability, state, resume string
			version, score                int
			created                       time.Time
			decided, resumed              sql.NullTime
		)
		if err = rows.Scan(&id, &capability, &version, &score, &state, &created, &decided, &resume, &resumed); err != nil {
			return nil, 0, ErrUnavailable
		}
		event := func(kind string, at time.Time, outcome string) TimelineEvent {
			return TimelineEvent{ID: kind + ":" + id, At: at.UTC(), Kind: kind, Outcome: ptr(outcome), Capability: ptr(capability),
				ToolVersion: ptr(version), RiskScore: ptr(score), ApprovalID: ptr(id)}
		}
		events = append(events, event(KindApprovalRequested, created, "pending"))
		if decided.Valid {
			events = append(events, event(KindApprovalDecided, decided.Time, state))
		}
		if resumed.Valid {
			events = append(events, event(KindApprovalResumed, resumed.Time, resume))
		}
	}
	if err = rows.Err(); err != nil {
		return nil, 0, ErrUnavailable
	}
	return events, requested, nil
}

// timelineKillEvents returns the kills whose scope covers the run's agent, agent version,
// purpose or tenant and that were engaged or re-enabled between the run's start and until
// (its end, or now while it runs). The kill's own reason text stays behind the kill routes.
func timelineKillEvents(ctx context.Context, tx *sql.Tx, run Run, until time.Time) ([]TimelineEvent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id::text, scope, created_at, reenabled_at FROM kill_records
		WHERE ((scope = 'agent' AND scope_id = $1) OR (scope = 'agent_version' AND scope_id = $2) OR (scope = 'purpose' AND scope_id = $3) OR scope = 'tenant')
		AND ((created_at >= $4 AND created_at <= $5) OR (reenabled_at >= $4 AND reenabled_at <= $5))
		ORDER BY created_at, id LIMIT $6`, string(run.AgentID), string(run.AgentVersionID), run.Purpose, run.StartedAt, until, MaxTimelineEvents+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	within := func(at time.Time) bool { return !at.Before(run.StartedAt) && !at.After(until) }
	var events []TimelineEvent
	for rows.Next() {
		var (
			id, scope string
			engaged   time.Time
			reenabled sql.NullTime
		)
		if err = rows.Scan(&id, &scope, &engaged, &reenabled); err != nil {
			return nil, ErrUnavailable
		}
		if within(engaged) {
			events = append(events, TimelineEvent{ID: KindKillEngaged + ":" + id, At: engaged.UTC(), Kind: KindKillEngaged,
				Outcome: ptr("engaged"), Reason: ptr(scope), KillID: ptr(id)})
		}
		if reenabled.Valid && within(reenabled.Time) {
			events = append(events, TimelineEvent{ID: KindKillReenabled + ":" + id, At: reenabled.Time.UTC(), Kind: KindKillReenabled,
				Outcome: ptr("reenabled"), Reason: ptr(scope), KillID: ptr(id)})
		}
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return events, nil
}

// runtimeRows are the run's recorded runtime events the timeline shows (agent_run_events, governance
// migration 0031). run.started and the terminal types are left out: the run row gives run.started and
// run.ended for every run, attached ones too.
const runtimeRows = `SELECT seq, event_type, occurred_at FROM agent_run_events
	WHERE agent_run_id = $1 AND event_type IN ('run.output', 'run.awaiting_input', 'run.resumed') ORDER BY seq LIMIT $2`

// timelineRuntimeEvents reads the events the runtime recorded for the run while it supervised it, in
// seq order, at most one more than the cap, under the tenant's RLS. They carry no data.
func timelineRuntimeEvents(ctx context.Context, tx *sql.Tx, run Run) ([]TimelineEvent, error) {
	rows, err := tx.QueryContext(ctx, runtimeRows, string(run.ID), MaxTimelineEvents+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var events []TimelineEvent
	for rows.Next() {
		var (
			seq  int64
			kind string
			at   time.Time
		)
		if err = rows.Scan(&seq, &kind, &at); err != nil {
			return nil, ErrUnavailable
		}
		events = append(events, TimelineEvent{ID: kind + ":" + string(run.ID) + ":" + strconv.FormatInt(seq, 10), At: at.UTC(), Kind: kind, seq: seq})
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return events, nil
}

// timelineTotals counts over every linked row of the run, so the totals are exact when the
// event list is truncated. A tool call is counted once, by its decision row: a call the
// gateway decided has exactly one agp.tool.invoke row with outcome allowed or denied, and may
// have more rows that are not calls (flagged before the decision, failed when the executor of
// an allowed call fails or its output is withheld, and the agp.tool.execute row of a completed
// one). Cost is the sum of the recorded per-call costs.
func timelineTotals(ctx context.Context, tx *sql.Tx, run Run) (TimelineTotals, error) {
	var totals TimelineTotals
	err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome IN ('allowed', 'denied')),
		count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome = 'allowed'),
		count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome = 'denied'),
		count(*) FILTER (WHERE e.action = 'agp.model.complete'),
		coalesce(sum(CASE WHEN e.payload_redacted->>'cost_micros' ~ '^[0-9]{1,18}$' THEN (e.payload_redacted->>'cost_micros')::bigint ELSE 0 END), 0)::bigint`+linkedRows,
		string(run.AgentID), string(run.ID)).Scan(&totals.ToolCalls, &totals.Allowed, &totals.Denied, &totals.ModelCalls, &totals.CostMicros)
	if err != nil {
		return TimelineTotals{}, ErrUnavailable
	}
	return totals, nil
}
