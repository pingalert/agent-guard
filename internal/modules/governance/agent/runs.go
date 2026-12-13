package agent

// Agent runs across agents: the newest-first run list, the end of an attached run
// and the Run wire shape shared with the run timeline (timeline.go).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// auditCapability is the second capability that may read runs and their timeline.
	auditCapability = "audit.read"

	// DefaultRunPage and MaxRunPage bound GET /v1/agent-runs.
	DefaultRunPage = 50
	MaxRunPage     = 100
)

// ErrRunNotAttached is FAILED_PRECONDITION: only an attached run is ended through the API. A
// run a runtime adapter drives ends when its adapter does.
var ErrRunNotAttached = fmt.Errorf("run is not attached: %w", ErrPrecondition)

// runEndEvents are the terminal states a run can be ended in and their CloudEvent types (the
// types the runtime's own run store emits, so one state change has one event type).
var runEndEvents = map[string]string{
	RunSucceeded: "agp.agent.run.succeeded",
	RunFailed:    "agp.agent.run.failed",
	RunCancelled: "agp.agent.run.cancelled",
}

var runStates = []string{RunRunning, RunSucceeded, RunFailed, RunCancelled, RunTaintLost}

// Run is a run with its agent and version resolved: the shape of the run list, of the end
// response and of the timeline's "run". Absent values are null; times are RFC 3339 UTC.
type Run struct {
	ID                  types.AgentRunID     `json:"id"`
	AgentID             types.AgentID        `json:"agent_id"`
	AgentName           string               `json:"agent_name"`
	AgentVersionID      types.AgentVersionID `json:"agent_version_id"`
	AgentVersionOrdinal int                  `json:"agent_version_ordinal"`
	Purpose             string               `json:"purpose"`
	Environment         string               `json:"environment"`
	State               string               `json:"state"`
	StartedAt           time.Time            `json:"started_at"`
	EndedAt             *time.Time           `json:"ended_at"`
	Attached            bool                 `json:"attached"`
}

// RunPage is one page of the run list, newest first. NextCursor is null on the last page.
type RunPage struct {
	Items      []Run   `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// RunListFilter narrows ListRuns. Zero values mean no filter; Limit 0 means DefaultRunPage.
// Cursor is the id of the last run of the previous page.
type RunListFilter struct {
	AgentID types.AgentID
	State   string
	Limit   int
	Cursor  types.AgentRunID
}

// RunEndInput ends a run in one of the terminal states.
type RunEndInput struct {
	State string `json:"state"`
}

// runViewSelect resolves a run's agent and version. Runs of a soft-deleted agent stay
// readable here: the run history and its audit trail are retained with the agent's versions.
const runViewSelect = `SELECT r.id, a.id, a.name, v.id, v.ordinal, r.purpose, r.environment::text, r.state::text, r.started_at, r.ended_at, r.attached
	FROM agent_runs r JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
	JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id`

func scanRunView(row scanner) (Run, error) {
	var run Run
	var ended sql.NullTime
	err := row.Scan(&run.ID, &run.AgentID, &run.AgentName, &run.AgentVersionID, &run.AgentVersionOrdinal, &run.Purpose, &run.Environment,
		&run.State, &run.StartedAt, &ended, &run.Attached)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	if err != nil {
		return Run{}, err
	}
	run.StartedAt = run.StartedAt.UTC()
	if ended.Valid {
		at := ended.Time.UTC()
		run.EndedAt = &at
	}
	return run, nil
}

// authorizeRunRead admits a caller who may manage agents or read audit records.
func (s *Service) authorizeRunRead(ctx context.Context) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, capability) && !rbac.Allowed(actor.Role, auditCapability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

// ListRuns returns the tenant's runs, newest first (started_at, then id, descending).
func (s *Service) ListRuns(ctx context.Context, filter RunListFilter) (RunPage, error) {
	scope, actor, err := s.authorizeRunRead(ctx)
	if err != nil {
		return RunPage{}, err
	}
	if (filter.AgentID != "" && !types.Valid(filter.AgentID)) || (filter.State != "" && !oneOf(filter.State, runStates)) ||
		(filter.Cursor != "" && !types.Valid(filter.Cursor)) || filter.Limit < 0 || filter.Limit > MaxRunPage {
		return RunPage{}, ErrInvalid
	}
	limit := filter.Limit
	if limit == 0 {
		limit = DefaultRunPage
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return RunPage{}, err
	}
	defer tx.Rollback()
	query, args := runViewSelect+` WHERE true`, []any{}
	arg := func(value any) string {
		args = append(args, value)
		return "$" + strconv.Itoa(len(args))
	}
	if filter.AgentID != "" {
		query += ` AND a.id = ` + arg(string(filter.AgentID))
	}
	if filter.State != "" {
		query += ` AND r.state = ` + arg(filter.State) + `::agp_run_state`
	}
	if filter.Cursor != "" {
		// The cursor is a run of this tenant (RLS); anything else is an invalid request.
		var after time.Time
		err = tx.QueryRowContext(ctx, `SELECT started_at FROM agent_runs WHERE id = $1`, string(filter.Cursor)).Scan(&after)
		if errors.Is(err, sql.ErrNoRows) {
			return RunPage{}, ErrInvalid
		}
		if err != nil {
			return RunPage{}, ErrUnavailable
		}
		query += ` AND (r.started_at, r.id) < (` + arg(after) + `, ` + arg(string(filter.Cursor)) + `::uuid)`
	}
	query += ` ORDER BY r.started_at DESC, r.id DESC LIMIT ` + arg(limit+1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return RunPage{}, ErrUnavailable
	}
	defer rows.Close()
	page := RunPage{Items: []Run{}}
	for rows.Next() {
		run, err := scanRunView(rows)
		if err != nil {
			return RunPage{}, ErrUnavailable
		}
		page.Items = append(page.Items, run)
	}
	if err = rows.Err(); err != nil {
		return RunPage{}, ErrUnavailable
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		next := string(page.Items[limit-1].ID)
		page.NextCursor = &next
	}
	return page, commit(tx)
}

// EndRun moves an attached run of this agent from live (running or taint_lost) to succeeded, failed
// or cancelled, with its audit row and CloudEvent in the same transaction. Ending a run that already
// ended in the same state returns it unchanged (whatever the idempotency key); another state, or a
// key already used for another mutation, is ErrConflict. A run that is not attached is
// ErrRunNotAttached (its runtime adapter owns its terminal state) unless it is taint_lost:
// a person then ends it cancelled or failed, never succeeded. The agent need not be live:
// no adapter ends an attached run, so the run of a soft-deleted agent is ended here or never. An
// agent principal ends only an attached run of its own agent (selfrun.go).
func (s *Service) EndRun(ctx context.Context, agentID types.AgentID, id types.AgentRunID, in RunEndInput) (Run, error) {
	scope, actor, err := s.authorizeRun(ctx, agentID)
	if err != nil {
		return Run{}, err
	}
	eventType, ok := runEndEvents[in.State]
	if !ok {
		return Run{}, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Run{}, err
	}
	defer tx.Rollback()
	// The run is tied to the agent and the tenant by the join (RLS), deleted agent or not; an
	// unknown agent or run is ErrNotFound. The row lock serializes concurrent ends of one run.
	run, err := scanRunView(tx.QueryRowContext(ctx, runViewSelect+` WHERE a.id = $1 AND r.id = $2 FOR UPDATE OF r`, string(agentID), string(id)))
	if err != nil {
		return Run{}, storeErr(err)
	}
	// The agent need not be live, for an agent principal too: a suspended or
	// soft-deleted agent still ends its own attached runs, a person-started one included; ending only
	// takes capability away.
	// A run that is not attached is ended here only while its taint is lost: its adapter waits for a
	// resume, so a person may end it cancelled or failed instead. Replaying that end's key returns the ended run.
	if !run.Attached {
		switch {
		case selfRun(actor):
			return Run{}, ErrRunNotAttached // an agent ends only its own attached runs
		case run.State == RunTaintLost:
			if in.State == RunSucceeded {
				return Run{}, ErrInvalid // a run whose taint was lost did not succeed
			}
		case run.State == RunRunning:
			return Run{}, ErrRunNotAttached
		default:
			done, rerr := replayed(ctx, tx, actor.IdempotencyKey, eventType, string(id))
			if rerr != nil {
				return Run{}, rerr
			}
			if !done {
				return Run{}, ErrRunNotAttached
			}
			return run, commit(tx)
		}
	}
	if run.State != RunRunning && run.State != RunTaintLost {
		if run.State != in.State {
			return Run{}, ErrConflict
		}
		return run, commit(tx)
	}
	// The run is live, so no end of it was committed: a key that already has an event
	// belongs to another mutation.
	var used bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM outbox_events WHERE idempotency_key = $1)`, actor.IdempotencyKey).Scan(&used); err != nil {
		return Run{}, ErrUnavailable
	}
	if used {
		return Run{}, ErrConflict
	}
	now := s.clock()
	if now.Before(run.StartedAt) {
		now = run.StartedAt
	}
	result, err := tx.ExecContext(ctx, `UPDATE agent_runs SET state = $1::agp_run_state, ended_at = $2 WHERE id = $3 AND ended_at IS NULL`, in.State, now, string(id))
	if err = exactlyOne(result, err); err != nil {
		return Run{}, storeErr(err)
	}
	run.State, run.EndedAt = in.State, &now
	data := map[string]string{"state": in.State, "purpose": run.Purpose, "environment": run.Environment, "attached": strconv.FormatBool(run.Attached)}
	if selfRun(actor) {
		data["ended_by"] = "agent" // the agent ended its own run
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.run.end", "agent_run", string(id), eventType, data); err != nil {
		return Run{}, err
	}
	return run, commit(tx)
}

// runListFilter accepts only the known query parameters, each at most once.
func runListFilter(r *http.Request) (RunListFilter, error) {
	var filter RunListFilter
	for key, values := range r.URL.Query() {
		if len(values) != 1 || values[0] == "" {
			return RunListFilter{}, ErrInvalid
		}
		value := values[0]
		switch key {
		case "agent_id":
			id, err := types.Parse[types.AgentID](value)
			if err != nil {
				return RunListFilter{}, ErrInvalid
			}
			filter.AgentID = id
		case "state":
			if !oneOf(value, runStates) {
				return RunListFilter{}, ErrInvalid
			}
			filter.State = value
		case "limit":
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 || limit > MaxRunPage {
				return RunListFilter{}, ErrInvalid
			}
			filter.Limit = limit
		case "cursor":
			id, err := types.Parse[types.AgentRunID](value)
			if err != nil {
				return RunListFilter{}, ErrInvalid
			}
			filter.Cursor = id
		default:
			return RunListFilter{}, ErrInvalid
		}
	}
	return filter, nil
}
