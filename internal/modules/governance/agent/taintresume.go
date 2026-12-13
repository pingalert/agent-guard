package agent

// The resume of a run whose run taint was lost (governance 0042). The runtime marks a run
// taint_lost when its taint key is gone (internal/exec/runtime/taintwatch.go); every gateway already denies
// its calls. POST /v1/agents/{id}/runs/{run}/taint-resume moves it back to running with the taint a person
// declares. The resumed taint never drops what the platform still knows: the declared levels and labels,
// every taint label the Tool Gateway recorded on this run's decisions (policy_decisions, bound to the run's
// agent) and the label "restored". The taint is staged in the run's key inside this transaction, unarmed, so
// no call is admitted before the resume commits; the run's supervisor arms it once it reads the run running
// again (runtime.TaintWatch.Revive). Who: a person holding rbac.matrix.v2's kill.engage (admin, operator),
// the action that lifts a containment; never an agent principal. The agent must be live and active, as for
// StartRun: a resume gives the run its capability back.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// eventRunTaintResumed is the CloudEvent of a resume (the runtime's mark is agp.agent.run.taint-lost).
	eventRunTaintResumed = "agp.agent.run.taint-resumed"
	// maxDeclaredLabels bounds the labels a person declares; maxRecordedLabels the recorded ones carried.
	maxDeclaredLabels = 16
	maxRecordedLabels = 96
)

var (
	// ErrRunTaintNotLost is FAILED_PRECONDITION: only a run in state taint_lost is resumed.
	ErrRunTaintNotLost = fmt.Errorf("run taint is not lost: %w", ErrPrecondition)
	// ErrTaintNotRestorable is FAILED_PRECONDITION: the run's taint key cannot take the restored taint, its
	// recorded labels cannot all be carried, or a label is one the audit trail refuses. Its message names no
	// cause.
	ErrTaintNotRestorable = fmt.Errorf("run taint cannot be restored: %w", ErrPrecondition)
)

// auditUnsafe matches a label audit_crypto.payload_safe (shared 0012) refuses as a secret shape: "sk-" at the
// label's start (0012 needs sk after a character outside [a-z0-9_-], which inside a label is only its start),
// or "akia" anywhere, followed by 12 or more label characters; or the PEM marker "-----begin" anywhere. Such a
// label would fail the resume's audit row (every resume of the run 503), so it is refused before the stage.
var auditUnsafe = regexp.MustCompile(`(?i)(^sk-|akia)[a-z0-9-]{12,}|-----begin`)

// TaintStager stages the restored taint of a run whose taint was lost (cmd/control-api passes
// invoke.RunTaint). Without one every resume is ErrUnavailable.
type TaintStager interface {
	Stage(ctx context.Context, tenantID types.TenantID, runID types.AgentRunID, restored taint.Taint) error
}

// WithTaintStager installs the stager of taint resumes.
func WithTaintStager(stager TaintStager) Option {
	return func(s *Service) { s.stager = stager }
}

// TaintResumeInput is the taint a person declares for the run: one to four classification levels and at
// most maxDeclaredLabels labels, in the run-taint grammar.
type TaintResumeInput struct {
	Classification []string `json:"classification"`
	Labels         []string `json:"labels"`
}

// declared parses the input into a canonical taint.
func (in TaintResumeInput) declared() (taint.Taint, error) {
	if len(in.Labels) > maxDeclaredLabels || len(in.Classification) > 4 {
		return taint.Taint{}, ErrInvalid
	}
	t, err := taint.NewTaint(in.Classification, in.Labels)
	if err != nil {
		return taint.Taint{}, ErrInvalid
	}
	for _, l := range t.Labels {
		if auditUnsafe.MatchString(string(l)) {
			return taint.Taint{}, ErrTaintNotRestorable // the audit trail would refuse it
		}
	}
	return t, nil
}

// mayResumeTaint reports whether role may resume a run whose taint was lost: kill.engage.
func mayResumeTaint(role string) bool {
	return rbac.Allowed(role, rbac.KillEngage)
}

// authorizeTaintResume denies before the database is reached: pack, identity, an agent principal, the RBAC
// action and the idempotency key.
func (s *Service) authorizeTaintResume(ctx context.Context) (tenancy.Scope, Actor, error) {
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
	if selfRun(actor) || !mayResumeTaint(actor.Role) {
		return tenancy.Scope{}, Actor{}, ErrForbidden // an agent never resumes a run, its own included
	}
	if !safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// recordedLabelsSelect reads the distinct taint labels the Tool Gateway recorded on the run's decisions,
// bound to the run's agent (the run label of a call is caller-asserted, as in the run tree).
const recordedLabelsSelect = `SELECT DISTINCT l.label FROM policy_decisions d CROSS JOIN LATERAL unnest(d.taint_labels) AS l(label)
	WHERE d.agent_run_id = $1 AND d.agent_id = $2 ORDER BY l.label LIMIT $3`

// recordedLabels returns the run's recorded labels as a taint without levels. More than maxRecordedLabels,
// one outside the label grammar, or one the audit trail refuses, is ErrTaintNotRestorable: the floor cannot
// be carried in full.
func recordedLabels(ctx context.Context, tx *sql.Tx, run Run) (taint.Taint, error) {
	rows, err := tx.QueryContext(ctx, recordedLabelsSelect, string(run.ID), string(run.AgentID), maxRecordedLabels+1)
	if err != nil {
		return taint.Taint{}, ErrUnavailable
	}
	defer rows.Close()
	var labels []taint.Label
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			return taint.Taint{}, ErrUnavailable
		}
		label, perr := taint.ParseLabel(raw)
		if perr != nil {
			return taint.Taint{}, ErrTaintNotRestorable // a label outside the grammar
		}
		if auditUnsafe.MatchString(string(label)) {
			return taint.Taint{}, ErrTaintNotRestorable // a label the audit trail refuses
		}
		labels = append(labels, label)
	}
	if err = rows.Err(); err != nil {
		return taint.Taint{}, ErrUnavailable
	}
	if len(labels) > maxRecordedLabels {
		return taint.Taint{}, ErrTaintNotRestorable
	}
	return taint.Taint{Labels: labels}, nil
}

// ResumeTaintLostRun moves a taint_lost run of this agent back to running with the restored taint, with its
// audit row and CloudEvent in the same transaction, after staging the taint in the run's key. Replaying the
// key of a committed resume returns the run while it is still running; once it was lost again or ended, the
// key is ErrConflict (a new resume needs a new key).
func (s *Service) ResumeTaintLostRun(ctx context.Context, agentID types.AgentID, id types.AgentRunID, in TaintResumeInput) (Run, error) {
	scope, actor, err := s.authorizeTaintResume(ctx)
	if err != nil {
		return Run{}, err
	}
	declared, err := in.declared()
	if err != nil {
		return Run{}, err
	}
	if s.stager == nil {
		return Run{}, ErrUnavailable // run taint is not composed: nothing can be restored
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return Run{}, err
	}
	defer tx.Rollback()
	// The run is tied to the agent and the tenant by the join (RLS); the row lock serializes it with the
	// runtime's mark and with an end.
	run, err := scanRunView(tx.QueryRowContext(ctx, runViewSelect+` WHERE a.id = $1 AND r.id = $2 FOR UPDATE OF r`, string(agentID), string(id)))
	if err != nil {
		return Run{}, storeErr(err)
	}
	done, err := replayed(ctx, tx, actor.IdempotencyKey, eventRunTaintResumed, string(id))
	if err != nil {
		return Run{}, err
	}
	if done {
		if run.State != RunRunning {
			return Run{}, ErrConflict // lost again or ended since this key's resume
		}
		return run, commit(tx)
	}
	if run.State != RunTaintLost {
		return Run{}, ErrRunTaintNotLost
	}
	// as StartRun: neither suspending nor deleting an agent ends its runs, so a resume must not
	// give a suspended or deleted agent's run its capability back. Deleted is ErrNotFound; ending stays allowed.
	live, err := liveAgent(ctx, tx, agentID)
	if err != nil {
		return Run{}, err
	}
	if live.State != StateActive {
		return Run{}, ErrAgentSuspended
	}
	recorded, err := recordedLabels(ctx, tx, run)
	if err != nil {
		return Run{}, err
	}
	restored := declared.Join(recorded).Join(taint.Taint{Labels: []taint.Label{taint.Restored}})
	if err = s.stager.Stage(ctx, types.TenantID(scope.TenantID), id, restored); err != nil {
		return Run{}, stageErr(err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE agent_runs SET state = 'running' WHERE id = $1 AND state = 'taint_lost'`, string(id))
	if err = exactlyOne(result, err); err != nil {
		return Run{}, storeErr(err)
	}
	run.State = RunRunning
	data := map[string]string{"state": RunRunning, "purpose": run.Purpose, "environment": run.Environment,
		"classification": joinLevels(restored), "labels": joinLabels(restored), "recorded_labels": strconv.Itoa(len(recorded.Labels))}
	if err = s.emit(ctx, tx, scope, actor, s.clock(), "agp.agent.run.taint_resume", "agent_run", string(id), eventRunTaintResumed, data); err != nil {
		return Run{}, err
	}
	return run, commit(tx)
}

// stageErr maps a stage failure: another tenant's key, or a union beyond the key's member bound
// (ErrInvalidTaint), is ErrTaintNotRestorable; anything else ErrUnavailable.
func stageErr(err error) error {
	if errors.Is(err, taint.ErrRunTenantMismatch) || errors.Is(err, taint.ErrInvalidTaint) {
		return ErrTaintNotRestorable // another tenant's key, or a union beyond the key's bound
	}
	return ErrUnavailable
}

func joinLevels(t taint.Taint) string {
	out := make([]string, len(t.Classes))
	for i, c := range t.Classes {
		out[i] = string(c)
	}
	return strings.Join(out, ",")
}

func joinLabels(t taint.Taint) string {
	out := make([]string, len(t.Labels))
	for i, l := range t.Labels {
		out[i] = string(l)
	}
	return strings.Join(out, ",")
}
