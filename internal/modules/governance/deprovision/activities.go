// Package deprovision is the SCIM deprovision cascade's activities, store and evidence (
//). WorkflowActivities implements internal/exec/temporal/deprovision Activities: it
// reads the cascade row (governance 0033) and the SCIM principal, runs the steps through the
// delegation, HITL and agent modules' public Go methods (never their tables), and completes the
// row once with a canonical evidence document signed by the dedicated evidence key.
//
// A row holds every login of the person that was proven when the principal was deactivated (governance 0056). Each step
// settles them one after the other under the row's one id, and the one evidence document names them, with the logins
// that were left to an operator.
//
// A cascade can run long after the deactivation. A login that belongs to an active user by then (returnedQuery) is left
// alone, at each page anew, and the evidence document names it. Once left it stays left: if that user is deactivated
// too, their own cascade covers it.
//
// the agents step suspends the live agents sponsored by the SCIM principal or
// a recorded login principal (also when no login is recorded), and the sweep's sponsor kills
// engage an agent-scope kill through the kill service for each suspended agent whose grace has
// ended, as the cascade's operator service actor.
package deprovision

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
)

// delegationResult is a delegation's result word in the evidence.
const delegationResult = "revoked"

// principalReader is the SCIM principal read BeginCascade needs (scim.PostgresStore.Get).
type principalReader interface {
	Get(ctx context.Context, tenantID, id string) (scim.Principal, error)
}

// Option configures WorkflowActivities.
type Option func(*WorkflowActivities)

// WithDelegations supplies the grant step (delegation.NewService(db), no pack:).
func WithDelegations(s *delegation.Service) Option {
	return func(a *WorkflowActivities) { a.delegations = s }
}

// WithApprovals supplies the approval step (hitl.NewService(db), no pack:).
func WithApprovals(s *hitl.Service) Option { return func(a *WorkflowActivities) { a.approvals = s } }

// WithSigner supplies the dedicated evidence key (nil: unsigned evidence, local only).
func WithSigner(s *decisionlog.VerdictSigner) Option {
	return func(a *WorkflowActivities) { a.signer = s }
}

// WithEnvironment sets the topology the step envelopes carry.
func WithEnvironment(environment string) Option {
	return func(a *WorkflowActivities) { a.environment = environment }
}

// WithClock sets the clock (tests).
func WithClock(now func() time.Time) Option { return func(a *WorkflowActivities) { a.now = now } }

// SponsorKillReason is the reason of every sponsor kill. The kill service's stored request digest
// includes the reason: a kill engaged under an earlier reason and replayed under this one conflicts (D-2).
const SponsorKillReason = "agent sponsor deprovisioned; grace period ended"

// sponsorKillPrincipal is the cascade's fixed service actor (…4174), acting at the kill service with role
// sponsorKillRole (the sodExecutorRole precedent: the kill service's own role check still applies).
const (
	sponsorKillPrincipal = "00000000-0000-7000-8000-000000004174"
	sponsorKillRole      = "operator"
)

// KillEngager is the kill service's engage (kill.Service).
type KillEngager interface {
	Engage(ctx context.Context, in kill.EngageInput) (kill.KillRecord, bool, error)
}

// WithAgents supplies the agents step and the sponsor kills (agent.NewService(db), no pack).
func WithAgents(s *agent.Service) Option { return func(a *WorkflowActivities) { a.agents = s } }

// WithKills supplies the kill service; without it no sponsor kill is claimed.
func WithKills(k KillEngager) Option { return func(a *WorkflowActivities) { a.kills = k } }

// WorkflowActivities is the cascade's canonical state for DeprovisionCascadeWorkflow and
// DeprovisionSweepWorkflow. Every method binds the tenant the workflow verified.
type WorkflowActivities struct {
	db          *sql.DB
	delegations *delegation.Service
	approvals   *hitl.Service
	agents      *agent.Service
	kills       KillEngager
	signer      *decisionlog.VerdictSigner
	environment string
	now         func() time.Time
	principals  principalReader
}

var _ deprovisionwf.Activities = (*WorkflowActivities)(nil)

// NewWorkflowActivities builds the activities over the worker's tenancy_app pool.
func NewWorkflowActivities(db *sql.DB, opts ...Option) *WorkflowActivities {
	a := &WorkflowActivities{db: db, now: time.Now, principals: scim.NewPostgresStore(db)}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *WorkflowActivities) clock() time.Time { return a.now().UTC().Truncate(time.Microsecond) }

func validIDs(tenantID, cascadeID string) bool {
	return types.Valid(types.TenantID(tenantID)) && types.Valid(types.PrincipalID(cascadeID))
}

// BeginCascade reads the row and its SCIM principal and records the attempt (last_attempt_at).
// A row out of pending reports its state; a missing row is StateMissing. While pending, the
// cascade is superseded when the principal is active again or not found; any other read
// error fails the activity and changes nothing.
func (a *WorkflowActivities) BeginCascade(ctx context.Context, tenantID, cascadeID string) (deprovisionwf.Begin, error) {
	if !validIDs(tenantID, cascadeID) {
		return deprovisionwf.Begin{}, ErrInvalidRequest
	}
	if a.db == nil || a.principals == nil {
		return deprovisionwf.Begin{}, errUnavailable
	}
	tctx, tx, err := bound(ctx, a.db, tenantID, true)
	if err != nil {
		return deprovisionwf.Begin{}, err
	}
	defer tx.Rollback()
	row, err := lockCascade(tctx, tx, cascadeID)
	if errors.Is(err, sql.ErrNoRows) {
		return deprovisionwf.Begin{State: deprovisionwf.StateMissing}, tx.Commit()
	}
	if err != nil {
		return deprovisionwf.Begin{}, err
	}
	if row.state != deprovisionwf.StatePending {
		return deprovisionwf.Begin{State: row.state}, tx.Commit()
	}
	scimPrincipalID := row.scimPrincipalID
	principal, err := a.principals.Get(ctx, tenantID, scimPrincipalID)
	if err != nil && !errors.Is(err, scim.ErrNotFound) {
		return deprovisionwf.Begin{}, err
	}
	superseded := errors.Is(err, scim.ErrNotFound) || principal.Active
	if _, err = tx.ExecContext(tctx, `UPDATE principal_deprovision_cascades SET last_attempt_at = $2 WHERE id = $1 AND state = 'pending'`,
		cascadeID, a.clock()); err != nil {
		return deprovisionwf.Begin{}, err
	}
	return deprovisionwf.Begin{State: deprovisionwf.StatePending, Superseded: superseded}, tx.Commit()
}

// cascadeRowIDs is a cascade row's state, SCIM principal and covered login principals. left are those of them that the
// cascade leaves alone.
type cascadeRowIDs struct {
	state, scim  string
	logins, left []string
}

// without returns those of ids that are not in others.
func without(ids, others []string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(others, id) })
}

// cascadeIDs reads the row's state, SCIM principal and covered login principals, and records those that have come to belong
// to an active user as left alone. Nothing may be settled when that cannot be read or recorded.
func (a *WorkflowActivities) cascadeIDs(ctx context.Context, tenantID, cascadeID string) (cascadeRowIDs, error) {
	tctx, tx, err := bound(ctx, a.db, tenantID, false)
	if err != nil {
		return cascadeRowIDs{}, err
	}
	defer tx.Rollback()
	var ids cascadeRowIDs
	var unclear, steps []string // unclear is not a step's business
	err = tx.QueryRowContext(tctx, `SELECT state, scim_principal_id::text, `+loginColumns+`, steps_done FROM principal_deprovision_cascades WHERE id = $1`,
		cascadeID).Scan(&ids.state, &ids.scim, pq.Array(&ids.logins), pq.Array(&unclear), pq.Array(&steps))
	if errors.Is(err, sql.ErrNoRows) {
		return cascadeRowIDs{state: deprovisionwf.StateMissing}, tx.Commit()
	}
	if err != nil || ids.state != deprovisionwf.StatePending {
		return ids, err
	}
	ids.left = leftLogins(steps)
	returned, err := returnedTx(tctx, tx, tenantID, without(ids.logins, ids.left))
	if err != nil {
		return cascadeRowIDs{}, err
	}
	if err = tx.Commit(); err != nil || len(returned) == 0 {
		return ids, err
	}
	ids.left, err = a.leave(ctx, tenantID, cascadeID, returned)
	return ids, err
}

// leave records, before a step passes over them, that the cascade leaves logins alone, and returns all it has left.
func (a *WorkflowActivities) leave(ctx context.Context, tenantID, cascadeID string, logins []string) ([]string, error) {
	tctx, tx, err := bound(ctx, a.db, tenantID, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	row, err := lockCascade(tctx, tx, cascadeID)
	if err != nil {
		return nil, err
	}
	left := append(leftLogins(row.stepsDone), without(logins, leftLogins(row.stepsDone))...)
	entries := append(slices.DeleteFunc(row.stepsDone, isLeft), leftPrefix+strings.Join(left, ","))
	if _, err = tx.ExecContext(tctx, `UPDATE principal_deprovision_cascades SET steps_done = $2 WHERE id = $1 AND state = 'pending'`,
		cascadeID, pq.Array(entries)); err != nil {
		return nil, err
	}
	return left, tx.Commit()
}

// stepLogin splits a step's cursor into the place of its login among logins and the cursor of that login's page. The
// first login's cursor is the page's own, as when a row had one login; a later login's is "<login>:<page cursor>".
func stepLogin(logins []string, cursor string) (int, string, error) {
	login, after, later := strings.Cut(cursor, ":")
	if !later {
		return 0, cursor, nil
	}
	i := slices.Index(logins, login)
	if i < 1 {
		return 0, "", ErrInvalidRequest
	}
	return i, after, nil
}

// nextPage is page, one of the i-th login's, as the workflow sees it: with a cursor that names the login, and done only
// after the last login.
func nextPage(logins []string, i int, page deprovisionwf.Page) deprovisionwf.Page {
	switch {
	case page.Done && i+1 < len(logins):
		page.Last, page.Done = logins[i+1]+":", false
	case !page.Done && i > 0:
		page.Last = logins[i] + ":" + page.Last
	}
	return page
}

// markStep records, for a row with several logins, that a step is done for all of them, or with restPrefix for all that
// were not left alone. CompleteCascade asks for it: an older worker, which stops after the first login, may have run the
// step before this one took the workflow over.
func (a *WorkflowActivities) markStep(ctx context.Context, tenantID, cascadeID, step string) error {
	tctx, tx, err := bound(ctx, a.db, tenantID, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(tctx, `UPDATE principal_deprovision_cascades SET steps_done = array_append(steps_done, $2)
		WHERE id = $1 AND state = 'pending' AND NOT $2 = ANY(steps_done)`, cascadeID, step); err != nil {
		return err
	}
	return tx.Commit()
}

// RunStepPage runs one page of step after the cursor (: dispatched by name; an unknown step is
// an error). A row no longer pending has nothing to do: a done, empty page. So has a row with no
// login principal, except for the agents step, which also suspends the agents the SCIM principal
// sponsors. The logins of a row are settled one after the other, the agents they
// sponsor together. A login that is left alone is passed over, from the page on that finds it.
func (a *WorkflowActivities) RunStepPage(ctx context.Context, tenantID, cascadeID, step, after string) (deprovisionwf.Page, error) {
	if !validIDs(tenantID, cascadeID) {
		return deprovisionwf.Page{}, ErrInvalidRequest
	}
	if a.db == nil {
		return deprovisionwf.Page{}, errUnavailable
	}
	ids, err := a.cascadeIDs(ctx, tenantID, cascadeID)
	if err != nil {
		return deprovisionwf.Page{}, err
	}
	if pending := ids.state == deprovisionwf.StatePending; !pending {
		return deprovisionwf.Page{Done: true}, nil
	}
	if len(ids.logins) == 0 && step != deprovisionwf.StepAgents {
		return deprovisionwf.Page{Done: true}, nil
	}
	page, err := a.stepPage(ctx, tenantID, cascadeID, ids, step, after)
	if err == nil && page.Done && len(ids.logins) > 1 {
		done := step
		if len(ids.left) > 0 {
			done = restPrefix + step
		}
		err = a.markStep(ctx, tenantID, cascadeID, done)
	}
	if err != nil {
		return deprovisionwf.Page{}, err
	}
	return page, nil
}

func (a *WorkflowActivities) stepPage(ctx context.Context, tenantID, cascadeID string, ids cascadeRowIDs, step, cursor string) (deprovisionwf.Page, error) {
	i, after, err := stepLogin(ids.logins, cursor)
	if err != nil {
		return deprovisionwf.Page{}, err
	}
	if (step == deprovisionwf.StepDelegations || step == deprovisionwf.StepApprovals) && slices.Contains(ids.left, ids.logins[i]) {
		return nextPage(ids.logins, i, deprovisionwf.Page{Done: true}), nil
	}
	switch step {
	case deprovisionwf.StepDelegations:
		if a.delegations == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		p, err := a.delegations.RevokeGrantsPage(ctx, tenantID, ids.logins[i], cascadeID, a.environment, after)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: delegations: %w", err)
		}
		return nextPage(ids.logins, i, deprovisionwf.Page{Count: p.Revoked, Last: p.Last, Done: p.Done}), nil
	case deprovisionwf.StepApprovals:
		if a.approvals == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		p, err := a.approvals.SettleRequestsPage(ctx, tenantID, ids.logins[i], cascadeID, a.environment, after)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: approvals: %w", err)
		}
		return nextPage(ids.logins, i, deprovisionwf.Page{Count: p.Settled, Last: p.Last, Done: p.Done}), nil
	case deprovisionwf.StepAgents:
		if a.agents == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		p, err := a.agents.SuspendSponsoredPage(ctx, tenantID, append([]string{ids.scim}, without(ids.logins, ids.left)...), cascadeID, a.environment, cursor)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: agents: %w", err)
		}
		return deprovisionwf.Page{Count: p.Suspended, Last: p.Last, Done: p.Done}, nil
	default:
		return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: unknown step %q", step)
	}
}

// stepEvidence lists one step's items of this cascade over every login, ordered by id, each once. What it ended of a login
// before it left that one alone is among them; a call of such a login that is under way is not.
func (a *WorkflowActivities) stepEvidence(ctx context.Context, tenantID string, logins, left []string, cascadeID, step string) ([]EvidenceItem, error) {
	items := []EvidenceItem{}
	switch step {
	case deprovisionwf.StepDelegations:
		if a.delegations == nil {
			return nil, errUnavailable
		}
		for _, login := range logins {
			ids, err := a.delegations.CascadeRevocations(ctx, tenantID, login, cascadeID)
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				items = append(items, EvidenceItem{ID: id, Result: delegationResult})
			}
		}
	case deprovisionwf.StepApprovals:
		if a.approvals == nil {
			return nil, errUnavailable
		}
		for _, login := range logins {
			settled, err := a.approvals.CascadeSettlements(ctx, tenantID, login, cascadeID)
			if err != nil {
				return nil, err
			}
			for _, s := range settled {
				if s.Result == hitl.SettleInFlight && slices.Contains(left, login) {
					continue
				}
				items = append(items, EvidenceItem{ID: s.ApprovalID, Result: s.Result})
			}
		}
	case deprovisionwf.StepAgents:
		if a.agents == nil {
			return nil, errUnavailable
		}
		suspended, err := a.agents.CascadeSuspensions(ctx, tenantID, cascadeID)
		if err != nil {
			return nil, err
		}
		for _, id := range suspended {
			items = append(items, EvidenceItem{ID: id, Result: agent.StateSuspendedPendingSponsor})
		}
	default:
		return nil, fmt.Errorf("deprovision cascade: unknown step %q", step)
	}
	slices.SortFunc(items, func(x, y EvidenceItem) int { return strings.Compare(x.ID, y.ID) })
	return slices.Compact(items), nil // one grant can hang below two logins' grants
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	buf[0] |= 1
	return hex.EncodeToString(buf), nil
}

// CompleteCascade moves the row out of pending once, in one transaction with the evidence and
// its audit row: completed with every step's items (built from the database, not workflow
// history), or superseded with no step. A row already out of pending returns its stored state and
// writes nothing (a later or concurrent completion). A signer error, or a document over the 8 MiB
// CHECK, fails and leaves the row pending. So does a row with several logins while a step is not done
// for all of them (markStep): the sweep runs it again.
func (a *WorkflowActivities) CompleteCascade(ctx context.Context, tenantID, cascadeID, outcome string) (string, error) {
	if !validIDs(tenantID, cascadeID) || (outcome != deprovisionwf.StateCompleted && outcome != deprovisionwf.StateSuperseded) {
		return "", ErrInvalidRequest
	}
	if a.db == nil {
		return "", errUnavailable
	}
	tctx, tx, err := bound(ctx, a.db, tenantID, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	row, err := lockCascade(tctx, tx, cascadeID)
	if errors.Is(err, sql.ErrNoRows) {
		return deprovisionwf.StateMissing, tx.Commit()
	}
	if err != nil {
		return "", err
	}
	state := row.state
	if state != deprovisionwf.StatePending {
		return state, tx.Commit()
	}
	if outcome == deprovisionwf.StateCompleted && len(row.logins) > 1 {
		for _, step := range deprovisionwf.CascadeSteps {
			if !slices.Contains(row.stepsDone, step) && !slices.Contains(row.stepsDone, restPrefix+step) {
				return "", fmt.Errorf("deprovision cascade: %s is not done for every login", step)
			}
		}
	}
	completedAt := a.clock()
	ev := Evidence{
		Version: evidenceVersion, CascadeID: cascadeID, TenantID: tenantID, SCIMPrincipalID: row.scimPrincipalID,
		DeactivatedAt: evidenceTime(row.deactivatedAt), CompletedAt: evidenceTime(completedAt), Outcome: outcome,
		SessionsRevoked: row.sessionsRevoked, Steps: map[string][]EvidenceItem{},
	}
	left := leftLogins(row.stepsDone)
	ev.setLogins(row.logins, row.unclear, left)
	if outcome == deprovisionwf.StateCompleted {
		for _, step := range deprovisionwf.CascadeSteps {
			ev.Steps[step] = []EvidenceItem{}
			if len(row.logins) == 0 && step != deprovisionwf.StepAgents {
				continue
			}
			if ev.Steps[step], err = a.stepEvidence(ctx, tenantID, row.logins, left, cascadeID, step); err != nil {
				return "", err
			}
		}
	}
	canonical, err := canonicalEvidence(ev)
	if err != nil {
		return "", fmt.Errorf("deprovision evidence: %w", err)
	}
	s, err := seal(a.signer, canonical)
	if err != nil {
		return "", err
	}
	var signature, keyID any
	if s.signature != "" {
		signature, keyID = s.signature, s.keyID
	}
	if _, err = tx.ExecContext(tctx, `UPDATE principal_deprovision_cascades SET state = $2, completed_at = $3, evidence = $4::jsonb,
		evidence_sha256 = $5, signature = $6, key_id = $7 WHERE id = $1 AND state = 'pending'`,
		cascadeID, outcome, completedAt, string(s.canonical), s.digest, signature, keyID); err != nil {
		return "", err
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return "", err
	}
	trace, err := randomHex(16)
	if err != nil {
		return "", err
	}
	if err = appendCascadeAudit(tctx, tx, ev, s, requestID, trace, completedAt); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return outcome, nil
}

// PendingCascades is the sweep's list (pendingCascades): pending rows at least sweepMinAge old.
func (a *WorkflowActivities) PendingCascades(ctx context.Context, tenantID string) ([]string, error) {
	if !types.Valid(types.TenantID(tenantID)) {
		return nil, ErrInvalidRequest
	}
	return pendingCascades(ctx, a.db, tenantID, a.clock().Add(-sweepMinAge))
}

// ClaimSponsorKills claims the tenant's suspended agents whose grace has ended and lists every claimed kill not yet
// engaged. Without the kill service nothing is claimed: the agents stay suspended.
func (a *WorkflowActivities) ClaimSponsorKills(ctx context.Context, tenantID string) ([]deprovisionwf.SponsorKill, error) {
	if !types.Valid(types.TenantID(tenantID)) {
		return nil, ErrInvalidRequest
	}
	if a.kills == nil {
		return nil, nil
	}
	if a.agents == nil {
		return nil, errUnavailable
	}
	claimed, err := a.agents.ClaimSponsorKills(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("deprovision: sponsor kill claim: %w", err)
	}
	kills := make([]deprovisionwf.SponsorKill, 0, len(claimed))
	for _, k := range claimed {
		kills = append(kills, deprovisionwf.SponsorKill{AgentID: k.AgentID, CascadeID: k.CascadeID})
	}
	return kills, nil
}

// EngageSponsorKill engages one claimed kill at agent scope through the kill service, as the cascade's operator
// service actor with key agent.SponsorKillKey, then records it on the agent. It first stamps the attempt, and
// engages nothing for a pair that is not a pending claim. A retry replays the same kill.
func (a *WorkflowActivities) EngageSponsorKill(ctx context.Context, tenantID, agentID, cascadeID string) error {
	if !validIDs(tenantID, cascadeID) || !types.Valid(types.AgentID(agentID)) {
		return ErrInvalidRequest
	}
	if a.agents == nil || a.kills == nil {
		return errUnavailable
	}
	pending, err := a.agents.NoteSponsorKillAttempt(ctx, tenantID, agentID, cascadeID)
	switch {
	case errors.Is(err, agent.ErrPrecondition):
		return ErrInvalidRequest // not a claimed kill of this cascade: never engaged
	case err != nil:
		return fmt.Errorf("deprovision: sponsor kill attempt: %w", err)
	case !pending:
		return nil // already engaged and recorded for this cascade (a retry after the mark)
	}
	kctx, err := killContext(ctx, tenantID, agent.SponsorKillKey(cascadeID, agentID))
	if err != nil {
		return err
	}
	scope, scopeID, reason := string(kill.ScopeAgent), agentID, SponsorKillReason
	record, _, err := a.kills.Engage(kctx, kill.EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
	if err != nil {
		return fmt.Errorf("deprovision: sponsor kill: %w", err)
	}
	if record.Scope != kill.ScopeAgent || record.ScopeID != agentID {
		return errors.New("deprovision: sponsor kill: the kill service engaged another scope")
	}
	return a.agents.MarkSponsorKilled(ctx, tenantID, agentID, cascadeID)
}

// killContext binds the tenant and the kill service actor of one sponsor kill: the cascade's service principal
// with role operator, a fresh request id, trace and span, and the kill's idempotency key.
func killContext(ctx context.Context, tenantID, key string) (context.Context, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return nil, err
	}
	trace, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	span, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	return kill.WithActor(ctx, kill.Actor{PrincipalID: sponsorKillPrincipal, Role: sponsorKillRole, RequestID: requestID,
		TraceID: trace, SpanID: span, IdempotencyKey: key}), nil
}
