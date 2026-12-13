// Package deprovision is the SCIM deprovision cascade's activities, store and evidence (
//). WorkflowActivities implements internal/exec/temporal/deprovision Activities: it
// reads the cascade row (governance 0033) and the SCIM principal, runs the steps through the
// delegation, HITL and agent modules' public Go methods (never their tables), and completes the
// row once with a canonical evidence document signed by the dedicated evidence key.
//
// the agents step suspends the live agents sponsored by the SCIM principal or
// the recorded login principal (also when no login is recorded), and the sweep's sponsor kills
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

// cascadeRowIDs is a cascade row's state, SCIM principal and login principal (NULL when none was
// recorded).
type cascadeRowIDs struct {
	state, scim string
	login       sql.NullString
}

// cascadeIDs reads the row's state, SCIM principal and login principal (read-only).
func (a *WorkflowActivities) cascadeIDs(ctx context.Context, tenantID, cascadeID string) (cascadeRowIDs, error) {
	tctx, tx, err := bound(ctx, a.db, tenantID, false)
	if err != nil {
		return cascadeRowIDs{}, err
	}
	defer tx.Rollback()
	var ids cascadeRowIDs
	err = tx.QueryRowContext(tctx, `SELECT state, scim_principal_id::text, login_principal_id::text FROM principal_deprovision_cascades WHERE id = $1`,
		cascadeID).Scan(&ids.state, &ids.scim, &ids.login)
	if errors.Is(err, sql.ErrNoRows) {
		return cascadeRowIDs{state: deprovisionwf.StateMissing}, tx.Commit()
	}
	if err != nil {
		return cascadeRowIDs{}, err
	}
	return ids, tx.Commit()
}

// RunStepPage runs one page of step after the cursor (: dispatched by name; an unknown step is
// an error). A row no longer pending has nothing to do: a done, empty page. So has a row with no
// login principal, except for the agents step, which also suspends the agents the SCIM principal
// sponsors.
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
	if !ids.login.Valid && step != deprovisionwf.StepAgents {
		return deprovisionwf.Page{Done: true}, nil
	}
	login := ids.login
	switch step {
	case deprovisionwf.StepDelegations:
		if a.delegations == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		p, err := a.delegations.RevokeGrantsPage(ctx, tenantID, login.String, cascadeID, a.environment, after)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: delegations: %w", err)
		}
		return deprovisionwf.Page{Count: p.Revoked, Last: p.Last, Done: p.Done}, nil
	case deprovisionwf.StepApprovals:
		if a.approvals == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		p, err := a.approvals.SettleRequestsPage(ctx, tenantID, login.String, cascadeID, a.environment, after)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: approvals: %w", err)
		}
		return deprovisionwf.Page{Count: p.Settled, Last: p.Last, Done: p.Done}, nil
	case deprovisionwf.StepAgents:
		if a.agents == nil {
			return deprovisionwf.Page{}, errUnavailable
		}
		sponsors := []string{ids.scim}
		if ids.login.Valid {
			sponsors = append(sponsors, ids.login.String)
		}
		p, err := a.agents.SuspendSponsoredPage(ctx, tenantID, sponsors, cascadeID, a.environment, after)
		if err != nil {
			return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: agents: %w", err)
		}
		return deprovisionwf.Page{Count: p.Suspended, Last: p.Last, Done: p.Done}, nil
	default:
		return deprovisionwf.Page{}, fmt.Errorf("deprovision cascade: unknown step %q", step)
	}
}

// stepEvidence lists one step's items of this cascade, ordered by id.
func (a *WorkflowActivities) stepEvidence(ctx context.Context, tenantID, login, cascadeID, step string) ([]EvidenceItem, error) {
	items := []EvidenceItem{}
	switch step {
	case deprovisionwf.StepDelegations:
		if a.delegations == nil {
			return nil, errUnavailable
		}
		ids, err := a.delegations.CascadeRevocations(ctx, tenantID, login, cascadeID)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			items = append(items, EvidenceItem{ID: id, Result: delegationResult})
		}
	case deprovisionwf.StepApprovals:
		if a.approvals == nil {
			return nil, errUnavailable
		}
		settled, err := a.approvals.CascadeSettlements(ctx, tenantID, login, cascadeID)
		if err != nil {
			return nil, err
		}
		for _, s := range settled {
			items = append(items, EvidenceItem{ID: s.ApprovalID, Result: s.Result})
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
	return items, nil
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
// CHECK, fails and leaves the row pending.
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
	completedAt := a.clock()
	ev := Evidence{
		Version: evidenceVersion, CascadeID: cascadeID, TenantID: tenantID, SCIMPrincipalID: row.scimPrincipalID,
		DeactivatedAt: evidenceTime(row.deactivatedAt), CompletedAt: evidenceTime(completedAt), Outcome: outcome,
		SessionsRevoked: row.sessionsRevoked, Steps: map[string][]EvidenceItem{},
	}
	if row.login.Valid {
		login := row.login.String
		ev.LoginPrincipalID = &login
	}
	if outcome == deprovisionwf.StateCompleted {
		for _, step := range deprovisionwf.CascadeSteps {
			ev.Steps[step] = []EvidenceItem{}
			if !row.login.Valid && step != deprovisionwf.StepAgents {
				continue
			}
			if ev.Steps[step], err = a.stepEvidence(ctx, tenantID, row.login.String, cascadeID, step); err != nil {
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
