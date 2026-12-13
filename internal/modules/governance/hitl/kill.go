package hitl

import (
	"context"
	"errors"
	"fmt"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the kill switch at HITL. Create refuses a killed requester's approval request before
// anything is stored, and ResumeApproval refuses to mint the token of a killed call. Both judge the
// envelope as the Tool Gateway judges the held call (toolgw killSubjectFields and delegationChainIDs),
// through the shared kill guard the composer supplies (WithKillGuard: kill.PostgresChecker in
// control-api and in the worker). SettleKilledPage is the approval step of control-api's containment
// pass (cmd/control-api kill_contain.go): it expires the pending requests, and fails the waiting
// resumes, that a live kill covers.

const (
	// agentVersionLabel is the envelope label that carries the agent version id (the Tool
	// Gateway's AgentVersionLabel).
	agentVersionLabel = "agent_version_id"
	// ReasonKillUnavailable is the event reason of a resume failed because its kill check could not
	// decide (no guard, or kill_records unreadable): the resume runs once, so it fails rather than
	// leave the request approved and waiting with nothing to resume it.
	ReasonKillUnavailable = "kill_unavailable"
	// SettleKillFailed: the containment could not settle a request a live kill covers (nothing of it
	// was written: its own transaction rolled back); a later pass tries it again.
	SettleKillFailed = "kill_failed"
)

var (
	// ErrKilled is PERMISSION_DENIED: a live kill applies to the held call (the tenant, the
	// requesting agent or its version, the capability, the purpose or a link of the delegation chain).
	// It wraps the guard's *kill.DeniedError, so the reason and the kill id stay inspectable.
	ErrKilled = fmt.Errorf("hitl killed: %w", ErrForbidden)
	// errNoKillGuard: the service was composed without a kill guard; nothing is filed or minted (503).
	errNoKillGuard = fmt.Errorf("hitl: kill switch not configured: %w", ErrUnavailable)
	// errKillUnavailable: the guard could not decide; nothing is filed or minted (503).
	errKillUnavailable = fmt.Errorf("hitl: kill switch unavailable: %w", ErrUnavailable)
)

// WithKillGuard supplies the shared kill guard that Create and ResumeApproval check.
// Without it both answer unavailable, as an agent's create does without a risk scorer.
func WithKillGuard(guard *kill.Guard) Option { return func(s *Service) { s.kill = guard } }

// killSubject is the kill subject of the held call in envelope: the agent when the principal is an
// agent, the version label when it is a UUIDv7, the capability, the purpose and the id of every
// delegation link. Nothing is marked not applicable: an envelope carries every field, so
// holds as at the gateway.
func killSubject(tenant string, envelope *platformv1.ActionEnvelopeV1) kill.Subject {
	s := kill.Subject{TenantID: tenant, Tool: envelope.GetCapability(), Purpose: envelope.GetPurpose()}
	if p := envelope.GetPrincipal(); p.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		s.AgentID = p.GetId()
	}
	if v := envelope.GetLabels()[agentVersionLabel]; types.Valid(types.AgentVersionID(v)) {
		s.AgentVersionID = v
	}
	for _, link := range envelope.GetDelegationChain() {
		s.Chain = append(s.Chain, link.GetId())
	}
	return s
}

// killCheck decides subject through the guard: nil when no live kill applies, ErrKilled wrapping the
// guard's *kill.DeniedError when one does, and unavailable without a guard or when the guard cannot
// decide.
func (s *Service) killCheck(ctx context.Context, subject kill.Subject) error {
	if s.kill == nil {
		return errNoKillGuard
	}
	err := s.kill.Check(ctx, subject)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, kill.ErrKilled):
		return fmt.Errorf("%w: %w", ErrKilled, err)
	default:
		return errKillUnavailable
	}
}

// KillSettlement is one request a live kill covers that SettleKilledPage handled: Result is
// SettleCancelled (a pending request expired), SettleResumeCancelled (an approved request's waiting
// resume failed) or SettleKillFailed (nothing of the request was written), KillID the kill that
// covered it.
type KillSettlement struct {
	ApprovalID string
	KillID     string
	Result     string
}

// KillPage is one page of SettleKilledPage: what it settled, the last id it read (the next page's
// cursor) and whether the page was short (the last page).
type KillPage struct {
	Settled []KillSettlement
	Last    string
	Done    bool
}

// killedRequestsQuery reads, without locking, one keyset page of the tenant $1's open requests (pending,
// or approved with a waiting resume and no token) after the cursor $2, at most $3, with the agent, the
// version and the purpose of the run each names (empty when the run has no row). RLS confines the read
// to the bound tenant, and the query names the tenant too.
const killedRequestsQuery = `SELECT h.id::text, h.capability, coalesce(v.agent_id::text, ''), coalesce(r.agent_version_id::text, ''),
		coalesce(r.purpose, '')
	FROM hitl_approval_requests h
	LEFT JOIN agent_runs r ON r.id = h.agent_run_id AND r.tenant_id = h.tenant_id
	LEFT JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
	WHERE h.tenant_id = $1::uuid AND h.id > $2::uuid
		AND (h.state = 'pending' OR (h.state = 'approved' AND h.resume_state = 'waiting' AND h.token_state = 'none'))
	ORDER BY h.id LIMIT $3`

// killedRowQuery locks one request the page read, unless another transaction holds it: a request being
// decided, resumed or settled elsewhere is skipped, never waited on, and a later pass reads it again.
const killedRowQuery = selectColumns + ` WHERE id = $1::uuid FOR UPDATE SKIP LOCKED`

// killCandidate is one row of killedRequestsQuery.
type killCandidate struct {
	id, capability, agent, version, purpose string
}

// subject is the kill subject of an open request as the containment pass judges it: the agent and the
// version of its run, its capability and its run's purpose. A request whose run has no row has no
// agent, so no agent or version kill applies to it, and no purpose, so any live purpose kill covers it
//. The envelope's delegation chain is not judged here: a request whose chain names a
// killed agent stays pending and is refused at its resume.
func (c killCandidate) subject(tenant string) kill.Subject {
	return kill.Subject{TenantID: tenant, AgentID: c.agent, AgentVersionID: c.version, Tool: c.capability, Purpose: c.purpose}
}

// killedRequests reads one page of killedRequestsQuery in a read-only, tenant-bound transaction of its
// own, closed before any request is settled.
func (s *Service) killedRequests(ctx context.Context, tenantID, cursor string, limit int) ([]killCandidate, error) {
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, killedRequestsQuery, tenantID, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []killCandidate
	for rows.Next() {
		var c killCandidate
		if err := rows.Scan(&c.id, &c.capability, &c.agent, &c.version, &c.purpose); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// killActor is the containment's service actor of one settlement, with the settlement's key.
func killActor(environment, key string) (Actor, error) {
	actor, err := cascadeActor(environment, key)
	if err != nil {
		return Actor{}, err
	}
	actor.PrincipalID = kill.ContainmentPrincipal
	return actor, nil
}

// SettleKilledPage settles one keyset page of the tenant's open requests for control-api's containment
// pass, as the fixed containment principal (kill.ContainmentPrincipal). Like the deprovision
// cascade it skips authorize: cancelling is fail-safe. kills are the tenant's live kills, judged at at;
// a ctx bound to another tenant, or a kill of another tenant, is ErrInvalid before the database. The
// page is read first (killedRequests); each request a kill covers (kill.Evaluate over
// killCandidate.subject) is then settled in a transaction of its own (settleKilled), so a request that
// cannot be settled is reported SettleKillFailed and the page goes on: one bad row never blocks the rows
// after it. A request another transaction holds is skipped. Only the page read fails the page. A request
// whose resume holds an issued token is not read: the Tool Gateway's kill re-check refuses its call, and
// the resume then revokes the token.
func (s *Service) SettleKilledPage(ctx context.Context, tenantID string, kills []kill.KillRecord, at time.Time, after string) (KillPage, error) {
	if !types.Valid(types.TenantID(tenantID)) || !validCursor(after) {
		return KillPage{}, ErrInvalid
	}
	if bound, ok := tenancy.FromContext(ctx); ok && bound.TenantID != tenantID {
		return KillPage{}, ErrInvalid
	}
	for _, k := range kills {
		if k.TenantID != tenantID {
			return KillPage{}, ErrInvalid
		}
	}
	cursor := after
	if cursor == "" {
		cursor = nilCursor
	}
	candidates, err := s.killedRequests(ctx, tenantID, cursor, s.pageSize())
	if err != nil {
		return KillPage{}, ErrUnavailable
	}
	snapshot := kill.KillSnapshotV1{TenantID: tenantID, Entries: kills}
	page := KillPage{Settled: []KillSettlement{}, Done: len(candidates) < s.pageSize()}
	for _, c := range candidates {
		page.Last = c.id
		decision := kill.Evaluate(snapshot, c.subject(tenantID), at)
		if !decision.Denied {
			continue
		}
		result, err := s.settleKilled(ctx, tenantID, c.id, decision)
		switch {
		case err != nil:
			result = SettleKillFailed
		case result == "":
			continue // another transaction holds the request: a later pass reads it
		}
		page.Settled = append(page.Settled, KillSettlement{ApprovalID: c.id, KillID: decision.KillID, Result: result})
	}
	return page, nil
}

// settleKilled settles one request the kill of decision covers, in a tenant-bound transaction of its
// own, with its audit row and event under a fresh kill.ContainmentKey carrying the kill's reason and
// kill_id_sha256: a pending request expires (SettleCancelled), and an approved request whose resume
// waits with no token has its resume failed (SettleResumeCancelled). "" and nil: another transaction
// holds the request. A request in any other state (it changed since the page read it) is
// ErrPrecondition, and nothing of it is written.
func (s *Service) settleKilled(ctx context.Context, tenantID, id string, decision kill.Decision) (string, error) {
	ctx, scope, tx, err := s.cascadeTx(ctx, tenantID, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := scanRow(tx.QueryRowContext(ctx, killedRowQuery, id))
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", storeErr(err)
	}
	key, err := kill.ContainmentKey(decision.KillID, r.ID)
	if err != nil {
		return "", ErrUnavailable
	}
	actor, err := killActor(r.Environment, key)
	if err != nil {
		return "", err
	}
	reason, digest, now := kill.ReasonOf(decision), kill.IDDigest(decision.KillID), s.clock()
	switch {
	case r.State == StatePending:
		if err = decide(ctx, tx, r.ID, StateExpired, "", now); err != nil {
			return "", storeErr(err)
		}
		r.State = StateExpired
		data := requestData(r.ApprovalRequest)
		data["reason"], data["kill_id_sha256"] = reason, digest
		if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.expire", r.ID, r.ID, EventExpired, data); err != nil {
			return "", err
		}
		return SettleCancelled, commit(tx)
	case r.State == StateApproved && r.ResumeState == ResumeWaiting && r.TokenState == TokenNone:
		if err = failResume(ctx, tx, r.ID, now); err != nil {
			return "", storeErr(err)
		}
		r.ResumeState = ResumeFailed
		data := requestData(r.ApprovalRequest)
		data["outcome"], data["gateway_status"], data["reason"], data["kill_id_sha256"] = ResumeFailed, "0", reason, digest
		if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.resume", r.ID, r.ID, EventResumed, data); err != nil {
			return "", err
		}
		return SettleResumeCancelled, commit(tx)
	default:
		return "", ErrPrecondition
	}
}
