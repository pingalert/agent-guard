package agent

// sponsorless agents. The deprovision cascade (
// internal/modules/governance/deprovision) suspends every live agent whose sponsor is the departed
// user (SuspendSponsoredPage, the cascade's agents step); a suspended agent starts no run, has no
// SPIRE registration entry, and only an admin re-sponsors it (Update). When its grace period ends,
// the tenant's deprovision sweep claims it (ClaimSponsorKills) and engages an agent-scope kill
// through the kill service, then records it (NoteSponsorKillAttempt, MarkSponsorKilled). The
// grace period is the tenant's (SponsorPolicy, SetSponsorPolicy; 168 hours without a policy).
//
// The cascade methods are called by the worker's deprovision activities as the fixed service actor
// cascadePrincipal. They skip authorize (no pack, RBAC or key check:, suspension is
// fail-safe) and refuse malformed arguments with ErrInvalid before any database call. Every
// statement runs in one tenant-bound transaction under FORCE RLS; no query takes a tenant
// predicate.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

const (
	// StateActive and StateSuspendedPendingSponsor are an agent's states (governance 0035).
	StateActive                  = "active"
	StateSuspendedPendingSponsor = "suspended_pending_sponsor"
	// DefaultGraceHours is the grace period of a tenant without a policy (7 days).
	DefaultGraceHours = 168
	// MaxGraceHours bounds a tenant's grace period (30 days).
	MaxGraceHours = 720
	// ReasonSponsorDeprovisioned is the audit and event reason of a suspension.
	ReasonSponsorDeprovisioned = "sponsor_deprovisioned"
	// cascadePrincipal is the deprovision cascade's fixed service actor (…4174).
	cascadePrincipal = "00000000-0000-7000-8000-000000004174"
	eventSuspended   = "agp.agent.suspended"
	// eventPolicyUpdated: the CloudEvent type pattern admits no underscore (contracts.ParseCloudEventJSON), so the
	// multi-word segment is hyphenated (the agp.a2a.peer-call.created precedent).
	eventPolicyUpdated = "agp.agent.sponsor-policy.updated"
	// maxCascadeSponsors: the directory id and the logins one cascade covers (at most 100, governance 0056).
	maxCascadeSponsors = 101
	// nilCursor binds the empty first-page cursor: below every UUIDv7.
	nilCursor = "00000000-0000-0000-0000-000000000000"
)

var (
	// ErrAgentSuspended is FAILED_PRECONDITION: a suspended agent starts no run.
	ErrAgentSuspended = fmt.Errorf("agent is suspended pending a sponsor: %w", ErrPrecondition)
	// ErrSponsorDeparted is FAILED_PRECONDITION: the sponsor is a deprovisioned user of the tenant.
	ErrSponsorDeparted = fmt.Errorf("sponsor is a deprovisioned user: %w", ErrPrecondition)
)

// cascadePageSize bounds one suspension page; sponsorKillBatch one sweep's claims (tests lower them).
var (
	cascadePageSize  = 500
	sponsorKillBatch = 50
)

// sponsorAdmin: the role holds agent.sponsor (rbac.matrix.v2: admin only).
func sponsorAdmin(role string) bool {
	return rbac.Allowed(role, rbac.AgentSponsor)
}

// SuspensionKey is a suspension event's outbox key: "deprovision:" and the hex SHA-256 of "<cascade>:<agent>".
func SuspensionKey(cascadeID, agentID string) string {
	return "deprovision:" + digestHex(cascadeID+":"+agentID)
}

// SponsorKillKey is the kill service idempotency key of a sponsor kill: "sponsor-kill:" and the same digest.
func SponsorKillKey(cascadeID, agentID string) string {
	return "sponsor-kill:" + digestHex(cascadeID+":"+agentID)
}

// digestHex is the lowercase hex SHA-256 of s.
func digestHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

const departedQuery = `SELECT EXISTS (SELECT 1 FROM principals p WHERE p.id = $1::uuid AND p.kind = 'user' AND NOT p.active)
	OR EXISTS (SELECT 1 FROM principal_deprovision_cascades c
		JOIN principals p ON p.id = c.scim_principal_id AND p.tenant_id = c.tenant_id
		WHERE (c.login_principal_id = $1::uuid OR $1::uuid = ANY(c.login_principal_ids)) AND NOT p.active)`

// sponsorDeparted reports whether sponsor is a deprovisioned user of the bound tenant (test): an inactive SCIM
// user, or a login principal of a cascade whose SCIM user is inactive.
func sponsorDeparted(ctx context.Context, tx *sql.Tx, sponsor types.PrincipalID) (bool, error) {
	var departed bool
	if err := tx.QueryRowContext(ctx, departedQuery, string(sponsor)).Scan(&departed); err != nil {
		return false, ErrUnavailable
	}
	return departed, nil
}

// requireSponsor refuses a sponsor who is a deprovisioned user of the bound tenant.
func requireSponsor(ctx context.Context, tx *sql.Tx, sponsor types.PrincipalID) error {
	departed, err := sponsorDeparted(ctx, tx, sponsor)
	if err != nil {
		return err
	}
	if departed {
		return ErrSponsorDeparted
	}
	return nil
}

// ---- The cascade's agents step ------------------------------------------------------

// SuspendPage is one page of the agents step: how many rows of the page carry this cascade's
// suspension, the last id (the next page's cursor) and whether the page was short (done).
type SuspendPage struct {
	Suspended int
	Last      string
	Done      bool
}

const suspendPageQuery = `SELECT id::text FROM agents
	WHERE sponsor_principal_id = ANY($1::uuid[]) AND id > $3::uuid
	  AND ((state = 'active' AND deleted_at IS NULL) OR suspension_cascade_id = $2::uuid)
	ORDER BY id LIMIT $4 FOR UPDATE`

const suspendQuery = `UPDATE agents SET state = 'suspended_pending_sponsor', suspended_at = $2, sponsor_grace_until = $3,
	suspension_cascade_id = $4, version = version + 1, updated_at = $2
	WHERE id = $1 AND state = 'active' AND deleted_at IS NULL`

const reinstateQuery = `UPDATE agents SET state = 'active', sponsor_grace_until = NULL WHERE id = $1 AND state = 'suspended_pending_sponsor'`

const graceQuery = `SELECT grace_period_hours FROM agent_sponsor_policies`

// graceHours is the bound tenant's grace period, DefaultGraceHours without a policy row.
func graceHours(ctx context.Context, tx *sql.Tx) (int, error) {
	var hours int
	err := tx.QueryRowContext(ctx, graceQuery).Scan(&hours)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultGraceHours, nil
	}
	return hours, err
}

// reinstateAgent makes a suspended agent active again (an admin re-sponsor).
func reinstateAgent(ctx context.Context, tx *sql.Tx, id types.AgentID) error {
	return exactlyOne(tx.ExecContext(ctx, reinstateQuery, id))
}

// WithSponsorKillBatch overrides sponsorKillBatch for this service (tests of the cascade module,
// which cannot reach sponsorKillBatch); n < 1 keeps sponsorKillBatch.
func WithSponsorKillBatch(n int) Option { return func(s *Service) { s.killBatchSize = n } }

func (s *Service) pageSize() int { return cascadePageSize }

func (s *Service) killBatch() int {
	if s.killBatchSize > 0 {
		return s.killBatchSize
	}
	return sponsorKillBatch
}

// validCascadeArgs: tenant and cascade are UUIDv7, the environment is one of environments, and
// one to maxCascadeSponsors UUIDv7 sponsors.
func validCascadeArgs(tenantID, cascadeID, environment string, sponsors []string) bool {
	if !validCascadeIDs(tenantID, cascadeID) || !oneOf(environment, environments) || len(sponsors) < 1 || len(sponsors) > maxCascadeSponsors {
		return false
	}
	for _, sponsor := range sponsors {
		if !types.Valid(types.PrincipalID(sponsor)) {
			return false
		}
	}
	return true
}

func validCascadeIDs(tenantID, cascadeID string) bool {
	return types.Valid(types.TenantID(tenantID)) && types.Valid(types.PrincipalID(cascadeID))
}

func validKillArgs(tenantID, agentID, cascadeID string) bool {
	return validCascadeIDs(tenantID, cascadeID) && types.Valid(types.AgentID(agentID))
}

// validCursor: "" (the first page) or a UUIDv7.
func validCursor(after string) bool {
	return after == "" || types.Valid(types.AgentID(after))
}

// cascadeTx opens the tenant-bound write transaction of one cascade or sweep call.
func (s *Service) cascadeTx(ctx context.Context, tenantID string) (context.Context, tenancy.Scope, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, tenancy.Scope{}, nil, ErrInvalid
	}
	scope, _ := tenancy.FromContext(ctx)
	if s == nil || s.db == nil {
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, tenancy.Scope{}, nil, ErrUnavailable
	}
	return ctx, scope, tx, nil
}

// cascadeActor is the service actor of one suspension, with the agent's suspension key.
func cascadeActor(environment, key string) (Actor, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return Actor{}, ErrUnavailable
	}
	trace, span := make([]byte, 16), make([]byte, 8)
	if _, err = rand.Read(trace); err != nil {
		return Actor{}, ErrUnavailable
	}
	if _, err = rand.Read(span); err != nil {
		return Actor{}, ErrUnavailable
	}
	trace[0], span[0] = trace[0]|1, span[0]|1
	return Actor{PrincipalID: cascadePrincipal, Role: "system", RequestID: requestID, TraceID: hex.EncodeToString(trace),
		SpanID: hex.EncodeToString(span), IdempotencyKey: key, Environment: environment}, nil
}

// queryIDs runs a query whose rows are one text id each.
func queryIDs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SuspendSponsoredPage suspends one keyset page of the live agents sponsored by any of sponsors, for one
// deprovision cascade.
func (s *Service) SuspendSponsoredPage(ctx context.Context, tenantID string, sponsors []string, cascadeID, environment, after string) (SuspendPage, error) {
	if !validCascadeArgs(tenantID, cascadeID, environment, sponsors) {
		return SuspendPage{}, ErrInvalid
	}
	if !validCursor(after) {
		return SuspendPage{}, ErrInvalid
	}
	ctx, scope, tx, err := s.cascadeTx(ctx, tenantID)
	if err != nil {
		return SuspendPage{}, err
	}
	defer tx.Rollback()
	hours, err := graceHours(ctx, tx)
	if err != nil {
		return SuspendPage{}, ErrUnavailable
	}
	cursor := after
	if cursor == "" {
		cursor = nilCursor
	}
	ids, err := queryIDs(ctx, tx, suspendPageQuery, pq.Array(sponsors), cascadeID, cursor, s.pageSize())
	if err != nil {
		return SuspendPage{}, ErrUnavailable
	}
	now := s.clock()
	until := now.Add(time.Duration(hours) * time.Hour)
	var page SuspendPage
	for _, id := range ids {
		agent, err := agentByID(ctx, tx, types.AgentID(id))
		if err != nil {
			return SuspendPage{}, storeErr(err)
		}
		switch {
		case agent.suspensionCascadeID == cascadeID:
			// This cascade suspended it already (a re-run): counted, unchanged.
		case agent.State == StateActive && agent.DeletedAt == nil:
			if err = exactlyOne(tx.ExecContext(ctx, suspendQuery, id, now, until, cascadeID)); err != nil {
				return SuspendPage{}, storeErr(err)
			}
			agent.Version++
			agent.State, agent.SponsorGraceUntil = StateSuspendedPendingSponsor, &until
			actor, err := cascadeActor(environment, SuspensionKey(cascadeID, id))
			if err != nil {
				return SuspendPage{}, err
			}
			data := agentData(agent)
			data["reason"], data["grace_period_hours"] = ReasonSponsorDeprovisioned, strconv.Itoa(hours)
			data["sponsor_grace_until"] = until.Format(time.RFC3339Nano)
			if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.suspend", "agent", id, eventSuspended, data); err != nil {
				return SuspendPage{}, err
			}
		default:
			return SuspendPage{}, ErrPrecondition
		}
		page.Suspended++
		page.Last = id
	}
	page.Done = len(ids) < s.pageSize()
	return page, commit(tx)
}

const suspensionsQuery = `SELECT id::text FROM agents WHERE suspension_cascade_id = $1::uuid AND id > $2::uuid ORDER BY id LIMIT $3`

// CascadeSuspensions lists, in pages, every agent whose latest suspension is this cascade's, ordered by
// id (the evidence's agents step).
func (s *Service) CascadeSuspensions(ctx context.Context, tenantID, cascadeID string) ([]string, error) {
	if !validCascadeIDs(tenantID, cascadeID) {
		return nil, ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out := []string{}
	cursor := nilCursor
	for {
		ids, err := queryIDs(ctx, tx, suspensionsQuery, cascadeID, cursor, s.pageSize())
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, ids...)
		if len(ids) < s.pageSize() {
			break
		}
		cursor = ids[len(ids)-1]
	}
	return out, commit(tx)
}

// ---- The sweep's sponsor kills -------------------------------------------------------

// SponsorKill is one claimed kill: the agent and the cascade whose suspension it ends.
type SponsorKill struct {
	AgentID, CascadeID string
}

// The due CTE's FOR UPDATE serialises the claim with a re-sponsor: after the re-sponsor commits, the CTE re-checks
// the state and drops the row. The UPDATE alone would re-check only a.id = due.id.
const claimQuery = `WITH due AS (SELECT id FROM agents WHERE state = 'suspended_pending_sponsor' AND deleted_at IS NULL
		AND sponsor_grace_until <= $1::timestamptz AND sponsor_kill_cascade_id IS DISTINCT FROM suspension_cascade_id
		AND (sponsor_kill_cascade_id IS NULL OR sponsor_killed_at IS NOT NULL)
		ORDER BY sponsor_grace_until, id LIMIT $2 FOR UPDATE)
	UPDATE agents a SET sponsor_kill_cascade_id = a.suspension_cascade_id, sponsor_killed_at = NULL,
		sponsor_kill_attempted_at = NULL, version = a.version + 1, updated_at = $1
	FROM due WHERE a.id = due.id`

// Never attempted first, then the least recently attempted: kills that keep failing cannot starve the others.
const pendingKillsQuery = `SELECT id::text, sponsor_kill_cascade_id::text FROM agents
	WHERE sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL
	ORDER BY sponsor_kill_attempted_at NULLS FIRST, id LIMIT $1`

const noteAttemptQuery = `UPDATE agents SET sponsor_kill_attempted_at = $3
	WHERE id = $1 AND sponsor_kill_cascade_id = $2::uuid AND sponsor_killed_at IS NULL`

const markKilledQuery = `UPDATE agents SET sponsor_killed_at = $3
	WHERE id = $1 AND sponsor_kill_cascade_id = $2::uuid AND sponsor_killed_at IS NULL`

const killRecordedQuery = `SELECT EXISTS (SELECT 1 FROM agents
	WHERE id = $1 AND sponsor_kill_cascade_id = $2::uuid AND sponsor_killed_at IS NOT NULL)`

// killRecorded is the 0-row answer of NoteSponsorKillAttempt and MarkSponsorKilled: nil when this cascade's kill of
// the agent is already recorded (a retry), ErrPrecondition when no such kill is claimed.
func killRecorded(ctx context.Context, tx *sql.Tx, agentID, cascadeID string) error {
	var recorded bool
	if err := tx.QueryRowContext(ctx, killRecordedQuery, agentID, cascadeID).Scan(&recorded); err != nil {
		return ErrUnavailable
	}
	if !recorded {
		return ErrPrecondition
	}
	return nil
}

// ClaimSponsorKills claims the bound tenant's suspended, live agents whose grace has ended (at most
// killBatch, oldest grace first), then lists at most killBatch claimed kills not yet recorded, never
// attempted first, in one transaction.
func (s *Service) ClaimSponsorKills(ctx context.Context, tenantID string) ([]SponsorKill, error) {
	if !types.Valid(types.TenantID(tenantID)) {
		return nil, ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, claimQuery, s.clock(), s.killBatch()); err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.QueryContext(ctx, pendingKillsQuery, s.killBatch())
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	kills := []SponsorKill{}
	for rows.Next() {
		var k SponsorKill
		if err = rows.Scan(&k.AgentID, &k.CascadeID); err != nil {
			return nil, ErrUnavailable
		}
		kills = append(kills, k)
	}
	if err = rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	return kills, commit(tx)
}

// NoteSponsorKillAttempt stamps sponsor_kill_attempted_at of a pending claimed kill, in its own committed
// transaction, before the kill is engaged. It reports (true, nil) for a pending claim, (false, nil) when this
// cascade's kill of the agent is already recorded, and (false, ErrPrecondition) when no such kill is claimed.
func (s *Service) NoteSponsorKillAttempt(ctx context.Context, tenantID, agentID, cascadeID string) (bool, error) {
	if !validKillArgs(tenantID, agentID, cascadeID) {
		return false, ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, noteAttemptQuery, agentID, cascadeID, s.clock())
	if err != nil {
		return false, ErrUnavailable
	}
	if n, err := result.RowsAffected(); err != nil {
		return false, ErrUnavailable
	} else if n == 1 {
		return true, commit(tx)
	}
	if err = killRecorded(ctx, tx, agentID, cascadeID); err != nil {
		return false, err
	}
	return false, commit(tx)
}

// MarkSponsorKilled records an engaged kill (sponsor_killed_at). 0 rows is success only when this cascade's kill
// of the agent is already recorded; else ErrPrecondition.
func (s *Service) MarkSponsorKilled(ctx context.Context, tenantID, agentID, cascadeID string) error {
	if !validKillArgs(tenantID, agentID, cascadeID) {
		return ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, markKilledQuery, agentID, cascadeID, s.clock())
	if err != nil {
		return ErrUnavailable
	}
	if n, err := result.RowsAffected(); err != nil {
		return ErrUnavailable
	} else if n == 1 {
		return commit(tx)
	}
	if err = killRecorded(ctx, tx, agentID, cascadeID); err != nil {
		return err
	}
	return commit(tx)
}

// ---- The tenant's grace period --------------------------------------------------------------

// Policy sources.
const (
	policySourceDefault = "default"
	policySourceTenant  = "tenant"
)

// SponsorPolicy is the tenant's sponsor grace period. Version and UpdatedAt are omitted for the default.
type SponsorPolicy struct {
	GraceHours int        `json:"grace_period_hours"`
	Source     string     `json:"source"`
	Version    int        `json:"version,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

// SponsorPolicyInput sets the grace period in whole hours (1..MaxGraceHours); unknown fields are refused.
type SponsorPolicyInput struct {
	GraceHours *int `json:"grace_period_hours"`
}

const policySelect = `SELECT grace_period_hours, version, updated_at FROM agent_sponsor_policies`

// storedPolicy reads the bound tenant's policy, the default without a row.
func storedPolicy(ctx context.Context, tx *sql.Tx) (SponsorPolicy, error) {
	var p SponsorPolicy
	var at time.Time
	err := tx.QueryRowContext(ctx, policySelect).Scan(&p.GraceHours, &p.Version, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return SponsorPolicy{GraceHours: DefaultGraceHours, Source: policySourceDefault}, nil
	}
	if err != nil {
		return SponsorPolicy{}, ErrUnavailable
	}
	at = at.UTC()
	p.Source, p.UpdatedAt = policySourceTenant, &at
	return p, nil
}

// SponsorPolicy reads the bound tenant's grace period (agent.manage).
func (s *Service) SponsorPolicy(ctx context.Context) (SponsorPolicy, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return SponsorPolicy{}, err
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return SponsorPolicy{}, err
	}
	defer tx.Rollback()
	p, err := storedPolicy(ctx, tx)
	if err != nil {
		return SponsorPolicy{}, err
	}
	return p, commit(tx)
}

// SetSponsorPolicy sets the bound tenant's grace period (admin only, 1..MaxGraceHours), audited.
func (s *Service) SetSponsorPolicy(ctx context.Context, in SponsorPolicyInput) (SponsorPolicy, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return SponsorPolicy{}, err
	}
	if !sponsorAdmin(actor.Role) {
		return SponsorPolicy{}, ErrForbidden
	}
	if in.GraceHours == nil || *in.GraceHours < 1 || *in.GraceHours > MaxGraceHours {
		return SponsorPolicy{}, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return SponsorPolicy{}, err
	}
	defer tx.Rollback()
	if done, err := replayed(ctx, tx, actor.IdempotencyKey, eventPolicyUpdated, scope.TenantID); err != nil || done {
		if err != nil {
			return SponsorPolicy{}, err
		}
		p, err := storedPolicy(ctx, tx)
		if err != nil {
			return SponsorPolicy{}, err
		}
		return p, commit(tx)
	}
	now := s.clock()
	p := SponsorPolicy{Source: policySourceTenant}
	var at time.Time
	if err = tx.QueryRowContext(ctx, upsertPolicyQuery, scope.TenantID, *in.GraceHours, now).Scan(&p.GraceHours, &p.Version, &at); err != nil {
		return SponsorPolicy{}, storeErr(err)
	}
	at = at.UTC()
	p.UpdatedAt = &at
	data := map[string]string{"grace_period_hours": strconv.Itoa(p.GraceHours), "version": strconv.Itoa(p.Version)}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.agent.sponsor_policy.update", "agent_sponsor_policy", scope.TenantID, eventPolicyUpdated, data); err != nil {
		return SponsorPolicy{}, err
	}
	return p, commit(tx)
}

// One statement: two concurrent first PUTs serialise on the primary key and end at version 2, with no error.
const upsertPolicyQuery = `INSERT INTO agent_sponsor_policies (tenant_id, grace_period_hours, version, updated_at)
	VALUES ($1, $2, 1, $3)
	ON CONFLICT (tenant_id) DO UPDATE SET grace_period_hours = EXCLUDED.grace_period_hours,
		version = agent_sponsor_policies.version + 1, updated_at = EXCLUDED.updated_at
	RETURNING grace_period_hours, version, updated_at`
