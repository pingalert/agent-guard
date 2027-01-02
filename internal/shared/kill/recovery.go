package kill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

// operator recovery for an engaged kill (spec "Domain Objects, APIs, And
// Events" -- engaged -> acknowledged -> reenabled|expired). Registers ack/re-enable/view
// routes on the existing kill mux through RegisterHTTP (httpregister.go), never editing
// http.go; reuses Service's db/pub/audit/outbox/now/logger fields (same package). The
// state machine never silently un-kills: re-enable requires prior acknowledgement, a
// scope/scope_id mismatch fails closed (400), a cross-tenant or unknown id is a
// byte-identical 404, and a replay with the same idempotency-derived digest is idempotent
// (200) while a differing body is 409 -- including for the loser of a concurrent
// re-enable, which always re-reads and compares digests itself rather than trusting a
// stale decision. expired is a terminal status
// (recoveryStatus): once a kill's expires_at has passed, neither acknowledge nor re-enable
// succeeds (412/FAILED_PRECONDITION); an already-acknowledged kill that later expires
// still replays acknowledge, but re-enable still refuses.
// Audit + outbox commit in the same transaction as the recovery UPDATE (
// "commit then publish" pattern, applied to recovery), and the real audit event id --
// never a synthesized string -- is stored in the same row so GET/replay can report it
// back. Re-enabling a kill that names an agent restores that agent's
// suspended PeerCalls (restorePeerCalls) once no other live kill names it.
const (
	ViewRoute      = "GET /v1/kill/{id}"
	AckRoute       = "POST /v1/kill/{id}/ack"
	ReenableRoute  = "POST /v1/kill/{id}/reenable"
	actionAck      = "kill.ack"
	actionReenable = "kill.reenable"
	eventAcked     = "platform.kill.acknowledged"
	eventReenabled = "platform.kill.reenabled"
)

// RegisterRecoveryRoutes attaches the view/list/ack/re-enable routes for svc to the kill mux.
// Call once at boot, before NewHandler builds the mux (same requirement as any other
// RegisterHTTP caller).
func RegisterRecoveryRoutes(svc *Service) error {
	if svc == nil {
		return errors.New("kill: recovery routes need a service")
	}
	if err := RegisterHTTP(http.MethodGet, "/v1/kill/{id}", detailHandler(svc)); err != nil { // the view plus coverage
		return err
	}
	if err := RegisterHTTP(http.MethodGet, "/v1/kill", listHandler(svc)); err != nil { // ListRoute (list.go)
		return err
	}
	if err := RegisterHTTP(http.MethodPost, "/v1/kill/{id}/ack", ackHandler(svc)); err != nil {
		return err
	}
	return RegisterHTTP(http.MethodPost, "/v1/kill/{id}/reenable", reenableHandler(svc))
}

// KillRecoveryViewV1 (spec public JSON: scope, scope_id, reason, expires_at, ack_at,
// mttk_ms, audit_event_id). ID, ReenabledAt and Status are additive, mirroring
// KillRecord.ID's own precedent of extending the spec field list so a caller can address
// and observe a single entry. MTTKMs is ack_at - engaged_at (created_at) in milliseconds,
// present only once acknowledged. AuditEventID names the most recent recovery audit event
// (ack, then re-enable) -- the real internal/shared/audit event id, read back from the same
// row; it is empty while the kill is merely engaged. Status is
// one of "engaged", "acknowledged", "reenabled", "expired" (spec "engaged -> acknowledged
// -> reenabled|expired"), computed by recoveryStatus below -- never re-derived by a caller.
//
// Who and when, additive, each read from the stored record: CreatedAt is when the kill was
// engaged and ActorPrincipalID who engaged it; AgentID is the agent of an agent_version
// kill's version, absent for every other scope and for a version kill stored without one;
// AckPrincipalID is who acknowledged it, null until then; ReenablePrincipalID is who
// re-enabled it, present only once re-enabled. The view never carries the tenant, the
// idempotency key, a request digest or the re-enable evidence.
type KillRecoveryViewV1 struct {
	ID                  string     `json:"id"`
	Scope               Scope      `json:"scope"`
	ScopeID             string     `json:"scope_id"`
	Reason              string     `json:"reason"`
	ExpiresAt           *time.Time `json:"expires_at"`
	AckAt               *time.Time `json:"ack_at"`
	ReenabledAt         *time.Time `json:"reenabled_at,omitempty"`
	MTTKMs              *int64     `json:"mttk_ms"`
	AuditEventID        string     `json:"audit_event_id,omitempty"`
	Status              string     `json:"status"`
	CreatedAt           time.Time  `json:"created_at"`
	ActorPrincipalID    string     `json:"actor_principal_id"`
	AgentID             string     `json:"agent_id,omitempty"`
	AckPrincipalID      *string    `json:"ack_principal_id"`
	ReenablePrincipalID *string    `json:"reenable_principal_id,omitempty"`
}

// recoveryStatus classifies a kill's lifecycle status against now (spec "engaged ->
// acknowledged -> reenabled|expired"). Pure: no storage. Re-enabled always wins (it is
// terminal); otherwise a kill whose expires_at has passed is "expired" -- even if it was
// already acknowledged, since expiry can follow acknowledge per the spec state diagram --
// and expired is itself terminal: neither acknowledge nor
// re-enable succeeds once expired (see decideAcknowledge/decideReenable).
func recoveryStatus(r KillRecord, now time.Time) string {
	switch {
	case r.ReenabledAt != nil:
		return "reenabled"
	case r.ExpiresAt != nil && !now.Before(*r.ExpiresAt):
		return "expired"
	case r.AckAt != nil:
		return "acknowledged"
	default:
		return "engaged"
	}
}

// recoveryAuditEventID returns the real, persisted audit event id for the most recent
// recovery action (ack, then re-enable), or "" while the kill is merely engaged.
func recoveryAuditEventID(r KillRecord) string {
	if r.RecoveryAuditEventID != nil {
		return *r.RecoveryAuditEventID
	}
	return ""
}

func viewOf(r KillRecord, now time.Time) KillRecoveryViewV1 {
	v := KillRecoveryViewV1{ID: r.ID, Scope: r.Scope, ScopeID: r.ScopeID, Reason: r.Reason,
		ExpiresAt: r.ExpiresAt, AckAt: r.AckAt, ReenabledAt: r.ReenabledAt,
		AuditEventID: recoveryAuditEventID(r), Status: recoveryStatus(r, now),
		CreatedAt: r.CreatedAt, ActorPrincipalID: r.ActorPrincipalID,
		AckPrincipalID: r.AckPrincipalID, ReenablePrincipalID: r.ReenablePrincipalID}
	if r.Scope == ScopeAgentVersion {
		v.AgentID = r.AgentID
	}
	if r.AckAt != nil {
		ms := r.AckAt.Sub(r.CreatedAt).Milliseconds()
		v.MTTKMs = &ms
	}
	return v
}

// AcknowledgeInput is the POST .../ack body: closed, and empty (acknowledging carries no
// fields of its own -- the operator identity comes from the trusted Actor).
type AcknowledgeInput struct{}

// ReenableInput is the POST .../reenable body. Scope/ScopeID are a confirmation echo of
// the kill being restored (pointers make presence explicit, as in EngageInput): a caller
// that gets them wrong -- including a stale UI showing the wrong scope -- fails closed
// (400) instead of silently re-enabling whatever the id happens to name. Evidence is an
// optional operator note (post-incident evidence); like Reason, only its digest is
// audited.
type ReenableInput struct {
	Scope    *string `json:"scope"`
	ScopeID  *string `json:"scope_id"`
	Evidence *string `json:"evidence"`
}

type reenableRequest struct {
	scope   Scope
	scopeID string
	digest  string
}

// recoveryOutcome classifies what a decide* function found against the record's current
// state, before any storage is touched.
type recoveryOutcome int

const (
	// outcomeApply: the caller should perform the mutation (first acknowledge/re-enable).
	outcomeApply recoveryOutcome = iota
	// outcomeReplay: already done, with the same confirmation; return the current state
	// unchanged (200), never mutate again.
	outcomeReplay
)

// validateReenableInput checks in's shape only -- no record, no storage -- so it can run
// (and produce 400) before Reenable ever checks db availability, mirroring validateEngage's
// ordering in http.go (input validation, then the nil-db 503 check).
func validateReenableInput(in ReenableInput) (Scope, string, string, error) {
	if in.Scope == nil || in.ScopeID == nil {
		return "", "", "", ErrInvalid
	}
	scope := Scope(*in.Scope)
	if !validScope(scope) || !ValidScopeID(scope, *in.ScopeID) {
		return "", "", "", ErrInvalid
	}
	evidence := ""
	if in.Evidence != nil {
		if !validReason(*in.Evidence) {
			return "", "", "", ErrInvalid
		}
		evidence = *in.Evidence
	}
	return scope, *in.ScopeID, evidence, nil
}

func reenableDigest(scope Scope, scopeID, evidence string) string {
	canonical, _ := json.Marshal([]string{"kill.reenable.v1", string(scope), scopeID, evidence})
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// validateReenable additionally checks that in names exactly the kill being addressed
// (spec "Re-enable of a different scope fails closed"). Pure: no storage, no clock.
func validateReenable(record KillRecord, in ReenableInput) (reenableRequest, error) {
	scope, scopeID, evidence, err := validateReenableInput(in)
	if err != nil {
		return reenableRequest{}, err
	}
	if scope != record.Scope || scopeID != record.ScopeID {
		return reenableRequest{}, ErrInvalid
	}
	return reenableRequest{scope: scope, scopeID: scopeID, digest: reenableDigest(scope, scopeID, evidence)}, nil
}

// decideReenable is the whole re-enable state machine (spec "engaged -> acknowledged ->
// reenabled|expired"), pure and storage-free so it is unit-testable without Postgres:
//   - malformed/mismatched scope confirmation: ErrInvalid (400, "fails closed")
//   - already re-enabled with the same confirmation (same digest): outcomeReplay (200)
//   - already re-enabled with a different confirmation: ErrConflict (409)
//   - expired (and not already re-enabled): ErrPrecondition (412, terminal:
//     an expired kill can no longer be re-enabled, acknowledged or
//     not)
//   - not yet acknowledged (and not expired): ErrInvalid (400, "unacknowledged re-enable
//     is 400")
//   - otherwise: outcomeApply (the caller performs the UPDATE)
func decideReenable(record KillRecord, in ReenableInput, now time.Time) (reenableRequest, recoveryOutcome, error) {
	req, err := validateReenable(record, in)
	if err != nil {
		return reenableRequest{}, outcomeApply, err
	}
	if record.ReenabledAt != nil {
		if record.ReenableDigest != req.digest {
			return reenableRequest{}, outcomeApply, ErrConflict
		}
		return req, outcomeReplay, nil
	}
	if recoveryStatus(record, now) == "expired" {
		return reenableRequest{}, outcomeApply, ErrPrecondition
	}
	if record.AckAt == nil {
		return reenableRequest{}, outcomeApply, ErrInvalid
	}
	return req, outcomeApply, nil
}

// decideAcknowledge is acknowledge's state machine: first-write-wins and idempotent (there
// is no body to conflict over, so acknowledge never returns 409) -- except that an expired,
// never-acknowledged kill refuses acknowledge entirely (ErrPrecondition,
// 412): expired is terminal. A kill already acknowledged before it expired
// stays a replay regardless of subsequent expiry (checked first, below).
func decideAcknowledge(record KillRecord, now time.Time) (recoveryOutcome, error) {
	if record.AckAt != nil {
		return outcomeReplay, nil
	}
	if recoveryStatus(record, now) == "expired" {
		return outcomeApply, ErrPrecondition
	}
	return outcomeApply, nil
}

// findByID reads one kill record scoped to the authenticated tenant (RLS); a foreign
// tenant's row or an unknown id are indistinguishable ErrNotFound.
func (s *Service) findByID(ctx context.Context, tenantID, id string) (KillRecord, error) {
	if !uuidV7.MatchString(id) {
		return KillRecord{}, ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KillRecord{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return KillRecord{}, ErrUnavailable
	}
	row := tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM kill_records WHERE id = $1 AND tenant_id = $2", id, tenantID)
	record, err := scanRecord(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return KillRecord{}, ErrNotFound
	}
	if err != nil {
		return KillRecord{}, ErrUnavailable
	}
	return record, nil
}

// View returns the current recovery state of one kill (401/403/404/503; never mutates; no
// Idempotency-Key needed).
func (s *Service) View(ctx context.Context, id string) (KillRecoveryViewV1, error) {
	scope, actor, err := s.authorizeRead(ctx)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	if s.db == nil {
		return KillRecoveryViewV1{}, ErrUnavailable
	}
	record, err := s.findByID(ctx, scope.TenantID, id)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	now := s.now().UTC()
	// the read is audited (the id only as a digest); a read that cannot be audited returns nothing.
	if err = s.appendRead(ctx, scope, actor, now, map[string]string{"items": "1", "kill_id_sha256": sha256Hex(record.ID)}); err != nil {
		return KillRecoveryViewV1{}, err
	}
	return viewOf(record, now), nil
}

// actionRead is the audit row of a read of kill records: counts and a digest of the
// id, never the record.
const actionRead = "audit.read"

// appendRead writes the audit.read row of a successful read in its own tenant-bound transaction.
func (s *Service) appendRead(ctx context.Context, scope tenancy.Scope, actor Actor, now time.Time, data map[string]string) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	principalSum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(principalSum[:]),
		Action: actionRead, Resource: auditResource, Outcome: "allowed", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Acknowledge is the required step before re-enable (spec "acknowledge requires operator
// principal"). First-write-wins and idempotent: a kill already acknowledged (by this or
// any other operator) returns its original ack_at unchanged, still 200 -- there is no body
// to conflict over, so acknowledge never returns 409. An expired, never-acknowledged kill
// refuses acknowledge (412): expired is terminal.
func (s *Service) Acknowledge(ctx context.Context, id string) (KillRecoveryViewV1, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	if s.db == nil {
		return KillRecoveryViewV1{}, ErrUnavailable
	}
	record, err := s.findByID(ctx, scope.TenantID, id)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	outcome, err := decideAcknowledge(record, now)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	if outcome == outcomeReplay {
		return viewOf(record, now), nil // idempotent replay: already acknowledged
	}
	updated, err := s.commitAcknowledge(ctx, scope, actor, record, now)
	if err != nil {
		return KillRecoveryViewV1{}, err
	}
	return viewOf(updated, now), nil
}

// commitAcknowledge performs the CAS-guarded UPDATE and returns the resulting row --
// either this call's own write, or (on losing the race) the winner's already-committed
// row, re-read fresh so its ack_at/recovery_audit_event_id are the winner's, never this
// caller's discarded values (no separate conflict is possible
// for acknowledge since it carries no body, but the row returned must always be the true
// current state).
func (s *Service) commitAcknowledge(ctx context.Context, scope tenancy.Scope, actor Actor, record KillRecord, now time.Time) (KillRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KillRecord{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return KillRecord{}, ErrUnavailable
	}
	auditID, err := NewID()
	if err != nil {
		return KillRecord{}, ErrUnavailable
	}
	tag, err := tx.ExecContext(ctx, `UPDATE kill_records SET ack_at = $1, ack_principal_id = $2, recovery_audit_event_id = $3
		WHERE id = $4 AND tenant_id = $5 AND ack_at IS NULL`, now, actor.PrincipalID, auditID, record.ID, scope.TenantID)
	if err != nil {
		return KillRecord{}, ErrUnavailable
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		// Lost a race with another acknowledge: re-read under this same tx and return the
		// winner's state, still 200 (idempotent, no conflict body for acknowledge).
		row := tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM kill_records WHERE id = $1 AND tenant_id = $2", record.ID, scope.TenantID)
		current, scanErr := scanRecord(row.Scan)
		if scanErr != nil {
			return KillRecord{}, ErrUnavailable
		}
		if err = tx.Commit(); err != nil {
			return KillRecord{}, ErrUnavailable
		}
		return current, nil
	}
	ackAt := now
	record.AckAt, record.AckPrincipalID, record.RecoveryAuditEventID = &ackAt, &actor.PrincipalID, &auditID
	data := map[string]string{"kill_id": record.ID, "scope": string(record.Scope)}
	if err = s.appendRecoveryAudit(ctx, tx, scope, actor, now, auditID, actionAck, data); err != nil {
		return KillRecord{}, err
	}
	if err = s.addRecoveryEvent(ctx, tx, scope, actor, now, eventAcked, record.ID, data); err != nil {
		return KillRecord{}, err
	}
	if err = tx.Commit(); err != nil {
		return KillRecord{}, ErrUnavailable
	}
	return record, nil
}

// Reenable restores exactly the confirmed scope (spec "re-enable restores only that
// scope"). Failure modes: unacknowledged re-enable is 400; an expired kill refuses
// re-enable (412, terminal); a scope/scope_id that does not match the kill being
// addressed fails closed (400); a replay with the same confirmation (and evidence) is
// idempotent (200, created=false); a differing body against an already re-enabled kill is
// 409 -- including when that conflict is only discovered after losing a race:
// the CAS loser always re-reads the winner's row and compares
// digests itself, rather than trusting whatever commitReenable reports.
func (s *Service) Reenable(ctx context.Context, id string, in ReenableInput) (KillRecoveryViewV1, bool, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return KillRecoveryViewV1{}, false, err
	}
	if _, _, _, err := validateReenableInput(in); err != nil {
		return KillRecoveryViewV1{}, false, err
	}
	if s.db == nil {
		return KillRecoveryViewV1{}, false, ErrUnavailable
	}
	record, err := s.findByID(ctx, scope.TenantID, id)
	if err != nil {
		return KillRecoveryViewV1{}, false, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	req, outcome, err := decideReenable(record, in, now)
	if err != nil {
		return KillRecoveryViewV1{}, false, err
	}
	if outcome == outcomeReplay {
		return viewOf(record, now), false, nil
	}
	updated, created, err := s.commitReenable(ctx, scope, actor, record, req, now)
	if err != nil {
		return KillRecoveryViewV1{}, false, err
	}
	if !created {
		// Lost the race: re-read the winner's row fresh (not this call's stale `record`)
		// and decide replay vs conflict against ITS digest, never a stale decision.
		current, findErr := s.findByID(ctx, scope.TenantID, id)
		if findErr != nil {
			return KillRecoveryViewV1{}, false, findErr
		}
		if current.ReenabledAt == nil {
			// The only way commitReenable's UPDATE can affect 0 rows is that another
			// re-enable already won (the ack_at/id/tenant preconditions cannot un-become
			// true); a nil ReenabledAt here would mean that winner's commit was somehow
			// not durable. Fail closed rather than silently reporting success.
			return KillRecoveryViewV1{}, false, ErrUnavailable
		}
		if current.ReenableDigest != req.digest {
			return KillRecoveryViewV1{}, false, ErrConflict
		}
		return viewOf(current, now), false, nil
	}
	if _, pubErr := s.pub.Publish(ctx, scope.TenantID); pubErr != nil {
		s.logger.ErrorContext(ctx, "kill.reenable_publish_after_commit_failed", "scope", string(record.Scope))
	}
	return viewOf(updated, now), true, nil
}

func (s *Service) commitReenable(ctx context.Context, scope tenancy.Scope, actor Actor, record KillRecord, req reenableRequest, now time.Time) (KillRecord, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	// serialize with engage (commitKill takes the same lock), so a kill engaged at the same time on
	// the same agent is seen before that agent's PeerCalls are restored.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":kill"); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	auditID, err := NewID()
	if err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	tag, err := tx.ExecContext(ctx, `UPDATE kill_records SET reenabled_at = $1, reenable_principal_id = $2, reenable_request_sha256 = $3, recovery_audit_event_id = $4
		WHERE id = $5 AND tenant_id = $6 AND ack_at IS NOT NULL AND reenabled_at IS NULL`,
		now, actor.PrincipalID, req.digest, auditID, record.ID, scope.TenantID)
	if err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		// Lost a race with a concurrent re-enable: let the caller re-read and decide
		// idempotent-replay vs conflict against the winner's digest.
		if err = tx.Commit(); err != nil {
			return KillRecord{}, false, ErrUnavailable
		}
		return KillRecord{}, false, nil
	}
	reenabledAt := now
	record.ReenabledAt, record.ReenablePrincipalID, record.ReenableDigest, record.RecoveryAuditEventID = &reenabledAt, &actor.PrincipalID, req.digest, &auditID
	restored, err := restorePeerCalls(ctx, tx, record, now)
	if err != nil {
		s.logger.ErrorContext(ctx, "kill.peer_call_restore_failed", "scope", string(record.Scope))
		return KillRecord{}, false, err
	}
	data := map[string]string{"kill_id": record.ID, "scope": string(req.scope), "scope_id_sha256": sha256Hex(req.scopeID)}
	if peerCallAgent(record) != "" {
		data["peer_calls_restored"] = strconv.FormatInt(restored, 10)
	}
	if err = s.appendRecoveryAudit(ctx, tx, scope, actor, now, auditID, actionReenable, data); err != nil {
		return KillRecord{}, false, err
	}
	if err = s.addRecoveryEvent(ctx, tx, scope, actor, now, eventReenabled, record.ID, data); err != nil {
		return KillRecord{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	return record, true, nil
}

// restorePeerCalls sets the suspended outbound PeerCalls of the re-enabled kill's agent
// (peerCallAgent) back to active, unless another kill that suspends them is still active at now: the last
// such kill to be re-enabled restores them. It runs in the re-enable transaction after its compare-and-set
// and under the tenant's kill lock, so the kill being re-enabled no longer counts and a concurrent engage is
// seen. A PeerCall revoked meanwhile stays revoked. An expired kill cannot be re-enabled (412), so its
// suspension stays until another kill on the agent is re-enabled or the PeerCalls expire. It returns the
// number restored.
func restorePeerCalls(ctx context.Context, tx *sql.Tx, record KillRecord, now time.Time) (int64, error) {
	agent := peerCallAgent(record)
	if agent == "" {
		return 0, nil
	}
	records, err := loadRecords(ctx, tx)
	if err != nil {
		return 0, err
	}
	if holdsSuspension(records, agent, now) {
		return 0, nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE a2a_peer_calls SET state = 'active', suspended_at = NULL
		WHERE caller_agent_id = $1::uuid AND state = 'suspended'`, agent)
	if err != nil {
		return 0, ErrUnavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, ErrUnavailable
	}
	return n, nil
}

// holdsSuspension reports whether any of records suspends agent's PeerCalls (peerCallAgent) and is active
// at now: neither re-enabled nor expired.
func holdsSuspension(records []KillRecord, agent string, now time.Time) bool {
	for _, r := range records {
		if peerCallAgent(r) == agent && r.ActiveAt(now) {
			return true
		}
	}
	return false
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte("ent-harness/kill/recovery/scope_id/v1:" + s))
	return hex.EncodeToString(sum[:])
}

// appendRecoveryAudit writes the redacted audit row with id fixed to auditID -- the same
// id the caller stores in kill_records.recovery_audit_event_id in the same transaction, so
// KillRecoveryViewV1.AuditEventID always names a real, readable audit_events row
// (no more synthesizing "ack:<id>"/"reenable:<id>").
func (s *Service) appendRecoveryAudit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, auditID, action string, data map[string]string) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	principalSum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	event, err := s.audit.AppendTx(ctx, tx, audit.Event{
		ID: auditID, TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(principalSum[:]),
		Action: action, Resource: auditResource, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: "", Payload: payload,
	})
	if err != nil {
		return ErrUnavailable
	}
	if event.ID != auditID {
		return ErrUnavailable // defensive: AppendTx must honor a pre-set id
	}
	return nil
}

func (s *Service) addRecoveryEvent(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, eventType, subject string, data map[string]string) error {
	id, err := NewID()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey + ":" + eventType,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		if strings.Contains(err.Error(), "SQLSTATE 23505") {
			return ErrConflict
		}
		return ErrUnavailable
	}
	return nil
}

// pathID extracts the {id} wildcard from a request routed by one of this file's patterns.
func pathID(r *http.Request) string { return r.PathValue("id") }

// recoveryHandler wraps a read/mutate call that needs only the path id (view, acknowledge)
// with the same span/error-mapping convention as http.go's engage handler.
func recoveryHandler(spanName string, call func(context.Context, string) (KillRecoveryViewV1, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), spanName)
		defer span.End()
		view, err := call(ctx, pathID(r))
		if err != nil {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		span.SetAttributes(attribute.String("kill.scope", string(view.Scope)))
		writeJSON(w, http.StatusOK, view)
	})
}

// ackHandler decodes the closed, empty AcknowledgeInput body (a malformed or non-empty
// body is 400, matching the codebase's presence-checked decode() convention) before
// calling Acknowledge.
func ackHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), "kill.ack")
		defer span.End()
		var in AcknowledgeInput
		if err := decode(r, &in); err != nil {
			span.SetStatus(codes.Error, "invalid")
			writeError(w, r, err)
			return
		}
		view, err := svc.Acknowledge(ctx, pathID(r))
		if err != nil {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		span.SetAttributes(attribute.String("kill.scope", string(view.Scope)))
		writeJSON(w, http.StatusOK, view)
	})
}

func reenableHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), "kill.reenable")
		defer span.End()
		var in ReenableInput
		if err := decode(r, &in); err != nil {
			span.SetStatus(codes.Error, "invalid")
			writeError(w, r, err)
			return
		}
		view, created, err := svc.Reenable(ctx, pathID(r), in)
		if err != nil {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		span.SetAttributes(attribute.String("kill.scope", string(view.Scope)), attribute.Bool("kill.reenable_replayed", !created))
		writeJSON(w, http.StatusOK, view)
	})
}
