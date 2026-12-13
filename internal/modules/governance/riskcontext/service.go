package riskcontext

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// capability is the base action of risk context: proposing and reading (rbac.matrix.v2 agent.manage).
	capability = rbac.AgentManage
	// approveAction approves a proposal (agent-owner does not hold it).
	approveAction = rbac.RiskContextApprove
	// rejectAction rejects: admin and operator anywhere; an agent-owner only a trust proposal of an
	// agent binding.Covers admits (decide). A blast-radius proposal names a tool, which no agent set holds.
	rejectAction = rbac.RiskContextReject

	eventSource  = "urn:pingalert:agentguard:agp:risk-context"
	eventSchema  = "https://schemas.agentguard.pingalert.io/v1/agp.risk.context.json"
	auditRes     = "risk_context"
	keyNamespace = "riskcontext:"

	actionPropose = "agp.risk.context.propose"
	actionApprove = "agp.risk.context.approve"
	actionReject  = "agp.risk.context.reject"
	actionExpire  = "agp.risk.context.expire"
)

// Option configures a Service.
type Option func(*Service)

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithIDs overrides the proposal ID source (tests).
func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.identity entitlement check; without it every route is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

func withStore(st store) Option { return func(s *Service) { s.store = st } }

// Service is the two-person (maker-checker) risk-context API.
type Service struct {
	store store
	now   func() time.Time
	ids   func() (string, error)
	pack  func(context.Context) bool
}

// NewService serves the API over db (the tenant-bound application role).
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{store: pgStore{db: db}, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize refuses before any database access: pack (404), identity (401), human
// principal (403), RBAC (403) and, for a create, the Idempotency-Key (400).
func (s *Service) authorize(ctx context.Context, action string, needKey bool) (tenancy.Scope, Actor, error) {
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
	if actor.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return tenancy.Scope{}, Actor{}, reasonErr(ErrForbidden, ReasonHumanOnly)
	}
	if !rbac.Allowed(actor.Role, action) && !rbac.AllowedScoped(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if needKey && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// requestHash binds an Idempotency-Key to one request by one authenticated principal: the
// same key with another body, or from another principal, is 409 (F30).
func requestHash(principal string, in ProposalInput) string {
	raw, _ := json.Marshal(map[string]any{"kind": in.Kind, "subject": in.Subject.key(in.Kind), "value": in.Value,
		"base_revision": in.BaseRevision, "principal": strings.ToLower(principal)})
	sum := sha256.Sum256(append([]byte("ent-harness/risk-context/proposal/v1:"), raw...))
	return hex.EncodeToString(sum[:])
}

func digest(v string) string {
	sum := sha256.Sum256([]byte("ent-harness/risk-context/subject/v1:" + v))
	return hex.EncodeToString(sum[:])
}

// Propose records a pending proposal for a registered subject (201). A replay of the same
// key, body and principal returns the original response; anything else under the key is 409.
func (s *Service) Propose(ctx context.Context, in ProposalInput) (Proposal, error) {
	scope, actor, err := s.authorize(ctx, capability, true)
	if err != nil {
		return Proposal{}, err
	}
	if err = validateProposal(in); err != nil {
		return Proposal{}, err
	}
	hash := requestHash(actor.PrincipalID, in)
	key := keyNamespace + actor.IdempotencyKey
	var out Proposal
	err = s.store.inTx(ctx, true, func(tx txStore) error {
		if err := tx.lock(ctx, scope.TenantID+":riskcontext:key:"+key); err != nil {
			return err
		}
		ev, found, err := tx.eventForKey(ctx, key)
		if err != nil {
			return err
		}
		if found {
			if ev.Type != EventProposed || ev.Hash != hash {
				return reasonErr(ErrConflict, ReasonKeyReuse)
			}
			row, err := tx.proposalByID(ctx, ev.Subject, false)
			if err != nil {
				return ErrUnavailable
			}
			// The original response: the proposal as it was created.
			row.State, row.DecidedBy, row.DecidedAt = StatePending, "", nil
			out, err = row.view()
			return err
		}
		exists, err := tx.subjectExists(ctx, in.Kind, in.Subject)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		id, err := s.ids()
		if err != nil || !validUUID(id) {
			return ErrUnavailable
		}
		now := s.clock()
		row := proposalRow{ID: id, Kind: in.Kind, Subject: in.Subject.key(in.Kind), Value: in.Value, BaseRevision: in.BaseRevision,
			State: StatePending, ProposedBy: actor.PrincipalID, CreatedAt: now, ExpiresAt: now.Add(ProposalTTL)}
		if err = tx.insertProposal(ctx, scope.TenantID, row); err != nil {
			return err
		}
		data := s.data(row)
		data["request_sha256"] = hash
		if err = s.emit(ctx, tx, scope, actor, now, actionPropose, "success", id, EventProposed, key, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// Approve applies a pending proposal (200): the approver differs from the proposer (403
// self_approval), the proposal is pending (412) and younger than ProposalTTL (412, recorded
// as expired), and base_revision equals the subject's current revision (409). The value,
// the decision, the audit row and agp.risk.context.changed commit together.
func (s *Service) Approve(ctx context.Context, id string) (Proposal, error) {
	return s.decide(ctx, id, StateApproved)
}

// Reject closes a pending proposal without changing any value (200).
func (s *Service) Reject(ctx context.Context, id string) (Proposal, error) {
	return s.decide(ctx, id, StateRejected)
}

func (s *Service) decide(ctx context.Context, id, state string) (Proposal, error) {
	// Approving needs riskcontext.approve. Rejecting needs riskcontext.reject, which an agent-owner
	// holds only on a trust proposal of an agent it covers, checked once the row is read. Any
	// other state gets the stricter action.
	var (
		scope tenancy.Scope
		actor Actor
		err   error
	)
	if state == StateRejected {
		scope, actor, err = s.authorize(ctx, rejectAction, false)
	} else {
		scope, actor, err = s.authorize(ctx, approveAction, false)
	}
	if err != nil {
		return Proposal{}, err
	}
	if !validUUID(id) {
		return Proposal{}, ErrNotFound
	}
	var out Proposal
	err = s.store.inTx(ctx, true, func(tx txStore) error {
		row, err := tx.proposalByID(ctx, id, true)
		if err != nil {
			return err
		}
		subject, err := parseSubjectKey(row.Kind, row.Subject)
		if err != nil {
			return err
		}
		// a scoped rejecter (rbac.AllowedScoped) acts only on a trust proposal of an agent it covers.
		if state == StateRejected && !rbac.Allowed(actor.Role, rejectAction) {
			covered, err := tx.covers(ctx, scope.TenantID, actor.PrincipalID, actor.Role, row.Kind, subject)
			if err != nil {
				return err
			}
			if !covered {
				return ErrForbidden
			}
		}
		if state == StateApproved && row.ProposedBy == actor.PrincipalID {
			return reasonErr(ErrForbidden, ReasonSelfApproval)
		}
		if row.State != StatePending {
			return reasonErr(ErrPrecondition, ReasonNotPending)
		}
		now := s.clock()
		if !now.Before(row.ExpiresAt) {
			if err = tx.decide(ctx, id, StateExpired, "", now); err != nil {
				return err
			}
			row.State, row.DecidedAt = StateExpired, &now
			if err = s.emit(ctx, tx, scope, actor, now, actionExpire, "expired", id, EventExpired, keyNamespace+"expire:"+id, s.data(row)); err != nil {
				return err
			}
			return &keepError{err: reasonErr(ErrPrecondition, ReasonExpired)}
		}
		action, event, outcome := actionReject, EventRejected, "rejected"
		if state == StateApproved {
			action, event, outcome = actionApprove, EventChanged, "approved"
			if err = tx.lock(ctx, scope.TenantID+":riskcontext:subject:"+row.Kind+":"+row.Subject); err != nil {
				return err
			}
			exists, err := tx.subjectExists(ctx, row.Kind, subject)
			if err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			current, err := tx.currentRevision(ctx, row.Kind, subject)
			if err != nil {
				return err
			}
			if current != row.BaseRevision {
				return reasonErr(ErrConflict, ReasonRevisionConflict)
			}
			if err = tx.writeValue(ctx, scope.TenantID, row.Kind, subject, row.Value, current+1, row.ProposedBy, actor.PrincipalID, now); err != nil {
				return err
			}
		}
		if err = tx.decide(ctx, id, state, actor.PrincipalID, now); err != nil {
			return err
		}
		row.State, row.DecidedBy, row.DecidedAt = state, actor.PrincipalID, &now
		data := s.data(row)
		if state == StateApproved {
			data["revision"] = strconv.Itoa(row.BaseRevision + 1)
		}
		if err = s.emit(ctx, tx, scope, actor, now, action, outcome, id, event, keyNamespace+state+":"+id, data); err != nil {
			return err
		}
		out, err = row.view()
		return err
	})
	return out, err
}

// AgentTrust reads the current trust of one agent; none (or another tenant's) is 404.
func (s *Service) AgentTrust(ctx context.Context, agentID string) (AgentTrust, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return AgentTrust{}, err
	}
	if !validUUID(agentID) {
		return AgentTrust{}, ErrNotFound
	}
	var out AgentTrust
	err := s.store.inTx(ctx, false, func(tx txStore) error {
		var err error
		out, err = tx.agentTrust(ctx, agentID)
		return err
	})
	return out, err
}

// ToolBlast reads the current blast radius of one tool version; none is 404.
func (s *Service) ToolBlast(ctx context.Context, name string, version int) (ToolBlast, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return ToolBlast{}, err
	}
	if !ValidToolName(name) || version < 1 {
		return ToolBlast{}, ErrNotFound
	}
	var out ToolBlast
	err := s.store.inTx(ctx, false, func(tx txStore) error {
		var err error
		out, err = tx.toolBlast(ctx, name, version)
		return err
	})
	return out, err
}

// data is the string-only event and audit payload of a proposal. It never carries tenant
// or principal identifiers; an agent subject is carried as a digest.
func (s *Service) data(row proposalRow) map[string]string {
	data := map[string]string{"kind": row.Kind, "value": strconv.Itoa(row.Value), "base_revision": strconv.Itoa(row.BaseRevision),
		"state": row.State, "subject_sha256": digest(row.Subject)}
	if row.Kind == KindBlast {
		if subject, err := parseSubjectKey(row.Kind, row.Subject); err == nil {
			data["tool_name"], data["tool_version"] = subject.Tool.ToolName, strconv.Itoa(subject.Tool.ToolVersion)
		}
	}
	return data
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
func (s *Service) emit(ctx context.Context, tx txStore, scope tenancy.Scope, actor Actor, now time.Time, action, outcome, subject, eventType, key string, data map[string]string) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	row := audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]), Action: action,
		Resource: auditRes, Outcome: outcome, RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload}
	id, err := types.NewUUIDv7()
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
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject, Time: now.Format(time.RFC3339Nano),
		Datacontenttype: "application/json", Dataschema: eventSchema, Tenantid: scope.TenantID, Idempotencykey: key,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	return tx.emit(ctx, row, event)
}
