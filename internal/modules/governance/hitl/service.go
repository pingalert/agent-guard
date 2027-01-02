package hitl

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/secretscan"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource = "urn:pingalert:agentguard:agp:approvals"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/approval-event.json"

	// Event types. policy.denied is the spec's deny event; its subject is the agent run
	// (the P0 payload guard rejects UUIDs inside event data).
	EventRequested    = "agp.approval.requested"
	EventApproved     = "agp.approval.approved"
	EventPolicyDenied = "policy.denied"
	EventExpired      = "agp.approval.expired"
	EventIssued       = "agp.approval.issued"
	EventResumed      = "agp.approval.resumed"
	// EventCoApproved records a second approver of a high-consequence call.
	EventCoApproved = "agp.approval.co-approved"

	// capability is the base action of approval requests (rbac.matrix.v2 agent.manage): a person
	// files one, and reads requests, their arguments and results; the envelopes name it.
	capability = rbac.AgentManage
	// actionDecide approves and co-approves (agent-owner does not hold it).
	actionDecide = rbac.ApprovalDecide
	// actionDeny denies: admin and operator anywhere in the tenant; an agent-owner only a request
	// whose agent binding.Covers admits (decideHTTP).
	actionDeny      = rbac.ApprovalDeny
	envelopePurpose = "agp.approval"
	resourceKind    = "approval_request"

	// DefaultTimeout is how long a request waits for a decision.
	DefaultTimeout = 24 * time.Hour
	// TokenHeader carries the one-shot token to the Tool Gateway (toolgw.ApprovalTokenHeader).
	TokenHeader = "X-Ent-Hitl-Capability-Token" // #nosec G101 -- HTTP header name, not a credential

	denyReason          = "hitl_denied"
	maxBreakdownFactors = 16
	agentRunLabel       = "agent_run_id"
	// servicePrincipal is the fixed principal of workflow-originated transitions.
	servicePrincipal = "00000000-0000-7000-8000-000000004171"
)

// Workflows starts and signals the Temporal wait (internal/exec/temporal/hitl Client).
type Workflows interface {
	StartApproval(ctx context.Context, tenantID, approvalID string, timeout time.Duration) error
	SignalApproval(ctx context.Context, tenantID, approvalID, decision string) error
}

// Gateway resumes an approved call at the Tool Gateway with the one-shot token and
// returns the gateway HTTP status.
type Gateway interface {
	Invoke(ctx context.Context, tenantID string, invocation []byte, token string) (int, error)
}

// Option configures a Service.
type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.identity AND exec.temporal entitlement check; without it every
// HTTP call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithObjects supplies the P0 ObjectStore holding the refused invocation.
func WithObjects(store object.ObjectStore) Option { return func(s *Service) { s.objects = store } }

// WithWorkflows supplies the Temporal wait.
func WithWorkflows(w Workflows) Option { return func(s *Service) { s.workflows = w } }

// WithTokens supplies the capability token minter.
func WithTokens(t *Tokens) Option { return func(s *Service) { s.tokens = t } }

// WithGateway supplies the Tool Gateway client used on resume.
func WithGateway(g Gateway) Option { return func(s *Service) { s.gateway = g } }

// WithTimeout sets the decision window (1s..7d, whole seconds).
func WithTimeout(d time.Duration) Option { return func(s *Service) { s.timeout = d } }

func WithLogger(l *slog.Logger) Option { return func(s *Service) { s.logger = l } }

// WithConsequence supplies the Tool Gateway's high_consequence read: the operator-declared flag
// of one tool version, true for a version without one, and an error when it cannot be read. The
// views take an error as true, as the gateway does; a decision that needs the flag answers 503.
// Without it (or with nil) every view's high_consequence is null and its co_approvals_needed is 0.
func WithConsequence(read func(ctx context.Context, tenantID, capability string, toolVersion int) (bool, error)) Option {
	return func(s *Service) { s.consequence = read }
}

// Service owns ApprovalRequest state. HTTP handlers never wait on humans: create starts
// the Temporal wait and returns; approve/deny commit the decision and signal the wait.
type Service struct {
	db        *sql.DB
	now       func() time.Time
	ids       func() (string, error)
	pack      func(context.Context) bool
	objects   object.ObjectStore
	workflows Workflows
	tokens    *Tokens
	gateway   Gateway
	timeout   time.Duration
	logger    *slog.Logger
	audit     audit.AuditWriter
	outbox    events.OutboxWriter
	// scorer recomputes the risk score of an agent's filed invocation (agent.go).
	scorer RiskScorer
	// kill is the shared kill guard Create and ResumeApproval check (kill.go).
	kill *kill.Guard
	// cascadePage overrides cascadePageSize for this service (WithCascadePageSize; 0: the default).
	cascadePage int
	// consequence is the high_consequence read of the views and the decision (WithConsequence; nil: null).
	consequence func(ctx context.Context, tenantID, capability string, toolVersion int) (bool, error)
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7, timeout: DefaultTimeout, logger: slog.Default()}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// highConsequence is the consequence flag of one tool version for a view (true when it cannot be read), or nil
// without a source.
func (s *Service) highConsequence(ctx context.Context, tenantID, capability string, toolVersion int) *bool {
	if s.consequence == nil {
		return nil
	}
	high, err := s.consequence(ctx, tenantID, capability, toolVersion)
	high = high || err != nil
	return &high
}

// view fills the held-call facts of one answer, in the answer's own tenant-bound transaction
// and before it commits. A read that fails is ErrUnavailable and nothing of the answer commits.
func (s *Service) view(ctx context.Context, tx *sql.Tx, r ApprovalRequest) (ApprovalRequest, error) {
	views, err := s.views(ctx, tx, []ApprovalRequest{r})
	if err != nil {
		return ApprovalRequest{}, err
	}
	return views[0], nil
}

// views is view for each item, with a constant number of reads: one batched read per kind of
// fact (viewFactsOf) and one consequence read per distinct tool version. A failed read is logged
// as hitl.view_read_failed with its step and no ids, and is ErrUnavailable.
func (s *Service) views(ctx context.Context, tx *sql.Tx, items []ApprovalRequest) ([]ApprovalRequest, error) {
	type toolKey struct {
		capability string
		version    int
	}
	highs := map[toolKey]*bool{}
	flags := make([]*bool, len(items))
	needOwners := map[string]bool{}
	for i, r := range items {
		key := toolKey{r.Capability, r.ToolVersion}
		high, seen := highs[key]
		if !seen {
			high = s.highConsequence(ctx, r.TenantID, r.Capability, r.ToolVersion)
			highs[key] = high
		}
		flags[i] = high
		if high != nil && *high {
			needOwners[r.ID] = true
		}
	}
	facts, step, err := viewFactsOf(ctx, tx, items, needOwners)
	if err != nil {
		s.logger.WarnContext(ctx, "hitl.view_read_failed", "step", step)
		return nil, ErrUnavailable
	}
	out := make([]ApprovalRequest, 0, len(items))
	for i, r := range items {
		out = append(out, withView(r, facts[r.ID], flags[i]))
	}
	return out, nil
}

func validTimeout(d time.Duration) bool {
	return d >= time.Second && d <= 7*24*time.Hour && d%time.Second == 0
}

// authorize denies before any side effect: pack, identity, RBAC and key checks run before
// the database is reached. An agent principal is refused: only the routes that call
// authorizeAs with agentAllowed admit one.
func (s *Service) authorize(ctx context.Context, action string, write bool) (tenancy.Scope, Actor, error) {
	return s.authorizeAs(ctx, action, write, false)
}

// authorizeAs is authorize for a route that an agent may call for its own approval
// (agentAllowed: create, get and result). An agent is never authorized by its role: it is
// admitted here by the route alone, and each such route then binds it to the requester.
func (s *Service) authorizeAs(ctx context.Context, action string, write, agentAllowed bool) (tenancy.Scope, Actor, error) {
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
	if actor.agent() {
		if !agentAllowed {
			return tenancy.Scope{}, Actor{}, ErrForbidden
		}
	} else if !rbac.Allowed(actor.Role, action) && !rbac.AllowedScoped(actor.Role, action) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) || strings.HasPrefix(actor.IdempotencyKey, "hitl-")) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	if write && (s.workflows == nil || !validTimeout(s.timeout)) {
		return tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	return scope, actor, nil
}

func (s *Service) begin(ctx context.Context, write bool, lockKey string) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	if lockKey != "" {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", lockKey); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// normalized is the validated create request.
type normalized struct {
	invocation []byte // canonical {envelope, tool_version, arguments}
	envelope   *platformv1.ActionEnvelopeV1
	argsSHA    string
	agentRun   string
	// runChecked and runFound: the create path has already read the run row (agentCreateGuard), so it is not read twice.
	runChecked, runFound bool
	env                  string
	toolVer              int
	riskScore            int
	breakdown            []RiskFactor
	// recomputed: riskScore and breakdown are the platform's recompute, not the filed values
	// (an agent requester, agent.go).
	recomputed bool
}

func canonicalEnvironment(env string) string {
	if env == "prod" {
		return "prod-saas"
	}
	return env
}

func validateCreate(in CreateInput, scope tenancy.Scope, actor Actor) (normalized, error) {
	if in.Invocation == nil || in.RiskScore == nil || in.RiskBreakdown == nil {
		return normalized{}, ErrInvalid
	}
	inv := *in.Invocation
	if len(inv.Envelope) == 0 || string(inv.Envelope) == "null" || inv.ToolVersion == nil || *inv.ToolVersion < 1 ||
		len(inv.Arguments) == 0 || (inv.DryRun != nil && *inv.DryRun) {
		return normalized{}, ErrInvalid
	}
	env, err := contracts.ParseActionEnvelopeJSON(inv.Envelope)
	if err != nil {
		return normalized{}, ErrInvalid
	}
	n := normalized{envelope: env, toolVer: *inv.ToolVersion, riskScore: *in.RiskScore, breakdown: *in.RiskBreakdown,
		env: canonicalEnvironment(env.GetEnvironment()), agentRun: env.GetLabels()[agentRunLabel]}
	if env.GetTenantId() != scope.TenantID || !capabilityName.MatchString(env.GetCapability()) || len(env.GetCapability()) > 128 ||
		!validEnvironment(n.env) || !resourceType.MatchString(env.GetResource().GetType()) ||
		!types.Valid(types.PrincipalID(env.GetResource().GetId())) || !types.Valid(types.PrincipalID(n.agentRun)) {
		return normalized{}, ErrInvalid
	}
	if rejectSecretShapedIdentity(env.GetCapability(), env.GetResource().GetType()) {
		return normalized{}, ErrInvalid
	}
	if n.riskScore < 0 || n.riskScore > 100 || len(n.breakdown) > maxBreakdownFactors {
		return normalized{}, ErrInvalid
	}
	for _, f := range n.breakdown {
		if !factorName.MatchString(f.Factor) || f.Points < -100 || f.Points > 100 {
			return normalized{}, ErrInvalid
		}
	}
	if n.argsSHA, err = ArgumentsDigest(inv.Arguments); err != nil {
		return normalized{}, ErrInvalid
	}
	// Only the refused principal itself may ask for approval of its own call.
	if env.GetPrincipal().GetId() != actor.PrincipalID {
		return normalized{}, ErrForbidden
	}
	// And only as what it was authenticated as: every requester's envelope carries the
	// caller's own principal type (agent.go, requesterPrincipalType). A person cannot file an
	// AGENT-typed envelope for their own id, nor an agent a USER-typed one.
	if env.GetPrincipal().GetType() != requesterPrincipalType(actor) {
		return normalized{}, ErrForbidden
	}
	var compact bytes.Buffer
	if err = json.Compact(&compact, inv.Arguments); err != nil {
		return normalized{}, ErrInvalid
	}
	n.invocation, err = json.Marshal(map[string]any{"envelope": json.RawMessage(inv.Envelope), "tool_version": n.toolVer,
		"arguments": json.RawMessage(compact.Bytes())})
	if err != nil {
		return normalized{}, ErrInvalid
	}
	return n, nil
}

// requestHash binds an idempotency key to the exact request by one authenticated
// principal: a replay with a different body is 409, and another principal reusing the
// key is a different request (409), never a replay of the first principal's mutation
// (as A1 F26/F30 did for the review and gold exports).
func requestHash(operation, principalID string, body any) string {
	raw, _ := json.Marshal(map[string]any{"domain": "ent-harness/hitl/request/v2", "op": operation,
		"principal": strings.ToLower(principalID), "body": body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// replay resolves a committed mutation for the actor's key: (true, nil) replays, a key
// used for another operation or body conflicts.
func replay(ctx context.Context, tx *sql.Tx, key, eventType, hash string) (bool, error) {
	gotType, gotHash, found, err := eventForKey(ctx, tx, key)
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return false, nil
	}
	if gotType != eventType || gotHash != hash {
		return false, ErrConflict
	}
	return true, nil
}

// ReasonIdempotencyConflict is the reason of the denied audit row an idempotency conflict
// writes (as the A1 export modules' idempotency_conflict).
const ReasonIdempotencyConflict = "idempotency_conflict"

// conflict records an idempotency conflict and returns ErrConflict (409): a key already used
// for another operation or body, or by another principal (requestHash). The mutation's
// transaction is rolled back first, so nothing of it commits; the denied audit row (the
// mutation's action, outcome denied, reason idempotency_conflict and the operation, strings
// only, no id) is appended in a transaction of its own, with no CloudEvent. A conflict that
// cannot be audited is ErrUnavailable (503), never an unaudited 409.
func (s *Service) conflict(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, action, operation string) error {
	_ = tx.Rollback()
	atx, err := s.begin(ctx, true, "")
	if err != nil {
		return ErrUnavailable
	}
	defer atx.Rollback()
	auditActor := "service:hitl-workflow"
	if actor.PrincipalID != servicePrincipal {
		sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
		auditActor = "principal:" + hex.EncodeToString(sum[:])
	}
	payload, err := json.Marshal(map[string]string{"reason": ReasonIdempotencyConflict, "operation": operation})
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, atx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: s.clock(), Actor: auditActor, Action: action, Resource: resourceKind, Outcome: "denied",
		RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if err = commit(atx); err != nil {
		return err
	}
	return ErrConflict
}

// Create records the ApprovalRequest for one refused invoke, stores the invocation in
// the ObjectStore and starts the Temporal wait; it never waits for the decision.
func (s *Service) Create(ctx context.Context, in CreateInput) (ApprovalRequest, error) {
	scope, actor, err := s.authorizeAs(ctx, capability, true, true)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if s.objects == nil {
		return ApprovalRequest{}, ErrUnavailable
	}
	n, err := validateCreate(in, scope, actor)
	if err != nil {
		return ApprovalRequest{}, err
	}
	// a killed requester's call is refused before anything is stored: no replay, no object, no
	// row and no wait.
	if err = s.killCheck(ctx, killSubject(scope.TenantID, n.envelope)); err != nil {
		return ApprovalRequest{}, err
	}
	hash := requestHash("create", actor.PrincipalID, in)
	tx, err := s.begin(ctx, true, scope.TenantID+":hitl:"+actor.IdempotencyKey)
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer tx.Rollback()
	if done, err := replay(ctx, tx, actor.IdempotencyKey, EventRequested, hash); err != nil || done {
		if errors.Is(err, ErrConflict) {
			return ApprovalRequest{}, s.conflict(ctx, tx, scope, actor, "agp.approval.request", "create")
		}
		if err != nil {
			return ApprovalRequest{}, err
		}
		stored, err := rowByKey(ctx, tx, actor.IdempotencyKey)
		if err != nil {
			return ApprovalRequest{}, storeErr(err)
		}
		answer, err := s.view(ctx, tx, stored.ApprovalRequest)
		if err != nil {
			return ApprovalRequest{}, err
		}
		return viewFor(actor, answer), commit(tx)
	}
	// The filed score is what the audit row reports; for an agent the row stores the recompute.
	reported := n.riskScore
	if n, err = s.agentCreateGuard(ctx, tx, scope, actor, n); err != nil {
		return ApprovalRequest{}, err
	}
	// fail closed on a run id with no row (tenant RLS applies), for every requester, before anything is written.
	if !n.runChecked {
		if n.runFound, err = runExists(ctx, tx, n.agentRun); err != nil {
			return ApprovalRequest{}, ErrUnavailable
		}
		n.runChecked = true
	}
	if !n.runFound {
		return ApprovalRequest{}, errRunNotFound
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return ApprovalRequest{}, ErrUnavailable
	}
	relative := "hitl/approvals/" + id + "/invocation.json"
	argsRef, err := object.TenantKey(scope.TenantID, relative)
	if err != nil {
		return ApprovalRequest{}, ErrUnavailable
	}
	sum := sha256.Sum256(n.invocation)
	// The object's label (reported back by Get and checked by the arguments withhold gate,
	//) is the envelope's first classification, canonical; a value that is not a known
	// level is recorded as "unknown", which the gate withholds as the envelope's own value would.
	classification := "internal"
	if c := n.envelope.GetClassification(); len(c) > 0 {
		classification = "unknown"
		if level, err := taint.ParseClassification(c[0]); err == nil {
			classification = string(level)
		}
	}
	if err = s.objects.Put(object.ObjectRef{TenantID: scope.TenantID, Key: relative, SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(n.invocation)), Classification: classification, Encryption: "AES256"}, n.invocation); err != nil {
		return ApprovalRequest{}, ErrUnavailable
	}
	now := s.clock()
	r := row{ApprovalRequest: ApprovalRequest{
		ID: id, TenantID: scope.TenantID, Kind: KindToolInvoke, AgentRunID: n.agentRun, Capability: n.envelope.GetCapability(),
		ToolVersion: n.toolVer, Resource: Resource{Type: n.envelope.GetResource().GetType(), ID: n.envelope.GetResource().GetId()},
		Environment: n.env, ArgsRef: argsRef, ArgsSHA256: n.argsSHA, RiskScore: n.riskScore, RiskBreakdown: n.breakdown,
		State: StatePending, RequesterPrincipalID: actor.PrincipalID, CreatedAt: now, ExpiresAt: now.Add(s.timeout),
		TokenState: TokenNone, ResumeState: ResumeWaiting,
	}, requesterType: principalTypeName(requesterPrincipalType(actor))}
	// bind the run at creation, so the run_ended check does not depend on a later lookup finding the row.
	// The run is bound because it exists: the create path refuses a run id with no row (errRunNotFound), so only a
	// row filed before governance 0030 keeps run_bound false.
	r.runBound = true
	if r.RiskBreakdown == nil {
		r.RiskBreakdown = []RiskFactor{}
	}
	if err = insertRow(ctx, tx, r, actor.IdempotencyKey, hash); err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	data := requestData(r.ApprovalRequest)
	data["request_sha256"], data["reported_score"] = hash, strconv.Itoa(reported)
	if n.recomputed {
		data["recomputed_score"] = strconv.Itoa(r.RiskScore)
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.request", id, id, EventRequested, data); err != nil {
		return ApprovalRequest{}, err
	}
	answer, err := s.view(ctx, tx, r.ApprovalRequest)
	if err != nil {
		return ApprovalRequest{}, err
	}
	// Start the wait inside the transaction window: a request that cannot be waited on is
	// never committed. A start whose commit then fails finds no row and ends as missing.
	if err = s.workflows.StartApproval(ctx, scope.TenantID, id, s.timeout); err != nil {
		return ApprovalRequest{}, ErrUnavailable
	}
	return viewFor(actor, answer), commit(tx)
}

// Get returns one request. An agent sees only a request it filed: another agent's is the
// same 404 as a missing one or another tenant's.
func (s *Service) Get(ctx context.Context, id string) (ApprovalRequest, error) {
	_, actor, err := s.authorizeAs(ctx, capability, false, true)
	if err != nil {
		return ApprovalRequest{}, err
	}
	tx, err := s.begin(ctx, false, "")
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	if !visibleTo(actor, r) {
		return ApprovalRequest{}, ErrNotFound
	}
	answer, err := s.view(ctx, tx, r.ApprovalRequest)
	if err != nil {
		return ApprovalRequest{}, err
	}
	return viewFor(actor, answer), commit(tx)
}

// List is the inbox: every request of the tenant (optionally one state), oldest first.
func (s *Service) List(ctx context.Context, state string) ([]ApprovalRequest, error) {
	if _, _, err := s.authorize(ctx, capability, false); err != nil {
		return nil, err
	}
	switch state {
	case "", StatePending, StateApproved, StateDenied, StateExpired:
	default:
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false, "")
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := listRows(ctx, tx, state)
	if err != nil {
		return nil, ErrUnavailable
	}
	if items, err = s.views(ctx, tx, items); err != nil {
		return nil, err
	}
	return items, commit(tx)
}

// Approve records a human approval (pending -> approved) and signals the wait, which
// resumes the call. It does not resume inline.
func (s *Service) Approve(ctx context.Context, id string) (ApprovalRequest, error) {
	return s.decideHTTP(ctx, id, DecisionApprove, "")
}

// ApproveWithReason is Approve with the approver's optional free-text reason, recorded
// as decision_reason on the audit row. An invalid reason is ErrInvalid.
func (s *Service) ApproveWithReason(ctx context.Context, id, reason string) (ApprovalRequest, error) {
	return s.decideHTTP(ctx, id, DecisionApprove, reason)
}

// DenyWithReason is Deny with the denier's optional free-text reason.
func (s *Service) DenyWithReason(ctx context.Context, id, reason string) (ApprovalRequest, error) {
	return s.decideHTTP(ctx, id, DecisionDeny, reason)
}

// MaxDecisionReason bounds a decision reason, in characters.
const MaxDecisionReason = 500

// validDecisionReason: at most MaxDecisionReason characters, valid UTF-8, no control characters.
func validDecisionReason(reason string) bool {
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > MaxDecisionReason {
		return false
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// redactedReason is the decision reason as the audit row and the outbox event carry it: the same
// credential redaction (the secretscan rule set) the approval arguments go through. The audit
// chain cannot be redacted afterwards, so nothing credential-shaped is ever appended.
func redactedReason(reason string) string {
	clean, _ := secretscan.NewScanner().Redact(reason)
	return clean
}

// Deny records a human denial (pending -> denied) and emits policy.denied in the same
// transaction; nothing is executed.
func (s *Service) Deny(ctx context.Context, id string) (ApprovalRequest, error) {
	return s.decideHTTP(ctx, id, DecisionDeny, "")
}

func (s *Service) decideHTTP(ctx context.Context, id, decision, reason string) (ApprovalRequest, error) {
	// Approving needs approval.decide. Denying needs approval.deny, which an agent-owner holds only on a
	// request of an agent it covers, checked once the row is read. Any other decision gets the
	// stricter action.
	var (
		scope tenancy.Scope
		actor Actor
		err   error
	)
	if decision == DecisionDeny {
		scope, actor, err = s.authorize(ctx, actionDeny, true)
	} else {
		scope, actor, err = s.authorize(ctx, actionDecide, true)
	}
	if err != nil {
		return ApprovalRequest{}, err
	}
	reason = strings.TrimSpace(reason)
	if !validDecisionReason(reason) {
		return ApprovalRequest{}, ErrInvalid
	}
	state, eventType, action := StateApproved, EventApproved, "agp.approval.approve"
	if decision == DecisionDeny {
		state, eventType, action = StateDenied, EventPolicyDenied, "agp.approval.deny"
	}
	var hashBody any = id
	if reason != "" {
		hashBody = map[string]string{"id": id, "reason": reason}
	}
	hash := requestHash(decision, actor.PrincipalID, hashBody)
	tx, err := s.begin(ctx, true, scope.TenantID+":hitl:"+actor.IdempotencyKey)
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer tx.Rollback()
	done, err := replay(ctx, tx, actor.IdempotencyKey, eventType, hash)
	if errors.Is(err, ErrConflict) {
		return ApprovalRequest{}, s.conflict(ctx, tx, scope, actor, action, decision)
	}
	if err != nil {
		return ApprovalRequest{}, err
	}
	r, err := rowByID(ctx, tx, id, !done)
	if err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	// a scoped denier (rbac.AllowedScoped) acts only on a request of an agent it covers, replays included.
	if decision == DecisionDeny && !rbac.Allowed(actor.Role, actionDeny) {
		owners, oerr := agentOwners(ctx, tx, r.TenantID, r.RequesterPrincipalID, r.AgentRunID)
		if oerr != nil {
			return ApprovalRequest{}, ErrUnavailable
		}
		covered, cerr := binding.Covers(ctx, tx, scope.TenantID, actor.PrincipalID, actor.Role, owners.ids)
		if cerr != nil {
			return ApprovalRequest{}, ErrUnavailable
		}
		if !covered {
			return ApprovalRequest{}, ErrForbidden
		}
	}
	if done {
		answer, err := s.view(ctx, tx, r.ApprovalRequest)
		if err != nil {
			return ApprovalRequest{}, err
		}
		return answer, commit(tx)
	}
	// Separation of duties: the principal whose call was refused never decides it.
	if r.RequesterPrincipalID == actor.PrincipalID {
		return ApprovalRequest{}, ErrForbidden
	}
	now := s.clock()
	if r.State != StatePending || !now.Before(r.ExpiresAt) {
		return ApprovalRequest{}, ErrPrecondition
	}
	if decision == DecisionApprove {
		// an approval never outlives its run. A run that has ended (cancelled, failed,
		// orphaned) can no longer have its held call executed: the request expires instead.
		ended, rerr := runEnded(ctx, tx, r.AgentRunID, r.runBound)
		if rerr != nil {
			return ApprovalRequest{}, ErrUnavailable
		}
		if ended {
			if err = decide(ctx, tx, id, StateExpired, "", now); err != nil {
				return ApprovalRequest{}, storeErr(err)
			}
			r.State = StateExpired
			data := requestData(r.ApprovalRequest)
			data["reason"] = ReasonRunEnded
			if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.expire", id, id, EventExpired, data); err != nil {
				return ApprovalRequest{}, err
			}
			if err = commit(tx); err != nil {
				return ApprovalRequest{}, err
			}
			return ApprovalRequest{}, &ResultError{Reason: ReasonRunEnded}
		}
	}
	found := directoryMatch{}
	if decision == DecisionApprove {
		if found, err = approverEntries(ctx, tx, r.TenantID, actor); err != nil {
			return ApprovalRequest{}, s.approverUnread(ctx, actor, "directory")
		}
		// A high-consequence call is not decided by someone whose approval would not count: the request stays pending
		// for another approver.
		if err = s.admitDecision(ctx, tx, r, actor, found); err != nil {
			return ApprovalRequest{}, err
		}
	}
	if err = decide(ctx, tx, id, state, actor.PrincipalID, now); err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	if decision == DecisionApprove {
		if err = recordApprover(ctx, tx, r, actor.PrincipalID, stepApproval, found, now); err != nil {
			return ApprovalRequest{}, s.approverUnread(ctx, actor, "record")
		}
	}
	r.State, r.DeciderPrincipalID, r.DecidedAt = state, &actor.PrincipalID, &now
	data := requestData(r.ApprovalRequest)
	data["request_sha256"] = hash
	if reason != "" {
		data["decision_reason"] = redactedReason(reason)
	}
	subject := id
	if decision == DecisionDeny {
		data["reason"] = denyReason
		subject = r.AgentRunID
	}
	if err = s.emit(ctx, tx, scope, actor, now, action, id, subject, eventType, data); err != nil {
		return ApprovalRequest{}, err
	}
	answer, err := s.view(ctx, tx, r.ApprovalRequest)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if err = commit(tx); err != nil {
		return ApprovalRequest{}, err
	}
	// The decision is committed and canonical; the signal only wakes the wait. If it is
	// lost the deadline reconciles (an approval is still resumed, never auto-approved).
	if err = s.workflows.SignalApproval(ctx, scope.TenantID, id, decision); err != nil {
		s.logger.WarnContext(ctx, "hitl.signal_failed", "capability", r.Capability, "decision", decision)
	}
	return answer, nil
}

// CoApprove records an additional approver of a pending request:
// a high-consequence call needs at least two distinct approvers, the co-approvers plus the
// deciding approver, neither of them the requester nor the agent owner under any of their ids. It
// never decides the request and never resumes anything; the single-decider rule for ordinary calls
// is unchanged. The co-approval is bound to the request's call digest.
func (s *Service) CoApprove(ctx context.Context, id string) (ApprovalRequest, error) {
	scope, actor, err := s.authorize(ctx, actionDecide, true)
	if err != nil {
		return ApprovalRequest{}, err
	}
	hash := requestHash("co-approve", actor.PrincipalID, id)
	tx, err := s.begin(ctx, true, scope.TenantID+":hitl:"+actor.IdempotencyKey)
	if err != nil {
		return ApprovalRequest{}, err
	}
	defer tx.Rollback()
	done, err := replay(ctx, tx, actor.IdempotencyKey, EventCoApproved, hash)
	if errors.Is(err, ErrConflict) {
		return ApprovalRequest{}, s.conflict(ctx, tx, scope, actor, "agp.approval.co-approve", "co-approve")
	}
	if err != nil {
		return ApprovalRequest{}, err
	}
	r, err := rowByID(ctx, tx, id, !done)
	if err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	if done {
		answer, err := s.view(ctx, tx, r.ApprovalRequest)
		if err != nil {
			return ApprovalRequest{}, err
		}
		return answer, commit(tx)
	}
	// Neither the requester nor the agent owner ever counts as an approver.
	if r.RequesterPrincipalID == actor.PrincipalID {
		return ApprovalRequest{}, ErrForbidden
	}
	now := s.clock()
	if r.State != StatePending || !now.Before(r.ExpiresAt) {
		return ApprovalRequest{}, ErrPrecondition
	}
	found, err := approverEntries(ctx, tx, r.TenantID, actor)
	if err != nil {
		return ApprovalRequest{}, s.approverUnread(ctx, actor, "directory")
	}
	if err = s.admit(ctx, tx, r, actor, found); err != nil {
		return ApprovalRequest{}, s.refused(ctx, actor, err)
	}
	digest := CallDigest(r.TenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)
	if err = insertCoApproval(ctx, tx, r.TenantID, r.ID, actor.PrincipalID, digest, actor.IdempotencyKey, now); err != nil {
		return ApprovalRequest{}, storeErr(err)
	}
	if err = recordApprover(ctx, tx, r, actor.PrincipalID, stepCoApproval, found, now); err != nil {
		return ApprovalRequest{}, s.approverUnread(ctx, actor, "record")
	}
	data := requestData(r.ApprovalRequest)
	data["request_sha256"], data["call_digest"] = hash, digest
	if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.co-approve", id, id, EventCoApproved, data); err != nil {
		return ApprovalRequest{}, err
	}
	// The answer is the view with this co-approval in it (read in the same transaction).
	answer, err := s.view(ctx, tx, r.ApprovalRequest)
	if err != nil {
		return ApprovalRequest{}, err
	}
	return answer, commit(tx)
}

// MakerCheckerLookup is the Tool Gateway's server-side two-approver lookup by call digest
// (composed in cmd/tool-gw; internal/exec never imports this package). It reads only the
// gateway's own tenant-bound database: the decision is never taken from caller labels, the
// envelope or any input.
type MakerCheckerLookup struct {
	db      *sql.DB
	timeout time.Duration
	logger  *slog.Logger
}

// MakerCheckerLookupTimeout bounds one lookup; a timeout is absent (deny).
const MakerCheckerLookupTimeout = 500 * time.Millisecond

func NewMakerCheckerLookup(db *sql.DB) *MakerCheckerLookup {
	return &MakerCheckerLookup{db: db, timeout: MakerCheckerLookupTimeout, logger: slog.Default()}
}

// Decision returns MakerCheckerApproved only for an approved HITL request of tenantID whose
// call digest equals callDigest (recomputed from the stored row), whose capability token is
// issued for the resume in flight (so a record is used once), that has not expired, and that
// has at least MinMakerCheckerApprovers distinct qualifying approvers, compared with the agent's
// sponsors under every id recorded for them. Anything else, including any error, is
// MakerCheckerAbsent. A lookup that failed, or that found the approved request and does not
// accept it, is logged as hitl.two_approver_absent with a fixed reason and no ids; a call that
// has no approved request is not logged.
func (l *MakerCheckerLookup) Decision(ctx context.Context, tenantID, callDigest, agentRunID, capability string, toolVersion int, argsSHA256 string, now time.Time) string {
	if l == nil || l.db == nil || ctx == nil || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.PrincipalID(agentRunID)) ||
		len(callDigest) != 64 || CallDigest(tenantID, agentRunID, capability, toolVersion, argsSHA256) != callDigest {
		return MakerCheckerAbsent
	}
	if scope, ok := tenancy.FromContext(ctx); ok && scope.TenantID != tenantID {
		return MakerCheckerAbsent
	}
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return MakerCheckerAbsent
	}
	bound, cancel := context.WithTimeout(bound, l.timeout)
	defer cancel()
	failed := func(step string) string {
		reason := "read_failed"
		if errors.Is(bound.Err(), context.DeadlineExceeded) {
			reason = "timeout"
		}
		l.logger.WarnContext(ctx, "hitl.two_approver_absent", "reason", reason, "step", step)
		return MakerCheckerAbsent
	}
	tx, err := l.db.BeginTx(bound, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return failed("begin")
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(bound, tx); err != nil {
		return failed("begin")
	}
	rows, err := tx.QueryContext(bound, `SELECT id::text, tenant_id::text, agent_run_id::text, capability, tool_version, args_sha256,
		requester_principal_id::text, coalesce(decider_principal_id::text, '') FROM hitl_approval_requests
		WHERE agent_run_id = $1::uuid AND capability = $2 AND tool_version = $3 AND args_sha256 = $4
			AND state = 'approved' AND token_state = 'issued' AND resume_state = 'waiting' AND expires_at > $5`,
		agentRunID, capability, toolVersion, argsSHA256, now.UTC())
	if err != nil {
		return failed("request")
	}
	type candidate struct {
		id, tenant, run, capability, args, requester, decider string
		version                                               int
	}
	var found []candidate
	for rows.Next() {
		var c candidate
		if err = rows.Scan(&c.id, &c.tenant, &c.run, &c.capability, &c.version, &c.args, &c.requester, &c.decider); err != nil {
			_ = rows.Close()
			return failed("request")
		}
		found = append(found, c)
	}
	if rows.Close() != nil || rows.Err() != nil {
		return failed("request")
	}
	reason := ""
	for _, c := range found {
		if c.tenant != tenantID || CallDigest(c.tenant, c.run, c.capability, c.version, c.args) != callDigest {
			continue
		}
		owners, err := agentOwners(bound, tx, c.tenant, c.requester, c.run)
		if err != nil {
			return failed("owners")
		}
		co, err := coApprovers(bound, tx, c.tenant, c.id, callDigest)
		if err != nil {
			return failed("co_approvers")
		}
		who, err := approverIdentities(bound, tx, []string{c.id}, []string{c.tenant})
		if err != nil {
			return failed("approvers")
		}
		others, decider := countedApprovers(c.requester, owners, co, c.decider, who[c.id])
		if makerCheckerSatisfied(c.requester, owners.ids, others, decider) {
			return MakerCheckerApproved
		}
		if reason = "not_enough_approvers"; len(owners.ids) == 0 {
			reason = "no_owner"
		}
	}
	if reason != "" {
		l.logger.WarnContext(ctx, "hitl.two_approver_absent", "reason", reason)
	}
	return MakerCheckerAbsent
}

// requestData is the redacted audit/event payload: strings only, never ids, arguments or
// token material.
func requestData(r ApprovalRequest) map[string]string {
	return map[string]string{
		"state": r.State, "capability": r.Capability, "tool_version": strconv.Itoa(r.ToolVersion), "environment": r.Environment,
		"resource_type": r.Resource.Type, "args_sha256": r.ArgsSHA256, "expires_at": r.ExpiresAt.Format(time.RFC3339Nano),
		"one_shot_state": r.TokenState, "resume_state": r.ResumeState,
	}
}

// envelope derives and validates the ActionEnvelopeV1 for a mutation; its digest binds
// the audit row and event to the authorization input.
func (s *Service) envelope(scope tenancy.Scope, actor Actor, principalType platformv1.PrincipalTypeV1, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	environment := actor.Environment
	if !validEnvironment(environment) {
		environment = "local"
	}
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: principalType},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceKind, Id: resourceID},
		Environment: environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// auditOutcome is the audit row's outcome: a resume that failed is "failed", never success
//; every other row records the action as done.
func auditOutcome(data map[string]string) string {
	if data["outcome"] == ResumeFailed {
		return "failed"
	}
	return "success"
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, action, resourceID, subject, eventType string, data map[string]string) error {
	principalType := callerPrincipalType(actor)
	auditActor := ""
	if actor.PrincipalID == servicePrincipal {
		principalType, auditActor = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "service:hitl-workflow"
	} else if actor.PrincipalID == cascadePrincipal {
		principalType, auditActor = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "service:deprovision-cascade"
	} else if actor.PrincipalID == kill.ContainmentPrincipal {
		principalType, auditActor = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "service:kill-containment"
	} else {
		sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
		auditActor = "principal:" + hex.EncodeToString(sum[:])
	}
	envelopeDigest, err := s.envelope(scope, actor, principalType, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: auditActor,
		Action: action, Resource: resourceKind, Outcome: auditOutcome(data), RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514", "23503":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ---- workflow activities --------------------------------------------------------------

// WorkflowActivities is what internal/exec/temporal/hitl HITLApprovalWorkflow runs (its
// Activities interface has this method set). The tenant is the one the workflow verified
// against its TenantID search attribute; every transition is a compare-and-set with its
// audit row and event in one transaction.
type WorkflowActivities struct {
	Service *Service
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// workflowKey returns a fresh, unguessable idempotency key for one workflow transition
// (hitl-<op>:<128 random bits>). It is never derived from the approval id: the outbox key
// is unique for the whole tenant and the Tool Gateway refuses a replayed key, so a key
// another principal could compute could be pre-occupied to block the transition.
// Retries stay idempotent through the row compare-and-sets, not through the key.
func workflowKey(op string) (string, error) {
	nonce, err := randomHex(16)
	if err != nil {
		return "", ErrUnavailable
	}
	return "hitl-" + op + ":" + nonce, nil
}

// systemScope binds the tenant and the fixed workflow service actor, with a fresh
// workflowKey for the transition op.
func systemScope(ctx context.Context, tenantID, op string) (context.Context, tenancy.Scope, Actor, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrInvalid
	}
	key, err := workflowKey(op)
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, err
	}
	scope, _ := tenancy.FromContext(ctx)
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	trace, err1 := randomHex(16)
	span, err2 := randomHex(8)
	if err1 != nil || err2 != nil || strings.Trim(trace, "0") == "" || strings.Trim(span, "0") == "" {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	return ctx, scope, Actor{PrincipalID: servicePrincipal, Role: "system", RequestID: requestID, TraceID: trace, SpanID: span,
		IdempotencyKey: key, Environment: "local"}, nil
}

// ApprovalState reads the canonical state; a request the tenant cannot see is missing.
func (a WorkflowActivities) ApprovalState(ctx context.Context, tenantID, approvalID string) (string, error) {
	s := a.Service
	ctx, _, _, err := systemScope(ctx, tenantID, "state")
	if err != nil {
		return "", err
	}
	tx, err := s.begin(ctx, false, "")
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, approvalID, false)
	if errors.Is(err, ErrNotFound) {
		return StateMissing, commit(tx)
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return r.State, commit(tx)
}

// ExpireApproval moves pending -> expired at the deadline; a decided request keeps its
// decision (so a committed approval whose signal was lost is still resumed).
func (a WorkflowActivities) ExpireApproval(ctx context.Context, tenantID, approvalID string) (string, error) {
	s := a.Service
	ctx, scope, actor, err := systemScope(ctx, tenantID, "expire")
	if err != nil {
		return "", err
	}
	tx, err := s.begin(ctx, true, "")
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, approvalID, true)
	if errors.Is(err, ErrNotFound) {
		return StateMissing, commit(tx)
	}
	if err != nil {
		return "", ErrUnavailable
	}
	if r.State != StatePending {
		return r.State, commit(tx)
	}
	now := s.clock()
	if err = decide(ctx, tx, approvalID, StateExpired, "", now); err != nil {
		return "", storeErr(err)
	}
	r.State = StateExpired
	if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.expire", approvalID, approvalID, EventExpired, requestData(r.ApprovalRequest)); err != nil {
		return "", err
	}
	return StateExpired, commit(tx)
}

// ResumeApproval mints the one token of an approved request and replays its invocation
// (fresh action id) at the Tool Gateway with that token. It runs at most once per
// request: the token is recorded as issued before the gateway call, and a request whose
// token was already issued is never given another (a crashed resume ends as failed with
// its token revoked). The outcome, and the token's final state, are recorded atomically.
func (a WorkflowActivities) ResumeApproval(ctx context.Context, tenantID, approvalID string) (string, error) {
	s := a.Service
	if s.tokens == nil || s.gateway == nil || s.objects == nil {
		return "", ErrUnavailable
	}
	ctx, scope, actor, err := systemScope(ctx, tenantID, "issue")
	if err != nil {
		return "", err
	}
	tx, err := s.begin(ctx, true, "")
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, approvalID, true)
	if err != nil {
		return "", storeErr(err)
	}
	switch {
	case r.State != StateApproved:
		return ResumeFailed, commit(tx)
	case r.ResumeState != ResumeWaiting:
		return r.ResumeState, commit(tx)
	case r.TokenState != TokenNone:
		// A previous attempt issued the token and did not record its outcome: never
		// re-mint; revoke and fail.
		_ = s.tokens.Revoke(ctx, r.tokenJTI)
		_ = tx.Rollback()
		return ResumeFailed, s.finish(ctx, scope, actor, r, ResumeFailed, 0, resultRecord{})
	}
	call, err := s.resumeInvocation(ctx, r)
	now := s.clock()
	if err == nil {
		// a run that ended after the approval no longer has its call executed.
		ended, rerr := runEnded(ctx, tx, r.AgentRunID, r.runBound)
		if rerr != nil {
			return "", ErrUnavailable
		}
		if ended {
			err = &ResultError{Reason: ReasonRunEnded}
		}
	}
	if err == nil {
		// a killed call is never given its token. The stored envelope is judged as the Tool
		// Gateway would judge the resumed call. A check that cannot decide fails the resume too: the
		// resume runs once, so an error would leave the request approved and waiting for good.
		err = s.killCheck(ctx, call.kill)
	}
	if err != nil {
		if ferr := failResume(ctx, tx, approvalID, now); ferr != nil {
			return "", storeErr(ferr)
		}
		r.ResumeState = ResumeFailed
		data := requestData(r.ApprovalRequest)
		data["outcome"], data["gateway_status"] = ResumeFailed, "0"
		var killed *kill.DeniedError
		switch {
		case errors.As(err, &killed):
			data["reason"], data["kill_id_sha256"] = killed.Reason, kill.IDDigest(killed.KillID)
		case errors.Is(err, errKillUnavailable) || errors.Is(err, errNoKillGuard):
			data["reason"] = ReasonKillUnavailable
		}
		if actor.IdempotencyKey, err = workflowKey("resume"); err != nil {
			return "", err
		}
		if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.resume", approvalID, approvalID, EventResumed, data); err != nil {
			return "", err
		}
		return ResumeFailed, commit(tx)
	}
	token, claims, err := s.tokens.Mint(ctx, approvalID, call.binding)
	if err != nil {
		return "", ErrUnavailable
	}
	if err = issueToken(ctx, tx, approvalID, claims.JTI); err != nil {
		_ = s.tokens.Revoke(ctx, claims.JTI)
		return "", storeErr(err)
	}
	r.TokenState, r.tokenJTI = TokenIssued, claims.JTI
	if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.issue", approvalID, approvalID, EventIssued, requestData(r.ApprovalRequest)); err != nil {
		_ = s.tokens.Revoke(ctx, claims.JTI)
		return "", err
	}
	if err = commit(tx); err != nil {
		_ = s.tokens.Revoke(ctx, claims.JTI)
		return "", err
	}
	response, err := s.resumeAtGateway(ctx, call, token)
	outcome, stored := ResumeResumed, resultRecord{}
	if err != nil || response.Status != http.StatusOK {
		outcome = ResumeFailed
	} else {
		// the output comes back. It is stored before the row says resumed, so a
		// reader that sees resumed finds the result (or its recorded absence).
		stored = s.storeResult(ctx, r, call, response)
	}
	return outcome, s.finish(ctx, scope, actor, r, outcome, response.Status, stored)
}

// finish records the resume outcome; the token ends consumed (the gateway executed with
// it) or revoked (deleted from the store so it can never be used).
func (s *Service) finish(ctx context.Context, scope tenancy.Scope, actor Actor, r row, outcome string, status int, stored resultRecord) error {
	tokenState := TokenConsumed
	if outcome != ResumeResumed {
		tokenState = TokenRevoked
		if err := s.tokens.Revoke(ctx, r.tokenJTI); err != nil {
			s.logger.WarnContext(ctx, "hitl.token_revoke_failed", "capability", r.Capability)
		}
	}
	tx, err := s.begin(ctx, true, "")
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.clock()
	if err = finishResume(ctx, tx, r.ID, outcome, tokenState, now); err != nil {
		return storeErr(err)
	}
	r.ResumeState, r.TokenState = outcome, tokenState
	data := requestData(r.ApprovalRequest)
	data["outcome"], data["gateway_status"] = outcome, strconv.Itoa(status)
	stored.annotate(data)
	if actor.IdempotencyKey, err = workflowKey("resume"); err != nil {
		return err
	}
	if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.resume", r.ID, r.ID, EventResumed, data); err != nil {
		return err
	}
	return commit(tx)
}

// resumeInvocation loads the stored invocation, checks it still matches the approved
// request, and re-issues its envelope with a fresh action id, time and idempotency key. The
// subject of the resumed call (result.go) is the stored envelope's principal in the row's
// tenant, with the row's recorded requester, which was just checked to be that principal.
func (s *Service) resumeInvocation(ctx context.Context, r row) (resumeCall, error) {
	ref, raw, err := s.objects.Get(r.TenantID, r.ArgsRef)
	if err != nil || ref.TenantID != r.TenantID {
		return resumeCall{}, ErrUnavailable
	}
	var inv Invocation
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&inv); err != nil || inv.ToolVersion == nil || *inv.ToolVersion != r.ToolVersion {
		return resumeCall{}, ErrInvalid
	}
	if digest, err := ArgumentsDigest(inv.Arguments); err != nil || digest != r.ArgsSHA256 {
		return resumeCall{}, ErrInvalid
	}
	env, err := contracts.ParseActionEnvelopeJSON(inv.Envelope)
	if err != nil || env.GetTenantId() != r.TenantID || env.GetPrincipal().GetId() != r.RequesterPrincipalID ||
		env.GetCapability() != r.Capability || canonicalEnvironment(env.GetEnvironment()) != r.Environment ||
		env.GetResource().GetType() != r.Resource.Type || env.GetResource().GetId() != r.Resource.ID {
		return resumeCall{}, ErrInvalid
	}
	// Read before the envelope is re-issued: the subject and the reviewer gate come from the
	// stored envelope as it was filed.
	subject := ResumeSubject{TenantID: r.TenantID, PrincipalID: env.GetPrincipal().GetId(), PrincipalType: env.GetPrincipal().GetType(),
		RequesterPrincipalID: r.RequesterPrincipalID, RequesterPrincipalType: r.requesterType}
	classification, reviewerGate := resultClassification(env), resultReviewerGate(env)
	actionID, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(actionID)) {
		return resumeCall{}, ErrUnavailable
	}
	callKey, err := workflowKey("call")
	if err != nil {
		return resumeCall{}, err
	}
	env.ActionId, env.OccurredAt, env.IdempotencyKey = actionID, s.clock().Format(time.RFC3339Nano), callKey
	envelope, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(env)
	if err != nil {
		return resumeCall{}, ErrUnavailable
	}
	invocation, err := json.Marshal(map[string]any{"envelope": json.RawMessage(envelope), "tool_version": r.ToolVersion,
		"arguments": inv.Arguments, "dry_run": false})
	if err != nil {
		return resumeCall{}, ErrUnavailable
	}
	return resumeCall{
		invocation: invocation,
		binding: Binding{
			TenantID: r.TenantID, PrincipalID: r.RequesterPrincipalID, ActionID: actionID, Capability: r.Capability,
			ToolVersion: r.ToolVersion, ResourceType: r.Resource.Type, ResourceID: r.Resource.ID, Environment: r.Environment,
			Arguments: append(json.RawMessage(nil), inv.Arguments...),
		},
		subject: subject, classification: classification, reviewerGate: reviewerGate, kill: killSubject(r.TenantID, env),
	}, nil
}

// ---- Tool Gateway client ------------------------------------------------------------

// HTTPGateway posts a resumed invocation to the Tool Gateway invoke route. The URL is
// fixed configuration (validated by NewHTTPGateway, never request data); Authorize
// attaches the workload credentials the gateway authenticates (required). A subject
// authorizer (WithSubjectAuthorizer, result.go) replaces it for calls made through Resume.
type HTTPGateway struct {
	url       string
	client    *http.Client
	authorize func(*http.Request) error
	subject   func(*http.Request, ResumeSubject) error
}

// NewHTTPGateway accepts only an absolute http(s) URL ending in /v1/tool-gateway/invoke
// without user info, query or fragment.
func NewHTTPGateway(rawURL string, client *http.Client, authorize func(*http.Request) error) (*HTTPGateway, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || !strings.HasSuffix(u.Path, "/v1/tool-gateway/invoke") || authorize == nil {
		return nil, errors.New("hitl: invalid tool gateway configuration")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HTTPGateway{url: u.String(), client: client, authorize: authorize}, nil
}

// Invoke posts the invocation with the configured authorizer and returns the status only.
func (g *HTTPGateway) Invoke(ctx context.Context, _ string, invocation []byte, token string) (int, error) {
	response, err := g.post(ctx, invocation, token, g.authorize)
	return response.Status, err
}

// post sends one resumed call. The response body is read up to maxGatewayResponse bytes; a
// longer one is marked truncated and its remainder discarded (bounded).
func (g *HTTPGateway) post(ctx context.Context, invocation []byte, token string, authorize func(*http.Request) error) (GatewayResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(invocation))
	if err != nil {
		return GatewayResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(TokenHeader, token)
	if err = authorize(req); err != nil {
		return GatewayResponse{}, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return GatewayResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayResponse+1))
	if err != nil {
		// The call was answered: the status stands and the body counts as unreadable.
		return GatewayResponse{Status: resp.StatusCode, Truncated: true}, nil
	}
	if len(body) > maxGatewayResponse {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGatewayResponse))
		return GatewayResponse{Status: resp.StatusCode, Truncated: true}, nil
	}
	return GatewayResponse{Status: resp.StatusCode, Body: body}, nil
}

// ----: the deprovision cascade's approval step -----------------------------
//
// The worker's deprovision activities (internal/modules/governance/deprovision) call
// SettleRequestsPage and CascadeSettlements as the fixed service actor cascadePrincipal. They
// skip authorize (no pack or RBAC check, cancelling is fail-safe) and check their own
// arguments before any database call. No state, event type or audit action is added: a pending
// request is expired, an approved one not yet resumed (no token) has its resume failed; decided
// and co-approved requests are not touched.

const (
	// SettleCancelled: the cascade expired the pending request.
	SettleCancelled = "cancelled"
	// SettleResumeCancelled: the cascade failed the resume of the approved request (no token).
	SettleResumeCancelled = "resume_cancelled"
	// SettleInFlight: the approved request's resume holds a token issued before the cascade read
	// it; it finishes.
	SettleInFlight = "in_flight"
	// ReasonRequesterDeprovisioned is the audit and event reason of a cascade settlement.
	ReasonRequesterDeprovisioned = "requester_deprovisioned"
	// cascadePrincipal is the deprovision cascade's fixed service actor (audit actor
	// service:deprovision-cascade), distinct from the HITL …4171, maker-checker …4172 and executor
	// …4173 actors.
	cascadePrincipal = "00000000-0000-7000-8000-000000004174"
	// nilCursor binds the empty first-page cursor: below every UUIDv7 (Postgres refuses ''::uuid).
	nilCursor = "00000000-0000-0000-0000-000000000000"
)

// cascadePageSize bounds one page (one transaction, one local activity call); tests lower it.
var cascadePageSize = 500

// WithCascadePageSize lowers the deprovision cascade's page size for this service (tests of the
// cascade module, which cannot reach cascadePageSize); n < 1 keeps cascadePageSize.
func WithCascadePageSize(n int) Option { return func(s *Service) { s.cascadePage = n } }

func (s *Service) pageSize() int {
	if s.cascadePage > 0 {
		return s.cascadePage
	}
	return cascadePageSize
}

// CascadePage is one page of the approval step: how many rows of the page carry this cascade's
// settlement, the last id (the next page's cursor) and whether the page was short (done).
type CascadePage struct {
	Settled int
	Last    string
	Done    bool
}

// Settlement is one request in the cascade's evidence: SettleCancelled, SettleResumeCancelled or
// SettleInFlight.
type Settlement struct {
	ApprovalID string
	Result     string
}

// cascadeKey is a row's outbox key in one cascade: "deprovision:" and the lowercase hex SHA-256
// of "<cascade id>:<row id>" (requestsPageQuery computes the same value).
func cascadeKey(cascadeID, rowID string) string {
	sum := sha256.Sum256([]byte(cascadeID + ":" + rowID))
	return "deprovision:" + hex.EncodeToString(sum[:])
}

// cascadeRequestHash is the request_sha256 of every settlement event of one cascade.
func cascadeRequestHash(cascadeID string) string {
	return requestHash("deprovision", cascadePrincipal, cascadeID)
}

// ownsCascadeEvent: an event found under a row's cascade key is this cascade's settlement only on
// an exact match: an expiry or a resume, of that row, with the cascade hash. Anything else under
// the key (an agent.manage holder can write an event under a key it chooses) is not.
func ownsCascadeEvent(eventType, subject, hash, rowID, cascadeHash string) bool {
	return (eventType == EventExpired || eventType == EventResumed) && subject == rowID && hash != "" && hash == cascadeHash
}

func validCascadeIDs(tenantID, principalID, cascadeID string) bool {
	return types.Valid(types.TenantID(tenantID)) && types.Valid(types.PrincipalID(principalID)) && types.Valid(types.PrincipalID(cascadeID))
}

// validCascadeArgs: the tenant, principal and cascade ids are UUIDv7 and the environment is one
// of the module's.
func validCascadeArgs(tenantID, principalID, cascadeID, environment string) bool {
	return validCascadeIDs(tenantID, principalID, cascadeID) && validEnvironment(environment)
}

// validCursor: "" (the first page) or a UUIDv7.
func validCursor(after string) bool {
	return after == "" || types.Valid(types.PrincipalID(after))
}

// cascadeTx opens the tenant-bound transaction of one cascade call.
func (s *Service) cascadeTx(ctx context.Context, tenantID string, write bool) (context.Context, tenancy.Scope, *sql.Tx, error) {
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, tenancy.Scope{}, nil, ErrInvalid
	}
	scope, _ := tenancy.FromContext(ctx)
	tx, err := s.begin(ctx, write, "")
	if err != nil {
		return nil, tenancy.Scope{}, nil, err
	}
	return ctx, scope, tx, nil
}

// cascadeActor is the service actor of one settlement, with the row's cascade key.
func cascadeActor(environment, key string) (Actor, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return Actor{}, ErrUnavailable
	}
	trace, err1 := randomHex(16)
	span, err2 := randomHex(8)
	if err1 != nil || err2 != nil || strings.Trim(trace, "0") == "" || strings.Trim(span, "0") == "" {
		return Actor{}, ErrUnavailable
	}
	return Actor{PrincipalID: cascadePrincipal, Role: "system", RequestID: requestID, TraceID: trace, SpanID: span,
		IdempotencyKey: key, Environment: environment}, nil
}

// SettleRequestsPage settles one keyset page of the requests principalID filed, for one
// deprovision cascade, in its own tenant-bound transaction under the advisory lock
// <tenant>:deprovision:<principal>. A pending request is expired, an approved one whose
// resume waits with no token has its resume failed, each with its audit row and event under the
// row's cascade key and reason requester_deprovisioned. A row whose key holds this cascade's
// settlement counts as done; any other event under the key, or a selected row that is neither,
// is an error and nothing of the page commits.
func (s *Service) SettleRequestsPage(ctx context.Context, tenantID, principalID, cascadeID, environment, after string) (CascadePage, error) {
	if !validCascadeArgs(tenantID, principalID, cascadeID, environment) {
		return CascadePage{}, ErrInvalid
	}
	if !validCursor(after) {
		return CascadePage{}, ErrInvalid
	}
	ctx, scope, tx, err := s.cascadeTx(ctx, tenantID, true)
	if err != nil {
		return CascadePage{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantID+":deprovision:"+principalID); err != nil {
		return CascadePage{}, ErrUnavailable
	}
	cursor := after
	if cursor == "" {
		cursor = nilCursor
	}
	ids, err := requestsPage(ctx, tx, principalID, cascadeID, cursor, s.pageSize())
	if err != nil {
		return CascadePage{}, ErrUnavailable
	}
	cascadeHash := cascadeRequestHash(cascadeID)
	now := s.clock()
	var page CascadePage
	for _, id := range ids {
		r, err := rowByID(ctx, tx, id, false)
		if err != nil {
			return CascadePage{}, storeErr(err)
		}
		eventType, subject, hash, done, err := cascadeEvent(ctx, tx, cascadeKey(cascadeID, r.ID))
		if err != nil {
			return CascadePage{}, ErrUnavailable
		}
		if done && !ownsCascadeEvent(eventType, subject, hash, r.ID, cascadeHash) {
			return CascadePage{}, ErrConflict
		}
		if !done {
			actor, err := cascadeActor(environment, cascadeKey(cascadeID, r.ID))
			if err != nil {
				return CascadePage{}, err
			}
			switch {
			case r.State == StatePending:
				if err = decide(ctx, tx, r.ID, StateExpired, "", now); err != nil {
					return CascadePage{}, storeErr(err)
				}
				r.State = StateExpired
				data := requestData(r.ApprovalRequest)
				data["reason"], data["request_sha256"] = ReasonRequesterDeprovisioned, cascadeHash
				if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.expire", r.ID, r.ID, EventExpired, data); err != nil {
					return CascadePage{}, err
				}
			case r.State == StateApproved && r.ResumeState == ResumeWaiting && r.TokenState == TokenNone:
				if err = failResume(ctx, tx, r.ID, now); err != nil {
					return CascadePage{}, storeErr(err)
				}
				r.ResumeState = ResumeFailed
				data := requestData(r.ApprovalRequest)
				data["outcome"], data["gateway_status"] = ResumeFailed, "0"
				data["reason"], data["request_sha256"] = ReasonRequesterDeprovisioned, cascadeHash
				if err = s.emit(ctx, tx, scope, actor, now, "agp.approval.resume", r.ID, r.ID, EventResumed, data); err != nil {
					return CascadePage{}, err
				}
			default:
				return CascadePage{}, ErrPrecondition
			}
		}
		page.Settled++
		page.Last = r.ID
	}
	page.Done = len(ids) < s.pageSize()
	return page, commit(tx)
}

// CascadeSettlements lists, read-only and in pages, the requests principalID filed that carry
// this cascade's settlement (cancelled, resume_cancelled) and those whose resume holds an issued
// token (in_flight), ordered by id (the evidence's approval step).
func (s *Service) CascadeSettlements(ctx context.Context, tenantID, principalID, cascadeID string) ([]Settlement, error) {
	if !validCascadeIDs(tenantID, principalID, cascadeID) {
		return nil, ErrInvalid
	}
	ctx, _, tx, err := s.cascadeTx(ctx, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	hash := cascadeRequestHash(cascadeID)
	out := []Settlement{}
	cursor := nilCursor
	for {
		page, err := requestsByCascade(ctx, tx, principalID, cascadeID, cursor, hash, s.pageSize())
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, page...)
		if len(page) < s.pageSize() {
			break
		}
		cursor = page[len(page)-1].ApprovalID
	}
	return out, commit(tx)
}
