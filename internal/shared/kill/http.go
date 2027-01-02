package kill

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

// EngageRoute is the :kill API (spec "POST /v1/kill engages a scope"). The kill fabric is
// always-on Shared Plane: no pack gates it, but it requires an authenticated operator.
const EngageRoute = "POST /v1/kill"

const (
	actionEngage  = "kill.engage"
	auditResource = "kill"
	eventEngaged  = "platform.kill.engaged"
	eventSource   = "urn:pingalert:agentguard:platform:kill"
	eventSchema   = "https://schemas.agentguard.pingalert.io/v1/kill-event.json"
	maxBody       = 16 << 10
)

var (
	traceHex   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,256}$`)
	keyLeak    = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	unknownRef = "00000000-0000-7000-8000-000000000000"
)

// Actor must come from trusted upstream authentication and tracing middleware (the
// control-API mount), never from a request body or unchecked header.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey string
}

type actorKey struct{}

// WithActor binds the authenticated operator to ctx.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !uuidV7.MatchString(actor.PrincipalID) || !uuidV7.MatchString(actor.RequestID) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" {
		return Actor{}, false
	}
	return actor, true
}

// operatorRole: the role holds kill.engage (rbac.matrix.v2, operator and admin), the one
// action of every kill route (engage, list, read, acknowledge, re-enable).
func operatorRole(role string) bool {
	return rbac.Allowed(role, rbac.KillEngage)
}

// RoleMayEngage reports whether role passes the kill handler's check (kill.engage),
// so the session can advertise the kill.manage capability from the same rule the API enforces.
func RoleMayEngage(role string) bool { return operatorRole(role) }

// Option configures a Service.
type Option func(*Service)

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithLogger overrides the logger.
func WithLogger(logger *slog.Logger) Option { return func(s *Service) { s.logger = logger } }

// Service engages kills. Postgres is the source of truth: the kill record,
// its audit row and its outbox event commit in one transaction; the signed snapshot is
// published from Postgres after commit.
type Service struct {
	db       *sql.DB
	pub      *Publisher
	now      func() time.Time
	logger   *slog.Logger
	audit    audit.AuditWriter
	outbox   events.OutboxWriter
	coverage CoverageSource // where the kill view reads enforcement coverage; nil: every point unknown
}

// NewService wires the kill API. db is the RLS-bound application pool; pub publishes
// snapshots rebuilt from the same database.
func NewService(db *sql.DB, pub *Publisher, opts ...Option) *Service {
	s := &Service{db: db, pub: pub, now: time.Now, logger: slog.Default()}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// EngageInput is the POST /v1/kill body. Pointers make presence explicit: a missing or
// null required field is 400, never a zero value. tenant_id is optional and must equal
// the authenticated tenant (another tenant is an indistinguishable 404).
type EngageInput struct {
	TenantID  *string `json:"tenant_id"`
	Scope     *string `json:"scope"`
	ScopeID   *string `json:"scope_id"`
	Reason    *string `json:"reason"`
	ExpiresAt *string `json:"expires_at"`
}

type engageRequest struct {
	scope     Scope
	scopeID   string
	reason    string
	expiresAt *time.Time
	digest    string
}

func validateEngage(tenantID string, in EngageInput, now time.Time) (engageRequest, error) {
	if in.Scope == nil || in.ScopeID == nil || in.Reason == nil {
		return engageRequest{}, ErrInvalid
	}
	if in.TenantID != nil && *in.TenantID != tenantID {
		return engageRequest{}, ErrNotFound
	}
	scope := Scope(*in.Scope)
	if !validScope(scope) || !ValidScopeID(scope, *in.ScopeID) || !validReason(*in.Reason) {
		return engageRequest{}, ErrInvalid
	}
	if scope == ScopeTenant && *in.ScopeID != tenantID {
		return engageRequest{}, ErrNotFound
	}
	req := engageRequest{scope: scope, scopeID: *in.ScopeID, reason: *in.Reason}
	expires := "none"
	if in.ExpiresAt != nil {
		at, err := time.Parse(time.RFC3339Nano, *in.ExpiresAt)
		if err != nil || !strings.HasSuffix(*in.ExpiresAt, "Z") || !at.After(now) {
			return engageRequest{}, ErrInvalid
		}
		at = at.UTC()
		req.expiresAt = &at
		expires = at.Format(time.RFC3339Nano)
	}
	canonical, _ := json.Marshal([]string{"kill.engage.v1", string(scope), req.scopeID, req.reason, expires})
	sum := sha256.Sum256(canonical)
	req.digest = hex.EncodeToString(sum[:])
	return req, nil
}

// Engage records and publishes one kill; created=false marks an idempotent replay.
// Order: authn (401) -> RBAC (403) -> input (400/404) -> storage (503). One tenant-bound
// transaction takes a per-tenant advisory lock, looks the idempotency key up in
// kill_records (same request: the recorded kill, 200; another request: 409), inserts the
// kill with id KillID(tenant, key), its audit row and its outbox event, and commits.
// Only then is the snapshot rebuilt from Postgres and published. A publish failure never
// undoes the durable kill: the response is still 201 and the heartbeat (or the next
// publish, including a replay) republishes it; until then gateways fail closed after TTL.
// An agent_version kill records the agent of its version; a version unknown in
// the tenant is 404. An agent kill, or an agent_version kill through its version's agent, also
// suspends that agent's active, unexpired outbound PeerCalls in the same transaction;
// only its re-enable restores them.
func (s *Service) Engage(ctx context.Context, in EngageInput) (KillRecord, bool, error) {
	scope, actor, err := s.authorize(ctx)
	if err != nil {
		return KillRecord{}, false, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	req, err := validateEngage(scope.TenantID, in, now)
	if err != nil {
		return KillRecord{}, false, err
	}
	if s.db == nil || s.pub == nil {
		return KillRecord{}, false, ErrUnavailable
	}
	record, created, err := s.commitKill(ctx, scope, actor, req, now)
	if err != nil {
		return KillRecord{}, false, err
	}
	if _, err := s.pub.Publish(ctx, scope.TenantID); err != nil {
		s.logger.ErrorContext(ctx, "kill.publish_after_commit_failed", "scope", string(record.Scope), "replayed", !created)
	}
	return record, created, nil
}

func (s *Service) commitKill(ctx context.Context, scope tenancy.Scope, actor Actor, req engageRequest, now time.Time) (KillRecord, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":kill"); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	existing, digest, found, err := recordByKey(ctx, tx, actor.IdempotencyKey)
	if err != nil {
		return KillRecord{}, false, err
	}
	if found {
		if digest != req.digest {
			return KillRecord{}, false, ErrConflict
		}
		return existing, false, nil
	}
	agentID := ""
	if req.scope == ScopeAgentVersion {
		// an agent_version kill records its version's agent, so a gateway can deny that
		// agent's unproven versions. A version unknown in the tenant is 404, and nothing
		// is recorded, audited or published.
		if agentID, err = agentOfVersion(ctx, tx, scope.TenantID, req.scopeID); err != nil {
			return KillRecord{}, false, err
		}
	}
	record := KillRecord{ID: KillID(scope.TenantID, actor.IdempotencyKey), TenantID: scope.TenantID, Scope: req.scope,
		ScopeID: req.scopeID, Reason: req.reason, ExpiresAt: req.expiresAt, ActorPrincipalID: actor.PrincipalID, CreatedAt: now,
		AgentID: agentID}
	if record.Validate(scope.TenantID) != nil {
		return KillRecord{}, false, ErrInvalid
	}
	if err = insertRecord(ctx, tx, record, actor.IdempotencyKey, req.digest); err != nil {
		return KillRecord{}, false, err
	}
	// the kill and the suspension of its agent's outbound PeerCalls commit together or not at all.
	suspended, err := suspendPeerCalls(ctx, tx, record, now)
	if err != nil {
		s.logger.ErrorContext(ctx, "kill.peer_call_suspend_failed", "scope", string(record.Scope))
		return KillRecord{}, false, err
	}
	data := s.eventData(scope.TenantID, record, req.digest)
	if peerCallAgent(record) != "" {
		data["peer_calls_suspended"] = strconv.FormatInt(suspended, 10)
	}
	if err = s.appendAudit(ctx, tx, scope, actor, now, data); err != nil {
		return KillRecord{}, false, err
	}
	// The outbox (tenant, idempotency_key) unique constraint turns a key already used by
	// another mutation into 409.
	if err = s.addEvent(ctx, tx, scope, actor, now, record.ID, data); err != nil {
		return KillRecord{}, false, err
	}
	if err = tx.Commit(); err != nil {
		return KillRecord{}, false, ErrUnavailable
	}
	return record, true, nil
}

// peerCallAgent is the agent whose outbound PeerCalls a kill suspends. An agent kill names its
// agent. An agent_version kill names the agent its version belongs to: until a live
// version kill stops the whole agent, and a PeerCall names an agent, never a version. Any other
// scope, and a version kill recorded without an owner, suspends nothing.
func peerCallAgent(r KillRecord) string {
	switch r.Scope {
	case ScopeAgent:
		return r.ScopeID // an agent kill names its agent
	case ScopeAgentVersion:
		return r.AgentID // the version's owner; empty for an unowned version kill
	default:
		return ""
	}
}

// suspendPeerCalls sets every active, unexpired PeerCall whose caller is the kill's agent (peerCallAgent) to
// suspended, in the kill's tenant-bound transaction (FORCE RLS on a2a_peer_calls, governance 0007 and 0036). The Tool
// Gateway then denies those hops (a2a_peer_call_suspended) and every hop resting on them
// (a2a_source_suspended) until the kill's re-enable restores them (restorePeerCalls, recovery.go); its
// expiry does not. A kill that names no agent never touches the table. It returns the number suspended;
// a database error is ErrUnavailable and fails the engage, so nothing of the kill is recorded. An expired
// PeerCall is left active: the gateway already denies it, and its expires_at cannot change.
func suspendPeerCalls(ctx context.Context, tx *sql.Tx, record KillRecord, now time.Time) (int64, error) {
	agent := peerCallAgent(record)
	if agent == "" {
		return 0, nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE a2a_peer_calls SET state = 'suspended', suspended_at = $1
		WHERE caller_agent_id = $2::uuid AND state = 'active' AND expires_at > $1`, now, agent)
	if err != nil {
		return 0, ErrUnavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, ErrUnavailable
	}
	return n, nil
}

// resolveOperator resolves the authenticated tenant and operator: 401 without either, 403 for a
// role that may not engage kills. Every kill route runs it, through authorize (writes) or
// authorizeRead (reads).
func resolveOperator(ctx context.Context) (tenancy.Scope, Actor, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !operatorRole(actor.Role) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

// authorize is the check of every kill write (engage, acknowledge, re-enable):
// resolveOperator's 401 and 403, then 400 for a missing or unusable idempotency key. A write stores its key
// (the kill id, kill_records, the outbox), so a key that looks like a secret is refused.
func (s *Service) authorize(ctx context.Context) (tenancy.Scope, Actor, error) {
	scope, actor, err := resolveOperator(ctx)
	if err != nil {
		return tenancy.Scope{}, Actor{}, err
	}
	if !safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// authorizeRead is the check of every kill read (list, view): resolveOperator's 401 and 403
// and nothing about the Idempotency-Key. A read is safe to repeat and needs no key; a key
// it is sent, well formed or not, is ignored: the actor it returns carries none, so a read
// never logs, echoes, stores, audits or traces it.
func (s *Service) authorizeRead(ctx context.Context) (tenancy.Scope, Actor, error) {
	scope, actor, err := resolveOperator(ctx)
	if err != nil {
		return tenancy.Scope{}, Actor{}, err
	}
	actor.IdempotencyKey = ""
	return scope, actor, nil
}

// eventData is the redacted audit/outbox payload: string values only and no raw
// identifiers (audit_crypto.payload_safe rejects UUIDs, numbers and booleans).
func (s *Service) eventData(tenantID string, record KillRecord, digest string) map[string]string {
	scopeSum := sha256.Sum256([]byte("ent-harness/kill/scope/v1:" + tenantID + ":" + string(record.Scope) + ":" + record.ScopeID))
	reasonSum := sha256.Sum256([]byte("ent-harness/kill/reason/v1:" + record.Reason))
	expires := "none"
	if record.ExpiresAt != nil {
		expires = record.ExpiresAt.Format(time.RFC3339Nano)
	}
	return map[string]string{
		"scope": string(record.Scope), "scope_id_sha256": hex.EncodeToString(scopeSum[:]),
		"reason_sha256": hex.EncodeToString(reasonSum[:]), "expires_at": expires, "request_sha256": digest,
	}
}

func (s *Service) appendAudit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, data map[string]string) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionEngage, Resource: auditResource, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) addEvent(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, subject string, data map[string]string) error {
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
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventEngaged, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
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

// NewHandler mounts EngageRoute plus every route added through RegisterHTTP; anything
// else is a 404 identical to a cross-tenant one. A GET or HEAD is a read: it needs no
// Idempotency-Key, and the actor its handler sees carries none, so no read route, present
// or added later, can log, echo, store, audit or trace a key it was sent.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(EngageRoute, func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), "kill.engage")
		defer span.End()
		if _, _, err := svc.authorize(ctx); err != nil {
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		var in EngageInput
		if err := decode(r, &in); err != nil {
			span.SetStatus(codes.Error, "invalid")
			writeError(w, r, err)
			return
		}
		record, created, err := svc.Engage(ctx, in)
		if err != nil {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		span.SetAttributes(attribute.String("kill.scope", string(record.Scope)), attribute.Bool("kill.replayed", !created))
		status := http.StatusCreated
		if !created {
			status = http.StatusOK
		}
		writeJSON(w, status, record)
	})
	for _, route := range registeredRoutes() {
		mux.Handle(route.pattern, route.handler)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if actor, ok := r.Context().Value(actorKey{}).(Actor); ok && actor.IdempotencyKey != "" {
				actor.IdempotencyKey = ""
				r = r.WithContext(WithActor(r.Context(), actor))
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func decode(r *http.Request, into any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(raw) == 0 || len(raw) > maxBody {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(into); err != nil {
		return ErrInvalid
	}
	if err = dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ErrInvalid
	}
	return nil
}

// StatusOf maps a kill error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrPrecondition):
		return http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := NewID(); idErr == nil {
		requestID = id
	} else {
		requestID = unknownRef
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
