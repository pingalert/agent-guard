package runtime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// adapterName is the directory-convention name: internal/adapters/runtime/<name>/.
var adapterName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Factory builds one adapter instance.
type Factory func() (Adapter, error)

// Registry maps adapter names to factories. It is populated explicitly by the
// composition root (no init-time side effects), so an unknown name is an error.
type Registry struct {
	mu        sync.Mutex
	factories map[string]Factory
}

func NewRegistry() *Registry {
	return &Registry{factories: map[string]Factory{}}
}

// Register adds a named factory. The name must equal the adapter's directory name.
func (r *Registry) Register(name string, factory Factory) error {
	if !adapterName.MatchString(name) || factory == nil {
		return ErrInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.factories[name]; ok {
		return ErrConflict
	}
	r.factories[name] = factory
	return nil
}

// Names lists registered adapter names in order.
func (r *Registry) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.factories))
	for name := range r.factories {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Open builds the named adapter; an unregistered name is ErrUnknownAdapter.
func (r *Registry) Open(name string) (Adapter, error) {
	r.mu.Lock()
	factory, ok := r.factories[name]
	r.mu.Unlock()
	if !ok {
		return nil, ErrUnknownAdapter
	}
	adapter, err := factory()
	if err != nil || adapter == nil {
		return nil, ErrUnavailable
	}
	return adapter, nil
}

// NewManager builds a Manager that drives the named adapter and persists runs in store.
func (r *Registry) NewManager(name string, store RunStore, opts ...Option) (*Manager, error) {
	if store == nil {
		return nil, ErrInvalid
	}
	adapter, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	m := &Manager{name: name, adapter: adapter, store: store}
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

const (
	// eventSource matches the agent registry so one AgentRun event type has one source.
	eventSource = "urn:pingalert:agentguard:agp:agents"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/agent-event.json"

	// The started type is shared with the registry's HTTP run start so consumers
	// see one event type per AgentRun state change.
	eventRunStarted   = "agp.agent.run.started"
	eventRunResumed   = "agp.agent.run.resumed"
	eventRunTaintLost = "agp.agent.run.taint-lost"
	envelopePurpose   = "agent.runtime"
)

var endEvents = map[string]string{
	RunSucceeded: "agp.agent.run.succeeded",
	RunFailed:    "agp.agent.run.failed",
	RunCancelled: "agp.agent.run.cancelled",
}

// PostgresRunStore persists AgentRun rows in the agent registry's agent_runs table
// (migrations/modules/governance) through the tenancy_app role. Every query runs in
// a tenant-bound transaction, so RLS is the isolation boundary.
type PostgresRunStore struct {
	db     *sql.DB
	now    func() time.Time
	ids    func() (string, error)
	audit  audit.AuditWriter
	outbox events.OutboxWriter
}

// StoreOption configures a PostgresRunStore.
type StoreOption func(*PostgresRunStore)

func WithStoreClock(now func() time.Time) StoreOption {
	return func(s *PostgresRunStore) { s.now = now }
}

func WithStoreIDs(ids func() (string, error)) StoreOption {
	return func(s *PostgresRunStore) { s.ids = ids }
}

func NewPostgresRunStore(db *sql.DB, opts ...StoreOption) *PostgresRunStore {
	s := &PostgresRunStore{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

var _ RunStore = (*PostgresRunStore)(nil)

// runColumns are the agent_runs columns scanRun reads, in its order: the lease store's renewal
// returns the same list (lease_store.go). The lineage columns are governance 0040's.
const runColumns = `id, tenant_id, agent_version_id, purpose, environment::text, state::text, started_at, ended_at,
	parent_run_id::text, root_run_id::text, peer_call_id::text, hop_token_id::text`

const runSelect = `SELECT ` + runColumns + ` FROM agent_runs`

type scanner interface{ Scan(...any) error }

func scanRun(row scanner) (AgentRun, error) {
	var run AgentRun
	var ended sql.NullTime
	var parent, root, peerCall, hopToken sql.NullString
	err := row.Scan(&run.ID, &run.TenantID, &run.AgentVersionID, &run.Purpose, &run.Environment, &run.State, &run.StartedAt, &ended,
		&parent, &root, &peerCall, &hopToken)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentRun{}, ErrNotFound
	}
	if err != nil {
		return AgentRun{}, ErrUnavailable
	}
	run.StartedAt = run.StartedAt.UTC()
	if ended.Valid {
		at := ended.Time.UTC()
		run.EndedAt = &at
	}
	run.ParentRunID, run.RootRunID = lineageRunID(parent), lineageRunID(root)
	run.PeerCallID, run.HopTokenID = lineageText(peerCall), lineageText(hopToken)
	return run, nil
}

// lineageRunID and lineageText map a NULL lineage column to nil.
func lineageRunID(v sql.NullString) *types.AgentRunID {
	if !v.Valid {
		return nil
	}
	id := types.AgentRunID(v.String)
	return &id
}

func lineageText(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	text := v.String
	return &text
}

func (s *PostgresRunStore) clock() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

func (s *PostgresRunStore) begin(ctx context.Context, lockKey string, write bool) (*sql.Tx, tenancy.Scope, Actor, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return nil, tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if s == nil || s.db == nil {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
	}
	if lockKey != "" {
		// Serialize retries of one idempotency key within the tenant.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":"+lockKey); err != nil {
			_ = tx.Rollback()
			return nil, tenancy.Scope{}, Actor{}, ErrUnavailable
		}
	}
	return tx, scope, actor, nil
}

// priorMutation returns the outbox event type and subject already committed under key.
func priorMutation(ctx context.Context, tx *sql.Tx, key string) (string, string, bool, error) {
	var eventType, subject string
	err := tx.QueryRowContext(ctx, "SELECT event_type, aggregate_id FROM outbox_events WHERE idempotency_key = $1", key).Scan(&eventType, &subject)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, ErrUnavailable
	}
	return eventType, subject, true, nil
}

func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrConflict
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *PostgresRunStore) Start(ctx context.Context, req StartRequest, adapter string) (AgentRun, bool, error) {
	tx, scope, actor, err := s.begin(ctx, req.IdempotencyKey, true)
	if err != nil {
		return AgentRun{}, false, err
	}
	defer tx.Rollback()
	eventType, _, used, err := priorMutation(ctx, tx, req.IdempotencyKey)
	if err != nil {
		return AgentRun{}, false, err
	}
	if used {
		if eventType != eventRunStarted {
			return AgentRun{}, false, ErrConflict
		}
		run, err := scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE idempotency_key = $1`, req.IdempotencyKey))
		if err != nil {
			return AgentRun{}, false, storeErr(err)
		}
		if run.AgentVersionID != req.AgentVersionID || run.Purpose != req.Purpose || run.Environment != req.Environment {
			return AgentRun{}, false, ErrConflict
		}
		return run, true, commit(tx)
	}
	// The version must belong to a live agent of this tenant; RLS hides foreign rows.
	var live bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM agent_versions v JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id
		WHERE v.id = $1 AND a.deleted_at IS NULL`, req.AgentVersionID).Scan(&live)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentRun{}, false, ErrNotFound
	}
	if err != nil {
		return AgentRun{}, false, ErrUnavailable
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.AgentRunID(id)) {
		return AgentRun{}, false, ErrUnavailable
	}
	now := s.clock()
	run := AgentRun{ID: types.AgentRunID(id), TenantID: types.TenantID(scope.TenantID), AgentVersionID: req.AgentVersionID,
		Purpose: req.Purpose, Environment: req.Environment, State: RunRunning, StartedAt: now}
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5::agp_environment,$6::agp_run_state,$7,$8)`,
		run.ID, run.TenantID, run.AgentVersionID, run.Purpose, run.Environment, run.State, run.StartedAt, req.IdempotencyKey); err != nil {
		return AgentRun{}, false, storeErr(err)
	}
	if err = s.emit(ctx, tx, scope, actor, req.IdempotencyKey, now, "agp.agent.run.start", run, eventRunStarted, map[string]string{
		"state": RunRunning, "purpose": run.Purpose, "environment": run.Environment, "runtime_adapter": adapter,
	}); err != nil {
		return AgentRun{}, false, err
	}
	return run, false, commit(tx)
}

func (s *PostgresRunStore) Get(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	tx, _, _, err := s.begin(ctx, "", false)
	if err != nil {
		return AgentRun{}, err
	}
	defer tx.Rollback()
	run, err := scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE id = $1`, id))
	if err != nil {
		return AgentRun{}, err
	}
	return run, commit(tx)
}

// Settle returns the run after any in-flight transition on it has committed: the
// row lock waits for a concurrent End or Resume transaction to finish.
func (s *PostgresRunStore) Settle(ctx context.Context, id types.AgentRunID) (AgentRun, error) {
	tx, _, _, err := s.begin(ctx, "", true)
	if err != nil {
		return AgentRun{}, err
	}
	defer tx.Rollback()
	run, err := s.lockRun(ctx, tx, id)
	if err != nil {
		return AgentRun{}, err
	}
	return run, commit(tx)
}

func (s *PostgresRunStore) lockRun(ctx context.Context, tx *sql.Tx, id types.AgentRunID) (AgentRun, error) {
	return scanRun(tx.QueryRowContext(ctx, runSelect+` WHERE id = $1 FOR UPDATE`, id))
}

func (s *PostgresRunStore) End(ctx context.Context, id types.AgentRunID, state, key string, sideEffect func(AgentRun) (string, error)) (AgentRun, bool, error) {
	if _, ok := endEvents[state]; !ok || !validKey(key) {
		return AgentRun{}, false, ErrInvalid
	}
	tx, scope, actor, err := s.begin(ctx, key, true)
	if err != nil {
		return AgentRun{}, false, err
	}
	defer tx.Rollback()
	run, err := s.lockRun(ctx, tx, id)
	if err != nil {
		return AgentRun{}, false, err
	}
	if !Live(run.State) {
		// Terminal: return the stored run with no side effect.
		return run, false, commit(tx)
	}
	if _, _, used, err := priorMutation(ctx, tx, key); err != nil || used {
		if err != nil {
			return AgentRun{}, false, err
		}
		return AgentRun{}, false, ErrConflict
	}
	if sideEffect != nil {
		outcome, err := sideEffect(run)
		if err != nil {
			return AgentRun{}, false, err
		}
		if outcome != "" {
			state = outcome
		}
	}
	eventType, ok := endEvents[state]
	if !ok {
		return AgentRun{}, false, ErrInvalid
	}
	now := s.clock()
	if now.Before(run.StartedAt) {
		now = run.StartedAt
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agent_runs SET state = $1::agp_run_state, ended_at = $2 WHERE id = $3 AND ended_at IS NULL`, state, now, id); err != nil {
		return AgentRun{}, false, storeErr(err)
	}
	run.State, run.EndedAt = state, &now
	if err = s.emit(ctx, tx, scope, actor, key, now, "agp.agent.run.end", run, eventType, map[string]string{
		"state": state, "purpose": run.Purpose, "environment": run.Environment,
	}); err != nil {
		return AgentRun{}, false, err
	}
	return run, true, commit(tx)
}

func (s *PostgresRunStore) Resume(ctx context.Context, id types.AgentRunID, key string, sideEffect func(AgentRun) error) error {
	if !validKey(key) || sideEffect == nil {
		return ErrInvalid
	}
	tx, scope, actor, err := s.begin(ctx, key, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	run, err := s.lockRun(ctx, tx, id)
	if err != nil {
		return err
	}
	eventType, subject, used, err := priorMutation(ctx, tx, key)
	if err != nil {
		return err
	}
	if used {
		if eventType == eventRunResumed && subject == string(id) {
			return commit(tx)
		}
		return ErrConflict
	}
	if run.State != RunRunning { // a taint_lost run takes no input
		return ErrPrecondition
	}
	if err = sideEffect(run); err != nil {
		return err
	}
	if err = s.emit(ctx, tx, scope, actor, key, s.clock(), "agp.agent.run.resume", run, eventRunResumed, map[string]string{
		"state": run.State, "purpose": run.Purpose, "environment": run.Environment,
	}); err != nil {
		return err
	}
	return commit(tx)
}

// TaintLost implements RunStore.TaintLost.
func (s *PostgresRunStore) TaintLost(ctx context.Context, id types.AgentRunID, key string) (AgentRun, bool, error) {
	if !validKey(key) { // a taint_lost mark needs a valid key of its own
		return AgentRun{}, false, ErrInvalid
	}
	tx, scope, actor, err := s.begin(ctx, key, true)
	if err != nil {
		return AgentRun{}, false, err
	}
	defer tx.Rollback()
	run, err := s.lockRun(ctx, tx, id)
	if err != nil {
		return AgentRun{}, false, err
	}
	eventType, subject, used, err := priorMutation(ctx, tx, key)
	if err != nil {
		return AgentRun{}, false, err
	}
	if used {
		if eventType == eventRunTaintLost && subject == string(id) {
			return run, false, commit(tx)
		}
		return AgentRun{}, false, ErrConflict
	}
	if run.State != RunRunning { // only a running run is marked
		return run, false, commit(tx)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agent_runs SET state = 'taint_lost' WHERE id = $1 AND state = 'running'`, id); err != nil {
		return AgentRun{}, false, storeErr(err)
	}
	run.State = RunTaintLost
	if err = s.emit(ctx, tx, scope, actor, key, s.clock(), "agp.agent.run.taint_lost", run, eventRunTaintLost, map[string]string{
		"state": RunTaintLost, "purpose": run.Purpose, "environment": run.Environment, // no cause
	}); err != nil {
		return AgentRun{}, false, err
	}
	return run, true, commit(tx)
}

// envelope derives and validates the ActionEnvelopeV1 for a run mutation; its
// digest binds the audit row and event to the authorization input.
func envelope(scope tenancy.Scope, actor Actor, key string, now time.Time, run AgentRun) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  Capability,
		Resource:    &platformv1.ResourceRefV1{Type: "agent_run", Id: string(run.ID)},
		Environment: run.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundle, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: key,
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

// emit writes the redacted audit row and its CloudEvent in the caller's transaction.
// Payload values are strings and never UUIDs or principals: audit_crypto.payload_safe
// rejects JSON numbers/booleans and UUID-shaped strings.
func (s *PostgresRunStore) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, key string, now time.Time, action string, run AgentRun, eventType string, data map[string]string) error {
	digest, err := envelope(scope, actor, key, now, run)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = digest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: "agent_run", Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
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
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: string(run.ID),
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: key,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	if err = s.outbox.AddTx(ctx, tx, event); err != nil {
		return ErrUnavailable
	}
	return nil
}
