// Package runtime is the AGP runtime SPI: Start, Resume, Cancel
// and Events over an agent run, plus the Manager that persists every AgentRun in
// the agent registry store before any adapter executes it.
//
// Runtime adapters live under internal/adapters/runtime/<name>/ (see
// docs/playbooks/runtime-adapters.md) and implement Adapter. This package imports
// only internal/shared and generated contracts: it never imports
// internal/modules/governance (tools/importcheck exec-import rule). The AgentRun
// type below is the registry's published wire shape, keyed by the canonical ID
// types from internal/shared/types.
package runtime

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack is required to persist an AgentRun. With it off every call is ErrNotFound
// before any side effect; the SPI types stay importable for tests.
const Pack kernel.PackID = "agp.core"

// Capability is the P0 RBAC capability every runtime call requires.
const Capability = "agent.manage"

// AgentRun states, identical to the registry's agp_run_state enum. taint_lost (governance 0042) is
// not terminal: the run's taint key was lost, every gateway denies its calls, and it waits for a person's
// resume or its end (ended_at stays NULL).
const (
	RunRunning   = "running"
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
	RunCancelled = "cancelled"
	RunTaintLost = "taint_lost"
)

// Live reports whether a run state is not terminal: running or taint_lost.
func Live(state string) bool { return state == RunRunning || state == RunTaintLost }

var (
	ErrNotFound        = errors.New("not found")
	ErrInvalid         = errors.New("invalid request")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnavailable     = errors.New("unavailable")
	// ErrUnknownAdapter reports a runtime adapter name that is not registered.
	ErrUnknownAdapter = errors.New("unknown runtime adapter")
)

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
	purpose  = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	// environments are the canonical topology names; legacy "prod" is rejected.
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Runtime is the SPI. Manager implements it over a registered Adapter.
type Runtime interface {
	Start(ctx context.Context, req StartRequest) (AgentRun, error)
	Resume(ctx context.Context, req ResumeRequest) error
	Cancel(ctx context.Context, req CancelRequest) error
	Events(ctx context.Context, runID types.AgentRunID) (<-chan RuntimeEvent, error)
}

// StartRequest starts one run of an immutable agent version. TenantID must equal
// the authenticated tenant; it is never trusted on its own.
type StartRequest struct {
	TenantID       types.TenantID       `json:"tenant_id"`
	AgentVersionID types.AgentVersionID `json:"agent_version_id"`
	Purpose        string               `json:"purpose"`
	Environment    string               `json:"environment"`
	IdempotencyKey string               `json:"idempotency_key"`
}

// ResumeRequest delivers input to a running run that is waiting for it. Input is
// passed to the adapter only; it is never persisted, audited or emitted.
type ResumeRequest struct {
	TenantID       types.TenantID    `json:"tenant_id"`
	RunID          types.AgentRunID  `json:"run_id"`
	Input          map[string]string `json:"input,omitempty"`
	IdempotencyKey string            `json:"idempotency_key"`
}

// CancelRequest ends a running run as cancelled. Cancel is idempotent: on a
// terminal run it returns nil with no side effect.
type CancelRequest struct {
	TenantID       types.TenantID   `json:"tenant_id"`
	RunID          types.AgentRunID `json:"run_id"`
	Reason         string           `json:"reason,omitempty"`
	IdempotencyKey string           `json:"idempotency_key"`
}

// AgentRun is the agent registry's published AgentRun shape.
type AgentRun struct {
	ID             types.AgentRunID     `json:"id"`
	TenantID       types.TenantID       `json:"tenant_id"`
	AgentVersionID types.AgentVersionID `json:"agent_version_id"`
	Purpose        string               `json:"purpose"`
	Environment    string               `json:"environment"`
	State          string               `json:"state"`
	StartedAt      time.Time            `json:"started_at"`
	EndedAt        *time.Time           `json:"ended_at"`
	// Lineage (governance 0040): set once by the agent registry when the run starts as the
	// child of another run, nil and omitted for a root run. HopTokenID stays nil until per-task hop
	// tokens exist. The runtime only reads it: Manager.Start starts root runs.
	ParentRunID *types.AgentRunID `json:"parent_run_id,omitempty"`
	RootRunID   *types.AgentRunID `json:"root_run_id,omitempty"`
	PeerCallID  *string           `json:"peer_call_id,omitempty"`
	HopTokenID  *string           `json:"hop_token_id,omitempty"`
}

// EventType is the closed runtime event vocabulary.
type EventType string

const (
	EventStarted       EventType = "run.started"
	EventOutput        EventType = "run.output"
	EventAwaitingInput EventType = "run.awaiting_input"
	EventResumed       EventType = "run.resumed"
	EventSucceeded     EventType = "run.succeeded"
	EventFailed        EventType = "run.failed"
	EventCancelled     EventType = "run.cancelled"
)

// Valid reports whether t is in the closed vocabulary.
func (t EventType) Valid() bool {
	switch t {
	case EventStarted, EventOutput, EventAwaitingInput, EventResumed, EventSucceeded, EventFailed, EventCancelled:
		return true
	}
	return false
}

// RuntimeEvent is one ordered event of a run. Data carries only redacted,
// string-valued metadata; adapters never put prompts, outputs or credentials in it.
type RuntimeEvent struct {
	RunID types.AgentRunID  `json:"run_id"`
	Seq   int               `json:"seq"`
	Type  EventType         `json:"type"`
	Data  map[string]string `json:"data,omitempty"`
	At    time.Time         `json:"at"`
}

// Terminal reports whether the event ends the run's stream.
func (e RuntimeEvent) Terminal() bool {
	return e.Type == EventSucceeded || e.Type == EventFailed || e.Type == EventCancelled
}

// Adapter is what internal/adapters/runtime/<name> implements. The Manager has
// already authorized the caller and persisted the AgentRun before any call.
// Start must not block on the run's completion; Cancel must be idempotent and
// return nil for a run that already ended or that the adapter no longer knows.
type Adapter interface {
	Start(ctx context.Context, run AgentRun) error
	Resume(ctx context.Context, run AgentRun, input map[string]string) error
	Cancel(ctx context.Context, run AgentRun) error
	Events(ctx context.Context, runID types.AgentRunID) (<-chan RuntimeEvent, error)
}

// RunStore persists AgentRun records in the agent registry store under the
// caller's tenant (RLS), with the redacted audit row and CloudEvent in the same
// transaction. PostgresRunStore is the production implementation.
type RunStore interface {
	// Start inserts a running AgentRun, or replays the run already started with the
	// same idempotency key (replayed=true). A key reused for another mutation is ErrConflict.
	Start(ctx context.Context, req StartRequest, adapter string) (run AgentRun, replayed bool, err error)
	Get(ctx context.Context, id types.AgentRunID) (AgentRun, error)
	// End moves a running run to a terminal state under a row lock (compare-and-set
	// on running). On a terminal run it returns the stored run, changed=false, and
	// never calls sideEffect. sideEffect runs inside the transaction; its error aborts
	// the transition, and a non-empty returned state replaces state (the adapter's
	// own outcome wins over a late cancel).
	End(ctx context.Context, id types.AgentRunID, state, key string, sideEffect func(AgentRun) (string, error)) (run AgentRun, changed bool, err error)
	// Settle returns the run once any in-flight End or Resume on it has committed.
	Settle(ctx context.Context, id types.AgentRunID) (AgentRun, error)
	// Resume records a resume of a running run; a replayed key returns nil without
	// calling sideEffect, and a terminal run is ErrPrecondition.
	Resume(ctx context.Context, id types.AgentRunID, key string, sideEffect func(AgentRun) error) error
	// TaintLost moves a running run to taint_lost under the row lock, with its audit row and
	// CloudEvent. Neither records why the key was lost: both reach the tenant, so a key another tenant owns
	// reads there as a plain loss; the cause stays with the runtime's taint observer. A run that is not
	// running is returned as stored with changed=false and nothing written; a key already committed for this
	// run's mark replays (changed=false, the run as stored now); a key used for another mutation is
	// ErrConflict.
	TaintLost(ctx context.Context, id types.AgentRunID, key string) (run AgentRun, changed bool, err error)
}

// Actor must come from trusted upstream authentication and tracing.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" {
		return Actor{}, false
	}
	return actor, true
}

func oneOf(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validKey(key string) bool {
	return safeKey.MatchString(key) && !keyLeak.MatchString(key)
}

// Option configures a Manager.
type Option func(*Manager)

// WithPack supplies the agp.core entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(m *Manager) { m.pack = enabled }
}

// RunBinding is what a RunBinder attaches to one run while the Manager drives it: Bind adds
// it to the context of every adapter call for the run (Start, Resume), and Release ends it
// once the run is no longer supervised (terminal event, adapter start failure, a run found
// already ended). Release is called exactly once.
type RunBinding interface {
	Bind(ctx context.Context) context.Context
	Release()
}

// RunBinder binds a run before its adapter starts it (: the run-taint lease, taint.WithLease,
// renewed while the run is supervised). An error refuses the start: the run ends failed and the
// caller sees ErrUnavailable, so a run never executes without its binding.
type RunBinder func(ctx context.Context, run AgentRun) (RunBinding, error)

// TaintWatch is the optional part of a RunBinding whose binding can be lost while its run is supervised
// (the run-taint lease of cmd/control-api). Lost delivers a cause each time the binding is lost
// (TaintCauseLost or TaintCauseTenantMismatch) and never closes. Revive restores the binding after a person
// resumed the run: ErrPrecondition is a definite failure (the run is marked taint_lost again), any other
// error a transient one (Revive is called again at the next end-watch tick). The Manager watches a binding
// only when the end watch is on (WithEndWatch): mark retries and revives run from its ticks, so without it
// Lost is never read.
type TaintWatch interface {
	Lost() <-chan string
	Revive(ctx context.Context) error
}

// WithRunBinder installs the run binder (none by default: adapter calls get the caller's context). A
// binding that is also a TaintWatch is watched only when the end watch is on (WithEndWatch).
func WithRunBinder(binder RunBinder) Option {
	return func(m *Manager) { m.binder = binder }
}

// Manager implements Runtime: it authorizes, persists the AgentRun, then drives
// the named adapter, and persists terminal adapter outcomes.
type Manager struct {
	name         string
	adapter      Adapter
	store        RunStore
	pack         func(context.Context) bool
	wg           sync.WaitGroup
	binder       RunBinder
	events       RunEventStore
	observeEvent func(string)
	endWatch     time.Duration
	observeEnd   func(string)
	leases       LeaseStore
	supervisor   string
	leaseTTL     time.Duration
	observeLease func(string)
	kill         *kill.Guard
	agentOf      AgentOf

	leaseMu sync.Mutex
	held    map[types.AgentRunID]*runLease

	bindMu   sync.Mutex
	bindings map[types.AgentRunID]RunBinding
	// lost holds the runs whose binding was lost (taintwatch.go), under bindMu; observeTaint is
	// WithTaintObserver's.
	lost         map[types.AgentRunID]*lostTaint
	observeTaint func(string)
}

// bind runs the binder for run and returns the context its adapter calls use; without a
// binder it is ctx itself.
func (m *Manager) bind(ctx context.Context, run AgentRun) (context.Context, error) {
	if m.binder == nil {
		return ctx, nil
	}
	b, err := m.binder(ctx, run)
	if err != nil || b == nil {
		return nil, ErrUnavailable
	}
	m.bindMu.Lock()
	if m.bindings == nil {
		m.bindings = map[types.AgentRunID]RunBinding{}
	}
	if prior, ok := m.bindings[run.ID]; ok {
		prior.Release()
	}
	m.bindings[run.ID] = b
	m.bindMu.Unlock()
	return b.Bind(ctx), nil
}

// bound adds run id's binding to ctx (ctx itself when the run has none).
func (m *Manager) bound(ctx context.Context, id types.AgentRunID) context.Context {
	m.bindMu.Lock()
	b, ok := m.bindings[id]
	m.bindMu.Unlock()
	if !ok {
		return ctx
	}
	return b.Bind(ctx)
}

// release ends run id's binding, if any, and forgets its lease.
func (m *Manager) release(id types.AgentRunID) {
	m.dropLease(id)
	m.bindMu.Lock()
	b, ok := m.bindings[id]
	delete(m.bindings, id)
	delete(m.lost, id)
	m.bindMu.Unlock()
	if ok {
		b.Release()
	}
}

var _ Runtime = (*Manager)(nil)

// Wait blocks until every run supervisor started by this Manager has finished.
func (m *Manager) Wait() { m.wg.Wait() }

// authorize denies before any side effect: pack, tenant, actor, RBAC and the
// request tenant are checked before the store or adapter is reached.
func (m *Manager) authorize(ctx context.Context, tenant types.TenantID) error {
	if m.pack == nil || !m.pack(ctx) {
		return ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, Capability) {
		return ErrForbidden
	}
	// A request naming another tenant is indistinguishable from a missing resource.
	if string(tenant) != scope.TenantID {
		return ErrNotFound
	}
	return nil
}

func (m *Manager) Start(ctx context.Context, req StartRequest) (AgentRun, error) {
	if err := m.authorize(ctx, req.TenantID); err != nil {
		return AgentRun{}, err
	}
	if !types.Valid(req.AgentVersionID) || !purpose.MatchString(req.Purpose) || !oneOf(req.Environment, environments) || !validKey(req.IdempotencyKey) {
		return AgentRun{}, ErrInvalid
	}
	// a killed agent's run is refused before it is persisted.
	if err := m.killCheck(ctx, req.TenantID, req.AgentVersionID, req.Purpose); err != nil {
		return AgentRun{}, err
	}
	run, replayed, err := m.store.Start(ctx, req, m.name)
	if err != nil {
		return AgentRun{}, err
	}
	if replayed {
		return run, nil
	}
	if err = m.claim(ctx, run); err != nil {
		_ = m.endWithRetry(ctx, run.ID, RunFailed) // never replay an unsupervised run as started; if the end fails too, the adoption deadline ends it
		return AgentRun{}, err
	}
	actx, err := m.bind(ctx, run)
	if err != nil {
		m.release(run.ID)
		_ = m.endWithRetry(ctx, run.ID, RunFailed)
		return AgentRun{}, ErrUnavailable
	}
	if err = m.adapter.Start(actx, run); err != nil {
		// The attempt stays on record as a failed run; the caller sees 503 either way.
		m.release(run.ID)
		_ = m.endWithRetry(ctx, run.ID, RunFailed)
		return AgentRun{}, ErrUnavailable
	}
	// The run was committed (and so replayable and cancellable) before the adapter
	// started it. A Cancel in that window found no adapter run to stop, so re-check
	// under the row lock, which waits for an in-flight Cancel to commit. If the run
	// already ended, stop the adapter run and do not supervise it. A Cancel arriving
	// after this check reaches the started adapter run itself.
	current, err := m.store.Settle(ctx, run.ID)
	if err == nil && current.State != RunRunning {
		m.release(run.ID)
		if err = m.adapter.Cancel(ctx, current); err != nil {
			return AgentRun{}, ErrUnavailable
		}
		return current, nil
	}
	m.supervise(ctx, run)
	return run, nil
}

func endKey(id types.AgentRunID, state string) string {
	return "runtime/end/" + state + "/" + string(id)
}

// supervise persists the adapter's terminal outcome. Cancellation is persisted
// by Cancel itself, so only succeeded and failed are written here. The run's binding is
// released when its event stream ends (after the terminal event). With an end watch
// (WithEndWatch, endwatch.go) it also stops the adapter run once the run has ended elsewhere.
func (m *Manager) supervise(ctx context.Context, run AgentRun) {
	ctx = context.WithoutCancel(ctx)
	events, err := m.adapter.Events(ctx, run.ID)
	if err != nil {
		m.release(run.ID)
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer m.release(run.ID)
		var watch <-chan time.Time
		if m.endWatch > 0 {
			ticker := time.NewTicker(m.endWatch)
			defer ticker.Stop()
			watch = ticker.C
		}
		lost := m.lostSignal(run.ID) // nil unless the run's binding is a TaintWatch
		for {
			select {
			case event, open := <-events:
				if !open {
					return
				}
				m.record(ctx, event)
				if event.Terminal() {
					watch = nil // this replica's own end: nothing left to watch
				}
				state := ""
				switch event.Type {
				case EventSucceeded:
					state = RunSucceeded
				case EventFailed:
					state = RunFailed
				}
				if state != "" {
					_ = m.endWithRetry(ctx, run.ID, state)
				}
			case cause := <-lost:
				m.taintLost(ctx, run, cause)
			case <-watch:
				if m.watchEnded(ctx, run) {
					watch = nil
				}
			}
		}
	}()
}

// endWithRetry persists a terminal state with a bounded retry of the idempotent
// End transition; only ErrUnavailable is retried.
func (m *Manager) endWithRetry(ctx context.Context, id types.AgentRunID, state string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		}
		if _, _, err = m.store.End(ctx, id, state, endKey(id, state), nil); !errors.Is(err, ErrUnavailable) {
			return err
		}
	}
	return err
}

func (m *Manager) Resume(ctx context.Context, req ResumeRequest) error {
	if err := m.authorize(ctx, req.TenantID); err != nil {
		return err
	}
	if !types.Valid(req.RunID) || !validKey(req.IdempotencyKey) || len(req.Input) > 64 {
		return ErrInvalid
	}
	return m.store.Resume(ctx, req.RunID, req.IdempotencyKey, func(run AgentRun) error {
		if !m.supervises(run.ID) {
			return ErrUnavailable // another replica supervises the run, or none does
		}
		// a killed agent's run takes no input.
		if err := m.killCheck(ctx, run.TenantID, run.AgentVersionID, run.Purpose); err != nil {
			return err
		}
		if err := m.adapter.Resume(m.bound(ctx, run.ID), run, req.Input); err != nil {
			if errors.Is(err, ErrPrecondition) {
				return ErrPrecondition
			}
			return ErrUnavailable
		}
		return nil
	})
}

func (m *Manager) Cancel(ctx context.Context, req CancelRequest) error {
	if err := m.authorize(ctx, req.TenantID); err != nil {
		return err
	}
	if !types.Valid(req.RunID) || !validKey(req.IdempotencyKey) {
		return ErrInvalid
	}
	// The adapter is stopped inside the store's row-locked transition, so a second
	// or concurrent Cancel sees a terminal run and has no side effect.
	_, _, err := m.store.End(ctx, req.RunID, RunCancelled, req.IdempotencyKey, func(run AgentRun) (string, error) {
		if err := m.adapter.Cancel(ctx, run); err != nil {
			return "", ErrUnavailable
		}
		// If the adapter had already finished the run, persist its outcome instead.
		return m.adapterOutcome(ctx, run.ID), nil
	})
	return err
}

// outcomeWait bounds how long Cancel reads the adapter's stream for its final event.
const outcomeWait = 250 * time.Millisecond

// adapterOutcome returns the stored state matching the adapter's terminal event
// for a run, or "" when the adapter does not know the run or has not ended it
// within outcomeWait (the requested state then applies).
func (m *Manager) adapterOutcome(ctx context.Context, id types.AgentRunID) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outcomeWait)
	defer cancel()
	events, err := m.adapter.Events(ctx, id)
	if err != nil {
		return ""
	}
	for event := range events {
		switch event.Type {
		case EventSucceeded:
			return RunSucceeded
		case EventFailed:
			return RunFailed
		case EventCancelled:
			return RunCancelled
		}
	}
	return ""
}

func (m *Manager) Events(ctx context.Context, runID types.AgentRunID) (<-chan RuntimeEvent, error) {
	run, err := m.Get(ctx, runID)
	if err != nil {
		return nil, err
	}
	events, err := m.adapter.Events(ctx, run.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return m.replay(ctx, run.ID)
		}
		return nil, ErrUnavailable
	}
	return events, nil
}

// Get returns a run of the caller's tenant; foreign and missing runs are ErrNotFound.
func (m *Manager) Get(ctx context.Context, runID types.AgentRunID) (AgentRun, error) {
	scope, _ := tenancy.FromContext(ctx)
	if err := m.authorize(ctx, types.TenantID(scope.TenantID)); err != nil {
		return AgentRun{}, err
	}
	if !types.Valid(runID) {
		return AgentRun{}, ErrNotFound
	}
	return m.store.Get(ctx, runID)
}

// ToErrorV1 maps an SPI error to its HTTP status and ErrorV1. Messages are fixed
// strings and never echo request data, tenant identity or storage detail.
func ToErrorV1(err error, requestID string) (int, *platformv1.ErrorV1) {
	status, code, message := 503, platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAVAILABLE, "unavailable"
	switch {
	case errors.Is(err, ErrUnknownAdapter):
		status, code, message = 400, platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT, "unknown runtime adapter"
	case errors.Is(err, ErrInvalid):
		status, code, message = 400, platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT, "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		status, code, message = 401, platformv1.ErrorCodeV1_ERROR_CODE_V1_UNAUTHENTICATED, "unauthenticated"
	case errors.Is(err, ErrForbidden):
		status, code, message = 403, platformv1.ErrorCodeV1_ERROR_CODE_V1_PERMISSION_DENIED, "permission denied"
	case errors.Is(err, ErrNotFound):
		status, code, message = 404, platformv1.ErrorCodeV1_ERROR_CODE_V1_NOT_FOUND, "not found"
	case errors.Is(err, ErrConflict):
		status, code, message = 409, platformv1.ErrorCodeV1_ERROR_CODE_V1_ALREADY_EXISTS, "conflict"
	case errors.Is(err, ErrPrecondition):
		status, code, message = 412, platformv1.ErrorCodeV1_ERROR_CODE_V1_FAILED_PRECONDITION, "failed precondition"
	}
	return status, &platformv1.ErrorV1{Code: code, Message: message, RequestId: requestID}
}

// EventLog is an in-memory, per-run ordered event log with replaying subscribers. Adapters use it
// to implement Events; it is not durable and not the record: the Manager records the events of the
// runs it supervises in its RunEventStore (WithEventStore, agent_run_events).
type EventLog struct {
	mu   sync.Mutex
	runs map[types.AgentRunID]*runLog
	now  func() time.Time
}

type runLog struct {
	events []RuntimeEvent
	closed bool
	notify chan struct{}
}

func NewEventLog() *EventLog {
	return &EventLog{runs: map[types.AgentRunID]*runLog{}, now: time.Now}
}

// Open creates the log for a run; opening an existing log is a no-op.
func (l *EventLog) Open(id types.AgentRunID) error {
	if !types.Valid(id) {
		return ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.runs[id]; !ok {
		l.runs[id] = &runLog{notify: make(chan struct{})}
	}
	return nil
}

// Known reports whether the run has a log.
func (l *EventLog) Known(id types.AgentRunID) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.runs[id]
	return ok
}

// Append adds the next event; a terminal event closes the log.
func (l *EventLog) Append(id types.AgentRunID, typ EventType, data map[string]string) (RuntimeEvent, error) {
	if !typ.Valid() {
		return RuntimeEvent{}, ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	log, ok := l.runs[id]
	if !ok {
		return RuntimeEvent{}, ErrNotFound
	}
	if log.closed {
		return RuntimeEvent{}, ErrPrecondition
	}
	copied := make(map[string]string, len(data))
	for key, value := range data {
		copied[key] = value
	}
	if len(copied) == 0 {
		copied = nil
	}
	event := RuntimeEvent{RunID: id, Seq: len(log.events) + 1, Type: typ, Data: copied, At: l.now().UTC()}
	log.events = append(log.events, event)
	log.closed = event.Terminal()
	close(log.notify)
	log.notify = make(chan struct{})
	return event, nil
}

// Last returns the most recent event of a run.
func (l *EventLog) Last(id types.AgentRunID) (RuntimeEvent, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	log, ok := l.runs[id]
	if !ok || len(log.events) == 0 {
		return RuntimeEvent{}, false
	}
	return log.events[len(log.events)-1], true
}

// Subscribe replays the run's events and follows new ones. The channel closes
// after the terminal event or when ctx is done.
func (l *EventLog) Subscribe(ctx context.Context, id types.AgentRunID) (<-chan RuntimeEvent, error) {
	l.mu.Lock()
	_, ok := l.runs[id]
	l.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	out := make(chan RuntimeEvent)
	go func() {
		defer close(out)
		next := 0
		for {
			l.mu.Lock()
			log := l.runs[id]
			pending := append([]RuntimeEvent(nil), log.events[next:]...)
			closed, notify := log.closed, log.notify
			l.mu.Unlock()
			for _, event := range pending {
				select {
				case out <- event:
					next++
				case <-ctx.Done():
					return
				}
			}
			// A closed log never grows, so everything is delivered.
			if closed {
				return
			}
			select {
			case <-notify:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
