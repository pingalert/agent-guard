package modelgw

// The model gateway's audit record. One agp.model.complete audit row is written per
// completion attempt that passed validation, with the model, the purpose, the usage and the
// metered cost, and never the prompt or the output. When the caller attributed the call to
// an agent (and a run), the row is linked to them through the agent trail in the same
// transaction and the cost is appended to the cost ledger keyed by the run.
//
// The attribution travels in the context, not in ModelRequest: ModelRequest is the pinned
// contract of the P5 Envoy ext_proc path (TestModelRequestContractIsStable).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	// ActionComplete is the audit action of a completion; AuditResource its resource type.
	ActionComplete = "agp.model.complete"
	AuditResource  = "agp.model"

	OutcomeSuccess = "success"
	OutcomeFailed  = "failed"
)

// ErrRecordUnavailable means the audit store could not be reached. Before the provider call it
// is returned only for a completion that names an agent or a run, because only then is the
// store read first: that request is 503 and nothing is spent. A completion that names neither
// is not checked against the store, so it goes ahead and is paid for; if its audit write then
// fails, the row is lost and modelgw.audit_failed is logged (Gateway.record).
var ErrRecordUnavailable = errors.New("modelgw: audit store unavailable")

// AttributionCapability is the capability that lets a caller attribute a completion to an agent
// or a run it is not itself: the reviewed RBAC matrix's agent.manage, the capability of the
// agent routes.
const AttributionCapability = "agent.manage"

var traceID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Attribution is what a caller says a completion belongs to. Every field is optional. AgentID
// and AgentRunID are UUIDv7; TraceID is 32 lowercase hex digits and not all zero. RequestID is
// minted by the HTTP handler and is never request input.
type Attribution struct {
	AgentID    string
	AgentRunID string
	TraceID    string
	RequestID  string
}

// Valid reports whether every present field is well formed.
func (a Attribution) Valid() bool {
	if a.AgentID != "" && !types.Valid(types.AgentID(a.AgentID)) {
		return false
	}
	if a.AgentRunID != "" && !types.Valid(types.AgentRunID(a.AgentRunID)) {
		return false
	}
	if a.TraceID != "" && (!traceID.MatchString(a.TraceID) || strings.Trim(a.TraceID, "0") == "") {
		return false
	}
	return true
}

type attributionKey struct{}

// WithAttribution binds the caller's attribution to the context Complete is called with.
func WithAttribution(ctx context.Context, a Attribution) context.Context {
	return context.WithValue(ctx, attributionKey{}, a)
}

func attributionFrom(ctx context.Context) Attribution {
	a, _ := ctx.Value(attributionKey{}).(Attribution)
	return a
}

// Link is a resolved attribution: the agent, and the run and its version when a run was named.
type Link struct {
	AgentID        string
	AgentRunID     string
	AgentVersionID string
}

// CompletionRecord is one completion attempt. It never carries the prompt or the output.
type CompletionRecord struct {
	RequestID      string
	TraceID        string
	Model          string
	Purpose        string
	Outcome        string // OutcomeSuccess or OutcomeFailed
	Reason         string // the result label: ok, budget_exceeded, provider_error, ...
	Usage          Usage
	CostMicros     int64
	IdempotencyKey string
	Link           Link
	// SegmentSHA256 and InjectionScore are a classify completion's (injection.go): the digest of
	// the segment text and the model's score, never the text.
	SegmentSHA256  string
	InjectionScore string
}

// Recorder persists completion records in the tenant bound to ctx.
//
// Resolve runs before the provider is called: it turns the caller's agent and run ids into a
// Link. A completion is attributed only when the run is a run of the tenant, is running, and
// the verified caller is the run's agent or holds AttributionCapability; an agent named
// without a run needs the same caller. Every other case is ErrNotFound: an id the tenant does
// not have, a run of another agent, a run that has ended and a caller that may not attribute
// are indistinguishable. No ids is the empty Link, decided without reading the store.
// Record writes the audit row, its trail link and the ledger entry in one transaction.
type Recorder interface {
	Resolve(ctx context.Context, agentID, agentRunID string) (Link, error)
	Record(ctx context.Context, rec CompletionRecord) error
}

// CostLedger appends one cost delta for a run inside the caller's tenant-bound transaction and
// returns what to run after the commit (nil when nothing was written). It is
// governance/sre.Store.RecordCost, injected by the composition root (exec never imports
// modules).
type CostLedger func(ctx context.Context, tx *sql.Tx, tenantID, agentID, runID string, micros int64, recordedAt time.Time, idempotencyKey string) (afterCommit func(), err error)

// PostgresRecorder is the production Recorder over the P0 AuditWriter, the agent trail and the
// cost ledger. Cost is optional: without it no ledger entry is written.
type PostgresRecorder struct {
	DB   *sql.DB
	Cost CostLedger
	Now  func() time.Time
}

var _ Recorder = PostgresRecorder{}

func (p PostgresRecorder) begin(ctx context.Context, readOnly bool) (*sql.Tx, tenancy.Scope, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || p.DB == nil {
		return nil, tenancy.Scope{}, ErrRecordUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, tenancy.Scope{}, ErrRecordUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, tenancy.Scope{}, ErrRecordUnavailable
	}
	return tx, scope, nil
}

// mayAttribute reports whether the verified caller may attribute a completion to agentID: it
// is that agent, or its role holds AttributionCapability. The role and the principal are the
// ones the authentication chain bound (audit.WithVerifiedIdentity), decided against the
// reviewed RBAC matrix as every control-api handler decides a capability. No identity (the
// ext_proc path) is never enough.
func mayAttribute(ctx context.Context, agentID string) bool {
	role, principal, ok := audit.VerifiedIdentityFrom(ctx)
	return ok && (principal == agentID || rbac.Allowed(role, AttributionCapability))
}

// Resolve reads the agent registry under tenant RLS. No ids is the empty Link, returned before
// the database is touched. The caller is checked after the read, so a refusal for the caller
// takes the same path as one for the id.
func (p PostgresRecorder) Resolve(ctx context.Context, agentID, agentRunID string) (Link, error) {
	if agentID == "" && agentRunID == "" {
		return Link{}, nil
	}
	if !(Attribution{AgentID: agentID, AgentRunID: agentRunID}).Valid() {
		return Link{}, ErrInvalidRequest
	}
	tx, _, err := p.begin(ctx, true)
	if err != nil {
		return Link{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if agentRunID == "" {
		var known bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)`, agentID).Scan(&known); err != nil {
			return Link{}, ErrRecordUnavailable
		}
		if !known || !mayAttribute(ctx, agentID) {
			return Link{}, ErrNotFound
		}
		return Link{AgentID: agentID}, nil
	}
	// Only a running run takes new cost. The check is made before the provider call, so a
	// completion in flight when its run ends is still recorded.
	var owner, version string
	err = tx.QueryRowContext(ctx, `SELECT v.agent_id::text, v.id::text FROM agent_runs r
		JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id WHERE r.id = $1 AND r.state = 'running'`, agentRunID).Scan(&owner, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrNotFound
	}
	if err != nil {
		return Link{}, ErrRecordUnavailable
	}
	if (agentID != "" && agentID != owner) || !mayAttribute(ctx, owner) {
		return Link{}, ErrNotFound
	}
	return Link{AgentID: owner, AgentRunID: agentRunID, AgentVersionID: version}, nil
}

// completionKeyDigest binds an idempotency key to the gateway namespace; the raw key never
// enters the audit payload.
func completionKeyDigest(key string) string {
	sum := sha256.Sum256([]byte("ent-harness/modelgw/idempotency/v1:" + key))
	return hex.EncodeToString(sum[:])
}

// Record writes the audit row, links it and appends the cost. Payload values are strings and
// never UUIDs (audit_crypto.payload_safe); usage keys avoid the redacted word "token".
func (p PostgresRecorder) Record(ctx context.Context, rec CompletionRecord) error {
	if rec.Outcome != OutcomeSuccess && rec.Outcome != OutcomeFailed {
		return ErrInvalidRequest
	}
	tx, scope, err := p.begin(ctx, false)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	fields := map[string]string{
		"model": rec.Model, "purpose": rec.Purpose, "reason": rec.Reason,
		"usage_input": strconv.FormatInt(rec.Usage.InputTokens, 10), "usage_output": strconv.FormatInt(rec.Usage.OutputTokens, 10),
		"cost_micros": strconv.FormatInt(rec.CostMicros, 10), "idempotency_key_sha256": completionKeyDigest(rec.IdempotencyKey),
	}
	if rec.SegmentSHA256 != "" {
		fields["segment_sha256"] = rec.SegmentSHA256
	}
	if rec.InjectionScore != "" {
		fields["injection_score"] = rec.InjectionScore
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return ErrRecordUnavailable
	}
	now := time.Now().UTC()
	if p.Now != nil {
		now = p.Now().UTC()
	}
	now = now.Truncate(time.Microsecond)
	event := audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: completionActor(ctx, scope.TenantID), Action: ActionComplete,
		Resource: AuditResource, Outcome: rec.Outcome, RequestID: rec.RequestID, TraceID: rec.TraceID, Payload: payload,
	}
	var written audit.Event
	if rec.Link.AgentID == "" {
		written, err = (audit.AuditWriter{}).AppendTx(ctx, tx, event)
	} else {
		written, err = archive.AppendAgentRunTrailTx(ctx, tx, archive.RunLink{AgentID: rec.Link.AgentID, AgentRunID: rec.Link.AgentRunID,
			AgentVersionID: rec.Link.AgentVersionID}, event)
	}
	if err != nil {
		return ErrRecordUnavailable
	}
	var afterCommit func()
	if p.Cost != nil && ledgered(rec) {
		// One ledger entry per completion: the key is the audit event, so a caller that reuses
		// its idempotency key for a second paid completion is still counted twice.
		afterCommit, err = p.Cost(ctx, tx, scope.TenantID, rec.Link.AgentID, rec.Link.AgentRunID, rec.CostMicros, written.OccurredAt,
			"modelgw/complete/"+written.ID)
		if err != nil {
			return ErrRecordUnavailable
		}
	}
	if err = tx.Commit(); err != nil {
		return ErrRecordUnavailable
	}
	if afterCommit != nil {
		afterCommit()
	}
	return nil
}

// completionActor is the tenant-scoped digest of the verified principal (the same derivation
// as the Tool Gateway's rows), or the gateway itself when no human or workload identity is
// bound (the ext_proc path).
func completionActor(ctx context.Context, tenantID string) string {
	_, principal, ok := audit.VerifiedIdentityFrom(ctx)
	if !ok {
		return "service:modelgw"
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + principal))
	return "principal:" + hex.EncodeToString(sum[:])
}

// ledgered reports whether a completion record appends a cost-ledger entry: a paid completion,
// an unusable answer the provider was paid for and a stream ended after the provider
// answered, each linked to an agent and a run; never a replay, which spent nothing.
func ledgered(rec CompletionRecord) bool {
	switch {
	case rec.Link.AgentID == "" || rec.Link.AgentRunID == "":
		return false
	case rec.Reason == resultUnusable || streamPaidResults[rec.Reason]:
		return true
	}
	return rec.Outcome == OutcomeSuccess && rec.Reason != resultReplayed
}
