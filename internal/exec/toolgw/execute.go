package toolgw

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

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	actionInvoke  = "agp.tool.invoke"  // every authorization decision (allow or deny)
	actionExecute = "agp.tool.execute" // completion of an executed (non-dry-run) call
	// actionVerdictRefused: a call refused because the verdict signing key is past its not_after
	//; it has no decision row, the signer refused to sign one.
	actionVerdictRefused    = "agp.tool.verdict_refused"
	reasonVerdictKeyExpired = "verdict_key_expired"
	auditResource           = "agp.tool"

	outcomeDenied   = "denied"
	outcomeAllowed  = "allowed"
	outcomeExecuted = "success"
	outcomeFailed   = "failed"

	eventInvoked = "agp.tool.invoked"
	eventSource  = "urn:pingalert:agentguard:agp:tool-gateway"
	eventSchema  = "https://schemas.agentguard.pingalert.io/v1/tool-invocation.json"
)

// reservationQuery finds a prior live reservation for a key digest among the gateway's
// own audit rows in the tenant bound by RLS; other modules' rows never collide.
const reservationQuery = `SELECT count(*) FROM audit_events WHERE action = 'agp.tool.invoke' AND outcome = 'allowed'
	AND payload_redacted->>'dry_run' = 'false' AND payload_redacted->>'idempotency_key_sha256' = $1`

// keyDigest binds an idempotency key to the gateway namespace; the raw key never enters
// the audit payload.
func keyDigest(key string) string { return digest([]byte("ent-harness/toolgw/idempotency/v1:" + key)) }

// AuditRecord is one redacted gateway decision. It never carries arguments or output,
// only their SHA-256 digests.
type AuditRecord struct {
	RequestID      string
	ActionID       string
	PrincipalID    string
	TraceID        string
	SpanID         string
	IdempotencyKey string
	Capability     string
	ToolVersion    int
	Environment    string
	DryRun         bool
	Outcome        string
	Reason         string
	PolicyBundle   string
	EnvelopeSHA256 string
	OutputSHA256   string
	// AlternativeTool is the tool a steer named (outcome steered only): in the payload as
	// alternative_tool and on the decision row.
	AlternativeTool string
	// SteerReason is the policy's reason text of a steer: in the payload as steer_reason,
	// with any UUID-shaped text redacted (audit payloads may not carry UUIDs).
	SteerReason string
	// AlternativeArgs is the steer's replacement arguments object, nil when the policy
	// named none: kept on the decision row, and signed with the reason.
	AlternativeArgs json.RawMessage
	// Link ids of the run timeline (auditLink). They are written to the agent trail
	// link of the audit row, never into its payload (audit payloads may not carry UUIDs).
	// An empty AgentID means the caller is not an agent and the row is not linked.
	AgentID        string
	AgentRunID     string
	AgentVersionID string
	// TaintLabels is the call's envelope taint as the decision rows record it (
	// recordedTaint): the history a later call of the run reads. Never in the audit payload.
	TaintLabels []string
	// OutputInjectionScore and OutputTaint are the completion row's output score (0..100, decimal) and
	// output taint (output_taint.go): in its payload as output_injection_score,
	// output_classification and output_labels (comma-joined, left out when there is none). Empty and
	// nil on every other row.
	OutputInjectionScore string
	OutputTaint          *taint.Taint
	// Decision is what the decision row of an agp.tool.invoke row adds (decision.go).
	// It is written to policy_decisions in the audit row's transaction, never into the audit
	// row or its payload.
	Decision DecisionFacts
}

// AgentRunLabel is the envelope label carrying the agent run of a call: the caller's word, unless the
// run-token stage replaced it with a verified run token's run (runtoken_register.go).
const AgentRunLabel = "agent_run_id"

// auditLink derives the run-timeline link ids of a call: the authenticated agent principal
// (never the envelope's own claim, so a principal_mismatch deny is linked to the real caller)
// and, only when they are UUIDv7, the agent_run_id and agent_version_id envelope labels.
// Nothing else is read from the labels. A user or service caller has no agent id and its rows
// are written exactly as before. The labels are caller-asserted: the timeline read shows a
// row only under a run of the same agent. A verified run token, later in the call, replaces
// the run and version ids with the token's (runtoken_register.go).
func auditLink(principalID string, principalType platformv1.PrincipalTypeV1, envelope *platformv1.ActionEnvelopeV1) (agentID, runID, versionID string) {
	if principalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT || !types.Valid(types.AgentID(principalID)) {
		return "", "", ""
	}
	labels := envelope.GetLabels()
	if v := labels[AgentRunLabel]; types.Valid(types.AgentRunID(v)) {
		runID = v
	}
	if v := labels[AgentVersionLabel]; types.Valid(types.AgentVersionID(v)) {
		versionID = v
	}
	return principalID, runID, versionID
}

// Recorder persists decisions in the tenant bound to ctx.
//
// Record writes one audit row and, in the same transaction, its decision row: both
// commit or neither does. For an allowed live call that row is written and
// committed before the executor runs and is the durable reservation of the envelope
// idempotency key: Record returns ErrConflict when the key is already reserved (whatever
// happened after that execution), so a retry or a concurrent duplicate never repeats a
// side effect.
// RecordExecuted writes the completion audit row and the agp.tool.invoked
// PlatformCloudEventV1 in one transaction (P0 outbox-requires-audit).
type Recorder interface {
	Record(ctx context.Context, rec AuditRecord) error
	RecordExecuted(ctx context.Context, rec AuditRecord) error
}

// PostgresRecorder is the production Recorder over the P0 AuditWriter and OutboxWriter.
type PostgresRecorder struct {
	DB     *sql.DB
	Audit  audit.AuditWriter
	Outbox events.OutboxWriter
	// Verdicts signs each decision row; nil writes them unsigned.
	Verdicts *decisionlog.VerdictSigner
	// LockTimeout and CompletionLockTimeout are the lock_timeout of each write and of the
	// completion write (audit_lock.go); zero is auditLockTimeout (2 s) and
	// completionLockTimeout (10 s). Tests shorten them.
	LockTimeout           time.Duration
	CompletionLockTimeout time.Duration
}

// begin opens a write transaction whose lock waits end at the lock timeout.
func (p PostgresRecorder) begin(ctx context.Context) (*sql.Tx, error) {
	return p.beginWith(ctx, lockTimeoutSetting(p.LockTimeout, auditLockTimeout))
}

// beginWith opens a transaction bound to the context's tenant whose lock waits end at lockTimeout,
// a lock_timeout value.
func (p PostgresRecorder) beginWith(ctx context.Context, lockTimeout string) (*sql.Tx, error) {
	if p.DB == nil {
		return nil, ErrDependency
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrDependency
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrDependency
	}
	// no lock wait of this write outlasts its lock timeout (audit_lock.go).
	if _, err = tx.ExecContext(ctx, "SELECT set_config('lock_timeout', $1, true)", lockTimeout); err != nil {
		_ = tx.Rollback()
		return nil, ErrDependency
	}
	return tx, nil
}

func (p PostgresRecorder) Record(ctx context.Context, rec AuditRecord) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrDependency
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if rec.Outcome == outcomeAllowed && !rec.DryRun {
		// Reservation: the allowed live row IS the durable claim on the idempotency key.
		// Check and insert happen in one transaction under a per-(tenant, key) advisory
		// lock that is held until commit, so a concurrent duplicate waits and then sees
		// the committed reservation, and any later retry (after withheld output, an
		// executor error or a lost completion record) is refused before execution.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":toolgw:"+rec.IdempotencyKey); err != nil {
			return ErrDependency
		}
		var reserved int
		err = tx.QueryRowContext(ctx, reservationQuery, keyDigest(rec.IdempotencyKey)).Scan(&reserved)
		if err != nil {
			return ErrDependency
		}
		if reserved > 0 {
			return ErrConflict
		}
	}
	written, err := p.appendAuditEvent(ctx, tx, scope, rec, actionInvoke)
	if err != nil {
		return err
	}
	// the decision row of this audit row, under the same commit. A decision that
	// cannot be recorded is a decision that was not audited: nothing is written and the
	// caller answers 503, for an allow and for a deny.
	decisionID, err := appendDecision(ctx, tx, written, rec, p.Verdicts)
	if err != nil {
		if errors.Is(err, errVerdictKeyExpired) {
			// The decision row and its audit row are one commit, so both are rolled back; the
			// refusal is audited in a transaction of its own.
			_ = tx.Rollback()
			p.auditVerdictRefused(ctx, scope, rec)
		}
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrDependency
	}
	recordDecisionID(ctx, decisionID) // only a committed decision is named in the error response
	return nil
}

// auditVerdictRefused writes the audit row of a call refused because the verdict signing key is
// past its not_after: the key id and the not_after, never key material. It is best effort (the
// call answers 503 either way); a failure is not reported to the caller.
func (p PostgresRecorder) auditVerdictRefused(ctx context.Context, scope tenancy.Scope, rec AuditRecord) {
	if p.Verdicts == nil {
		return
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	payload := map[string]string{"capability": rec.Capability, "environment": rec.Environment, "reason": reasonVerdictKeyExpired,
		"key_id": p.Verdicts.KeyID(), "not_after": p.Verdicts.NotAfter().UTC().Format(time.RFC3339Nano)}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + rec.PrincipalID))
	if _, err = p.Audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: time.Now().UTC(), Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionVerdictRefused, Resource: auditResource, Outcome: outcomeDenied, RequestID: rec.RequestID,
		TraceID: rec.TraceID, PolicyBundle: rec.PolicyBundle, Payload: raw,
	}); err != nil {
		return
	}
	_ = tx.Commit()
}

func (p PostgresRecorder) RecordExecuted(ctx context.Context, rec AuditRecord) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrDependency
	}
	// The side effect already happened: the completion write waits longer than the others
	// (completionLockTimeout) before its row and event are lost.
	tx, err := p.beginWith(ctx, lockTimeoutSetting(p.CompletionLockTimeout, completionLockTimeout))
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = p.appendAudit(ctx, tx, scope, rec, actionExecute); err != nil {
		return err
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrDependency
	}
	data, err := structpb.NewStruct(map[string]any{
		"capability": rec.Capability, "tool_version": strconv.Itoa(rec.ToolVersion), "environment": rec.Environment,
		"envelope_sha256": rec.EnvelopeSHA256, "output_sha256": rec.OutputSHA256,
	})
	if err != nil {
		return ErrDependency
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventInvoked, Subject: rec.ActionID,
		Time: time.Now().UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: rec.IdempotencyKey,
		Traceparent: "00-" + rec.TraceID + "-" + rec.SpanID + "-01", Data: data,
	}
	if err = p.Outbox.AddTx(ctx, tx, event); err != nil {
		// OutboxWriter reports a unique violation as "(SQLSTATE 23505)".
		if strings.Contains(err.Error(), "SQLSTATE 23505") {
			return ErrConflict
		}
		return ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return ErrDependency
	}
	return nil
}

// auditUUID is the shape audit_crypto.payload_safe refuses in any payload string.
var auditUUID = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// appendAudit writes the redacted audit row. Payload values are strings only and never
// UUIDs (audit_crypto.payload_safe); the actor is a tenant-scoped principal digest.
func (p PostgresRecorder) appendAudit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, rec AuditRecord, action string) error {
	_, err := p.appendAuditEvent(ctx, tx, scope, rec, action)
	return err
}

// appendAuditEvent is appendAudit returning the row as written (its id and timestamp are what
// the decision row points at).
func (p PostgresRecorder) appendAuditEvent(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, rec AuditRecord, action string) (audit.Event, error) {
	raw, err := json.Marshal(auditPayload(rec))
	if err != nil {
		return audit.Event{}, ErrDependency
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + rec.PrincipalID))
	event := audit.Event{
		TenantID: scope.TenantID, OccurredAt: time.Now().UTC(), Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: action, Resource: auditResource, Outcome: rec.Outcome, RequestID: rec.RequestID,
		TraceID: rec.TraceID, PolicyBundle: rec.PolicyBundle, Payload: raw,
	}
	if rec.AgentID == "" {
		written, err := p.Audit.AppendTx(ctx, tx, event)
		if err != nil {
			return audit.Event{}, ErrDependency
		}
		return written, nil
	}
	// An agent's row is linked, in this transaction, to the agent and (when the envelope named
	// them) to its run, version and action, so the run timeline can find it.
	link := archive.RunLink{AgentID: rec.AgentID, AgentRunID: rec.AgentRunID, AgentVersionID: rec.AgentVersionID}
	if agentVersionID.MatchString(rec.ActionID) { // the UUIDv7 shape (kill_register.go)
		link.ActionID = rec.ActionID
	}
	written, err := archive.AppendAgentRunTrailTx(ctx, tx, link, event)
	if err != nil {
		return audit.Event{}, ErrDependency
	}
	return written, nil
}

// auditPayload is the redacted payload of a gateway audit row: strings only, never a UUID.
func auditPayload(rec AuditRecord) map[string]string {
	payload := map[string]string{
		"capability": rec.Capability, "tool_version": strconv.Itoa(rec.ToolVersion), "environment": rec.Environment,
		"dry_run": strconv.FormatBool(rec.DryRun), "reason": rec.Reason, "envelope_sha256": rec.EnvelopeSHA256,
		"idempotency_key_sha256": keyDigest(rec.IdempotencyKey),
	}
	if rec.OutputSHA256 != "" {
		payload["output_sha256"] = rec.OutputSHA256
	}
	if rec.AlternativeTool != "" {
		payload["alternative_tool"] = rec.AlternativeTool
	}
	if rec.SteerReason != "" {
		payload["steer_reason"] = auditUUID.ReplaceAllString(rec.SteerReason, "[REDACTED]")
	}
	if rec.OutputInjectionScore != "" {
		payload["output_injection_score"] = rec.OutputInjectionScore
	}
	if rec.OutputTaint != nil {
		payload["output_classification"] = string(rec.OutputTaint.Level())
		labels := make([]string, len(rec.OutputTaint.Labels))
		for i, l := range rec.OutputTaint.Labels {
			labels[i] = string(l)
		}
		if len(labels) > 0 {
			payload["output_labels"] = strings.Join(labels, ",")
		}
	}
	return payload
}

// runHooks executes the post-allow chain: observe gate, pre-execute audit, executor. The kill
// switch decided before the first gate and again right before this chain (runKill in
// invoke). It is only ever called after authorize returned allow, so nothing here can run for a
// denied call.
func (g *Gateway) runHooks(ctx context.Context, hooks hookSet, call Call, rec AuditRecord) (Result, error) {
	tm := stageTimerFrom(ctx)
	tm.enter(latObserve)
	allowed, err := hooks.observe.AllowPrivileged(atStage(ctx, StageObserve), call)
	if err != nil {
		return Result{}, ErrDependency
	}
	if !allowed {
		return Result{}, deny("observe_gate")
	}
	// the allowed row records the credential mode the executor will use (standing or not).
	if err = planCredential(ctx, hooks.credential, call); err != nil {
		return Result{}, ErrDependency
	}
	rec.Outcome, rec.Reason = outcomeAllowed, "policy_allow"
	tm.enter(latAudit)
	if err = g.record(atAllowStage(ctx), rec); err != nil {
		if errors.Is(err, ErrConflict) {
			return Result{}, ErrConflict
		}
		return Result{}, ErrDependency
	}
	// A dry run always goes to the in-process stub, never to a registered executor, so a
	// dry run cannot reach an external system whatever is registered.
	executor := hooks.executor
	if call.DryRun {
		executor = InprocStub{}
	}
	tm.enter(latExecute)
	result, err := executor.Execute(ctx, call)
	if err != nil {
		return Result{}, &executionError{cause: err}
	}
	return result, nil
}

// executionError marks a failure after the pre-execute audit row was written.
type executionError struct{ cause error }

func (e *executionError) Error() string { return "toolgw: execution failed" }
func (e *executionError) Unwrap() error { return ErrDependency }

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
