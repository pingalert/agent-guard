package sre

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// Reason values for KillRecommendation. ReasonMalformedStats is the fail-closed outcome:
// telemetry Recommend could not classify still produces a recommendation rather than
// silently letting a possibly-runaway agent continue unflagged.
const (
	ReasonLoopCount      = "loop_count_threshold"
	ReasonCostSpike      = "cost_spike"
	ReasonMalformedStats = "malformed_stats_fail_closed"
)

// MetricKillRecommendationsTotal is the metric name deploy/grafana/p5-agent-sre.json and
// deploy/alerts/p5-agent-sre.yaml reference for recommendation volume by reason.
const MetricKillRecommendationsTotal = "agp_sre_kill_recommendations_total"

// eventType/eventSource/eventSchema/actionRecommend/resourceType/capability/purpose back
// the redacted audit row and PlatformCloudEventV1 RecordRecommendation writes.
const (
	eventType       = "sre.kill-recommended"
	eventSource     = "urn:pingalert:agentguard:agp:sre"
	eventSchema     = "https://schemas.agentguard.pingalert.io/v1/sre-kill-recommendation-event.json"
	actionRecommend = "sre.kill_recommend"
	resourceType    = "agent_run"
	envelopePurpose = "agp.sre"
	// capability reuses the reviewed P0 RBAC capability for agent lifecycle actions (the RBAC
	// matrix is P0-owned; this pack does not fork it, matching the A2A precedent).
	capability = "agent.manage"
)

// KillRecommendation is advisory only (spec): RunawayDetector.Recommend never calls POST
// /v1/kill. AgentRunID/Reason/Score are the spec's literal field list
// (`KillRecommendation{agent_run_id,reason,score}`); Scope/ScopeID are additive (like
// KillRecord.ID is additive to its spec list in internal/shared/kill) — they name the exact
// kill scope an operator would engage through the P3 fabric, consuming its Scope type by
// reference only.
type KillRecommendation struct {
	AgentRunID string
	Reason     string
	Score      float64
	Scope      kill.Scope
	ScopeID    string
}

// RunawayDetector recommends kills; it never engages one. It holds no state and no kill
// client: nothing in this package can reach POST /v1/kill.
type RunawayDetector struct{}

// Recommend evaluates stats for the named agent and reports a recommendation, or nil, nil
// when neither threshold fires. Malformed stats fail closed: Recommend still returns a
// recommendation (ReasonMalformedStats) instead of silently skipping an agent run whose
// telemetry could not be classified; a malformed agentID, which cannot be turned into a
// valid kill scope at all, is the one case Recommend refuses outright.
func (RunawayDetector) Recommend(agentID string, stats RunStats) (*KillRecommendation, error) {
	if !kill.ValidScopeID(kill.ScopeAgent, agentID) {
		return nil, ErrInvalidStats
	}
	trigger, err := Evaluate(stats)
	if err != nil {
		return &KillRecommendation{AgentRunID: stats.AgentRunID, Reason: ReasonMalformedStats, Score: 1, Scope: kill.ScopeAgent, ScopeID: agentID}, nil
	}
	if !trigger.Any() {
		return nil, nil
	}
	reason, score := severity(trigger, stats)
	return &KillRecommendation{AgentRunID: stats.AgentRunID, Reason: reason, Score: score, Scope: kill.ScopeAgent, ScopeID: agentID}, nil
}

// severity picks the recommendation reason and a score where 1.0 means exactly at the
// triggering threshold and higher means further over it. Both signals can fire together
// (reason names both; score is the more severe of the two).
func severity(trigger Trigger, stats RunStats) (string, float64) {
	loopScore := float64(stats.LoopCount) / float64(LoopCountThreshold)
	costScore := 0.0
	if trigger.CostSpike {
		if stats.PriorWindowCostMicros == 0 {
			costScore = 1 // no prior spend to divide by; any spend at all is "at threshold".
		} else {
			costScore = float64(stats.CostMicros) / (float64(CostSpikeMultiplier) * float64(stats.PriorWindowCostMicros))
		}
	}
	switch {
	case trigger.LoopCount && trigger.CostSpike:
		score := loopScore
		if costScore > score {
			score = costScore
		}
		return ReasonLoopCount + "+" + ReasonCostSpike, score
	case trigger.CostSpike:
		return ReasonCostSpike, costScore
	default:
		return ReasonLoopCount, loopScore
	}
}

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)

	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// RecordActor identifies the trusted process recording a recommendation (a detector
// worker, never an end user): a system PrincipalID, request/trace correlation, and an
// idempotency key so a retried evaluation of the same window never double-records.
type RecordActor struct {
	PrincipalID, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

func (a RecordActor) valid() bool {
	return types.Valid(types.PrincipalID(a.PrincipalID)) && types.Valid(types.PrincipalID(a.RequestID)) &&
		traceHex.MatchString(a.TraceID) && spanHex.MatchString(a.SpanID) &&
		strings.Trim(a.TraceID, "0") != "" && strings.Trim(a.SpanID, "0") != "" &&
		safeKey.MatchString(a.IdempotencyKey) && slices.Contains(environments, a.Environment)
}

// ErrInvalidActor / ErrInvalidRecommendation report presence/shape failures kept separate
// from ErrUnavailable so callers never confuse a bad input with a storage outage.
var (
	ErrInvalidActor          = errors.New("sre: invalid actor")
	ErrInvalidRecommendation = errors.New("sre: invalid recommendation")
)

// recommendationDigest binds a recommendation's exact content (never its idempotency key,
// never a per-call value like the envelope's fresh action id or occurred_at) so a retry can
// be told apart from a same-key, different-content conflict, mirroring
// costDigest (cost.go) and internal/shared/kill's request_sha256.
func recommendationDigest(tenantID string, rec KillRecommendation) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("ent-harness/sre/recommend/v1:%s:%s:%s:%s:%s:%s",
		tenantID, rec.AgentRunID, rec.Reason, strconv.FormatFloat(rec.Score, 'f', 6, 64), rec.Scope, rec.ScopeID)))
	return hex.EncodeToString(sum[:])
}

// existingRecommendationDigest looks up the request_sha256 embedded in an already-recorded
// recommendation's outbox event data (never a raw id — see the payload comment below), by
// the same (tenant, idempotency key) RecordRecommendation itself would insert under. Found
// is false only when no row exists yet.
func existingRecommendationDigest(ctx context.Context, tx *sql.Tx, tenantID, idempotencyKey string) (digest string, found bool, err error) {
	err = tx.QueryRowContext(ctx, "SELECT payload->'data'->>'request_sha256' FROM outbox_events WHERE tenant_id=$1 AND idempotency_key=$2",
		tenantID, idempotencyKey).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return digest, true, nil
}

// RecordRecommendation writes the redacted audit row and the sre.kill-recommended
// PlatformCloudEventV1 in the caller's already tenant-bound transaction (spec "emits
// PlatformCloudEventV1 type sre.kill_recommended ... leaves engage to operators"). The
// event type is hyphenated (sre.kill-recommended) rather than the spec's literal
// underscored spelling: internal/shared/contracts.ParseCloudEventJSON requires every
// CloudEvents type segment to match ^[a-z][a-z0-9-]*$ (no underscore), matching every other
// event type already in the codebase (e.g. agp.a2a.peer-call.created); this is a
// documented, necessary deviation from the spec's literal string, not a design choice. It
// never calls kill.Service or POST /v1/kill: this function's only Postgres writes are the
// shared P0 audit_events/outbox_events tables (audit and outbox commit together, or neither
// does — AddTx enforces the same-transaction requirement).
//
// Idempotent on (tenant, actor.IdempotencyKey) via a stored content digest:
// a true replay (same key, same recommendation content) is a no-op success that writes
// neither a new audit row nor a new outbox event nor double-counts the recommendations
// metric — checked and short-circuited before any write, so a replay can never leave a
// stray audit row behind a rejected outbox insert. The same key reused for a different
// recommendation is ErrIdempotencyConflict, never silently ignored and never the original
// silently returned.
//
// The returned afterCommit is non-nil only when a new audit row and outbox event were
// actually written; the caller must call it after their own tx.Commit() succeeds, never
// before and never on a rolled-back transaction (this function does
// not own the transaction, so incrementing the metric here would over-count on a later
// rollback). Calling afterCommit is safe even when metrics is nil.
func RecordRecommendation(ctx context.Context, tx *sql.Tx, tenantID string, actor RecordActor, now time.Time, rec KillRecommendation, metrics *Metrics) (afterCommit func(), err error) {
	if tx == nil {
		return nil, ErrUnavailable
	}
	if !types.Valid(types.TenantID(tenantID)) {
		return nil, ErrInvalidRecommendation
	}
	if !actor.valid() {
		return nil, ErrInvalidActor
	}
	if rec.Reason == "" || rec.Scope != kill.ScopeAgent || !kill.ValidScopeID(rec.Scope, rec.ScopeID) {
		return nil, ErrInvalidRecommendation
	}
	digest := recommendationDigest(tenantID, rec)
	existing, found, err := existingRecommendationDigest(ctx, tx, tenantID, actor.IdempotencyKey)
	if err != nil {
		return nil, ErrUnavailable
	}
	if found {
		if existing != digest {
			return nil, ErrIdempotencyConflict
		}
		return nil, nil // true replay: idempotent no-op, no duplicate audit/outbox/metric
	}
	envelopeDigest, err := recommendationEnvelope(tenantID, actor, now, rec)
	if err != nil {
		return nil, err
	}
	// The redacted payload carries no id (agent_run_id/scope_id are UUIDs and
	// audit_crypto.payload_safe rejects any UUID-shaped string in a payload value): only the
	// reason, score, trigger scope and this call's own content digest (also not UUID-shaped),
	// none of which is classified or identifying on its own.
	data := map[string]string{
		"envelope_sha256": envelopeDigest,
		"reason":          rec.Reason,
		"score":           strconv.FormatFloat(rec.Score, 'f', 6, 64),
		"scope":           string(rec.Scope),
		"request_sha256":  digest,
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return nil, ErrUnavailable
	}
	actorSum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + actor.PrincipalID))
	writer := audit.AuditWriter{}
	if _, err = writer.AppendTx(ctx, tx, audit.Event{
		TenantID: tenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(actorSum[:]),
		Action: actionRecommend, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return nil, ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return nil, ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, ErrUnavailable
	}
	event := &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventType, Subject: rec.ScopeID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: tenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}
	outbox := events.OutboxWriter{}
	if err = outbox.AddTx(ctx, tx, event); err != nil {
		return nil, ErrUnavailable
	}
	return func() { metrics.ObserveRecommendation(rec.Reason) }, nil
}

// riskScore clamps a recommendation's severity score (1.0 == at threshold, unbounded above)
// onto the envelope's required 0-100 range: at-threshold recommendations score 33, and
// severity beyond that scales up to the 100 ceiling contracts.ParseActionEnvelopeJSON enforces.
func riskScore(score float64) uint32 {
	scaled := score * 33
	switch {
	case scaled < 0:
		return 0
	case scaled > 100:
		return 100
	default:
		return uint32(scaled)
	}
}

// recommendationEnvelope derives and validates the ActionEnvelopeV1 whose digest binds the
// audit row and event to this authorization input, mirroring
// internal/modules/governance/a2a.Service.envelope. The principal is PRINCIPAL_TYPE_V1_
// SERVICE: RecordRecommendation is only ever called by a trusted detector process, never on
// behalf of an interactive user.
func recommendationEnvelope(tenantID string, actor RecordActor, now time.Time, rec KillRecommendation) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundle, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := riskScore(rec.Score)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: tenantID,
		Principal:      &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE},
		Purpose:        envelopePurpose,
		Capability:     capability,
		Resource:       &platformv1.ResourceRefV1{Type: resourceType, Id: rec.ScopeID},
		Environment:    actor.Environment,
		Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_HIGH, Score: &score},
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
