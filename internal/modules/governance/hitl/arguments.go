package hitl

// Arguments view: GET /v1/approvals/{id}/arguments returns the stored
// arguments of one approval's refused tool call, redacted server-side with the Tool Gateway's
// own secret-scan.v1 pipeline (internal/shared/secretscan), or withholds them. It is a read:
// no row, audit record, outbox event or workflow signal is written.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/secretscan"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

// ArgumentsSchema is the schema_version of every ApprovalArgumentsV1.
const ArgumentsSchema = "approval-arguments.v1"

// ApprovalArgumentsV1 states.
const (
	ArgsRedacted = "redacted"
	ArgsWithheld = "withheld"
)

// Withheld reasons, in the order the gate checks them.
const (
	WithheldUnknown        = "classification_unknown"
	WithheldClassification = "classification_withheld"
	WithheldPII            = "pii_withheld"
	WithheldUnsafe         = "unsafe_output"
)

// integrityMessage is the public ErrorV1 message of the 412.
const integrityMessage = "arguments_integrity_failed"

var (
	// errArgumentsIntegrity is the 412 for a stored invocation that no longer matches its row.
	errArgumentsIntegrity = fmt.Errorf("%s: %w", integrityMessage, ErrPrecondition)
	// errWithheldUnsafe is the redaction stage's verdict for output it cannot prove clean.
	errWithheldUnsafe = errors.New("arguments withheld: unsafe output")
)

// ArgumentsRedaction names the rule set that ran and how many spans it replaced.
type ArgumentsRedaction struct {
	RulesVersion  string `json:"rules_version"`
	RedactedCount int    `json:"redacted_count"`
}

// ApprovalArgumentsV1 is the response of GET /v1/approvals/{id}/arguments. Arguments is
// non-null if and only if State is "redacted"; it never carries the envelope, dry_run, token
// material, the object key or any finding offset.
type ApprovalArgumentsV1 struct {
	SchemaVersion  string             `json:"schema_version"`
	ApprovalID     string             `json:"approval_id"`
	ArgsSHA256     string             `json:"args_sha256"`
	State          string             `json:"state"`
	Arguments      json.RawMessage    `json:"arguments"`
	WithheldReason *string            `json:"withheld_reason"`
	Redaction      ArgumentsRedaction `json:"redaction"`
}

// Metrics carry bounded labels only (state, reason, a count histogram): never a key, value,
// tenant, principal or object key.
var (
	argumentsViews = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "hitl_arguments_views_total", Help: "Approval arguments views served, by state and withheld reason.",
	}, []string{"state", "reason"})
	argumentsRedactions = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "hitl_arguments_redactions", Help: "Redactions made per served approval arguments view.",
		Buckets: []float64{0, 1, 2, 5, 10, 50},
	})
)

// RegisterArgumentsMetrics registers the arguments view and create-guard metrics.
func RegisterArgumentsMetrics(reg prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{argumentsViews, argumentsRedactions, identityRejections} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

// argumentsRoute serves GET /v1/approvals/{id}/arguments. Order: pack (the handler wrapper,
// 404) -> identity (401) -> agent.manage (403) -> query (400) -> row (404) -> object (503) ->
// integrity (412).
func (s *Service) argumentsRoute(w http.ResponseWriter, r *http.Request) {
	view, err := s.Arguments(r.Context(), pathID(r), r.URL.RawQuery)
	if err != nil {
		writeArgumentsError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// writeArgumentsError is writeError, except the integrity 412 names arguments_integrity_failed.
func writeArgumentsError(w http.ResponseWriter, r *http.Request, err error) {
	if !errors.Is(err, errArgumentsIntegrity) {
		writeError(w, r, err)
		return
	}
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": integrityMessage, "request_id": requestID, "details": []string{}})
}

// Arguments returns the redacted (or withheld) stored arguments of approval id. It has the
// authorization of GET /v1/approvals/{id} and is available in every approval state. rawQuery
// must be empty: the route takes no parameters.
func (s *Service) Arguments(ctx context.Context, id, rawQuery string) (view ApprovalArgumentsV1, err error) {
	ctx, span := otel.Tracer("agent-guard/governance/hitl").Start(ctx, "hitl.arguments.get")
	defer func() {
		status, _ := StatusOf(err)
		if err == nil {
			status = http.StatusOK
		}
		reason := ""
		if view.WithheldReason != nil {
			reason = *view.WithheldReason
		}
		span.SetAttributes(attribute.Int("hitl.result", status/100*100), attribute.String("hitl.withheld_reason", reason),
			attribute.String("hitl.redactions_bucket", countBucket(view.Redaction.RedactedCount)))
		span.End()
	}()
	if _, _, err = s.authorize(ctx, capability, false); err != nil {
		return ApprovalArgumentsV1{}, err
	}
	if rawQuery != "" {
		return ApprovalArgumentsV1{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false, "")
	if err != nil {
		return ApprovalArgumentsV1{}, err
	}
	defer tx.Rollback()
	r, err := rowByID(ctx, tx, id, false)
	if err != nil {
		return ApprovalArgumentsV1{}, storeErr(err)
	}
	if err = commit(tx); err != nil {
		return ApprovalArgumentsV1{}, err
	}
	// The object read happens with no transaction open.
	view, err = s.argumentsFor(ctx, r)
	if err != nil {
		return ApprovalArgumentsV1{}, err
	}
	reason := ""
	if view.WithheldReason != nil {
		reason = *view.WithheldReason
	}
	argumentsViews.WithLabelValues(view.State, reason).Inc()
	if view.State == ArgsRedacted {
		argumentsRedactions.Observe(float64(view.Redaction.RedactedCount))
	}
	return view, nil
}

// argumentsFor loads the invocation of row r, checks its integrity against the row, applies
// the withhold gate and then the redaction pipeline.
func (s *Service) argumentsFor(_ context.Context, r row) (ApprovalArgumentsV1, error) {
	if s.objects == nil {
		return ApprovalArgumentsV1{}, ErrUnavailable
	}
	ref, raw, err := s.objects.Get(r.TenantID, r.ArgsRef)
	if err != nil || ref.TenantID != r.TenantID {
		return ApprovalArgumentsV1{}, ErrUnavailable
	}
	// Integrity: exactly the checks resumeInvocation applies before a resume.
	var inv Invocation
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&inv); err != nil || inv.ToolVersion == nil || *inv.ToolVersion != r.ToolVersion {
		return ApprovalArgumentsV1{}, errArgumentsIntegrity
	}
	if digest, err := ArgumentsDigest(inv.Arguments); err != nil || digest != r.ArgsSHA256 {
		return ApprovalArgumentsV1{}, errArgumentsIntegrity
	}
	env, err := contracts.ParseActionEnvelopeJSON(inv.Envelope)
	if err != nil || env.GetTenantId() != r.TenantID || env.GetPrincipal().GetId() != r.RequesterPrincipalID ||
		env.GetCapability() != r.Capability || canonicalEnvironment(env.GetEnvironment()) != r.Environment ||
		env.GetResource().GetType() != r.Resource.Type || env.GetResource().GetId() != r.Resource.ID {
		return ApprovalArgumentsV1{}, errArgumentsIntegrity
	}
	view := ApprovalArgumentsV1{SchemaVersion: ArgumentsSchema, ApprovalID: r.ID, ArgsSHA256: r.ArgsSHA256,
		Redaction: ArgumentsRedaction{RulesVersion: secretscan.RulesVersion}}
	// Withhold gate. The object store reports the label hitl wrote at create (the envelope's
	// first classification, default internal; object metadata since) and it is checked
	// like every envelope value: confidential or above withholds, an unparseable label withholds
	// as classification_unknown. An object stored without a label (before) reports ""
	// and contributes nothing beyond the envelope it was written from.
	labels := append([]string{}, env.GetClassification()...)
	if ref.Classification != "" {
		labels = append(labels, ref.Classification)
	}
	if reason := withholdReason(labels, taint.LabeledPII(env)); reason != "" {
		return withheld(view, reason), nil
	}
	clean, count, err := redactArguments(inv.Arguments)
	if errors.Is(err, errWithheldUnsafe) {
		return withheld(view, WithheldUnsafe), nil
	}
	if err != nil {
		return ApprovalArgumentsV1{}, ErrUnavailable
	}
	view.State, view.Arguments, view.Redaction.RedactedCount = ArgsRedacted, clean, count
	return view, nil
}

// withholdReason is the gate: an unparseable classification, then confidential or above,
// then labeled PII. The first match wins; "" serves the arguments (redacted).
func withholdReason(labels []string, labeledPII bool) string {
	highest := -1
	for _, raw := range labels {
		c, err := taint.ParseClassification(raw)
		if err != nil {
			return WithheldUnknown
		}
		if c.Rank() > highest {
			highest = c.Rank()
		}
	}
	if highest >= taint.Confidential.Rank() {
		return WithheldClassification
	}
	if labeledPII {
		return WithheldPII
	}
	return ""
}

// redactArguments runs the Tool Gateway's model-visible sanitizer with no SecretProvider
// values (an approval holds no resolved credentials). ErrUnsafeOutput becomes
// errWithheldUnsafe; any other failure is returned as is.
func redactArguments(arguments json.RawMessage) (json.RawMessage, int, error) {
	clean, count, err := secretscan.Sanitizer{}.Sanitize(arguments, nil)
	if errors.Is(err, secretscan.ErrUnsafeOutput) {
		return nil, 0, errWithheldUnsafe
	}
	if err != nil {
		return nil, 0, err
	}
	return clean, count, nil
}

func withheld(view ApprovalArgumentsV1, reason string) ApprovalArgumentsV1 {
	view.State, view.Arguments, view.WithheldReason = ArgsWithheld, nil, &reason
	view.Redaction.RedactedCount = 0
	return view
}

// countBucket is a bounded span attribute for a redaction count.
func countBucket(n int) string {
	switch {
	case n == 0:
		return "0"
	case n == 1:
		return "1"
	case n <= 5:
		return "2-5"
	default:
		return "6+"
	}
}
