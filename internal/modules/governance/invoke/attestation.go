package invoke

// Invoke-time attestation enforcement. The gate admits a run
// start on a current, unexpired QUALIFIED head; this checker then requires that head's attested
// evidence (EvidenceEnvelopeV1, verified by the public internal/shared/qualification.Client) to
// be current for exactly what is about to run: the subject fingerprint AGP recomputes itself,
// the run's purpose and environment, a coverage mode the environment accepts
// (policies/governance/attestation.rego), an unexpired and unrevoked attestation from a trusted
// key, and the QUALIFIED state. Anything else is FAILED_PRECONDITION (412) before the run row,
// its audit row or its event is written, and therefore before any model or tool call; evidence
// that cannot be fetched is 503. Every denial is audited. This file never imports
// internal/modules/dataeval and never reads DEP tables: evidence arrives only through the
// public client (or the clientcache.go cache over it).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/qualification"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Verification outcomes and decision reasons (attestation.rego). Reasons are the bounded label
// set written to the denial audit row and the metrics.
const (
	ReasonCurrent             = "current"
	ReasonMissing             = "missing"
	ReasonStale               = "stale"
	ReasonExpired             = "expired"
	ReasonRevoked             = "revoked"
	ReasonUnverifiable        = "unverifiable"
	ReasonFingerprintMismatch = "fingerprint_mismatch"
	ReasonScopeMismatch       = "scope_mismatch"
	ReasonStateNotQualified   = "state_not_qualified"
	ReasonUnavailable         = "unavailable"
)

// Decision outcomes (attestation.rego).
const (
	OutcomeAllow              = "allow"
	OutcomeFailedPrecondition = "failed_precondition"
	OutcomeUnavailable        = "unavailable"
)

const (
	// DefaultCheckTimeout bounds every evidence fetch of one run start.
	DefaultCheckTimeout = 5 * time.Second
	// MaxCheckTimeout is the longest configurable bound (the check holds the run-start
	// transaction open).
	MaxCheckTimeout = 30 * time.Second
	// DeniedAction is the audit action of a denied run start.
	DeniedAction = "agp.agent.run.attestation.denied"

	denialAuditTimeout = 5 * time.Second
)

var (
	// ErrAttestationNotCurrent: the attested evidence is missing, stale, expired, revoked,
	// unverifiable, for another subject, purpose, environment or coverage, or not QUALIFIED.
	ErrAttestationNotCurrent = fmt.Errorf("agent version qualification evidence is not current: %w", agent.ErrPrecondition)
	// ErrAttestationUnavailable: the evidence could not be fetched or the checker cannot decide.
	ErrAttestationUnavailable = fmt.Errorf("qualification evidence unavailable: %w", agent.ErrUnavailable)
)

// acceptedCoverage mirrors attestation.rego accepted_coverage. Order matters: full first.
var acceptedCoverage = map[string][]string{
	"local":          {qualification.CoverageFull, qualification.CoveragePartial},
	"ci":             {qualification.CoverageFull, qualification.CoveragePartial},
	"staging":        {qualification.CoverageFull},
	"prod-saas":      {qualification.CoverageFull},
	"dedicated":      {qualification.CoverageFull},
	"hybrid-control": {qualification.CoverageFull},
	"hybrid-dp":      {qualification.CoverageFull},
	"airgap":         {qualification.CoverageFull},
}

var notCurrent = []string{ReasonMissing, ReasonStale, ReasonExpired, ReasonRevoked, ReasonUnverifiable, ReasonFingerprintMismatch, ReasonScopeMismatch}

// AcceptedCoverage returns the coverage modes a run in environment accepts, strictest first; an
// unknown environment accepts none.
func AcceptedCoverage(environment string) []string {
	return slices.Clone(acceptedCoverage[environment])
}

// EvidenceInput is the attestation.rego input.
type EvidenceInput struct {
	Environment  string `json:"environment"`
	Verification string `json:"verification"`
	State        string `json:"state"`
	CoverageMode string `json:"coverage_mode"`
}

// EvidenceDecision is the Go form of attestation.rego's decision (TestAttestationPolicyParity
// pins them together): only current QUALIFIED evidence whose coverage the environment accepts
// is allowed; unavailable is retryable; anything else fails the precondition.
func EvidenceDecision(in EvidenceInput) (outcome, reason string) {
	switch {
	case in.Verification == ReasonCurrent && in.State == qualification.StateQualified && slices.Contains(acceptedCoverage[in.Environment], in.CoverageMode):
		return OutcomeAllow, ReasonCurrent
	case in.Verification == ReasonCurrent && in.State != qualification.StateQualified:
		return OutcomeFailedPrecondition, ReasonStateNotQualified
	case in.Verification == ReasonCurrent:
		return OutcomeFailedPrecondition, ReasonScopeMismatch
	case slices.Contains(notCurrent, in.Verification):
		return OutcomeFailedPrecondition, in.Verification
	case in.Verification == ReasonUnavailable:
		return OutcomeUnavailable, ReasonUnavailable
	}
	return OutcomeFailedPrecondition, ReasonUnverifiable
}

// verification classifies a public client result. Errors without a not-current verdict
// (transport, timeout, unknown) are unavailable; a qualification id or expectation the client
// refuses can never be verified.
func verification(err error) string {
	switch {
	case err == nil:
		return ReasonCurrent
	case errors.Is(err, qualification.ErrMissing):
		return ReasonMissing
	case errors.Is(err, qualification.ErrStale):
		return ReasonStale
	case errors.Is(err, qualification.ErrExpired):
		return ReasonExpired
	case errors.Is(err, qualification.ErrRevoked):
		return ReasonRevoked
	case errors.Is(err, qualification.ErrFingerprintMismatch):
		return ReasonFingerprintMismatch
	case errors.Is(err, qualification.ErrScopeMismatch):
		return ReasonScopeMismatch
	case errors.Is(err, qualification.ErrUnverifiable), errors.Is(err, qualification.ErrInvalid):
		return ReasonUnverifiable
	case errors.Is(err, qualification.ErrNotCurrent):
		return ReasonUnverifiable
	}
	return ReasonUnavailable
}

// EvidenceVerifier verifies one qualification's attested evidence against what the consumer is
// about to run. *qualification.Client and *CachedVerifier implement it.
type EvidenceVerifier interface {
	Verify(ctx context.Context, qualificationID string, want qualification.Expectation) (qualification.Evidence, error)
}

// SubjectResolver returns the subject AGP is about to run for a start: the agent version's
// artifact and config digests and the model, prompt, tool and policy digests of the runtime
// configuration that will execute it. The checker recomputes the fingerprint from it; it never
// takes the fingerprint from the evidence.
type SubjectResolver interface {
	Subject(ctx context.Context, req StartRequest) (qualification.Subject, error)
}

// SubjectResolverFunc adapts a function to SubjectResolver.
type SubjectResolverFunc func(ctx context.Context, req StartRequest) (qualification.Subject, error)

func (f SubjectResolverFunc) Subject(ctx context.Context, req StartRequest) (qualification.Subject, error) {
	return f(ctx, req)
}

// Denial is one denied run start, as audited.
type Denial struct {
	TenantID       types.TenantID
	AgentVersionID types.AgentVersionID
	PrincipalID    types.PrincipalID
	Purpose        string
	Environment    string
	Reason         string
	// SubjectReason names why the run's subject could not be resolved (the SubjectRefusal of the
	// resolver, e.g. bundle_expired); empty otherwise. It is audited beside Reason.
	SubjectReason    string
	QualificationIDs []string
}

// SubjectRefusal is implemented by the error a SubjectResolver returns when it refuses with a
// named reason. The start is still the 503 ErrAttestationUnavailable; the reason is added to the
// denial's audit row as subject_reason.
type SubjectRefusal interface {
	error
	SubjectReason() string
}

// DenialRecorder records a denied run start. It runs outside the run-start transaction (which
// rolls back), so the record survives the denial.
type DenialRecorder interface {
	RecordDenial(ctx context.Context, d Denial) error
}

// DenialRecorderFunc adapts a function to DenialRecorder.
type DenialRecorderFunc func(ctx context.Context, d Denial) error

func (f DenialRecorderFunc) RecordDenial(ctx context.Context, d Denial) error { return f(ctx, d) }

// AuditDenials appends each denial to the tenant's hash-chained audit log in its own committed
// transaction (tenant bound from ctx). The payload holds the reason, purpose, environment, an
// agent-version digest and the attestation references (digests, never qualification ids).
type AuditDenials struct {
	DB *sql.DB
}

func (a AuditDenials) RecordDenial(ctx context.Context, d Denial) error {
	if a.DB == nil {
		return ErrAttestationUnavailable
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), denialAuditTimeout)
	defer cancel()
	tenant := string(d.TenantID)
	refs := make([]string, 0, len(d.QualificationIDs))
	for _, id := range d.QualificationIDs {
		refs = append(refs, qualification.AttestationRef(tenant, id))
	}
	fields := map[string]any{
		"reason":               d.Reason,
		"purpose":              d.Purpose,
		"environment":          d.Environment,
		"agent_version_sha256": sha256Hex("ent-harness/agent-version/v1:" + tenant + ":" + string(d.AgentVersionID)),
		"attestation_refs":     refs,
	}
	if d.SubjectReason != "" {
		fields["subject_reason"] = d.SubjectReason
	}
	payload, err := json.Marshal(fields)
	if err != nil {
		return ErrAttestationUnavailable
	}
	actor, _ := agent.ActorFromContext(ctx)
	tx, err := a.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrAttestationUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrAttestationUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: tenant, Actor: principalDigest(tenant, string(d.PrincipalID)), Action: DeniedAction, Resource: "agent_run",
		Outcome: "denied", RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrAttestationUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrAttestationUnavailable
	}
	return nil
}

// CheckerConfig configures a Checker. Verifier, Subjects and Denials are required.
type CheckerConfig struct {
	Verifier EvidenceVerifier
	Subjects SubjectResolver
	Denials  DenialRecorder
	// Timeout bounds every fetch of one start (default DefaultCheckTimeout, at most
	// MaxCheckTimeout).
	Timeout time.Duration
	// Now defaults to time.Now.
	Now func() time.Time
}

// Checker is the invoke-time AttestationChecker.
type Checker struct {
	verifier EvidenceVerifier
	subjects SubjectResolver
	denials  DenialRecorder
	timeout  time.Duration
	now      func() time.Time
}

var _ AttestationChecker = (*Checker)(nil)

// NewChecker validates cfg.
func NewChecker(cfg CheckerConfig) (*Checker, error) {
	if cfg.Verifier == nil || cfg.Subjects == nil || cfg.Denials == nil {
		return nil, errors.New("attestation checker: verifier, subject resolver and denial recorder are required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultCheckTimeout
	}
	if cfg.Timeout < 0 || cfg.Timeout > MaxCheckTimeout {
		return nil, errors.New("attestation checker: timeout out of range")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Checker{verifier: cfg.Verifier, subjects: cfg.Subjects, denials: cfg.Denials, timeout: cfg.Timeout, now: cfg.Now}, nil
}

// Check implements AttestationChecker. A break-glass start carries no evidence (it is the
// audited exemption from the qualification requirement) and is admitted. Otherwise at least
// one admitted head's evidence must be current for this start; on denial the first head's
// reason is reported, and any head that could not be fetched makes the denial a 503.
func (c *Checker) Check(ctx context.Context, req StartRequest) error {
	if req.BreakGlass {
		observe(OutcomeAllow, "break_glass", 0)
		return nil
	}
	started := c.now()
	outcome, reason, detail := c.decide(ctx, req)
	observe(outcome, reason, c.now().Sub(started))
	if outcome == OutcomeAllow {
		return nil
	}
	ids := make([]string, 0, len(req.Qualifications))
	for _, q := range req.Qualifications {
		ids = append(ids, q.ID)
	}
	// The denial stands whether or not its audit record could be written.
	_ = c.denials.RecordDenial(ctx, Denial{TenantID: req.TenantID, AgentVersionID: req.AgentVersionID, PrincipalID: req.PrincipalID,
		Purpose: req.Purpose, Environment: req.Environment, Reason: reason, SubjectReason: detail, QualificationIDs: ids})
	if outcome == OutcomeUnavailable {
		return fmt.Errorf("%s: %w", reason, ErrAttestationUnavailable)
	}
	return fmt.Errorf("%s: %w", reason, ErrAttestationNotCurrent)
}

func (c *Checker) decide(ctx context.Context, req StartRequest) (string, string, string) {
	if len(req.Qualifications) == 0 {
		return OutcomeFailedPrecondition, ReasonMissing, ""
	}
	modes := acceptedCoverage[req.Environment]
	if qualification.ValidateScope(req.Purpose, req.Environment) != nil || len(modes) == 0 {
		return OutcomeFailedPrecondition, ReasonScopeMismatch, ""
	}
	subject, err := c.subjects.Subject(ctx, req)
	if err != nil {
		var refusal SubjectRefusal
		if errors.As(err, &refusal) {
			return OutcomeUnavailable, ReasonUnavailable, refusal.SubjectReason()
		}
		return OutcomeUnavailable, ReasonUnavailable, ""
	}
	fingerprint, err := subject.Fingerprint()
	if err != nil {
		return OutcomeUnavailable, ReasonUnavailable, ""
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	first, unavailable := "", false
	for _, head := range req.Qualifications {
		outcome, reason := c.verifyHead(ctx, req, head, fingerprint, modes)
		if outcome == OutcomeAllow {
			return OutcomeAllow, ReasonCurrent, ""
		}
		if outcome == OutcomeUnavailable {
			unavailable = true
		}
		if first == "" {
			first = reason
		}
	}
	if unavailable {
		return OutcomeUnavailable, ReasonUnavailable, ""
	}
	return OutcomeFailedPrecondition, first, ""
}

// verifyHead checks one head against each accepted coverage mode, strictest first. Only a scope
// mismatch moves on to the next mode: any other verdict is final for the head.
func (c *Checker) verifyHead(ctx context.Context, req StartRequest, head Qualification, fingerprint string, modes []string) (string, string) {
	outcome, reason := OutcomeFailedPrecondition, ReasonUnverifiable
	for _, mode := range modes {
		evidence, err := c.verifier.Verify(ctx, head.ID, qualification.Expectation{TenantID: string(req.TenantID),
			AgentVersionID: string(req.AgentVersionID), Fingerprint: fingerprint, Purpose: req.Purpose, Environment: req.Environment, CoverageMode: mode})
		result := verification(err)
		if err == nil {
			result = c.consistent(evidence, req, head, fingerprint, mode)
		}
		outcome, reason = EvidenceDecision(EvidenceInput{Environment: req.Environment, Verification: result, State: evidence.State, CoverageMode: evidence.Envelope.CoverageMode})
		if outcome == OutcomeAllow || result != ReasonScopeMismatch {
			return outcome, reason
		}
	}
	return outcome, reason
}

// consistent re-checks what the verifier returned against what was asked (defense in depth
// over the client and any cache in front of it).
func (c *Checker) consistent(ev qualification.Evidence, req StartRequest, head Qualification, fingerprint, mode string) string {
	env := ev.Envelope
	switch {
	case ev.QualificationID != head.ID:
		return ReasonUnverifiable
	case ev.AgentVersionID != string(req.AgentVersionID) || env.Fingerprint != fingerprint:
		return ReasonFingerprintMismatch
	case env.Purpose != req.Purpose || env.Environment != req.Environment || env.CoverageMode != mode:
		return ReasonScopeMismatch
	case !env.ExpiresAt.After(c.now()):
		return ReasonExpired
	}
	return ReasonCurrent
}

// ---- metrics (bounded labels only: outcome and reason, never a tenant, id or payload)

var (
	attestationChecks = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "agp_run_attestation_checks_total",
		Help: "Invoke-time attestation decisions at run start, by outcome and reason.",
	}, []string{"outcome", "reason"})
	attestationLatency = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "agp_run_attestation_check_seconds",
		Help:    "Latency of invoke-time attestation checks at run start.",
		Buckets: prometheus.DefBuckets,
	})
)

// RegisterAttestationMetrics registers the attestation decision and latency metrics.
func RegisterAttestationMetrics(reg prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{attestationChecks, attestationLatency} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

func observe(outcome, reason string, took time.Duration) {
	attestationChecks.WithLabelValues(outcome, reason).Inc()
	if took > 0 {
		attestationLatency.Observe(took.Seconds())
	}
}
