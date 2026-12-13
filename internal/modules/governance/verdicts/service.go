package verdicts

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Capabilities: whoever may read the decision log (audit.read, agent.manage) may verify and
// replay one of its decisions; the public key needs only an authenticated caller.
const (
	auditCapability  = "audit.read"
	manageCapability = "agent.manage"
)

// Evaluator is the Policy Studio's evaluator entry (*policystudio.Service).
type Evaluator interface {
	EvaluateStored(ctx context.Context, target policystudio.ReplayTarget, input []byte, recordedAlternative string) (policystudio.Evaluation, error)
}

// Option configures a Service.
type Option func(*Service)

// WithPack sets the per-tenant gate of Pack. Without it every route is ErrNotFound.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithKey supplies the verdict key. Without it the public key is 503 and every signed row
// verifies as verdict_key_unavailable.
func WithKey(signer *decisionlog.VerdictSigner) Option { return func(s *Service) { s.key = signer } }

// WithKeyring supplies the verdict public keyring a row's key_id resolves against (rotation: rows
// signed by a retired key still verify). Without it, the keyring is WithKey's key alone.
func WithKeyring(ring *decisionlog.VerdictKeyring) Option {
	return func(s *Service) { s.ring = ring }
}

// WithEvaluator supplies the replay evaluator. Without it a replay that has an input is 503.
func WithEvaluator(e Evaluator) Option { return func(s *Service) { s.eval = e } }

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// Service verifies and replays decisions in the tenant bound to the request context.
type Service struct {
	db    *sql.DB
	pack  func(context.Context) bool
	key   *decisionlog.VerdictSigner
	ring  *decisionlog.VerdictKeyring
	eval  Evaluator
	now   func() time.Time
	audit audit.AuditWriter
}

// NewService builds the service over db, the tenancy_app pool.
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now}
	for _, opt := range opts {
		opt(s)
	}
	if s.ring == nil && s.key != nil {
		s.ring = decisionlog.OneKeyVerdictKeyring(s.key.PublicKey())
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool { return s != nil && s.pack != nil && s.pack(ctx) }

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize: pack (404), identity (401), then for a decision route one of the two read
// capabilities (403). Nothing touches the database before it passes.
func (s *Service) authorize(ctx context.Context, decision bool) (tenancy.Scope, Actor, error) {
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
	if decision && !rbac.Allowed(actor.Role, auditCapability) && !rbac.Allowed(actor.Role, manageCapability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	return scope, actor, nil
}

// PublicKey returns the verdict key's public half and the keyring, the current key first.
func (s *Service) PublicKey(ctx context.Context) (PublicKey, error) {
	scope, _, err := s.authorize(ctx, false)
	if err != nil {
		return PublicKey{}, err
	}
	if s.key == nil || s.ring == nil {
		return PublicKey{}, reasonErr(ErrUnavailable, ReasonKeyUnavailable)
	}
	out := PublicKey{Algorithm: "ed25519", KeyID: s.key.KeyID(), PublicKey: hex.EncodeToString(s.key.PublicKey()), Keys: []KeyringEntry{}}
	for _, k := range s.ring.Keys(s.key.KeyID()) {
		// A data plane's key is listed only to its own tenant: the keyring never tells a
		// tenant which other tenants run a data plane.
		if k.TenantID != nil && *k.TenantID != scope.TenantID {
			continue
		}
		out.Keys = append(out.Keys, KeyringEntry{Algorithm: "ed25519", KeyID: k.KeyID, PublicKey: k.PublicKey, Status: k.Status, NotAfter: k.NotAfter,
			TenantID: k.TenantID})
	}
	return out, nil
}

// decisionRow is what a verification and a replay read of one decision.
type decisionRow struct {
	ID, TenantID, Outcome, PolicyBundle, Stage string
	OccurredAt                                 time.Time
	Input, PolicyOutcome                       sql.NullString
	Signature, KeyID, AlternativeTool          sql.NullString
	// AlternativeArgs (canonical JSON text) and AlternativeReason are the steer's replacement
	// arguments and reason text, which the verdict signs when present.
	AlternativeArgs, AlternativeReason sql.NullString
}

// verdict is the signed set of the row for input, its canonical policy input.
func (r decisionRow) verdict(input []byte) decisionlog.Verdict {
	return decisionlog.NewVerdictWithAlternative(r.ID, r.TenantID, r.OccurredAt, input, r.PolicyBundle, r.Outcome, r.PolicyOutcome.String,
		decisionlog.Alternative{Tool: r.AlternativeTool.String, Args: []byte(r.AlternativeArgs.String), Reason: r.AlternativeReason.String})
}

const decisionQuery = `SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.policy_bundle, d.input_json::text, d.policy_outcome,
	d.signature, d.key_id, d.alternative_tool, d.stage, d.alternative_args, d.alternative_reason FROM policy_decisions d WHERE d.id = $1::uuid AND d.tenant_id = $2::uuid`

func readDecision(ctx context.Context, tx *sql.Tx, tenantID, id string) (decisionRow, error) {
	var row decisionRow
	err := tx.QueryRowContext(ctx, decisionQuery, id, tenantID).Scan(&row.ID, &row.TenantID, &row.OccurredAt, &row.Outcome, &row.PolicyBundle,
		&row.Input, &row.PolicyOutcome, &row.Signature, &row.KeyID, &row.AlternativeTool, &row.Stage, &row.AlternativeArgs, &row.AlternativeReason)
	if errors.Is(err, sql.ErrNoRows) {
		return decisionRow{}, ErrNotFound
	}
	if err != nil {
		return decisionRow{}, ErrUnavailable
	}
	row.OccurredAt = row.OccurredAt.UTC()
	return row, nil
}

// input returns the row's canonical policy input, nil when it stores none.
func (r decisionRow) input() ([]byte, bool) {
	if !r.Input.Valid {
		return nil, true
	}
	return decisionlog.CanonicalInput([]byte(r.Input.String))
}

// begin opens the tenant-bound transaction of one request; its audit row is appended in it.
func (s *Service) begin(ctx context.Context) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// SubjectDigest is how an audit row names a decision (or a draft): audit rows carry no UUID, so
// the payload holds hex(SHA-256(id)) under decision_sha256 (draft_sha256).
func SubjectDigest(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// record appends the request's audit row in tx and commits. A request that cannot be audited
// answers ErrUnavailable and returns nothing.
func (s *Service) record(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, action, id, outcome string, payload map[string]string) error {
	payload["decision_sha256"] = SubjectDigest(id)
	raw, err := json.Marshal(payload)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: s.clock(), Actor: "principal:" + hex.EncodeToString(sum[:]), Action: action,
		Resource: resourceDecision, Outcome: outcome, RequestID: actor.RequestID, TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: raw,
	}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// refuse audits a refusal (outcome denied, with its reason) and returns cause, or
// ErrUnavailable when the refusal could not be audited.
func (s *Service) refuse(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, action, id, route string, cause error) error {
	reason := "not_found"
	var re *ReasonError
	switch {
	case errors.As(cause, &re):
		reason = re.Reason
	case errors.Is(cause, ErrInvalid):
		reason = "invalid_request"
	case !errors.Is(cause, ErrNotFound):
		return cause
	}
	if err := s.record(ctx, tx, scope, actor, action, id, "denied", map[string]string{"route": route, "reason": reason}); err != nil {
		return err
	}
	return cause
}

// Verify checks one decision row's signature against the verdict public keyring. The read is audited
// (audit.read, like every decision log read).
func (s *Service) Verify(ctx context.Context, id string) (VerifyResult, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return VerifyResult{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return VerifyResult{}, ErrNotFound
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return VerifyResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	row, err := readDecision(ctx, tx, scope.TenantID, id)
	if err != nil {
		return VerifyResult{}, s.refuse(ctx, tx, scope, actor, ActionVerify, id, "verify", err)
	}
	result := s.verify(row)
	if err = s.record(ctx, tx, scope, actor, ActionVerify, id, "allowed", map[string]string{
		"route": "verify", "valid": strconv.FormatBool(result.Valid), "reason": result.Reason, "stage_signed": strconv.FormatBool(result.StageSigned),
	}); err != nil {
		return VerifyResult{}, err
	}
	return result, nil
}

func (s *Service) verify(row decisionRow) VerifyResult {
	result := VerifyResult{DecisionID: row.ID, Reason: VerifyUnsigned}
	if !row.Signature.Valid {
		return result
	}
	signedAt, keyID := row.OccurredAt.Truncate(time.Microsecond).Format(decisionlog.VerdictTimeLayout), row.KeyID.String
	result.SignedAt, result.KeyID = &signedAt, &keyID
	if s.ring == nil {
		result.Reason = VerifyNotAvailable
		return result
	}
	input, ok := row.input()
	if !ok {
		// The signed input cannot be rebuilt, so no signature can be checked. A key the keyring
		// does not hold is still reported first, as unknown_key: that is the fact an
		// operator can act on, and it is what a row of an unknown key reports whatever its input.
		result.Reason = VerifyInvalid
		if !s.ring.Has(keyID) {
			result.Reason = VerifyUnknownKey
		}
		return result
	}
	// The row's key_id resolves against the keyring: a retired key's row is still valid
	// (retired_key), a key outside it is unknown_key. The signature verifies as a v2 verdict over
	// the row's stage, or, for a row signed before v2, as a v1 verdict without it.
	var version int
	result.Reason, version = s.ring.VerifyRow(row.verdict(input), row.Stage, keyID, row.Signature.String)
	result.Valid = decisionlog.VerdictValid(result.Reason)
	if version > 0 {
		result.VerdictVersion = &version
		result.StageSigned = version >= 2
	}
	return result
}

// recordedLabel is a tenant version's audit label: <template_id>-v<n>@sha256:<content digest>.
var recordedLabel = regexp.MustCompile(`^.+-v([1-9][0-9]{0,9})@sha256:[0-9a-f]{64}$`)

// Replay re-evaluates the decision's stored policy input against the named target and compares
// the outcome with the recorded one. It stores nothing but its audit row (also for a refusal).
// The stored signature is verified before the recorded outcome or the input is trusted: an
// unsigned row, or one whose signature does not verify, answers that reason and is not
// evaluated. No transaction is held across the evaluator (which opens its own from the same
// pool): the decision is read in one short transaction, the audit row appended in another.
func (s *Service) Replay(ctx context.Context, id string, in ReplayInput) (ReplayResult, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return ReplayResult{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ReplayResult{}, ErrNotFound
	}
	target, named, err := parseTarget(in)
	if err != nil {
		return ReplayResult{}, err
	}
	row, err := s.readForReplay(ctx, scope, actor, id)
	if err != nil {
		return ReplayResult{}, err
	}
	// audited appends the replay's audit row in a transaction of its own; refused audits a
	// refusal the same way and returns its cause.
	audited := func(outcome string, payload map[string]string) error {
		tx, err := s.begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		return s.record(ctx, tx, scope, actor, ActionReplay, id, outcome, payload)
	}
	refused := func(cause error) error {
		tx, err := s.begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		return s.refuse(ctx, tx, scope, actor, ActionReplay, id, "replay", cause)
	}
	kind := "recorded"
	switch {
	case target.Version > 0:
		kind = "version"
	case target.DraftID != "":
		kind = "draft"
	}
	result := ReplayResult{DecisionID: row.ID, ReplayedReasons: []string{}}
	input, ok := row.input()
	stageSigned := false
	if !row.Input.Valid || !ok || !row.PolicyOutcome.Valid {
		result.Reason = ReasonInputUnavailable
	} else if verified := s.verify(row); !verified.Valid {
		result.Reason = verified.Reason
		if result.Reason == VerifyInvalid {
			result.Reason = ReasonSignatureInvalid
		}
	} else {
		stageSigned = verified.StageSigned
	}
	if result.Reason != "" {
		if err = audited("denied", map[string]string{"route": "replay", "target": kind, "reason": result.Reason}); err != nil {
			return ReplayResult{}, err
		}
		return result, nil
	}
	recorded := row.PolicyOutcome.String
	result.Recorded = &recorded
	if !named {
		m := recordedLabel.FindStringSubmatch(row.PolicyBundle)
		n := 0
		if m != nil {
			n, _ = strconv.Atoi(m[1])
		}
		if n < 1 || n > maxVersion {
			return ReplayResult{}, refused(reasonErr(ErrPrecondition, ReasonRecordedPolicyUnavailable))
		}
		target.Version = n
	}
	if s.eval == nil {
		return ReplayResult{}, reasonErr(ErrUnavailable, ReasonEvaluatorUnavailable)
	}
	evaluation, err := s.eval.EvaluateStored(ctx, target, input, row.AlternativeTool.String)
	if err != nil {
		mapped := studioErr(err, target)
		if !named && errors.Is(mapped, ErrNotFound) {
			mapped = reasonErr(ErrPrecondition, ReasonRecordedPolicyUnavailable)
		}
		return ReplayResult{}, refused(mapped)
	}
	if !named && evaluation.Policy != row.PolicyBundle {
		// The number resolves, but not to the content the decision recorded (the platform
		// default's label can look like a version's).
		return ReplayResult{}, refused(reasonErr(ErrPrecondition, ReasonRecordedPolicyUnavailable))
	}
	replayed, policy := evaluation.Outcome, evaluation.Policy
	// A steer is the same only when it names the same alternative tool, arguments and reason.
	// A row decided at a gate after the policy (delegation, risk, approval, ...) is never the
	// same: replay evaluates the policy stage only, so it cannot reproduce that decision
	//. The response says which stage was recorded and which was replayed.
	stage, stageReplayed := row.Stage, StagePolicy
	result.RecordedStage, result.StageReplayed, result.RecordedStageSigned = &stage, &stageReplayed, &stageSigned
	result.Replayed, result.Policy = &replayed, &policy
	result.Same = replayed == recorded && evaluation.Alternative == row.AlternativeTool.String &&
		string(evaluation.AlternativeArgs) == row.AlternativeArgs.String && evaluation.AlternativeReason == row.AlternativeReason.String
	if row.AlternativeTool.Valid {
		result.RecordedAlternative = &row.AlternativeTool.String
		result.RecordedAlternativeArgs, result.RecordedAlternativeReason = rawJSON(row.AlternativeArgs.String), nullable(row.AlternativeReason.String)
	}
	if evaluation.Alternative != "" {
		result.ReplayedAlternative = &evaluation.Alternative
		result.ReplayedAlternativeArgs, result.ReplayedAlternativeReason = rawJSON(string(evaluation.AlternativeArgs)), nullable(evaluation.AlternativeReason)
	}
	result.ReplayedReasons = append(result.ReplayedReasons, evaluation.Reasons...)
	if len(evaluation.Reasons) > 0 {
		result.Reason = evaluation.Reasons[0]
	}
	if row.Stage != StagePolicy {
		result.Same, result.Reason = false, ReasonStageNotReplayed
	} else if !policyStageConsistent(row.Outcome, row.PolicyOutcome.String) {
		// A v1 row's stage column is not signed: a policy stage claim is believed only when the
		// signed outcome and policy outcome agree with it. A v2 row signs its stage
		//, so a rewritten stage is already invalid_signature; the rule still holds.
		result.Same, result.Reason = false, ReasonStageOutcomeMismatch
	}
	payload := map[string]string{"route": "replay", "target": kind, "recorded": recorded, "replayed": replayed,
		"same": strconv.FormatBool(result.Same), "reason": result.Reason, "recorded_stage": row.Stage, "stage_replayed": StagePolicy,
		"recorded_stage_signed": strconv.FormatBool(stageSigned),
		"recorded_alternative":  row.AlternativeTool.String, "replayed_alternative": evaluation.Alternative}
	if row.AlternativeTool.Valid || evaluation.Alternative != "" {
		payload["alternative_args_same"] = strconv.FormatBool(string(evaluation.AlternativeArgs) == row.AlternativeArgs.String)
		payload["alternative_reason_same"] = strconv.FormatBool(evaluation.AlternativeReason == row.AlternativeReason.String)
	}
	if target.Version > 0 {
		payload["policy_version"] = strconv.Itoa(target.Version)
	}
	if target.DraftID != "" {
		payload["draft_sha256"] = SubjectDigest(target.DraftID)
	}
	if err = audited("allowed", payload); err != nil {
		return ReplayResult{}, err
	}
	return result, nil
}

// rawJSON is s as a JSON value for a response, nil (null) when s is empty.
func rawJSON(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

// nullable is &s, nil when s is empty.
func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// readForReplay reads the decision in a short tenant-bound transaction and ends it; a decision
// that cannot be read is refused (and audited) in that transaction.
func (s *Service) readForReplay(ctx context.Context, scope tenancy.Scope, actor Actor, id string) (decisionRow, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return decisionRow{}, err
	}
	defer func() { _ = tx.Rollback() }()
	row, err := readDecision(ctx, tx, scope.TenantID, id)
	if err != nil {
		return decisionRow{}, s.refuse(ctx, tx, scope, actor, ActionReplay, id, "replay", err)
	}
	return row, nil
}

// parseTarget validates the body: at most one target; a version is a decimal number without
// sign or leading zero; a draft is a UUID (a malformed one cannot exist: 404).
func parseTarget(in ReplayInput) (policystudio.ReplayTarget, bool, error) {
	switch {
	case in.PolicyVersion != nil && in.DraftID != nil:
		return policystudio.ReplayTarget{}, false, reasonErr(ErrInvalid, ReasonTargetConflict)
	case in.PolicyVersion != nil:
		n, err := strconv.Atoi(*in.PolicyVersion)
		if err != nil || n < 1 || n > maxVersion || strconv.Itoa(n) != *in.PolicyVersion {
			return policystudio.ReplayTarget{}, false, ErrInvalid
		}
		return policystudio.ReplayTarget{Version: n}, true, nil
	case in.DraftID != nil:
		if !types.Valid(types.PrincipalID(*in.DraftID)) {
			return policystudio.ReplayTarget{}, false, ErrInvalid
		}
		return policystudio.ReplayTarget{DraftID: *in.DraftID}, true, nil
	}
	return policystudio.ReplayTarget{}, false, nil
}

// studioErr maps the evaluator's refusals onto this package's, keeping the studio's reason.
func studioErr(err error, target policystudio.ReplayTarget) error {
	var re *policystudio.ReasonError
	reason := ""
	if errors.As(err, &re) {
		reason = re.Reason
	}
	switch {
	case errors.Is(err, policystudio.ErrNotFound):
		if target.DraftID != "" {
			return reasonErr(ErrNotFound, "draft_not_found")
		}
		return reasonErr(ErrNotFound, "policy_version_not_found")
	case errors.Is(err, policystudio.ErrPrecondition) && reason != "":
		return reasonErr(ErrPrecondition, reason)
	case errors.Is(err, policystudio.ErrInvalid):
		return ErrInvalid
	case reason != "":
		return reasonErr(ErrUnavailable, reason)
	}
	return ErrUnavailable
}

// policyStageConsistent reports whether a decision's signed outcome can have been produced by the
// policy stage alone, given the signed policy outcome. A policy allow is an allowed call at that
// stage (failed and flagged allows come from later gates), a deny must be a denial, and a steer must be steered; a later gate's
// decision rewritten to stage policy breaks one of these. Other pairs are not judged.
func policyStageConsistent(outcome, policyOutcome string) bool {
	switch policyOutcome {
	case "allow":
		return outcome == decisionlog.OutcomeAllowed
	case "deny":
		return outcome == decisionlog.OutcomeDenied
	case "steer":
		return outcome == decisionlog.OutcomeSteered
	}
	return true
}
