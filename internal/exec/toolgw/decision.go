package toolgw

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// The decision log. Every agp.tool.invoke audit row the gateway writes has, in the
// same transaction, one row in policy_decisions (shared migration 0018, decisionlog.InsertTx)
// with the facts the audit row does not hold: the stage that decided, every reason of the
// deciding gate, the authenticated principal's type, the risk score and band, the delegation
// that satisfied the delegation check, the approval that released a resumed call and the kill
// that matched. The audit row, its payload and the hash chain are unchanged: nothing here adds
// to them. A decision row that cannot be written fails the call exactly as an audit row that
// cannot be written does (503), for an allow and for a deny, because both are one commit.
//
// The facts are gathered per call in a decisionState carried by the request context, created
// by invoke once the caller is authenticated and the envelope is parsed. The gateway marks the
// stage before each gate runs; a gate records what only it knows (the risk gate its score and
// band, the kill poller the id of the kill that matched, ...). Recording is additive: a gate
// that records nothing leaves the fact NULL, and no gate reads another gate's facts from here.

// Stages of a decision row: the gate that decided the outcome of the row.
const (
	// StageIdentity: the envelope does not name the authenticated caller (principal_mismatch,
	// tenant_mismatch), or the workload identity verifier refused it (workload_identity_*).
	StageIdentity = "identity"
	// StageCapability: no such tool version, or not in this environment.
	StageCapability = "capability"
	// StageArguments: the tool's argument schema is unusable (schema_unusable). Arguments that
	// fail a usable schema are a 400 with no audit row and so no decision row.
	StageArguments = "arguments"
	// StagePolicy: the first gate (OPA). It is also the stage of an allowed call that no
	// approval released: every later gate passed and the recorded reason is policy_allow.
	StagePolicy     = "policy"
	StageDelegation = "delegation"
	StageRisk       = "risk"
	// StageApproval: a presented approval token was refused, or (outcome allowed) an approval
	// released this call.
	StageApproval = "approval"
	// StagePreApproval: (outcome allowed only) a capped pre-approval of the tenant's policy
	// version released a call the risk gate would have held (preapproval.go).
	StagePreApproval = "pre_approval"
	StageAutonomy    = "autonomy"
	StagePeerCall    = "peer_call"
	StageBundle      = "bundle"
	StageKill        = "kill"
	StageObserve     = "observe"
	// StageExecutor: the executor of an allowed call failed (outcome failed).
	StageExecutor = "executor"
	// StageSanitize: the output of an executed call was withheld (outcome failed).
	StageSanitize = "sanitize"
	// StageGuardrail: the guardrail gave no usable score for an untrusted segment of a kind whose
	// fail mode is closed (reason guardrail_unavailable); the policy did not run.
	StageGuardrail = "guardrail"
)

// DecisionFacts are the facts of one decision row beyond what AuditRecord already carries.
// The gateway fills them from the call's decisionState (decisionFacts); a caller that writes
// through PostgresRecorder directly must set Stage and PrincipalType itself.
type DecisionFacts struct {
	// Stage is the gate that decided (the Stage* constants).
	Stage string
	// Reason, when set, is the decision row's reason in place of the audit row's. Only a
	// pre-approved call has one (pre_approved): its audit row is the ordinary allowed row,
	// reason policy_allow.
	Reason string
	// Reasons is every reason the deciding gate returned; empty means [Reason].
	Reasons []string
	// PrincipalType is the authenticated caller's type: agent, user or service.
	PrincipalType string
	// RiskScore and RiskDecision are what the risk gate computed for this call; nil and ""
	// when it did not run (agp.identity off, or the call was decided before it).
	RiskScore    *int
	RiskDecision string
	// DelegationID is the grant that satisfied the delegation check for the calling principal.
	DelegationID string
	// ApprovalID is the approval whose capability token released this call.
	ApprovalID string
	// KillID is the kill that matched (reason kill_switch, killed_upstream or version_unproven).
	KillID string
	// Input is the policy input the first gate evaluated (JSON) and PolicyOutcome what the
	// policy answered (what a replay re-evaluates); both empty when the policy did not run
	// or the input may not be kept (policy.Input.Storable).
	Input         []byte
	PolicyOutcome string
	// ChainDiagnostics is what the PeerCall guard examined on a peer-call deny (
	// peercall_register.go): kept only on a row of stage peer_call.
	ChainDiagnostics []decisionlog.ChainLink
	// Classifier is the guardrail that scored the call's untrusted text, <id>@<version>, and
	// ClassifierScore its highest injection or jailbreak score over them (shared 0027): set
	// on every row from the moment the text was inspected; "" and nil when nothing was inspected, no
	// kind was answered, or (the score alone) no segment was scored. Never the heuristic's score.
	Classifier      string
	ClassifierScore *int
	// SegmentsSource is how the call's instruction text reached the gateway (shared 0028; one of
	// decisionlog.SegmentsSourceSegments, SegmentsSourceInstruction and SegmentsSourceNone): set on every row
	// from the moment the call's instruction source was assembled; "" on a row decided earlier.
	SegmentsSource string
	// CredentialMode is the credential the executor of a live call uses downstream (shared 0029; one of
	// decisionlog.CredentialModeTokenExchange, CredentialModeDynamicSecret and CredentialModeStatic, the last a
	// standing credential): set by planCredential right before the allowed row, so that row and every later row
	// of the call carry it; "" on every earlier row, on a dry run's rows and when the executor brokers nothing.
	CredentialMode string
}

// planCredential records, right before the allowed row of a live call, the credential mode the call's
// executor will use. A planner error, or a mode outside decisionlog's closed set, is ErrDependency:
// the call fails closed (503) before its allowed row and its executor. A dry run, which never reaches a
// registered executor, and an executor that brokers nothing (planner nil) record nothing.
func planCredential(ctx context.Context, planner CredentialPlanner, call Call) error {
	if planner == nil || call.DryRun {
		return nil
	}
	mode, err := planner.CredentialMode(ctx, call)
	if err != nil || !decisionlog.ValidCredentialMode(mode) {
		return ErrDependency
	}
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.CredentialMode = mode
		st.mu.Unlock()
	}
	return nil
}

// recordDelegatedSubject keeps the human the delegation check proved this call acts for, and the
// actors between them: the root of the envelope's delegation chain, which the check requires to be a user,
// with the authenticated caller (the envelope principal, the chain's last grantee) and then every grantee of
// the chain from the immediate grantor back to the root's own grantee (chain[1:], last first); or the calling
// user acting for themselves, with no actor. A caller of any type (agent, user or service) is an actor. An id
// that is not a platform UUID proves nothing: the call then has no subject. runP4 calls it only after the
// check passed; it is never written to a row.
func recordDelegatedSubject(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) {
	subject, actors := "", []string(nil)
	if chain := envelope.GetDelegationChain(); len(chain) > 0 {
		if chain[0].GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
			subject = chain[0].GetId()
			actors = append(actors, envelope.GetPrincipal().GetId())
			for i := len(chain) - 1; i >= 1; i-- {
				actors = append(actors, chain[i].GetId())
			}
		}
	} else if envelope.GetPrincipal().GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		subject = envelope.GetPrincipal().GetId()
	}
	for _, actor := range actors {
		if factID(actor) == "" {
			subject = "" // an actor that is not a platform id: nothing is proven
		}
	}
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.subject = factID(subject)
		st.actors = actors
		st.mu.Unlock()
	}
}

// DelegatedSubject returns the human this call acts for as the gateway's delegation check proved it,
// and the actors acting for them, the current one first (RFC 8693 section 4.1): the authenticated caller, then
// each prior grantee of the chain back to the root's. A user acting for themselves has no actor. ok is false
// when no delegation check passed for this call (agp.identity is off for the tenant) and outside a gateway
// call: anything that would act as that user must then refuse.
func DelegatedSubject(ctx context.Context) (string, []string, bool) {
	st := decisionStateFrom(ctx)
	if st == nil {
		return "", nil, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.subject == "" {
		return "", nil, false
	}
	return st.subject, append([]string(nil), st.actors...), true
}

// recordSegmentsSource keeps how the call's instruction text reached the gateway, for every decision
// row of the call from here on. It lives only in this call's decisionState, created per call by withDecisionState.
func recordSegmentsSource(ctx context.Context, source string) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.SegmentsSource = source
		st.mu.Unlock()
	}
}

// recordClassifier keeps the classifier facts of this call, for every decision row of the
// call from here on. They live only in this call's decisionState, created per call by withDecisionState.
func recordClassifier(ctx context.Context, classifier string, score *int) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.Classifier, st.facts.ClassifierScore = classifier, nil
		if score != nil {
			kept := *score
			st.facts.ClassifierScore = &kept
		}
		st.mu.Unlock()
	}
}

// decisionState gathers the facts of one call.
type decisionState struct {
	mu            sync.Mutex
	facts         DecisionFacts
	policyReasons []string
	// pendingApproval is the approval a redeemer named; it becomes facts.ApprovalID only when
	// the approval gate accepted the token (confirmApproval).
	pendingApproval string
	// preApproved: the risk gate released this call on a capped pre-approval.
	preApproved bool
	// subject is the human the delegation check proved this call acts for, and actors the principals acting
	// for them, the caller first (DelegatedSubject).
	subject string
	actors  []string
}

// recordPolicyInput keeps the input the first gate evaluated and the policy's outcome, for every
// decision row of the call from here on. An input that may not be stored is not kept.
func recordPolicyInput(ctx context.Context, input policy.Input, outcome string) {
	st := decisionStateFrom(ctx)
	if st == nil || !input.Storable() {
		return
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return
	}
	st.mu.Lock()
	st.facts.Input, st.facts.PolicyOutcome = raw, outcome
	st.mu.Unlock()
}

type decisionStateKey struct{}

// withDecisionState starts the facts of one call at the first deciding stage.
func withDecisionState(ctx context.Context, principalType platformv1.PrincipalTypeV1) context.Context {
	return context.WithValue(ctx, decisionStateKey{}, &decisionState{facts: DecisionFacts{Stage: StageIdentity, PrincipalType: principalTypeName(principalType)}})
}

func decisionStateFrom(ctx context.Context) *decisionState {
	st, _ := ctx.Value(decisionStateKey{}).(*decisionState)
	return st
}

// principalTypeName maps the authenticated principal type to the decision log's vocabulary.
// authenticate refuses an unspecified type, so "" (which the decision row refuses) is only
// reachable for a type this gateway does not know.
func principalTypeName(t platformv1.PrincipalTypeV1) string {
	switch t {
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT:
		return decisionlog.PrincipalAgent
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER:
		return decisionlog.PrincipalUser
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:
		return decisionlog.PrincipalService
	}
	return ""
}

// atStage marks the gate that is about to decide and returns ctx, so a deny can be written as
// g.denied(atStage(ctx, StageCapability), rec, err).
func atStage(ctx context.Context, stage string) context.Context {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.Stage = stage
		st.mu.Unlock()
	}
	return ctx
}

// atAllowStage marks the stage of the allowed row: the approval that released the call when
// there is one, the capped pre-approval when that released it, otherwise the policy gate (the
// row's reason is policy_allow).
func atAllowStage(ctx context.Context) context.Context {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.Stage = StagePolicy
		switch {
		case st.facts.ApprovalID != "":
			st.facts.Stage = StageApproval
		case st.preApproved:
			st.facts.Stage = StagePreApproval
		}
		st.mu.Unlock()
	}
	return ctx
}

// reasonPreApproved is the decision row's reason of a call a capped pre-approval released.
const reasonPreApproved = "pre_approved"

// recordPreApproved marks the call as released by a capped pre-approval (the risk gate, after
// it counted the call within the cap).
func recordPreApproved(ctx context.Context) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.preApproved = true
		st.mu.Unlock()
	}
}

// recordPolicyReasons keeps every reason the first gate returned, for a policy deny and for
// the allowed row.
func recordPolicyReasons(ctx context.Context, reasons []string) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.policyReasons = append([]string(nil), reasons...)
		st.mu.Unlock()
	}
}

// recordDecisionRisk keeps what the risk gate computed. A score the scorer did not produce, or
// one outside 0..100, is not a score: the band is kept and the score stays NULL.
func recordDecisionRisk(ctx context.Context, decision string, score int, present bool) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.RiskDecision, st.facts.RiskScore = decision, nil
		if present && score >= 0 && score <= maxRiskScore {
			st.facts.RiskScore = &score
		}
		st.mu.Unlock()
	}
}

var decisionUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// factID keeps an id a gate reported only when it is a UUID (the column's type); anything
// else is not recorded rather than failing the call.
func factID(id string) string {
	if decisionUUID.MatchString(id) {
		return id
	}
	return ""
}

// recordDelegation keeps the grant that satisfied the delegation check.
func recordDelegation(ctx context.Context, id string) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.DelegationID = factID(id)
		st.mu.Unlock()
	}
}

// recordChainDiagnostics keeps the links the PeerCall guard examined before a deny. They live
// only in this call's decisionState, created per call by withDecisionState; nothing outlives the call.
func recordChainDiagnostics(ctx context.Context, links []decisionlog.ChainLink) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.ChainDiagnostics = append([]decisionlog.ChainLink(nil), links...)
		st.mu.Unlock()
	}
}

// recordKill keeps the kill that matched this call.
func recordKill(ctx context.Context, id string) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.KillID = factID(id)
		st.mu.Unlock()
	}
}

// RecordApproval names the approval a capability token was minted for. The process wiring's
// TokenRedeemer calls it with the approval id of the verified token claims when it accepted and
// consumed the token (cmd/tool-gw hitlRedeemer; internal/exec may not import
// internal/modules, and TokenRedeemer returns only a reason). It is recorded on the call's
// decision rows only once the approval gate itself accepted the token. Outside a gateway call
// it does nothing.
func RecordApproval(ctx context.Context, approvalID string) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.pendingApproval = factID(approvalID)
		st.mu.Unlock()
	}
}

// confirmApproval is called by the approval gate when it accepted a token.
func confirmApproval(ctx context.Context) {
	if st := decisionStateFrom(ctx); st != nil {
		st.mu.Lock()
		st.facts.ApprovalID, st.pendingApproval = st.pendingApproval, ""
		st.mu.Unlock()
	}
}

// decisionFacts returns the facts of the row about to be written for rec. Reasons are the
// first gate's own reasons for a policy deny and for an allowed call, and the recorded reason
// alone for every other gate (each returns one reason). The allowed row of a pre-approved call
// has the reason pre_approved, alone.
func decisionFacts(ctx context.Context, rec AuditRecord) DecisionFacts {
	st := decisionStateFrom(ctx)
	if st == nil {
		return rec.Decision
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	facts := st.facts
	if facts.RiskScore != nil {
		score := *facts.RiskScore
		facts.RiskScore = &score
	}
	if facts.ClassifierScore != nil {
		score := *facts.ClassifierScore
		facts.ClassifierScore = &score
	}
	facts.Reasons = []string{rec.Reason}
	// the guard's chain_diagnostics belong to the peer_call row only.
	facts.ChainDiagnostics = nil
	if facts.Stage == StagePeerCall && len(st.facts.ChainDiagnostics) > 0 {
		facts.ChainDiagnostics = append([]decisionlog.ChainLink(nil), st.facts.ChainDiagnostics...)
	}
	if (facts.Stage == StagePolicy || rec.Outcome == outcomeAllowed) && len(st.policyReasons) > 0 {
		facts.Reasons = append([]string(nil), st.policyReasons...)
	}
	if rec.Outcome == outcomeAllowed && facts.Stage == StagePreApproval {
		facts.Reason, facts.Reasons = reasonPreApproved, []string{reasonPreApproved}
	}
	return facts
}

// record writes one agp.tool.invoke decision through the Recorder with the facts gathered for
// this call: the audit row and its decision row, in one transaction.
func (g *Gateway) record(ctx context.Context, rec AuditRecord) error {
	rec.Decision = decisionFacts(ctx, rec)
	err := g.withAuditLock(ctx, lockWriteInvoke, func(ctx context.Context) error { return g.recorder.Record(ctx, rec) })
	if err != nil {
		// The audit row and its decision row are one write: without it the call answers 503.
		g.logger.ErrorContext(ctx, "toolgw.decision_record_failed", "capability", rec.Capability, "stage", rec.Decision.Stage)
	}
	return err
}

// errVerdictKeyExpired: the verdict signing key is past its not_after, so the decision row was
// not written. It is an ErrDependency to every caller (the call answers 503); Record
// alone tells it apart, to write the refusal's own audit row.
var errVerdictKeyExpired = fmt.Errorf("%w: verdict signing key past its not_after", ErrDependency)

// appendDecision writes the decision row of the audit row just appended in tx and returns its id,
// which the caller reports only once tx is committed (recordDecisionID).
func appendDecision(ctx context.Context, tx *sql.Tx, written audit.Event, rec AuditRecord, signer *decisionlog.VerdictSigner) (string, error) {
	reason := rec.Reason
	if rec.Decision.Reason != "" {
		reason = rec.Decision.Reason
	}
	entry := decisionlog.Entry{
		AuditEventID: written.ID, OccurredAt: written.OccurredAt,
		Outcome: rec.Outcome, Stage: rec.Decision.Stage, Reason: reason, Reasons: rec.Decision.Reasons,
		Capability: rec.Capability, ToolVersion: rec.ToolVersion, Environment: rec.Environment, DryRun: rec.DryRun,
		PrincipalType: rec.Decision.PrincipalType,
		AgentID:       rec.AgentID, AgentVersionID: rec.AgentVersionID, AgentRunID: rec.AgentRunID,
		RiskScore: rec.Decision.RiskScore, RiskDecision: rec.Decision.RiskDecision, PolicyBundle: rec.PolicyBundle,
		DelegationID: rec.Decision.DelegationID, ApprovalID: rec.Decision.ApprovalID, KillID: rec.Decision.KillID,
		RequestID: rec.RequestID, TraceID: rec.TraceID, AlternativeTool: rec.AlternativeTool, AlternativeArgs: rec.AlternativeArgs, AlternativeReason: rec.SteerReason,
		TaintLabels: rec.TaintLabels,
		Input:       rec.Decision.Input, PolicyOutcome: rec.Decision.PolicyOutcome,
		ChainDiagnostics: rec.Decision.ChainDiagnostics,
		Classifier:       rec.Decision.Classifier, ClassifierScore: rec.Decision.ClassifierScore,
		SegmentsSource: rec.Decision.SegmentsSource,
		CredentialMode: rec.Decision.CredentialMode,
	}
	if agentVersionID.MatchString(rec.ActionID) { // the UUIDv7 shape, as the trail link keeps it
		entry.ActionID = rec.ActionID
	}
	id, err := decisionlog.InsertSignedTx(ctx, tx, entry, signer)
	if err != nil {
		if errors.Is(err, decisionlog.ErrVerdictKeyExpired) {
			return "", errVerdictKeyExpired
		}
		return "", ErrDependency
	}
	return id, nil
}
