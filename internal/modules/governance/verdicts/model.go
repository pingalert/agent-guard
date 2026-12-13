// Package verdicts serves signed verdicts and the replay of a past decision over the decision log
// the Tool Gateway writes (policy_decisions, shared 0018 and governance 0023):
//
//	GET  /v1/governance/verdicts/public-key        the verdict key's public half
//	GET  /v1/governance/decisions/{id}/verify      whether one decision row's signature verifies
//	POST /v1/governance/decisions/{id}/replay      re-evaluate its stored policy input against a
//	                                               published version or a Policy Studio draft
//
// The gateway signs each row with the dedicated Ed25519 verdict key (decisionlog.Verdict; never
// the attestation key). control-api holds the same key (CONTROL_API_VERDICT_SIGNING_KEY_FILE)
// and the verdict public keyring (CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE); a row's key_id is
// resolved against the keyring, so rows signed before a key rotation still verify.
//
// A replay stores nothing but its audit row. Pack agp.policy; tenant and identity come only from
// the request context. The JSON of these routes is a contract: fields are added, never renamed
// or removed; an absent value is null.
package verdicts

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every route (the decision log's pack). Off: every path is an indistinguishable 404.
const Pack kernel.PackID = "agp.policy"

// Routes served by NewHandler.
const (
	PublicKeyRoute = "GET /v1/governance/verdicts/public-key"
	VerifyRoute    = "GET /v1/governance/decisions/{id}/verify"
	ReplayRoute    = "POST /v1/governance/decisions/{id}/replay"
)

// Routes is every route, for the composition root's mount inventory.
var Routes = []string{PublicKeyRoute, VerifyRoute, ReplayRoute}

// Audit actions and resource. An audit row carries no UUID: it names the decision by
// SubjectDigest in its payload (decision_sha256).
const (
	ActionVerify     = "audit.read"
	ActionReplay     = "agp.policy.decision.replay"
	resourceDecision = "policy_decision"
)

// Verification reasons (VerifyResult.Reason).
const (
	VerifyVerified = "verified"
	// VerifyRetiredKey: the signature verifies under a retired key of the keyring (valid).
	VerifyRetiredKey = "retired_key"
	VerifyUnsigned   = "unsigned"
	VerifyUnknownKey = "unknown_key"
	// VerifyKeyExpired: the signature verifies, but the row was decided after its key's
	// not_after (not valid).
	VerifyKeyExpired   = "key_expired"
	VerifyInvalid      = "invalid_signature"
	VerifyNotAvailable = "verdict_key_unavailable"
	// VerifyV1Retired: the row carries only a v1 signature (its stage not signed) and was
	// decided after the v1 compatibility window closed (CONTROL_API_VERDICT_V1_NOT_AFTER); not
	// valid.
	VerifyV1Retired = "verdict_v1_retired"
	// VerifyKeyTenantMismatch: the row's key is a data plane's key scoped to another tenant
	//; not valid.
	VerifyKeyTenantMismatch = "key_tenant_mismatch"
)

// Replay reasons beyond the replayed policy's own (fixed vocabulary; also the first ErrorV1
// detail of a refused replay).
const (
	// ReasonInputUnavailable: the decision stores no policy input (decided before the policy
	// ran, an input the gateway does not keep, or a row older than governance 0023).
	ReasonInputUnavailable = "input_unavailable"
	// ReasonRecordedPolicyUnavailable: no target was named and the recorded policy is not one
	// of the tenant's published versions (the platform default, or a version label that no
	// longer resolves to the same content).
	ReasonRecordedPolicyUnavailable = "recorded_policy_unavailable"
	// ReasonSignatureInvalid: the decision's stored signature does not verify, so its recorded
	// outcome and input are not trusted and it is not replayed. A row without a signature replays
	// as unsigned; one signed with another key as unknown_key; without a configured verdict key
	// as verdict_key_unavailable (the verify route's reasons).
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonTargetConflict: both policy_version and draft_id were given.
	ReasonTargetConflict = "policy_version_and_draft_id"
	// ReasonKeyUnavailable: no verdict key is configured (public-key route).
	ReasonKeyUnavailable = "verdict_signing_unavailable"
	// ReasonEvaluatorUnavailable: no evaluator is composed.
	ReasonEvaluatorUnavailable = "policy_sandbox_unavailable"
	// ReasonStageNotReplayed: the decision was made at a gate after the policy (delegation,
	// risk, approval, ...), which a replay does not run. The replay still reports what
	// the policy stage would answer; Same is false.
	ReasonStageNotReplayed = "stage_not_replayed"
	// ReasonStageOutcomeMismatch: the row says it was decided at the policy stage, but its signed
	// outcome and signed policy outcome cannot both come from that stage (a policy allow with a
	// denial, say). The stage column is not signed, so the signed pair is the evidence; Same is
	// false.
	ReasonStageOutcomeMismatch = "stage_outcome_mismatch"
)

// StagePolicy is the stage of a decision the first gate (the policy) made; a replay evaluates
// this stage only (toolgw.StagePolicy).
const StagePolicy = "policy"

// Bounds.
const (
	// MaxBodyBytes bounds a replay body.
	MaxBodyBytes = 4 << 10
	// maxVersion bounds a version number (policyversion.MaxVersion).
	maxVersion = 1 << 30
)

var (
	ErrNotFound        = errors.New("verdicts: not found")
	ErrUnauthenticated = errors.New("verdicts: unauthenticated")
	ErrForbidden       = errors.New("verdicts: permission denied")
	ErrInvalid         = errors.New("verdicts: invalid request")
	ErrPrecondition    = errors.New("verdicts: failed precondition")
	ErrUnavailable     = errors.New("verdicts: unavailable")
)

// ReasonError is a domain error with a fixed public reason.
type ReasonError struct {
	Kind   error
	Reason string
}

func (e *ReasonError) Error() string        { return e.Kind.Error() + ": " + e.Reason }
func (e *ReasonError) Is(target error) bool { return target == e.Kind }

func reasonErr(kind error, reason string) error { return &ReasonError{Kind: kind, Reason: reason} }

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// Actor is the authenticated caller, bound by the composition root's bridge.
type Actor struct {
	PrincipalID string
	Role        string
	RequestID   string
	TraceID     string
}

type actorKey struct{}

// WithActor binds the authenticated caller.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) {
		return Actor{}, false
	}
	return actor, true
}

// PublicKey is the answer of the public-key route: the current signing key (PublicKey is the
// 32-byte Ed25519 key as 64 lowercase hex digits, the attestation keyrings' encoding) and the
// verdict public keyring, the current key first (Keys).
type PublicKey struct {
	Algorithm string         `json:"algorithm"`
	KeyID     string         `json:"key_id"`
	PublicKey string         `json:"public_key"`
	Keys      []KeyringEntry `json:"keys"`
}

// KeyringEntry is one key of the verdict public keyring: status active or retired; NotAfter
// (RFC 3339) bounds the rows it verifies, null when unbounded; TenantID is the tenant a data
// plane's key is scoped to, null for a platform-wide key. A tenant is shown the
// platform-wide keys and its own data planes' keys only.
type KeyringEntry struct {
	Algorithm string  `json:"algorithm"`
	KeyID     string  `json:"key_id"`
	PublicKey string  `json:"public_key"`
	Status    string  `json:"status"`
	NotAfter  *string `json:"not_after"`
	TenantID  *string `json:"tenant_id"`
}

// VerifyResult is the answer of the verify route. SignedAt is the decided_at the signature
// covers (null for an unsigned row); KeyID is the key the row names (null when unsigned).
// Reason is verified or retired_key (Valid), or unsigned, unknown_key, key_expired,
// invalid_signature, verdict_v1_retired, key_tenant_mismatch or verdict_key_unavailable. The row's key_id resolves
// against the verdict public keyring, so a row signed before a rotation verifies as retired_key.
// VerdictVersion is the verdict version the signature verifies as (2: the stage is signed,
// 1: a row signed before v2), null when it verifies as neither; StageSigned is whether
// the row's stage is covered by its signature (version 2).
type VerifyResult struct {
	DecisionID     string  `json:"decision_id"`
	Valid          bool    `json:"valid"`
	SignedAt       *string `json:"signed_at"`
	KeyID          *string `json:"key_id"`
	Reason         string  `json:"reason"`
	VerdictVersion *int    `json:"verdict_version"`
	StageSigned    bool    `json:"stage_signed"`
}

// ReplayInput is the replay body: at most one of the two; neither replays against the policy
// the decision recorded. PolicyVersion is a version number as a decimal string.
type ReplayInput struct {
	PolicyVersion *string `json:"policy_version"`
	DraftID       *string `json:"draft_id"`
}

// ReplayResult is the answer of the replay route. Recorded is what the policy answered when the
// decision was made and Replayed what the target answers now (allow, deny, require_approval or
// steer); Same is whether they agree, for a steer also on the alternative tool
// (RecordedAlternative, ReplayedAlternative: null unless steered). Reason is the first reason the replayed policy returned,
// or, for a decision that is not replayed, input_unavailable, unsigned, signature_invalid,
// unknown_key, key_expired, verdict_v1_retired or verdict_key_unavailable (a row signed by a retired key is replayed) (Recorded, Replayed and Policy null, Same false; the
// stored signature is verified before the recorded outcome is trusted). Policy names the target
// (a version's audit label, or draft:<content digest>).
type ReplayResult struct {
	DecisionID      string   `json:"decision_id"`
	Recorded        *string  `json:"recorded"`
	Replayed        *string  `json:"replayed"`
	Same            bool     `json:"same"`
	Reason          string   `json:"reason"`
	Policy          *string  `json:"policy"`
	ReplayedReasons []string `json:"replayed_reasons"`
	// RecordedAlternative and ReplayedAlternative are the alternative tools of a steer.
	RecordedAlternative *string `json:"recorded_alternative"`
	ReplayedAlternative *string `json:"replayed_alternative"`
	// The steer's replacement arguments (a JSON object) and reason text, recorded and replayed
	//; null when the steer named none or the decision is not a steer. Same compares them.
	RecordedAlternativeArgs   json.RawMessage `json:"recorded_alternative_args"`
	ReplayedAlternativeArgs   json.RawMessage `json:"replayed_alternative_args"`
	RecordedAlternativeReason *string         `json:"recorded_alternative_reason"`
	ReplayedAlternativeReason *string         `json:"replayed_alternative_reason"`
	// RecordedStage is the gate that decided the row (the decision log's stage) and
	// StageReplayed the one the replay evaluated, always "policy". A recorded stage
	// other than policy makes Same false with reason stage_not_replayed. RecordedStageSigned is
	// whether the signature covers RecordedStage (a v2 verdict, false for a row signed
	// before v2, whose stage is checked only against its signed outcomes). All three are null on
	// a decision that is not replayed.
	RecordedStage       *string `json:"recorded_stage"`
	StageReplayed       *string `json:"stage_replayed"`
	RecordedStageSigned *bool   `json:"recorded_stage_signed"`
}
