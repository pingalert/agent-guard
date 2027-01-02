// Package sod is the maker-checker separation of duties (gap): a
// ChangeRequest for one high-consequence control-plane change (policy change, break-glass,
// production entitlement, kill recovery, audit administration, tool classification) that a
// maker proposes and a different, independent checker decides.
//
// Maker-checker is not HITL. A ChangeRequest is never a HITL ApprovalRequest: it shares no
// table, workflow or token with internal/modules/governance/hitl, never mints a
// CapabilityTokenV1 and never executes a tool (the Tool Gateway stays the sole side-effect
// owner). SoD authorizes control-plane writes only. A HITL token or approval is never SoD
// evidence, and an approved ChangeRequest never approves a tool call.
//
// Rules (matrix.go, mirrored by policies/governance/maker_checker.rego):
//
//   - the maker and the checker are always different principals (self-approval is denied,
//     so a break-glass grant can never complete with a single principal);
//   - the maker's role must be in the kind's maker allowlist and the checker's in its checker
//     allowlist; change-approver is the checker of every kind and must hold
//     change_request.decide; an auditor never checks; auditor,
//     security-lead and change-approver are never makers (conflicting roles deny);
//   - break-glass grants are capped: the server derives the chain from the
//     subject alone (a requester's renewal_of is ignored), and beyond 2 renewals or 21 days a
//     checker holding security-lead is required; that approval starts a new chain.
//   - a tool_classification change names a held tool version and its declared class:
//     it is filed and approved only while that version is pending with exactly that class;
//     change-approver is its only checker and the version's author never approves it.
//   - a trusted_issuer change is made by an admin only and checked by a
//     change-approver only.
//   - a tool_attributes change sets the output and egress attributes of one tool version at a
//     named base revision: made by admin or operator (tool.classify), checked by a change-approver only,
//     never by the version's author.
//   - a sod_matrix change sets the tenant's own maker-checker matrix, which may only make the
//     platform floor stricter (tenant_matrix.go): made by an admin (entitlement.manage), checked by a
//     change-approver, and decided under the matrix it replaces. A kind the tenant's matrix requires more
//     than one checker for stays pending until that many distinct checkers have approved it.
//   - a role_mapping change replaces the tenant's IdP group -> role mapping at a named base
//     revision: made by an admin (entitlement.manage), checked by a change-approver, and applied in the
//     approve transaction itself (role_mapping.go), never by the workflow's execute step.
//
// Every decision writes an append-only audit row, a PlatformCloudEventV1 and an immutable
// evidence object sod/{tenant_id}/{change_id}.json (maker and checker principal IDs, kind,
// digest, decision) in one transaction window. HTTP handlers never wait on a human: the
// Temporal MakerCheckerWorkflow (internal/exec/temporal/sod) waits for the decision and then
// runs the approved change through public contracts only.
package sod

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the maker-checker routes (with exec.temporal for writes): the SoD fabric lives
// in the agp.identity pack, like the HITL and risk-context controls.
const Pack kernel.PackID = "agp.identity"

// Kind is a high-consequence change kind.
type Kind string

const (
	KindPolicyChange    Kind = "policy_change"
	KindBreakGlass      Kind = "break_glass"
	KindEntitlementProd Kind = "entitlement_prod"
	KindKillRecovery    Kind = "kill_recovery"
	KindAuditAdmin      Kind = "audit_admin"
	// KindToolClassification approves the declared class of a held tool version.
	KindToolClassification Kind = "tool_classification"
	// KindTrustedIssuer puts or removes a per-tenant trusted issuer (trusted_issuer.go).
	KindTrustedIssuer Kind = "trusted_issuer"
	// KindToolAttributes sets the output and egress attributes of one tool version (tool_attributes.go).
	KindToolAttributes Kind = "tool_attributes"
	// KindSoDMatrix sets the tenant's maker-checker matrix above the platform floor (tenant_matrix.go).
	KindSoDMatrix Kind = "sod_matrix"
	// KindRoleMapping replaces the tenant's IdP group -> role mapping (role_mapping.go).
	KindRoleMapping Kind = "role_mapping"
)

// The data-plane kinds left with the data plane. They are in neither Kinds nor
// the matrix: creating one, or filtering the inbox by one, is ErrInvalid (400). Rows already
// stored with one stay readable (migration 0016 still allows the value); a decision on one is
// denied conflicting_roles (no matrix rule) and an approved one executes as recorded.
const (
	KindBenchmarkChange       Kind = "benchmark_change"
	KindQualificationIssue    Kind = "qualification_issue"
	KindQualificationOverride Kind = "qualification_override"
)

// Kinds lists every kind in matrix order.
var Kinds = []Kind{KindPolicyChange, KindBreakGlass, KindEntitlementProd, KindKillRecovery, KindAuditAdmin, KindToolClassification,
	KindTrustedIssuer, KindToolAttributes, KindSoDMatrix, KindRoleMapping}

func validKind(k Kind) bool { return slices.Contains(Kinds, k) }

// ChangeRequest states.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
	StateExpired  = "expired"
	// StateMissing is returned to the workflow for a request it cannot see (never stored).
	StateMissing = "missing"
)

// Execution states of an approved change.
const (
	ExecWaiting  = "waiting"
	ExecExecuted = "executed"
	ExecFailed   = "failed"
	// ExecRecorded: the approved change is the authorization evidence itself; no target
	// executor exists for the kind yet (the target API reads the approval).
	ExecRecorded = "recorded"
)

// Decisions carried by the change_decided signal (a wake-up only).
const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

// Deny reasons (fixed vocabulary; audited, never free text).
const (
	ReasonSelfApproval     = "self_approval"
	ReasonConflictingRoles = "conflicting_roles"
	ReasonRenewalCap       = "break_glass_renewal_cap"
	// ReasonDraftMissing: a policy_overlay change request names a draft that does not exist, so
	// approving it could only fail at execution. Approving is refused (412); rejecting
	// it is not.
	ReasonDraftMissing = "draft_missing"
	// ReasonClassificationNotPending: a tool_classification change request names a tool version that is
	// not pending classification with exactly that class (missing, declared, legacy, already approved).
	// Filing or approving it is refused (412); rejecting it is not.
	ReasonClassificationNotPending = "classification_not_pending"
	// ReasonTrustedIssuerNotApplicable: a trusted_issuer change request could not apply now (trusted_issuer.go).
	// Filing or approving it is refused (412); rejecting it is not.
	ReasonTrustedIssuerNotApplicable = "trusted_issuer_not_applicable"
	// ReasonToolAttributesNotApplicable: a tool_attributes change request names a tool that is not live, a version that
	// does not exist, or a base_revision that is not the version's current attributes revision (tool_attributes.go).
	// Filing or approving it is refused (412); rejecting it is not.
	ReasonToolAttributesNotApplicable = "tool_attributes_not_applicable"
	// ReasonSoDMatrixNotApplicable: a sod_matrix change request names a base_version that is not the tenant's
	// current matrix version (tenant_matrix.go). Filing or approving it is refused (412); rejecting it is not.
	ReasonSoDMatrixNotApplicable = "sod_matrix_not_applicable"
	// ReasonRoleMappingNotApplicable: a role_mapping change request names a base_revision that is not the tenant's
	// latest role-mapping revision (role_mapping.go). Filing or approving it is refused (412); rejecting it is not.
	ReasonRoleMappingNotApplicable = "role_mapping_not_applicable"
	// ReasonRoleMappingNoAdmin: with no bootstrap admin group configured, the document maps no group to admin
	// (the lockout guard, rolemap.ErrNoAdmin). Filing or approving it is refused (412).
	ReasonRoleMappingNoAdmin = "role_mapping_no_admin"
	// ReasonRoleMappingBootstrapGroup: the document maps the bootstrap admin group (rolemap.ErrBootstrapGroupMapped).
	// Filing or approving it is refused (412).
	ReasonRoleMappingBootstrapGroup = "role_mapping_bootstrap_group"
	// ReasonRoleMappingNoChecker: the document maps no group to change-approver, the only checker of role_mapping,
	// so no later mapping change could be approved. Filing or approving it is refused (412).
	ReasonRoleMappingNoChecker = "role_mapping_no_checker"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrSelfApproval: the checker is the maker (403).
	ErrSelfApproval = &DenyError{Reason: ReasonSelfApproval}
	// ErrConflictingRoles: a role outside the kind's allowlist, an auditor or security-lead
	// maker (403).
	ErrConflictingRoles = &DenyError{Reason: ReasonConflictingRoles}
	// ErrRenewalCap: a break-glass grant beyond the cap without a security-lead checker (412).
	ErrRenewalCap = &CapError{}
	// ErrDraftMissing: approving a policy_overlay change request whose draft is gone (412).
	ErrDraftMissing = &PreconditionDenyError{Reason: ReasonDraftMissing}
	// ErrClassificationNotPending: filing or approving a tool_classification whose version is not pending (412).
	ErrClassificationNotPending = &PreconditionDenyError{Reason: ReasonClassificationNotPending}
	// ErrTrustedIssuerNotApplicable: 412 trusted_issuer_not_applicable.
	ErrTrustedIssuerNotApplicable = &PreconditionDenyError{Reason: ReasonTrustedIssuerNotApplicable}
	// ErrToolAttributesNotApplicable: 412 tool_attributes_not_applicable.
	ErrToolAttributesNotApplicable = &PreconditionDenyError{Reason: ReasonToolAttributesNotApplicable}
	// ErrSoDMatrixNotApplicable: 412 sod_matrix_not_applicable.
	ErrSoDMatrixNotApplicable = &PreconditionDenyError{Reason: ReasonSoDMatrixNotApplicable}
	// ErrRoleMappingNotApplicable: 412 role_mapping_not_applicable.
	ErrRoleMappingNotApplicable = &PreconditionDenyError{Reason: ReasonRoleMappingNotApplicable}
	// ErrRoleMappingNoAdmin: 412 role_mapping_no_admin.
	ErrRoleMappingNoAdmin = &PreconditionDenyError{Reason: ReasonRoleMappingNoAdmin}
	// ErrRoleMappingBootstrapGroup: 412 role_mapping_bootstrap_group.
	ErrRoleMappingBootstrapGroup = &PreconditionDenyError{Reason: ReasonRoleMappingBootstrapGroup}
	// ErrRoleMappingNoChecker: 412 role_mapping_no_checker.
	ErrRoleMappingNoChecker = &PreconditionDenyError{Reason: ReasonRoleMappingNoChecker}
)

// PreconditionDenyError is a 412 refusal with an audited reason.
type PreconditionDenyError struct{ Reason string }

func (e *PreconditionDenyError) Error() string        { return "sod: " + e.Reason }
func (e *PreconditionDenyError) Is(target error) bool { return target == ErrPrecondition }

// DenyError is a 403 separation-of-duties deny with an audited reason.
type DenyError struct{ Reason string }

func (e *DenyError) Error() string        { return "sod: " + e.Reason }
func (e *DenyError) Is(target error) bool { return target == ErrForbidden }

// CapError is the 412 break_glass_renewal_cap deny.
type CapError struct{}

func (*CapError) Error() string        { return "sod: " + ReasonRenewalCap }
func (*CapError) Is(target error) bool { return target == ErrPrecondition }

// reasonFrom returns the audited deny reason of a matrix or cap error.
func reasonFrom(err error) (string, bool) {
	var deny *DenyError
	if errors.As(err, &deny) {
		return deny.Reason, true
	}
	var capErr *CapError
	if errors.As(err, &capErr) {
		return ReasonRenewalCap, true
	}
	var pre *PreconditionDenyError
	if errors.As(err, &pre) {
		return pre.Reason, true
	}
	return "", false
}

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
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey  = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
	// environments a control-API actor may come from.
	actorEnvironments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// Actor must originate from trusted upstream authentication and tracing (the control-API
// bridge); the role is the authenticated RBAC role, never request data.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

// WithActor binds the authenticated caller.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(actorEnvironments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

// ChangeRequest is the public representation (spec ChangeRequest{id, tenant_id, kind,
// payload_digest, maker_principal_id, checker_principal_id, state, evidence_ref, created_at,
// decided_at} plus the additive execution and break-glass fields).
type ChangeRequest struct {
	ID                 string         `json:"id"`
	TenantID           string         `json:"tenant_id"`
	Kind               Kind           `json:"kind"`
	Subject            string         `json:"subject"`
	Payload            map[string]any `json:"payload"`
	PayloadDigest      string         `json:"payload_digest"`
	MakerPrincipalID   string         `json:"maker_principal_id"`
	MakerRole          string         `json:"maker_role"`
	CheckerPrincipalID *string        `json:"checker_principal_id"`
	CheckerRole        *string        `json:"checker_role"`
	State              string         `json:"state"`
	ExecutionState     string         `json:"execution_state"`
	GrantExpiresAt     *time.Time     `json:"grant_expires_at,omitempty"`
	ChainReset         bool           `json:"chain_reset"`
	EvidenceRef        *string        `json:"evidence_ref"`
	EvidenceSHA256     *string        `json:"evidence_sha256"`
	CreatedAt          time.Time      `json:"created_at"`
	ExpiresAt          time.Time      `json:"expires_at"`
	DecidedAt          *time.Time     `json:"decided_at"`
	ExecutedAt         *time.Time     `json:"executed_at"`
	// ApproverPrincipalIDs are the approvals recorded while the request was pending (sod_change_request_approvals),
	// oldest first. The decider is CheckerPrincipalID and may also be listed: a recorded approver may reject, or may
	// decide alone after the matrix drops to 1. ApprovalsRequired is the number of distinct checkers the kind needs
	// under the tenant's effective matrix now (Matrix.Required, at least 1); it is not a count of approvals remaining.
	ApproverPrincipalIDs []string `json:"approver_principal_ids"`
	ApprovalsRequired    int      `json:"approvals_required"`
	// BaseDocument is, on a role_mapping change only, the tenant's stored mapping at the payload's
	// base_revision (JSON null at revision 0 or when that revision is not the tenant's); absent on other kinds.
	BaseDocument json.RawMessage `json:"base_document,omitempty"`
}

// ChangeRequestDetail is the single read's answer: the view, what the change replaces (Review, null for a kind
// without one and when the tool or version is gone; review.go) and the display names of the people and agents it
// names by id (Names; an id without a name is absent).
type ChangeRequestDetail struct {
	ChangeRequest
	Review any               `json:"review"`
	Names  map[string]string `json:"names"`
}

// ChangeRequestPage is the list's answer: the views and one map of names for the whole page.
type ChangeRequestPage struct {
	Items []ChangeRequest   `json:"items"`
	Names map[string]string `json:"names"`
}

// CreateInput is the POST /v1/change-requests body. renewal_of is accepted for compatibility
// and never read: its presence is only audited.
type CreateInput struct {
	Kind      *Kind           `json:"kind"`
	Payload   *map[string]any `json:"payload"`
	RenewalOf *string         `json:"renewal_of,omitempty"`
}

// Evidence is the immutable sod/{tenant_id}/{change_id}.json object.
type Evidence struct {
	Schema             string    `json:"schema"`
	ChangeID           string    `json:"change_id"`
	TenantID           string    `json:"tenant_id"`
	Kind               Kind      `json:"kind"`
	Subject            string    `json:"subject"`
	PayloadDigest      string    `json:"payload_digest"`
	MakerPrincipalID   string    `json:"maker_principal_id"`
	MakerRole          string    `json:"maker_role"`
	CheckerPrincipalID string    `json:"checker_principal_id"`
	CheckerRole        string    `json:"checker_role"`
	Decision           string    `json:"decision"`
	ChainReset         bool      `json:"chain_reset"`
	DecidedAt          time.Time `json:"decided_at"`
	// CoCheckers are the earlier distinct checkers whose recorded approvals counted toward the tenant's
	// required checkers, each with the role it approved with; none when one checker suffices.
	CoCheckers []CoChecker `json:"co_checkers,omitempty"`
	// SoDMatrixDigest and SoDMatrixVersion name the effective matrix the decision used.
	SoDMatrixDigest  string `json:"sod_matrix_digest"`
	SoDMatrixVersion int    `json:"sod_matrix_version"`
}

// CoChecker is an earlier checker whose recorded approval counted toward a decision: its principal
// and the role it approved with.
type CoChecker struct {
	PrincipalID string `json:"principal_id"`
	Role        string `json:"role"`
}

// EvidenceSchema names the evidence object version.
const EvidenceSchema = "ent-harness/sod-evidence/v1"
