package toolgw

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// What an error response says about the decision (first cut). Two optional ErrorV1
// fields, both absent when there is nothing to say:
//
//	decision_id   the id of the decision row this call's last committed audit row wrote
//	              (decisionlog.InsertSignedTx mints it; GET /v1/policy-decisions/{id} reads it).
//	reason_class  one of the closed classes below: which kind of refusal this was.
//
// The class is chosen from the error's type and, for a policy deny, from a fixed table of the
// gateway's own reason names; the reason itself, a policy message, a score, a threshold, a link or
// a field name never reaches the response. A 400, 404 and 409 carry neither field: nothing was
// decided that the caller may learn about, and a wrong-tenant 404 must stay the same answer as an
// unknown one. A 401 carries the class only (no decision row exists). tenant_suspended: the tenant is
// not active; it has no family.
const (
	classPolicyDenied     = "policy_denied"
	classKillEngaged      = "kill_engaged"
	classQuota            = "quota"
	classIdentity         = "identity"
	classEnvironment      = "environment"
	classApprovalRequired = "approval_required"
	classSteered          = "steered"
	classDependency       = "dependency"
	classTenantSuspended  = "tenant_suspended" // the tenant is not active
)

// errorExplanation is the optional half of an ErrorV1 body.
type errorExplanation struct {
	DecisionID   string
	ReasonClass  string
	ReasonFamily string // from the family table, at safe and full
	ReasonCode   string // the recorded reason, from the closed reason code set, at full only
}

// ExplainLevel is a tenant's explain_to_agent setting: what an error body tells the agent
// beyond its code and message.
//
//	none  the decision_id only: no class, no family, no code
//	safe  the decision_id, the reason_class and, for a refusal of one of the five families, the
//	      reason_family (the default)
//	full  safe, plus the reason_code: the recorded reason, when it is in the closed reason code set,
//	      on a 403 and a 412 that is not a steer
//
// No level sends a threshold, a score, a link, a field or policy text; 400, 404 and 409 carry nothing
// at every level, and 412 and steer details are the same at every level.
type ExplainLevel string

const (
	ExplainNone ExplainLevel = "none"
	ExplainSafe ExplainLevel = "safe"
	ExplainFull ExplainLevel = "full"
)

// ParseExplainLevel parses a level: exactly one of the three lowercase names.
func ParseExplainLevel(value string) (ExplainLevel, bool) {
	switch level := ExplainLevel(value); level {
	case ExplainNone, ExplainSafe, ExplainFull:
		return level, true
	}
	return "", false
}

// The families of reason_family (closed; a reason outside the table has none).
const (
	familyInjectionSuspected = "injection_suspected"
	familyOffTask            = "off_task"
	familyPeerChainInvalid   = "peer_chain_invalid"
	familyBudget             = "budget"
	familyKilled             = "killed"
)

// deniedFamilies is the family table of a 403, by the reason the decision row records. A
// require_approval hold on an injection (approval_required), policy_injection_model_unavailable and
// a2a_requires_identity have none.
var deniedFamilies = map[string]string{
	"policy_" + policy.ReasonPromptInjection:              familyInjectionSuspected,
	"policy_" + policy.ReasonInstructionAuthorityViolated: familyInjectionSuspected,
	"policy_" + policy.ReasonTaskMisaligned:               familyOffTask,
	"a2a_peer_invalid":                                    familyPeerChainInvalid,
	"a2a_peer_mismatch":                                   familyPeerChainInvalid,
	"a2a_peer_unknown":                                    familyPeerChainInvalid,
	"a2a_peer_call_missing":                               familyPeerChainInvalid,
	"a2a_peer_call_inactive":                              familyPeerChainInvalid,
	"a2a_trust_tier":                                      familyPeerChainInvalid,
	"a2a_source_inactive":                                 familyPeerChainInvalid,
	kill.ReasonKillSwitch:                                 familyKilled,
	kill.ReasonKilledUpstream:                             familyKilled,
	kill.ReasonVersionUnproven:                            familyKilled,
	"a2a_peer_call_suspended":                             familyKilled,
	"a2a_source_suspended":                                familyKilled,
}

// preconditionFamilies is the family table of a 412 that is not a steer, by its reason.
var preconditionFamilies = map[string]string{
	"a2a_depth_exceeded": familyPeerChainInvalid,
}

// reasonFamilies is every family the gateway can send, sorted (the ErrorV1.reason_family enum).
func reasonFamilies() []string {
	families := []string{familyBudget}
	for _, table := range []map[string]string{deniedFamilies, preconditionFamilies} {
		for _, family := range table {
			if !slices.Contains(families, family) {
				families = append(families, family)
			}
		}
	}
	slices.Sort(families)
	return families
}

// reasonFamilyOf is the family of a refusal: every 429 is budget; a 403 and a 412 that is not a steer
// by the table; anything else has none.
func reasonFamilyOf(status int, err error) string {
	var steer *SteeredError
	var pre *PreconditionError
	switch {
	case errors.As(err, &steer):
		return ""
	case status == http.StatusTooManyRequests:
		return familyBudget
	case status == http.StatusForbidden:
		return deniedFamilies[auditedReason(err)]
	case status == http.StatusPreconditionFailed && errors.As(err, &pre):
		return preconditionFamilies[pre.Reason]
	}
	return ""
}

// gatewayReasonCodes is the gateway's half of the closed reason code set (on #15, rebuilt from the
// code at step 1): every reason a gateway gate records on a 403 or on a 412 that is not a steer,
// except deny_unclassified, risk_map_error and verdict_key_expired. The policy's half is "policy_" + r for
// every r with policy.PublicReason(r). A recorded reason outside the set is never sent; the operator
// route still shows it.
var gatewayReasonCodes = map[string]bool{
	// The first gate (opa.go denyReason) and the tenant policy versions (policy_version.go).
	"policy_deny": true, "approval_required": true,
	reasonPolicyVersionInvalid: true, reasonPolicyVersionRewound: true, reasonPolicyTemplateUnavailable: true,
	// Identity (authn.go, identity_register.go: workload_identity_ + every wim verify reason).
	"principal_mismatch": true, reasonTenantMismatch: true,
	"workload_identity_not_configured": true, "workload_identity_missing": true, "workload_identity_tenant_mismatch": true,
	"workload_identity_principal_mismatch": true, "workload_identity_malformed": true, "workload_identity_static_key": true,
	"workload_identity_expired": true, "workload_identity_not_yet_valid": true, "workload_identity_wrong_trust_domain": true,
	"workload_identity_wrong_path": true, "workload_identity_bad_signature": true, "workload_identity_audience": true,
	"workload_identity_long_lived": true, "workload_identity_missing_issuer": true, "workload_identity_wrong_issuer": true,
	"workload_identity_cross_tenant": true, "workload_identity_invalid": true,
	// The registry (gateway.go).
	"no_capability": true, "environment_not_allowed": true, "schema_unusable": true,
	// Kill (kill_register.go), run taint (runtaint_register.go) and the taint flow rule (output_taint.go).
	kill.ReasonKillSwitch: true, kill.ReasonKilledUpstream: true, kill.ReasonVersionUnproven: true, kill.ReasonTenantSuspended: true,
	ReasonRunTaintLost: true, ReasonRunBindingRequired: true, ReasonTaintFlowDenied: true,
	// P4: delegation (internal/shared/delegation), risk, approval and autonomy.
	"delegation_missing": true, "delegation_revoked": true, "delegation_expired": true, "delegation_not_yet_valid": true,
	"delegation_capability": true, "delegation_environment": true, "delegation_chain_invalid": true, "delegation_depth_exceeded": true,
	reasonRiskExceeded: true, reasonHITLRequired: true, reasonStepUp: true,
	reasonApprovalInvalid: true, "approval_reused": true, "approval_expired": true, "approval_mismatch": true,
	reasonAutonomyDenied: true, reasonAutonomyLabelMissing: true, reasonAutonomyPolicyError: true, "autonomy_input_invalid": true,
	"autonomy_disabled": true, "autonomy_pack_unknown": true, "maker_checker_required": true,
	// P6 (peercall_register.go, p6hooks.go).
	"a2a_peer_invalid": true, "a2a_peer_mismatch": true, "a2a_peer_unknown": true, "a2a_peer_call_missing": true,
	"a2a_peer_call_inactive": true, "a2a_trust_tier": true, "a2a_source_inactive": true, "a2a_depth_exceeded": true,
	"a2a_peer_call_suspended": true, "a2a_source_suspended": true, "a2a_requires_identity": true,
	// Hybrid bundles (bundle_register.go, bundle_archive.go).
	reasonBundleUnsigned: true, reasonBundleSignature: true, reasonBundleMalformed: true, reasonBundleTenantMismatch: true,
	reasonBundleNotEntitled: true, reasonBundleStale: true, reasonBundleNotYetValid: true, reasonBundleMissing: true,
	reasonBundleValidityLong: true, reasonBundleRollback: true, reasonDigestMismatch: true, reasonArchiveInvalid: true,
	reasonPolicyMissing: true, reasonPolicyInvalid: true, reasonPolicyDenied: true,
	// The observe gate (execute.go).
	"observe_gate": true,
	// the guardrail's fail-closed deny (instruction.go).
	"guardrail_unavailable": true,
}

// reasonCodeAllowed reports whether reason is in the closed reason code set.
func reasonCodeAllowed(reason string) bool {
	if gatewayReasonCodes[reason] {
		return true
	}
	rule, isPolicy := strings.CutPrefix(reason, "policy_")
	return isPolicy && policy.PublicReason(rule)
}

// reasonCodeOf is the reason_code of a refusal: on a 403 the reason the decision row recorded, on a
// 412 that is not a steer its precondition reason, each only when it is in the closed set. A 401, 429
// and 503, a steer and every other status have none.
func reasonCodeOf(status int, err error) string {
	var steer *SteeredError
	var pre *PreconditionError
	reason := ""
	switch {
	case errors.As(err, &steer):
		return ""
	case status == http.StatusForbidden:
		reason = auditedReason(err)
	case status == http.StatusPreconditionFailed && errors.As(err, &pre):
		reason = pre.Reason
	}
	if !reasonCodeAllowed(reason) {
		return ""
	}
	return reason
}

// auditedReason is the reason Gateway.denied records for cause: a DeniedError's own, tenant_mismatch for
// the tenant mismatch, deny_unclassified for anything else.
func auditedReason(cause error) string {
	var d *DeniedError
	var mismatch tenantMismatchError
	switch {
	case errors.As(cause, &d):
		return d.Reason
	case errors.As(cause, &mismatch):
		return reasonTenantMismatch
	}
	return reasonUnclassified
}

type callerTenantKey struct{}

// callerTenant carries the authenticated caller's tenant from invoke back to ServeHTTP, which picks the
// explain level by it. One is created per request (withCallerTenant), exactly as the decision id holder,
// and never shared between calls.
type callerTenant struct {
	mu sync.Mutex
	id string
}

func withCallerTenant(ctx context.Context) (context.Context, *callerTenant) {
	h := &callerTenant{}
	return context.WithValue(ctx, callerTenantKey{}, h), h
}

// recordCallerTenant keeps the tenant invoke authenticated; outside a gateway request it does nothing.
func recordCallerTenant(ctx context.Context, tenantID string) {
	if h, _ := ctx.Value(callerTenantKey{}).(*callerTenant); h != nil {
		h.mu.Lock()
		h.id = tenantID
		h.mu.Unlock()
	}
}

func (h *callerTenant) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.id
}

type decisionIDKey struct{}

// decisionIDHolder carries the decision id from the recorder back to ServeHTTP: the recorder runs
// under a context derived from the request's, so a pointer in that context is the way back.
type decisionIDHolder struct {
	mu sync.Mutex
	id string
}

func withDecisionIDHolder(ctx context.Context) (context.Context, *decisionIDHolder) {
	h := &decisionIDHolder{}
	return context.WithValue(ctx, decisionIDKey{}, h), h
}

// recordDecisionID keeps the id of a decision row that was committed. The last one wins: the row
// that decided the call's final outcome (a failed execution is written after its allow row).
func recordDecisionID(ctx context.Context, id string) {
	if h, _ := ctx.Value(decisionIDKey{}).(*decisionIDHolder); h != nil && id != "" {
		h.mu.Lock()
		h.id = id
		h.mu.Unlock()
	}
}

func (h *decisionIDHolder) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.id
}

// explainError is the explanation of an error response with the given status at the caller's level
//: a level that is not one of the three is applied as none.
func explainError(status int, err error, decisionID string, level ExplainLevel) errorExplanation {
	var why errorExplanation
	switch status {
	case http.StatusForbidden, http.StatusPreconditionFailed, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		why = errorExplanation{DecisionID: decisionID, ReasonClass: reasonClassOf(status, err), ReasonFamily: reasonFamilyOf(status, err)}
	case http.StatusUnauthorized:
		why = errorExplanation{ReasonClass: classIdentity}
	default:
		return errorExplanation{} // 400, 404, 409: nothing was decided that the caller may learn about
	}
	if level == ExplainFull {
		why.ReasonCode = reasonCodeOf(status, err)
	}
	if level != ExplainSafe && level != ExplainFull {
		why.ReasonClass, why.ReasonFamily = "", ""
	}
	return why
}

// reasonClassOf maps a refusal to its class. An empty result means no class applies.
func reasonClassOf(status int, err error) string {
	var steer *SteeredError
	var pre *PreconditionError
	var denied *DeniedError
	switch {
	case errors.As(err, &steer):
		return classSteered
	case status == http.StatusTooManyRequests:
		return classQuota
	case status == http.StatusServiceUnavailable:
		return classDependency
	case status == http.StatusPreconditionFailed && errors.As(err, &pre):
		switch pre.Reason {
		case reasonHITLRequired:
			return classApprovalRequired
		case reasonStepUp:
			return classIdentity
		}
	case status == http.StatusForbidden && errors.As(err, &denied):
		return denyClass(denied.Reason)
	}
	return ""
}

// denyClass is the class of a policy deny's reason: the kill reasons, the identity and environment
// reasons and the approval reasons each have one; every other deny is policy_denied.
func denyClass(reason string) string {
	switch reason {
	case kill.ReasonKillSwitch, kill.ReasonKilledUpstream, kill.ReasonVersionUnproven, "a2a_peer_call_suspended", "a2a_source_suspended":
		return classKillEngaged
	case kill.ReasonTenantSuspended:
		return classTenantSuspended
	case "environment_not_allowed":
		return classEnvironment
	case "principal_mismatch", reasonTenantMismatch, reasonBundleTenantMismatch:
		return classIdentity
	case reasonApprovalInvalid, "approval_required":
		return classApprovalRequired
	}
	if strings.HasPrefix(reason, "workload_identity_") || strings.HasPrefix(reason, "run_token_") {
		return classIdentity // the run token is part of the caller's identity
	}
	return classPolicyDenied
}
