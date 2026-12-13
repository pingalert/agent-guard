package toolgw

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Steer. The first gate's policy may answer "steer" with an approved alternative tool
// (internal/shared/policy/steer.go). The evaluator accepts it only when the alternative is a
// tool the caller is entitled to, which the gateway answers from the tenant's tool registry
// (ToolEntitlements) and, when the delegation gate runs, from the caller's delegations (steerTarget); a steer it cannot stand behind is a deny (403) like any other policy
// deny, with reason policy_steer_target_not_allowed or policy_steer_invalid.
//
// An accepted steer is not a deny: the original tool is not invoked, the decision is recorded
// (outcome "steered", reason policy_steer, stage policy, the alternative tool on the decision
// row and in the audit payload, with steer_reason) and the caller gets a P0 ErrorV1: the 412 the caller
// can act on, with the key=value details grammar of the other 412s (precondition_details.go):
//
//	HTTP 412  {"code": "ERROR_CODE_V1_FAILED_PRECONDITION", "message": "steered",
//	           "request_id": "<id>", "details": ["reason=steer", "tool=<alternative>",
//	           "steer_reason=<policy text>", "args_json=<compact JSON object>"]}
//
// in that order; steer_reason is omitted when the policy gave no reason, args_json when it
// named no replacement arguments. The policy evaluator has already refused (steer_invalid)
// any steer whose reason or args values look sensitive (internal/shared/policy/steer.go). Its
// tool is a registry member and its args keys clean or allow-listed (policy.SteerArgKeys), so
// either can still contain a word ParseErrorJSON rejects in a detail (auth.token_refresh,
// max_tokens): such a value is sent hex-encoded instead, under its own key:
//
//	"tool_hex=<lowercase hex of the tool>"        in place of tool=
//	"args_json_hex=<lowercase hex of the JSON>"   in place of args_json=
//
// Hex digits can never match the parser's patterns, so the 412 stays a valid ErrorV1 without
// weakening ParseErrorJSON; the SDKs decode the hex form when the plain key is absent. A client
// tells a steer from a hitl 412 by the reason=steer detail. The caller invokes the alternative through the gateway like any other
// call; it is decided afresh, and nothing the steer said is carried into that decision.

// ErrSteered is the 412 of an accepted steer.
var ErrSteered = errors.New("toolgw: steered")

// Steer answer: the ErrorV1 message and detail keys of the 412, and the audit facts of its row.
const (
	steerMessage   = "steered"
	outcomeSteered = "steered"
	reasonSteered  = "policy_steer"

	// DetailReasonSteer is the reason detail value of a steer ("reason=steer").
	DetailReasonSteer = "steer"
	// Detail keys of a steer's 412, after reason.
	DetailTool        = "tool"
	DetailSteerReason = "steer_reason"
	DetailArgsJSON    = "args_json"
	// The hex forms of tool and args_json, used when the plain detail would not pass
	// contracts.ParseErrorJSON.
	DetailToolHex     = "tool_hex"
	DetailArgsJSONHex = "args_json_hex"
)

// SteeredError is an accepted steer: the alternative the policy named.
type SteeredError struct {
	Tool   string
	Reason string
	// Args is the replacement arguments object, or nil when the policy named none.
	Args json.RawMessage
}

func (e *SteeredError) Error() string        { return "toolgw: steered to " + e.Tool }
func (e *SteeredError) Is(target error) bool { return target == ErrSteered }

// steeredFrom is the error of an accepted steer decision.
func steeredFrom(decision policy.Decision) error {
	if decision.Alternative == nil || decision.Alternative.Tool == "" {
		return deny("policy_steer_invalid")
	}
	return &SteeredError{Tool: decision.Alternative.Tool, Reason: decision.Reason, Args: decision.Alternative.Args}
}

// ToolEntitlements is the optional half of a CapabilityLookup that answers a steer: whether
// the tenant bound to ctx has a live tool of that name with a version allowed in environment.
// A CapabilityLookup without it entitles no tool, so every steer is denied.
type ToolEntitlements interface {
	Entitled(ctx context.Context, name, environment string) (bool, error)
}

// ToolPrivilege is the optional half of a CapabilityLookup that tells the delegation gate
// whether a steer target is privileged (a version in environment with high base risk or an
// irreversible tool). Without it a target is checked as privileged (fail closed).
type ToolPrivilege interface {
	Privileged(ctx context.Context, name, environment string) (bool, error)
}

// steerTarget is the policy input's entitlement check for one call, or nil when caps cannot
// answer one. A tool is a valid target only when the tenant's registry entitles the caller to
// it and, when the delegation gate runs for the call (agp.identity on), the caller's
// delegation also covers it: the gate's own check, so a steer never points at a tool the
// follow-up would be refused at that gate. A delegation deny is "not entitled"; a check that
// could not decide is an error (the evaluator denies evaluator_error).
func steerTarget(caps CapabilityLookup, environment string, trusted *policy.TrustedContext, envelope *platformv1.ActionEnvelopeV1, gate DelegationChecker) func(context.Context, string) (bool, error) {
	entitlements, ok := caps.(ToolEntitlements)
	if !ok || entitlements == nil {
		return nil
	}
	return func(ctx context.Context, tool string) (bool, error) {
		entitled, err := entitlements.Entitled(ctx, tool, environment)
		if err != nil || !entitled || gate == nil {
			return entitled, err
		}
		call := Call{TenantID: trusted.TenantID, Capability: tool, Environment: environment}
		call.BaseRisk = "high" // fail closed: a lookup that cannot say is checked as privileged
		if privilege, ok := caps.(ToolPrivilege); ok {
			if call.BaseRisk, err = privilegeRisk(ctx, privilege, tool, environment); err != nil {
				return false, err
			}
		}
		_, err = gate.Check(ctx, call, envelope) // ctx unchanged: atStage would rewrite the stage of the call's decision row
		var denied *DeniedError
		var precondition *PreconditionError
		if errors.As(err, &denied) || errors.As(err, &precondition) {
			return false, nil
		}
		return err == nil, err
	}
}

// privilegeRisk maps a privileged target to the base risk the delegation subject treats as
// privileged ("high"), and anything else to "low".
func privilegeRisk(ctx context.Context, privilege ToolPrivilege, tool, environment string) (string, error) {
	privileged, err := privilege.Privileged(ctx, tool, environment)
	if err != nil {
		return "", err
	}
	if privileged {
		return "high", nil
	}
	return "low", nil
}

const entitledQuery = `SELECT EXISTS (SELECT 1 FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
	WHERE t.name = $1 AND t.deleted_at IS NULL AND $2 = ANY (v.environments))`

// Entitled reads the registry like Lookup does: read-only, in a transaction bound to the
// tenant of ctx, so RLS on tools and tool_versions is the boundary.
func (p PostgresCapabilities) Entitled(ctx context.Context, name, environment string) (bool, error) {
	if p.DB == nil {
		return false, ErrDependency
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return false, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return false, ErrDependency
	}
	var entitled bool
	if err = tx.QueryRowContext(ctx, entitledQuery, name, environment).Scan(&entitled); err != nil {
		return false, ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return false, ErrDependency
	}
	return entitled, nil
}

// steered records an accepted steer in the caller's own tenant and returns it. A steer that
// cannot be recorded is a 503, never an unaudited answer.
func (g *Gateway) steered(ctx context.Context, rec AuditRecord, steer *SteeredError) error {
	rec.Outcome, rec.Reason, rec.AlternativeTool, rec.SteerReason = outcomeSteered, reasonSteered, steer.Tool, steer.Reason
	rec.AlternativeArgs = steer.Args
	if err := g.record(ctx, rec); err != nil {
		return ErrDependency
	}
	g.logger.InfoContext(ctx, "toolgw.steered", "capability", rec.Capability, "alternative", steer.Tool)
	return steer
}

// steerDetails is the ErrorV1.details list of an accepted steer.
func steerDetails(steer *SteeredError) []string {
	details := []string{DetailReason + "=" + DetailReasonSteer, steerDetail(DetailTool, DetailToolHex, steer.Tool)}
	if steer.Reason != "" {
		details = append(details, DetailSteerReason+"="+steer.Reason)
	}
	if len(steer.Args) > 0 {
		details = append(details, steerDetail(DetailArgsJSON, DetailArgsJSONHex, string(steer.Args)))
	}
	return details
}

// steerDetail is key=value, or hexKey=<hex of value> when contracts.ParseErrorJSON would reject
// the plain detail.
func steerDetail(key, hexKey, value string) string {
	if plain := key + "=" + value; contracts.SafeErrorDetail(plain) {
		return plain
	}
	return hexKey + "=" + hex.EncodeToString([]byte(value))
}

// writeSteer writes the 412 of an accepted steer.
func writeSteer(w http.ResponseWriter, requestID string, steer *SteeredError, why errorExplanation) {
	writeErrorExplained(w, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", steerMessage, requestID, 0, steerDetails(steer), why)
}

const privilegedQuery = `SELECT EXISTS (SELECT 1 FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
	LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
	WHERE t.name = $1 AND t.deleted_at IS NULL AND $2 = ANY (v.environments)
	AND (v.base_risk::text = 'high' OR v.reversibility::text = 'irreversible' OR (v.classification = 'held' AND c.ordinal IS NULL)))`

// Privileged reads the registry like Entitled does: true when any version of the tool allowed
// in environment is high risk or irreversible (the delegation gate's definition); a version
// held for classification counts as privileged.
func (p PostgresCapabilities) Privileged(ctx context.Context, name, environment string) (bool, error) {
	if p.DB == nil {
		return false, ErrDependency
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return false, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return false, ErrDependency
	}
	var privileged bool
	if err = tx.QueryRowContext(ctx, privilegedQuery, name, environment).Scan(&privileged); err != nil {
		return false, ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return false, ErrDependency
	}
	return privileged, nil
}

var (
	_ ToolEntitlements = PostgresCapabilities{}
	_ ToolPrivilege    = PostgresCapabilities{}
)
