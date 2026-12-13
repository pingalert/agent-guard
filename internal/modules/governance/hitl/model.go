// Package hitl is the agp.identity HITL tool approval: an
// ApprovalRequest for exactly one Tool Gateway invoke the risk gate refused with
// 412 hitl_required, a human decision (approve/deny) that never blocks an HTTP handler,
// and a one-shot capability token that lets the approved call be resumed once at the
// Tool Gateway, which stays the sole side-effect owner.
//
// HITL is not maker-checker: an ApprovalRequest authorizes a single tool invoke (kind
// tool_invoke only). Control-plane separation-of-duties ChangeRequests belong to
// and never share this table, the workflow or the token type.
//
// The wait lives in Temporal (internal/exec/temporal/hitl HITLApprovalWorkflow, signal
// approval_submitted, timer = expires_at). This package holds the canonical state and
// the activities the workflow runs through injected interfaces; other planes consume it
// only through its public HTTP API and events.
package hitl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// ApprovalRequest states.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
	StateExpired  = "expired"
	// StateMissing is returned to the workflow for a request it cannot see (never stored).
	StateMissing = "missing"
)

// Capability token lifecycle (token_state).
const (
	TokenNone     = "none"
	TokenIssued   = "issued"
	TokenConsumed = "consumed"
	TokenRevoked  = "revoked"
)

// Resume outcome (resume_state).
const (
	ResumeWaiting = "waiting"
	ResumeResumed = "resumed"
	ResumeFailed  = "failed"
)

// Decisions carried by the approval_submitted signal (a wake-up only: the workflow
// re-reads the canonical state before acting).
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

// ReasonRunEnded is the reason of the 409 for an approval whose agent run has ended.
const ReasonRunEnded = "run_ended"

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code. A *ResultError (the
// result route: no result and there will not be one) is the contract's 409.
func StatusOf(err error) (int, string) {
	var noResult *ResultError
	switch {
	case errors.As(err, &noResult):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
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
	traceHex       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex        = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey        = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak        = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
	capabilityName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	resourceType   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	factorName     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// environments are the canonical topologies a tool call can run in (no airgap).
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}
	// actorEnvironments are the topologies a control-API actor may come from.
	actorEnvironments = append(slices.Clone(environments), "airgap")
)

func validEnvironment(env string) bool { return slices.Contains(environments, env) && len(env) <= 32 }

// Actor must originate from trusted upstream authentication and tracing. PrincipalType is
// the verified principal's type. PRINCIPAL_TYPE_V1_AGENT changes who is admitted (an agent
// holds no role and is admitted by route, agent.go); for every caller it is also the type
// the envelope of a filed approval must carry (requesterPrincipalType). The zero value is a
// human caller authorized by Role.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
	PrincipalType                                                              platformv1.PrincipalTypeV1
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

// RiskFactor is one line of the risk breakdown shown to the approver (display only): the
// platform's recompute for an agent's approval, the requester's own report for a person's.
type RiskFactor struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
}

// Resource is the envelope resource of the refused call.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ApprovalRequest is the public representation. It never carries the arguments, the
// envelope or any token material: args_ref names the tenant-scoped ObjectStore object and
// args_sha256 is the canonical arguments digest the token binds.
type ApprovalRequest struct {
	ID                   string       `json:"id"`
	TenantID             string       `json:"tenant_id"`
	Kind                 string       `json:"kind"`
	AgentRunID           string       `json:"agent_run_id"`
	Capability           string       `json:"capability"`
	ToolVersion          int          `json:"tool_version"`
	Resource             Resource     `json:"resource"`
	Environment          string       `json:"environment"`
	ArgsRef              string       `json:"args_ref"`
	ArgsSHA256           string       `json:"args_sha256"`
	RiskScore            int          `json:"risk_score"`
	RiskBreakdown        []RiskFactor `json:"risk_breakdown"`
	State                string       `json:"state"`
	RequesterPrincipalID string       `json:"requester_principal_id"`
	DeciderPrincipalID   *string      `json:"decider_principal_id"`
	CreatedAt            time.Time    `json:"created_at"`
	ExpiresAt            time.Time    `json:"expires_at"`
	DecidedAt            *time.Time   `json:"decided_at"`
	TokenState           string       `json:"token_state"`
	ResumeState          string       `json:"resume_state"`
	ResumedAt            *time.Time   `json:"resumed_at"`
}

// KindToolInvoke is the only ApprovalRequest kind (HITL is not maker-checker).
const KindToolInvoke = "tool_invoke"

// Two-approver decision for a high-consequence tool call. It is a
// server-side record: this HITL approval, bound to the call digest, with at least
// MinMakerCheckerApprovers distinct approvers (the deciding approver plus co-approvers),
// neither of them the requester nor the agent owner. The Tool Gateway looks it up itself by
// call digest (MakerCheckerLookup); it is never read from caller labels, the envelope or any
// input. The single-decider rule for ordinary HITL calls is unchanged.
const (
	MakerCheckerApproved     = "approved"
	MakerCheckerAbsent       = "absent"
	MinMakerCheckerApprovers = 2
)

// CallDigest is SHA-256 over (tenant, agent run, capability, tool version, args_sha256): the
// one call a two-approver decision is bound to.
func CallDigest(tenantID, agentRunID, capability string, toolVersion int, argsSHA256 string) string {
	sum := sha256.Sum256([]byte("ent-harness/hitl-call/v1|" + strings.ToLower(tenantID) + "|" + strings.ToLower(agentRunID) + "|" +
		capability + "|" + strconv.Itoa(toolVersion) + "|" + argsSHA256))
	return hex.EncodeToString(sum[:])
}

// qualifyingApprovers counts the distinct approvers that are neither the requester nor an
// owner of the requesting agent (IDs compare case-insensitively; empty IDs never count).
func qualifyingApprovers(requester string, owners, approvers []string) int {
	excluded := map[string]bool{strings.ToLower(requester): true}
	for _, owner := range owners {
		excluded[strings.ToLower(owner)] = true
	}
	seen := map[string]bool{}
	for _, approver := range approvers {
		id := strings.ToLower(approver)
		if id == "" || excluded[id] || seen[id] {
			continue
		}
		seen[id] = true
	}
	return len(seen)
}

// Invocation is the refused POST /v1/tool-gateway/invoke body, exactly as the gateway
// accepts it; it is stored in the ObjectStore and replayed (with a fresh action) on resume.
type Invocation struct {
	Envelope    json.RawMessage `json:"envelope"`
	ToolVersion *int            `json:"tool_version"`
	Arguments   json.RawMessage `json:"arguments"`
	DryRun      *bool           `json:"dry_run,omitempty"`
}

// CreateInput is presence-checked: invocation and risk_score are required, a missing or
// null required field is 400. Unknown fields (for example a maker-checker change) are 400.
type CreateInput struct {
	Invocation    *Invocation   `json:"invocation"`
	RiskScore     *int          `json:"risk_score"`
	RiskBreakdown *[]RiskFactor `json:"risk_breakdown"`
}
