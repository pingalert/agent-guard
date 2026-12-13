// Package policyadvisor is the Policy Advisor: it reads what the Tool
// Gateway decided and proposes policy changes with their evidence. A person decides.
//
// A run looks at one tenant's decision log (policy_decisions, written by the gateway), its
// delegations, its approval requests and its tool registry over a window, and evaluates three
// rules:
//
//	always_approved    an agent's calls of a capability are held and a person approves every
//	                   one: propose a capped pre-approval
//	clustered_denials  an agent keeps being denied a capability for one reason that means it is
//	                   not allowed: propose revoking the capability from the delegation that
//	                   still grants it, or an explicit deny in the policy overlay
//	unused_permission  a delegation grants an agent a capability it has not used: propose
//	                   narrowing the delegation
//
// What the advisor writes is a proposal (policy_advisor_proposals, governance 0020) and the
// time of the run (policy_advisor_runs). It writes nothing else: no policy, no draft, no
// delegation, no audit row. A person then dismisses a proposal with a reason, or converts it:
// the two overlay kinds are added to the tenant's policy draft through the Policy Studio's own
// draft store (policystudio.AmendDraftTx), in the transaction that marks the proposal
// converted. Converting publishes nothing: the draft still needs its test run and the
// two-person change request. The two delegation kinds are never converted here; a person
// applies them on the delegations page.
//
// The JSON of the routes is a contract with the advisor page of the UI: fields are added,
// never renamed or removed; an absent value is null, an array is never null, times are RFC
// 3339 UTC.
//
// The package sits under internal/modules/governance/sod, next to the studio it converts into,
// because the local images copy an enumerated list of directories and that tree is already in
// control-api's. Only control-api imports it.
package policyadvisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every route and the periodic run: the decision log's pack, agp.policy. Off, every
// path is an indistinguishable 404 and the tenant is skipped by the runner.
const Pack kernel.PackID = decisionlog.Pack

// Routes is the advisor API (mounted in cmd/control-api behind the full human chain).
var Routes = []string{
	"GET /v1/policy/advisor/proposals", "GET /v1/policy/advisor/proposals/{id}",
	"POST /v1/policy/advisor/proposals/{id}/dismiss", "POST /v1/policy/advisor/proposals/{id}/convert",
	"GET /v1/policy/advisor/status", "POST /v1/policy/advisor/run",
}

// Proposal statuses.
const (
	StatusOpen      = "open"
	StatusDismissed = "dismissed"
	StatusConverted = "converted"
)

// Rules.
const (
	RuleAlwaysApproved   = "always_approved"
	RuleClusteredDenials = "clustered_denials"
	RuleUnusedPermission = "unused_permission"
)

// Action kinds. The two overlay kinds are convertible; a person applies the two delegation
// kinds on the delegations page.
const (
	ActionCappedPreApproval = "capped_pre_approval"
	ActionOverlayDeny       = "overlay_deny"
	ActionDelegationRevoke  = "delegation_revoke"
	ActionDelegationNarrow  = "delegation_narrow"
)

// Bounds and defaults.
const (
	DefaultPage = 50
	MaxPage     = 200
	// DefaultWindowDays is the window a run looks at; MaxWindowDays is the widest the decision
	// log's list accepts, so a proposal's decisions_query always opens.
	DefaultWindowDays = 7
	MaxWindowDays     = 31
	// DefaultMinApprovals and DefaultMinDenials are the thresholds of the first two rules.
	DefaultMinApprovals = 5
	DefaultMinDenials   = 5
	MaxThreshold        = 10000
	// MinPerDay is the smallest cap a pre-approval proposes; the largest is the overlay
	// schema's maximum (fallbackMaxPerDay when the template cannot be read).
	MinPerDay         = 5
	fallbackMaxPerDay = 10000
	// MaxSamples bounds a proposal's sample decision ids.
	MaxSamples = 5
	// MaxPerRule bounds the candidates one rule raises or refreshes in one run. A finding a
	// person has already dismissed or converted is not a candidate, so it takes no place.
	MaxPerRule = 200
	// MaxNewPerAgent bounds the new proposals one rule raises for one agent in one run (the
	// callers that are not agents count together as one), so that one caller cannot fill a
	// tenant's list in a single run.
	MaxNewPerAgent = 20
	// MaxDismissReason bounds the reason of a dismissal, in characters.
	MaxDismissReason = 500
	// MaxBodyBytes bounds a request body.
	MaxBodyBytes = 4 << 10
	// OverlayTemplate is the template whose overlay the two overlay kinds are written into.
	OverlayTemplate = "tool-access"
)

// Error reasons carried as the first ErrorV1 detail (fixed vocabulary).
const (
	ReasonNotOpen        = "not_open"
	ReasonNotConvertible = "not_convertible"
	ReasonHumanOnly      = "human_principal_required"
	ReasonNoDrafts       = "policy_drafts_unavailable"
	ReasonTemplate       = "draft_template_unsupported"
	ReasonOverlayInvalid = "overlay_invalid"
	// ReasonStale: what the proposal rests on no longer holds: since its evidence
	// window began a person denied, or let expire, an approval of its agent and capability, or
	// the gateway denied that pair for a reason other than the hold. Run the advisor again.
	ReasonStale = "proposal_stale"
	// ReasonRunThrottled: a run of the tenant ended less than MinRunInterval ago.
	ReasonRunThrottled = "run_throttled"
)

// MinRunInterval is the shortest time between the end of the tenant's last run and a "run now"
//: a run reads the whole window of the tenant's decisions.
const MinRunInterval = time.Minute

// Audit actions and the resources they name. A read and a periodic run write no audit row; a
// "run now" does, with the person as actor.
const (
	ActionDismiss    = "agp.policy.advisor.dismiss"
	ActionConvert    = "agp.policy.advisor.convert"
	ActionRun        = "agp.policy.advisor.run"
	resourceProposal = "policy_advisor_proposal"
	resourceRun      = "policy_advisor_run"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
	ErrRateLimited     = errors.New("rate limited")
)

// ReasonError is a domain error with a fixed public reason and, for a refused overlay, the
// JSON pointers the draft store reported (property names and indices only).
type ReasonError struct {
	Kind     error
	Reason   string
	Pointers []string
}

func (e *ReasonError) Error() string        { return e.Kind.Error() + ": " + e.Reason }
func (e *ReasonError) Is(target error) bool { return target == e.Kind }

func reasonErr(kind error, reason string, pointers ...string) error {
	return &ReasonError{Kind: kind, Reason: reason, Pointers: pointers}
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
	case errors.Is(err, ErrRateLimited):
		return 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

var (
	traceHex = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// capabilityName is the overlay schema's capability grammar (overlay.schema.json $defs).
	capabilityName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
)

// Actor must originate from trusted upstream authentication (cmd/control-api bridge); the role
// is the authenticated RBAC role, never request data.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID string
	PrincipalType                         platformv1.PrincipalTypeV1
}

type actorKey struct{}

// WithActor binds the authenticated caller.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !validUUID(actor.PrincipalID) || !validUUID(actor.RequestID) || !traceHex.MatchString(actor.TraceID) {
		return Actor{}, false
	}
	return actor, true
}

func validUUID(v string) bool { return types.Valid(types.PrincipalID(v)) }

// Config is how the advisor runs in this installation.
type Config struct {
	// Enabled reports whether the periodic runner is on (the status route's "enabled"). The
	// run route works either way.
	Enabled bool
	// WindowDays is the window a run looks at, 1 to MaxWindowDays.
	WindowDays int
	// MinApprovals is how many approved calls make "always approved"; MinDenials is how many
	// denials sharing agent, capability and reason make a cluster. 1 to MaxThreshold.
	MinApprovals int
	MinDenials   int
}

// DefaultConfig is the advisor with its periodic runner off.
func DefaultConfig() Config {
	return Config{WindowDays: DefaultWindowDays, MinApprovals: DefaultMinApprovals, MinDenials: DefaultMinDenials}
}

// Valid reports whether every value is inside its bounds.
func (c Config) Valid() bool {
	return c.WindowDays >= 1 && c.WindowDays <= MaxWindowDays && c.MinApprovals >= 1 && c.MinApprovals <= MaxThreshold &&
		c.MinDenials >= 1 && c.MinDenials <= MaxThreshold
}

// PreApprovalParams are the params of capped_pre_approval.
type PreApprovalParams struct {
	AgentID    string `json:"agent_id"`
	Capability string `json:"capability"`
	MaxPerDay  int    `json:"max_per_day"`
}

// OverlayDenyParams are the params of overlay_deny. AgentID is null when the deny is for every
// caller.
type OverlayDenyParams struct {
	Capability string  `json:"capability"`
	AgentID    *string `json:"agent_id"`
}

// DelegationParams are the params of delegation_revoke and delegation_narrow.
type DelegationParams struct {
	DelegationID string `json:"delegation_id"`
	Capability   string `json:"capability"`
}

// Action is what a proposal proposes. Params is one of the three params types above.
type Action struct {
	Kind string `json:"kind"`
	// Convertible: the change can be added to the policy draft (the two overlay kinds).
	Convertible bool `json:"convertible"`
	Params      any  `json:"params"`
}

// Counts are the live decisions (never dry runs) of the proposal's agent and capability in the
// window. Calls is the decided calls (allowed plus denied); Held is the denials that were a
// hold for a person's approval; Approved is the calls an approval released.
type Counts struct {
	Calls    int `json:"calls"`
	Allowed  int `json:"allowed"`
	Denied   int `json:"denied"`
	Held     int `json:"held"`
	Approved int `json:"approved"`
}

// Evidence is what a run saw. DecisionsQuery is a query string for GET /v1/policy-decisions.
type Evidence struct {
	From              time.Time `json:"from"`
	To                time.Time `json:"to"`
	Counts            Counts    `json:"counts"`
	SampleDecisionIDs []string  `json:"sample_decision_ids"`
	DecisionsQuery    string    `json:"decisions_query"`
}

// Proposal is the public representation of a proposal.
type Proposal struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	Rule       string  `json:"rule"`
	Title      string  `json:"title"`
	Summary    string  `json:"summary"`
	Capability string  `json:"capability"`
	AgentID    *string `json:"agent_id"`
	AgentName  *string `json:"agent_name"`
	// Reason is the denial reason a cluster shares (clustered_denials only).
	Reason        *string    `json:"reason"`
	Action        Action     `json:"action"`
	Evidence      Evidence   `json:"evidence"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DismissedBy   *string    `json:"dismissed_by"`
	DismissedAt   *time.Time `json:"dismissed_at"`
	DismissReason *string    `json:"dismiss_reason"`
	ConvertedBy   *string    `json:"converted_by"`
	ConvertedAt   *time.Time `json:"converted_at"`
	DraftID       *string    `json:"draft_id"`
}

// Page is one page of proposals, newest first. NextCursor is null on the last page.
type Page struct {
	Items      []Proposal `json:"items"`
	NextCursor *string    `json:"next_cursor"`
}

// Converted is the answer of a conversion: the proposal and the draft it was added to.
type Converted struct {
	Proposal Proposal `json:"proposal"`
	DraftID  string   `json:"draft_id"`
}

// Status is the answer of GET /v1/policy/advisor/status.
type Status struct {
	Enabled    bool       `json:"enabled"`
	WindowDays int        `json:"window_days"`
	LastRunAt  *time.Time `json:"last_run_at"`
	Open       int        `json:"open"`
}

// RunResult is the answer of POST /v1/policy/advisor/run. Created counts new proposals,
// Unchanged the open proposals whose evidence the run refreshed, Open every open proposal
// after the run.
type RunResult struct {
	RanAt     time.Time `json:"ran_at"`
	Created   int       `json:"created"`
	Unchanged int       `json:"unchanged"`
	Open      int       `json:"open"`
	// left is the candidates the run found and did not raise because of MaxPerRule or
	// MaxNewPerAgent. It is not part of the answer; the periodic runner logs it.
	left int
}

// ListFilter narrows the list. Status "" means open; Limit 0 means DefaultPage.
type ListFilter struct {
	Status string
	Rule   string
	Limit  int
	Cursor string
}

var (
	statuses = map[string]bool{StatusOpen: true, StatusDismissed: true, StatusConverted: true}
	rules    = map[string]bool{RuleAlwaysApproved: true, RuleClusteredDenials: true, RuleUnusedPermission: true}
)

func convertible(kind string) bool {
	return kind == ActionCappedPreApproval || kind == ActionOverlayDeny
}

// fingerprintDomain separates the fingerprint from every other digest. The rules compute the
// same digest in SQL (fingerprintSQL) to leave out what a person has already decided.
const fingerprintDomain = "ent-harness/policy-advisor/fingerprint/v1"

// Fingerprint identifies what a proposal is about: its rule, agent, capability, shared reason
// and action kind. It is unique per tenant: a run refreshes the open proposal with that
// fingerprint and never raises a dismissed or converted one again. An absent agent or reason
// is the empty string; no field can hold a line break (ids, the capability grammar, the reason
// grammar and fixed vocabularies).
func Fingerprint(rule, agentID, capability, reason, actionKind string) string {
	sum := sha256.Sum256([]byte(fingerprintDomain + "\n" + rule + "\n" + agentID + "\n" + capability + "\n" + reason + "\n" + actionKind + "\n"))
	return hex.EncodeToString(sum[:])
}
