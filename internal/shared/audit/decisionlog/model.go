// Package decisionlog is the policy decision log: one row per Tool Gateway decision
// in policy_decisions (shared migration 0018), written by the gateway in the transaction of
// the decision's agp.tool.invoke audit row (InsertTx), and the two read routes over it
// (NewHandler): GET /v1/policy-decisions and GET /v1/policy-decisions/summary.
//
// The audit row is the evidence and is unchanged; the decision row is what a query needs and
// an audit payload cannot hold (ids, the risk score, every reason). The JSON of the read
// routes is a contract with the decisions page of the UI: fields are added, never renamed or
// removed; an absent value is null, an array is never null, times are RFC 3339 UTC.
//
// The package lives in internal/shared because internal/exec (the gateway) writes the row and
// may not import internal/modules, and under internal/shared/audit, next to the agent trail
// link (archive), because every image that builds the gateway already copies that tree (the
// local Dockerfiles copy an enumerated list of directories). Its reads resolve an agent's
// name from the governance agents table by SQL, under the same tenant RLS, as the gateway's
// own registry reads do.
package decisionlog

import (
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

// Pack gates the read routes. The gateway's write is not gated on it: every decision is
// recorded, entitled or not.
const Pack kernel.PackID = "agp.policy"

// Routes served by NewHandler.
const (
	ListRoute    = "GET /v1/policy-decisions"
	SummaryRoute = "GET /v1/policy-decisions/summary"
	// DetailRoute (detail.go) is one decision with its stored history window and injection evidence.
)

// Outcomes of a decision row (the outcome of its agp.tool.invoke audit row).
const (
	OutcomeAllowed = "allowed"
	OutcomeDenied  = "denied"
	OutcomeFailed  = "failed"
	OutcomeFlagged = "flagged"
	// OutcomeSteered: the policy steered the call to an approved alternative tool; the
	// original tool was not invoked. Only this outcome has an alternative tool.
	OutcomeSteered = "steered"
)

// Principal types of a decision row.
const (
	PrincipalAgent   = "agent"
	PrincipalUser    = "user"
	PrincipalService = "service"
)

// Bounds of the read routes.
const (
	DefaultPage = 50
	MaxPage     = 200
	// DefaultRange is the window when neither from nor to is given; MaxRange is the widest
	// window a read accepts.
	DefaultRange = 24 * time.Hour
	MaxRange     = 31 * 24 * time.Hour
	// MaxGroups caps a summary; a summary with more groups is truncated and flagged.
	MaxGroups = 200

	// Column bounds (shared migration 0018). A longer capability or environment is cut to
	// the bound in the decision row; the audit row keeps the full value.
	maxCapability   = 256
	maxEnvironment  = 64
	maxPolicyBundle = 256
	maxReasons      = 32
)

// MaxTaintLabels bounds the taint labels of a decision row (shared migration 0019; the
// envelope's own bound on its labels).
const MaxTaintLabels = 32

// taintLabel is the grammar of a taint label (internal/shared/taint ParseLabel; shared 0019).
var taintLabel = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Errors map onto ErrorV1 in the handler.
var (
	ErrUnauthenticated = errors.New("decisionlog: authentication required")
	ErrForbidden       = errors.New("decisionlog: permission denied")
	ErrNotFound        = errors.New("decisionlog: not found")
	ErrInvalid         = errors.New("decisionlog: invalid request")
	// ErrRangeTooLarge is an ErrInvalid: the window is wider than MaxRange.
	ErrRangeTooLarge = errors.New("decisionlog: time range exceeds 31 days")
	ErrUnavailable   = errors.New("decisionlog: unavailable")
)

var (
	// stageName and reasonName are the grammar of a stage and of a reason (the gateway's fixed
	// vocabulary, lower snake case); uuidText is any UUID as Postgres prints it.
	stageName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	reasonName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	uuidText   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

var outcomes = map[string]bool{OutcomeAllowed: true, OutcomeDenied: true, OutcomeFailed: true, OutcomeFlagged: true, OutcomeSteered: true}

// toolName is the tool registry's capability name grammar (governance 0002), the grammar of an
// alternative tool (governance 0021).
var toolName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// maxAlternativeTool bounds an alternative tool (the registry's bound on a capability name).
const maxAlternativeTool = 128

var principalTypes = map[string]bool{PrincipalAgent: true, PrincipalUser: true, PrincipalService: true}

var riskDecisions = map[string]bool{"allow": true, "step_up": true, "approve": true, "deny": true}

// Entry is one decision to record. AuditEventID and OccurredAt are those of the audit row the
// same transaction just appended. Optional ids are empty when absent; RiskScore is nil when
// the risk gate did not produce a score.
type Entry struct {
	AuditEventID string
	OccurredAt   time.Time

	Outcome string
	Stage   string
	Reason  string
	// Reasons is every reason the deciding gate returned; empty means [Reason].
	Reasons []string

	Capability    string
	ToolVersion   int
	Environment   string
	DryRun        bool
	PrincipalType string

	AgentID        string
	AgentVersionID string
	AgentRunID     string
	ActionID       string

	RiskScore    *int
	RiskDecision string

	PolicyBundle string
	DelegationID string
	ApprovalID   string
	KillID       string

	RequestID string
	TraceID   string

	// Input is the policy input the first gate evaluated (JSON of internal/shared/policy Input),
	// and PolicyOutcome what the policy answered (allow, deny, require_approval, steer). Both are
	// empty when the call was decided before the policy ran, or its input was not kept (:
	// replay). The row stores the input in canonical form.
	Input         []byte
	PolicyOutcome string
	// AlternativeTool is the tool a steer named; set exactly when Outcome is OutcomeSteered.
	AlternativeTool string
	// AlternativeArgs is the steer's replacement arguments (a JSON object; stored in canonical
	// form) and AlternativeReason the policy's reason text, each empty when the policy named
	// none; only a steered row has them (governance 0027). The verdict signs both.
	AlternativeArgs   []byte
	AlternativeReason string

	// TaintLabels is the call's taint set as the gateway read it from the envelope: taint
	// labels, at most MaxTaintLabels; nil or empty when the call carried none. It is recorded
	// sorted and deduplicated.
	TaintLabels []string

	// ChainDiagnostics is what the PeerCall guard examined on a peer-call deny: one entry per
	// link it checked, the failing one last. Only a peer_call row with outcome denied has one, and only
	// in the shape ValidChainDiagnostics accepts; nil or empty is none (the column stays NULL). It is not
	// covered by the row's verdict signature.
	ChainDiagnostics []ChainLink

	// Classifier is the guardrail that scored the call's untrusted text, "<id>@<version>" in
	// guardrail.ParseIdentity's grammar (shared 0027), and ClassifierScore its highest injection
	// or jailbreak score over the call's untrusted segments, 0..100, only with a Classifier. Empty and nil
	// when none (the columns stay NULL). Written by the gateway; neither is covered by the row's verdict
	// signature.
	Classifier      string
	ClassifierScore *int

	// SegmentsSource is how the call's instruction text reached the gateway (shared 0028): one of
	// SegmentsSourceSegments, SegmentsSourceInstruction and SegmentsSourceNone (ValidSegmentsSource). Empty when
	// the row was decided before the gateway assembled the call's instruction source (the column stays NULL).
	// Written by the gateway; not covered by the row's verdict signature.
	SegmentsSource string

	// CredentialMode is the credential the executor of a live call uses downstream (shared 0029): one
	// of CredentialModeTokenExchange, CredentialModeDynamicSecret and CredentialModeStatic
	// (ValidCredentialMode). Empty on every row written before the call's allowed row, on a dry run's rows and
	// when the executor brokers nothing (the column stays NULL). The standing column is written from it:
	// true for CredentialModeStatic alone. Written by the gateway; not covered by the row's verdict signature.
	CredentialMode string
}

// The credential a live call's executor uses downstream (shared 0029). The gateway's executor
// names it before the call's allowed row is written; the caller declares nothing.
const (
	// CredentialModeTokenExchange: a token the gateway obtained for this call alone by an OAuth 2.0 token
	// exchange (RFC 8693), lived at most five minutes. Not standing.
	CredentialModeTokenExchange = "token_exchange"
	// CredentialModeDynamicSecret: a secret leased for this call and revoked after it. Not standing.
	CredentialModeDynamicSecret = "dynamic_secret"
	// CredentialModeStatic: a credential the executor holds itself (the legacy case). Standing.
	CredentialModeStatic = "static"
)

// ValidCredentialMode reports whether s is one of the three modes (the column's CHECK).
func ValidCredentialMode(s string) bool {
	switch s {
	case CredentialModeTokenExchange, CredentialModeDynamicSecret, CredentialModeStatic:
		return true
	}
	return false
}

// StandingCredential reports whether a valid mode is a standing credential: the static mode alone.
func StandingCredential(mode string) bool {
	return mode == CredentialModeStatic
}

// How the instruction text of a call reached the gateway (shared 0028), read from the invoke body
// by the gateway, never declared by the caller.
const (
	// SegmentsSourceSegments: the body declared segments with text (the form every shipped integration sends).
	SegmentsSourceSegments = "segments"
	// SegmentsSourceInstruction: the body carried one instruction blob with text (the legacy S3 form).
	SegmentsSourceInstruction = "instruction"
	// SegmentsSourceNone: the body carried no instruction text (neither field, an empty list, or blank text
	// only): the policy input has no segment, the case the tool-injection template's require_segments denies.
	SegmentsSourceNone = "none"
)

// ValidSegmentsSource reports whether s is one of the three values (the column's CHECK).
func ValidSegmentsSource(s string) bool {
	switch s {
	case SegmentsSourceSegments, SegmentsSourceInstruction, SegmentsSourceNone:
		return true
	}
	return false
}

// ChainLink is one link of a peer-call deny's chain_diagnostics (shared 0025): its position in
// the list, its kind, its id when that is a UUID, and how the guard found it. Field names the first
// differing field of a mismatched PeerCall; HaveTier and NeedTier the stored and the required trust tier
// of a PeerCall below its tier.
type ChainLink struct {
	Position int    `json:"position"`
	Kind     string `json:"kind"`
	ID       string `json:"id,omitempty"`
	Result   string `json:"result"`
	Field    string `json:"field,omitempty"`
	HaveTier string `json:"have_tier,omitempty"`
	NeedTier string `json:"need_tier,omitempty"`
}

// MaxChainDiagnostics bounds a list (the column's CHECK has the same bound). The guard's longest list is
// 12 entries: the root, two agents, the PeerCall, seven sources and the walk-past-bound entry.
const MaxChainDiagnostics = 16

// Kinds of a link: the root principal, an agent of the chain, a PeerCall (the named one, or an upstream
// source), a Delegation source, and a source reference of a kind the guard does not know.
const (
	LinkRoot       = "root"
	LinkAgent      = "agent"
	LinkPeerCall   = "peer_call"
	LinkDelegation = "delegation"
	LinkSource     = "source"
)

// Results of a link.
const (
	ResultOK          = "ok"
	ResultIsAgent     = "is_agent" // the root is a registered agent
	ResultNotLive     = "not_live"
	ResultMissing     = "missing"
	ResultUnknown     = "unknown"
	ResultMismatch    = "mismatch"
	ResultSuspended   = "suspended"
	ResultRevoked     = "revoked"
	ResultExpired     = "expired"
	ResultNotYetValid = "not_yet_valid"
	ResultTier        = "tier"
	ResultInvalid     = "invalid"
)

// Fields of a mismatched PeerCall, in the order the guard compares them.
const (
	FieldCallerAgentID   = "caller_agent_id"
	FieldCalleeAgentID   = "callee_agent_id"
	FieldRootPrincipalID = "root_principal_id"
	FieldCapability      = "capability"
	FieldEnvironment     = "environment"
	FieldChainDepth      = "chain_depth"
)

var (
	chainKinds   = map[string]bool{LinkRoot: true, LinkAgent: true, LinkPeerCall: true, LinkDelegation: true, LinkSource: true}
	chainResults = map[string]bool{ResultOK: true, ResultIsAgent: true, ResultNotLive: true, ResultMissing: true, ResultUnknown: true,
		ResultMismatch: true, ResultSuspended: true, ResultRevoked: true, ResultExpired: true, ResultNotYetValid: true, ResultTier: true,
		ResultInvalid: true}
	chainFields = map[string]bool{FieldCallerAgentID: true, FieldCalleeAgentID: true, FieldRootPrincipalID: true, FieldCapability: true,
		FieldEnvironment: true, FieldChainDepth: true}
	chainTiers = map[string]bool{"untrusted": true, "internal": true, "prod-write": true}
)

// The entries of a list, by position: the root, an agent, the named PeerCall (the first peer_call), and,
// after it, a source of each kind.
const (
	entryRoot       = "root"
	entryAgent      = "agent"
	entryNamed      = "named_peer_call"
	entrySourcePeer = "source_peer_call"
	entryDelegation = "source_delegation"
	entrySource     = "source"
)

// resultEntries is the results-per-kind table (spec D.14): the entries that may report each result. A
// result the closed set does not know has no row here; chainResults refuses it.
var resultEntries = map[string][]string{
	ResultOK:          {entryRoot, entryAgent, entryNamed, entrySourcePeer, entryDelegation},
	ResultIsAgent:     {entryRoot},
	ResultNotLive:     {entryAgent},
	ResultMissing:     {entryNamed},
	ResultUnknown:     {entryNamed, entrySourcePeer, entryDelegation},
	ResultMismatch:    {entryNamed},
	ResultSuspended:   {entryNamed, entrySourcePeer},
	ResultRevoked:     {entryNamed, entrySourcePeer, entryDelegation},
	ResultExpired:     {entryNamed, entrySourcePeer, entryDelegation},
	ResultNotYetValid: {entryDelegation},
	ResultTier:        {entryNamed},
	ResultInvalid:     {entrySourcePeer, entryDelegation, entrySource},
}

// ValidChainDiagnostics reports whether links is a list the decision log stores and shows: 1 to
// MaxChainDiagnostics entries at positions 0, 1, 2, ...; one root, then zero or more agents, then, for an
// agent-to-agent hop, the named PeerCall followed by zero or more sources (peer_call, delegation or
// source); every entry ok but the last, the last not ok; each value in its closed set and each result
// one its entry allows; a field only on a mismatch (which has one), tiers only on a tier result (which
// has need_tier); an id empty or a UUID. It does not check the row's stage and outcome (normalize does).
func ValidChainDiagnostics(links []ChainLink) bool {
	if len(links) == 0 || len(links) > MaxChainDiagnostics {
		return false
	}
	sources := false
	for i, link := range links {
		if link.Position != i || !chainKinds[link.Kind] || !chainResults[link.Result] || (link.ID != "" && !uuidText.MatchString(link.ID)) {
			return false
		}
		if (link.Result == ResultOK) == (i == len(links)-1) {
			return false
		}
		entry := ""
		switch {
		case i == 0:
			if link.Kind == LinkRoot {
				entry = entryRoot
			}
		case sources:
			entry = map[string]string{LinkPeerCall: entrySourcePeer, LinkDelegation: entryDelegation, LinkSource: entrySource}[link.Kind]
		case link.Kind == LinkAgent:
			entry = entryAgent
		case link.Kind == LinkPeerCall:
			entry, sources = entryNamed, true
		}
		if entry == "" {
			return false
		}
		if allowed, listed := resultEntries[link.Result]; listed && !slices.Contains(allowed, entry) {
			return false
		}
		if (link.Field != "") != (link.Result == ResultMismatch) || (link.Field != "" && !chainFields[link.Field]) {
			return false
		}
		if link.Result == ResultTier {
			if !chainTiers[link.NeedTier] || (link.HaveTier != "" && !chainTiers[link.HaveTier]) {
				return false
			}
		} else if link.HaveTier != "" || link.NeedTier != "" {
			return false
		}
	}
	return true
}

// Decision is one row of the log as the read routes return it.
type Decision struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	// Stage is the gate that decided: identity, capability, arguments, policy, delegation,
	// risk, approval, autonomy, peer_call, bundle, kill, observe, executor or sanitize.
	Stage string `json:"stage"`
	// Reason is the recorded reason, the one in the audit row.
	Reason string `json:"reason"`
	// Reasons is every reason the deciding gate returned. For the policy gate these are the
	// policy's own reason codes (reason is the first of them with a policy_ prefix); for an
	// allowed call they are the reasons the policy allowed it for.
	Reasons        []string `json:"reasons"`
	Capability     string   `json:"capability"`
	ToolVersion    *int     `json:"tool_version"`
	Environment    string   `json:"environment"`
	DryRun         bool     `json:"dry_run"`
	PrincipalType  string   `json:"principal_type"`
	AgentID        *string  `json:"agent_id"`
	AgentName      *string  `json:"agent_name"`
	AgentVersionID *string  `json:"agent_version_id"`
	AgentRunID     *string  `json:"agent_run_id"`
	ActionID       *string  `json:"action_id"`
	RiskScore      *int     `json:"risk_score"`
	RiskDecision   *string  `json:"risk_decision"`
	PolicyBundle   string   `json:"policy_bundle"`
	DelegationID   *string  `json:"delegation_id"`
	ApprovalID     *string  `json:"approval_id"`
	KillID         *string  `json:"kill_id"`
	RequestID      string   `json:"request_id"`
	TraceID        *string  `json:"trace_id"`
	AuditEventID   string   `json:"audit_event_id"`
	// AlternativeTool is the tool the policy steered the call to (outcome steered only).
	AlternativeTool *string `json:"alternative_tool"`
	// Injection is the untrusted message segment of the stored policy input with the highest
	// injection score, when that score reaches the row's threshold (S3): any score on a row its
	// policy decided prompt_injection (the tenant's own threshold was met), InjectionThreshold
	// on any other row; null otherwise, and for a row without a stored input.
	Injection *Injection `json:"injection"`
}

// InjectionThreshold is the score, in hundredths, from which the list names the injection of a
// decision its policy did not decide on prompt_injection: the platform's default threshold
// (internal/shared/policy DefaultInjectionThreshold). A row decided prompt_injection is named
// whatever its score, since its policy's own threshold was met.
const InjectionThreshold = 70

// Injection is the strongest untrusted segment of a decision's policy input (S3).
type Injection struct {
	// Score is in hundredths (0..100).
	Score int `json:"score"`
	// Origin is tool_output, web or file.
	Origin string `json:"origin"`
	// Signal is the segment's top signal; null when it had none (a model score alone).
	Signal *string `json:"signal"`
}

// Page is one page of the log, newest first. NextCursor is null on the last page.
type Page struct {
	Items      []Decision `json:"items"`
	NextCursor *string    `json:"next_cursor"`
}

// Filter narrows a read. Zero values mean no filter. A zero From or To takes the default
// window (the last DefaultRange up to now, or DefaultRange before To). Limit 0 means
// DefaultPage. Limit and Cursor apply to the list only.
type Filter struct {
	From         time.Time
	To           time.Time
	Outcome      string
	Reason       string
	Capability   string
	AgentID      string
	RunID        string
	Stage        string
	PolicyBundle string
	Limit        int
	Cursor       string
}

// Group keys of a summary, in the order the contract lists them.
const (
	GroupCapability   = "capability"
	GroupReason       = "reason"
	GroupOutcome      = "outcome"
	GroupAgentID      = "agent_id"
	GroupStage        = "stage"
	GroupPolicyBundle = "policy_bundle"
)

// groupColumns maps a group key to its column. The keys are the only values that reach SQL
// text; everything else is a bound parameter.
var groupColumns = map[string]string{
	GroupCapability: "d.capability", GroupReason: "d.reason", GroupOutcome: "d.outcome", GroupAgentID: "d.agent_id::text",
	GroupStage: "d.stage", GroupPolicyBundle: "d.policy_bundle",
}

// Group is one group of a summary. Count is the number of decision rows; Allowed and Denied
// are the rows with those outcomes (failed and flagged rows count in Count only). AgentName is
// set when agent_id is a group key and the agent is known.
type Group struct {
	Keys      map[string]*string `json:"keys"`
	Count     int64              `json:"count"`
	Allowed   int64              `json:"allowed"`
	Denied    int64              `json:"denied"`
	FirstAt   time.Time          `json:"first_at"`
	LastAt    time.Time          `json:"last_at"`
	AgentName *string            `json:"agent_name"`
}

// Summary is the counts of a window, grouped. Groups are ordered by count, largest first, and
// capped at MaxGroups; Total counts every matching row, also those of groups beyond the cap.
type Summary struct {
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	GroupBy   []string  `json:"group_by"`
	Groups    []Group   `json:"groups"`
	Total     int64     `json:"total"`
	Truncated bool      `json:"truncated"`
}
