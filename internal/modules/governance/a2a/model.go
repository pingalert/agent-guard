// Package a2a is the agp.a2a PeerCall resource: a tenant-scoped record
// that authorizes one agent (the caller) to call another agent (the callee) for one tool
// capability in one environment at a trust tier, at a recorded delegation depth.
//
// A peer hop never widens authority. The caller's authority for (capability, environment)
// comes from a P4 Delegation it holds (internal/modules/governance/delegation, read through
// its public service API) or from a PeerCall it is itself the callee of; a PeerCall may hand
// the callee a tier no higher than that (downgrade allowed, upgrade 403), only the human at
// the root of the caller's authority may create it, and its depth is the caller's depth + 1,
// hard-capped at 3 like a Delegation (depth 4 is 412 FAILED_PRECONDITION).
//
// The Tool Gateway (internal/exec/toolgw, PeerCallGuard) reads a2a_peer_calls read-only
// under tenant RLS on every agent-to-agent invoke when agp.a2a is on and denies before any
// side effect when the hop is not covered. Other planes consume this package only through
// its public HTTP API and events.
//
// A kill that stops the caller suspends its active, unexpired PeerCalls in the kill's own
// transaction, and the kill's re-enable restores them (internal/shared/kill); this
// package only reads the state and may revoke a suspended PeerCall.
package a2a

import (
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the A2A HTTP API, the coverage UI and the gateway PeerCallGuard. Off: every
// A2A path is an indistinguishable 404, the gateway skips the guard, and the governance
// control migration still runs with retained rows intact. Optional; not v1 core path.
const Pack kernel.PackID = "agp.a2a"

// Dependencies: agp.a2a consumes the agp.identity Delegation resource and the agp.core
// agent registry.
var Dependencies = []kernel.PackID{"agp.identity", "agp.core"}

const (
	StateActive = "active"
	// StateSuspended: a kill that stops the caller (an agent kill, or a version kill through
	// the version's agent) has suspended the PeerCall. The gateway denies it and every hop resting on it;
	// only the re-enable of the kill restores it (internal/shared/kill), never its expiry. It may be
	// revoked.
	StateSuspended = "suspended"
	StateRevoked   = "revoked"

	// Coverage modes shown by the UI (the callee's registry control_mode).
	ModeEnforce = "enforce"
	ModeObserve = "observe"
	ModeUnknown = "unknown"
)

// PeerCall is the public representation. IDs are canonical UUIDv7 strings; the
// idempotency key is stored with the row but never returned.
type PeerCall struct {
	ID              string            `json:"id"`
	TenantID        types.TenantID    `json:"tenant_id"`
	CallerAgentID   types.AgentID     `json:"caller_agent_id"`
	CalleeAgentID   types.AgentID     `json:"callee_agent_id"`
	RootPrincipalID types.PrincipalID `json:"root_principal_id"`
	Capability      string            `json:"capability"`
	Environment     string            `json:"environment"`
	TrustTier       Tier              `json:"trust_tier"`
	ChainDepth      int               `json:"chain_depth"`
	State           string            `json:"state"`
	CreatedAt       time.Time         `json:"created_at"`
	ExpiresAt       time.Time         `json:"expires_at"`
	RevokedAt       *time.Time        `json:"revoked_at,omitempty"`
	// SuspendedAt is set exactly while State is suspended (governance 0036).
	SuspendedAt *time.Time `json:"suspended_at,omitempty"`
	// SourceKind/SourceID name the grant the caller's authority rests on (a P4 Delegation
	// or an upstream PeerCall). ExpiresAt never exceeds that grant's expiry, and the Tool
	// Gateway re-verifies the source chain on every call, so revoking the source denies
	// every PeerCall derived from it.
	SourceKind string `json:"source_kind"`
	SourceID   string `json:"source_id"`
}

// CoverageItem is one live PeerCall with the callee's registry coverage. CoveragePercent is
// nil when the callee's registry fields are outside the P3 table (fail closed, never inflated).
type CoverageItem struct {
	PeerCallID      string        `json:"peer_call_id"`
	CallerAgentID   types.AgentID `json:"caller_agent_id"`
	CalleeAgentID   types.AgentID `json:"callee_agent_id"`
	Capability      string        `json:"capability"`
	Environment     string        `json:"environment"`
	TrustTier       Tier          `json:"trust_tier"`
	ChainDepth      int           `json:"chain_depth"`
	Mode            string        `json:"mode"`
	CoveragePercent *int          `json:"coverage_percent"`
}

// Coverage is the observe/enforce coverage of the tenant's live peer calls. EnforcePercent
// is nil when there are no live peer calls.
type Coverage struct {
	Total          int            `json:"total"`
	Enforce        int            `json:"enforce"`
	Observe        int            `json:"observe"`
	Unknown        int            `json:"unknown"`
	EnforcePercent *int           `json:"enforce_percent"`
	Items          []CoverageItem `json:"items"`
}

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrDepthExceeded is FAILED_PRECONDITION: the peer hop would sit deeper than the cap.
	ErrDepthExceeded = fmt.Errorf("a2a depth exceeded: %w", ErrPrecondition)
	// ErrTrustWidening is PERMISSION_DENIED: the requested tier exceeds the caller's own.
	ErrTrustWidening = fmt.Errorf("a2a trust tier widening: %w", ErrForbidden)
	// ErrNoAuthority is PERMISSION_DENIED: the caller holds no usable authority for the
	// capability and environment (or the actor is not the root of that authority).
	ErrNoAuthority = fmt.Errorf("a2a caller holds no authority: %w", ErrForbidden)
	// ErrCalleeNotAdmitted is FAILED_PRECONDITION: the callee's registry mode cannot take
	// the requested tier (discovered, or observe-only at prod-write).
	ErrCalleeNotAdmitted = fmt.Errorf("a2a callee not admitted: %w", ErrPrecondition)
)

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

// CoveragePercent restates the coverage table
// (internal/exec/toolgw/observe.CoveragePercent; a module may not import exec, so the
// values are copied verbatim and trust_test.go pins them) for the callee's registry fields:
// hosted+enforce=100, attached with required traces=80, attached otherwise ("missing SDK")
// =40, protocol=40, external=20, discovered=0. Anything else — hosted+observe, an unknown
// attachment, control mode or traces value — is not in the table: ok is false.
func CoveragePercent(attachment, control, traces string) (int, bool) {
	if control != ModeEnforce && control != ModeObserve {
		return 0, false
	}
	switch attachment {
	case "hosted":
		if control == ModeEnforce {
			return 100, true
		}
	case "attached":
		switch traces {
		case "required":
			return 80, true
		case "off", "optional":
			return 40, true
		}
	case "protocol":
		return 40, true
	case "external":
		return 20, true
	case "discovered":
		return 0, true
	}
	return 0, false
}
