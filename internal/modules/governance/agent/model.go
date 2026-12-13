// Package agent is the AGP agent registry: Agent, immutable
// AgentVersion and AgentRun records with honest origin, attachment mode,
// control.mode, observation.traces and sponsor.
//
// Other planes (DEP, UI, SDKs) consume the public ID types in
// internal/shared/types and this module's public HTTP/events; they never import
// this package (enforced by tools/importcheck).
package agent

import (
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every agent route; with it off every path is an indistinguishable 404.
const Pack kernel.PackID = "agp.core"

// Attachment modes and origins share one vocabulary.
const (
	AttachmentHosted     = "hosted"
	AttachmentAttached   = "attached"
	AttachmentProtocol   = "protocol"
	AttachmentExternal   = "external"
	AttachmentDiscovered = "discovered"
)

const (
	ControlObserve = "observe"
	ControlEnforce = "enforce"

	TracesOff      = "off"
	TracesOptional = "optional"
	TracesRequired = "required"

	RunRunning   = "running"
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
	RunCancelled = "cancelled"
	// RunTaintLost is not terminal: the run's taint was lost; a person resumes or ends it.
	RunTaintLost = "taint_lost"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")

	// ErrDiscoveredCannotQualify is FAILED_PRECONDITION: a discovered agent is not
	// mediated, so it can never be marked QUALIFY-eligible or QUALIFIED.
	ErrDiscoveredCannotQualify = fmt.Errorf("discovered agents cannot qualify: %w", ErrPrecondition)
	// ErrNotQualifyEligible is FAILED_PRECONDITION for an agent whose owner opted out.
	ErrNotQualifyEligible = fmt.Errorf("agent is not qualify-eligible: %w", ErrPrecondition)
)

var (
	attachmentModes   = []string{AttachmentHosted, AttachmentAttached, AttachmentProtocol, AttachmentExternal, AttachmentDiscovered}
	controlModes      = []string{ControlObserve, ControlEnforce}
	observationTraces = []string{TracesOff, TracesOptional, TracesRequired}
	// environments are the canonical topology names; legacy "prod" is not accepted.
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// AttachmentModes returns the closed attachment-mode (and origin) vocabulary.
func AttachmentModes() []string { return append([]string(nil), attachmentModes...) }

type Agent struct {
	ID                 types.AgentID     `json:"id"`
	TenantID           types.TenantID    `json:"tenant_id"`
	Name               string            `json:"name"`
	Origin             string            `json:"origin"`
	AttachmentMode     string            `json:"attachment_mode"`
	ControlMode        string            `json:"control_mode"`
	ObservationTraces  string            `json:"observation_traces"`
	SponsorPrincipalID types.PrincipalID `json:"sponsor_principal_id"`
	QualifyEligible    bool              `json:"qualify_eligible"`
	// State is active or suspended_pending_sponsor (governance 0035).
	State string `json:"state"`
	// SponsorGraceUntil is when a suspended agent is killed unless an admin re-sponsors it; omitted while active.
	SponsorGraceUntil *time.Time `json:"sponsor_grace_until,omitempty"`
	// suspensionCascadeID is the deprovision cascade of the latest suspension (never serialised).
	suspensionCascadeID string
	// ConnectorKind, Region and Account describe a discovered agent that a shadow item backs: the
	// item's connector kind and, for a vendor registry, the region and account of its sighting. Set by List only,
	// read-only, and omitted when absent, so every other agent serialises as before.
	ConnectorKind string `json:"connector_kind,omitempty"`
	Region        string `json:"region,omitempty"`
	Account       string `json:"account,omitempty"`
	// Version is the optimistic-concurrency token sent back as If-Match.
	Version   int        `json:"version"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"-"`
}

// AgentVersion is immutable once created.
type AgentVersion struct {
	ID             types.AgentVersionID `json:"id"`
	AgentID        types.AgentID        `json:"agent_id"`
	Ordinal        int                  `json:"ordinal"`
	ArtifactDigest string               `json:"artifact_digest"`
	ConfigDigest   string               `json:"config_digest"`
	// The runtime digests the version is registered to run with (governance 0017,
	//). Nil means not registered; the key is then omitted.
	ModelDigest  *string   `json:"model_digest,omitempty"`
	PromptDigest *string   `json:"prompt_digest,omitempty"`
	ToolDigest   *string   `json:"tool_digest,omitempty"`
	PolicyDigest *string   `json:"policy_digest,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// AgentRun is persisted when a run starts.
type AgentRun struct {
	ID             types.AgentRunID     `json:"id"`
	TenantID       types.TenantID       `json:"tenant_id"`
	AgentVersionID types.AgentVersionID `json:"agent_version_id"`
	Purpose        string               `json:"purpose"`
	Environment    string               `json:"environment"`
	State          string               `json:"state"`
	StartedAt      time.Time            `json:"started_at"`
	EndedAt        *time.Time           `json:"ended_at"`
	// Attached marks a run the caller's own process executes (governance 0018): no runtime
	// adapter drives it and it stays running until POST /v1/agents/{id}/runs/{run}/end. The
	// key is omitted for every other run, so their wire shape is unchanged.
	Attached bool `json:"attached,omitempty"`
	// LeaseUntil is an attached run's run-taint lease end, reported only by the start answer when
	// control-api runs with run taint (WithAttachedRunLease); omitted everywhere else.
	LeaseUntil *time.Time `json:"lease_until,omitempty"`
	// Lineage (governance 0040), set once when the run starts as a child and omitted for a
	// root run, so the shape of a run started without a parent is unchanged. RootRunID names the tree
	// (GET /v1/agent-runs/{root}/tree); PeerCallID is the PeerCall that proved a hop from another agent.
	ParentRunID *types.AgentRunID `json:"parent_run_id,omitempty"`
	RootRunID   *types.AgentRunID `json:"root_run_id,omitempty"`
	PeerCallID  *string           `json:"peer_call_id,omitempty"`
	// RunToken and RunTokenExpiresAt (runtoken.go): only in StartRun's answer, when control-api
	// issues run tokens and the run is running; never stored, and omitted everywhere else.
	RunToken          string     `json:"run_token,omitempty"`
	RunTokenExpiresAt *time.Time `json:"run_token_expires_at,omitempty"`
}

func oneOf(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// ResolveQualifyEligible derives qualify_eligible from the attachment mode and an
// optional request. Unknown modes are ErrInvalid (400); discovered+QUALIFY is
// ErrDiscoveredCannotQualify (412). Omitted means eligible unless discovered.
func ResolveQualifyEligible(attachmentMode string, requested *bool) (bool, error) {
	if !oneOf(attachmentMode, attachmentModes) {
		return false, ErrInvalid
	}
	discovered := attachmentMode == AttachmentDiscovered
	if requested == nil {
		return !discovered, nil
	}
	if *requested && discovered {
		return false, ErrDiscoveredCannotQualify
	}
	return *requested, nil
}

// RequireQualifyEligible is the guard a qualification writer must call before any
// qualification write. The attachment mode wins over a stored flag.
func RequireQualifyEligible(agent Agent) error {
	if agent.AttachmentMode == AttachmentDiscovered {
		return ErrDiscoveredCannotQualify
	}
	if !agent.QualifyEligible {
		return ErrNotQualifyEligible
	}
	return nil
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
