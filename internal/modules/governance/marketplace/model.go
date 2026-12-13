// Package marketplace is the agp.marketplace catalog: tenant-scoped
// listings of approved agent versions, clone of an approved listing into a new agent
// that pins the listed version, and compose of a new listing from approved pins.
//
// A listing is approved only after its SBOM (Syft 1.52.0 SPDX JSON) is present and a
// Cosign-compatible signature over the listing statement verifies against a trusted
// key; every other outcome fails closed with FAILED_PRECONDITION. Listing, approving,
// composing and cloning are catalog writes: they never call the Tool Gateway, start an
// agent run or execute anything. The agent registry (internal/modules/governance/agent)
// is consumed only through its public service surface (Registry). Shadow discovery
// connectors are and are not implemented here.
package marketplace

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every marketplace route; with it off every path is an indistinguishable 404.
const Pack kernel.PackID = "agp.marketplace"

const (
	StatePending  = "pending"
	StateApproved = "approved"

	KindAgent     = "agent"
	KindComposite = "composite"

	CloneStatePending   = "pending"
	CloneStateCompleted = "completed"

	// SyftVersion and CosignVersion are the ci/supply-chain/policy.yaml pins. They are
	// not configurable: an SBOM from any other Syft version is rejected.
	SyftVersion   = "1.52.0"
	CosignVersion = "3.1.3"

	// StatementType names the signed listing statement (see Statement).
	StatementType = "https://ent-harness.example/marketplace/listing/v1"

	MaxComponents = 16
	MaxSBOMBytes  = 512 << 10
)

// Errors reuse the agent registry sentinels so StatusOf maps them identically.
var (
	ErrNotFound        = agent.ErrNotFound
	ErrConflict        = agent.ErrConflict
	ErrPrecondition    = agent.ErrPrecondition
	ErrUnauthenticated = agent.ErrUnauthenticated
	ErrForbidden       = agent.ErrForbidden
	ErrUnavailable     = agent.ErrUnavailable
	ErrInvalid         = agent.ErrInvalid

	ErrInvalidSBOM = fmt.Errorf("invalid sbom: %w", ErrInvalid)

	ErrUnsigned              = fmt.Errorf("listing is not signed: %w", ErrPrecondition)
	ErrSBOMRequired          = fmt.Errorf("sbom required: %w", ErrPrecondition)
	ErrUntrustedKey          = fmt.Errorf("signing key is not trusted: %w", ErrPrecondition)
	ErrBadSignature          = fmt.Errorf("signature verification failed: %w", ErrPrecondition)
	ErrNotPending            = fmt.Errorf("listing is not pending: %w", ErrPrecondition)
	ErrNotApproved           = fmt.Errorf("listing is not approved: %w", ErrPrecondition)
	ErrDiscoveredNotListable = fmt.Errorf("discovered agents cannot be listed: %w", ErrPrecondition)
)

var (
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// Component is one approved listing a composite is built from, pinned by digest.
type Component struct {
	ListingID      string `json:"listing_id"`
	ArtifactDigest string `json:"artifact_digest"`
}

// Listing is a tenant-scoped catalog entry for one immutable AgentVersion. The
// artifact/config digests are the version pin copied from the registry at listing
// time; they are never re-resolved.
type Listing struct {
	ID                string               `json:"id"`
	TenantID          types.TenantID       `json:"tenant_id"`
	Kind              string               `json:"kind"`
	AgentID           types.AgentID        `json:"agent_id"`
	AgentVersionID    types.AgentVersionID `json:"agent_version_id"`
	ArtifactDigest    string               `json:"artifact_digest"`
	ConfigDigest      string               `json:"config_digest"`
	Origin            string               `json:"origin"`
	AttachmentMode    string               `json:"attachment_mode"`
	ControlMode       string               `json:"control_mode"`
	ObservationTraces string               `json:"observation_traces"`
	SBOMDigest        *string              `json:"sbom_digest"`
	Signature         *string              `json:"signature"`
	SigningKeyID      *string              `json:"signing_key_id"`
	Components        []Component          `json:"components"`
	State             string               `json:"state"`
	// SignedStatement is the exact byte string a publisher signs (cosign sign-blob).
	SignedStatement string     `json:"signed_statement"`
	CreatedAt       time.Time  `json:"created_at"`
	ApprovedAt      *time.Time `json:"approved_at"`
}

// Clone records one clone of an approved listing into a new agent whose only version
// carries the listing's pin.
type Clone struct {
	ID                 string                `json:"id"`
	TenantID           types.TenantID        `json:"tenant_id"`
	ListingID          string                `json:"listing_id"`
	AgentID            *types.AgentID        `json:"agent_id"`
	AgentVersionID     *types.AgentVersionID `json:"agent_version_id"`
	ArtifactDigest     string                `json:"artifact_digest"`
	ConfigDigest       string                `json:"config_digest"`
	State              string                `json:"state"`
	CreatedAt          time.Time             `json:"created_at"`
	CompletedAt        *time.Time            `json:"completed_at"`
	Name               string                `json:"-"`
	SponsorPrincipalID types.PrincipalID     `json:"-"`
}

// ListingInput submits an AgentVersion for listing. SBOM is the standard-base64 SPDX
// JSON document; its digest is computed server-side.
type ListingInput struct {
	AgentID        types.AgentID        `json:"agent_id"`
	AgentVersionID types.AgentVersionID `json:"agent_version_id"`
	SBOM           *string              `json:"sbom,omitempty"`
}

// ComposeInput submits a composite AgentVersion built from approved listings.
type ComposeInput struct {
	AgentID             types.AgentID        `json:"agent_id"`
	AgentVersionID      types.AgentVersionID `json:"agent_version_id"`
	SBOM                *string              `json:"sbom,omitempty"`
	ComponentListingIDs []string             `json:"component_listing_ids"`
}

// ApproveInput carries the Cosign signature (standard base64 of the DER signature, as
// written by `cosign sign-blob --output-signature`) and the trusted key id. Both absent
// is an unsigned approval attempt (412); exactly one present is malformed (400).
type ApproveInput struct {
	Signature    *string `json:"signature,omitempty"`
	SigningKeyID *string `json:"signing_key_id,omitempty"`
}

// CloneInput names the new agent and its sponsor. There is deliberately no version,
// alias or "latest" field: the clone always pins the listing.
type CloneInput struct {
	Name               string            `json:"name"`
	SponsorPrincipalID types.PrincipalID `json:"sponsor_principal_id"`
}

// validID reports a canonical lowercase UUIDv7 (listing and clone ids are resource
// ids in the P0 UUIDv7 space, not a new ID type).
func validID(id string) bool {
	return types.Valid(types.AgentID(id))
}

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) { return agent.StatusOf(err) }

// specific carries the fixed public message of each named failure; it never echoes
// request data, tenant identity or storage detail.
var specific = []struct {
	err     error
	message string
}{
	{ErrInvalidSBOM, "invalid sbom"},
	{ErrUnsigned, "listing is not signed"},
	{ErrSBOMRequired, "sbom required"},
	{ErrUntrustedKey, "signing key is not trusted"},
	{ErrBadSignature, "signature verification failed"},
	{ErrNotPending, "listing is not pending"},
	{ErrNotApproved, "listing is not approved"},
	{ErrDiscoveredNotListable, "discovered agents cannot be listed"},
}

func publicMessage(err error) string {
	for _, known := range specific {
		if errors.Is(err, known.err) {
			return known.message
		}
	}
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}
