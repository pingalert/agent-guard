// Package delegation is the shared Delegation contract: the resource
// model persisted by internal/modules/governance/delegation and the pure chain checker
// the Tool Gateway (internal/exec/toolgw) runs on every call when agp.identity is on.
//
// A Delegation lets a grantor principal hand a bounded subset of its authority to a
// grantee: a closed capability list (dotted tool names, e.g. github.pr.merge), a subset
// of the canonical environments, a [not_before, expires_at) window and a sponsor that
// must match the grantee agent's registry sponsor. chain_depth is the hop count from the
// human grantor: Alice→agent is 1; the tool call Alice→agent→tool is depth 2. The hard
// cap is MaxChainDepth (3): depth 4 is FAILED_PRECONDITION.
//
// This package imports only the standard library and other internal/shared packages;
// it never imports internal/exec or internal/modules (tools/importcheck).
package delegation

import (
	"regexp"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates Delegation HTTP and the gateway's P4 checks. Off: routes 404, the gateway
// skips the delegation check, and control migrations still run.
const Pack kernel.PackID = "agp.identity"

// MaxChainDepth is the hard hop cap, counted from the human grantor and including the
// final tool hop at invocation.
const MaxChainDepth = 3

const (
	StateActive  = "active"
	StateRevoked = "revoked"
)

// Principal kinds, mapped from ActionEnvelopeV1 PrincipalTypeV1.
const (
	KindUser    = "user"
	KindAgent   = "agent"
	KindService = "service"
)

// environments is the spec subset a delegation may name (airgap is a later P6 obligation).
var environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"}

// capabilityName is the dotted tool-name grammar of the P3 tool registry.
var capabilityName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}(\.[a-z][a-z0-9_-]{0,62}){1,7}$`)

// Delegation is one tenant-scoped grant. IDs are canonical UUIDv7 strings.
type Delegation struct {
	ID                 string            `json:"id"`
	TenantID           types.TenantID    `json:"tenant_id"`
	GrantorPrincipalID types.PrincipalID `json:"grantor_principal_id"`
	GranteePrincipalID types.PrincipalID `json:"grantee_principal_id"`
	// ParentID is the delegation this one extends (empty at chain_depth 1).
	ParentID           string            `json:"parent_delegation_id,omitempty"`
	Capabilities       []string          `json:"capabilities"`
	Environments       []string          `json:"environments"`
	NotBefore          time.Time         `json:"not_before"`
	ExpiresAt          time.Time         `json:"expires_at"`
	ChainDepth         int               `json:"chain_depth"`
	SponsorPrincipalID types.PrincipalID `json:"sponsor_principal_id"`
	State              string            `json:"state"`
	CreatedAt          time.Time         `json:"created_at"`
}

// Environments returns the closed environment vocabulary.
func Environments() []string { return append([]string(nil), environments...) }

// ValidEnvironment reports a canonical delegation environment (legacy "prod" is rejected).
func ValidEnvironment(env string) bool { return slices.Contains(environments, env) }

// ValidCapability reports a dotted tool name.
func ValidCapability(name string) bool { return capabilityName.MatchString(name) }

// Covers reports whether the grant names both the capability and the environment.
func (d Delegation) Covers(capability, environment string) bool {
	return slices.Contains(d.Capabilities, capability) && slices.Contains(d.Environments, environment)
}

// ActiveAt reports why the grant is not usable at now, or nil. Expired is now >= expires_at.
func (d Delegation) ActiveAt(now time.Time) error {
	switch {
	case d.State != StateActive:
		return ErrRevoked
	case now.Before(d.NotBefore):
		return ErrNotYetValid
	case !now.Before(d.ExpiresAt):
		return ErrExpired
	}
	return nil
}

// Attenuates reports whether child is a valid extension of parent at now: the parent is
// usable, the child's grantor is the parent's grantee, it sits one hop deeper within
// MaxChainDepth, and it never widens capabilities, environments or the validity window.
func Attenuates(parent, child Delegation, now time.Time) error {
	if err := parent.ActiveAt(now); err != nil {
		return err
	}
	if child.ChainDepth > MaxChainDepth {
		return ErrDepthExceeded
	}
	if child.GrantorPrincipalID != parent.GranteePrincipalID || child.ChainDepth != parent.ChainDepth+1 || child.ParentID != parent.ID {
		return ErrChainInvalid
	}
	for _, c := range child.Capabilities {
		if !slices.Contains(parent.Capabilities, c) {
			return ErrCapability
		}
	}
	for _, e := range child.Environments {
		if !slices.Contains(parent.Environments, e) {
			return ErrEnvironment
		}
	}
	if child.NotBefore.Before(parent.NotBefore) || child.ExpiresAt.After(parent.ExpiresAt) {
		return ErrExpired
	}
	return nil
}

// Error is a delegation deny with a fixed, safe reason recorded in audit. Precondition
// marks FAILED_PRECONDITION (412) rather than PERMISSION_DENIED (403).
type Error struct {
	Reason       string
	Precondition bool
}

func (e *Error) Error() string { return "delegation: " + e.Reason }

var (
	ErrMissing       = &Error{Reason: "delegation_missing"}
	ErrRevoked       = &Error{Reason: "delegation_revoked"}
	ErrExpired       = &Error{Reason: "delegation_expired"}
	ErrNotYetValid   = &Error{Reason: "delegation_not_yet_valid"}
	ErrCapability    = &Error{Reason: "delegation_capability"}
	ErrEnvironment   = &Error{Reason: "delegation_environment"}
	ErrChainInvalid  = &Error{Reason: "delegation_chain_invalid"}
	ErrOrphanSponsor = &Error{Reason: "orphan_sponsor"}
	ErrDepthExceeded = &Error{Reason: "delegation_depth_exceeded", Precondition: true}
)
