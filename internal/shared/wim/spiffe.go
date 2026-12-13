// Package wim is the workload identity contract: SPIFFE IDs for hosted
// agent workloads, verification of the SPIRE-issued X.509-SVIDs and JWT-SVIDs that carry
// them, the short-lived token policy (no long-lived or static agent keys) and FakeIssuer,
// a local-only JWT-SVID minter for attached-agent token tests.
//
// Hosted staging, prod-saas, dedicated, hybrid-control and hybrid-dp run SPIRE 1.15.3
// (deploy/helm/platform/templates/spire-server.yaml, spire-agent.yaml); the Tool Gateway
// verifies SVIDs through this package (internal/exec/toolgw/identity_register.go) and
// rejects an expired, not-yet-valid, foreign, long-lived or unverifiable credential before
// any side effect.
//
// This package imports only the standard library, internal/shared/types, go-spiffe and the
// OIDC adapter's stdlib JWKS verifier (internal/adapters/idp/oidc/jwks, for the per-tenant
// trusted issuers of federation.go); it never imports internal/exec or
// internal/modules.
package wim

import (
	"errors"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// TrustDomainName is the platform SPIFFE trust domain.
const TrustDomainName = "platform.local"

// Environment names (canonical topology values; "prod" is the legacy alias of prod-saas).
const (
	EnvLocal         = "local"
	EnvCI            = "ci"
	EnvStaging       = "staging"
	EnvProdSaaS      = "prod-saas"
	EnvDedicated     = "dedicated"
	EnvHybridControl = "hybrid-control"
	EnvHybridDP      = "hybrid-dp"
	EnvAirgap        = "airgap"
)

// canonicalEnvironment maps the legacy value prod to prod-saas and rejects anything that
// is not a canonical topology (returned ok=false).
func canonicalEnvironment(environment string) (string, bool) {
	if environment == "prod" {
		environment = EnvProdSaaS
	}
	switch environment {
	case EnvLocal, EnvCI, EnvStaging, EnvProdSaaS, EnvDedicated, EnvHybridControl, EnvHybridDP, EnvAirgap:
		return environment, true
	}
	return "", false
}

// SPIRERequired reports whether hosted workloads in environment must present SPIRE SVIDs:
// staging and the production paths prod-saas, dedicated, hybrid-control and hybrid-dp.
func SPIRERequired(environment string) bool {
	switch env, _ := canonicalEnvironment(environment); env {
	case EnvStaging, EnvProdSaaS, EnvDedicated, EnvHybridControl, EnvHybridDP:
		return true
	}
	return false
}

// FakeIssuerAllowed reports whether FakeIssuer may exist in environment: exactly "local"
// (no case folding, trimming or aliasing). CI uses recorded fixtures instead.
func FakeIssuerAllowed(environment string) bool { return environment == EnvLocal }

// WorkloadID is the tenant-scoped agent identity carried by a SPIFFE ID of the form
// spiffe://platform.local/tenant/{tenant_id}/agent/{agent_id}, or of one version of
// the agent, spiffe://platform.local/tenant/{tenant_id}/agent/{agent_id}/version/{agent_version_id}.
// Every ID is a lowercase canonical UUIDv7 string (P0 ID contract).
type WorkloadID struct {
	TenantID string
	AgentID  string
	// AgentVersionID is the agent version the SVID proves: set only from the
	// /version/{agent_version_id} segment, which only an issuer that vouches for the version mints
	// (the local issuer when it is given one). Empty: the SVID proves no version, and the
	// gateway treats the agent_version_id label as the caller's word.
	AgentVersionID string
}

// SPIFFEID returns the agent SPIFFE ID in trust domain td, with the version segment when
// AgentVersionID is set.
func (w WorkloadID) SPIFFEID(td spiffeid.TrustDomain) (spiffeid.ID, error) {
	if w.AgentVersionID != "" {
		return AgentVersionSPIFFEID(td, w.TenantID, w.AgentID, w.AgentVersionID)
	}
	return AgentSPIFFEID(td, w.TenantID, w.AgentID)
}

// AgentSPIFFEID builds spiffe://{td}/tenant/{tenant_id}/agent/{agent_id}.
func AgentSPIFFEID(td spiffeid.TrustDomain, tenantID, agentID string) (spiffeid.ID, error) {
	if td.IsZero() {
		return spiffeid.ID{}, ErrWrongTrustDomain
	}
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentID(agentID)) {
		return spiffeid.ID{}, ErrWrongPath
	}
	id, err := spiffeid.FromSegments(td, "tenant", tenantID, "agent", agentID)
	if err != nil {
		return spiffeid.ID{}, ErrWrongPath
	}
	return id, nil
}

// AgentVersionSPIFFEID builds
// spiffe://{td}/tenant/{tenant_id}/agent/{agent_id}/version/{agent_version_id}.
func AgentVersionSPIFFEID(td spiffeid.TrustDomain, tenantID, agentID, versionID string) (spiffeid.ID, error) {
	if _, err := AgentSPIFFEID(td, tenantID, agentID); err != nil {
		return spiffeid.ID{}, err
	}
	if !types.Valid(types.AgentVersionID(versionID)) {
		return spiffeid.ID{}, ErrWrongPath
	}
	id, err := spiffeid.FromSegments(td, "tenant", tenantID, "agent", agentID, "version", versionID)
	if err != nil {
		return spiffeid.ID{}, ErrWrongPath
	}
	return id, nil
}

// ParseWorkloadID accepts only an agent SPIFFE ID in exactly trust domain td whose path is
// /tenant/{uuidv7}/agent/{uuidv7} or, for one version of the agent,
// /tenant/{uuidv7}/agent/{uuidv7}/version/{uuidv7}; anything else is ErrWrongTrustDomain or
// ErrWrongPath.
func ParseWorkloadID(id spiffeid.ID, td spiffeid.TrustDomain) (WorkloadID, error) {
	if td.IsZero() || id.IsZero() || id.TrustDomain() != td {
		return WorkloadID{}, ErrWrongTrustDomain
	}
	segments := strings.Split(id.Path(), "/")
	if len(segments) != 5 && len(segments) != 7 || segments[0] != "" || segments[1] != "tenant" || segments[3] != "agent" {
		return WorkloadID{}, ErrWrongPath
	}
	w := WorkloadID{TenantID: segments[2], AgentID: segments[4]}
	if len(segments) == 7 {
		if segments[5] != "version" || !types.Valid(types.AgentVersionID(segments[6])) {
			return WorkloadID{}, ErrWrongPath
		}
		w.AgentVersionID = segments[6]
	}
	if !types.Valid(types.TenantID(w.TenantID)) || !types.Valid(types.AgentID(w.AgentID)) {
		return WorkloadID{}, ErrWrongPath
	}
	return w, nil
}

// VerifyError is a fail-closed verification outcome with a fixed, safe reason (never any
// token or certificate material). Every VerifyError matches ErrUnverified.
type VerifyError struct{ Reason string }

func (e *VerifyError) Error() string { return "wim: workload identity rejected: " + e.Reason }

// Is matches ErrUnverified and any VerifyError with the same reason.
func (e *VerifyError) Is(target error) bool {
	if target == ErrUnverified {
		return true
	}
	var other *VerifyError
	return errors.As(target, &other) && other.Reason == e.Reason
}

// ErrUnverified is the class of every rejected credential (401 at the gateway).
var ErrUnverified = errors.New("wim: workload identity not verified")

// Verification reasons. Each is audited as workload_identity_<reason>.
var (
	ErrMalformed        error = &VerifyError{Reason: "malformed"}
	ErrStaticKey        error = &VerifyError{Reason: "static_key"}
	ErrExpired          error = &VerifyError{Reason: "expired"}
	ErrNotYetValid      error = &VerifyError{Reason: "not_yet_valid"}
	ErrWrongTrustDomain error = &VerifyError{Reason: "wrong_trust_domain"}
	ErrWrongPath        error = &VerifyError{Reason: "wrong_path"}
	ErrBadSignature     error = &VerifyError{Reason: "bad_signature"}
	ErrAudience         error = &VerifyError{Reason: "audience"}
	ErrLongLived        error = &VerifyError{Reason: "long_lived"}
	ErrMissingIssuer    error = &VerifyError{Reason: "missing_issuer"}
	ErrWrongIssuer      error = &VerifyError{Reason: "wrong_issuer"}
	ErrCrossTenant      error = &VerifyError{Reason: "cross_tenant"}
)

// ErrPolicy reports an unusable verifier/issuer configuration (the caller must not start).
var ErrPolicy = errors.New("wim: invalid workload identity policy")

// ErrFakeIssuerNotLocal reports FakeIssuer (or its bundle/issuer) outside environment=local.
var ErrFakeIssuerNotLocal = errors.New("wim: FakeIssuer is local-only")

// Reason returns the audit reason of a verification error ("invalid" when unclassified).
func Reason(err error) string {
	var v *VerifyError
	if errors.As(err, &v) {
		return v.Reason
	}
	return "invalid"
}
