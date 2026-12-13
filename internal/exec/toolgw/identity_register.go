package toolgw

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Workload identity registration. Hosted agents authenticate to the
// Tool Gateway with SPIRE 1.15.3 SVIDs: an X.509-SVID as the mTLS client certificate or a
// JWT-SVID (audience tool-gw) as "Authorization: Bearer". WorkloadAuthenticator is the
// P0 policy.Authenticator for that; IdentityGate is the P4 IdentityVerifier registered
// through RegisterIdentityVerifier (p4register.go, owned by). This file
// never edits gateway.go, p4hooks.go, p4register.go or cmd/tool-gw/main.go.
//
// Deny before side effect:
//   - authn: a missing, static (API key, Basic, opaque bearer), ambiguous (mTLS plus a
//     header), expired, not-yet-valid, long-lived (> 900s), foreign trust domain, bad
//     path/chain/signature, wrong issuer/audience or cross-tenant credential is 401; so is
//     a JWT the replay and DPoP rules refuse (wim.VerifyPresented: a bound token
//     sent as Bearer, a bad or replayed DPoP proof, a single-use token sent twice);
//   - the gateway binds the envelope to the SVID tenant (else 404) and agent (else 403);
//   - agp.identity on: IdentityGate re-checks the same verified identity immediately
//     before kill/observe/execute; one that expired meanwhile, or any mismatch, is a 403
//     audited as workload_identity_<reason>; an agent call whose identity did not reach
//     the gate (authenticator used without Wrap) is workload_identity_missing.

// staticKeyHeaders are header names that carry long-lived agent API keys. Their presence
// alone refuses the request: no production path accepts a static agent key.
var staticKeyHeaders = []string{"X-Api-Key", "Api-Key", "X-Agent-Key", "X-Agent-Api-Key"}

// WorkloadAuthenticator verifies SVIDs with a wim.Verifier and returns the agent identity.
type WorkloadAuthenticator struct {
	verifier *wim.Verifier
	logger   *slog.Logger
}

var _ policy.Authenticator = (*WorkloadAuthenticator)(nil)

// NewWorkloadAuthenticator returns the SVID authenticator; logger nil means slog.Default.
func NewWorkloadAuthenticator(verifier *wim.Verifier, logger *slog.Logger) (*WorkloadAuthenticator, error) {
	if verifier == nil {
		return nil, errors.New("toolgw: workload identity verifier required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &WorkloadAuthenticator{verifier: verifier, logger: logger}, nil
}

// InstallWorkloadIdentity registers IdentityGate through RegisterIdentityVerifier and
// returns the authenticator to pass as Options.Authenticator; serve the gateway through
// its Wrap so the verified identity reaches the gate. A nil verifier registers nothing.
func InstallWorkloadIdentity(verifier *wim.Verifier, logger *slog.Logger) (*WorkloadAuthenticator, error) {
	auth, err := NewWorkloadAuthenticator(verifier, logger)
	if err != nil {
		return nil, err
	}
	if err = RegisterIdentityVerifier(IdentityGate{verifier: verifier}); err != nil {
		return nil, err
	}
	return auth, nil
}

// identityHolder carries the verified identity from authn to the IdentityGate of the same
// request. It is set once; it can only come from Wrap (an unexported context key).
type identityHolder struct {
	mu  sync.Mutex
	id  wim.Identity
	set bool
}

type identityHolderKey struct{}

func (h *identityHolder) store(id wim.Identity) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.set {
		return false
	}
	h.id, h.set = id, true
	return true
}

func identityFrom(ctx context.Context) (wim.Identity, bool) {
	holder, _ := ctx.Value(identityHolderKey{}).(*identityHolder)
	if holder == nil {
		return wim.Identity{}, false
	}
	holder.mu.Lock()
	defer holder.mu.Unlock()
	return holder.id, holder.set
}

// Wrap installs a fresh per-request identity holder in front of next (the gateway).
func (a *WorkloadAuthenticator) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityHolderKey{}, &identityHolder{})))
	})
}

// errWorkloadCredential is every authn failure; the gateway maps it to 401.
var errWorkloadCredential = errors.New("toolgw: workload credential rejected")

// Authenticate implements policy.Authenticator.
func (a *WorkloadAuthenticator) Authenticate(r *http.Request) (*policy.TrustedContext, error) {
	id, reason := a.verify(r)
	if reason != "" {
		a.logger.WarnContext(r.Context(), "toolgw.workload_identity_rejected", "reason", reason)
		return nil, errWorkloadCredential
	}
	if holder, _ := r.Context().Value(identityHolderKey{}).(*identityHolder); holder != nil && !holder.store(id) {
		a.logger.WarnContext(r.Context(), "toolgw.workload_identity_rejected", "reason", "authenticated_twice")
		return nil, errWorkloadCredential
	}
	return &policy.TrustedContext{
		TenantID: id.Workload.TenantID, PrincipalID: id.Workload.AgentID,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		// The authenticator asserts no risk: LOW is the floor; the envelope and the
		// registry base risk raise it (opa.go authorize).
		RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW,
	}, nil
}

// verify returns the verified identity or a safe, fixed rejection reason.
func (a *WorkloadAuthenticator) verify(r *http.Request) (wim.Identity, string) {
	if a == nil || a.verifier == nil || r == nil {
		return wim.Identity{}, "not_configured"
	}
	for _, name := range staticKeyHeaders {
		if len(r.Header.Values(name)) > 0 {
			return wim.Identity{}, "static_key"
		}
	}
	authorization := r.Header.Values("Authorization")
	proofs := r.Header.Values(wim.DPoPHeader)
	var peer []*x509.Certificate
	if r.TLS != nil {
		peer = r.TLS.PeerCertificates
	}
	var (
		id  wim.Identity
		err error
	)
	switch {
	case len(peer) > 0 && (len(authorization) > 0 || len(proofs) > 0):
		return wim.Identity{}, "ambiguous_credentials"
	case len(peer) > 0:
		id, err = a.verifier.VerifyX509(peer)
	case len(authorization) == 1:
		scheme, credential, found := strings.Cut(authorization[0], " ")
		if !found || !strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, wim.SchemeDPoP) {
			return wim.Identity{}, "static_key"
		}
		// the replay guard and the DPoP proof are checked with the token.
		id, err = a.verifier.VerifyPresented(r.Context(), wim.Presentation{Scheme: scheme, Token: credential, Proofs: proofs,
			Method: r.Method, URL: requestURL(r)})
	case len(authorization) > 1:
		return wim.Identity{}, "ambiguous_credentials"
	default:
		return wim.Identity{}, "missing_credential"
	}
	if err != nil {
		return wim.Identity{}, wim.Reason(err)
	}
	return id, ""
}

// requestURL is the URI a DPoP proof must name for r: https over TLS, else http, the Host the
// client sent and the escaped path (wim.VerifyPresented ignores the proof's query and fragment).
func requestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.EscapedPath()
}

// IdentityGate is the P4 IdentityVerifier: it re-validates the SVID verified at authn for
// this request immediately before execute and binds it to the call's tenant and agent.
type IdentityGate struct {
	verifier *wim.Verifier
}

// Verify implements IdentityVerifier. Every failure is a 403 deny (audited) before any
// side effect; a USER principal (human caller, delegation-checked) carries no workload
// credential and passes; any other principal without a verified SVID is denied.
func (g IdentityGate) Verify(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) error {
	if g.verifier == nil || envelope == nil {
		return deny("workload_identity_not_configured")
	}
	principal := envelope.GetPrincipal()
	id, ok := identityFrom(ctx)
	if !ok {
		if principal.GetType() == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
			return nil
		}
		return deny("workload_identity_missing")
	}
	if err := g.verifier.Check(id); err != nil {
		return deny("workload_identity_" + wim.Reason(err))
	}
	if id.Workload.TenantID != call.TenantID || id.Workload.TenantID != envelope.GetTenantId() {
		return deny("workload_identity_tenant_mismatch")
	}
	if principal.GetType() != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT || principal.GetId() != id.Workload.AgentID {
		return deny("workload_identity_principal_mismatch")
	}
	return nil
}

// WorkloadAPIBundles opens the SPIRE Workload API bundle source at addr
// ("unix:///absolute/path"); it blocks until the first bundle update or ctx ends. The
// source follows SPIRE CA rotation. Any failure returns an error (never empty bundles).
func WorkloadAPIBundles(ctx context.Context, addr string) (wim.Bundles, io.Closer, error) {
	if !strings.HasPrefix(addr, "unix:///") {
		return nil, nil, errors.New("toolgw: SPIRE Workload API address must be unix:///absolute/path")
	}
	source, err := workloadapi.NewBundleSource(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(addr)))
	if err != nil {
		return nil, nil, err
	}
	return source, source, nil
}

// IdentityRoutePattern is the workload identity introspection route (agp.tools and
// agp.identity; mounted by the tool-gw composition root).
const IdentityRoutePattern = "GET /v1/tool-gateway/identity"

// identityResponse is the only response shape: identifiers and timing, never credential
// material.
type identityResponse struct {
	SPIFFEID       string `json:"spiffe_id"`
	TenantID       string `json:"tenant_id"`
	AgentID        string `json:"agent_id"`
	CredentialKind string `json:"credential_kind"`
	ExpiresAt      string `json:"expires_at"`
	RotationDue    bool   `json:"rotation_due"`
	TrustDomain    string `json:"trust_domain"`
}

// NewIdentityHandler serves IdentityRoutePattern: the caller's verified workload identity
// (401 when the credential is rejected, 404 when agp.identity is off for the tenant or
// pack is nil).
func NewIdentityHandler(auth *WorkloadAuthenticator, pack func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID, err := types.NewUUIDv7()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", "", 0)
			return
		}
		id, reason := auth.verify(r)
		if reason != "" {
			if auth != nil {
				auth.logger.WarnContext(r.Context(), "toolgw.workload_identity_rejected", "reason", reason)
			}
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", requestID, 0)
			return
		}
		ctx, err := tenancy.WithTenant(r.Context(), id.Workload.TenantID)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required", requestID, 0)
			return
		}
		if pack == nil || !pack(ctx) {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found", requestID, 0)
			return
		}
		now := auth.verifier.Now()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(identityResponse{
			SPIFFEID: id.SPIFFEID, TenantID: id.Workload.TenantID, AgentID: id.Workload.AgentID,
			CredentialKind: string(id.Kind), ExpiresAt: id.ExpiresAt.UTC().Format(time.RFC3339),
			RotationDue: id.RotationDue(now), TrustDomain: auth.verifier.TrustDomain().Name(),
		})
	})
}
