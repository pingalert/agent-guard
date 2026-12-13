package wim

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
)

// Per-tenant trusted issuers. A tenant admin files a trusted_issuer
// change request and a change-approver approves it (internal/modules/governance/sod); the
// approved registration names an OIDC issuer, the one audience its tokens must carry, the
// JWKS that signs them, the maximum lifetime, and a claim whose value maps to one of the
// tenant's agents. A verifier with a Federation then accepts such a token as that agent:
//
//   - the tenant is the registration's, never a claim's;
//   - (iss, aud) selects at most one registration across all tenants (governance 0041 keeps
//     the pair unique), so a token of one tenant's issuer never authenticates in another;
//   - the agent is the registration's mapping of the agent claim's string value (sub, the only
//     claim a registration may name); an unmapped value is unmapped_subject;
//   - the signature is checked last, by the OIDC adapter's stdlib JWKS verifier (jwks), with
//     a kid required and RS256, RS384, RS512, ES256 or ES384 only;
//   - the platform's own JWT-SVID issuer (Policy.Issuer) never reaches a Federation, so a
//     registration cannot shadow SPIRE.
//
// The verified Identity has Kind KindFederatedJWT, the platform SPIFFE ID of the mapped agent
// (it is the agent's platform identity, not an attested SVID) and the registration id.

// KindFederatedJWT is a JWT issued by a tenant's trusted issuer.
const KindFederatedJWT Kind = "federated-jwt"

// MaxFederatedLifetime caps a registration's max lifetime (exp - iat).
const MaxFederatedLifetime = 2 * time.Hour

// MinFederatedLifetime is the smallest max lifetime a registration may set.
const MinFederatedLifetime = 60 * time.Second

// federatedAlgs are the algorithms a trusted issuer's token may use.
var federatedAlgs = map[string]bool{"RS256": true, "RS384": true, "RS512": true, "ES256": true, "ES384": true}

// federatedTypes are the accepted typ header values (absent is accepted too); a security
// event token or a DPoP proof is never an access token.
var federatedTypes = map[string]bool{"JWT": true, "JOSE": true, "at+jwt": true, "application/at+jwt": true}

// Federated verification reasons (audited as workload_identity_<reason>).
var (
	ErrIssuerUnavailable error = &VerifyError{Reason: "issuer_unavailable"}
	ErrUnmappedSubject   error = &VerifyError{Reason: "unmapped_subject"}
)

// TrustedIssuer is one approved registration as the gateway reads it.
type TrustedIssuer struct {
	ID          string
	TenantID    string
	Issuer      string
	Audience    string
	JWKSURI     string
	AgentClaim  string
	MaxLifetime time.Duration
	// Subjects maps an agent claim value to the tenant's agent id (live agents only).
	Subjects map[string]string
}

// Federation is the trusted-issuer directory of one gateway
// (internal/shared/wim/trustedissuers). Every method fails closed.
type Federation interface {
	// Lookup returns the registration of (issuer, audience): ErrWrongIssuer when none,
	// ErrIssuerUnavailable when the directory cannot answer.
	Lookup(issuer, audience string) (TrustedIssuer, error)
	// Active reports whether registration id is still in the directory and still maps a
	// claim value to agentID.
	Active(id, agentID string) bool
	// Keys returns the registration's signing keys holding kid, refreshing them when kid is
	// unknown: ErrIssuerUnavailable when no usable set can be had.
	Keys(reg TrustedIssuer, kid string) (jwks.Set, error)
}

type federationHolder struct{ f Federation }

// SetFederation installs the trusted-issuer directory once, before the verifier serves. A
// nil Federation or a second call is ErrPolicy.
func (v *Verifier) SetFederation(f Federation) error {
	if v == nil || f == nil {
		return ErrPolicy
	}
	if !v.federation.CompareAndSwap(nil, &federationHolder{f: f}) {
		return ErrPolicy
	}
	return nil
}

func (v *Verifier) federationOf() Federation {
	if h := v.federation.Load(); h != nil {
		return h.f
	}
	return nil
}

// verifyFederated verifies a token whose issuer is not the platform's (VerifyJWT).
func (v *Verifier) verifyFederated(f Federation, token string, parts []string, header jwtHeader, claims jwtClaims, rawClaims []byte) (Identity, error) {
	if header.Typ != nil && !federatedTypes[*header.Typ] {
		return Identity{}, ErrMalformed
	}
	audience, ok := singleAudience(claims.Audience)
	if !ok {
		return Identity{}, ErrAudience
	}
	reg, err := f.Lookup(*claims.Issuer, audience)
	if err != nil {
		return Identity{}, err
	}
	if !federatedAlgs[header.Alg] || header.Kid == "" || len(header.Kid) > 256 {
		return Identity{}, ErrBadSignature
	}
	issuedAt, okIat := numericDate(claims.IssuedAt)
	expiresAt, okExp := numericDate(claims.Expiry)
	if !okIat || !okExp || reg.MaxLifetime <= 0 || expiresAt.Sub(issuedAt) > reg.MaxLifetime {
		return Identity{}, ErrLongLived
	}
	if !expiresAt.After(issuedAt) {
		return Identity{}, ErrMalformed
	}
	notBefore := issuedAt
	if claims.NotBef != nil {
		nbf, ok := numericDate(claims.NotBef)
		if !ok {
			return Identity{}, ErrMalformed
		}
		if nbf.After(notBefore) {
			notBefore = nbf
		}
	}
	if err = v.checkWindow(notBefore, expiresAt); err != nil {
		return Identity{}, err
	}
	agentID, err := mappedAgent(rawClaims, reg)
	if err != nil {
		return Identity{}, err
	}
	workload := WorkloadID{TenantID: reg.TenantID, AgentID: agentID}
	id, err := workload.SPIFFEID(v.policy.TrustDomain)
	if err != nil {
		return Identity{}, ErrWrongPath
	}
	keys, err := f.Keys(reg, header.Kid)
	if err != nil {
		return Identity{}, err
	}
	if keys.Verify(header.Alg, header.Kid, parts[0]+"."+parts[1], parts[2], jwks.VerifyOptions{Algs: federatedAlgs}) != nil {
		return Identity{}, ErrBadSignature
	}
	return Identity{
		Workload: workload, SPIFFEID: id.String(), Kind: KindFederatedJWT, Issuer: reg.Issuer, TrustedIssuerID: reg.ID,
		IssuedAt: issuedAt, NotBefore: notBefore, ExpiresAt: expiresAt, Serial: tokenSerial(token),
	}, nil
}

// singleAudience reads an aud that is one string or a one-element array.
func singleAudience(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single, single != ""
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil || len(list) != 1 || list[0] == "" {
		return "", false
	}
	return list[0], true
}

// mappedAgent reads the registration's agent claim (a non-empty string of at most 256 bytes)
// and maps it to the tenant's agent.
func mappedAgent(rawClaims []byte, reg TrustedIssuer) (string, error) {
	var all map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(rawClaims))
	decoder.UseNumber()
	if decoder.Decode(&all) != nil {
		return "", ErrMalformed
	}
	raw, ok := all[reg.AgentClaim]
	if !ok {
		return "", ErrUnmappedSubject
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" || len(value) > 256 || !utf8.ValidString(value) {
		return "", ErrUnmappedSubject
	}
	agentID, ok := reg.Subjects[value]
	if !ok || agentID == "" {
		return "", ErrUnmappedSubject
	}
	return agentID, nil
}

// checkFederated re-checks a federated identity at the gate: its registration must still be
// in the directory and still map a value to the identity's agent.
func (v *Verifier) checkFederated(id Identity) error {
	f := v.federationOf()
	if f == nil || id.TrustedIssuerID == "" || !f.Active(id.TrustedIssuerID, id.Workload.AgentID) {
		return ErrWrongIssuer
	}
	return nil
}

// ValidIssuerURL reports whether raw is an https URL with a host, no userinfo, query or
// fragment, printable ASCII, at most max bytes (the registration's issuer and jwks_uri; the
// sod payload check and the gateway's fetch both use it).
func ValidIssuerURL(raw string, max int) bool {
	if raw == "" || len(raw) > max || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "?#@\\ ") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return false
		}
	}
	host, _, _ := strings.Cut(strings.TrimPrefix(raw, "https://"), "/")
	return host != ""
}
