package wim

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// Token policy limits.
const (
	// MaxTokenLifetime caps every SVID/token lifetime (exp-iat, NotAfter-NotBefore): a
	// credential living longer is a long-lived/static key and is rejected.
	MaxTokenLifetime = 900 * time.Second
	// DefaultClockSkew tolerates issuer/verifier clock drift on iat/nbf/NotBefore only;
	// expiry never gets skew.
	DefaultClockSkew = 30 * time.Second
	// MaxClockSkew is the largest skew a policy may configure.
	MaxClockSkew = 60 * time.Second
	// MaxTokenBytes bounds a presented JWT before any parsing.
	MaxTokenBytes = 8192
)

// Kind is the credential type an Identity was verified from.
type Kind string

const (
	KindX509 Kind = "x509-svid"
	KindJWT  Kind = "jwt-svid"
)

// Bundles is the trust bundle source: X.509 authorities for X.509-SVIDs and JWT
// authorities for JWT-SVIDs. In hosted topologies it is the SPIRE Workload API bundle
// source (rotating with the SPIRE CA); FakeIssuer supplies a local-only one.
type Bundles interface {
	x509bundle.Source
	jwtbundle.Source
}

// localOnlyBundles marks a bundle source that may only back a verifier in local.
type localOnlyBundles interface{ localOnlyFakeIssuer() }

// Policy is the verification policy. Every field is required except Now (time.Now).
type Policy struct {
	// Environment is the deployment topology the verifier runs in (canonical value).
	Environment string
	// TrustDomain is the only accepted SPIFFE trust domain.
	TrustDomain spiffeid.TrustDomain
	// Audience is the single accepted JWT-SVID audience (the gateway, e.g. "tool-gw").
	Audience string
	// Issuer is the required JWT-SVID iss (SPIRE server jwt_issuer).
	Issuer string
	// MaxLifetime caps exp-iat / NotAfter-NotBefore; (0, MaxTokenLifetime].
	MaxLifetime time.Duration
	// ClockSkew tolerates future iat/nbf/NotBefore; [0, MaxClockSkew].
	ClockSkew time.Duration
	// Now is the verifier clock; nil means time.Now.
	Now func() time.Time
}

// Identity is a verified workload identity.
type Identity struct {
	Workload  WorkloadID
	SPIFFEID  string
	Kind      Kind
	Issuer    string
	IssuedAt  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
	// Serial identifies one SVID (certificate serial or a JWT digest) across rotations.
	Serial string
	// TrustedIssuerID is the registration a KindFederatedJWT identity was verified under
	// (federation.go); empty for SVIDs.
	TrustedIssuerID string
}

// AgentSPIFFEID is the SPIFFE ID of the identity's agent without a version segment:
// spiffe://<td>/tenant/<tenant>/agent/<agent>, the same as SPIFFEID for an SVID that names no
// version. A run token's cnf names it (internal/shared/runtoken), so an SVID of one version of
// the agent holds the agent's run tokens. Empty when SPIFFEID is not an agent SPIFFE ID.
func (i Identity) AgentSPIFFEID() string {
	id, err := spiffeid.FromString(i.SPIFFEID)
	if err != nil {
		return ""
	}
	workload, err := ParseWorkloadID(id, id.TrustDomain())
	if err != nil {
		return ""
	}
	agent, err := AgentSPIFFEID(id.TrustDomain(), workload.TenantID, workload.AgentID)
	if err != nil {
		return ""
	}
	return agent.String()
}

// RotationDue reports whether now is at or past the half-life of the credential (the SPIRE
// agent rotates SVIDs at half-life). An unusable identity is always due.
func (i Identity) RotationDue(now time.Time) bool {
	lifetime := i.ExpiresAt.Sub(i.IssuedAt)
	if i.IssuedAt.IsZero() || i.ExpiresAt.IsZero() || lifetime <= 0 {
		return true
	}
	return !now.Before(i.IssuedAt.Add(lifetime / 2))
}

// Verifier verifies SVIDs against Bundles under Policy. It is safe for concurrent use.
type Verifier struct {
	policy  Policy
	bundles Bundles
	// jwtAlgs are the accepted JWS algorithms: allowedAlgs, or ES256 only for a verifier
	// built on LocalIssuerBundles.
	jwtAlgs map[string]bool
	// federation is the trusted-issuer directory (SetFederation); nil keeps the
	// verifier SPIRE-only.
	federation atomic.Pointer[federationHolder]
	// replay is the replay policy (SetReplay, presented.go); nil refuses DPoP and
	// keeps bearer tokens reusable.
	replay atomic.Pointer[ReplayPolicy]
}

// NewVerifier validates the policy and returns a verifier. Outside environment=local it
// refuses FakeIssuer bundles and the FakeIssuer issuer (ErrFakeIssuerNotLocal) and the
// local issuer's bundles (ErrLocalIssuerNotLocal, localissuer.go). It recognises the local
// issuer's bundles by type, so it cannot see through a wrapper: LocalIssuerBundles refusing
// to build outside local, and VerifyJWT's rule on the local issuer's key, do not need it to.
func NewVerifier(p Policy, bundles Bundles) (*Verifier, error) {
	env, ok := canonicalEnvironment(p.Environment)
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: unknown environment", ErrPolicy)
	case p.TrustDomain.IsZero():
		return nil, fmt.Errorf("%w: trust domain required", ErrPolicy)
	case p.Audience == "":
		return nil, fmt.Errorf("%w: audience required", ErrPolicy)
	case p.Issuer == "":
		return nil, fmt.Errorf("%w: issuer required", ErrPolicy)
	case p.MaxLifetime <= 0 || p.MaxLifetime > MaxTokenLifetime:
		return nil, fmt.Errorf("%w: max lifetime must be in (0, %s]", ErrPolicy, MaxTokenLifetime)
	case p.ClockSkew < 0 || p.ClockSkew > MaxClockSkew:
		return nil, fmt.Errorf("%w: clock skew must be in [0, %s]", ErrPolicy, MaxClockSkew)
	case bundles == nil:
		return nil, fmt.Errorf("%w: trust bundles required", ErrPolicy)
	}
	if !FakeIssuerAllowed(p.Environment) {
		if _, fake := bundles.(localOnlyBundles); fake {
			return nil, fmt.Errorf("%w: FakeIssuer bundles in environment %s", ErrFakeIssuerNotLocal, env)
		}
		if p.Issuer == FakeIssuerURI {
			return nil, fmt.Errorf("%w: FakeIssuer issuer in environment %s", ErrFakeIssuerNotLocal, env)
		}
	}
	jwtAlgs := allowedAlgs
	if _, local := bundles.(localIssuerBundles); local {
		if !LocalIssuerAllowed(p.Environment) {
			return nil, fmt.Errorf("%w: local issuer bundles in environment %s", ErrLocalIssuerNotLocal, env)
		}
		if p.Issuer == FakeIssuerURI {
			return nil, fmt.Errorf("%w: the local issuer may not use the FakeIssuer issuer", ErrPolicy)
		}
		jwtAlgs = localIssuerAlgs
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	p.Environment = env
	return &Verifier{policy: p, bundles: bundles, jwtAlgs: jwtAlgs}, nil
}

// Environment is the canonical deployment environment of the verifier.
func (v *Verifier) Environment() string { return v.policy.Environment }

// versionRefused reports whether the verifier refuses w because w names an agent version outside
// environment local. Until SPIRE entries per version attest the version by its
// artifact digest, only the local issuer's SVIDs may prove one; elsewhere an SVID that
// names a version is ErrWrongPath, as a verifier built before treats it.
func (v *Verifier) versionRefused(w WorkloadID) bool {
	return w.AgentVersionID != "" && !LocalIssuerAllowed(v.policy.Environment)
}

// Now is the verifier clock.
func (v *Verifier) Now() time.Time { return v.policy.Now() }

// TrustDomain is the accepted trust domain.
func (v *Verifier) TrustDomain() spiffeid.TrustDomain { return v.policy.TrustDomain }

// jwtClaims holds the registered claims with presence tracking (a missing claim is never
// a zero value).
type jwtClaims struct {
	Subject  *string         `json:"sub"`
	Issuer   *string         `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	Expiry   *json.Number    `json:"exp"`
	IssuedAt *json.Number    `json:"iat"`
	NotBef   *json.Number    `json:"nbf"`
	TenantID json.RawMessage `json:"tenant_id"`
}

type jwtHeader struct {
	Alg string  `json:"alg"`
	Kid string  `json:"kid"`
	Typ *string `json:"typ"`
}

// allowedAlgs are the asymmetric JWS algorithms jwtsvid accepts; none/HMAC never verify.
var allowedAlgs = map[string]bool{"ES256": true, "ES384": true, "ES512": true, "RS256": true, "RS384": true,
	"RS512": true, "PS256": true, "PS384": true, "PS512": true}

// verifyJWT verifies a JWT-SVID: structure, header, issuer, SPIFFE ID (trust domain and
// tenant/agent path), tenant claim, audience, lifetime cap, expiry and clock skew, then
// the signature against the JWT bundle. Any failure is a *VerifyError (fail closed). It is
// the token check of every presentation (VerifyJWT and VerifyPresented, presented.go).
func (v *Verifier) verifyJWT(token string) (Identity, error) {
	if v == nil || v.bundles == nil || token == "" || len(token) > MaxTokenBytes {
		return Identity{}, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		// Not a JWS compact token: an opaque/static API key is never a workload credential.
		return Identity{}, ErrStaticKey
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrMalformed
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrMalformed
	}
	var header jwtHeader
	if err = json.Unmarshal(rawHeader, &header); err != nil {
		return Identity{}, ErrMalformed
	}
	var claims jwtClaims
	decoder := json.NewDecoder(bytes.NewReader(rawClaims))
	decoder.UseNumber()
	if err = decoder.Decode(&claims); err != nil {
		return Identity{}, ErrMalformed
	}
	// a token of any other issuer goes to the tenant's trusted issuers when the
	// verifier has a directory; the platform issuer's tokens never do.
	if f := v.federationOf(); f != nil && claims.Issuer != nil && *claims.Issuer != "" && *claims.Issuer != v.policy.Issuer {
		return v.verifyFederated(f, token, parts, header, claims, rawClaims)
	}
	if !v.jwtAlgs[header.Alg] || header.Kid == "" || header.Typ != nil && *header.Typ != "JWT" && *header.Typ != "JOSE" {
		return Identity{}, ErrBadSignature
	}

	if claims.Issuer == nil || *claims.Issuer == "" {
		return Identity{}, ErrMissingIssuer
	}
	if *claims.Issuer != v.policy.Issuer {
		return Identity{}, ErrWrongIssuer
	}
	if claims.Subject == nil {
		return Identity{}, ErrMalformed
	}
	id, err := spiffeid.FromString(*claims.Subject)
	if err != nil {
		return Identity{}, ErrMalformed
	}
	workload, err := ParseWorkloadID(id, v.policy.TrustDomain)
	if err != nil {
		return Identity{}, err
	}
	if v.versionRefused(workload) { // a JWT-SVID's version counts only in local
		return Identity{}, ErrWrongPath
	}
	if len(claims.TenantID) > 0 {
		var tenant string
		if json.Unmarshal(claims.TenantID, &tenant) != nil || tenant != workload.TenantID {
			return Identity{}, ErrCrossTenant
		}
	}
	if !v.audienceOK(claims.Audience) {
		return Identity{}, ErrAudience
	}
	issuedAt, okIat := numericDate(claims.IssuedAt)
	expiresAt, okExp := numericDate(claims.Expiry)
	if !okIat || !okExp || expiresAt.Sub(issuedAt) > v.policy.MaxLifetime {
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

	// The local issuer's key verifies only in environment=local and only ES256, whatever
	// bundle source carries it (localissuer.go).
	if localIssuerKeyRefused(v.bundles, v.policy.TrustDomain, v.policy.Environment, header.Kid, header.Alg) {
		return Identity{}, ErrBadSignature
	}
	svid, err := jwtsvid.ParseAndValidate(token, v.bundles, []string{v.policy.Audience})
	if err != nil || svid.ID != id {
		return Identity{}, ErrBadSignature
	}
	return Identity{
		Workload: workload, SPIFFEID: id.String(), Kind: KindJWT, Issuer: *claims.Issuer,
		IssuedAt: issuedAt, NotBefore: notBefore, ExpiresAt: expiresAt, Serial: tokenSerial(token),
	}, nil
}

// tokenSerial is a non-reversible handle for one JWT-SVID (never the signature itself,
// which together with guessable claims would let a reader rebuild the token).
func tokenSerial(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// audienceOK accepts exactly one audience equal to the policy audience (a string or a
// one-element array); a token scoped to several services is refused.
func (v *Verifier) audienceOK(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == v.policy.Audience
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	return len(list) == 1 && list[0] == v.policy.Audience
}

// numericDate reads an integral NumericDate (seconds since the epoch).
func numericDate(n *json.Number) (time.Time, bool) {
	if n == nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f <= 0 || f > math.MaxInt32*4 || f != math.Trunc(f) {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0).UTC(), true
}

// checkWindow applies expiry (no skew: now >= exp is expired) and not-before (future by
// more than ClockSkew is not yet valid) at the verifier clock.
func (v *Verifier) checkWindow(notBefore, expiresAt time.Time) error {
	now := v.policy.Now()
	if !now.Before(expiresAt) {
		return ErrExpired
	}
	if notBefore.After(now.Add(v.policy.ClockSkew)) {
		return ErrNotYetValid
	}
	return nil
}

// VerifyX509 verifies an X.509-SVID chain (leaf first) presented over mTLS: SPIFFE ID
// trust domain and path, leaf lifetime cap, expiry and clock skew, expired intermediates,
// then the chain against the X.509 bundle (x509svid.Verify).
func (v *Verifier) VerifyX509(chain []*x509.Certificate) (Identity, error) {
	if v == nil || v.bundles == nil || len(chain) == 0 || chain[0] == nil {
		return Identity{}, ErrMalformed
	}
	leaf := chain[0]
	id, err := x509svid.IDFromCert(leaf)
	if err != nil {
		return Identity{}, ErrMalformed
	}
	workload, err := ParseWorkloadID(id, v.policy.TrustDomain)
	if err != nil {
		return Identity{}, err
	}
	if v.versionRefused(workload) { // an X.509-SVID's version counts only in local
		return Identity{}, ErrWrongPath
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > v.policy.MaxLifetime {
		return Identity{}, ErrLongLived
	}
	if err = v.checkWindow(leaf.NotBefore, leaf.NotAfter); err != nil {
		return Identity{}, err
	}
	now := v.policy.Now()
	for _, cert := range chain[1:] {
		if cert == nil {
			return Identity{}, ErrMalformed
		}
		if !now.Before(cert.NotAfter) {
			return Identity{}, ErrExpired
		}
	}
	at := now
	if leaf.NotBefore.After(now) {
		at = leaf.NotBefore // tolerated skew: evaluate the chain at the leaf's start
	}
	if _, _, err = x509svid.Verify(chain, v.bundles, x509svid.WithTime(at)); err != nil {
		return Identity{}, ErrBadSignature
	}
	return Identity{
		Workload: workload, SPIFFEID: id.String(), Kind: KindX509, Issuer: "spiffe://" + v.policy.TrustDomain.Name(),
		IssuedAt: leaf.NotBefore, NotBefore: leaf.NotBefore, ExpiresAt: leaf.NotAfter, Serial: leaf.SerialNumber.Text(16),
	}, nil
}

// Check re-validates an already verified identity at the verifier clock (the gateway
// calls it again immediately before execute): an expired identity is ErrExpired.
func (v *Verifier) Check(id Identity) error {
	if v == nil || id.SPIFFEID == "" || id.ExpiresAt.IsZero() || (id.Kind != KindJWT && id.Kind != KindX509 && id.Kind != KindFederatedJWT) {
		return ErrMalformed
	}
	parsed, err := spiffeid.FromString(id.SPIFFEID)
	if err != nil {
		return ErrMalformed
	}
	workload, err := ParseWorkloadID(parsed, v.policy.TrustDomain)
	if err != nil {
		return err
	}
	if workload != id.Workload {
		return ErrCrossTenant
	}
	if id.Kind == KindFederatedJWT {
		if err = v.checkFederated(id); err != nil {
			return err
		}
	}
	return v.checkWindow(id.NotBefore, id.ExpiresAt)
}
