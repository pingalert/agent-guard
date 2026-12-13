package wim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// FakeIssuerURI is the iss of every FakeIssuer token. A verifier outside environment=local
// refuses to be configured with it, and a SPIRE-configured verifier rejects it
// (ErrWrongIssuer), so a FakeIssuer token can never authenticate a hosted workload.
const FakeIssuerURI = "urn:pingalert:agentguard:wim:fake-issuer:local"

// FakeIssuer mints short-lived JWT-SVIDs for attached-agent token tests in local
// development only. It holds an ephemeral in-memory ECDSA P-256 key (never persisted,
// never loaded from a secret) and exists only when environment is exactly "local":
// NewFakeIssuer refuses every other environment, the zero value cannot mint or verify,
// and NewVerifier refuses its bundles and issuer outside local. Hosted staging,
// prod-saas, dedicated, hybrid-control and hybrid-dp use SPIRE 1.15.3 SVIDs; CI uses
// recorded fixtures and never runs FakeIssuer as an issuer.
type FakeIssuer struct {
	environment string
	td          spiffeid.TrustDomain
	audience    string
	key         *ecdsa.PrivateKey
	keyID       string
	now         func() time.Time
}

// NewFakeIssuer returns a FakeIssuer for environment, which must be exactly "local".
// now is the minting clock (nil means time.Now).
func NewFakeIssuer(environment string, td spiffeid.TrustDomain, audience string, now func() time.Time) (*FakeIssuer, error) {
	if !FakeIssuerAllowed(environment) {
		return nil, fmt.Errorf("%w: environment %q", ErrFakeIssuerNotLocal, environment)
	}
	if td.IsZero() || audience == "" {
		return nil, fmt.Errorf("%w: trust domain and audience required", ErrPolicy)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kid := make([]byte, 12)
	if _, err = rand.Read(kid); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &FakeIssuer{environment: environment, td: td, audience: audience, key: key,
		keyID: "fake-" + hex.EncodeToString(kid), now: now}, nil
}

// usable reports whether f was built by NewFakeIssuer for local.
func (f *FakeIssuer) usable() bool {
	return f != nil && f.key != nil && FakeIssuerAllowed(f.environment)
}

// Mint issues a JWT-SVID for workload with lifetime ttl in (0, MaxTokenLifetime].
func (f *FakeIssuer) Mint(workload WorkloadID, ttl time.Duration) (string, error) {
	if !f.usable() {
		return "", ErrFakeIssuerNotLocal
	}
	if ttl <= 0 || ttl > MaxTokenLifetime || ttl%time.Second != 0 {
		return "", fmt.Errorf("%w: ttl must be whole seconds in (0, %s]", ErrPolicy, MaxTokenLifetime)
	}
	id, err := workload.SPIFFEID(f.td)
	if err != nil {
		return "", err
	}
	issuedAt := f.now().Truncate(time.Second)
	return signES256(f.key, f.keyID, map[string]any{
		"sub": id.String(), "aud": []string{f.audience}, "iss": FakeIssuerURI,
		"iat": issuedAt.Unix(), "exp": issuedAt.Add(ttl).Unix(),
	})
}

// Bundles returns the local-only trust bundle holding the FakeIssuer JWT key. It has no
// X.509 authorities, so no X.509-SVID ever verifies against it.
func (f *FakeIssuer) Bundles() Bundles {
	if !f.usable() {
		return fakeBundles{}
	}
	bundle := jwtbundle.New(f.td)
	bundle.AddJWTAuthority(f.keyID, &f.key.PublicKey)
	return fakeBundles{jwt: bundle}
}

// VerifierAt returns the local verifier for FakeIssuer tokens using clock now (nil means
// time.Now): issuer FakeIssuerURI, the minting audience, the 900s cap and default skew.
func (f *FakeIssuer) VerifierAt(now func() time.Time) (*Verifier, error) {
	if !f.usable() {
		return nil, ErrFakeIssuerNotLocal
	}
	return NewVerifier(Policy{Environment: EnvLocal, TrustDomain: f.td, Audience: f.audience, Issuer: FakeIssuerURI,
		MaxLifetime: MaxTokenLifetime, ClockSkew: DefaultClockSkew, Now: now}, f.Bundles())
}

// Verify verifies a token minted by this FakeIssuer at the current time.
func (f *FakeIssuer) Verify(token string) (Identity, error) {
	v, err := f.VerifierAt(nil)
	if err != nil {
		return Identity{}, err
	}
	return v.VerifyJWT(token)
}

// fakeBundles is the FakeIssuer bundle source; its marker method makes NewVerifier
// refuse it outside local.
type fakeBundles struct{ jwt *jwtbundle.Bundle }

func (fakeBundles) localOnlyFakeIssuer() {}

var errNoBundle = errors.New("wim: no bundle for trust domain")

func (fakeBundles) GetX509BundleForTrustDomain(spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return nil, errNoBundle
}

func (b fakeBundles) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	if b.jwt == nil || b.jwt.TrustDomain() != td {
		return nil, errNoBundle
	}
	return b.jwt, nil
}

// signES256 produces a compact JWS (ES256, kid, typ JWT) over claims with the standard
// library only.
func signES256(key *ecdsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	fill(signature[:32], r)
	fill(signature[32:], s)
	return signing + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// fill writes n big-endian, left-padded into out.
func fill(out []byte, n *big.Int) {
	n.FillBytes(out)
}
