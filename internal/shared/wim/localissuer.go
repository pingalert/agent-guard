package wim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Local issuer: a local-development issuer whose ECDSA P-256 key
// is a generated secret file rather than FakeIssuer's in-process key, so a separate process
// (cmd/local-svid) can mint agent JWT-SVIDs that a verifier holding only the public half
// accepts. It exists only when environment is exactly "local":
//
//   - NewLocalIssuer (the mint) refuses every other environment;
//   - LocalIssuerBundles (the verifier's trust source) refuses every other environment, so
//     the source cannot be built there, and NewVerifier refuses it there as well;
//   - VerifyJWT refuses the local issuer's key itself (the authority filed under its
//     LocalIssuerKeyID) outside environment=local and for any algorithm but ES256. That rule
//     follows the key, not the Go type of the source, so a source that wraps
//     LocalIssuerBundles gets it too;
//   - a verifier built on those bundles accepts ES256 only and has no X.509 authority, so
//     no X.509-SVID ever verifies against it.
//
// Everything else is the ordinary JWT-SVID contract VerifyJWT enforces for SPIRE tokens:
// sub spiffe://<trust domain>/tenant/<tenant>/agent/<agent> (or, for a WorkloadID with an
// AgentVersionID, .../agent/<agent>/version/<version>), exactly one audience, the
// configured issuer, lifetime <= MaxTokenLifetime, exp/nbf/iat. The mint and the verifier
// share this file's key-id derivation and fakeissuer.go's signES256, so they cannot drift.

// ErrLocalIssuerNotLocal reports the local issuer (or its bundles) outside environment=local.
var ErrLocalIssuerNotLocal = errors.New("wim: the local issuer is local-only")

// LocalIssuerAllowed reports whether the local issuer may exist in environment: exactly
// "local" (no case folding, trimming or aliasing).
func LocalIssuerAllowed(environment string) bool { return environment == EnvLocal }

// localIssuerAlgs is the only JWS algorithm a local-issuer verifier accepts.
var localIssuerAlgs = map[string]bool{"ES256": true}

// LocalIssuerKeyID is the kid of every token signed by the key whose public half is pub:
// "local-" plus the first 12 bytes (hex) of the SHA-256 of its PKIX encoding. The mint and
// the verifier both derive it from the key, so there is no key id to configure.
func LocalIssuerKeyID(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", fmt.Errorf("%w: local issuer key must be ECDSA P-256", ErrPolicy)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("%w: local issuer key must be ECDSA P-256", ErrPolicy)
	}
	sum := sha256.Sum256(der)
	return localIssuerKeyIDPrefix + hex.EncodeToString(sum[:12]), nil
}

// localIssuerKeyIDPrefix starts every LocalIssuerKeyID.
const localIssuerKeyIDPrefix = "local-"

// localIssuerKeyRefused reports whether kid names a local-issuer key in bundles (the
// authority filed under kid for td is a P-256 key and kid is its LocalIssuerKeyID) that a
// verifier in environment must not use for alg: such a key verifies only in
// environment=local and only ES256. It looks at the key the source hands back, never at the
// source's Go type, so wrapping LocalIssuerBundles changes nothing. Any other key (no
// "local-" key id, or a key id that is not derived from the key) is not this rule's.
func localIssuerKeyRefused(bundles jwtbundle.Source, td spiffeid.TrustDomain, environment, kid, alg string) bool {
	if !strings.HasPrefix(kid, localIssuerKeyIDPrefix) || LocalIssuerAllowed(environment) && localIssuerAlgs[alg] {
		return false
	}
	bundle, err := bundles.GetJWTBundleForTrustDomain(td)
	if err != nil || bundle == nil {
		return false
	}
	authority, found := bundle.FindJWTAuthority(kid)
	if !found {
		return false
	}
	pub, isECDSA := authority.(*ecdsa.PublicKey)
	if !isECDSA {
		return false
	}
	derived, err := LocalIssuerKeyID(pub)
	return err == nil && derived == kid
}

// ParseLocalIssuerPublicKeyPEM reads exactly one PKIX "PUBLIC KEY" PEM block holding an
// ECDSA P-256 key. Errors never contain key material.
func ParseLocalIssuerPublicKeyPEM(raw []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("wim: local issuer public key must be one PEM PUBLIC KEY block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("wim: local issuer public key is unparseable")
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("wim: local issuer public key must be ECDSA P-256")
	}
	return key, nil
}

// ParseLocalIssuerPrivateKeyPEM reads exactly one SEC1 "EC PRIVATE KEY" or PKCS#8
// "PRIVATE KEY" PEM block holding an ECDSA P-256 key. Errors never contain key material.
func ParseLocalIssuerPrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("wim: local issuer private key must be one PEM block")
	}
	var key *ecdsa.PrivateKey
	switch block.Type {
	case "EC PRIVATE KEY":
		parsed, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("wim: local issuer private key is unparseable")
		}
		key = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("wim: local issuer private key is unparseable")
		}
		ec, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("wim: local issuer private key must be ECDSA P-256")
		}
		key = ec
	default:
		return nil, errors.New("wim: local issuer private key must be an EC PRIVATE KEY or PRIVATE KEY PEM block")
	}
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("wim: local issuer private key must be ECDSA P-256")
	}
	return key, nil
}

// LocalIssuer mints short-lived agent JWT-SVIDs with a persisted local key. It never
// exists outside environment=local and its zero value cannot mint.
type LocalIssuer struct {
	environment string
	td          spiffeid.TrustDomain
	audience    string
	issuer      string
	key         *ecdsa.PrivateKey
	keyID       string
	now         func() time.Time
}

// NewLocalIssuer returns the mint for environment, which must be exactly "local". issuer is
// the iss claim (the verifier's configured issuer; never FakeIssuerURI, which belongs to
// FakeIssuer) and now the minting clock (nil means time.Now).
func NewLocalIssuer(environment string, td spiffeid.TrustDomain, audience, issuer string, key *ecdsa.PrivateKey, now func() time.Time) (*LocalIssuer, error) {
	if !LocalIssuerAllowed(environment) {
		return nil, fmt.Errorf("%w: environment %q", ErrLocalIssuerNotLocal, environment)
	}
	if td.IsZero() || audience == "" || issuer == "" {
		return nil, fmt.Errorf("%w: trust domain, audience and issuer required", ErrPolicy)
	}
	if issuer == FakeIssuerURI {
		return nil, fmt.Errorf("%w: the local issuer may not use the FakeIssuer issuer", ErrPolicy)
	}
	if key == nil {
		return nil, fmt.Errorf("%w: local issuer key must be ECDSA P-256", ErrPolicy)
	}
	keyID, err := LocalIssuerKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &LocalIssuer{environment: environment, td: td, audience: audience, issuer: issuer, key: key, keyID: keyID, now: now}, nil
}

// Mint issues a JWT-SVID for workload with lifetime ttl: whole seconds in
// (0, MaxTokenLifetime]. The claims are exactly FakeIssuer.Mint's with the configured iss. A
// workload with an AgentVersionID gets the SVID of that version of the agent; the mint
// does not look the version up: whoever holds the key vouches for it.
func (l *LocalIssuer) Mint(workload WorkloadID, ttl time.Duration) (string, error) {
	if l == nil || l.key == nil || !LocalIssuerAllowed(l.environment) {
		return "", ErrLocalIssuerNotLocal
	}
	if ttl <= 0 || ttl > MaxTokenLifetime || ttl%time.Second != 0 {
		return "", fmt.Errorf("%w: ttl must be whole seconds in (0, %s]", ErrPolicy, MaxTokenLifetime)
	}
	id, err := workload.SPIFFEID(l.td)
	if err != nil {
		return "", err
	}
	issuedAt := l.now().Truncate(time.Second)
	return signES256(l.key, l.keyID, map[string]any{
		"sub": id.String(), "aud": []string{l.audience}, "iss": l.issuer,
		"iat": issuedAt.Unix(), "exp": issuedAt.Add(ttl).Unix(),
	})
}

// LocalIssuerBundles is the trust source of a verifier for local-issuer tokens in
// environment, which must be exactly "local" (ErrLocalIssuerNotLocal otherwise, before
// anything else is looked at): the one JWT authority pub (under LocalIssuerKeyID) for trust
// domain td and no X.509 authority. NewVerifier refuses it outside environment=local too
// and restricts it to ES256.
func LocalIssuerBundles(environment string, td spiffeid.TrustDomain, pub *ecdsa.PublicKey) (Bundles, error) {
	if !LocalIssuerAllowed(environment) {
		return nil, fmt.Errorf("%w: environment %q", ErrLocalIssuerNotLocal, environment)
	}
	if td.IsZero() {
		return nil, fmt.Errorf("%w: trust domain required", ErrPolicy)
	}
	keyID, err := LocalIssuerKeyID(pub)
	if err != nil {
		return nil, err
	}
	bundle := jwtbundle.New(td)
	if err = bundle.AddJWTAuthority(keyID, pub); err != nil {
		return nil, fmt.Errorf("%w: local issuer key unusable", ErrPolicy)
	}
	return localIssuerBundles{jwt: bundle}, nil
}

// localIssuerBundles is the local issuer bundle source. Only LocalIssuerBundles builds it,
// and only in environment=local. NewVerifier recognises the type, which a caller that wraps
// the value hides; the rules that must survive wrapping are therefore on the key
// (localIssuerKeyRefused), not on this type.
type localIssuerBundles struct{ jwt *jwtbundle.Bundle }

func (localIssuerBundles) GetX509BundleForTrustDomain(spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return nil, errNoBundle
}

func (b localIssuerBundles) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	if b.jwt == nil || b.jwt.TrustDomain() != td {
		return nil, errNoBundle
	}
	return b.jwt, nil
}
