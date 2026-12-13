package runtoken

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Issuer signs run tokens with the dedicated run-token key (control-api only; the gateways hold the
// keyring's public keys and can never issue one).
type Issuer struct {
	key  *ecdsa.PrivateKey
	kid  string
	ring *Keyring
	td   spiffeid.TrustDomain
	now  func() time.Time
	ids  func() (string, error)
}

// NewIssuer returns the issuer of key, which must be an active key of ring (RequireActive at now(), and
// again at every Issue), binding tokens to agent SVIDs of trust domain td. now nil is time.Now.
func NewIssuer(key *ecdsa.PrivateKey, ring *Keyring, td spiffeid.TrustDomain, now func() time.Time) (*Issuer, error) {
	if now == nil {
		now = time.Now
	}
	if key == nil {
		return nil, ErrKey
	}
	kid, err := KeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if err = ring.RequireActive(&key.PublicKey, now()); err != nil {
		return nil, err
	}
	if td.IsZero() {
		return nil, errors.New("runtoken: the agents' SPIFFE trust domain is required")
	}
	return &Issuer{key: key, kid: kid, ring: ring, td: td, now: now, ids: types.NewUUIDv7}, nil
}

// wireHeader and wireClaims are the token's JSON, in member order.
type wireHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type wireClaims struct {
	Iss  string  `json:"iss"`
	Aud  string  `json:"aud"`
	Sub  string  `json:"sub"`
	Tid  string  `json:"tid"`
	Aid  string  `json:"aid"`
	Avid string  `json:"avid"`
	Jti  string  `json:"jti"`
	Iat  int64   `json:"iat"`
	Exp  int64   `json:"exp"`
	Cnf  wireCnf `json:"cnf"`
}

type wireCnf struct {
	SPIFFEID string `json:"spiffe_id"`
}

// Issue signs a token for sub that expires at expiresAt, cut down to the whole second. Every id must be
// a lowercase UUIDv7. An expiry that is not after now (whole seconds) is ErrExpired, the caller answers
// without a token; one more than MaxLifetime away is ErrInvalid. A key that is no longer an active,
// unexpired key of the keyring (its not_after passed while control-api runs) is ErrKeyNotActive: a token
// every gateway would refuse is never issued.
func (i *Issuer) Issue(sub Subject, expiresAt time.Time) (string, Claims, error) {
	if i == nil {
		return "", Claims{}, ErrInvalid
	}
	if !types.Valid(types.TenantID(sub.TenantID)) || !types.Valid(types.AgentID(sub.AgentID)) ||
		!types.Valid(types.AgentVersionID(sub.AgentVersionID)) || !types.Valid(types.AgentRunID(sub.RunID)) {
		return "", Claims{}, ErrInvalid
	}
	id, err := wim.AgentSPIFFEID(i.td, sub.TenantID, sub.AgentID)
	if err != nil {
		return "", Claims{}, ErrInvalid
	}
	now := i.now().UTC().Truncate(time.Second)
	exp := expiresAt.UTC().Truncate(time.Second)
	if !exp.After(now) {
		return "", Claims{}, ErrExpired
	}
	if exp.Sub(now) > MaxLifetime {
		return "", Claims{}, ErrInvalid
	}
	if err = i.ring.RequireActive(&i.key.PublicKey, now); err != nil {
		return "", Claims{}, ErrKeyNotActive
	}
	jti, err := i.ids()
	if err != nil || !types.Valid(jti) {
		return "", Claims{}, ErrInvalid
	}
	header, err := json.Marshal(wireHeader{Alg: Algorithm, Kid: i.kid, Typ: Type})
	if err != nil {
		return "", Claims{}, ErrInvalid
	}
	claims, err := json.Marshal(wireClaims{Iss: IssuerName, Aud: Audience, Sub: sub.RunID, Tid: sub.TenantID, Aid: sub.AgentID,
		Avid: sub.AgentVersionID, Jti: jti, Iat: now.Unix(), Exp: exp.Unix(), Cnf: wireCnf{SPIFFEID: id.String()}})
	if err != nil {
		return "", Claims{}, ErrInvalid
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, digest[:])
	if err != nil {
		return "", Claims{}, ErrInvalid
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig),
		Claims{Subject: sub, SPIFFEID: id.String(), ID: jti, IssuedAt: now, ExpiresAt: exp, KeyID: i.kid}, nil
}
