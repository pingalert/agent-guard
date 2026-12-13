package runtoken

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Verifier verifies run tokens against a keyring. It is safe for concurrent use.
type Verifier struct {
	ring *Keyring
	now  func() time.Time
}

// NewVerifier returns the verifier of ring; now nil is time.Now.
func NewVerifier(ring *Keyring, now func() time.Time) (*Verifier, error) {
	if ring == nil || len(ring.keys) == 0 {
		return nil, ErrKeyring
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{ring: ring, now: now}, nil
}

var (
	headerMembers = []string{"alg", "kid", "typ"}
	claimMembers  = []string{"iss", "aud", "sub", "tid", "aid", "avid", "jti", "iat", "exp", "cnf"}
	cnfMembers    = []string{"spiffe_id"}
)

// Verify returns the claims of an authentic, current token, or ErrExpired for an authentic token whose
// exp plus ClockSkew has passed, or ErrInvalid. The order is: shape (at most MaxBytes, three base64url
// segments without padding), header (exactly alg ES256, a key id of the keyring's form, typ), claims
// (exactly the ten members, cnf exactly spiffe_id), the key (kid in the keyring and, under a not_after,
// iat not after it), the signature (64 bytes r || s over the first two segments), and only then the
// values: iss, aud, UUIDv7 ids, cnf naming exactly the tid's and aid's agent SVID, exp after iat by at
// most MaxLifetime, iat not after now + ClockSkew, and exp + ClockSkew after now.
func (v *Verifier) Verify(token string) (Claims, error) {
	if v == nil || len(token) == 0 || len(token) > MaxBytes {
		return Claims{}, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalid
	}
	enc := base64.RawURLEncoding.Strict()
	rawHeader, err1 := enc.DecodeString(parts[0])
	rawClaims, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 {
		return Claims{}, ErrInvalid
	}
	header, ok := members(rawHeader, headerMembers, nil)
	if !ok {
		return Claims{}, ErrInvalid
	}
	alg, ok1 := text(header["alg"])
	kid, ok2 := text(header["kid"])
	typ, ok3 := text(header["typ"])
	if !ok1 || !ok2 || !ok3 || alg != Algorithm || typ != Type || !keyIDPattern.MatchString(kid) {
		return Claims{}, ErrInvalid
	}
	m, ok := members(rawClaims, claimMembers, nil)
	if !ok {
		return Claims{}, ErrInvalid
	}
	cnf, ok := members(m["cnf"], cnfMembers, nil)
	if !ok {
		return Claims{}, ErrInvalid
	}
	iat, okIat := seconds(m["iat"])
	exp, okExp := seconds(m["exp"])
	if !okIat || !okExp {
		return Claims{}, ErrInvalid
	}
	pub, ok := v.ring.key(kid, iat)
	if !ok {
		return Claims{}, ErrInvalid
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return Claims{}, ErrInvalid
	}
	var c Claims
	iss, ok1 := text(m["iss"])
	aud, ok2 := text(m["aud"])
	c.RunID, ok3 = text(m["sub"])
	var ok4, ok5, ok6, ok7, ok8 bool
	c.TenantID, ok4 = text(m["tid"])
	c.AgentID, ok5 = text(m["aid"])
	c.AgentVersionID, ok6 = text(m["avid"])
	c.ID, ok7 = text(m["jti"])
	c.SPIFFEID, ok8 = text(cnf["spiffe_id"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || iss != IssuerName || aud != Audience {
		return Claims{}, ErrInvalid
	}
	if !types.Valid(types.AgentRunID(c.RunID)) || !types.Valid(types.TenantID(c.TenantID)) || !types.Valid(types.AgentID(c.AgentID)) ||
		!types.Valid(types.AgentVersionID(c.AgentVersionID)) || !types.Valid(c.ID) {
		return Claims{}, ErrInvalid
	}
	if !boundTo(c.SPIFFEID, c.TenantID, c.AgentID) {
		return Claims{}, ErrInvalid
	}
	if !exp.After(iat) || exp.Sub(iat) > MaxLifetime {
		return Claims{}, ErrInvalid
	}
	now := v.now()
	if iat.After(now.Add(ClockSkew)) {
		return Claims{}, ErrInvalid
	}
	if !now.Before(exp.Add(ClockSkew)) {
		return Claims{}, ErrExpired
	}
	c.IssuedAt, c.ExpiresAt, c.KeyID = iat, exp, kid
	return c, nil
}

// boundTo reports whether raw is exactly the agent SPIFFE ID spiffe://<td>/tenant/<tenant>/agent/<agent>
// in its own trust domain (the gateway then compares it with the caller's verified SVID). A SPIFFE ID of
// one version of the agent (.../version/<id>) is not: cnf names the agent, and the
// gateway compares the token's version with the version a caller's SVID proves.
func boundTo(raw, tenant, agent string) bool {
	id, err := spiffeid.FromString(raw)
	if err != nil || id.String() != raw {
		return false
	}
	workload, err := wim.ParseWorkloadID(id, id.TrustDomain())
	return err == nil && workload.AgentVersionID == "" && workload.TenantID == tenant && workload.AgentID == agent
}

// Reason is the fixed name of a Verify error: "expired" or "invalid".
func Reason(err error) string {
	if errors.Is(err, ErrExpired) {
		return "expired"
	}
	return "invalid"
}
