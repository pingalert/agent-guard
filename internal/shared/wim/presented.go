package wim

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// Replay and proof of possession. A JWT presented over HTTP is either a bearer token
// ("Authorization: Bearer") or a DPoP-bound token ("Authorization: DPoP" with one "DPoP" proof
// header, RFC 9449; dpop.go). VerifyPresented applies, after every token check of VerifyJWT:
//
//   - a token whose cnf names a key (cnf.jkt) is DPoP-bound and is never accepted as a bearer
//     token (dpop_required); a cnf naming anything else (an mTLS certificate thumbprint, a
//     SPIFFE ID) is binding_unsupported;
//   - a DPoP presentation needs a bound token (dpop_unbound), a replay cache (dpop_unavailable)
//     and exactly one valid proof for this request and this token (dpop_invalid), whose jti
//     is accepted once (dpop_replayed);
//   - with ReplayPolicy.SingleUse, an unbound token living longer than SingleUseAfter is single
//     use: it needs a jti (jti_required) and is accepted once per (tenant, issuer, jti) until
//     it expires (replayed);
//   - the replay cache is asked last, after the token and the proof verified, so a forged token
//     or proof never spends a jti; a cache that cannot answer refuses (replay_unavailable).
//
// The cache keys are SHA-256 digests (never a jti, a thumbprint or an issuer in clear). A
// token's key is scoped by its verified tenant and issuer: one issuer string may be registered
// by several tenants (trusted issuers have no domain-ownership check), so a tenant can spend
// only its own tenant's jtis.

// The DPoP Authorization scheme and proof header (a bearer token uses the scheme "Bearer").
const (
	SchemeDPoP = "DPoP"
	DPoPHeader = "DPoP"
)

// SingleUseAfter is the longest lifetime (exp - iat) of an unbound token that stays reusable
// under ReplayPolicy.SingleUse.
const SingleUseAfter = 60 * time.Second

// MaxJTIBytes bounds a token's jti.
const MaxJTIBytes = 256

// Replay and binding reasons (audited as workload_identity_<reason>).
var (
	ErrReplayed           error = &VerifyError{Reason: "replayed"}
	ErrJTIRequired        error = &VerifyError{Reason: "jti_required"}
	ErrReplayUnavailable  error = &VerifyError{Reason: "replay_unavailable"}
	ErrDPoPRequired       error = &VerifyError{Reason: "dpop_required"}
	ErrDPoPUnavailable    error = &VerifyError{Reason: "dpop_unavailable"}
	ErrDPoPUnbound        error = &VerifyError{Reason: "dpop_unbound"}
	ErrDPoPInvalid        error = &VerifyError{Reason: "dpop_invalid"}
	ErrDPoPReplayed       error = &VerifyError{Reason: "dpop_replayed"}
	ErrBindingUnsupported error = &VerifyError{Reason: "binding_unsupported"}
)

// ReplayCache records one-time values across every replica of a gateway
// (internal/shared/wim/replay keeps them in Valkey).
type ReplayCache interface {
	// Claim records key for ttl and reports whether it was not recorded before; an error means
	// the cache could not answer.
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// ReplayPolicy is a verifier's replay configuration (SetReplay).
type ReplayPolicy struct {
	// Cache holds the proof and token jtis; required.
	Cache ReplayCache
	// SingleUse makes an unbound token living longer than SingleUseAfter single use.
	SingleUse bool
}

// Presentation is one HTTP request's JWT credential.
type Presentation struct {
	// Scheme is the Authorization scheme (Bearer or DPoP, any case).
	Scheme string
	Token  string
	// Proofs are every DPoP header value of the request.
	Proofs []string
	// Method and URL are the request's method and URI (scheme://host/path) the proof must name.
	Method string
	URL    string
}

// SetReplay installs the replay policy once, before the verifier serves. A nil cache or a
// second call is ErrPolicy. Without one, DPoP is refused and bearer tokens stay reusable.
func (v *Verifier) SetReplay(p ReplayPolicy) error {
	if v == nil || p.Cache == nil {
		return ErrPolicy
	}
	if !v.replay.CompareAndSwap(nil, &p) {
		return ErrPolicy
	}
	return nil
}

// VerifyJWT verifies a bearer JWT: VerifyPresented with scheme Bearer and no proof.
func (v *Verifier) VerifyJWT(token string) (Identity, error) {
	return v.VerifyPresented(context.Background(), Presentation{Scheme: "Bearer", Token: token})
}

// VerifyPresented verifies a JWT as presented on one request (see the rules above). Any
// failure is a *VerifyError (fail closed).
func (v *Verifier) VerifyPresented(ctx context.Context, p Presentation) (Identity, error) {
	dpop := strings.EqualFold(p.Scheme, SchemeDPoP)
	if !dpop && !strings.EqualFold(p.Scheme, "Bearer") {
		return Identity{}, ErrStaticKey
	}
	if !dpop && len(p.Proofs) > 0 {
		return Identity{}, ErrDPoPInvalid
	}
	id, err := v.verifyJWT(p.Token)
	if err != nil {
		return Identity{}, err
	}
	jti, jkt, err := tokenBinding(p.Token)
	if err != nil {
		return Identity{}, err
	}
	policy := v.replay.Load()
	switch {
	case dpop && jkt == "":
		return Identity{}, ErrDPoPUnbound
	case !dpop && jkt != "":
		return Identity{}, ErrDPoPRequired
	case dpop && policy == nil:
		return Identity{}, ErrDPoPUnavailable
	case dpop:
		if err = v.checkProof(ctx, policy, p, jkt); err != nil {
			return Identity{}, err
		}
		return id, nil
	case policy == nil || !policy.SingleUse || id.ExpiresAt.Sub(id.IssuedAt) <= SingleUseAfter:
		return id, nil
	case jti == "":
		return Identity{}, ErrJTIRequired
	}
	scope := id.Workload.TenantID + "\x00" + id.Issuer
	fresh, err := policy.Cache.Claim(ctx, replayKey(replayKindJWT, scope, jti), id.ExpiresAt.Sub(v.policy.Now())+MaxClockSkew)
	if err != nil {
		return Identity{}, ErrReplayUnavailable
	}
	if !fresh {
		return Identity{}, ErrReplayed
	}
	return id, nil
}

// checkProof verifies the request's one proof for the bound token and spends its jti.
func (v *Verifier) checkProof(ctx context.Context, policy *ReplayPolicy, p Presentation, jkt string) error {
	if len(p.Proofs) != 1 {
		return ErrDPoPInvalid
	}
	now := v.policy.Now()
	jti, issuedAt, err := verifyProof(p.Proofs[0], p.Token, jkt, p.Method, p.URL, now, v.policy.ClockSkew)
	if err != nil {
		return err
	}
	fresh, err := policy.Cache.Claim(ctx, replayKey(replayKindProof, jkt, jti), issuedAt.Add(DPoPProofMaxAge+MaxClockSkew).Sub(now))
	if err != nil {
		return ErrReplayUnavailable
	}
	if !fresh {
		return ErrDPoPReplayed
	}
	return nil
}

// Replay key kinds: a token's jti under its tenant and issuer, a proof's jti under its key.
const (
	replayKindJWT   = "tok"
	replayKindProof = "dpop"
)

// replayKey is kind:hex(SHA-256(scope NUL jti)).
func replayKey(kind, scope, jti string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + jti))
	return kind + ":" + hex.EncodeToString(sum[:])
}

// tokenBinding reads a verified token's jti (empty unless a string of 1 to MaxJTIBytes UTF-8
// bytes) and its cnf: absent is unbound, exactly {"jkt": <SHA-256 JWK thumbprint>} is
// DPoP-bound, any other object is ErrBindingUnsupported, anything else ErrMalformed.
func tokenBinding(token string) (string, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", ErrMalformed
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", ErrMalformed
	}
	var claims struct {
		JTI json.RawMessage `json:"jti"`
		Cnf json.RawMessage `json:"cnf"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return "", "", ErrMalformed
	}
	jti := ""
	var value string
	if json.Unmarshal(claims.JTI, &value) == nil && value != "" && len(value) <= MaxJTIBytes && utf8.ValidString(value) {
		jti = value
	}
	if len(claims.Cnf) == 0 {
		return jti, "", nil
	}
	var cnf map[string]json.RawMessage
	if json.Unmarshal(claims.Cnf, &cnf) != nil || cnf == nil {
		return "", "", ErrMalformed
	}
	member, ok := cnf["jkt"]
	if !ok || len(cnf) != 1 {
		return "", "", ErrBindingUnsupported
	}
	var jkt string
	if json.Unmarshal(member, &jkt) != nil || !validThumbprint(jkt) {
		return "", "", ErrMalformed
	}
	return jti, jkt, nil
}

// validThumbprint accepts an unpadded base64url SHA-256 digest (43 characters).
func validThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == sha256.Size
}
