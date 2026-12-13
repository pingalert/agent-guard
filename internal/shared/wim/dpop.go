package wim

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
)

// DPoP proofs (RFC 9449), checked with the standard library and the OIDC adapter's
// JWKS verifier (jwks), no JOSE library. A proof is a compact JWS whose header has typ
// dpop+jwt, a public jwk (no private member) and no crit, signed by that jwk under an alg of
// dpopAlgs; its claims name a jti of 16 to MaxJTIBytes bytes, the request's method (htm) and URI
// (htu: scheme, host and path, the query and fragment ignored, default ports dropped), an
// iat no older than DPoPProofMaxAge and not later than the verifier's clock skew, and the
// access token's SHA-256 (ath). The jwk's RFC 7638 thumbprint must be the token's cnf.jkt.
// Server nonces (RFC 9449 section 8) are not used: the iat window and the replay cache bound
// a proof instead.

// DPoPProofMaxAge is how old a proof's iat may be.
const DPoPProofMaxAge = 60 * time.Second

// MaxProofBytes bounds a presented proof before any parsing.
const MaxProofBytes = 8192

// minProofJTIBytes is the shortest proof jti (RFC 9449: at least 96 bits of randomness).
const minProofJTIBytes = 16

// dpopAlgs are the algorithms a proof may use: the common DPoP client algorithms among those jwks
// verifies (RS384 and RS512 are not offered).
var dpopAlgs = map[string]bool{"ES256": true, "ES384": true, "RS256": true}

// privateJWKMembers are the members that make a JWK a private (or symmetric) key.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// verifyProof checks one proof for accessToken bound to jkt, presented with method at
// requestURL, at now; it returns the proof's jti and iat. Every failure is ErrDPoPInvalid.
func verifyProof(proof, accessToken, jkt, method, requestURL string, now time.Time, skew time.Duration) (string, time.Time, error) {
	if proof == "" || len(proof) > MaxProofBytes {
		return "", time.Time{}, ErrDPoPInvalid
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", time.Time{}, ErrDPoPInvalid
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", time.Time{}, ErrDPoPInvalid
	}
	var header struct {
		Typ  string          `json:"typ"`
		Alg  string          `json:"alg"`
		JWK  json.RawMessage `json:"jwk"`
		Crit json.RawMessage `json:"crit"`
	}
	if json.Unmarshal(rawHeader, &header) != nil || header.Typ != "dpop+jwt" || len(header.Crit) > 0 {
		return "", time.Time{}, ErrDPoPInvalid
	}
	thumbprint, keys, ok := proofKey(header.JWK)
	if !ok || thumbprint != jkt {
		return "", time.Time{}, ErrDPoPInvalid
	}
	if keys.Verify(header.Alg, "", parts[0]+"."+parts[1], parts[2], jwks.VerifyOptions{AllowMissingKid: true, Algs: dpopAlgs}) != nil {
		return "", time.Time{}, ErrDPoPInvalid
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", time.Time{}, ErrDPoPInvalid
	}
	var claims struct {
		JTI *string      `json:"jti"`
		HTM *string      `json:"htm"`
		HTU *string      `json:"htu"`
		IAT *json.Number `json:"iat"`
		ATH *string      `json:"ath"`
	}
	decoder := json.NewDecoder(bytes.NewReader(rawClaims))
	decoder.UseNumber()
	if decoder.Decode(&claims) != nil || claims.JTI == nil || claims.HTM == nil || claims.HTU == nil || claims.ATH == nil {
		return "", time.Time{}, ErrDPoPInvalid
	}
	if len(*claims.JTI) < minProofJTIBytes || len(*claims.JTI) > MaxJTIBytes || *claims.HTM != method || !sameTarget(*claims.HTU, requestURL) {
		return "", time.Time{}, ErrDPoPInvalid
	}
	issuedAt, ok := numericDate(claims.IAT)
	if !ok || issuedAt.After(now.Add(skew)) || now.Sub(issuedAt) > DPoPProofMaxAge {
		return "", time.Time{}, ErrDPoPInvalid
	}
	digest := sha256.Sum256([]byte(accessToken))
	if *claims.ATH != base64.RawURLEncoding.EncodeToString(digest[:]) {
		return "", time.Time{}, ErrDPoPInvalid
	}
	return *claims.JTI, issuedAt, nil
}

// proofKey reads a proof's jwk: a public EC (P-256, P-384) or RSA (at least 2048 bits) key
// that jwks accepts. It returns the key's RFC 7638 thumbprint and the one-key set.
func proofKey(raw json.RawMessage) (string, jwks.Set, bool) {
	var members map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &members) != nil || members == nil {
		return "", jwks.Set{}, false
	}
	for _, private := range privateJWKMembers {
		if _, ok := members[private]; ok {
			return "", jwks.Set{}, false
		}
	}
	var key struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		N   string `json:"n"`
		E   string `json:"e"`
	}
	if json.Unmarshal(raw, &key) != nil {
		return "", jwks.Set{}, false
	}
	var canonical []byte
	var err error
	switch key.Kty {
	case "EC":
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{key.Crv, key.Kty, key.X, key.Y})
	case "RSA":
		canonical, err = json.Marshal(struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}{key.E, key.Kty, key.N})
	default:
		return "", jwks.Set{}, false
	}
	if err != nil {
		return "", jwks.Set{}, false
	}
	doc := append(append([]byte(`{"keys":[`), raw...), ']', '}')
	keys, err := jwks.Parse(doc, 1)
	if err != nil {
		return "", jwks.Set{}, false
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), keys, true
}

// sameTarget reports whether a proof's htu names the request URI: equal scheme and host (case
// folded, the default port of the scheme dropped) and equal escaped path ("" is "/"); the
// htu's query and fragment are ignored.
func sameTarget(htu, requestURL string) bool {
	claim, err := url.Parse(htu)
	if err != nil || claim.Opaque != "" || claim.User != nil || claim.Host == "" {
		return false
	}
	request, err := url.Parse(requestURL)
	if err != nil || request.Host == "" {
		return false
	}
	return origin(claim) == origin(request) && targetPath(claim) == targetPath(request)
}

func origin(u *url.URL) string {
	scheme := u.Scheme // url.Parse lowercases it
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

func targetPath(u *url.URL) string {
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}
