package googleregistry

// the RS256 JWT a service account signs for the OAuth 2.0 JWT bearer grant (standard library only): a
// header naming the key id, the claims iss, scope (read-only), aud (the token URL), iat and exp, each part base64url
// without padding, signed with RSASSA-PKCS1-v1_5 over SHA-256 of "header.claims". No sub: no delegation.

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const (
	// TokenURL is the only token endpoint (the key file's token_uri is never used).
	TokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- public OAuth endpoint URL, not a credential
	// Scope is the read-only scope of the Agent Registry API.
	Scope = "https://www.googleapis.com/auth/agentregistry.read-only"
	// JWTLifetime is exp - iat.
	JWTLifetime = time.Hour
)

// clockSkew backdates iat (the x/oauth2 jws convention).
const clockSkew = 10 * time.Second

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss   string `json:"iss"`
	Scope string `json:"scope"`
	Aud   string `json:"aud"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

// Assertion builds signed JWT for sa with iat = now - 10 s.
func Assertion(sa ServiceAccount, now time.Time) (string, error) {
	if sa.key == nil {
		return "", shadow.ErrAuthenticationRequired
	}
	iat := now.Add(-clockSkew).Unix()
	header, err := json.Marshal(jwtHeader{Alg: "RS256", Typ: "JWT", Kid: sa.PrivateKeyID})
	if err != nil {
		return "", shadow.ErrAuthenticationRequired
	}
	claims, err := json.Marshal(jwtClaims{Iss: sa.ClientEmail, Scope: Scope, Aud: TokenURL, Iat: iat,
		Exp: iat + int64(JWTLifetime/time.Second)})
	if err != nil {
		return "", shadow.ErrAuthenticationRequired
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(nil, sa.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", shadow.ErrAuthenticationRequired
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}
