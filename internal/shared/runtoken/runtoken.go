// Package runtoken is the holder-bound run token: a compact JWS (RFC 7515)
// signed ES256 (ECDSA P-256 with SHA-256, RFC 7518 section 3.4) that control-api issues when it starts
// a run and the gateways verify, so a run id stops being the caller's word.
//
//	header  {"alg":"ES256","kid":"es256:<32 hex>","typ":"agp-run+jwt"}
//	claims  {"iss":"agp-control-api","aud":"agp-gateway","sub":<run>,"tid":<tenant>,"aid":<agent>,
//	         "avid":<agent version>,"jti":<UUIDv7>,"iat":<s>,"exp":<s>,"cnf":{"spiffe_id":<agent SVID>}}
//
// cnf.spiffe_id is spiffe://<trust domain>/tenant/<tid>/agent/<aid>: a gateway accepts the token only
// from the caller whose verified SVID has exactly that SPIFFE ID (holder binding), so a token that
// leaks is useless without that agent's workload credential. exp is at most the run lease after
// started_at (control-api) and never more than MaxLifetime after iat. The signing key is a dedicated
// software key (P-256 PKCS #8, mounted like the verdict key); its public halves are a keyring, so a
// rotation keeps tokens of the retired key verifying until they expire. KMS custody is.
//
// Only the standard library signs and verifies. Every member of the header, the claims and cnf is
// required, none may repeat or be null, and no other member is accepted; numbers are whole seconds.
// No error carries token, claim or key text.
package runtoken

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"
)

// The token's fixed values.
const (
	// Header is the request header that carries the token to a gateway (one value).
	Header = "X-Ent-Run-Token"
	// Algorithm, Type, IssuerName and Audience are the only header alg and typ and claims iss and aud.
	Algorithm  = "ES256"
	Type       = "agp-run+jwt"
	IssuerName = "agp-control-api"
	Audience   = "agp-gateway"
	// MaxBytes bounds a token (its header value included).
	MaxBytes = 4096
	// MaxLifetime bounds exp - iat: the longest run lease (CONTROL_API_RUN_LEASE, at most 24h).
	MaxLifetime = 24 * time.Hour
	// ClockSkew is the tolerance on iat (not in the future beyond it) and exp (expired at exp + skew).
	ClockSkew = 30 * time.Second
	// MaxKeys bounds the keyring.
	MaxKeys = 16
)

var (
	// ErrInvalid is every token that does not verify, other than an authentic expired one.
	ErrInvalid = errors.New("runtoken: invalid run token")
	// ErrExpired is an authentic token whose exp (plus ClockSkew) has passed; Issue returns it for an
	// expiry that is not in the future.
	ErrExpired = errors.New("runtoken: run token expired")
)

// Subject is what a token vouches for: the run, its version, its agent and its tenant (lowercase UUIDv7s).
type Subject struct {
	TenantID       string
	AgentID        string
	AgentVersionID string
	RunID          string
}

// Claims are an issued or verified token's claims.
type Claims struct {
	Subject
	// SPIFFEID is cnf.spiffe_id: the agent SVID the token is bound to.
	SPIFFEID  string
	ID        string // jti
	IssuedAt  time.Time
	ExpiresAt time.Time
	KeyID     string
}

var keyIDPattern = regexp.MustCompile(`^es256:[0-9a-f]{32}$`)

// members decodes raw as one JSON object whose member names are all in required or optional, with every
// required name present and none repeated, and nothing after the object; ok is false otherwise. Each
// value is returned raw: text, seconds and members refuse a null where they read one.
func members(raw []byte, required, optional []string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage, len(required)+len(optional))
	for dec.More() {
		tok, err := dec.Token()
		name, isName := tok.(string)
		if err != nil || !isName || !(slices.Contains(required, name) || slices.Contains(optional, name)) {
			return nil, false
		}
		if _, dup := out[name]; dup {
			return nil, false
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, false
		}
		out[name] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	for _, name := range required {
		if _, ok := out[name]; !ok {
			return nil, false
		}
	}
	return out, true
}

// text is a JSON string member's value.
func text(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

// seconds is a NumericDate member as whole seconds: a JSON number that decodes into an int64 (a
// fraction, an exponent or a string does not).
func seconds(raw json.RawMessage) (time.Time, bool) {
	var n int64
	if len(raw) == 0 || raw[0] == '"' || json.Unmarshal(raw, &n) != nil {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}
