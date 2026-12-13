// Package ssf is the Shared Signals Framework receiver: the push endpoint
// (RFC 8935) through which a tenant's trusted issuer revokes the agents it identifies.
//
// A Security Event Token (RFC 8417) is accepted only when:
//   - it is a compact JWS whose typ is secevent+jwt, with no crit header, alg RS256, RS384, RS512,
//     ES256 or ES384 and a kid;
//   - it carries iss, exactly one aud, iat (not more than ClockSkew ahead, not older than MaxAge),
//     a jti and an events claim with exactly one event;
//   - (iss, aud) selects a registration of the trusted-issuer directory (the pair is unique across
//     tenants, governance 0041), and the signature verifies under that registration's JWKS with the
//     OIDC adapter's stdlib verifier (jwks), checked last.
//
// The tenant is always the registration's. The subject is the SET's sub_id (SSF 1.0), or the event's
// subject member when sub_id is absent, in the iss_sub format with the registration's own issuer (or a
// complex subject whose user is such); its sub is mapped to an agent through the registration's
// subjects. A revoking event (Revokes) on a mapped agent engages an agent-scope kill through the kill
// service as ReceiverPrincipal, under an idempotency key derived from the registration and the SET's
// signed part (Key), unless the agent already holds a live kill of the receiver. Nothing here
// restores: account-enabled and every other event is ignored, and a kill engaged here is re-enabled
// only through kill recovery (maker-checked).
package ssf

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds of one SET.
const (
	// MaxBody is the largest request body (the compact SET) the receiver reads.
	MaxBody = 16 << 10
	// MaxJTI is the longest jti, in bytes.
	MaxJTI = 256
	// MaxSubject is the longest sub of a subject identifier, in bytes (the registration's own bound).
	MaxSubject = 256
	// ClockSkew is how far ahead of the receiver's clock iat may be.
	ClockSkew = 60 * time.Second
	// MaxAge is how old a SET may be (iat): an older one is refused, so a stale signal never acts on
	// a subject the registration has since mapped to another agent.
	MaxAge = 24 * time.Hour
)

// Event types (OpenID CAEP 1.0, RISC 1.0, SSF 1.0).
const (
	EventSessionRevoked       = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventCredentialChange     = "https://schemas.openid.net/secevent/caep/event-type/credential-change" // #nosec G101 -- an event type URI, not a credential
	EventAccountDisabled      = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	EventAccountPurged        = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
	EventCredentialCompromise = "https://schemas.openid.net/secevent/risc/event-type/credential-compromise" // #nosec G101 -- an event type URI, not a credential
	EventSessionsRevoked      = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"
	EventAccountEnabled       = "https://schemas.openid.net/secevent/risc/event-type/account-enabled"
	EventVerification         = "https://schemas.openid.net/secevent/ssf/event-type/verification"
)

// revoking maps each event type that revokes to its short name (the receipt's event and, after
// "ssf:", the kill's reason). credential-change revokes only for change_type revoke or delete.
var revoking = map[string]string{ // #nosec G101 -- event type URIs and their short names, not credentials
	EventSessionRevoked:       "caep.session-revoked",
	EventCredentialChange:     "caep.credential-change",
	EventAccountDisabled:      "risc.account-disabled",
	EventAccountPurged:        "risc.account-purged",
	EventCredentialCompromise: "risc.credential-compromise",
	EventSessionsRevoked:      "risc.sessions-revoked",
}

// known names the event types the receiver recognises but never acts on; any other type is "other".
var known = map[string]string{
	EventAccountEnabled: "risc.account-enabled",
	EventVerification:   "ssf.verification",
}

// algs are the accepted signature algorithms (the trusted-issuer verifier's).
var algs = map[string]bool{"RS256": true, "RS384": true, "RS512": true, "ES256": true, "ES384": true}

// setTypes are the accepted typ header values (RFC 8417 section 2.3; the "application/" prefix may be
// left out, RFC 7515). An access token's typ is never one of them, and the trusted-issuer verifier
// refuses these, so neither token is accepted as the other.
var setTypes = map[string]bool{"secevent+jwt": true, "application/secevent+jwt": true}

// SET is a parsed Security Event Token whose signature is not yet verified.
type SET struct {
	raw          string
	signingInput string
	signature    string
	alg, kid     string
	Issuer       string
	Audience     string
	JTI          string
	IssuedAt     time.Time
	// EventType is the one event's type URI; event is its body.
	EventType string
	event     json.RawMessage
	subID     json.RawMessage
}

type header struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  *string         `json:"typ"`
	Crit json.RawMessage `json:"crit"`
}

type claims struct {
	Issuer   *string         `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	IssuedAt json.RawMessage `json:"iat"`
	JTI      *string         `json:"jti"`
	Events   json.RawMessage `json:"events"`
	SubID    json.RawMessage `json:"sub_id"`
}

// Parse reads a compact SET. It checks shape only: errMalformed, errType, errAlg or errClaims.
func Parse(raw string) (SET, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return SET{}, errMalformed
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return SET{}, errMalformed
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return SET{}, errMalformed
	}
	var h header
	if json.Unmarshal(headerJSON, &h) != nil {
		return SET{}, errMalformed
	}
	if h.Typ == nil || !setTypes[strings.ToLower(*h.Typ)] {
		return SET{}, errType
	}
	if len(h.Crit) != 0 {
		return SET{}, errMalformed
	}
	if !algs[h.Alg] || h.Kid == "" || len(h.Kid) > 256 {
		return SET{}, errAlg
	}
	var c claims
	if json.Unmarshal(claimsJSON, &c) != nil {
		return SET{}, errClaims
	}
	if c.Issuer == nil || *c.Issuer == "" || c.JTI == nil || *c.JTI == "" || len(*c.JTI) > MaxJTI || !utf8.ValidString(*c.JTI) {
		return SET{}, errClaims
	}
	audience, ok := singleAudience(c.Audience)
	if !ok {
		return SET{}, errClaims
	}
	issuedAt, ok := numericDate(c.IssuedAt)
	if !ok {
		return SET{}, errClaims
	}
	var events map[string]json.RawMessage
	if json.Unmarshal(c.Events, &events) != nil || len(events) != 1 {
		return SET{}, errClaims
	}
	s := SET{raw: raw, signingInput: parts[0] + "." + parts[1], signature: parts[2], alg: h.Alg, kid: h.Kid,
		Issuer: *c.Issuer, Audience: audience, JTI: *c.JTI, IssuedAt: issuedAt, subID: c.SubID}
	for eventType, body := range events {
		var members map[string]json.RawMessage
		if eventType == "" || json.Unmarshal(body, &members) != nil || members == nil {
			return SET{}, errClaims
		}
		s.EventType, s.event = eventType, body
	}
	return s, nil
}

// fresh reports whether iat lies within [now - MaxAge, now + ClockSkew].
func (s SET) fresh(now time.Time) bool {
	return !s.IssuedAt.After(now.Add(ClockSkew)) && !s.IssuedAt.Before(now.Add(-MaxAge))
}

// Classify names the SET's event (its short name, or "other") and reports whether it revokes.
func (s SET) Classify() (event string, revokes bool) {
	if s.EventType == EventCredentialChange {
		var change struct {
			ChangeType string `json:"change_type"`
		}
		_ = json.Unmarshal(s.event, &change)
		return revoking[EventCredentialChange], change.ChangeType == "revoke" || change.ChangeType == "delete"
	}
	if name, ok := revoking[s.EventType]; ok {
		return name, true
	}
	if name, ok := known[s.EventType]; ok {
		return name, false
	}
	return "other", false
}

// Subject returns the sub the SET names for issuer: present is false when neither sub_id nor the
// event's subject member is there; value is empty when the subject is in another format or of another
// issuer (unmappable).
func (s SET) Subject(issuer string) (value string, present bool) {
	raw := s.subID
	if len(raw) == 0 || string(raw) == "null" {
		var members struct {
			Subject json.RawMessage `json:"subject"`
		}
		_ = json.Unmarshal(s.event, &members)
		raw = members.Subject
	}
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	return issSub(raw, issuer, true), true
}

type subjectIdentifier struct {
	Format string          `json:"format"`
	Iss    *string         `json:"iss"`
	Sub    *string         `json:"sub"`
	User   json.RawMessage `json:"user"`
}

// issSub reads an iss_sub subject identifier (RFC 9493) of issuer, or, when complex is allowed, a
// complex subject (SSF 1.0) whose user member is one.
func issSub(raw json.RawMessage, issuer string, complex bool) string {
	var id subjectIdentifier
	if json.Unmarshal(raw, &id) != nil {
		return ""
	}
	switch {
	case id.Format == "iss_sub":
		if id.Iss == nil || *id.Iss != issuer || id.Sub == nil || *id.Sub == "" || len(*id.Sub) > MaxSubject || !utf8.ValidString(*id.Sub) {
			return ""
		}
		return *id.Sub
	case id.Format == "complex" && complex && len(id.User) > 0:
		return issSub(id.User, issuer, false)
	}
	return ""
}

// Key is the kill's idempotency key for one SET of one registration: "ssf:" and the hex SHA-256 of the
// registration id and the SET's signed part (header.claims), which no one but the issuer can change, so
// no client can take the key first; a retry (RFC 8935), a replay and a re-encoded or re-signed copy of the
// same SET (the signature segment is malleable) find the kill it engaged.
func Key(registrationID, signingInput string) string {
	sum := sha256.Sum256([]byte("ent-harness/ssf/kill/v1:" + registrationID + ":" + signingInput))
	return "ssf:" + hex.EncodeToString(sum[:])
}

// digest is the hex SHA-256 of a value the receipt names but never stores (jti, registration id, the SET's
// signed part).
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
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

// numericDate reads a positive NumericDate, a JSON number of whole or fractional seconds (a quoted
// number is not one).
func numericDate(raw json.RawMessage) (time.Time, bool) {
	var n json.Number
	if len(raw) == 0 || raw[0] == '"' || json.Unmarshal(raw, &n) != nil {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || f <= 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0).UTC(), true
}
