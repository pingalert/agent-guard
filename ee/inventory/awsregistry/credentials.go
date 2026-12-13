package awsregistry

// the credential the SecretProvider holds for an aws_agent_registry connector (by auth_ref, read at each
// pull, never cached): strict JSON {"access_key_id", "secret_access_key", "session_token"?}. A temporary (ASIA) key
// needs its session token. Every failure is shadow.ErrAuthenticationRequired and carries nothing of the value.

import (
	"bytes"
	"encoding/json"
	"regexp"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const maxCredentialBytes = 8 << 10

var (
	accessKeyID     = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16}$`)
	secretAccessKey = regexp.MustCompile(`^[A-Za-z0-9/+=]{40}$`)
)

// Credentials is one AWS key pair, with the session token of a temporary key. It lives in memory for one pull.
type Credentials struct{ AccessKeyID, SecretAccessKey, SessionToken string }

// ParseCredentials applies. Errors are shadow.ErrAuthenticationRequired only.
func ParseCredentials(raw []byte) (Credentials, error) {
	if len(raw) > maxCredentialBytes {
		return Credentials{}, shadow.ErrAuthenticationRequired
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return Credentials{}, shadow.ErrAuthenticationRequired
	}
	var fields map[string]json.RawMessage
	if shadow.DecodeStrict(raw, &fields) != nil || fields == nil {
		return Credentials{}, shadow.ErrAuthenticationRequired
	}
	var c Credentials
	for key, value := range fields {
		var into *string
		switch key {
		case "access_key_id":
			into = &c.AccessKeyID
		case "secret_access_key":
			into = &c.SecretAccessKey
		case "session_token":
			into = &c.SessionToken
		default:
			return Credentials{}, shadow.ErrAuthenticationRequired
		}
		if trimmed := bytes.TrimSpace(value); len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, into) != nil {
			return Credentials{}, shadow.ErrAuthenticationRequired
		}
	}
	_, hasToken := fields["session_token"]
	if !accessKeyID.MatchString(c.AccessKeyID) || !secretAccessKey.MatchString(c.SecretAccessKey) ||
		(hasToken && !validToken(c.SessionToken)) {
		return Credentials{}, shadow.ErrAuthenticationRequired // a malformed key pair or token
	}
	if c.AccessKeyID[:4] == "ASIA" && c.SessionToken == "" {
		return Credentials{}, shadow.ErrAuthenticationRequired // a temporary key is useless without its session token
	}
	return c, nil
}

// validToken: 1 to 4096 bytes of printable ASCII without space.
func validToken(s string) bool {
	if len(s) < 1 || len(s) > 4096 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
