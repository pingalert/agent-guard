package oidc

import (
	"errors"
	"strings"
)

// defaultScopes are always requested, in this order. Many IdPs put name, preferred_username and
// email into the ID token only when profile and email are requested.
var defaultScopes = []string{"openid", "profile", "email"}

const (
	maxExtraScopes   = 8
	maxExtraScopeLen = 64
)

var (
	errExtraScopeInvalid  = errors.New("each extra scope must be 1 to 64 printable ASCII characters other than space, comma, double quote and backslash")
	errExtraScopeCount    = errors.New("at most 8 extra scopes")
	errExtraScopeDefault  = errors.New("openid, profile and email are always requested: list only extra scopes")
	errExtraScopeRepeated = errors.New("an extra scope is listed twice")
)

// ParseExtraScopes reads a comma-separated list of scopes to request after openid profile email
// (CONTROL_API_OIDC_EXTRA_SCOPES), for example "groups". "" is no extra scope. Each scope is 1 to
// 64 characters of RFC 6749's scope-token set without the comma; at most 8; none of the three
// defaults, in any case; none twice.
func ParseExtraScopes(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	scopes := strings.Split(raw, ",")
	if err := checkExtraScopes(scopes); err != nil {
		return nil, err
	}
	return scopes, nil
}

func checkExtraScopes(scopes []string) error {
	if len(scopes) > maxExtraScopes {
		return errExtraScopeCount
	}
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		if scope == "" || len(scope) > maxExtraScopeLen || strings.IndexFunc(scope, notScopeChar) >= 0 {
			return errExtraScopeInvalid
		}
		for _, standard := range defaultScopes {
			if strings.EqualFold(scope, standard) {
				return errExtraScopeDefault
			}
		}
		if seen[scope] {
			return errExtraScopeRepeated
		}
		seen[scope] = true
	}
	return nil
}

// notScopeChar is a rune outside RFC 6749's scope-token set (%x21 / %x23-5B / %x5D-7E), or the
// list separator.
func notScopeChar(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '\\' || r == ',' }
