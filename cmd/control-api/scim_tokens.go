package main

// SCIM bearer tokens minted, listed and revoked through the API (scim.NewTokenHandler), and the
// token table behind the SCIM bearer lookup (scim.go). Both need CONTROL_API_SCIM=enabled.

import (
	"net/http"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// scimBaseURL is the SCIM base URL a created token's answer names: CONTROL_API_SCIM_BASE_URL, else
// CONTROL_API_PUBLIC_BASE_URL + "/scim/v2" when that is itself a valid https base URL, else "" (omitted).
func scimBaseURL(c config) string {
	if c.scimBaseURL != "" {
		return c.scimBaseURL
	}
	if c.publicBase != "" {
		if u := strings.TrimRight(c.publicBase, "/") + "/scim/v2"; scimBaseURLValid(u) {
			return u
		}
	}
	return ""
}

// scimTokenHandler is nil (every token route 503) unless SCIM is enabled and a database is configured.
func (d *deps) scimTokenHandler() http.Handler {
	if !d.cfg.scimEnabled || d.db == nil {
		return nil
	}
	return scim.NewTokenHandler(scim.NewTokenService(d.db, scim.TokenConfig{BaseURL: scimBaseURL(d.cfg)}))
}

// scimTokenResolver is the bearer lookup's table: the test override, else the Postgres token store.
func (d *deps) scimTokenResolver() scimTokenResolver {
	if d.scimTokens != nil {
		return d.scimTokens
	}
	return scim.NewTokenStore(d.db)
}
