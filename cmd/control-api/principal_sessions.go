package main

// Admin session routes (console P0-2, P0-3): GET /v1/principals/{id}/sessions and POST
// /v1/principals/{id}/sessions/revoke are identity.NewPrincipalSessionsHandler (session.manage), mounted by
// mountShared behind the human chain. {id} is the SCIM principal id the directory lists (GET /v1/principals). Login
// sessions are kept under the principal the login path minted from the OIDC issuer and the IdP subject, never the
// SCIM id, so principalLogin resolves one to the other exactly as the SCIM deprovision does (loginResolver,
// scim.go): the tenant's SCIM user, then its external id as the subject.

import (
	"context"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// principalLogin is the admin routes' identity.PrincipalResolver over the SCIM directory (d.scimStore in tests)
// and, when an OIDC issuer is configured, loginResolver.
func (d *deps) principalLogin() identity.PrincipalResolver {
	var store scim.PrincipalStore = scim.NewPostgresStore(d.db)
	if d.scimStore != nil {
		store = d.scimStore
	}
	var logins scim.LoginResolver
	if d.cfg.oidcIssuer != "" {
		logins = d.loginResolver()
	}
	return resolvePrincipalLogin(store, logins)
}

// resolvePrincipalLogin resolves id, read tenant-bound from store, to its login principal: not found for an
// unknown id, another tenant's principal or a group; identity.ErrSessionsUnresolvable (412) when no OIDC issuer is
// configured (logins nil) or the user has no external id, so the lookup cannot run; found with no login when the
// lookup ran and no login was ever recorded; ErrUnavailable when a store fails.
func resolvePrincipalLogin(store scim.PrincipalStore, logins scim.LoginResolver) identity.PrincipalResolver {
	return func(ctx context.Context, tenantID, id string) (string, bool, error) {
		principal, err := store.Get(ctx, tenantID, id)
		if errors.Is(err, scim.ErrNotFound) {
			return "", false, nil
		}
		if err != nil {
			return "", false, identity.ErrUnavailable
		}
		if principal.TenantID != tenantID || principal.Kind != "user" {
			return "", false, nil
		}
		if logins == nil || principal.ExternalID == "" {
			return "", false, identity.ErrSessionsUnresolvable
		}
		login, err := logins.LoginPrincipal(ctx, tenantID, principal.ExternalID)
		if err != nil {
			return "", false, identity.ErrUnavailable
		}
		return login, true, nil
	}
}
