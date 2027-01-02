package main

// The console's identity reads: GET /v1/identity/provider (identity.NewProviderHandler) and GET
// /v1/identity/people/{id} (directory.NewPersonHandler), both entitlement.manage, mounted by mountShared behind the
// human chain.

import (
	"context"
	"log/slog"
	"net/url"

	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// identityProvider is what GET /v1/identity/provider reports: the configured OIDC issuer and client ID (the only
// sign-in protocol control-api composes), the bootstrap admin group, SCIM and its base URL, the health facts of the
// session store and the checks of the shared identity health. The client secret file is never passed on, nor an
// issuer that carries user info.
func (d *deps) identityProvider() identity.ProviderConfig {
	cfg := identity.ProviderConfig{BootstrapAdminGroup: d.cfg.bootstrapAdminGroup, SCIMEnabled: d.cfg.scimEnabled,
		Store: d.sessions, Health: d.identityHealth()}
	if d.cfg.oidcConfigured() {
		cfg.Protocol, cfg.ClientID = identity.ProtocolOIDC, d.cfg.oidcClientID
		// The issuer only when it is a URL without user info: a credential written into it is never reported.
		if u, err := url.Parse(d.cfg.oidcIssuer); err == nil && u.User == nil {
			cfg.Issuer = d.cfg.oidcIssuer
		}
	}
	if d.cfg.scimEnabled {
		cfg.SCIMBaseURL = scimBaseURL(d.cfg)
	}
	return cfg
}

// personReader is the person read's directory: a test's override, else the principals table over db.
func (d *deps) personReader() directory.PersonReader {
	if d.people != nil {
		return d.people
	}
	return directory.NewService(d.db)
}

// mappedRole applies the current role mapping to a person's group display names: a member of the bootstrap admin
// group is admin first (basis bootstrap_group), then the session path's own resolver (basis mapping), else no role
// (basis none). A resolver failure is 503 and logs role_mapping.unavailable without ids, as the session path does.
func (d *deps) mappedRole() directory.MappedRole {
	resolver := d.roleResolver()
	group := d.cfg.bootstrapAdminGroup
	return func(ctx context.Context, tenantID string, names []string) (string, string, error) {
		if rolemap.IsBootstrapAdmin(names, group) {
			return rolemap.AdminRole, directory.BasisBootstrapGroup, nil
		}
		role, ok, err := resolver.Resolve(ctx, tenantID, names)
		if err != nil {
			slog.Warn("role_mapping.unavailable", "path", "/v1/identity/people")
			return "", "", err
		}
		if !ok {
			return "", directory.BasisNone, nil
		}
		return role, directory.BasisMapping, nil
	}
}
