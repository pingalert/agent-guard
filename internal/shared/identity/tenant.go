package identity

import (
	"context"
	"errors"
)

// TenantResolver decides which tenant a sign-in belongs to. It sees only claims the login
// adapter has verified (signature, issuer, audience, nonce, expiry). A refusal is an error:
// ErrUnavailable answers 503, any other error answers 401 and no session is created.
//
// The two resolvers here are the self-hosted ones. A hosted install that serves several
// tenants replaces InstallTenant with a resolver that looks the issuer up in its own table;
// nothing else in the sign-in path changes.
type TenantResolver interface {
	ResolveTenant(ctx context.Context, claims IdentityClaims) (string, error)
}

var (
	// ErrTenantClaim refuses a sign-in whose tenant claim is missing or malformed (ClaimTenant)
	// or names another tenant than the install's (InstallTenant).
	ErrTenantClaim = errors.New("tenant claim refused")
	// ErrTenantIssuer refuses a sign-in from an issuer that has no tenant.
	ErrTenantIssuer = errors.New("issuer has no tenant")
)

// ClaimTenant takes the tenant from the token's tenant_id claim, which must be a lowercase
// UUIDv7. It is the resolver of installs without an install tenant: the local demo stack,
// whose test IdP sends one tenant per demo user.
type ClaimTenant struct{}

func (ClaimTenant) ResolveTenant(_ context.Context, claims IdentityClaims) (string, error) {
	if !uuidV7.MatchString(claims.TenantID) {
		return "", ErrTenantClaim
	}
	return claims.TenantID, nil
}

// InstallTenant is a self-hosted install's one tenant: every sign-in from Issuer belongs to
// TenantID. A token that carries a tenant claim must name exactly TenantID, otherwise the
// sign-in is refused; a token without one is the install's. Issuer is the configured OIDC
// issuer with any trailing "/" removed, as the login adapter reports it.
type InstallTenant struct {
	Issuer   string
	TenantID string
}

func (t InstallTenant) ResolveTenant(_ context.Context, claims IdentityClaims) (string, error) {
	if t.Issuer == "" || !uuidV7.MatchString(t.TenantID) || claims.Issuer != t.Issuer {
		return "", ErrTenantIssuer
	}
	if (claims.TenantClaimPresent || claims.TenantID != "") && claims.TenantID != t.TenantID {
		return "", ErrTenantClaim
	}
	return t.TenantID, nil
}

func (s *service) tenants() TenantResolver {
	if s.cfg.Tenant == nil {
		return ClaimTenant{}
	}
	return s.cfg.Tenant
}
