package main

import (
	"context"
	"log/slog"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
)

// oidcConfigured is the condition under which newBoot builds the OIDC login adapter.
func (c config) oidcConfigured() bool {
	return c.oidcIssuer != "" && c.oidcClientID != "" && c.oidcSecretFile != ""
}

// identityHealth is the identity health of console P0-7, built once while composing: GET /auth/setup-status and the
// identity readiness entry share its discovery cache. Without OIDC the issuer check fails (no sign-in is possible).
func (d *deps) identityHealth() *identity.HealthStatus {
	if d.idHealth == nil {
		var discovery func(context.Context) error
		if d.cfg.oidcConfigured() {
			issuer := d.cfg.oidcIssuer
			discovery = func(ctx context.Context) error {
				err := oidc.CheckDiscovery(ctx, nil, issuer)
				if err != nil {
					// At most once per identity.DiscoveryInterval per replica; the reason is a fixed text.
					slog.Warn("identity.issuer_discovery_failing", "reason", err.Error())
				}
				return err
			}
		}
		d.idHealth = identity.NewHealthStatus(identity.HealthConfig{Store: d.sessions, Discovery: discovery,
			BootstrapTracked: d.bootstrapTracked(), Observe: d.observeIdentityHealth})
	}
	return d.idHealth
}

// identityReadiness is the readiness entry of P0-7: reported, never required, so a broken IdP never takes the pod
// out of service and the console can still serve its setup-incomplete page.
func (d *deps) identityReadiness() telemetry.Dependency {
	return telemetry.Dependency{Name: "identity", Required: false, Check: d.identityHealth().DiscoveryCheck}
}

// bootstrapTracked: the login path records the bootstrap fact only with setup state composed (d.setupOpen) and a
// bootstrap admin group configured. Without a group nobody is a bootstrap admin, so the check reports
// unknown, never failing for ever.
func (d *deps) bootstrapTracked() bool { return d.setupOpen != nil && d.cfg.bootstrapAdminGroup != "" }

// identityHealthHooks lets a sign-in record the bootstrap fact; nil unless bootstrapTracked.
func (d *deps) identityHealthHooks() *identity.HealthHooks {
	if !d.bootstrapTracked() {
		return nil
	}
	group := d.cfg.bootstrapAdminGroup
	return &identity.HealthHooks{SetupOpen: d.setupOpen,
		BootstrapAdmin: func(groups []string) bool { return rolemap.IsBootstrapAdmin(groups, group) }}
}

// scimHealth records the last successful SCIM request in the session store (nil without one).
func (d *deps) scimHealth() func(context.Context) {
	if d.sessions == nil {
		return nil
	}
	return identity.NewSCIMHealth(d.sessions, nil).Synced
}

// observeIdentityHealth sets control_api_identity_check_failing for every computed status.
func (d *deps) observeIdentityHealth(status identity.SetupStatus) {
	if d.metrics == nil {
		return
	}
	for _, c := range status.Checks {
		value := 0.0
		if c.Status == identity.StatusFailing {
			value = 1
		}
		d.metrics.identityChecks.WithLabelValues(c.Check).Set(value)
	}
}
