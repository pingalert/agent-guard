package main

// Console P0-5: a tenant's first-run setup state and its routes (setup.NewHandler), the setup-open hook of
// identity health and bootstrap_admin in GET /auth/session.

import (
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/identity/setup"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// setupStore is the test override, else setup_state over db; nil without a database.
func (d *deps) setupStore() setup.Store {
	if d.setups != nil {
		return d.setups
	}
	if d.db == nil {
		return nil
	}
	return setup.NewPostgresStore(d.db, d.roleMappings())
}

// setupHandler serves the setup routes; without a store every route answers 503 after authorization.
func (d *deps) setupHandler() http.Handler {
	return setup.NewHandler(setup.NewService(setup.Config{Store: d.setupStore(), BootstrapGroup: d.cfg.bootstrapAdminGroup,
		Licensed:    func() bool { return setup.LicenceValid(d.editionState()) },
		SCIMEnabled: func() bool { return d.cfg.scimEnabled }}))
}

// composeSetupOpen gives identity health its setup-open hook (deps.setupOpen) when setup state is stored; newBoot
// calls it before the health status is built. A test that sets setupOpen keeps its own.
func (d *deps) composeSetupOpen() {
	if d.setupOpen != nil {
		return
	}
	if s := d.setupStore(); s != nil {
		d.setupOpen = setup.OpenFunc(s)
	}
}

// isBootstrapAdmin reports whether groups hold the install's bootstrap admin group (GET /auth/session).
func (d *deps) isBootstrapAdmin(groups []string) bool {
	return rolemap.IsBootstrapAdmin(groups, d.cfg.bootstrapAdminGroup)
}
