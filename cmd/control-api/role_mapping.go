package main

import (
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// roleMappingHandler composes the role-mapping read routes over this replica's role-mapping cache,
// whose Latest and History read the store, and the install's bootstrap admin group.
func (d *deps) roleMappingHandler() http.Handler {
	return rolemap.NewHandler(d.roleMappings(), d.cfg.bootstrapAdminGroup)
}
