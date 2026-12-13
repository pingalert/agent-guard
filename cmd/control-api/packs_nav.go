package main

// GET /api/v1/packs for the UI navigation. An anonymous request in
// local mode keeps the body (packsHandler, unchanged). Any request that carries
// an identity (the ag_session cookie, a local mock tenant header or an Authorization header), and
// every request outside local mode, goes through the human chain and receives the tenant's
// enabled pack ids only: the UI owns every href and label.

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// packsRoute is the handler mounted on GET /api/v1/packs.
func (d *deps) packsRoute() http.Handler {
	legacy := packsHandler(d.resolved, d.cfg.local)
	// Install-only packs have no per-tenant entitlement row: audit-trail is enabled by boot
	// configuration (cx_audit_register.go).
	installOnly := map[kernel.PackID]bool{cxAuditPackID: true}
	var state func(context.Context, kernel.PackID) (kernel.PackState, error)
	if d.ents != nil {
		state = d.ents.State
	}
	tenant := d.counted(planeShared, d.humanChain(inventoryEntry{Plane: planeShared}, tenantPacksHandler(d.resolved.Enabled, installOnly, state)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.cfg.local && !carriesIdentity(r) {
			legacy.ServeHTTP(w, r)
			return
		}
		tenant.ServeHTTP(w, r)
	})
}

// carriesIdentity reports whether the request presents any credential the human chain reads.
func carriesIdentity(r *http.Request) bool {
	if _, err := r.Cookie(sessionCookie); err == nil {
		return true
	}
	return r.Header.Get(localTenantHeader) != "" || r.Header.Get("Authorization") != ""
}

type tenantPackItem struct {
	PackID  string `json:"pack_id"`
	Enabled bool   `json:"enabled"`
}

// tenantPacksHandler answers the bridged tenant's enabled packs, sorted: an install-only pack
// is listed as installed; any other pack only when its tenant state is enabled (a licensed or
// off pack is never listed). Any state error or a missing store is 503; no tenant is 401.
func tenantPacksHandler(enabled []kernel.PackID, installOnly map[kernel.PackID]bool, state func(context.Context, kernel.PackID) (kernel.PackState, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, ok := tenancy.FromContext(r.Context()); !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if state == nil {
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		items := make([]tenantPackItem, 0, len(enabled))
		for _, id := range enabled {
			if installOnly[id] {
				items = append(items, tenantPackItem{PackID: string(id), Enabled: true})
				continue
			}
			s, err := state(r.Context(), id)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
				return
			}
			if s == kernel.PackEnabled {
				items = append(items, tenantPackItem{PackID: string(id), Enabled: true})
			}
		}
		sort.Slice(items, func(i, j int) bool { return items[i].PackID < items[j].PackID })
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"packs": items})
	})
}
