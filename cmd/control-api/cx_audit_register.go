package main

// control-api wiring. The audit-trail surface is a kernel pack: its routes
// exist only when the pack is enabled by trusted boot configuration
// (CONTROL_API_AUDIT_TRAIL=enabled); with the pack off every route is an unrouted 404.
// internal/shared/audit.Register composes archive.RegisterTrail and
// archive.RegisterPrivilegedReadAlert around the unchanged P0 audit-events handler.

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const cxAuditPackID kernel.PackID = "audit-trail"

type cxAuditPack struct{}

func (cxAuditPack) ID() kernel.PackID             { return cxAuditPackID }
func (cxAuditPack) Dependencies() []kernel.PackID { return nil }
func (cxAuditPack) Register(r *kernel.Registration) {
	r.Routes = append(r.Routes, audit.AuditEventsRoute, archive.TrailRoute)
	r.UI = append(r.UI, "/audit/trail")
}

// withCXAudit adds the audit-trail pack to the boot registry; its entitlement comes only
// from boot configuration, never from a request.
func withCXAudit(registry kernel.Registry, getenv func(string) string) kernel.Registry {
	registry.Packs = append(registry.Packs, cxAuditPack{})
	if getenv("CONTROL_API_AUDIT_TRAIL") == "enabled" {
		entitlements := kernel.Entitlements{}
		for id, state := range registry.Entitlements {
			entitlements[id] = state
		}
		entitlements[cxAuditPackID] = kernel.PackEnabled
		registry.Entitlements = entitlements
	}
	return registry
}

func cxAuditEnabled(resolved kernel.Resolution) bool {
	for _, id := range resolved.Enabled {
		if id == cxAuditPackID {
			return true
		}
	}
	return false
}

// cxAuditRegistrars is the composition installed by installCXAudit.
var cxAuditRegistrars = audit.Registrars{Trail: archive.RegisterTrail, PrivilegedReadAlert: archive.RegisterPrivilegedReadAlert}

// cxAuditOpenDB opens the tenancy_app DSN named by CONTROL_API_DATABASE_URL_FILE
// (a projected secret file). No file configured means no database.
var cxAuditOpenDB = func() (*sql.DB, error) {
	path := os.Getenv("CONTROL_API_DATABASE_URL_FILE")
	if path == "" {
		return nil, nil
	}
	dsn, err := os.ReadFile(path) // #nosec G304 -- path is the operator-set CONTROL_API_DATABASE_URL_FILE env var, not request input
	if err != nil {
		return nil, err
	}
	return sql.Open("postgres", strings.TrimSpace(string(dsn)))
}

// installCXAudit mounts the composed audit surface on mux when the pack is enabled.
// Without a database the routes stay mounted and fail closed with 503 after auth.
func installCXAudit(mux *http.ServeMux, resolved kernel.Resolution, local bool) {
	if mux == nil || !cxAuditEnabled(resolved) {
		return
	}
	db, err := cxAuditOpenDB()
	if err != nil {
		log.Printf("audit-trail pack: database unavailable")
		db = nil
	}
	inner := http.NewServeMux()
	if err := audit.Register(inner, db, cxAuditRegistrars); err != nil {
		log.Printf("audit-trail pack: %v", err)
		return
	}
	var handler http.Handler = inner
	if db == nil {
		handler = cxAuditUnavailable(inner)
	}
	if local {
		handler = localMockIdentity(handler)
	}
	mux.Handle(audit.AuditEventsRoute, handler)
	mux.Handle(archive.TrailRoute, handler)
}

// cxAuditUnavailable keeps unauthenticated behavior (401 from the handlers) but answers
// 503 for any authenticated request when no database is configured.
func cxAuditUnavailable(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tenantOK := tenancy.FromContext(r.Context())
		_, _, identityOK := audit.VerifiedIdentityFrom(r.Context())
		if !tenantOK || !identityOK {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": "ERROR_CODE_V1_UNAVAILABLE", "message": "unavailable", "request_id": "", "details": []any{}})
	})
}

// Local mock identity headers. Honored only when CONTROL_API_MODE=local and
// CONTROL_API_MOCK_AUTH=enabled (the existing local preview contract); never in
// production mode, where no authn is wired yet and every request is 401.
const (
	localTenantHeader    = "X-Ent-Local-Tenant"
	localPrincipalHeader = "X-Ent-Local-Principal"
	localRoleHeader      = "X-Ent-Local-Role"
)

func localMockIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, principal, role := r.Header.Get(localTenantHeader), r.Header.Get(localPrincipalHeader), r.Header.Get(localRoleHeader)
		if tenant != "" && principal != "" && role != "" {
			if ctx, err := tenancy.WithTenant(r.Context(), tenant); err == nil {
				r = r.WithContext(audit.WithVerifiedIdentity(ctx, role, principal))
			}
		}
		next.ServeHTTP(w, r)
	})
}
