package audit

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
)

// AuditEventsRoute is the tenant audit-log list route served by NewHandler (handler.go); it
// admits the roles holding audit.read (auditor, admin).
const AuditEventsRoute = "GET /api/v1/audit-events"

// ErrRegistrarMissing is returned when the CX audit composition is incomplete: the
// privileged-read alert and the trail route are mounted together or not at all.
var ErrRegistrarMissing = errors.New("audit registrar missing")

// Registrars carries the archive registrars. The archive package imports
// this package (AuditWriter, Event, HashEvent), so this package cannot import it back;
// the composition root (cmd/control-api) passes archive.RegisterTrail and
// archive.RegisterPrivilegedReadAlert here.
type Registrars struct {
	// Trail mounts GET /api/v1/agents/{id}/evidence-trail on mux.
	Trail func(mux *http.ServeMux, db *sql.DB)
	// PrivilegedReadAlert wraps the P0 audit-events GET without rewriting handler.go.
	PrivilegedReadAlert func(db *sql.DB, next http.Handler) http.Handler
}

// Register composes the CX audit surface on mux: the unchanged P0 NewHandler wrapped by
// the privileged-read alert, plus the bounded agent trail. Both registrars are required.
func Register(mux *http.ServeMux, db *sql.DB, r Registrars) error {
	if mux == nil || r.Trail == nil || r.PrivilegedReadAlert == nil {
		return ErrRegistrarMissing
	}
	wrapped := r.PrivilegedReadAlert(db, NewHandler(db))
	if wrapped == nil {
		return ErrRegistrarMissing
	}
	mux.Handle(AuditEventsRoute, wrapped)
	r.Trail(mux, db)
	return nil
}

// VerifiedIdentityFrom reads the identity placed by WithVerifiedIdentity (server-side
// authentication middleware only). It never reads request input.
func VerifiedIdentityFrom(ctx context.Context) (role, principalID string, ok bool) {
	if ctx == nil {
		return "", "", false
	}
	identity, verified := ctx.Value(verifiedIdentityKey{}).(verifiedIdentity)
	if !verified || identity.role == "" || !principalUUID.MatchString(identity.principalID) {
		return "", "", false
	}
	return identity.role, identity.principalID, true
}
