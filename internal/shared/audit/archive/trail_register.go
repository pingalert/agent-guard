package archive

import (
	"database/sql"
	"net/http"
)

// RegisterTrail mounts the bounded 30-day evidence trail (TrailRoute) on mux. It is the
// only place the route is registered; cmd/control-api reaches it through
// audit.Register(…, audit.Registrars{Trail: RegisterTrail, …}).
func RegisterTrail(mux *http.ServeMux, db *sql.DB) {
	if mux == nil {
		return
	}
	mux.Handle(TrailRoute, NewTrailHandler(&TrailService{DB: db}))
}
