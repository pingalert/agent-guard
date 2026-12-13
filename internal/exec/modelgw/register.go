package modelgw

import (
	"errors"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

// PackID is the optional in-process exec.modelgw capability.
const PackID kernel.PackID = "exec.modelgw"

// RoutePattern is the control-api completions route this package serves (the other is
// InjectionRoute, injection.go).
const RoutePattern = "POST /api/v1/model-gateway/completions"

// Pack declares the capability to the kernel registry. It contributes only
// its route: there is no separate Deployment, workflow or consumer (model-gw
// is in-process in cmd/control-api, not a fourth extractable).
type Pack struct{}

func (Pack) ID() kernel.PackID             { return PackID }
func (Pack) Dependencies() []kernel.PackID { return nil }
func (Pack) Register(r *kernel.Registration) {
	r.Routes = append(r.Routes, RoutePattern, InjectionRoute)
}

// Config is the control-api wiring input. Enabled mirrors the Helm value
// modelgw.enabled, which defaults to false.
type Config struct {
	Enabled bool
	Gateway ModelGateway
}

// Register is the cmd/control-api hook (this change does not edit the P0-owned
// main.go). It mounts the route only when the values flag is on AND the
// kernel resolution has exec.modelgw enabled; otherwise nothing is mounted,
// so the route is absent (404) exactly like any disabled pack. It reports
// whether the route was mounted.
func Register(mux *http.ServeMux, resolved kernel.Resolution, cfg Config) (bool, error) {
	if mux == nil {
		return false, errors.New("modelgw: mux required")
	}
	if !cfg.Enabled || !packEnabled(resolved) {
		return false, nil
	}
	if cfg.Gateway == nil {
		return false, errors.New("modelgw: enabled without a gateway")
	}
	mux.Handle(RoutePattern, NewHandler(cfg.Gateway))
	return true, nil
}

func packEnabled(resolved kernel.Resolution) bool {
	for _, id := range resolved.Enabled {
		if id == PackID {
			return true
		}
	}
	return false
}
