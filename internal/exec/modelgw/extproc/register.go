package extproc

import (
	"errors"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/kernel"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

// FlagKey is the Helm switch (values-fragments/envoy-ai-gw.yaml) that puts
// Envoy in front of model-gw. It defaults to false and is refused on pooled
// SaaS (prod-saas). false is the rollback: no Envoy workload renders, no
// ext_proc service is registered, and clients use the P2 Go proxy route
// (modelgw.RoutePattern) directly, which this package never changes.
const FlagKey = "exec.models.envoy.enabled"

// Config is the cmd/control-api wiring input. Enabled mirrors FlagKey.
type Config struct {
	Enabled       bool
	Gateway       modelgw.ModelGateway
	Authenticator Authenticator
}

// Register is the additive ext_proc hook for the control-api gRPC listener.
// It is separate from modelgw.Register (the P2 Go route), which it neither
// wraps nor replaces. It registers the ExternalProcessor service only when
// the flag is on AND the kernel resolution has exec.modelgw enabled (Envoy
// fronts model-gw, so without the pack there is nothing to front). It
// returns the registered Server, or nil when nothing was registered.
func Register(srv *grpc.Server, resolved kernel.Resolution, cfg Config) (*Server, error) {
	if srv == nil {
		return nil, errors.New("extproc: grpc server required")
	}
	if !cfg.Enabled || !packEnabled(resolved) {
		return nil, nil
	}
	server, err := NewServer(Options{Gateway: cfg.Gateway, Authenticator: cfg.Authenticator})
	if err != nil {
		return nil, err
	}
	extprocv3.RegisterExternalProcessorServer(srv, server)
	return server, nil
}

func packEnabled(resolved kernel.Resolution) bool {
	for _, id := range resolved.Enabled {
		if id == modelgw.PackID {
			return true
		}
	}
	return false
}
