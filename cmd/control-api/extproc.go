package main

// Envoy ext_proc gRPC listener (spec "ext_proc (F13)"). extproc.Register adds the
// ExternalProcessor service only when CONTROL_API_EXTPROC_ENABLED (exec.models.envoy.enabled)
// is on AND the install resolution enables exec.modelgw; otherwise every call is Unimplemented.
// The Authenticator resolves the forwarded ag_session cookie through the same SessionStore and
// role map and the SCIM login gate as the HTTP chain and returns the session tenant; a tenant whose exec.modelgw pack is
// off, a service bearer, or no session is refused, so ext_proc denies. The server has no
// reflection, a 1 MiB message cap and keepalive enforcement; the chart NetworkPolicy admits
// port 9002 only from pods labelled app: envoy-ai-gw.

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/extproc"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

const extprocMaxMessage = 1 << 20

var errExtprocUnauthenticated = errors.New("ext_proc: no authenticated session")

// unavailableGateway backs ext_proc when no model gateway is configured: every completion
// fails closed (ext_proc maps the error to an immediate deny).
type unavailableGateway struct{}

func (unavailableGateway) Complete(context.Context, modelgw.ModelRequest) (modelgw.ModelResponse, error) {
	return modelgw.ModelResponse{}, modelgw.ErrProviderFailed
}

// extprocAuthenticator is the ext_proc tenant source.
func (d *deps) extprocAuthenticator() extproc.AuthenticatorFunc {
	// the same SCIM login gate as the HTTP chain (nil unless SCIM is enabled), so a
	// deprovisioned principal's live session is refused here too (and deleted, and audited).
	auth := authenticator{sessions: sessionAuth{store: d.sessions, roles: d.cfg.roleMap}, local: d.cfg.local, gate: d.loginGate()}
	if d.metrics != nil {
		auth.refusals = d.metrics.scimLoginRefusals
	}
	return func(r *http.Request) (string, error) {
		if r == nil || r.Header.Get("Authorization") != "" {
			return "", errExtprocUnauthenticated
		}
		v, ok := auth.identify(r)
		if !ok || v.Service != nil {
			return "", errExtprocUnauthenticated
		}
		ctx, err := tenancy.WithTenant(r.Context(), v.TenantID)
		if err != nil {
			return "", errExtprocUnauthenticated
		}
		if d.ents == nil {
			return "", errExtprocUnauthenticated
		}
		state, err := d.ents.State(ctx, modelgw.PackID)
		if err != nil || state != kernel.PackEnabled {
			return "", errExtprocUnauthenticated
		}
		return v.TenantID, nil
	}
}

// newExtprocServer builds the gRPC server and registers ext_proc when allowed. It returns the
// registered extproc server (nil when nothing was registered).
func newExtprocServer(d *deps) (*grpc.Server, *extproc.Server, error) {
	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(extprocMaxMessage),
		grpc.MaxSendMsgSize(extprocMaxMessage),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 30 * time.Second, PermitWithoutStream: false}),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 5 * time.Minute, Time: 2 * time.Minute, Timeout: 20 * time.Second}),
	)
	var gw modelgw.ModelGateway = unavailableGateway{}
	if d.gateway != nil {
		gw = d.gateway
	}
	registered, err := extproc.Register(srv, d.resolved, extproc.Config{Enabled: d.cfg.extprocEnabled, Gateway: gw, Authenticator: d.extprocAuthenticator()})
	if err != nil {
		srv.Stop()
		return nil, nil, err
	}
	return srv, registered, nil
}
