package main

// the OpenAI-compatible chat completions route, POST /v1/chat/completions, over the
// composed model gateway (internal/exec/modelgw/openai). Only an agent principal reaches it: the local
// issuer's agent bearer (agent_identity.go; agentRoutes admits this one template), never a person's
// session, a service, the local mock or a relayed agent. The agent is the bearer's SVID and the run is the
// agent's verified run token (X-Ent-Run-Token, CONTROL_API_RUN_TOKEN_KEYRING_FILE): without the keyring
// every request is 503. The gateway then decides the completion as any other: kill, run taint, visibility,
// budget, replay and the agp.model.complete audit row linked to the run.

import (
	"context"
	"net/http"

	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// chatCompletions builds the route's handler over d.gateway.
func (d *deps) chatCompletions() (http.Handler, error) {
	opts := openai.Options{Caller: d.chatCaller, RunTokens: d.cfg.runTokenVerifier}
	if d.metrics != nil {
		opts.Registerer = d.metrics.registry
	}
	return openai.NewHandler(d.gateway, opts)
}

// chatCaller is the request's agent principal with its agent SPIFFE ID in the agents' trust domain, the
// run token's holder; false for every other identity.
func (d *deps) chatCaller(ctx context.Context) (openai.Caller, bool) {
	v, ok := verifiedFrom(ctx)
	if !ok || !v.isAgent() || v.Relay != nil || v.Service != nil || v.Mock {
		return openai.Caller{}, false
	}
	id, err := wim.AgentSPIFFEID(d.cfg.agents.trustDomain, v.TenantID, v.PrincipalID)
	if err != nil {
		return openai.Caller{}, false
	}
	return openai.Caller{TenantID: v.TenantID, AgentID: v.PrincipalID, AgentVersionID: v.AgentVersionID, SPIFFEID: id.String()}, true
}
