package agent

import (
	"context"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// an agent principal may start, and end, only its own attached run, on the routes a
// person uses: POST /v1/agents/{id}/runs and POST /v1/agents/{id}/runs/{run}/end (cmd/control-api
// admits an agent bearer to these two and the three approval routes, agentRoutes). The path agent
// must be the token's agent; the run is always attached; the version must be one of that agent's;
// every run-start guard and hook of StartRun still applies. No RBAC capability is granted.

// WithAttachedRunLease makes StartRun report an attached run's run-taint lease as lease_until
// (started_at + lease), so an agent that starts its own run starts the next one before the Tool
// Gateway answers run_taint_lost. cmd/control-api passes CONTROL_API_RUN_LEASE when run
// taint is on; zero or less reports nothing.
func WithAttachedRunLease(lease time.Duration) Option {
	return func(s *Service) { s.attachedLease = lease }
}

// selfRun reports whether the actor is an agent principal acting for itself.
func selfRun(actor Actor) bool {
	return actor.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
}

// selfRunCapability is the envelope capability of an agent's start or end of its own run: the agent
// holds no RBAC capability, so its envelope never names agent.manage.
const selfRunCapability = "agent.run.self"

// authorizeRun authorizes StartRun and EndRun. A caller that is not an agent principal is
// authorized exactly as authorize(ctx, true) does (agent.manage). An agent principal holds no
// RBAC capability: it is admitted only for the agent in the path when that is its own (another
// agent's is ErrNotFound, decided before the database is reached), with a valid idempotency key.
func (s *Service) authorizeRun(ctx context.Context, agentID types.AgentID) (tenancy.Scope, Actor, error) {
	actor, ok := actorFrom(ctx)
	if !ok || !selfRun(actor) {
		return s.authorize(ctx, true)
	}
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if types.AgentID(actor.PrincipalID) != agentID {
		return tenancy.Scope{}, Actor{}, ErrNotFound // another agent's runs: as a missing agent
	}
	if !safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

// leased sets lease_until on an attached run when WithAttachedRunLease configured a lease.
func (s *Service) leased(run AgentRun) AgentRun {
	if run.Attached && s.attachedLease > 0 {
		until := run.StartedAt.Add(s.attachedLease)
		run.LeaseUntil = &until
	}
	return run
}
