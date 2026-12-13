// Package binding holds resource-scoped role bindings and agent sets.
//
// A binding is {subject: principal | group, role, scope: agent_set(owner group)}. Its subject is an active SCIM
// user or an active SCIM group; its agent set is the agents whose sponsor is a member of an active SCIM owner
// group. A binding confers only its role's scoped actions (rbac.AllowedScoped), and only to a caller whose own
// role-map role is the binding's role. Covers is the one resource check of the scoped call sites (hitl deny,
// delegation revoke, risk-context reject): a caller covers an agent it sponsors, or an agent of a set one of its
// live bindings names.
//
//	POST   /v1/rbac/role-bindings        create (entitlement.manage; Idempotency-Key)
//	GET    /v1/rbac/role-bindings        list the live ones (entitlement.manage or audit.read)
//	GET    /v1/rbac/role-bindings/{id}   read one, live or revoked
//	DELETE /v1/rbac/role-bindings/{id}   revoke (entitlement.manage; Idempotency-Key)
//
// Rows live in role_bindings (shared 0026): FORCE RLS on app.tenant_id, revoked once, never deleted.
package binding

import (
	"context"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Actor is the verified caller, bound only by cmd/control-api's bridge (never from request input). Subject is
// the session's IdP subject (empty for a mock, service or agent identity): Covers matches the caller's SCIM user
// by external_id = Subject. The session's user name is not carried: it never grants.
type Actor struct {
	PrincipalID, Role, Subject, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

// WithActor binds the caller; the bridge is its only production entry.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// actorFrom returns the bound actor when it names a principal. The service checks the rest (validActor).
func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || !types.Valid(types.PrincipalID(actor.PrincipalID)) {
		return Actor{}, false
	}
	return actor, true
}
