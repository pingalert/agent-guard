package binding

import (
	"context"
	"database/sql"
	"regexp"
	"slices"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/lib/pq"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Querier is the caller's tenant-bound transaction (*sql.Tx, bound by tenancy.BindTx).
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// selfAndBindingsCTE is the one definition of who the caller is and which of its role bindings count; coversQuery
// (Covers) and coverageQuery (Explain) both start with it, so an explanation never drifts from the decision
// (TestExplainSharesCoversCTE). scim_me is the caller's SCIM user, the active user row whose external_id is the
// session's subject ($3), the platform's only link from SCIM to login (cmd/control-api loginResolver). The session's
// user name never grants: it is neither unique nor stable, and the SCIM login gate uses it only to deny. SCIM self
// assumes one login issuer; wiring SAML or a second OIDC issuer must first key it by issuer (follow-up). me is
// the caller's login principal ($2) plus scim_me. A binding counts when it is live, names the caller's own role ($4),
// names the agent_set scope with an active SCIM owner group, and its subject is the active SCIM user in scim_me or an
// active SCIM group with a member in scim_me: a login id is never a SCIM user, so it never makes its login a binding
// subject. Every read is bound twice: RLS and $1.
const selfAndBindingsCTE = `WITH scim_me AS (
	SELECT p.id FROM principals p
	 WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND p.active AND $3::text <> '' AND p.external_id = $3::text
), me AS (
	SELECT $2::uuid AS id
	UNION
	SELECT id FROM scim_me
), owner_groups AS (
	SELECT b.id AS binding_id, b.subject_kind, b.subject_id, b.scope_group_id, og.members FROM role_bindings b
	  JOIN principals sp ON sp.tenant_id = b.tenant_id AND sp.id = b.subject_id AND sp.active
	  JOIN principals og ON og.tenant_id = b.tenant_id AND og.id = b.scope_group_id AND og.kind = 'group' AND og.active
	 WHERE b.tenant_id = $1::uuid AND b.revoked_at IS NULL AND b.role = $4::text AND b.scope_kind = 'agent_set'
	   AND ((b.subject_kind = 'principal' AND sp.kind = 'user' AND sp.id IN (SELECT id FROM scim_me))
	     OR (b.subject_kind = 'group' AND sp.kind = 'group' AND sp.members && ARRAY(SELECT id FROM scim_me)))
)
`

// coversQuery: covered when there is an owner ($5), and every owner is in me (the caller sponsors the agent) or a
// member of a counted binding's owner group (members as the tenant's SCIM client states them).
const coversQuery = selfAndBindingsCTE + `SELECT cardinality($5::uuid[]) > 0 AND NOT EXISTS (
	SELECT 1 FROM unnest($5::uuid[]) AS o(id)
	 WHERE o.id NOT IN (SELECT id FROM me)
	   AND NOT EXISTS (SELECT 1 FROM owner_groups g WHERE o.id = ANY(g.members)))`

// Covers reports whether the caller (principalID, acting in role) may use a scoped action (rbac.AllowedScoped) on
// a resource whose agents are sponsored by owners. No owner, a malformed id, or a role no binding may name covers
// nothing and runs no query. The caller's subject comes from the bridge's Actor, and only when it is the same
// principal; the session's user name is never used. A database error is returned: the call site answers 503 and
// acts on nothing.
func Covers(ctx context.Context, q Querier, tenantID, principalID, role string, owners []string) (bool, error) {
	if len(owners) == 0 || !slices.Contains(rbac.BindableRoles(), role) || !uuidPattern.MatchString(tenantID) || !uuidPattern.MatchString(principalID) {
		return false, nil
	}
	for _, owner := range owners {
		if !uuidPattern.MatchString(owner) {
			return false, nil
		}
	}
	subject := ""
	if actor, ok := actorFrom(ctx); ok && actor.PrincipalID == principalID {
		subject = actor.Subject
	}
	var covered bool
	if err := q.QueryRowContext(ctx, coversQuery, tenantID, principalID, subject, role, pq.Array(owners)).Scan(&covered); err != nil {
		return false, err
	}
	return covered, nil
}
