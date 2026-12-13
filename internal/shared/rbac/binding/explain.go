package binding

// GET /v1/rbac/effective: who may do what, explained from the authorizer's own code. Action by
// action it applies rbac.Allowed then rbac.AllowedScoped, the two checks every call site makes; for the scoped
// actions it reads the caller's coverage through selfAndBindingsCTE, the CTE Covers decides with. It never holds a
// second copy of a rule.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sort"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// The explanation's vocabulary on the wire.
const (
	DecisionAllow    = "allow"          // the role holds the action tenant-wide (rbac.Allowed)
	DecisionScoped   = "scoped"         // the role holds it only on covered agents (rbac.AllowedScoped); see coverage
	DecisionDeny     = "deny"           // the role holds it neither way
	GrantTenant      = "tenant"         // grant.scope of an allow
	GrantCovered     = "covered_agents" // grant.scope of a scoped decision
	ReasonNotGranted = "not_granted"    // the reason of every deny: the matrix grants the role nothing for the action
	RoleFromSession  = "session"        // the caller's own role, as its session resolved it
	RoleAsserted     = "asserted"       // the role the asker named for another principal; the platform stores none
	ResolvedSession  = "session"        // coverage.resolved, self: the login principal id plus the session's SCIM user
	ResolvedSCIMUser = "scim_user"      // another principal found as this tenant's SCIM user (login-id sponsorship not counted, O2)
	ResolvedNone     = "none"           // no SCIM user of this tenant: no bindings found, only agents sponsored by this exact id
)

// maxCoverageBindings caps the counted bindings an explanation lists, by id; one more sets truncated.
const maxCoverageBindings = 200

// coverageQuery reads out selfAndBindingsCTE instead of testing owners against it: the me set (sponsors) and the
// counted bindings, at most $5 of them by id. Its tail reads only the CTE's sets (TestExplainSharesCoversCTE).
const coverageQuery = selfAndBindingsCTE + `SELECT 'sponsor', id::text, '', '', '' FROM me
UNION ALL
(SELECT 'binding', binding_id::text, subject_kind, subject_id::text, scope_group_id::text FROM owner_groups ORDER BY binding_id LIMIT $5::int)`

// ExplainQuery is the query of GET /v1/rbac/effective: Principal names another principal (absent, or the caller's
// own id, is the caller), Role the role to explain it in (required for another principal, refused for the caller),
// Action one action of the matrix (absent: every action).
type ExplainQuery struct {
	Principal, Role, Action string
}

// Effective is the explanation: the matrix it was decided against, who in which role, every action's decision (or
// the one asked) and, when a decision is scoped, the coverage scoped actions hold on.
type Effective struct {
	MatrixVersion string             `json:"matrix_version"`
	BundleID      string             `json:"bundle_id"`
	Principal     ExplainedPrincipal `json:"principal"`
	Actions       []ActionDecision   `json:"actions"`
	Coverage      *Coverage          `json:"coverage"`
}

// ExplainedPrincipal is who was explained, in which role, and where the role came from.
type ExplainedPrincipal struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	RoleSource string `json:"role_source"`
}

// ActionDecision is one action's decision: an allow or scoped decision carries its grant, a deny its reason.
type ActionDecision struct {
	Action   string `json:"action"`
	Decision string `json:"decision"`
	Grant    *Grant `json:"grant,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Grant is the matrix entry that decided: the role and whether it holds the action tenant-wide or on covered agents.
type Grant struct {
	Role  string `json:"role"`
	Scope string `json:"scope"`
}

// Coverage is what a scoped action holds on: an agent whose sponsor is one of Sponsors (the principal itself: the
// given or login principal id and, through the subject, its SCIM user) or a member of the owner group of one of
// Bindings (the live bindings that count for it). Truncated: more than maxCoverageBindings count. Resolved says how
// the principal was found: session (the caller), scim_user (another principal, by its SCIM user id) or none (no SCIM
// user of this tenant, such as a login id, an unknown id or another tenant's: no binding can be found for it).
type Coverage struct {
	Sponsors  []string         `json:"sponsors"`
	Bindings  []CountedBinding `json:"bindings"`
	Truncated bool             `json:"truncated"`
	Resolved  string           `json:"resolved"`
}

// CountedBinding is a binding that counts: its id, the subject that matched and the agent set it names.
type CountedBinding struct {
	ID      string     `json:"id"`
	Subject SubjectRef `json:"subject"`
	Scope   ScopeRef   `json:"scope"`
}

// rowsQuerier is the explanation's tenant-bound read transaction (*sql.Tx).
type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// decisions applies the authorizer's two checks to role, in matrix order, as every call site does: rbac.Allowed
// first (a tenant-wide grant), then rbac.AllowedScoped (held only on a covered resource).
func decisions(role, only string) []ActionDecision {
	out := []ActionDecision{}
	for _, action := range rbac.Actions() {
		if only != "" && action != only {
			continue
		}
		d := ActionDecision{Action: action}
		if rbac.Allowed(role, action) {
			d.Decision, d.Grant = DecisionAllow, &Grant{Role: role, Scope: GrantTenant}
		} else if rbac.AllowedScoped(role, action) {
			d.Decision, d.Grant = DecisionScoped, &Grant{Role: role, Scope: GrantCovered}
		} else {
			d.Decision, d.Reason = DecisionDeny, ReasonNotGranted
		}
		out = append(out, d)
	}
	return out
}

// anyScoped: some decision is scoped, so the explanation needs the coverage (and the database).
func anyScoped(ds []ActionDecision) bool {
	for _, d := range ds {
		if d.Decision == DecisionScoped {
			return true
		}
	}
	return false
}

// Explain answers GET /v1/rbac/effective. The caller explains itself in its session's role, with no action needed;
// another principal is explained only to entitlement.manage or audit.read (permitted, as the binding reads), in the
// role the asker names. The database is read only when a decision is scoped; any read error is 503 and no partial
// explanation is returned.
func (s *Service) Explain(ctx context.Context, in ExplainQuery) (Effective, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return Effective{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok || !validActor(actor) {
		return Effective{}, ErrUnauthenticated
	}
	if !slices.Contains(rbac.Roles(), actor.Role) {
		return Effective{}, ErrForbidden
	}
	if in.Action != "" && !slices.Contains(rbac.Actions(), in.Action) {
		return Effective{}, ErrInvalid
	}
	self := in.Principal == "" || in.Principal == actor.PrincipalID
	if self && in.Role != "" {
		return Effective{}, ErrInvalid
	}
	principal, role, source := actor.PrincipalID, actor.Role, RoleFromSession
	if !self {
		if !permitted(actor.Role, false) {
			return Effective{}, ErrForbidden
		}
		if !uuidPattern.MatchString(in.Principal) || !slices.Contains(rbac.Roles(), in.Role) {
			return Effective{}, ErrInvalid
		}
		principal, role, source = in.Principal, in.Role, RoleAsserted
	}
	out := Effective{MatrixVersion: rbac.MatrixVersion, BundleID: rbac.BundleID(),
		Principal: ExplainedPrincipal{ID: principal, Role: role, RoleSource: source}, Actions: decisions(role, in.Action)}
	if !anyScoped(out.Actions) {
		return out, nil
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return Effective{}, err
	}
	defer tx.Rollback()
	subject, resolved := actor.Subject, ResolvedSession
	if !self {
		var found bool
		var lerr error
		if subject, found, lerr = externalIDOf(ctx, tx, scope.TenantID, principal); lerr != nil {
			return Effective{}, storeErr(lerr)
		}
		resolved = ResolvedNone
		if found {
			resolved = ResolvedSCIMUser
		}
	}
	cov, cerr := coverage(ctx, tx, scope.TenantID, principal, subject, role)
	if cerr != nil {
		return Effective{}, storeErr(cerr)
	}
	cov.Resolved = resolved
	out.Coverage = &cov
	return out, commit(tx)
}

// externalIDOf is the IdP subject an explanation of another principal assumes: the external_id of the tenant's SCIM
// user with that id, active or not (selfAndBindingsCTE applies active), under the convention that a SCIM user's
// externalId is its OIDC sub. found is false for a login principal, another tenant's user or an unknown
// id: none of them has a SCIM user here (coverage.resolved none).
func externalIDOf(ctx context.Context, tx *sql.Tx, tenantID, id string) (ext string, found bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT external_id FROM principals WHERE tenant_id = $1::uuid AND id = $2::uuid AND kind = 'user'`,
		tenantID, id).Scan(&ext)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil // not a SCIM user of this tenant
	}
	if err != nil {
		return "", false, err
	}
	return ext, true, nil
}

// coverage reads the principal's sponsors and counted bindings through coverageQuery. A role no binding may name or
// a malformed id is ErrInvalid (never an empty coverage); a query error is returned.
func coverage(ctx context.Context, q rowsQuerier, tenantID, principalID, subject, role string) (Coverage, error) {
	if !slices.Contains(rbac.BindableRoles(), role) || !uuidPattern.MatchString(tenantID) || !uuidPattern.MatchString(principalID) {
		return Coverage{}, ErrInvalid
	}
	rows, qerr := q.QueryContext(ctx, coverageQuery, tenantID, principalID, subject, role, maxCoverageBindings+1)
	if qerr != nil {
		return Coverage{}, qerr
	}
	defer rows.Close()
	cov := Coverage{Sponsors: []string{}, Bindings: []CountedBinding{}}
	for rows.Next() {
		var kind, id, subjectKind, subjectID, group string
		if err := rows.Scan(&kind, &id, &subjectKind, &subjectID, &group); err != nil {
			return Coverage{}, err
		}
		if kind == "sponsor" {
			cov.Sponsors = append(cov.Sponsors, id)
			continue
		}
		cov.Bindings = append(cov.Bindings, CountedBinding{ID: id, Subject: SubjectRef{Kind: subjectKind, ID: subjectID},
			Scope: ScopeRef{Kind: ScopeAgentSet, OwnerGroupID: group}})
	}
	if err := rows.Err(); err != nil {
		return Coverage{}, err
	}
	sort.Strings(cov.Sponsors)
	sort.Slice(cov.Bindings, func(i, j int) bool { return cov.Bindings[i].ID < cov.Bindings[j].ID })
	if len(cov.Bindings) > maxCoverageBindings {
		cov.Bindings, cov.Truncated = cov.Bindings[:maxCoverageBindings], true
	}
	return cov, nil
}
