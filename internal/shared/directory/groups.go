package directory

// A person and the groups they belong to, for the console's People screen:
//
//	GET /v1/identity/people/{id}   {principal_id, display_name, user_name, groups: [{principal_id, display_name}],
//	                                mapped_role, mapped_role_basis}
//
// {id} is an active SCIM user of the caller's tenant; a group id, an inactive user, another tenant's id or a
// malformed id is 404. groups are the tenant's active SCIM groups whose members hold the user. mapped_role is the
// current role mapping applied to those groups' display names (the bootstrap admin group first): the role a sign-in
// would get if the IdP's groups claim carried the same names. The platform stores no person's role; the role of a
// session is still resolved at each request from its own groups claim. The caller needs entitlement.manage. Every
// read is bound to the caller's tenant twice (forced RLS through tenancy.BindTx and an explicit tenant predicate).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// PersonRoute is the one route NewPersonHandler serves.
const PersonRoute = "GET /v1/identity/people/{id}"

// MaxPersonGroups bounds the groups one person read returns; a person in more active groups is 503 (the read cannot
// answer completely, and a partial list could map the wrong role) and logs identity.person_groups_over_limit. It
// answers again once the person's active group memberships in the IdP are back to MaxPersonGroups or fewer.
const MaxPersonGroups = 1000

// The bases of a mapped role.
const (
	BasisBootstrapGroup = "bootstrap_group"
	BasisMapping        = "mapping"
	BasisNone           = "none"
)

// ErrUnavailable: the directory or the role mapping cannot answer.
var ErrUnavailable = errors.New("directory unavailable")

// ErrTooManyGroups: the person is in more than MaxPersonGroups active groups.
var ErrTooManyGroups = errors.New("directory: too many groups")

// PersonReader reads one person and their groups in a tenant. *Service implements it.
type PersonReader interface {
	Person(ctx context.Context, scope tenancy.Scope, id string) (Person, bool, error)
	GroupsOf(ctx context.Context, scope tenancy.Scope, userID string) ([]Person, error)
}

// MappedRole maps a person's group display names to the role the current mapping gives them, and its basis
// (BasisBootstrapGroup, BasisMapping or BasisNone with role ""). An error is 503.
type MappedRole func(ctx context.Context, tenantID string, groupNames []string) (role, basis string, err error)

// readTx begins a read-only transaction bound to ctx's tenant (forced row-level security); the caller rolls it back.
func (s *Service) readTx(ctx context.Context) (*sql.Tx, error) {
	if s == nil || s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// Person returns the tenant's active user id: found is false for an unknown id, a group, an inactive user or
// another tenant's principal.
func (s *Service) Person(ctx context.Context, scope tenancy.Scope, id string) (Person, bool, error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return Person{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var p Person
	err = tx.QueryRowContext(ctx, `SELECT id::text, user_name, display_name FROM principals
		WHERE tenant_id = $1::uuid AND id = $2::uuid AND kind = 'user' AND active`, scope.TenantID, id).Scan(&p.PrincipalID, &p.UserName, &p.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return Person{}, false, nil
	}
	if err != nil {
		return Person{}, false, ErrUnavailable
	}
	p.DisplayName = RealName(p.DisplayName, p.UserName)
	return p, true, nil
}

// GroupsOf returns the tenant's active groups whose members hold userID, ordered by display name then id (byte
// order), each with its id and display name only. More than MaxPersonGroups is ErrTooManyGroups.
func (s *Service) GroupsOf(ctx context.Context, scope tenancy.Scope, userID string) ([]Person, error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id::text, display_name FROM principals
		WHERE tenant_id = $1::uuid AND kind = 'group' AND active AND $2::uuid = ANY(members)
		ORDER BY display_name COLLATE "C", id LIMIT $3`, scope.TenantID, userID, MaxPersonGroups+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	groups := []Person{}
	for rows.Next() {
		var g Person
		if err = rows.Scan(&g.PrincipalID, &g.DisplayName); err != nil {
			return nil, ErrUnavailable
		}
		groups = append(groups, g)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(groups) > MaxPersonGroups {
		return nil, ErrTooManyGroups
	}
	return groups, nil
}

// GroupRef is one group of a person.
type GroupRef struct {
	PrincipalID string `json:"principal_id"`
	DisplayName string `json:"display_name"`
}

// PersonView is the body of PersonRoute.
type PersonView struct {
	PrincipalID     string     `json:"principal_id"`
	DisplayName     string     `json:"display_name"`
	UserName        string     `json:"user_name"`
	Groups          []GroupRef `json:"groups"`
	MappedRole      *string    `json:"mapped_role"`
	MappedRoleBasis string     `json:"mapped_role_basis"`
}

// NewPersonHandler serves PersonRoute behind cmd/control-api's human chain. Identity and entitlement.manage are
// checked before the id is read. Any other method or path is a 404 ErrorV1.
func NewPersonHandler(people PersonReader, mapped MappedRole) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PersonRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, ok := tenancy.FromContext(r.Context())
		role, _, verified := audit.VerifiedIdentityFrom(r.Context())
		if !ok || !verified {
			writeError(w, errUnauthenticated)
			return
		}
		if !rbac.Allowed(role, rbac.EntitlementManage) {
			writeError(w, errForbidden)
			return
		}
		id := r.PathValue("id")
		if !uuid.MatchString(id) {
			writeError(w, errNotFound)
			return
		}
		if people == nil || mapped == nil {
			writeError(w, errUnavailable)
			return
		}
		person, found, err := people.Person(r.Context(), scope, id)
		if err != nil {
			writeError(w, errUnavailable)
			return
		}
		if !found {
			writeError(w, errNotFound)
			return
		}
		groups, err := people.GroupsOf(r.Context(), scope, person.PrincipalID)
		if err != nil {
			if errors.Is(err, ErrTooManyGroups) {
				// A data condition, not an outage: readiness cannot show it, so say which it is (no ids).
				slog.Warn("identity.person_groups_over_limit", "path", "/v1/identity/people")
			}
			writeError(w, errUnavailable)
			return
		}
		view := PersonView{PrincipalID: person.PrincipalID, DisplayName: person.DisplayName, UserName: person.UserName,
			Groups: make([]GroupRef, 0, len(groups)), MappedRoleBasis: BasisNone}
		names := make([]string, 0, len(groups))
		for _, g := range groups {
			view.Groups = append(view.Groups, GroupRef{PrincipalID: g.PrincipalID, DisplayName: g.DisplayName})
			names = append(names, g.DisplayName)
		}
		mappedRole, basis, err := mapped(r.Context(), scope.TenantID, names)
		if err != nil {
			writeError(w, errUnavailable)
			return
		}
		if mappedRole != "" && (basis == BasisBootstrapGroup || basis == BasisMapping) {
			view.MappedRole, view.MappedRoleBasis = &mappedRole, basis
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, errNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}
