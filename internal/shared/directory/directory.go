// Package directory serves the tenant's principal directory: the people a governance
// form can name (an auditor, a grantor, a sponsor), so the UI's pickers need not hard-code them.
//
//	GET /v1/principals?limit=&cursor=&kind=   {items: [{principal_id, user_name?, display_name}], next_cursor}
//
// It lists the tenant's active user principals (SCIM users; deactivated users are not listed) ordered
// by principal id. Groups are listed on request (kind=group,: the SCIM owner groups of agent
// sets and the group subjects of role bindings), active ones only, each as {principal_id, display_name}.
// A person's display_name is "" when the identity provider gave no real name (names.go): it is never a login.
// It carries no role, external id or member list: the
// directory says who exists, never what they may do. The caller needs a verified identity and
// directory.read (admin, operator, agent-owner and auditor); user_name, the login key and usually an e-mail
// address, is returned only to a role that holds agent.manage or entitlement.manage
// (the roles whose forms use the pickers); the others get principal_id and display_name; the tenant comes only from that identity, every
// read is bound to it twice (forced RLS through tenancy.BindTx and an explicit tenant predicate).
// It writes nothing and is not audited, like the other tenant-scoped lookups.
package directory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Route is the one route NewHandler serves.
const Route = "GET /v1/principals"

// Page sizes.
const (
	DefaultPage = 100
	MaxPage     = 200
	capability  = rbac.DirectoryRead
)

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Person is one directory entry.
type Person struct {
	PrincipalID string `json:"principal_id"`
	UserName    string `json:"user_name,omitempty"`
	DisplayName string `json:"display_name"`
}

// Page is one page, ordered by principal id. NextCursor is the last principal id of the page,
// null on the last page.
type Page struct {
	Items      []Person `json:"items"`
	NextCursor *string  `json:"next_cursor"`
}

type failure struct {
	status  int
	code    string
	message string
}

var (
	errUnauthenticated = failure{http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated"}
	errForbidden       = failure{http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"}
	errInvalid         = failure{http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"}
	errUnavailable     = failure{http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"}
	errNotFound        = failure{http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"}
)

// Service reads the directory through the tenancy_app pool.
type Service struct{ db *sql.DB }

// NewService binds the pool. Without one every authorized read is 503.
func NewService(db *sql.DB) *Service { return &Service{db: db} }

// Principal kinds the directory lists: users (the default) and SCIM groups (: the owner groups that define
// agent sets and the groups a role binding names). A group item carries its id and display name, never members.
const (
	kindUser  = "user"
	kindGroup = "group"
)

// parseQuery accepts only limit (1..MaxPage), cursor (a principal id) and kind (user or group); a repeated
// parameter, any other parameter or a bad value is 400. An empty value is treated as absent.
func parseQuery(q url.Values) (int, string, string, error) {
	limit, cursor, kind := DefaultPage, "", kindUser
	for key, given := range q {
		if (key != "limit" && key != "cursor" && key != "kind") || len(given) != 1 {
			return 0, "", "", fmt.Errorf("parameter")
		}
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxPage || strconv.Itoa(n) != raw {
			return 0, "", "", fmt.Errorf("limit")
		}
		limit = n
	}
	if raw := q.Get("cursor"); raw != "" {
		if !uuid.MatchString(raw) {
			return 0, "", "", fmt.Errorf("cursor")
		}
		cursor = raw
	}
	if raw := q.Get("kind"); raw != "" {
		if raw != kindUser && raw != kindGroup {
			return 0, "", "", fmt.Errorf("kind")
		}
		kind = raw
	}
	return limit, cursor, kind, nil
}

// identityCapabilities are the actions whose holders may see a person's user_name: the pickers sit in
// forms that need one of them (v1's dataset.write is retired; its holders hold agent.manage).
var identityCapabilities = []string{rbac.AgentManage, rbac.EntitlementManage}

// mayNameIdentities reports whether role may see user_name.
func mayNameIdentities(role string) bool {
	for _, c := range identityCapabilities {
		if rbac.Allowed(role, c) {
			return true
		}
	}
	return false
}

// withIdentities drops user_name from every item unless role may see it.
func withIdentities(page Page, role string) Page {
	if mayNameIdentities(role) {
		return page
	}
	for i := range page.Items {
		page.Items[i].UserName = ""
	}
	return page
}

// authorize admits a verified identity holding directory.read and returns its tenant.
func authorize(ctx context.Context) (tenancy.Scope, *failure) {
	scope, ok := tenancy.FromContext(ctx)
	role, _, verified := audit.VerifiedIdentityFrom(ctx)
	if !ok || !verified {
		return tenancy.Scope{}, &errUnauthenticated
	}
	if !rbac.Allowed(role, capability) {
		return tenancy.Scope{}, &errForbidden
	}
	return scope, nil
}

// list returns one page of the tenant's active principals of kind (users, or SCIM groups).
func (s *Service) list(ctx context.Context, scope tenancy.Scope, limit int, cursor, kind string) (Page, *failure) {
	if s == nil || s.db == nil {
		return Page{}, &errUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Page{}, &errUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return Page{}, &errUnavailable
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, user_name, display_name FROM principals
		WHERE tenant_id = $1::uuid AND kind = $4 AND active AND ($2 = '' OR id > $2::uuid) ORDER BY id LIMIT $3`, scope.TenantID, cursor, limit+1, kind)
	if err != nil {
		return Page{}, &errUnavailable
	}
	defer rows.Close()
	page := Page{Items: []Person{}}
	for rows.Next() {
		var p Person
		if err = rows.Scan(&p.PrincipalID, &p.UserName, &p.DisplayName); err != nil {
			return Page{}, &errUnavailable
		}
		if kind == kindUser {
			p.DisplayName = RealName(p.DisplayName, p.UserName)
		}
		page.Items = append(page.Items, p)
	}
	if rows.Err() != nil {
		return Page{}, &errUnavailable
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1].PrincipalID
		page.NextCursor = &last
	}
	return page, nil
}

// NewHandler serves Route. Any other method or path is a 404 ErrorV1.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(Route, func(w http.ResponseWriter, r *http.Request) {
		// Identity and capability refuse before the parameters are read.
		scope, f := authorize(r.Context())
		if f != nil {
			writeError(w, *f)
			return
		}
		limit, cursor, kind, err := parseQuery(r.URL.Query())
		if err != nil {
			writeError(w, errInvalid)
			return
		}
		page, f := svc.list(r.Context(), scope, limit, cursor, kind)
		if f != nil {
			writeError(w, *f)
			return
		}
		role, _, _ := audit.VerifiedIdentityFrom(r.Context())
		page = withIdentities(page, role)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, errNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, f failure) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": f.code, "message": f.message, "request_id": requestID()})
}

func requestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "00000000-0000-7000-8000-000000000000"
	}
	millis := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		id[i] = byte(millis)
		millis >>= 8
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
