package rolemap

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// The role-mapping read routes. Writes go through the role_mapping change request
// (internal/modules/governance/sod) or the first-run setup save; nothing here writes.
//
//	GET /v1/identity/role-mapping                  the tenant's latest revision and the install's bootstrap group
//	GET /v1/identity/role-mapping/history?cursor=  its revisions, newest first, HistoryPage per page
//
// The caller needs a verified identity and directory.read or entitlement.manage (admin, operator, agent-owner,
// auditor), checked before the query is read; the tenant comes only from that identity. A store failure is 503
// and logs role_mapping.unavailable with the route, never an id.
const (
	RouteLatest  = "GET /v1/identity/role-mapping"
	RouteHistory = "GET /v1/identity/role-mapping/history"
	// HistoryPage is the page size of the history route.
	HistoryPage = 50
)

// Routes are the routes NewHandler serves.
var Routes = []string{RouteLatest, RouteHistory}

// Source is what the read routes read: *Cache, whose Latest and History read the store, never the cache.
type Source interface {
	Latest(ctx context.Context, tenantID string) (Revision, bool, error)
	History(ctx context.Context, tenantID string, limit int, beforeRevision int64) ([]Revision, error)
}

// RevisionView is one revision as the routes show it.
type RevisionView struct {
	Revision  int64     `json:"revision"`
	Document  Document  `json:"document"`
	Digest    string    `json:"digest"`
	Source    string    `json:"source"`
	ChangeID  *string   `json:"change_id"`
	CreatedBy *string   `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// LatestView is the answer of RouteLatest: the latest revision (revision 0 and nulls when the tenant has none)
// and the install's bootstrap admin group (null when unset).
type LatestView struct {
	Revision            int64      `json:"revision"`
	Document            *Document  `json:"document"`
	Digest              *string    `json:"digest"`
	Source              *string    `json:"source"`
	ChangeID            *string    `json:"change_id"`
	CreatedAt           *time.Time `json:"created_at"`
	CreatedBy           *string    `json:"created_by"`
	BootstrapAdminGroup *string    `json:"bootstrap_admin_group"`
}

// HistoryView is one page of RouteHistory: NextCursor is the last revision of the page as a decimal string, null on
// the last page.
type HistoryView struct {
	Items      []RevisionView `json:"items"`
	NextCursor *string        `json:"next_cursor"`
}

// cursorPattern is a revision: a positive decimal without a leading zero.
var cursorPattern = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

type failure struct {
	status        int
	code, message string
}

var (
	failUnauthenticated = failure{http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated"}
	failForbidden       = failure{http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"}
	failInvalid         = failure{http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"}
	failNotFound        = failure{http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found"}
	failUnavailable     = failure{http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"}
)

// readPermitted: the roles that may read the mapping (directory.read or entitlement.manage).
func readPermitted(role string) bool {
	return rbac.Allowed(role, rbac.DirectoryRead) || rbac.Allowed(role, rbac.EntitlementManage)
}

// authorizeRead admits a verified identity that may read and returns its tenant.
func authorizeRead(ctx context.Context) (string, *failure) {
	scope, ok := tenancy.FromContext(ctx)
	role, _, verified := audit.VerifiedIdentityFrom(ctx)
	if !ok || !verified {
		return "", &failUnauthenticated
	}
	if !readPermitted(role) {
		return "", &failForbidden
	}
	return scope.TenantID, nil
}

// historyCursor reads the history query: at most one cursor (an empty value is absent), nothing else.
func historyCursor(r *http.Request) (int64, bool) {
	query := r.URL.Query()
	for key, values := range query {
		if key != "cursor" || len(values) != 1 {
			return 0, false
		}
	}
	raw := query.Get("cursor")
	if raw == "" {
		return 0, true
	}
	if !cursorPattern.MatchString(raw) {
		return 0, false
	}
	before, err := strconv.ParseInt(raw, 10, 64)
	return before, err == nil
}

func view(r Revision) RevisionView {
	doc := r.Document
	if doc.Groups == nil {
		doc.Groups = map[string]string{}
	}
	if doc.Precedence == nil {
		doc.Precedence = []string{}
	}
	return RevisionView{Revision: r.Revision, Document: doc, Digest: r.Digest, Source: r.Source, ChangeID: r.ChangeID,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt}
}

// NewHandler serves Routes over src with the install's bootstrap admin group ("" when unset). Any other method
// or path is a 404 ErrorV1.
func NewHandler(src Source, bootstrapGroup string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(RouteLatest, func(w http.ResponseWriter, r *http.Request) {
		tenantID, f := authorizeRead(r.Context())
		if f != nil {
			writeFailure(w, *f)
			return
		}
		if len(r.URL.Query()) != 0 {
			writeFailure(w, failInvalid)
			return
		}
		if src == nil {
			unavailable(w, "/v1/identity/role-mapping")
			return
		}
		rev, found, err := src.Latest(r.Context(), tenantID)
		if err != nil {
			unavailable(w, "/v1/identity/role-mapping")
			return
		}
		out := LatestView{}
		if bootstrapGroup != "" {
			group := bootstrapGroup
			out.BootstrapAdminGroup = &group
		}
		if found {
			v := view(rev)
			out.Revision, out.Document, out.Digest, out.Source = v.Revision, &v.Document, &v.Digest, &v.Source
			out.ChangeID, out.CreatedAt, out.CreatedBy = v.ChangeID, &v.CreatedAt, v.CreatedBy
		}
		writeJSON(w, out)
	})
	mux.HandleFunc(RouteHistory, func(w http.ResponseWriter, r *http.Request) {
		tenantID, f := authorizeRead(r.Context())
		if f != nil {
			writeFailure(w, *f)
			return
		}
		before, ok := historyCursor(r)
		if !ok {
			writeFailure(w, failInvalid)
			return
		}
		if src == nil {
			unavailable(w, "/v1/identity/role-mapping/history")
			return
		}
		revs, err := src.History(r.Context(), tenantID, HistoryPage+1, before)
		if err != nil {
			unavailable(w, "/v1/identity/role-mapping/history")
			return
		}
		out := HistoryView{Items: []RevisionView{}}
		for _, rev := range revs {
			out.Items = append(out.Items, view(rev))
		}
		if len(out.Items) > HistoryPage {
			out.Items = out.Items[:HistoryPage]
			next := strconv.FormatInt(out.Items[HistoryPage-1].Revision, 10)
			out.NextCursor = &next
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeFailure(w, failNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// unavailable answers 503 and logs the route that could not read the store (never a tenant or principal id).
func unavailable(w http.ResponseWriter, route string) {
	slog.Warn("role_mapping.unavailable", "path", route)
	writeFailure(w, failUnavailable)
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}

// writeFailure writes ErrorV1 {code, message, request_id}; the message is fixed per code and never repeats input.
func writeFailure(w http.ResponseWriter, f failure) {
	id, err := types.NewUUIDv7()
	if err != nil {
		id = "00000000-0000-7000-8000-000000000000"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": f.code, "message": f.message, "request_id": id})
}
