package sod

// Unit tests of the change-request view (no database): approver_principal_ids, approvals_required and
// base_document as the read routes answer them, over a scripted database/sql driver that answers the view's
// reads from fixtures and counts them by table, and the view's contract in api/openapi/platform-v1.yaml; and that a
// create or a decision reads the view's facts before it starts a workflow or writes evidence. The decision answers,
// enforcement of approvals_required and tenant RLS are in view_integration_test.go; review and names are in
// review_test.go.

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"gopkg.in/yaml.v3"
)

const (
	viewTenantB   = "01900000-0000-7000-8000-0000000077b2"
	viewMaker     = "01900000-0000-7000-8000-0000000077c1"
	viewCheckerA  = "01900000-0000-7000-8000-0000000077c2"
	viewCheckerB  = "01900000-0000-7000-8000-0000000077c3"
	viewCheckerC  = "01900000-0000-7000-8000-0000000077c4"
	viewForeign   = "01900000-0000-7000-8000-0000000077c9"
	viewAuditor   = "01900000-0000-7000-8000-0000000077d1"
	viewRequestID = "01900000-0000-7000-8000-00000000e7"
)

// approvalsRequiredCase is one row of the case table shared with view_integration_test.go: under the tenant
// matrix doc (nil: the floor), a request of kind needs want distinct checkers. The view's approvals_required
// and the decision's enforcement are both judged against it.
type approvalsRequiredCase struct {
	name string
	doc  map[string]any
	kind Kind
	want int
}

var approvalsRequiredCases = []approvalsRequiredCase{
	{"floor kill recovery", nil, KindKillRecovery, 1},
	{"floor break glass", nil, KindBreakGlass, 1},
	{"two for kill recovery", map[string]any{"kill_recovery": row([]string{"operator"}, "2")}, KindKillRecovery, 2},
	{"two for kill recovery, policy change unnamed", map[string]any{"kill_recovery": row([]string{"operator"}, "2")}, KindPolicyChange, 1},
	{"three for policy change", map[string]any{"policy_change": row([]string{"admin", "operator"}, "3")}, KindPolicyChange, 3},
	{"two for break glass", map[string]any{"break_glass": row([]string{"operator"}, "2")}, KindBreakGlass, 2},
	{"two for audit admin", map[string]any{"audit_admin": row([]string{"admin"}, "2")}, KindAuditAdmin, 2},
	{"one written out", map[string]any{"entitlement_prod": row([]string{"admin"}, "1")}, KindEntitlementProd, 1},
}

// ---- the scripted driver -------------------------------------------------------------------------------

type viewRequestRow struct {
	tenant  string
	id      string
	kind    Kind
	payload string
	grant   *time.Time
	checker string
}

type viewApproval struct{ tenant, change, checker string }

type viewMapping struct {
	tenant   string
	revision int64
	document string
}

// viewPerson is a principals row, viewAgent an agents row.
type viewPerson struct{ tenant, id, kind, name, login string }

// viewSignIn is a login_principals row joined to its person: principal is the id the sign-in acts as.
type viewSignIn struct{ tenant, principal, person string }

type viewAgent struct{ tenant, id, name string }

// viewTool is one tool version and the row the review of its kind of change reads (its columns in select order).
type viewTool struct {
	tenant, name string
	version      int64
	deleted      bool
	row          []driver.Value
}

// viewIssuer is a trusted_issuers row.
type viewIssuer struct {
	tenant, name string
	subjects     string
	revision     int64
	created      time.Time
}

// viewStore holds the fixtures. bound is the tenant the last set_config bound (row-level security for the
// change-request reads); the other reads filter by their tenant argument, as their WHERE does, and the approvals
// and mapping reads fail unless their text filters tenant_id = $1.
type viewStore struct {
	mu        sync.Mutex
	requests  []viewRequestRow
	matrices  map[string]string
	approvals []viewApproval
	mappings  []viewMapping
	people    []viewPerson
	signIns   []viewSignIn
	agents    []viewAgent
	classes   []viewTool
	attrs     []viewTool
	issuers   []viewIssuer
	fail      string
	cut       string // a read of this table breaks off after its first row
	failText  string // a read whose text holds it fails, after onFail
	onFail    func()
	writes    []string // the trusted_issuers writes, by verb
	counts    map[string]int
	bound     string
}

func newViewStore() *viewStore {
	return &viewStore{matrices: map[string]string{}, counts: map[string]int{}}
}

func (s *viewStore) count(table string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[table]
}

type viewConnector struct{ store *viewStore }

func (c viewConnector) Connect(context.Context) (driver.Conn, error) {
	return &viewConn{store: c.store}, nil
}
func (c viewConnector) Driver() driver.Driver { return viewDriver{c.store} }

type viewDriver struct{ store *viewStore }

func (d viewDriver) Open(string) (driver.Conn, error) { return &viewConn{store: d.store}, nil }

type viewConn struct{ store *viewStore }

func (c *viewConn) Prepare(query string) (driver.Stmt, error) {
	return &viewStmt{conn: c, query: query}, nil
}
func (c *viewConn) Close() error              { return nil }
func (c *viewConn) Begin() (driver.Tx, error) { return viewTx{}, nil }
func (c *viewConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return viewTx{}, nil
}

type viewTx struct{}

func (viewTx) Commit() error   { return nil }
func (viewTx) Rollback() error { return nil }

type viewStmt struct {
	conn  *viewConn
	query string
}

func (s *viewStmt) Close() error  { return nil }
func (s *viewStmt) NumInput() int { return -1 }

func (s *viewStmt) Exec(args []driver.Value) (driver.Result, error) {
	st := s.conn.store
	st.mu.Lock()
	defer st.mu.Unlock()
	if strings.Contains(s.query, "set_config('app.tenant_id'") {
		st.bound, _ = args[0].(string)
	}
	if strings.Contains(s.query, "trusted_issuers") && !strings.Contains(s.query, "pg_advisory") {
		return st.writeIssuer(s.query, args)
	}
	if strings.HasPrefix(s.query, "UPDATE sod_change_requests") {
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(0), nil
}

// writeIssuer applies a trusted_issuers write as Postgres would: an UPDATE or DELETE matches the tenant and name and,
// when its text compares them, only that revision (its last argument but one, NULL for any) and only a registration no
// newer than the request (its last argument).
func (s *viewStore) writeIssuer(query string, args []driver.Value) (driver.Result, error) {
	verb, _, _ := strings.Cut(strings.TrimSpace(query), " ")
	s.writes = append(s.writes, verb)
	if verb == "INSERT" {
		for _, row := range s.issuers {
			if row.tenant == args[1] && row.name == args[2] {
				return nil, &pq.Error{Code: "23505"}
			}
		}
		s.issuers = append(s.issuers, viewIssuer{tenant: args[1].(string), name: args[2].(string), revision: 1})
		return driver.RowsAffected(1), nil
	}
	tenant, name := args[0], args[1]
	if verb == "UPDATE" {
		tenant, name = args[9], args[0]
	}
	base := args[len(args)-2]
	filed, _ := args[len(args)-1].(time.Time)
	for i, row := range s.issuers {
		if row.tenant != tenant || row.name != name || (strings.Contains(query, "OR revision = $") && base != nil && base != row.revision) ||
			(strings.Contains(query, "AND created_at <= $") && base != nil && row.created.After(filed)) {
			continue
		}
		if verb == "DELETE" {
			s.issuers = append(s.issuers[:i], s.issuers[i+1:]...)
		} else {
			s.issuers[i].revision++
		}
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(0), nil
}

func arrayHas(arg driver.Value, item string) bool {
	raw, _ := arg.(string)
	raw = strings.Trim(raw, "{}")
	for _, part := range strings.Split(raw, ",") {
		if strings.Trim(part, `"`) == item {
			return true
		}
	}
	return false
}

func (s *viewStmt) Query(args []driver.Value) (driver.Rows, error) {
	st := s.conn.store
	st.mu.Lock()
	defer st.mu.Unlock()
	q := s.query
	if st.failText != "" && strings.Contains(q, st.failText) {
		if st.onFail != nil {
			st.onFail()
		}
		return nil, io.ErrUnexpectedEOF
	}
	if rows := st.writePath(q, args); rows != nil {
		return rows, nil
	}
	table := ""
	switch {
	case strings.Contains(q, "FROM principals"):
		table = "principals"
	case strings.Contains(q, "FROM agents"):
		table = "agents"
	case strings.Contains(q, "FROM trusted_issuers"):
		table = "trusted_issuers"
	case strings.Contains(q, "FROM tools t") && strings.Contains(q, "tool_version_attributes"):
		table = "tool_version_attributes"
	case strings.Contains(q, "FROM tools t"):
		table = "tool_versions"
	case strings.Contains(q, "FROM sod_change_request_approvals"):
		table = approvalsTable
	case strings.Contains(q, "FROM role_mappings"):
		table = "role_mappings"
	case strings.Contains(q, "FROM sod_tenant_matrices"):
		table = matricesTable
	case strings.Contains(q, "FROM sod_change_requests"):
		table = "sod_change_requests"
	default:
		return nil, io.ErrUnexpectedEOF
	}
	st.counts[table]++
	if st.fail == table {
		return nil, io.ErrUnexpectedEOF
	}
	// Every read but the request's own must name the tenant itself (row-level security is not emulated here).
	if table != matricesTable && table != "sod_change_requests" && !strings.Contains(q, "tenant_id = $1") {
		return nil, io.ErrUnexpectedEOF
	}
	tenant, _ := args[0].(string)
	out := &viewRows{cut: st.cut == table}
	switch table {
	case "principals":
		out.cols = []string{"id", "user_name", "display_name", "linked"}
		for _, p := range st.people {
			if p.tenant != tenant || p.kind != "user" && strings.Contains(q, "kind = 'user'") {
				continue
			}
			if arrayHas(args[1], p.id) {
				out.rows = append(out.rows, []driver.Value{p.id, p.login, p.name, int64(0)})
			}
			for _, l := range st.signIns {
				if strings.Contains(q, "FROM login_principals") && l.tenant == p.tenant && l.person == p.id && arrayHas(args[1], l.principal) {
					out.rows = append(out.rows, []driver.Value{l.principal, p.login, p.name, int64(1)})
				}
			}
		}
	case "agents":
		out.cols = []string{"id", "name"}
		for _, a := range st.agents {
			if a.tenant == tenant && arrayHas(args[1], a.id) {
				out.rows = append(out.rows, []driver.Value{a.id, a.name})
			}
		}
	case "tool_versions", "tool_version_attributes":
		tools := st.classes
		if table == "tool_version_attributes" {
			tools = st.attrs
		}
		for _, v := range tools {
			if v.tenant == tenant && v.name == args[1] && v.version == args[2] && !(v.deleted && strings.Contains(q, "t.deleted_at IS NULL")) {
				out.rows = append(out.rows, v.row)
			}
		}
		out.cols = make([]string, map[string]int{"tool_versions": 15, "tool_version_attributes": 6}[table])
	case "trusted_issuers":
		out.cols = make([]string, 8)
		for _, i := range st.issuers {
			if i.tenant == tenant && i.name == args[1] {
				out.rows = append(out.rows, []driver.Value{i.name, "https://idp.example.com/" + i.tenant, "tool-gw:" + i.tenant,
					"https://idp.example.com/keys", "sub", int64(900), i.subjects, i.revision})
			}
		}
	case approvalsTable:
		out.cols = []string{"change_request_id", "checker_principal_id"}
		for _, a := range st.approvals {
			if a.tenant == tenant && arrayHas(args[1], a.change) {
				out.rows = append(out.rows, []driver.Value{a.change, a.checker})
			}
		}
	case "role_mappings":
		out.cols = []string{"revision", "document"}
		for _, m := range st.mappings {
			if m.tenant == tenant && arrayHas(args[1], strconv.FormatInt(m.revision, 10)) {
				out.rows = append(out.rows, []driver.Value{m.revision, m.document})
			}
		}
	case matricesTable:
		out.cols = []string{"version", "document"}
		if doc, ok := st.matrices[tenant]; ok {
			out.rows = append(out.rows, []driver.Value{int64(1), doc})
		}
	case "sod_change_requests":
		out.cols = make([]string, 20)
		created := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
		for _, r := range st.requests {
			if r.tenant != st.bound || (strings.Contains(q, "WHERE id =") && args[0] != r.id) {
				continue
			}
			var grant driver.Value
			if r.grant != nil {
				grant = *r.grant
			}
			out.rows = append(out.rows, []driver.Value{r.id, r.tenant, string(r.kind), "subject", r.payload, strings.Repeat("a", 64), viewMaker,
				"admin", r.checker, "", StatePending, ExecWaiting, grant, false, "", "", created, created.Add(72 * time.Hour), nil, nil})
		}
	}
	return out, nil
}

// writePath answers the reads a create, a decision or an issuer write makes besides the view's own: no idempotency key
// is recorded, the audit chain is empty, the latest role mapping is the highest stored revision, an issuer's current
// revision comes from the fixtures and no pair is taken; nil for any other read.
func (s *viewStore) writePath(q string, args []driver.Value) driver.Rows {
	one := func(v driver.Value) driver.Rows { return &viewRows{cols: []string{"v"}, rows: [][]driver.Value{{v}}} }
	switch {
	case strings.Contains(q, "current_setting('app.tenant_id'"):
		return one(s.bound)
	case strings.HasPrefix(q, "SHOW transaction_isolation"):
		return one("read committed")
	case strings.Contains(q, "FROM audit_events"):
		return &viewRows{cols: []string{"event_hash"}}
	case strings.Contains(q, "FROM outbox_events"), strings.Contains(q, "AND idempotency_key = $2"):
		return &viewRows{cols: []string{"a", "b"}}
	case strings.Contains(q, "max(revision), 0) FROM role_mappings"):
		latest := int64(0)
		for _, m := range s.mappings {
			if m.tenant == args[0] {
				latest = max(latest, m.revision)
			}
		}
		return one(latest)
	case strings.Contains(q, "max(revision), 0) FROM trusted_issuers"):
		for _, i := range s.issuers {
			if i.tenant == args[0] && i.name == args[1] {
				return one(i.revision)
			}
		}
		return one(int64(0))
	case strings.Contains(q, "FROM trusted_issuers") && strings.Contains(q, "created_at > $3"):
		filed, _ := args[2].(time.Time)
		for _, i := range s.issuers {
			if i.tenant == args[0] && i.name == args[1] && i.created.After(filed) {
				return one(true)
			}
		}
		return one(false)
	case strings.Contains(q, "SELECT EXISTS (SELECT 1 FROM trusted_issuers"):
		for _, i := range s.issuers {
			if i.tenant == args[0] && i.name == args[1] {
				return one(true)
			}
		}
		return one(false)
	case strings.Contains(q, "SELECT count(*) FROM trusted_issuers"):
		return one(int64(len(s.issuers)))
	case strings.Contains(q, "agp_trusted_issuer_pair_taken"):
		return one(false)
	case strings.Contains(q, "SELECT count(*) FROM agents"):
		return one(int64(1))
	}
	return nil
}

type viewRows struct {
	cols []string
	rows [][]driver.Value
	next int
	cut  bool
}

func (r *viewRows) Columns() []string { return r.cols }
func (r *viewRows) Close() error      { return nil }
func (r *viewRows) Next(dest []driver.Value) error {
	if r.cut && r.next == 1 {
		return io.ErrUnexpectedEOF
	}
	if r.next >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}

// ---- helpers -------------------------------------------------------------------------------------------

type viewFixture struct {
	store   *viewStore
	handler http.Handler
	logs    *bytes.Buffer
}

func newViewFixture(t *testing.T) *viewFixture {
	t.Helper()
	store := newViewStore()
	db := sql.OpenDB(viewConnector{store})
	t.Cleanup(func() { _ = db.Close() })
	logs := &bytes.Buffer{}
	svc := NewService(db, WithPack(func(context.Context) bool { return true }), WithLogger(slog.New(slog.NewJSONHandler(logs, nil))))
	return &viewFixture{store: store, handler: NewHandler(svc), logs: logs}
}

func viewID(n string) string { return viewRequestID + n }

func (f *viewFixture) addRequest(t *testing.T, tenant, id string, kind Kind, payload map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	f.store.requests = append(f.store.requests, viewRequestRow{tenant: tenant, id: id, kind: kind, payload: string(raw)})
}

func (f *viewFixture) setMatrix(t *testing.T, tenant string, doc map[string]any) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	f.store.matrices[tenant] = string(raw)
}

func rmViewPayload(base int) map[string]any {
	return map[string]any{"document": map[string]any{"groups": map[string]any{"platform-admins": "admin", "platform-approvers": "change-approver"},
		"precedence": []any{"admin", "change-approver"}}, "base_revision": base}
}

func mappingDoc(group string) string {
	return `{"groups": {"` + group + `": "admin", "platform-approvers": "change-approver"}, "precedence": ["admin"]}`
}

// get reads one change request through the handler as an auditor of tenantA.
func (f *viewFixture) get(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	code, raw := call(t, f.handler, actorCtx(t, "auditor", viewAuditor), http.MethodGet, "/v1/change-requests/"+id, "")
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return code, out
}

// list reads the inbox through the handler as an auditor of tenantA, items by id.
func (f *viewFixture) list(t *testing.T) (int, map[string]map[string]any) {
	t.Helper()
	code, raw := call(t, f.handler, actorCtx(t, "auditor", viewAuditor), http.MethodGet, "/v1/change-requests", "")
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal([]byte(raw), &out)
	byID := map[string]map[string]any{}
	for _, item := range out.Items {
		id, _ := item["id"].(string)
		byID[id] = item
	}
	return code, byID
}

func approvers(t *testing.T, view map[string]any) []string {
	t.Helper()
	raw, ok := view["approver_principal_ids"].([]any)
	if !ok {
		t.Fatalf("approver_principal_ids = %#v, want an array", view["approver_principal_ids"])
	}
	out := []string{}
	for _, item := range raw {
		s, _ := item.(string)
		out = append(out, s)
	}
	return out
}

func required(view map[string]any) any { return view["approvals_required"] }

func decodeJSON(t *testing.T, raw string) any {
	t.Helper()
	var out any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// ---- tests ---------------------------------------------------------------------------------------------

// TestViewCountsRecordedApprovals: with a tenant matrix requiring two checkers for kill_recovery and one
// approval recorded, the view names that checker and says two are needed. Another tenant's approval of the
// same id and an approval of another request are not shown.
func TestViewCountsRecordedApprovals(t *testing.T) {
	f := newViewFixture(t)
	id, other := viewID("01"), viewID("02")
	f.setMatrix(t, tenantA, map[string]any{"kill_recovery": row([]string{"operator"}, "2")})
	f.addRequest(t, tenantA, id, KindKillRecovery, validPayload(KindKillRecovery, time.Now()))
	f.addRequest(t, tenantA, other, KindKillRecovery, validPayload(KindKillRecovery, time.Now()))
	f.store.approvals = []viewApproval{{tenantA, id, viewCheckerA}, {viewTenantB, id, viewForeign}, {tenantA, other, viewCheckerB}}
	code, view := f.get(t, id)
	if code != http.StatusOK {
		t.Fatalf("get = %d %v", code, view)
	}
	if got := approvers(t, view); !slices.Equal(got, []string{viewCheckerA}) {
		t.Fatalf("approver_principal_ids = %v, want [%s]", got, viewCheckerA)
	}
	if required(view) != float64(2) {
		t.Fatalf("approvals_required = %v, want 2", required(view))
	}
	if _, present := view["base_document"]; present {
		t.Fatalf("kill_recovery view carries base_document: %v", view)
	}
}

// TestViewFloorRequiresOne: a tenant at the floor needs one checker for every kind, a kind the platform no
// longer knows included, and with nothing recorded approver_principal_ids is an empty array, never null.
func TestViewFloorRequiresOne(t *testing.T) {
	f := newViewFixture(t)
	kinds := append(append([]Kind{}, Kinds...), KindBenchmarkChange)
	for i, kind := range kinds {
		f.addRequest(t, tenantA, viewID(fmt.Sprintf("%02x", 0x80+i)), kind, map[string]any{"x": "y"})
	}
	for i, kind := range kinds {
		code, view := f.get(t, viewID(fmt.Sprintf("%02x", 0x80+i)))
		if code != http.StatusOK {
			t.Fatalf("%s: get = %d %v", kind, code, view)
		}
		if required(view) != float64(1) {
			t.Fatalf("%s: approvals_required = %v, want 1", kind, required(view))
		}
		if got := approvers(t, view); len(got) != 0 {
			t.Fatalf("%s: approver_principal_ids = %v, want []", kind, got)
		}
	}
}

// TestApprovalsRequiredCases: for each row of the shared case table, the matrix the decision enforces
// (tenantMatrix reads storedMatrix, decideHTTP uses Required) needs want checkers, and the view says want.
// view_integration_test.go drives the same table through real decisions.
func TestApprovalsRequiredCases(t *testing.T) {
	for _, tc := range approvalsRequiredCases {
		t.Run(tc.name, func(t *testing.T) {
			m := FloorMatrix()
			if tc.doc != nil {
				raw, _ := json.Marshal(tc.doc)
				var stored map[string]any
				_ = json.Unmarshal(raw, &stored)
				var degraded []string
				m, degraded = storedMatrix(stored)
				if len(degraded) != 0 {
					t.Fatalf("case document is not strict: %v", degraded)
				}
			}
			if got := m.Required(tc.kind); got != tc.want {
				t.Fatalf("enforced matrix requires %d, want %d", got, tc.want)
			}
			f := newViewFixture(t)
			if tc.doc != nil {
				f.setMatrix(t, tenantA, tc.doc)
			}
			id := viewID("10")
			f.addRequest(t, tenantA, id, tc.kind, validPayload(tc.kind, time.Now()))
			code, view := f.get(t, id)
			if code != http.StatusOK || required(view) != float64(tc.want) {
				t.Fatalf("view = %d approvals_required %v, want %d", code, required(view), tc.want)
			}
		})
	}
}

// TestRoleMappingViewCarriesBaseDocument: a role_mapping view carries the tenant's stored mapping at the
// payload's base_revision, not another revision's and not another tenant's at the same revision.
func TestRoleMappingViewCarriesBaseDocument(t *testing.T) {
	f := newViewFixture(t)
	id := viewID("20")
	f.addRequest(t, tenantA, id, KindRoleMapping, rmViewPayload(3))
	f.store.mappings = []viewMapping{{tenantA, 2, mappingDoc("tenant-a-two")}, {tenantA, 3, mappingDoc("tenant-a-three")}, {viewTenantB, 3, mappingDoc("tenant-b-three")}}
	code, view := f.get(t, id)
	if code != http.StatusOK {
		t.Fatalf("get = %d %v", code, view)
	}
	if want := decodeJSON(t, mappingDoc("tenant-a-three")); !reflect.DeepEqual(view["base_document"], want) {
		t.Fatalf("base_document = %v, want %v", view["base_document"], want)
	}
}

// TestRoleMappingViewAtRevisionZeroHasNullBase: at base_revision 0 base_document is present and null, and
// no mapping is read; at a revision the tenant does not have it is null too.
func TestRoleMappingViewAtRevisionZeroHasNullBase(t *testing.T) {
	f := newViewFixture(t)
	zero, gone := viewID("30"), viewID("31")
	f.addRequest(t, tenantA, zero, KindRoleMapping, rmViewPayload(0))
	f.addRequest(t, tenantA, gone, KindRoleMapping, rmViewPayload(7))
	f.store.mappings = []viewMapping{{tenantA, 1, mappingDoc("tenant-a-one")}, {viewTenantB, 7, mappingDoc("tenant-b-seven")}}
	code, view := f.get(t, zero)
	base, present := view["base_document"]
	if code != http.StatusOK || !present || base != nil {
		t.Fatalf("revision 0: %d base_document %v (present %v), want null", code, base, present)
	}
	if n := f.store.count("role_mappings"); n != 0 {
		t.Fatalf("revision 0 read role_mappings %d times, want 0", n)
	}
	code, view = f.get(t, gone)
	base, present = view["base_document"]
	if code != http.StatusOK || !present || base != nil {
		t.Fatalf("missing revision: %d base_document %v (present %v), want null", code, base, present)
	}
}

// TestOtherKindsOmitBaseDocument: no other kind's view has base_document, tool_attributes (whose payload
// has its own base_revision) included.
func TestOtherKindsOmitBaseDocument(t *testing.T) {
	f := newViewFixture(t)
	f.store.mappings = []viewMapping{{tenantA, 0, mappingDoc("zero")}, {tenantA, 1, mappingDoc("one")}}
	for i, kind := range Kinds {
		if kind == KindRoleMapping {
			continue
		}
		payload := validPayload(kind, time.Now())
		payload["base_revision"] = 1
		f.addRequest(t, tenantA, viewID(fmt.Sprintf("%02x", 0x80+i)), kind, payload)
		code, view := f.get(t, viewID(fmt.Sprintf("%02x", 0x80+i)))
		if _, present := view["base_document"]; code != http.StatusOK || present {
			t.Fatalf("%s: %d base_document present %v", kind, code, present)
		}
	}
}

// openAPIDoc is api/openapi/platform-v1.yaml.
func openAPIDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func dig(t *testing.T, node any, path ...string) any {
	t.Helper()
	for _, key := range path {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("no %q on the way to %v", key, path)
		}
		node = m[key]
	}
	return node
}

func keySet(t *testing.T, node any) []string {
	t.Helper()
	out := []string{}
	switch v := node.(type) {
	case []any:
		for _, item := range v {
			out = append(out, item.(string))
		}
	case map[string]any:
		for key := range v {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

// TestListItemsMatchSpec: the list items and the create, approve and reject answers have one schema; its required
// keys are exactly the keys every view has and its properties exactly the keys any view has (grant_expires_at on
// break_glass, base_document on role_mapping), as the list handler returns them. The single read is that schema plus
// review and names, and the list has names beside its items.
func TestListItemsMatchSpec(t *testing.T) {
	doc := openAPIDoc(t)
	paths := dig(t, doc, "paths").(map[string]any)
	resp := func(path, method, code string) any {
		return dig(t, paths[path], method, "responses", code, "content", "application/json", "schema")
	}
	item := dig(t, resp("/v1/change-requests", "get", "200"), "properties", "items", "items")
	for name, other := range map[string]any{
		"create":  resp("/v1/change-requests", "post", "201"),
		"approve": resp("/v1/change-requests/{id}/approve", "post", "200"), "reject": resp("/v1/change-requests/{id}/reject", "post", "200"),
	} {
		if !reflect.DeepEqual(item, other) {
			t.Fatalf("the %s answer's schema differs from the list item schema", name)
		}
	}
	page := resp("/v1/change-requests", "get", "200")
	if got := keySet(t, dig(t, page, "properties")); !slices.Equal(got, []string{"items", "names"}) || !slices.Equal(got, keySet(t, dig(t, page, "required"))) {
		t.Fatalf("the list's schema has %v, required %v, want items and names", got, dig(t, page, "required"))
	}
	parts, _ := dig(t, resp("/v1/change-requests/{id}", "get", "200"), "allOf").([]any)
	if len(parts) != 2 || !reflect.DeepEqual(parts[0], item) {
		t.Fatalf("the single read's schema is not the list item schema and one addition")
	}
	if got := keySet(t, dig(t, parts[1], "properties")); !slices.Equal(got, []string{"names", "review"}) || !slices.Equal(got, keySet(t, dig(t, parts[1], "required"))) {
		t.Fatalf("the single read adds %v, required %v, want names and review", got, dig(t, parts[1], "required"))
	}
	review := dig(t, parts[1], "properties", "review")
	for want, at := range map[string]any{
		"current mcp previous version":                           dig(t, review, "properties"),
		"base_risk classification reversibility":                 dig(t, review, "properties", "version", "properties"),
		"base_risk reversibility tool_version":                   dig(t, review, "properties", "previous", "properties"),
		"definition digest injection name quarantined_at server": dig(t, review, "properties", "mcp", "properties"),
		"agent_claim audience external_egress ingests_untrusted_content issuer jwks_uri max_lifetime_seconds name output_classification output_schema reads_private_data revision subjects": dig(t, review, "properties", "current", "properties"),
	} {
		if got := strings.Join(keySet(t, at), " "); got != want {
			t.Fatalf("the review schema has %s, want %s", got, want)
		}
	}
	f := newViewFixture(t)
	grant := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	f.addRequest(t, tenantA, viewID("40"), KindKillRecovery, validPayload(KindKillRecovery, time.Now()))
	f.addRequest(t, tenantA, viewID("41"), KindRoleMapping, rmViewPayload(1))
	f.addRequest(t, tenantA, viewID("42"), KindBreakGlass, validPayload(KindBreakGlass, time.Now()))
	f.store.requests[2].grant = &grant
	f.store.mappings = []viewMapping{{tenantA, 1, mappingDoc("one")}}
	code, items := f.list(t)
	if code != http.StatusOK || len(items) != 3 {
		t.Fatalf("list = %d %v", code, items)
	}
	every, union := keySet(t, items[viewID("40")]), map[string]any{}
	for _, view := range items {
		for key := range view {
			union[key] = true
		}
	}
	if want := keySet(t, dig(t, item, "required")); !slices.Equal(every, want) {
		t.Fatalf("a kill_recovery item has keys %v, the schema requires %v", every, want)
	}
	if got, want := keySet(t, union), keySet(t, dig(t, item, "properties")); !slices.Equal(got, want) {
		t.Fatalf("the items have keys %v, the schema's properties are %v", got, want)
	}
}

// TestListReadsApprovalsOnce: a page reads the matrix, the recorded approvals and the base documents once each,
// whatever its size, and each item gets its own approvals and base document.
func TestListReadsApprovalsOnce(t *testing.T) {
	f := newViewFixture(t)
	f.setMatrix(t, tenantA, map[string]any{"role_mapping": row([]string{"admin"}, "3")})
	ids := []string{viewID("50"), viewID("51"), viewID("52"), viewID("53")}
	f.addRequest(t, tenantA, ids[0], KindRoleMapping, rmViewPayload(2))
	f.addRequest(t, tenantA, ids[1], KindRoleMapping, rmViewPayload(2))
	f.addRequest(t, tenantA, ids[2], KindRoleMapping, rmViewPayload(3))
	f.addRequest(t, tenantA, ids[3], KindKillRecovery, validPayload(KindKillRecovery, time.Now()))
	f.addRequest(t, viewTenantB, viewID("54"), KindKillRecovery, validPayload(KindKillRecovery, time.Now()))
	f.store.approvals = []viewApproval{{tenantA, ids[0], viewCheckerA}, {tenantA, ids[0], viewCheckerB}, {tenantA, ids[2], viewCheckerC}}
	f.store.mappings = []viewMapping{{tenantA, 2, mappingDoc("two")}, {tenantA, 3, mappingDoc("three")}}
	code, items := f.list(t)
	if code != http.StatusOK || len(items) != 4 {
		t.Fatalf("list = %d %d items %v", code, len(items), items)
	}
	for table, want := range map[string]int{approvalsTable: 1, "role_mappings": 1, matricesTable: 1, "sod_change_requests": 1} {
		if n := f.store.count(table); n != want {
			t.Fatalf("the page read %s %d times, want %d", table, n, want)
		}
	}
	wantApprovers := map[string][]string{ids[0]: {viewCheckerA, viewCheckerB}, ids[1]: {}, ids[2]: {viewCheckerC}, ids[3]: {}}
	wantBase := map[string]any{ids[0]: decodeJSON(t, mappingDoc("two")), ids[1]: decodeJSON(t, mappingDoc("two")), ids[2]: decodeJSON(t, mappingDoc("three"))}
	wantRequired := map[string]float64{ids[0]: 3, ids[1]: 3, ids[2]: 3, ids[3]: 1}
	for _, id := range ids {
		view := items[id]
		if got := approvers(t, view); !slices.Equal(got, wantApprovers[id]) {
			t.Fatalf("%s: approver_principal_ids %v, want %v", id, got, wantApprovers[id])
		}
		if required(view) != wantRequired[id] {
			t.Fatalf("%s: approvals_required %v, want %v", id, required(view), wantRequired[id])
		}
		if base, present := view["base_document"]; present != (wantBase[id] != nil) || !reflect.DeepEqual(base, wantBase[id]) {
			t.Fatalf("%s: base_document %v (present %v), want %v", id, base, present, wantBase[id])
		}
	}
}

// TestViewReadsRefuse: an unreadable matrix, approvals table or mapping refuses the read (503) and logs the
// table or cause, never an id; nothing falls back to the floor or to an empty list.
func TestViewReadsRefuse(t *testing.T) {
	for _, tc := range []struct {
		table, msg, key, value string
	}{
		{matricesTable, "sod.tenant_matrix_unreadable", "table", matricesTable},
		{approvalsTable, "sod.tenant_matrix_unreadable", "table", approvalsTable},
		{"role_mappings", "sod.role_mapping_unavailable", "cause", "read"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			f := newViewFixture(t)
			id := viewID("60")
			f.addRequest(t, tenantA, id, KindRoleMapping, rmViewPayload(1))
			f.store.mappings = []viewMapping{{tenantA, 1, mappingDoc("one")}}
			f.store.fail = tc.table
			if code, view := f.get(t, id); code != http.StatusServiceUnavailable {
				t.Fatalf("get = %d %v, want 503", code, view)
			}
			if code, items := f.list(t); code != http.StatusServiceUnavailable {
				t.Fatalf("list = %d %v, want 503", code, items)
			}
			logged := 0
			for _, line := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
				var entry map[string]any
				if json.Unmarshal([]byte(line), &entry) != nil || entry["msg"] != tc.msg {
					continue
				}
				if entry[tc.key] != tc.value || strings.Contains(line, id) {
					t.Fatalf("log line %s, want %s=%s and no id", line, tc.key, tc.value)
				}
				logged++
			}
			if logged != 2 {
				t.Fatalf("%s logged %d times, want 2", tc.msg, logged)
			}
		})
	}
}

// ---- facts before effects --------------------------------------------------------------------------------

// newWriteFixture is a view fixture whose service can file and decide: fake workflows and evidence store, the
// reviewed policy, a clock inside the fixtures' decision window and a role-mapping store.
func newWriteFixture(t *testing.T) (*viewFixture, *fakeWorkflows, *memObjects) {
	t.Helper()
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	f, flows, objects := newViewFixture(t), &fakeWorkflows{}, &memObjects{}
	db := sql.OpenDB(viewConnector{f.store})
	t.Cleanup(func() { _ = db.Close() })
	f.handler = NewHandler(NewService(db, WithPack(func(context.Context) bool { return true }), WithLogger(slog.New(slog.NewJSONHandler(f.logs, nil))),
		WithWorkflows(flows), WithObjects(objects), WithPolicy(policy), WithCapConfig(DefaultCapConfig()),
		WithRoleMappings(viewMappings{}, ""), WithClock(func() time.Time { return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC) })))
	return f, flows, objects
}

// viewMappings is a configured role-mapping store these tests never write through.
type viewMappings struct{ RoleMappings }

const (
	readApprovals = "change_request_id = ANY("
	readMappings  = "SELECT revision, document::text FROM role_mappings"
)

// TestViewFactsReadBeforeEffects: a create reads its base document before it starts the workflow, and an approval or
// rejection reads the recorded approvals before it writes the evidence object. When that read fails the answer is 503
// and no workflow was started or signaled and no evidence written; with the read answering, the same request does both.
func TestViewFactsReadBeforeEffects(t *testing.T) {
	id := viewID("70")
	file, _ := json.Marshal(map[string]any{"kind": KindRoleMapping, "payload": rmViewPayload(1)})
	for _, tc := range []struct {
		name, role, principal, path, body, read string
		want                                    int
		started, evidence                       int
	}{
		{"create", "admin", viewMaker, "/v1/change-requests", string(file), readMappings, http.StatusCreated, 1, 0},
		{"approve", "change-approver", viewCheckerA, "/v1/change-requests/" + id + "/approve", "", readApprovals, http.StatusOK, 0, 1},
		{"reject", "change-approver", viewCheckerA, "/v1/change-requests/" + id + "/reject", "", readApprovals, http.StatusOK, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, failing := range []bool{true, false} {
				f, flows, objects := newWriteFixture(t)
				f.addRequest(t, tenantA, id, KindEntitlementProd, validPayload(KindEntitlementProd, time.Now()))
				f.store.mappings = []viewMapping{{tenantA, 1, mappingDoc("one")}}
				want, started, evidence := tc.want, tc.started, tc.evidence
				if failing {
					f.store.failText, want, started, evidence = tc.read, http.StatusServiceUnavailable, 0, 0
				}
				code, out := call(t, f.handler, actorCtx(t, tc.role, tc.principal), http.MethodPost, tc.path, tc.body)
				if code != want {
					t.Fatalf("failing read %v: %d %s, want %d", failing, code, out, want)
				}
				if len(flows.started) != started || len(objects.objects) != evidence || (failing && len(flows.signaled) != 0) {
					t.Fatalf("failing read %v: %d workflows started, %d signaled, %d evidence objects, want %d started and %d objects", failing,
						len(flows.started), len(flows.signaled), len(objects.objects), started, evidence)
				}
			}
		})
	}
}

// TestViewCancelledReadIsNotLogged: a view read that fails because the caller went away is 503 and logs nothing; the
// same failure with the caller still there is logged.
func TestViewCancelledReadIsNotLogged(t *testing.T) {
	for _, tc := range []struct{ name, read string }{
		{"approvals", readApprovals}, {"base document", readMappings}, {"people", "FROM principals"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, cancelled := range []bool{true, false} {
				f := newViewFixture(t)
				id := viewID("71")
				f.addRequest(t, tenantA, id, KindRoleMapping, rmViewPayload(1))
				ctx, cancel := context.WithCancel(actorCtx(t, "auditor", viewAuditor))
				defer cancel()
				f.store.failText = tc.read
				if cancelled {
					f.store.onFail = cancel
				}
				if code, out := call(t, f.handler, ctx, http.MethodGet, "/v1/change-requests/"+id, ""); code != http.StatusServiceUnavailable {
					t.Fatalf("cancelled %v: %d %s, want 503", cancelled, code, out)
				}
				if logged := f.logs.Len() > 0; logged == cancelled {
					t.Fatalf("cancelled %v: logged %v (%s), want %v", cancelled, logged, f.logs, !cancelled)
				}
			}
		})
	}
}
