package contextfw

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// listFake is a database/sql driver that answers exactly the statements the list reads and
// the ACL replacement issue, against in-memory rows, and records what it was asked. A
// statement of any other shape fails, so a changed query is a 503 the tests see.
type listFake struct {
	mu        sync.Mutex
	acls      map[string]fakeACL
	dests     []RegisteredDestination
	begins    []bool // ReadOnly of each transaction
	bound     []string
	execs     []string
	steps     []string // locks taken and single-ACL reads, in order
	outbox    [][]byte
	listLimit []int64
	committed map[string]fakeEvent // idempotency key -> the outbox row it wrote
	failQuery bool                 // list queries fail
	failNext  bool                 // list rows fail after the first row
}

// fakeEvent is a recorded outbox row: what the replay statements read back.
type fakeEvent struct {
	eventType, subject string
	payload            []byte
}

// eventData reads a recorded payload's data member and time.
func (e fakeEvent) eventData() (map[string]any, string) {
	var ev struct {
		Data map[string]any `json:"data"`
		Time string         `json:"time"`
	}
	_ = json.Unmarshal(e.payload, &ev)
	return ev.Data, ev.Time
}

type fakeACL struct {
	version int64
}

var (
	listFakeOnce sync.Once
	listFakes    sync.Map // dsn -> *listFake
)

type listFakeDriver struct{}

func (listFakeDriver) Open(dsn string) (driver.Conn, error) {
	f, ok := listFakes.Load(dsn)
	if !ok {
		return nil, errors.New("fake: unknown dsn")
	}
	return &listFakeConn{f: f.(*listFake)}, nil
}

type listFakeConn struct{ f *listFake }

func (c *listFakeConn) Prepare(q string) (driver.Stmt, error) {
	return &listFakeStmt{f: c.f, q: q}, nil
}
func (c *listFakeConn) Close() error { return nil }
func (c *listFakeConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *listFakeConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	c.f.begins = append(c.f.begins, opts.ReadOnly)
	return listFakeTx{}, nil
}

type listFakeTx struct{}

func (listFakeTx) Commit() error   { return nil }
func (listFakeTx) Rollback() error { return nil }

type listFakeStmt struct {
	f *listFake
	q string
}

func (s *listFakeStmt) Close() error  { return nil }
func (s *listFakeStmt) NumInput() int { return -1 }

func (s *listFakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(s.q, "set_config('app.tenant_id'"):
		f.bound = append(f.bound, fmt.Sprint(args[0]))
		return driver.RowsAffected(0), nil
	case strings.Contains(s.q, "pg_advisory_xact_lock"):
		f.steps = append(f.steps, "lock "+fmt.Sprint(args[0]))
		return driver.RowsAffected(0), nil
	case strings.Contains(s.q, "UPDATE context_source_acls"):
		f.execs = append(f.execs, "update_acl")
		version, source := args[4].(int64), args[6].(string)
		if cur, ok := f.acls[source]; !ok || cur.version != version-1 {
			return driver.RowsAffected(0), nil
		}
		f.acls[source] = fakeACL{version: version}
		return driver.RowsAffected(1), nil
	case strings.Contains(s.q, "INSERT INTO context_source_acls"):
		f.execs = append(f.execs, "insert_acl")
		f.acls[args[1].(string)] = fakeACL{version: args[8].(int64)}
		return driver.RowsAffected(1), nil
	case strings.Contains(s.q, "INSERT INTO audit_events"):
		f.execs = append(f.execs, "audit")
		return driver.RowsAffected(1), nil
	case strings.Contains(s.q, "INSERT INTO outbox_events"):
		f.execs = append(f.execs, "outbox")
		raw, _ := args[5].([]byte)
		f.outbox = append(f.outbox, raw)
		f.committed[fmt.Sprint(args[6])] = fakeEvent{eventType: fmt.Sprint(args[2]), subject: fmt.Sprint(args[4]), payload: raw}
		return driver.RowsAffected(1), nil
	}
	return nil, errors.New("fake: unsupported exec")
}

func (f *listFake) aclRow(source string) []driver.Value {
	a := f.acls[source]
	return []driver.Value{ifcTenant, source, "{" + ifcPrincipal + "}", "{support.answer}", "internal", "{}", int64(70), "deny", a.version,
		time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

var aclRowColumns = []string{"tenant_id", "source_id", "allow_principals", "allow_purposes", "max_classification", "allow_regions",
	"injection_threshold", "on_injection", "version", "updated_at"}

func (s *listFakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	f := s.f
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(s.q, "set_config('app.tenant_id'"):
		f.bound = append(f.bound, fmt.Sprint(args[0]))
		return &listFakeRows{cols: []string{"set_config"}, vals: [][]driver.Value{{"x"}}}, nil
	case strings.Contains(s.q, "current_setting('app.tenant_id'"):
		return &listFakeRows{cols: []string{"current_setting"}, vals: [][]driver.Value{{f.bound[len(f.bound)-1]}}}, nil
	case strings.Contains(s.q, "SHOW transaction_isolation"):
		return &listFakeRows{cols: []string{"transaction_isolation"}, vals: [][]driver.Value{{"read committed"}}}, nil
	case strings.Contains(s.q, "SELECT event_hash FROM audit_events"):
		return &listFakeRows{cols: []string{"event_hash"}}, nil
	case strings.Contains(s.q, "FROM outbox_events WHERE idempotency_key"):
		// The replay statements: the committed event, its version and its time.
		e, ok := f.committed[fmt.Sprint(args[0])]
		out := &listFakeRows{cols: []string{"x", "y", "z"}}
		if !ok {
			return out, nil
		}
		data, at := e.eventData()
		switch {
		case strings.Contains(s.q, "SELECT event_type, aggregate_id"):
			out.vals = [][]driver.Value{{e.eventType, e.subject, fmt.Sprint(data["request_sha256"])}}
		case strings.Contains(s.q, "payload->'data'->>'version'"):
			out.cols, out.vals = []string{"version"}, [][]driver.Value{{fmt.Sprint(data["version"])}}
		case strings.Contains(s.q, "(payload->>'time')::timestamptz"):
			when, _ := time.Parse(time.RFC3339Nano, at)
			out.cols, out.vals = []string{"time"}, [][]driver.Value{{when}}
		default:
			return nil, errors.New("fake: unsupported outbox query")
		}
		return out, nil
	case strings.Contains(s.q, "FROM context_source_acls WHERE source_id = $1::uuid"):
		f.steps = append(f.steps, "read"+strings.TrimPrefix(s.q[strings.Index(s.q, "$1::uuid"):], "$1::uuid"))
		out := &listFakeRows{cols: aclRowColumns}
		if _, ok := f.acls[args[0].(string)]; ok {
			out.vals = append(out.vals, f.aclRow(args[0].(string)))
		}
		return out, nil
	case strings.Contains(s.q, "FROM context_source_acls WHERE ($1::uuid IS NULL OR source_id > $1::uuid) ORDER BY source_id LIMIT $2"):
		limit := args[1].(int64)
		f.listLimit = append(f.listLimit, limit)
		if f.failQuery {
			return nil, errors.New("fake: connection reset")
		}
		if args[0] != nil && !validPrincipal(fmt.Sprint(args[0])) {
			return nil, errors.New("fake: invalid input syntax for type uuid")
		}
		ids := make([]string, 0, len(f.acls))
		for id := range f.acls {
			if args[0] == nil || id > args[0].(string) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		out := &listFakeRows{cols: aclRowColumns, failAfter: f.failNext}
		for _, id := range ids {
			if int64(len(out.vals)) == limit {
				break
			}
			out.vals = append(out.vals, f.aclRow(id))
		}
		return out, nil
	case strings.Contains(s.q, "FROM taint_destinations") &&
		strings.Contains(s.q, "WHERE ($1::text IS NULL OR kind = $1) AND ($2::uuid IS NULL OR id > $2::uuid) ORDER BY id LIMIT $3"):
		if args[1] != nil && !validPrincipal(fmt.Sprint(args[1])) {
			return nil, errors.New("fake: invalid input syntax for type uuid")
		}
		limit := args[2].(int64)
		f.listLimit = append(f.listLimit, limit)
		if f.failQuery {
			return nil, errors.New("fake: connection reset")
		}
		found := slices.Clone(f.dests)
		sort.Slice(found, func(i, j int) bool { return found[i].Ref < found[j].Ref })
		out := &listFakeRows{cols: []string{"id", "kind", "destination_id", "visibility", "version", "updated_at"}, failAfter: f.failNext}
		for _, d := range found {
			if (args[0] != nil && d.Kind != args[0].(string)) || (args[1] != nil && d.Ref <= args[1].(string)) {
				continue
			}
			if int64(len(out.vals)) == limit {
				break
			}
			out.vals = append(out.vals, []driver.Value{d.Ref, d.Kind, d.ID, d.Visibility, int64(d.Version), d.UpdatedAt})
		}
		return out, nil
	}
	return nil, errors.New("fake: unsupported query")
}

type listFakeRows struct {
	cols      []string
	vals      [][]driver.Value
	i         int
	failAfter bool // fail the read after the first row
}

func (r *listFakeRows) Columns() []string { return r.cols }
func (r *listFakeRows) Close() error      { return nil }
func (r *listFakeRows) Next(dest []driver.Value) error {
	if r.failAfter && r.i == 1 {
		return errors.New("fake: connection reset mid-read")
	}
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

// newListFake opens a database over a fresh fake holding the given ACL sources (each at
// the given version) and destinations.
func newListFake(t *testing.T, acls map[string]int64, dests []RegisteredDestination) (*sql.DB, *listFake) {
	t.Helper()
	listFakeOnce.Do(func() { sql.Register("contextfw-list-fake", listFakeDriver{}) })
	f := &listFake{acls: map[string]fakeACL{}, dests: dests, committed: map[string]fakeEvent{}}
	for id, v := range acls {
		f.acls[id] = fakeACL{version: v}
	}
	listFakes.Store(t.Name(), f)
	db, err := sql.Open("contextfw-list-fake", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(); listFakes.Delete(t.Name()) })
	return db, f
}

func (f *listFake) snapshot() (begins []bool, bound, execs []string, outbox [][]byte, limits []int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.begins), slices.Clone(f.bound), slices.Clone(f.execs), slices.Clone(f.outbox), slices.Clone(f.listLimit)
}

// addACL stores one more ACL between requests (a concurrent writer).
func (f *listFake) addACL(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acls[id] = fakeACL{version: 1}
}

func sourceN(n int) string { return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0xd00+n) }

func refN(n int) string { return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0xe00+n) }

func onHandlers(db *sql.DB) (http.Handler, http.Handler) {
	svc := NewService(db, WithPack(func(context.Context) bool { return true }),
		WithClock(func() time.Time { return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC) }))
	return NewHandler(svc), NewIFCHandler(svc)
}

type aclPageBody struct {
	Items      []SourceACL `json:"items"`
	NextCursor *string     `json:"next_cursor"`
}

func getACLPage(t *testing.T, h http.Handler, query string) aclPageBody {
	t.Helper()
	rec := ifcCall(h, ifcCtx(t, "admin", ""), http.MethodGet, "/v1/context/sources"+query, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list sources %q: want 200, got %d %s", query, rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list sources %q: Cache-Control %q", query, rec.Header().Get("Cache-Control"))
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil || raw["items"] == nil || raw["next_cursor"] == nil {
		t.Fatalf("list sources %q: body must carry items and next_cursor: %s", query, rec.Body.String())
	}
	var page aclPageBody
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page
}

// TestListSourcesPagesBySourceID: pages walk every ACL once in source_id order; next_cursor
// is the last item's source_id while more follow and null on the last page; the default
// page is 50 and 200 is accepted; the read binds the tenant in a read-only transaction and
// writes nothing. Keyset semantics: a row added below the cursor between pages is not shown,
// one added above it is, once; a valid cursor naming no row continues after it.
func TestListSourcesPagesBySourceID(t *testing.T) {
	order := []int{5, 1, 7, 3, 6, 2, 4}
	acls := map[string]int64{}
	for _, n := range order {
		acls[sourceN(n)] = int64(n)
	}
	db, fake := newListFake(t, acls, nil)
	h, _ := onHandlers(db)
	var seen []string
	query := "?limit=3"
	for pages := 0; ; pages++ {
		if pages > 3 {
			t.Fatalf("paging did not end: %v", seen)
		}
		page := getACLPage(t, h, query)
		for _, a := range page.Items {
			seen = append(seen, a.SourceID)
			if a.Version < 1 || !strings.HasPrefix(a.PolicyDigest, "sha256:") || a.TenantID != ifcTenant {
				t.Fatalf("item %s: version %d digest %q tenant %q", a.SourceID, a.Version, a.PolicyDigest, a.TenantID)
			}
		}
		if page.NextCursor == nil {
			if len(page.Items) != 1 {
				t.Fatalf("last page: want 1 item, got %d", len(page.Items))
			}
			break
		}
		if len(page.Items) != 3 || *page.NextCursor != page.Items[2].SourceID {
			t.Fatalf("page %d: next_cursor must be the last item's source_id: %d items, cursor %q", pages, len(page.Items), *page.NextCursor)
		}
		query = "?limit=3&cursor=" + *page.NextCursor
	}
	want := []string{sourceN(1), sourceN(2), sourceN(3), sourceN(4), sourceN(5), sourceN(6), sourceN(7)}
	if !slices.Equal(seen, want) {
		t.Fatalf("pages out of source_id order or not each once:\n got %v\nwant %v", seen, want)
	}
	begins, bound, execs, outbox, limits := fake.snapshot()
	if len(begins) != 3 || slices.Contains(begins, false) {
		t.Fatalf("each list read must be one read-only transaction: %v", begins)
	}
	if len(bound) != 3 || slices.ContainsFunc(bound, func(b string) bool { return b != ifcTenant }) {
		t.Fatalf("each list read must bind the caller's tenant: %v", bound)
	}
	if len(execs) != 0 || len(outbox) != 0 {
		t.Fatalf("a list read wrote: %v", execs)
	}
	if !slices.Equal(limits, []int64{4, 4, 4}) {
		t.Fatalf("store limit must be the page limit plus one: %v", limits)
	}

	many := map[string]int64{}
	for n := 1; n <= 51; n++ {
		many[sourceN(n)] = 1
	}
	db, _ = newListFake(t, many, nil)
	h, _ = onHandlers(db)
	page := getACLPage(t, h, "")
	if len(page.Items) != DefaultPageLimit || page.NextCursor == nil || *page.NextCursor != sourceN(50) {
		t.Fatalf("default page: want 50 items and cursor %s, got %d", sourceN(50), len(page.Items))
	}
	if page = getACLPage(t, h, "?limit=200"); len(page.Items) != 51 || page.NextCursor != nil {
		t.Fatalf("limit=200: want all 51 and no cursor, got %d", len(page.Items))
	}
	db, _ = newListFake(t, nil, nil)
	h, _ = onHandlers(db)
	if page = getACLPage(t, h, ""); page.Items == nil || len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatalf("empty tenant: want items [] and next_cursor null, got %+v", page)
	}

	db, moving := newListFake(t, map[string]int64{sourceN(20): 1, sourceN(40): 1, sourceN(60): 1, sourceN(80): 1}, nil)
	h, _ = onHandlers(db)
	first := getACLPage(t, h, "?limit=2")
	if first.NextCursor == nil || *first.NextCursor != sourceN(40) {
		t.Fatalf("keyset page 1: want cursor %s, got %v", sourceN(40), first.NextCursor)
	}
	moving.addACL(sourceN(30))
	moving.addACL(sourceN(50))
	var after []string
	for query := "?limit=2&cursor=" + *first.NextCursor; ; {
		p := getACLPage(t, h, query)
		for _, a := range p.Items {
			after = append(after, a.SourceID)
		}
		if p.NextCursor == nil {
			break
		}
		query = "?limit=2&cursor=" + *p.NextCursor
	}
	if !slices.Equal(after, []string{sourceN(50), sourceN(60), sourceN(80)}) {
		t.Fatalf("keyset: rows added between pages: want only the one above the cursor, once, got %v", after)
	}
	if p := getACLPage(t, h, "?cursor="+sourceN(55)); len(p.Items) != 2 || p.Items[0].SourceID != sourceN(60) {
		t.Fatalf("keyset: a cursor naming no row must continue after it, got %+v", p.Items)
	}
}

// TestListSourcesRefusesUnknownQuery: an unknown, repeated, empty or malformed parameter is
// 400 before any transaction opens, on both list reads.
func TestListSourcesRefusesUnknownQuery(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 1}, nil)
	sources, dests := onHandlers(db)
	for _, c := range []struct {
		h     http.Handler
		path  string
		query string
	}{
		{sources, "/v1/context/sources", "?x=1"},
		{sources, "/v1/context/sources", "?limit=0"},
		{sources, "/v1/context/sources", "?limit=201"},
		{sources, "/v1/context/sources", "?limit=abc"},
		{sources, "/v1/context/sources", "?limit=%2B5"},
		{sources, "/v1/context/sources", "?limit=05"},
		{sources, "/v1/context/sources", "?limit="},
		{sources, "/v1/context/sources", "?limit=1&limit=2"},
		{sources, "/v1/context/sources", "?cursor=not-a-uuid"},
		{sources, "/v1/context/sources", "?cursor="},
		{sources, "/v1/context/sources", "?kind=model"},
		{sources, "/v1/context/sources", "?limit=%zz"},
		{dests, "/v1/context/destinations", "?kind=agent"},
		{dests, "/v1/context/destinations", "?kind=Model"},
		{dests, "/v1/context/destinations", "?kind=model&kind=tool"},
		{dests, "/v1/context/destinations", "?limit=201"},
		{dests, "/v1/context/destinations", "?cursor=x"},
		{dests, "/v1/context/destinations", "?visibility=public"},
	} {
		rec := ifcCall(c.h, ifcCtx(t, "admin", ""), http.MethodGet, c.path+c.query, "")
		code, _ := errorDetails400(t, rec)
		if rec.Code != http.StatusBadRequest || code != "ERROR_CODE_V1_INVALID_ARGUMENT" {
			t.Fatalf("query %s%s: want 400 INVALID_ARGUMENT, got %d %s", c.path, c.query, rec.Code, rec.Body.String())
		}
	}
	if begins, _, _, _, _ := fake.snapshot(); len(begins) != 0 {
		t.Fatalf("a refused query reached the database: %d transactions", len(begins))
	}
}

func errorDetails400(t *testing.T, rec *httptest.ResponseRecorder) (string, []string) {
	t.Helper()
	var e struct {
		Code    string   `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return e.Code, e.Details
}

// TestContextListsFailClosed: with the pack off both reads are the unknown-path 404. Access
// comes before parameters: no identity is 401 and a role without agent.manage (auditor,
// change-approver, security-lead) is 403 even with a malformed query or If-Match, before any
// transaction; admin, operator and agent-owner may read. With no database a read is 503.
func TestContextListsFailClosed(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 1}, nil)
	offSvc := NewService(db, WithPack(func(context.Context) bool { return false }))
	off, offIFC := NewHandler(offSvc), NewIFCHandler(offSvc)
	ctx := ifcCtx(t, "admin", "")
	unknown := ifcCall(off, ctx, http.MethodGet, "/v1/context/nope", "")
	for _, c := range []struct {
		h    http.Handler
		path string
	}{{off, "/v1/context/sources"}, {off, "/v1/context/sources?x=1"}, {offIFC, "/v1/context/destinations"}, {offIFC, "/v1/context/destinations?kind=x"}} {
		if rec := ifcCall(c.h, ctx, http.MethodGet, c.path, ""); rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("pack off %s: %d %s", c.path, rec.Code, rec.Body.String())
		}
	}
	sources, dests := onHandlers(db)
	lists := []struct {
		h    http.Handler
		path string
	}{{sources, "/v1/context/sources"}, {dests, "/v1/context/destinations"}}
	for _, c := range lists {
		if rec := ifcCall(c.h, context.Background(), http.MethodGet, c.path+"?x=1", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("no identity %s?x=1: want 401, got %d", c.path, rec.Code)
		}
		for _, role := range []string{"auditor", "change-approver", "security-lead"} {
			for _, query := range []string{"", "?limit=0"} {
				if rec := ifcCall(c.h, ifcCtx(t, role, ""), http.MethodGet, c.path+query, ""); rec.Code != http.StatusForbidden {
					t.Fatalf("%s %s%s: want 403 without agent.manage, got %d", role, c.path, query, rec.Code)
				}
			}
		}
	}
	req := httptest.NewRequest(http.MethodPut, "/v1/context/sources/"+sourceN(1)+"/acl", strings.NewReader(putACLBody)).WithContext(ifcCtx(t, "auditor", "k-auditor"))
	req.Header.Set("If-Match", "abc")
	rec := httptest.NewRecorder()
	sources.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("auditor PUT with If-Match abc: want 403 before the If-Match shape, got %d", rec.Code)
	}
	if begins, _, _, _, _ := fake.snapshot(); len(begins) != 0 {
		t.Fatalf("a refused caller reached the database: %d transactions", len(begins))
	}
	for _, c := range lists {
		for _, role := range []string{"admin", "operator", "agent-owner"} {
			if rec := ifcCall(c.h, ifcCtx(t, role, ""), http.MethodGet, c.path, ""); rec.Code != http.StatusOK {
				t.Fatalf("%s %s: want 200, got %d %s", role, c.path, rec.Code, rec.Body.String())
			}
		}
	}
	noDB := NewService(nil, WithPack(func(context.Context) bool { return true }))
	for _, c := range []struct {
		h    http.Handler
		path string
	}{{NewHandler(noDB), "/v1/context/sources"}, {NewIFCHandler(noDB), "/v1/context/destinations"}} {
		if rec := ifcCall(c.h, ctx, http.MethodGet, c.path, ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("no db %s: want 503, got %d", c.path, rec.Code)
		}
	}
}

// TestContextListsDatabaseErrorIs503: a failing list query, or a read that fails after one
// row, is 503 UNAVAILABLE on both reads, never a short page.
func TestContextListsDatabaseErrorIs503(t *testing.T) {
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	dests := []RegisteredDestination{
		{Ref: refN(1), Kind: DestinationModel, ID: "model-a", Visibility: "public", Version: 1, UpdatedAt: at},
		{Ref: refN(2), Kind: DestinationModel, ID: "model-b", Visibility: "public", Version: 1, UpdatedAt: at},
	}
	for _, mode := range []string{"query fails", "read fails after one row"} {
		db, fake := newListFake(t, map[string]int64{sourceN(1): 1, sourceN(2): 1}, dests)
		fake.mu.Lock()
		fake.failQuery, fake.failNext = mode == "query fails", mode != "query fails"
		fake.mu.Unlock()
		sources, ifc := onHandlers(db)
		for _, c := range []struct {
			h    http.Handler
			path string
		}{{sources, "/v1/context/sources"}, {ifc, "/v1/context/destinations"}} {
			rec := ifcCall(c.h, ifcCtx(t, "admin", ""), http.MethodGet, c.path, "")
			code, _ := errorDetails400(t, rec)
			if rec.Code != http.StatusServiceUnavailable || code != "ERROR_CODE_V1_UNAVAILABLE" {
				t.Fatalf("%s %s: want 503 UNAVAILABLE, got %d %s", mode, c.path, rec.Code, rec.Body.String())
			}
		}
	}
}

type destPageBody struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func getDestPage(t *testing.T, h http.Handler, query string) destPageBody {
	t.Helper()
	rec := ifcCall(h, ifcCtx(t, "operator", ""), http.MethodGet, "/v1/context/destinations"+query, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list destinations %q: want 200, got %d %s", query, rec.Code, rec.Body.String())
	}
	var page destPageBody
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || page.Items == nil {
		t.Fatalf("list destinations %q: %v %s", query, err, rec.Body.String())
	}
	return page
}

func refsOf(p destPageBody) []string {
	out := []string{}
	for _, d := range p.Items {
		out = append(out, fmt.Sprint(d["destination_ref"]))
	}
	return out
}

// TestListDestinationsFiltersByKind: kind narrows the page to one kind, pages follow
// destination_ref order with the cursor, and each item carries exactly the registration
// fields.
func TestListDestinationsFiltersByKind(t *testing.T) {
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	dests := []RegisteredDestination{
		{Ref: refN(4), Kind: DestinationModel, ID: "model-d", Visibility: "public", Version: 1, UpdatedAt: at},
		{Ref: refN(2), Kind: DestinationTool, ID: "tool-b", Visibility: "private", Version: 2, UpdatedAt: at},
		{Ref: refN(5), Kind: DestinationTool, ID: "tool-e", Visibility: "public", Version: 1, UpdatedAt: at},
		{Ref: refN(1), Kind: DestinationModel, ID: "model-a", Visibility: "private", Version: 3, UpdatedAt: at},
		{Ref: refN(3), Kind: DestinationModel, ID: "model-c", Visibility: "public", Version: 1, UpdatedAt: at},
	}
	db, fake := newListFake(t, nil, dests)
	_, h := onHandlers(db)
	tools := getDestPage(t, h, "?kind=tool")
	if got := refsOf(tools); !slices.Equal(got, []string{refN(2), refN(5)}) || tools.NextCursor != nil {
		t.Fatalf("kind=tool: got %v cursor %v", got, tools.NextCursor)
	}
	first := getDestPage(t, h, "?kind=model&limit=2")
	if got := refsOf(first); !slices.Equal(got, []string{refN(1), refN(3)}) || first.NextCursor == nil || *first.NextCursor != refN(3) {
		t.Fatalf("kind=model page 1: got %v cursor %v", got, first.NextCursor)
	}
	second := getDestPage(t, h, "?kind=model&limit=2&cursor="+*first.NextCursor)
	if got := refsOf(second); !slices.Equal(got, []string{refN(4)}) || second.NextCursor != nil {
		t.Fatalf("kind=model page 2: got %v cursor %v", got, second.NextCursor)
	}
	all := getDestPage(t, h, "")
	if got := refsOf(all); !slices.Equal(got, []string{refN(1), refN(2), refN(3), refN(4), refN(5)}) {
		t.Fatalf("no kind: want every registration in destination_ref order, got %v", got)
	}
	modelsOnly, _ := newListFake(t, nil, dests[3:])
	_, onlyModels := onHandlers(modelsOnly)
	empty, _ := newListFake(t, nil, nil)
	_, none := onHandlers(empty)
	for _, c := range []struct {
		name  string
		h     http.Handler
		query string
	}{{"kind with no rows", onlyModels, "?kind=tool"}, {"no registrations", none, ""}} {
		rec := ifcCall(c.h, ifcCtx(t, "admin", ""), http.MethodGet, "/v1/context/destinations"+c.query, "")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, `"items":[]`) || !strings.Contains(body, `"next_cursor":null`) {
			t.Fatalf("empty page (%s): want items [] and next_cursor null, got %d %s", c.name, rec.Code, body)
		}
	}
	keys := []string{}
	for k := range all.Items[0] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if !slices.Equal(keys, []string{"destination_ref", "id", "kind", "updated_at", "version", "visibility"}) {
		t.Fatalf("item fields: %v", keys)
	}
	if all.Items[0]["id"] != "model-a" || all.Items[0]["visibility"] != "private" || all.Items[0]["version"] != float64(3) {
		t.Fatalf("item values: %v", all.Items[0])
	}
	begins, bound, execs, _, limits := fake.snapshot()
	if len(begins) != 4 || len(bound) != len(begins) {
		t.Fatalf("each destination read must be one transaction that binds the tenant once: %d transactions, %d bindings", len(begins), len(bound))
	}
	if slices.Contains(begins, false) || slices.ContainsFunc(bound, func(b string) bool { return b != ifcTenant }) || len(execs) != 0 {
		t.Fatalf("destination reads must be read-only, tenant-bound and write nothing: %v %v %v", begins, bound, execs)
	}
	if !slices.Equal(limits, []int64{51, 3, 3, 51}) {
		t.Fatalf("store limit must be the page limit plus one: %v", limits)
	}
}

const putACLBody = `{"allow_principals":["` + ifcPrincipal + `"],"allow_purposes":["support.answer"],"max_classification":"internal","allow_regions":[]}`

func putACL(t *testing.T, h http.Handler, source, key string, ifMatch ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/v1/context/sources/"+source+"/acl", strings.NewReader(putACLBody)).WithContext(ifcCtx(t, "admin", key))
	for _, v := range ifMatch {
		req.Header.Add("If-Match", v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func putVersion(t *testing.T, rec *httptest.ResponseRecorder, what string) int {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: want 200, got %d %s", what, rec.Code, rec.Body.String())
	}
	var acl SourceACL
	if err := json.Unmarshal(rec.Body.Bytes(), &acl); err != nil {
		t.Fatal(err)
	}
	return acl.Version
}

// outboxRequestHash reads request_sha256 from a recorded outbox payload.
func outboxRequestHash(t *testing.T, raw []byte) string {
	t.Helper()
	var event struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatalf("outbox payload: %v", err)
	}
	return fmt.Sprint(event.Data["request_sha256"])
}

func putACLInput(t *testing.T) ACLInput {
	t.Helper()
	var in ACLInput
	if err := json.Unmarshal([]byte(putACLBody), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

// TestPutACLIfMatchConflictIs412: a stale If-Match, or one on a source with no ACL, is 412
// FAILED_PRECONDITION with acl_version_conflict as the only detail and writes nothing; the
// current version, quoted or bare, replaces it and binds the precondition into the
// request hash.
func TestPutACLIfMatchConflictIs412(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	for i, c := range []struct{ name, source, ifMatch string }{
		{"stale If-Match", sourceN(1), `"1"`},
		{"future If-Match", sourceN(1), `"3"`},
		{"missing ACL", sourceN(9), `"1"`},
	} {
		rec := putACL(t, h, c.source, fmt.Sprintf("k-412-%d", i), c.ifMatch)
		var e struct {
			Code    string   `json:"code"`
			Message string   `json:"message"`
			Details []string `json:"details"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != http.StatusPreconditionFailed || e.Code != "ERROR_CODE_V1_FAILED_PRECONDITION" || e.Message != "precondition failed" ||
			!slices.Equal(e.Details, []string{ReasonACLVersionConflict}) {
			t.Fatalf("%s: want 412 FAILED_PRECONDITION [acl_version_conflict], got %d %s", c.name, rec.Code, rec.Body.String())
		}
	}
	if _, _, execs, _, _ := fake.snapshot(); len(execs) != 0 {
		t.Fatalf("a failed precondition wrote: %v", execs)
	}
	if v := putVersion(t, putACL(t, h, sourceN(1), "k-ok-quoted", `"2"`), "quoted current If-Match"); v != 3 {
		t.Fatalf("quoted current If-Match: want version 3, got %d", v)
	}
	if v := putVersion(t, putACL(t, h, sourceN(1), "k-ok-bare", `3`), "bare current If-Match"); v != 4 {
		t.Fatalf("bare current If-Match: want version 4, got %d", v)
	}
	_, _, execs, outbox, _ := fake.snapshot()
	if !slices.Equal(execs, []string{"update_acl", "audit", "outbox", "update_acl", "audit", "outbox"}) {
		t.Fatalf("each guarded replacement must update, audit and emit once: %v", execs)
	}
	in := putACLInput(t)
	if got, want := outboxRequestHash(t, outbox[0]), requestHash("put_acl", map[string]any{"source_id": sourceN(1), "acl": in, "if_match": 2}); got != want {
		t.Fatalf("request hash must bind the If-Match version: got %s want %s", got, want)
	}
}

// TestPutACLWithoutIfMatchStillReplaces: no If-Match keeps today's behaviour: it replaces
// whatever version is stored or creates version 1, and its request hash is the one earlier
// releases recorded.
func TestPutACLWithoutIfMatchStillReplaces(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	if v := putVersion(t, putACL(t, h, sourceN(1), "k-plain-1"), "replace without If-Match"); v != 3 {
		t.Fatalf("replace without If-Match: want version 3, got %d", v)
	}
	if v := putVersion(t, putACL(t, h, sourceN(8), "k-plain-2"), "create without If-Match"); v != 1 {
		t.Fatalf("create without If-Match: want version 1, got %d", v)
	}
	_, _, execs, outbox, _ := fake.snapshot()
	if !slices.Equal(execs, []string{"update_acl", "audit", "outbox", "insert_acl", "audit", "outbox"}) {
		t.Fatalf("writes without If-Match: %v", execs)
	}
	// The request_sha256 this exact source and body hashed to before If-Match existed.
	const before = "999fecc79b671e2707f99e31721cdf212250fe371efb948d02be9a8ef5ee7445"
	if got := outboxRequestHash(t, outbox[0]); got != before {
		t.Fatalf("request hash without If-Match changed: got %s want %s", got, before)
	}
}

// TestPutACLIfMatchReplaysFirst: a committed key is answered from its first commit before the
// precondition: after another key moved the ACL on, the same key and If-Match return the
// original version and terms with nothing written; the same key with another If-Match is
// 409.
func TestPutACLIfMatchReplaysFirst(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	if v := putVersion(t, putACL(t, h, sourceN(1), "k-replay", `"2"`), "first guarded PUT"); v != 3 {
		t.Fatalf("first guarded PUT: want version 3, got %d", v)
	}
	if v := putVersion(t, putACL(t, h, sourceN(1), "k-other"), "another key"); v != 4 {
		t.Fatalf("another key: want version 4, got %d", v)
	}
	_, _, before, _, _ := fake.snapshot()
	rec := putACL(t, h, sourceN(1), "k-replay", `"2"`)
	if rec.Code != http.StatusOK {
		t.Fatalf("replay with the same If-Match: want 200 with the original, got %d %s", rec.Code, rec.Body.String())
	}
	var acl SourceACL
	if err := json.Unmarshal(rec.Body.Bytes(), &acl); err != nil {
		t.Fatal(err)
	}
	if acl.Version != 3 || !slices.Equal(acl.AllowPurposes, []string{"support.answer"}) || acl.MaxClassification != "internal" ||
		!slices.Equal(acl.AllowPrincipals, []string{ifcPrincipal}) {
		t.Fatalf("replay with the same If-Match: want the original version 3 and terms, got %+v", acl)
	}
	if _, _, after, _, _ := fake.snapshot(); len(after) != len(before) {
		t.Fatalf("replay wrote: %v", after[len(before):])
	}
	rec = putACL(t, h, sourceN(1), "k-replay", `"3"`)
	if code, details := errorDetails400(t, rec); rec.Code != http.StatusConflict || code != "ERROR_CODE_V1_ALREADY_EXISTS" || details == nil || len(details) != 0 {
		t.Fatalf("same key with another If-Match: want 409 ALREADY_EXISTS with no detail, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestPutACLIfMatchRefusesMalformed: an If-Match that is not one version >= 1 is 400 before
// any transaction opens.
func TestPutACLIfMatchRefusesMalformed(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	for _, values := range [][]string{{"abc"}, {"0"}, {`"0"`}, {`W/"2"`}, {"*"}, {"1, 2"}, {""}, {`"2`}, {"2", "2"}, {"1234567890"}, {"-2"}} {
		rec := putACL(t, h, sourceN(1), "k-bad", values...)
		if _, details := errorDetails400(t, rec); rec.Code != http.StatusBadRequest || details == nil || len(details) != 0 {
			t.Fatalf("If-Match %q: want 400 with no detail, got %d %s", values, rec.Code, rec.Body.String())
		}
	}
	if begins, _, _, _, _ := fake.snapshot(); len(begins) != 0 {
		t.Fatalf("a malformed If-Match reached the database: %d transactions", len(begins))
	}
}

// putACLHeaders is putACL for any role and any headers.
func putACLHeaders(t *testing.T, h http.Handler, role, source, key, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/v1/context/sources/"+source+"/acl", strings.NewReader(body)).WithContext(ifcCtx(t, role, key))
	req.Header = header
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func createOnlyHeader() http.Header { return http.Header{"If-None-Match": {"*"}} }

// TestPutACLCreateOnly: If-None-Match: * creates version 1 for a source with no ACL. When one
// exists it is 412 FAILED_PRECONDITION with acl_exists as the only detail, judged on the row
// read FOR UPDATE under the source's lock, and nothing is written. The committed key replays
// its own answer although the list exists by then; the same key without the header is 409.
func TestPutACLCreateOnly(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	rec := putACLHeaders(t, h, "admin", sourceN(1), "k-exists", putACLBody, createOnlyHeader())
	code, details := errorDetails400(t, rec)
	if rec.Code != http.StatusPreconditionFailed || code != "ERROR_CODE_V1_FAILED_PRECONDITION" || !slices.Equal(details, []string{"acl_exists"}) {
		t.Fatalf("create only on a stored list: want 412 FAILED_PRECONDITION [acl_exists], got %d %s", rec.Code, rec.Body.String())
	}
	if _, _, execs, _, _ := fake.snapshot(); len(execs) != 0 {
		t.Fatalf("a refused create wrote: %v", execs)
	}
	fake.mu.Lock()
	steps := slices.Clone(fake.steps)
	fake.mu.Unlock()
	if rec := putACLHeaders(t, h, "auditor", sourceN(1), "k-auditor", putACLBody, createOnlyHeader()); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "acl_exists") {
		t.Fatalf("auditor creating on a stored list: want 403 without acl_exists, got %d %s", rec.Code, rec.Body.String())
	}
	if want := []string{"lock " + ifcTenant + ":contextfw:key:k-exists", "lock " + ifcTenant + ":contextfw:source:" + sourceN(1), "read FOR UPDATE"}; !slices.Equal(steps, want) {
		t.Fatalf("create only must judge the row under its locks: got %q want %q", steps, want)
	}

	first := putACLHeaders(t, h, "admin", sourceN(5), "k-create", putACLBody, createOnlyHeader())
	if v := putVersion(t, first, "create only on a new source"); v != 1 {
		t.Fatalf("create only on a new source: want version 1, got %d", v)
	}
	_, _, execs, outbox, _ := fake.snapshot()
	if !slices.Equal(execs, []string{"insert_acl", "audit", "outbox"}) {
		t.Fatalf("a create must insert, audit and emit once: %v", execs)
	}
	want := requestHash("put_acl", map[string]any{"source_id": sourceN(5), "acl": putACLInput(t), "if_none_match": "*"})
	if got := outboxRequestHash(t, outbox[0]); got != want {
		t.Fatalf("request hash must bind If-None-Match: got %s want %s", got, want)
	}
	again := putACLHeaders(t, h, "admin", sourceN(5), "k-create", putACLBody, createOnlyHeader())
	if again.Code != http.StatusOK || again.Body.String() != first.Body.String() {
		t.Fatalf("replay of a create: want the first answer, got %d %s", again.Code, again.Body.String())
	}
	if rec := putACL(t, h, sourceN(5), "k-create"); rec.Code != http.StatusConflict {
		t.Fatalf("the create's key without If-None-Match: want 409, got %d %s", rec.Code, rec.Body.String())
	}
	if _, _, after, _, _ := fake.snapshot(); len(after) != len(execs) {
		t.Fatalf("a replay or its conflict wrote: %v", after[len(execs):])
	}
}

// TestPutACLCreateOnlyRefusesMalformed: an If-None-Match that is not exactly one *, or one
// beside any If-Match, is 400 with no detail before any transaction opens.
func TestPutACLCreateOnlyRefusesMalformed(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{sourceN(1): 2}, nil)
	h, _ := onHandlers(db)
	for _, c := range []struct {
		name   string
		header http.Header
	}{
		{"a version", http.Header{"If-None-Match": {`"2"`}}},
		{"a quoted star", http.Header{"If-None-Match": {`"*"`}}},
		{"a weak tag", http.Header{"If-None-Match": {`W/"2"`}}},
		{"empty", http.Header{"If-None-Match": {""}}},
		{"a list", http.Header{"If-None-Match": {"*, *"}}},
		{"two headers", http.Header{"If-None-Match": {"*", "*"}}},
		{"beside a current If-Match", http.Header{"If-None-Match": {"*"}, "If-Match": {`"2"`}}},
		{"beside an empty If-Match", http.Header{"If-None-Match": {"*"}, "If-Match": {""}}},
	} {
		rec := putACLHeaders(t, h, "admin", sourceN(1), "k-bad", putACLBody, c.header)
		if code, details := errorDetails400(t, rec); rec.Code != http.StatusBadRequest || code != "ERROR_CODE_V1_INVALID_ARGUMENT" || details == nil || len(details) != 0 {
			t.Fatalf("If-None-Match, %s: want 400 with no detail, got %d %s", c.name, rec.Code, rec.Body.String())
		}
	}
	rec := putACLHeaders(t, h, "auditor", sourceN(1), "k-bad", putACLBody, http.Header{"If-None-Match": {`"2"`}})
	if _, details := errorDetails400(t, rec); rec.Code != http.StatusForbidden || details == nil || len(details) != 0 {
		t.Fatalf("auditor with a malformed If-None-Match: want 403 with no detail, got %d %s", rec.Code, rec.Body.String())
	}
	if begins, _, _, _, _ := fake.snapshot(); len(begins) != 0 {
		t.Fatalf("a malformed If-None-Match reached the database: %d transactions", len(begins))
	}
}

// TestACLMalformedSourceOpensNothing: a source_id that is no id is the plain 404 on both ACL
// routes and opens no transaction, so no list is stored under a stand-in id. Access is judged
// first (401, 403); the 404 comes before the shape of either precondition and before the
// list's own rules. The body is still decoded first (400).
func TestACLMalformedSourceOpensNothing(t *testing.T) {
	db, fake := newListFake(t, map[string]int64{"00000000-0000-7000-8000-000000000000": 1}, nil)
	h, _ := onHandlers(db)
	for _, source := range []string{"nope", strings.ToUpper(sourceN(0xabc)), "00000000-0000-0000-0000-000000000000", sourceN(1) + "%20"} {
		for _, c := range []struct {
			name, body string
			header     http.Header
		}{
			{"no precondition", putACLBody, http.Header{}},
			{"a malformed If-Match", putACLBody, http.Header{"If-Match": {"abc"}}},
			{"a malformed If-None-Match", putACLBody, http.Header{"If-None-Match": {"abc"}}},
			{"create only", putACLBody, createOnlyHeader()},
			{"an empty list", `{}`, http.Header{}},
		} {
			rec := putACLHeaders(t, h, "admin", source, "k-malformed", c.body, c.header)
			if code, details := errorDetails400(t, rec); rec.Code != http.StatusNotFound || code != "ERROR_CODE_V1_NOT_FOUND" || details == nil || len(details) != 0 {
				t.Fatalf("PUT malformed source_id %q with %s: want 404, got %d %s", source, c.name, rec.Code, rec.Body.String())
			}
		}
		if rec := ifcCall(h, ifcCtx(t, "admin", ""), http.MethodGet, "/v1/context/sources/"+source+"/acl", ""); rec.Code != http.StatusNotFound {
			t.Fatalf("GET malformed source_id %q: want 404, got %d %s", source, rec.Code, rec.Body.String())
		}
		if rec := putACLHeaders(t, h, "auditor", source, "k-malformed", putACLBody, http.Header{}); rec.Code != http.StatusForbidden {
			t.Fatalf("auditor PUT malformed source_id %q: want 403 before 404, got %d", source, rec.Code)
		}
		if rec := ifcCall(h, context.Background(), http.MethodPut, "/v1/context/sources/"+source+"/acl", putACLBody); rec.Code != http.StatusUnauthorized {
			t.Fatalf("no identity PUT malformed source_id %q: want 401 before 404, got %d", source, rec.Code)
		}
		if rec := putACLHeaders(t, h, "admin", source, "k-malformed", `{"x":1}`, http.Header{}); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT malformed source_id %q with an unknown field: want 400, got %d", source, rec.Code)
		}
	}
	if begins, _, execs, _, _ := fake.snapshot(); len(begins) != 0 || len(execs) != 0 {
		t.Fatalf("a malformed source_id reached the database: %d transactions, writes %v", len(begins), execs)
	}
}
