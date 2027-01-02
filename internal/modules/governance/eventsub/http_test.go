package eventsub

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const (
	unitPrincipal = "01999999-0000-7000-8000-0000000001c9"
	unitRequest   = "01999999-0000-7000-8000-0000000001d1"
	unitSubID     = "01999999-0000-7000-8000-0000000001e1"
	unitTrace     = "0123456789abcdef0123456789abcdef"
	unitSpan      = "0123456789abcdef"
	validBody     = `{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing"}`
)

func unitCtx(t *testing.T, role, key string, withActor bool) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenantA)
	if err != nil {
		t.Fatal(err)
	}
	if !withActor {
		return ctx
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan,
		IdempotencyKey: key, Environment: "staging"})
}

type answer struct {
	status  int
	code    string
	details []string
	cache   string
}

func serve(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) answer {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	a := answer{status: rec.Code, cache: rec.Header().Get("Cache-Control")}
	if rec.Code >= 400 {
		var e struct {
			Code    string   `json:"code"`
			Details []string `json:"details"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("%s %s: %d body %q", method, path, rec.Code, rec.Body.String())
		}
		a.code, a.details = e.Code, e.Details
	}
	return a
}

// routePath turns a Routes pattern into a method and a concrete path.
func routePath(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	return method, strings.ReplaceAll(path, "{id}", unitSubID)
}

// TestEventSubscriptionHandlerGuards (F2, F3, F7, F12, F13): every refusal the handler and the
// service make before the database. The Service has no database, so a request that passes every
// guard is 503.
func TestEventSubscriptionHandlerGuards(t *testing.T) {
	packOn := false
	svc := NewService(nil, WithPack(func(context.Context) bool { return packOn }), WithEgress(allowList(t, false, "hooks.example.com:443")))
	h := NewHandler(svc)
	expect := func(name string, got answer, status int, code string, details ...string) {
		t.Helper()
		if got.status != status || (code != "" && got.code != code) {
			t.Errorf("%s: %d %s, want %d %s", name, got.status, got.code, status, code)
		}
		if got.status >= 400 && !slices.Equal(got.details, append([]string{}, details...)) {
			t.Errorf("%s: details %v, want %v", name, got.details, details)
		}
		if got.cache != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, got.cache)
		}
	}

	// 1. Pack off: the handler's gate and the service's gate.
	admin := unitCtx(t, "admin", "k1", true)
	for _, pattern := range Routes {
		method, path := routePath(pattern)
		expect("pack off "+pattern, serve(t, h, admin, method, path, validBody), 404, "ERROR_CODE_V1_NOT_FOUND")
	}
	expect("pack off malformed POST", serve(t, h, admin, "POST", "/v1/event-subscriptions", "{"), 404, "ERROR_CODE_V1_NOT_FOUND")
	in := CreateInput{EventTypes: listp("platform.kill.engaged"), Endpoint: strp("https://hooks.example.com/ent"), SecretRef: strp("hooks-signing")}
	if _, err := svc.Create(admin, in); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Create: %v", err)
	}
	if _, err := svc.List(admin); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off List: %v", err)
	}
	if _, err := svc.Get(admin, unitSubID); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Get: %v", err)
	}
	if err := svc.Delete(admin, unitSubID); !errors.Is(err, ErrNotFound) {
		t.Errorf("pack off Delete: %v", err)
	}
	packOn = true

	// 2. A tenant but no actor.
	expect("no actor", serve(t, h, unitCtx(t, "", "", false), "GET", "/v1/event-subscriptions", ""), 401, "ERROR_CODE_V1_UNAUTHENTICATED")

	// 3. Roles.
	operator := unitCtx(t, "operator", "k1", true)
	auditor := unitCtx(t, "auditor", "k1", true)
	const denied = "ERROR_CODE_V1_PERMISSION_DENIED"
	expect("operator list", serve(t, h, operator, "GET", "/v1/event-subscriptions", ""), 403, denied)
	expect("operator create", serve(t, h, operator, "POST", "/v1/event-subscriptions", validBody), 403, denied)
	expect("operator delete", serve(t, h, operator, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 403, denied)
	expect("auditor create", serve(t, h, auditor, "POST", "/v1/event-subscriptions", validBody), 403, denied)
	expect("auditor delete", serve(t, h, auditor, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 403, denied)
	expect("auditor list", serve(t, h, auditor, "GET", "/v1/event-subscriptions", ""), 503, "ERROR_CODE_V1_UNAVAILABLE")

	// 4. Admin bodies.
	const invalid = "ERROR_CODE_V1_INVALID_ARGUMENT"
	expect("unknown field", serve(t, h, admin, "POST", "/v1/event-subscriptions",
		`{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing","extra":1}`), 400, invalid)
	expect("trailing data", serve(t, h, admin, "POST", "/v1/event-subscriptions", validBody+`{}`), 400, invalid)
	expect("missing endpoint", serve(t, h, admin, "POST", "/v1/event-subscriptions",
		`{"event_types":["platform.kill.engaged"],"secret_ref":"hooks-signing"}`), 400, invalid)
	for _, endpoint := range []string{"https://evil.example.org/x", "https://10.0.0.1/x", "https://hooks.example.com/a@b"} {
		body := `{"event_types":["platform.kill.engaged"],"endpoint":"` + endpoint + `","secret_ref":"hooks-signing"}`
		expect("endpoint "+endpoint, serve(t, h, admin, "POST", "/v1/event-subscriptions", body), 400, invalid, "endpoint_not_allowed")
	}
	oversize := `{"event_types":["platform.kill.engaged"],"endpoint":"https://hooks.example.com/ent","secret_ref":"` +
		strings.Repeat("a", maxBody) + `"}`
	expect("body over 64 KiB", serve(t, h, admin, "POST", "/v1/event-subscriptions", oversize), 400, invalid)
	expect("valid body", serve(t, h, admin, "POST", "/v1/event-subscriptions", validBody), 503, "ERROR_CODE_V1_UNAVAILABLE")

	// 5. An empty Idempotency-Key.
	expect("empty key", serve(t, h, unitCtx(t, "admin", "", true), "POST", "/v1/event-subscriptions", validBody), 400, invalid)

	// 6. Query strings, malformed ids, and every route reaching the service.
	expect("list query", serve(t, h, admin, "GET", "/v1/event-subscriptions?x=1", ""), 400, invalid)
	expect("get query", serve(t, h, admin, "GET", "/v1/event-subscriptions/"+unitSubID+"?x=1", ""), 400, invalid)
	expect("post query", serve(t, h, admin, "POST", "/v1/event-subscriptions?x=1", validBody), 400, invalid)
	expect("get malformed id", serve(t, h, admin, "GET", "/v1/event-subscriptions/not-a-uuid", ""), 404, "ERROR_CODE_V1_NOT_FOUND")
	expect("delete malformed id", serve(t, h, admin, "DELETE", "/v1/event-subscriptions/not-a-uuid", ""), 404, "ERROR_CODE_V1_NOT_FOUND")
	expect("list", serve(t, h, admin, "GET", "/v1/event-subscriptions", ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
	expect("get", serve(t, h, admin, "GET", "/v1/event-subscriptions/"+unitSubID, ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
	expect("delete", serve(t, h, admin, "DELETE", "/v1/event-subscriptions/"+unitSubID, ""), 503, "ERROR_CODE_V1_UNAVAILABLE")
}

// deliveryLog is a database that holds one subscription's delivery log, lowest id first, and answers exactly the
// statements the deliveries read sends. A statement of any other shape fails, so a changed query is a 503 the tests
// see. It records what it was asked.
type deliveryLog struct {
	mu       sync.Mutex
	rows     []Delivery
	readOnly []bool
	bound    []string
	reads    []string // each delivery statement, its white space folded
	args     [][]driver.Value
	limited  []int // for each time bound set, how many delivery reads came before it
	stopped  bool  // the database stops every bounded delivery read
	execs    int
}

func (l *deliveryLog) Connect(context.Context) (driver.Conn, error) { return deliveryConn{l}, nil }
func (l *deliveryLog) Driver() driver.Driver                        { return nil }

type deliveryConn struct{ l *deliveryLog }

func (c deliveryConn) Prepare(q string) (driver.Stmt, error) { return deliveryStmt{c.l, q}, nil }
func (c deliveryConn) Close() error                          { return nil }
func (c deliveryConn) Begin() (driver.Tx, error)             { return nil, errors.New("fake: BeginTx only") }
func (c deliveryConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	c.l.readOnly = append(c.l.readOnly, opts.ReadOnly)
	return deliveryTx{}, nil
}

type deliveryTx struct{}

func (deliveryTx) Commit() error   { return nil }
func (deliveryTx) Rollback() error { return nil }

type deliveryStmt struct {
	l *deliveryLog
	q string
}

func (s deliveryStmt) Close() error  { return nil }
func (s deliveryStmt) NumInput() int { return -1 }

func (s deliveryStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	if strings.Contains(s.q, "set_config('app.tenant_id'") {
		s.l.bound = append(s.l.bound, fmt.Sprint(args[0]))
		return driver.RowsAffected(0), nil
	}
	if s.q == "SET LOCAL statement_timeout = 10000" {
		s.l.limited = append(s.l.limited, len(s.l.reads))
		return driver.RowsAffected(0), nil
	}
	s.l.execs++
	return nil, errors.New("fake: a read wrote")
}

// The read without a query, as every release has sent it, and its three other shapes.
const (
	deliveriesHead     = `SELECT id::text, subscription_id::text, outbox_id::text, event_type, coalesce(replay_of::text, ''), state, attempts, last_status, reason, created_at, available_at, settled_at FROM event_deliveries WHERE tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid AND subscription_id = $1::uuid`
	oldestFirst        = deliveriesHead + ` AND id > $2::uuid ORDER BY id LIMIT $3`
	oldestFirstInState = deliveriesHead + ` AND id > $2::uuid AND state = $4 ORDER BY id LIMIT $3`
	newestFirst        = deliveriesHead + ` AND id < $2::uuid ORDER BY id DESC LIMIT $3`
	newestFirstInState = deliveriesHead + ` AND id < $2::uuid AND state = $4 ORDER BY id DESC LIMIT $3`
)

func (s deliveryStmt) Query(args []driver.Value) (driver.Rows, error) {
	l := s.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if strings.Contains(s.q, "FROM event_subscriptions WHERE id = $1::uuid") {
		return &deliveryRowSet{vals: [][]driver.Value{{args[0], "{platform.kill.engaged}", "https://hooks.example.com/ent", "ref",
			FormatCloudEvents, StateActive, unitPrincipal, unitSendTime, nil}}}, nil
	}
	q := strings.Join(strings.Fields(s.q), " ")
	l.reads, l.args = append(l.reads, q), append(l.args, slices.Clone(args))
	newest := q == newestFirst || q == newestFirstInState
	inState := q == oldestFirstInState || q == newestFirstInState
	if !newest && !inState && q != oldestFirst {
		return nil, errors.New("fake: unsupported query")
	}
	if l.stopped && len(l.limited) > 0 {
		return nil, &pq.Error{Code: "57014"} // canceling statement due to statement timeout
	}
	after, limit := args[1].(string), args[2].(int64)
	found := slices.Clone(l.rows)
	if newest {
		slices.Reverse(found)
	}
	out := &deliveryRowSet{}
	for _, d := range found {
		if (newest && d.ID >= after) || (!newest && d.ID <= after) || (inState && d.State != args[3].(string)) || int64(len(out.vals)) == limit {
			continue
		}
		var settled driver.Value
		if d.State != DeliveryPending {
			settled = unitSendTime.Add(time.Minute)
		}
		out.vals = append(out.vals, []driver.Value{d.ID, args[0], d.EventID, d.EventType, "", d.State, int64(1), int64(0), d.Reason,
			unitSendTime, unitSendTime.Add(30 * time.Second), settled})
	}
	return out, nil
}

type deliveryRowSet struct {
	vals [][]driver.Value
	i    int
}

func (r *deliveryRowSet) Columns() []string {
	if len(r.vals) == 0 {
		return []string{"none"}
	}
	return make([]string, len(r.vals[0]))
}
func (r *deliveryRowSet) Close() error { return nil }
func (r *deliveryRowSet) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

func unitDelivery(n int) string { return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0xf000+n) }

// newDeliveryLog is a handler over a log of n deliveries: number i is dead when i is a multiple of 3, pending when it
// leaves 1, delivered otherwise.
func newDeliveryLog(t *testing.T, n int) (http.Handler, *deliveryLog) {
	t.Helper()
	l := &deliveryLog{}
	for i := 1; i <= n; i++ {
		state := []string{DeliveryDead, DeliveryPending, DeliveryDelivered}[i%3]
		reason := map[string]string{DeliveryDead: ReasonReceiverUnavailable}[state]
		l.rows = append(l.rows, Delivery{ID: unitDelivery(i), EventID: unitDeliveryID, EventType: "platform.kill.engaged", State: state, Reason: reason})
	}
	db := sql.OpenDB(l)
	t.Cleanup(func() { _ = db.Close() })
	return NewHandler(NewService(db, WithPack(func(context.Context) bool { return true }))), l
}

const unitDeliveries = "/v1/event-subscriptions/" + unitSubID + "/deliveries"

// readDeliveries returns the answer's body and the numbers of its deliveries, in order.
func readDeliveries(t *testing.T, h http.Handler, query string) (string, []int) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", unitDeliveries+query, nil).WithContext(unitCtx(t, "auditor", "", true)))
	if rec.Code != http.StatusOK {
		t.Fatalf("deliveries%s: want 200, got %d %s", query, rec.Code, rec.Body.String())
	}
	var list struct {
		Items []Delivery `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Items == nil {
		t.Fatalf("deliveries%s: %v %s", query, err, rec.Body.String())
	}
	numbers := []int{}
	for _, d := range list.Items {
		var n int
		if _, err := fmt.Sscanf(d.ID[len(d.ID)-12:], "%x", &n); err != nil {
			t.Fatal(err)
		}
		numbers = append(numbers, n-0xf000)
	}
	return rec.Body.String(), numbers
}

func countdown(from, to int) []int {
	out := []int{}
	for i := from; i >= to; i-- {
		out = append(out, i)
	}
	return out
}

// TestDeliveriesOrderAndState: order=desc reads newest first and after continues to lower ids, each delivery once;
// order=asc is the default order; state narrows the page in both orders; every read is one read-only transaction
// bound to the caller's tenant. A read by state, and no other, sets its time bound first; past it the answer is 503.
func TestDeliveriesOrderAndState(t *testing.T) {
	h, l := newDeliveryLog(t, 205)
	var seen []int
	query := "?order=desc"
	for _, want := range []int{100, 100, 5} {
		_, page := readDeliveries(t, h, query)
		if len(page) != want {
			t.Fatalf("newest first %s: want %d deliveries, got %d", query, want, len(page))
		}
		seen = append(seen, page...)
		query = "?order=desc&after=" + unitDelivery(page[len(page)-1])
	}
	if !slices.Equal(seen, countdown(205, 1)) {
		t.Fatalf("newest first: want 205 down to 1, each once, got %v", seen)
	}
	if _, end := readDeliveries(t, h, "?order=desc&after="+unitDelivery(1)); len(end) != 0 {
		t.Fatalf("newest first after the oldest: want nothing, got %v", end)
	}

	h, l = newDeliveryLog(t, 9)
	for _, c := range []struct {
		query string
		want  []int
	}{
		{"?order=asc", []int{1, 2, 3, 4, 5, 6, 7, 8, 9}},
		{"?order=asc&after=" + unitDelivery(7), []int{8, 9}},
		{"?state=dead", []int{3, 6, 9}},
		{"?state=pending", []int{1, 4, 7}},
		{"?state=delivered", []int{2, 5, 8}},
		{"?state=dead&after=" + unitDelivery(3), []int{6, 9}},
		{"?order=desc&state=dead", []int{9, 6, 3}},
		{"?after=" + unitDelivery(9) + "&state=dead&order=desc", []int{6, 3}},
	} {
		if _, got := readDeliveries(t, h, c.query); !slices.Equal(got, c.want) {
			t.Fatalf("deliveries%s: want %v, got %v", c.query, c.want, got)
		}
	}
	if len(l.reads) != 8 || slices.Contains(l.readOnly, false) || len(l.bound) != 8 || l.execs != 0 ||
		slices.ContainsFunc(l.bound, func(b string) bool { return b != unitTenantA }) {
		t.Fatalf("each read must be one read-only transaction bound to the tenant: %v %v, %d writes", l.readOnly, l.bound, l.execs)
	}
	if !slices.Equal(l.limited, []int{2, 3, 4, 5, 6, 7}) {
		t.Fatalf("each read by state, and no other, must set its time bound first: %v", l.limited)
	}
	h, l = newDeliveryLog(t, 3)
	l.stopped = true
	if got := serve(t, h, unitCtx(t, "auditor", "", true), "GET", unitDeliveries+"?state=dead", ""); got.status != 503 || got.code != "ERROR_CODE_V1_UNAVAILABLE" || len(got.details) != 0 {
		t.Fatalf("a read by state past its bound: want 503 UNAVAILABLE, got %d %s %v", got.status, got.code, got.details)
	}
}

// TestDeliveriesDefaultUnchanged: without order or state the read is the statement, the arguments and the answer
// every earlier release gave: lowest id first, 100 at a time, an empty after being the start of the log. It sets no
// time bound.
func TestDeliveriesDefaultUnchanged(t *testing.T) {
	const start = "00000000-0000-0000-0000-000000000000"
	h, l := newDeliveryLog(t, 101)
	for i, c := range []struct{ query, after string }{{"", start}, {"?after=", start}, {"?after=" + unitDelivery(100), unitDelivery(100)}} {
		_, got := readDeliveries(t, h, c.query)
		if c.after == start && (len(got) != 100 || got[0] != 1 || got[99] != 100) || c.after != start && !slices.Equal(got, []int{101}) {
			t.Fatalf("deliveries%q: got %v", c.query, got)
		}
		if l.reads[i] != oldestFirst || !slices.Equal(l.args[i], []driver.Value{unitSubID, c.after, int64(100)}) {
			t.Fatalf("deliveries%q: the default statement changed: %s %v", c.query, l.reads[i], l.args[i])
		}
	}
	if len(l.limited) != 0 {
		t.Fatalf("a read without state set a time bound: %v", l.limited)
	}
	h, _ = newDeliveryLog(t, 1)
	const want = `{"items":[{"id":"01999999-0000-7000-8000-00000000f001","subscription_id":"` + unitSubID + `","event_id":"` + unitDeliveryID +
		`","event_type":"platform.kill.engaged","state":"pending","attempts":1,"last_status":0,"reason":"","created_at":"2026-12-02T09:00:00Z",` +
		`"next_attempt_at":"2026-12-02T09:00:30Z"}]}` + "\n"
	if body, _ := readDeliveries(t, h, ""); body != want {
		t.Fatalf("the default answer changed:\n got %s\nwant %s", body, want)
	}
	h, _ = newDeliveryLog(t, 0)
	if body, _ := readDeliveries(t, h, ""); body != "{\"items\":[]}\n" {
		t.Fatalf("an empty log: got %s", body)
	}
}

// TestDeliveriesRefusesBadQuery: an unknown, repeated or malformed parameter is 400 with no detail, before any
// transaction.
func TestDeliveriesRefusesBadQuery(t *testing.T) {
	h, l := newDeliveryLog(t, 3)
	admin := unitCtx(t, "admin", "", true)
	for _, query := range []string{"order=", "order=DESC", "order=newest", "order=desc&order=desc", "order=asc&order=desc", "state=", "state=Dead",
		"state=settled", "state=dead,pending", "state=dead&state=dead", "after=not-a-uuid", "order=desc&after=not-a-uuid",
		"after=" + unitDeliveryID + "&after=" + unitDeliveryID, "limit=10", "order=desc&x=1", "state=%zz", "after=%zz", "order=desc;state=dead"} {
		got := serve(t, h, admin, "GET", unitDeliveries+"?"+query, "")
		if got.status != 400 || got.code != "ERROR_CODE_V1_INVALID_ARGUMENT" || got.details == nil || len(got.details) != 0 {
			t.Errorf("deliveries?%s: want 400 INVALID_ARGUMENT without details, got %d %s %v", query, got.status, got.code, got.details)
		}
	}
	if len(l.readOnly) != 0 {
		t.Errorf("a refused query reached the database: %d transactions", len(l.readOnly))
	}
}
