//go:build integration

package eventsub

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	requestID      = "01999999-0000-7000-8000-0000000000b1"
	traceID        = "0123456789abcdef0123456789abcdef"
	spanID         = "0123456789abcdef"
	adminID        = "01999999-0000-7000-8000-0000000000c9"
	auditorID      = "01999999-0000-7000-8000-0000000000ca"
	operatorID     = "01999999-0000-7000-8000-0000000000cb"
	b1Endpoint     = "https://hooks.example.com/ent/events"
	pathSubs       = "/v1/event-subscriptions"
	typeKill       = "platform.kill.engaged"
	typeApproval   = "agp.approval.requested"
	b1SecretName   = "hooks-signing"
	permissionDeny = "ERROR_CODE_V1_PERMISSION_DENIED"
)

// base is the first instant of each env's clock; every clock call advances it by one second, so rows
// created in sequence have distinct, ordered created_at values.
var base = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

type pgFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
}

var (
	fixtureOnce sync.Once
	fixture     *pgFixture
	fixtureErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixture != nil {
		if fixture.app != nil {
			_ = fixture.app.Close()
		}
		if fixture.admin != nil {
			_ = fixture.admin.Close()
		}
		if fixture.container != nil {
			_ = fixture.container.Terminate(context.Background())
		}
	}
	os.Exit(code)
}

type env struct {
	svc     *Service
	handler http.Handler
	mu      sync.Mutex
	ticks   int
	last    time.Time
}

func (e *env) tick() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ticks++
	e.last = base.Add(time.Duration(e.ticks) * time.Second)
	return e.last
}

func (e *env) lastTick() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

func testEgress(t *testing.T) *netutil.AllowList { return allowList(t, false, "hooks.example.com:443") }

func newEnv(t *testing.T, db *sql.DB) *env {
	t.Helper()
	e := &env{}
	e.svc = NewService(db, WithPack(func(context.Context) bool { return true }), WithEgress(testEgress(t)), WithClock(e.tick))
	e.handler = NewHandler(e.svc)
	return e
}

// freshTenants gives each test its own tenants: rows, audit rows and events are retained, so tests share
// the fixture database without sharing a tenant.
func freshTenants(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		id, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id
	}
	return out
}

func actorCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "staging"})
}

func (e *env) do(ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func b1(endpoint string) string {
	return `{"event_types":["` + typeKill + `","` + typeApproval + `"],"endpoint":"` + endpoint + `","secret_ref":"` + b1SecretName + `"}`
}

func bodyWith(eventTypes []string, endpoint string) string {
	raw, _ := json.Marshal(map[string]any{"event_types": eventTypes, "endpoint": endpoint, "secret_ref": b1SecretName})
	return string(raw)
}

func decodeSub(t *testing.T, rec *httptest.ResponseRecorder) Subscription {
	t.Helper()
	var s Subscription
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return s
}

func (e *env) create(t *testing.T, tenant, key, body string) Subscription {
	t.Helper()
	rec := e.do(actorCtx(t, tenant, adminID, "admin", key), http.MethodPost, pathSubs, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s: %d %s", key, rec.Code, rec.Body.String())
	}
	return decodeSub(t, rec)
}

func (e *env) list(t *testing.T, tenant string) []Subscription {
	t.Helper()
	rec := e.do(actorCtx(t, tenant, adminID, "admin", ""), http.MethodGet, pathSubs, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var out struct{ Items []Subscription }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Items
}

func errorOf(t *testing.T, rec *httptest.ResponseRecorder) (string, []string) {
	t.Helper()
	var e struct {
		Code    string   `json:"code"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return e.Code, e.Details
}

func ids(subs []Subscription) []string {
	out := []string{}
	for _, s := range subs {
		out = append(out, s.ID)
	}
	return out
}

type counts struct{ rows, audit, outbox int }

// countsOf reads, on the superuser pool, a tenant's rows and this module's audit rows and events.
func countsOf(t *testing.T, tenant string) counts {
	t.Helper()
	fx := mustFixture(t)
	var c counts
	for _, q := range []struct {
		query string
		into  *int
	}{
		{`SELECT count(*) FROM event_subscriptions WHERE tenant_id = $1`, &c.rows},
		{`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.event_subscription.%'`, &c.audit},
		{`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type LIKE 'agp.event_subscription.%'`, &c.outbox},
	} {
		if err := fx.admin.QueryRow(q.query, tenant).Scan(q.into); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func scalar(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := mustFixture(t).admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestEventSubscriptionLifecycle (F7, F9, F10): create, replay, key reuse, list, read, the redacted audit
// row and event, delete and its replay, and the deleted row's views.
func TestEventSubscriptionLifecycle(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenantA := freshTenants(t, 1)[0]
	admin := func(key string) context.Context { return actorCtx(t, tenantA, adminID, "admin", key) }

	// 1. Create.
	first := e.do(admin("k1"), http.MethodPost, pathSubs, b1(b1Endpoint))
	if first.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", first.Code, first.Body.String())
	}
	sub := decodeSub(t, first)
	if !slices.Equal(sub.EventTypes, []string{typeKill, typeApproval}) || sub.Endpoint != b1Endpoint ||
		sub.SecretRef != "tenants/"+tenantA+"/event-subscriptions/"+b1SecretName || sub.Format != FormatCloudEvents ||
		sub.State != StateActive || sub.CreatedBy != adminID || !types.Valid(types.PrincipalID(sub.ID)) {
		t.Fatalf("created: %+v", sub)
	}
	var raw map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["deleted_at"]; ok {
		t.Fatalf("an active subscription carries deleted_at: %s", first.Body.String())
	}

	// 2. A replay returns the same subscription and writes nothing.
	again := e.do(admin("k1"), http.MethodPost, pathSubs, b1(b1Endpoint))
	if again.Code != http.StatusCreated || !bytes.Equal(again.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("replay: %d %s, want %s", again.Code, again.Body.String(), first.Body.String())
	}
	if c := countsOf(t, tenantA); c != (counts{1, 1, 1}) {
		t.Fatalf("after the replay: %+v", c)
	}

	// 3. The key with another body.
	if rec := e.do(admin("k1"), http.MethodPost, pathSubs, b1(b1Endpoint+"/other")); rec.Code != http.StatusConflict {
		t.Fatalf("key reuse: %d %s", rec.Code, rec.Body.String())
	}
	if c := countsOf(t, tenantA); c != (counts{1, 1, 1}) {
		t.Fatalf("after the key reuse: %+v", c)
	}

	// 4. List and read.
	if got := e.list(t, tenantA); len(got) != 1 || got[0].ID != sub.ID {
		t.Fatalf("list: %+v", got)
	}
	read := e.do(admin(""), http.MethodGet, pathSubs+"/"+sub.ID, "")
	if read.Code != http.StatusOK || !bytes.Equal(read.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("read: %d %s", read.Code, read.Body.String())
	}

	// 5. The audit row and the event carry digests, never the endpoint or the secret reference.
	var auditPayload, outboxPayload string
	if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = $2
		ORDER BY sequence DESC LIMIT 1`, tenantA, actionCreate).Scan(&auditPayload); err != nil {
		t.Fatal(err)
	}
	if err := fx.admin.QueryRow(`SELECT payload::text FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenantA, eventCreated).
		Scan(&outboxPayload); err != nil {
		t.Fatal(err)
	}
	var auditData map[string]string
	if err := json.Unmarshal([]byte(auditPayload), &auditData); err != nil {
		t.Fatal(err)
	}
	if auditData["endpoint_sha256"] != sha256Hex(b1Endpoint) || auditData["event_types"] != typeKill+","+typeApproval ||
		auditData["format"] != FormatCloudEvents {
		t.Fatalf("audit payload: %s", auditPayload)
	}
	var event struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(outboxPayload), &event); err != nil {
		t.Fatal(err)
	}
	if event.Data["endpoint_sha256"] != sha256Hex(b1Endpoint) {
		t.Fatalf("event data: %s", outboxPayload)
	}
	for _, leak := range []string{"hooks.example.com", b1SecretName} {
		if strings.Contains(auditPayload, leak) || strings.Contains(outboxPayload, leak) {
			t.Fatalf("payload carries %q: audit %s outbox %s", leak, auditPayload, outboxPayload)
		}
	}

	// 6. Delete, its replay, a second delete and the key's reuse.
	if rec := e.do(admin("k2"), http.MethodDelete, pathSubs+"/"+sub.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	deletedAt := e.lastTick()
	if rec := e.do(admin("k2"), http.MethodDelete, pathSubs+"/"+sub.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete replay: %d %s", rec.Code, rec.Body.String())
	}
	if n := scalar(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenantA, actionDelete); n != 1 {
		t.Fatalf("delete audit rows: %d", n)
	}
	var state string
	var at time.Time
	if err := fx.admin.QueryRow(`SELECT state, deleted_at FROM event_subscriptions WHERE id = $1`, sub.ID).Scan(&state, &at); err != nil {
		t.Fatal(err)
	}
	if state != StateDeleted || !at.Equal(deletedAt) {
		t.Fatalf("deleted row: %s %s, want deleted %s", state, at, deletedAt)
	}
	if rec := e.do(admin("k3"), http.MethodDelete, pathSubs+"/"+sub.ID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(admin("k2"), http.MethodPost, pathSubs, b1(b1Endpoint)); rec.Code != http.StatusConflict {
		t.Fatalf("delete key reused for a create: %d %s", rec.Code, rec.Body.String())
	}

	// 7. The deleted row is readable by id and absent from the list.
	read = e.do(admin(""), http.MethodGet, pathSubs+"/"+sub.ID, "")
	if got := decodeSub(t, read); read.Code != http.StatusOK || got.State != StateDeleted || got.DeletedAt == nil || !got.DeletedAt.Equal(deletedAt) {
		t.Fatalf("read deleted: %d %s", read.Code, read.Body.String())
	}
	listed := e.do(admin(""), http.MethodGet, pathSubs, "")
	if strings.TrimSpace(listed.Body.String()) != `{"items":[]}` {
		t.Fatalf("list after delete: %s", listed.Body.String())
	}

	// 8. The create key replays the row in its current state.
	if rec := e.do(admin("k1"), http.MethodPost, pathSubs, b1(b1Endpoint)); rec.Code != http.StatusCreated || decodeSub(t, rec).State != StateDeleted {
		t.Fatalf("create replay after delete: %d %s", rec.Code, rec.Body.String())
	}
}

// TestEventSubscriptionIsolation (F1): an eligible owner and a cross-tenant negative for every route, and
// the policy's WITH CHECK half for the application role.
func TestEventSubscriptionIsolation(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenants := freshTenants(t, 2)
	tenantA, tenantB := tenants[0], tenants[1]

	sA := e.create(t, tenantA, "ka1", b1(b1Endpoint))
	asB := func(key string) context.Context { return actorCtx(t, tenantB, adminID, "admin", key) }
	if rec := e.do(asB(""), http.MethodGet, pathSubs+"/"+sA.ID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("B reads A's subscription: %d %s", rec.Code, rec.Body.String())
	}
	if got := e.list(t, tenantB); len(got) != 0 {
		t.Fatalf("B lists A's subscriptions: %+v", got)
	}
	if rec := e.do(asB("kb1"), http.MethodDelete, pathSubs+"/"+sA.ID, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("B deletes A's subscription: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(actorCtx(t, tenantA, adminID, "admin", ""), http.MethodGet, pathSubs+"/"+sA.ID, ""); rec.Code != http.StatusOK ||
		decodeSub(t, rec).State != StateActive {
		t.Fatalf("A's subscription after B's delete: %d %s", rec.Code, rec.Body.String())
	}

	sB := e.create(t, tenantB, "kb2", b1(b1Endpoint))
	if sB.SecretRef != "tenants/"+tenantB+"/event-subscriptions/"+b1SecretName {
		t.Fatalf("B's secret_ref: %s", sB.SecretRef)
	}

	// WITH CHECK: an insert for B in a transaction bound to A.
	before := countsOf(t, tenantB).rows
	ctxA, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctxA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tenancy.BindTx(ctxA, tx); err != nil {
		t.Fatal(err)
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := SecretRef(tenantB, b1SecretName)
	err = insertSubscription(ctxA, tx, tenantB, Subscription{ID: id, EventTypes: []string{typeKill}, Endpoint: b1Endpoint, SecretRef: ref,
		Format: FormatCloudEvents, CreatedBy: adminID, CreatedAt: base})
	_ = tx.Rollback()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Fatalf("insert for B bound to A: %v, want SQLSTATE 42501", err)
	}
	if after := countsOf(t, tenantB).rows; after != before {
		t.Fatalf("B's rows %d -> %d", before, after)
	}

	if got := ids(e.list(t, tenantA)); !slices.Equal(got, []string{sA.ID}) {
		t.Fatalf("A's list: %v", got)
	}
	if got := ids(e.list(t, tenantB)); !slices.Equal(got, []string{sB.ID}) {
		t.Fatalf("B's list: %v", got)
	}
}

// TestEventSubscriptionLimit (F6): the 21st active subscription is a named 429 that writes nothing; a
// replay at the cap still answers 201; a deletion frees a place; another tenant is not affected.
func TestEventSubscriptionLimit(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenants := freshTenants(t, 2)
	tenantA, tenantB := tenants[0], tenants[1]

	var last Subscription
	for i := 1; i <= MaxActivePerTenant; i++ {
		last = e.create(t, tenantA, "c"+strconv.Itoa(i), b1(b1Endpoint))
	}
	full := countsOf(t, tenantA)
	if full != (counts{20, 20, 20}) {
		t.Fatalf("at the cap: %+v", full)
	}
	if replayed := e.create(t, tenantA, "c20", b1(b1Endpoint)); replayed.ID != last.ID {
		t.Fatalf("replay at the cap: %s, want %s", replayed.ID, last.ID)
	}
	if c := countsOf(t, tenantA); c != full {
		t.Fatalf("after the replay at the cap: %+v", c)
	}
	rec := e.do(actorCtx(t, tenantA, adminID, "admin", "c21"), http.MethodPost, pathSubs, b1(b1Endpoint))
	if code, _ := errorOf(t, rec); rec.Code != http.StatusTooManyRequests || code != "ERROR_CODE_V1_RESOURCE_EXHAUSTED" {
		t.Fatalf("21st: %d %s", rec.Code, rec.Body.String())
	}
	if c := countsOf(t, tenantA); c != full {
		t.Fatalf("after the 21st: %+v", c)
	}
	if rec := e.do(actorCtx(t, tenantA, adminID, "admin", "d1"), http.MethodDelete, pathSubs+"/"+last.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	e.create(t, tenantA, "c22", b1(b1Endpoint))
	e.create(t, tenantB, "c1", b1(b1Endpoint))
}

// TestEventSubscriptionRoleChecks (F2): each role against each route, writing nothing when refused.
func TestEventSubscriptionRoleChecks(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenantA := freshTenants(t, 1)[0]
	sub := e.create(t, tenantA, "r1", b1(b1Endpoint))
	baseline := countsOf(t, tenantA)
	byID := pathSubs + "/" + sub.ID

	auditor := actorCtx(t, tenantA, auditorID, "auditor", "r2")
	for _, path := range []string{pathSubs, byID} {
		if rec := e.do(auditor, http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Fatalf("auditor GET %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	operator := actorCtx(t, tenantA, operatorID, "operator", "r3")
	for _, c := range []struct {
		name         string
		ctx          context.Context
		method, path string
	}{
		{"auditor POST", auditor, http.MethodPost, pathSubs},
		{"auditor DELETE", auditor, http.MethodDelete, byID},
		{"operator GET", operator, http.MethodGet, pathSubs},
		{"operator POST", operator, http.MethodPost, pathSubs},
		{"operator DELETE", operator, http.MethodDelete, byID},
		{"agent-owner POST", actorCtx(t, tenantA, operatorID, "agent-owner", "r4"), http.MethodPost, pathSubs},
		{"change-approver POST", actorCtx(t, tenantA, operatorID, "change-approver", "r5"), http.MethodPost, pathSubs},
	} {
		body := ""
		if c.method == http.MethodPost {
			body = b1(b1Endpoint)
		}
		rec := e.do(c.ctx, c.method, c.path, body)
		code, details := errorOf(t, rec)
		if rec.Code != http.StatusForbidden || code != permissionDeny || len(details) != 0 {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body.String())
		}
		if got := countsOf(t, tenantA); got != baseline {
			t.Fatalf("%s wrote: %+v", c.name, got)
		}
	}
	if rec := e.do(actorCtx(t, tenantA, adminID, "admin", ""), http.MethodPost, pathSubs, b1(b1Endpoint)); rec.Code != http.StatusBadRequest {
		t.Fatalf("admin without a key: %d %s", rec.Code, rec.Body.String())
	}
	if got := countsOf(t, tenantA); got != baseline {
		t.Fatalf("refusals wrote: %+v", got)
	}
}

// activeFor runs ActiveFor in a transaction on db; bind binds it to tenant through tenancy.BindTx, raw
// sets app.tenant_id directly (the superuser case), and neither leaves it unbound.
func activeFor(t *testing.T, db *sql.DB, tenant, eventType string, bind, raw bool) []Subscription {
	t.Helper()
	ctx := context.Background()
	if bind {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if bind {
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if raw {
		if _, err = tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	subs, err := ActiveFor(ctx, tx, eventType)
	if err != nil {
		t.Fatal(err)
	}
	return subs
}

// TestActiveForDelivery (F11): delivery's read returns exactly the bound tenant's active subscriptions of a
// type, oldest first, also on a connection that bypasses RLS.
func TestActiveForDelivery(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenants := freshTenants(t, 2)
	tenantA, tenantB := tenants[0], tenants[1]
	s1 := e.create(t, tenantA, "a1", bodyWith([]string{typeKill}, b1Endpoint))
	s2 := e.create(t, tenantA, "a2", bodyWith([]string{typeKill, typeApproval}, b1Endpoint))
	s3 := e.create(t, tenantA, "a3", bodyWith([]string{typeApproval}, b1Endpoint))
	s4 := e.create(t, tenantA, "a4", bodyWith([]string{typeKill}, b1Endpoint))
	if rec := e.do(actorCtx(t, tenantA, adminID, "admin", "a5"), http.MethodDelete, pathSubs+"/"+s4.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete s4: %d %s", rec.Code, rec.Body.String())
	}
	sB := e.create(t, tenantB, "b1", bodyWith([]string{typeKill}, b1Endpoint))

	for _, c := range []struct {
		tenant, eventType string
		want              []string
	}{
		{tenantA, typeKill, []string{s1.ID, s2.ID}},
		{tenantA, typeApproval, []string{s2.ID, s3.ID}},
		{tenantA, "agp.unknown.type", []string{}},
		{tenantB, typeKill, []string{sB.ID}},
	} {
		subs := activeFor(t, fx.app, c.tenant, c.eventType, true, false)
		if got := ids(subs); !slices.Equal(got, c.want) {
			t.Fatalf("ActiveFor(%s, %s) = %v, want %v", c.tenant, c.eventType, got, c.want)
		}
		for _, s := range subs {
			if !ValidSecretRef(c.tenant, s.SecretRef) || !ValidEndpoint(testEgress(t), s.Endpoint) {
				t.Fatalf("delivery re-check refused %+v", s)
			}
		}
	}
	if ValidSecretRef(tenantB, s1.SecretRef) {
		t.Fatal("B accepted A's secret reference")
	}
	if got := ids(activeFor(t, fx.admin, tenantA, typeKill, false, true)); !slices.Equal(got, []string{s1.ID, s2.ID}) {
		t.Fatalf("superuser bound to A: %v", got)
	}
	if got := ids(activeFor(t, fx.admin, tenantA, typeKill, false, false)); len(got) != 0 {
		t.Fatalf("superuser unbound: %v", got)
	}
}

// TestEventSubscriptionKeyLock (F7): a create waits while its key's advisory lock is held, then commits;
// the same key afterwards replays.
func TestEventSubscriptionKeyLock(t *testing.T) {
	fx := mustFixture(t)
	e := newEnv(t, fx.app)
	tenantA := freshTenants(t, 1)[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	holder, err := fx.admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantA+":eventsub:key:kl"); err != nil {
		t.Fatal(err)
	}
	reqCtx := actorCtx(t, tenantA, adminID, "admin", "kl")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- e.do(reqCtx, http.MethodPost, pathSubs, b1(b1Endpoint)) }()

	deadline := time.Now().Add(10 * time.Second)
	for scalar(t, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND wait_event = 'advisory'`) == 0 {
		if time.Now().After(deadline) {
			_ = holder.Rollback()
			<-done
			t.Fatal("the create never waited on its key lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	var first *httptest.ResponseRecorder
	select {
	case first = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the create did not finish after the lock was released")
	}
	if first.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", first.Code, first.Body.String())
	}
	if again := e.create(t, tenantA, "kl", b1(b1Endpoint)); again.ID != decodeSub(t, first).ID {
		t.Fatalf("replay: %s, want %s", again.ID, decodeSub(t, first).ID)
	}
	if c := countsOf(t, tenantA); c != (counts{1, 1, 1}) {
		t.Fatalf("after the replay: %+v", c)
	}
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

// startFixture builds the schema with the real embedded per-module runner, then connects as the
// non-superuser, non-BYPASSRLS application role.
func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "eventsub"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	adminDB, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "eventsub"))
	if err != nil {
		return fx, err
	}
	fx.admin = adminDB
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = adminDB.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: adminDB, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = adminDB.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = adminDB.Exec("GRANT CONNECT ON DATABASE eventsub TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "eventsub"))
	if err != nil {
		return fx, err
	}
	fx.app = app
	if err = app.PingContext(ctx); err != nil {
		return fx, err
	}
	return fx, nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// loggedDeliveries stores n deliveries of an active subscription of tenant, oldest first, and settles every third one
// dead and the one before it delivered. It returns the subscription and the log, lowest id first.
func loggedDeliveries(t *testing.T, tenant string, n int) (string, []deliveryRow) {
	t.Helper()
	sub := subscribe(t, tenant, time.Now().Add(-time.Hour), typeKill)
	admin := mustFixture(t).admin
	if _, err := admin.Exec(`INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type)
		SELECT uuidv7(), $1, $2, gen_random_uuid(), $3 FROM generate_series(1, $4)`, tenant, sub, typeKill, n); err != nil {
		t.Fatal(err)
	}
	for i, r := range deliveryRows(t, tenant) {
		state, reason := DeliveryDead, ReasonReceiverRejected
		switch i % 3 {
		case 0:
			continue // stays pending
		case 1:
			state, reason = DeliveryDelivered, ""
		}
		if _, err := admin.Exec(`UPDATE event_deliveries SET state = $2, reason = $3, settled_at = now() WHERE id = $1`, r.id, state, reason); err != nil {
			t.Fatal(err)
		}
	}
	return sub, deliveryRows(t, tenant)
}

func (e *env) deliveryIDs(t *testing.T, tenant, sub, query string) []string {
	t.Helper()
	rec := e.do(actorCtx(t, tenant, auditorID, "auditor", ""), http.MethodGet, pathSubs+"/"+sub+"/deliveries"+query, "")
	var list deliveryList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
		t.Fatalf("deliveries%s: %d %s", query, rec.Code, rec.Body.String())
	}
	out := []string{}
	for _, d := range list.Items {
		out = append(out, d.ID)
	}
	return out
}

// TestDeliveriesNewestFirstPages: order=desc walks the whole log from the highest id to the lowest, 100 at a time,
// each delivery once; a delivery added during the walk is not repeated into it; another tenant's subscription is 404.
func TestDeliveriesNewestFirstPages(t *testing.T) {
	tenants := freshTenants(t, 2)
	a, b := tenants[0], tenants[1]
	seedTenant(t, a)
	seedTenant(t, b)
	e := newEnv(t, mustFixture(t).app)
	sub, log := loggedDeliveries(t, a, 205)
	want := []string{}
	for _, r := range log {
		want = append(want, r.id)
	}
	if got := e.deliveryIDs(t, a, sub, ""); !slices.Equal(got, want[:100]) {
		t.Fatalf("the default order is not lowest id first: %v", got)
	}
	slices.Reverse(want)
	var got []string
	query := "?order=desc"
	for _, size := range []int{100, 100, 5} {
		page := e.deliveryIDs(t, a, sub, query)
		if len(page) != size {
			t.Fatalf("newest first %s: want %d, got %d", query, size, len(page))
		}
		if len(got) == 0 {
			if _, err := mustFixture(t).admin.Exec(`INSERT INTO event_deliveries (id, tenant_id, subscription_id, outbox_id, event_type)
				VALUES (uuidv7(), $1, $2, gen_random_uuid(), $3)`, a, sub, typeKill); err != nil {
				t.Fatal(err)
			}
		}
		got = append(got, page...)
		query = "?order=desc&after=" + page[len(page)-1]
	}
	if !slices.Equal(got, want) {
		t.Fatalf("newest first pages: not every delivery once in descending order")
	}
	rec := e.do(actorCtx(t, b, auditorID, "auditor", ""), http.MethodGet, pathSubs+"/"+sub+"/deliveries?order=desc&state=dead", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("another tenant's log: want 404, got %d", rec.Code)
	}
}

// TestDeliveriesStateFilter: state narrows the log to that state in both orders, and after continues inside it.
func TestDeliveriesStateFilter(t *testing.T) {
	a := freshTenants(t, 1)[0]
	seedTenant(t, a)
	e := newEnv(t, mustFixture(t).app)
	sub, log := loggedDeliveries(t, a, 12)
	for _, state := range []string{DeliveryPending, DeliveryDelivered, DeliveryDead} {
		want := []string{}
		for _, r := range log {
			if r.state == state {
				want = append(want, r.id)
			}
		}
		if len(want) != 4 {
			t.Fatalf("seeded %d %s", len(want), state)
		}
		if got := e.deliveryIDs(t, a, sub, "?state="+state); !slices.Equal(got, want) {
			t.Fatalf("state=%s: got %v, want %v", state, got, want)
		}
		if got := e.deliveryIDs(t, a, sub, "?state="+state+"&after="+want[1]); !slices.Equal(got, want[2:]) {
			t.Fatalf("state=%s after the second: got %v, want %v", state, got, want[2:])
		}
		slices.Reverse(want)
		if got := e.deliveryIDs(t, a, sub, "?order=desc&state="+state+"&after="+want[0]); !slices.Equal(got, want[1:]) {
			t.Fatalf("order=desc state=%s after the newest: got %v, want %v", state, got, want[1:])
		}
	}
}
