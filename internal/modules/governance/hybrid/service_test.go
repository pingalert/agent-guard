package hybrid

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	tenantA    = "01900000-0000-7000-8000-0000000000a1"
	tenantB    = "01900000-0000-7000-8000-0000000000b1"
	planeA     = "edge-eu-1"
	planeB     = "edge-us-1"
	principalA = "01900000-0000-7000-8000-00000000c0a1"
	requestA   = "01900000-0000-7000-8000-00000000e0a1"
	traceA     = "0af7651916cd43dd8448eb211c80319c"
	spanA      = "b7ad6b7169203331"
	digestA    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB    = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var (
	t0        = time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	cursorKey = []byte("0123456789abcdef0123456789abcdef")
	requestID = regexp.MustCompile(`"request_id":"[^"]*"`)
)

// ---- in-memory store (unit tests only; pgStore is covered by hybrid_integration_test.go) ----

type memPlane struct {
	tenant string
	d      Dataplane
}

type memReq struct{ hash string }

type memStore struct {
	mu       sync.Mutex
	planes   map[string]*memPlane
	items    []WorkItem
	requests map[string]memReq
	events   []event
	writes   int
	fail     error
}

func newMemStore() *memStore {
	return &memStore{planes: map[string]*memPlane{}, requests: map[string]memReq{}}
}

func pk(tenant, dp string) string { return tenant + "/" + dp }

func (m *memStore) register(_ context.Context, tenant string, d Dataplane, key, hash string, now time.Time, ev event) (Dataplane, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return Dataplane{}, false, m.fail
	}
	rk := tenant + "|" + RouteRegister + "|" + key
	if r, ok := m.requests[rk]; ok {
		if r.hash != hash {
			return Dataplane{}, false, ErrConflict
		}
		p := m.planes[pk(tenant, d.DataplaneID)]
		return p.d, true, nil
	}
	if _, exists := m.planes[pk(tenant, d.DataplaneID)]; exists {
		return Dataplane{}, false, ErrConflict
	}
	d.State, d.createdAt = StateActive, now
	m.planes[pk(tenant, d.DataplaneID)] = &memPlane{tenant: tenant, d: d}
	m.requests[rk] = memReq{hash: hash}
	m.events = append(m.events, ev)
	m.writes++
	return d, false, nil
}

func (m *memStore) list(_ context.Context, tenant, after string, limit int) ([]Dataplane, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Dataplane
	for _, p := range m.planes {
		if p.tenant == tenant && p.d.DataplaneID > after {
			out = append(out, p.d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DataplaneID < out[j].DataplaneID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) retire(_ context.Context, tenant, id string, _ time.Time, ev event) (Dataplane, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.planes[pk(tenant, id)]
	if !ok {
		return Dataplane{}, ErrNotFound
	}
	if p.d.State != StateRetired {
		p.d.State = StateRetired
		m.events = append(m.events, ev)
		m.writes++
	}
	return p.d, nil
}

func (m *memStore) active(tenant, dp string) (*memPlane, error) {
	p, ok := m.planes[pk(tenant, dp)]
	if !ok || p.d.State != StateActive {
		return nil, ErrNotFound
	}
	return p, nil
}

func (m *memStore) pull(_ context.Context, tenant, dp, key, hash, after string, limit int, now time.Time) ([]WorkItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.active(tenant, dp); err != nil {
		return nil, err
	}
	rk := tenant + "|" + RouteWorkPull + "|" + key
	if r, ok := m.requests[rk]; ok && r.hash != hash {
		return nil, ErrConflict
	} else if !ok {
		m.requests[rk] = memReq{hash: hash}
	}
	var out []WorkItem
	for _, it := range m.items {
		if it.TenantID == tenant && it.DataplaneID == dp && it.ID > after && (it.ExpiresAt.IsZero() || it.ExpiresAt.After(now)) {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) heartbeat(_ context.Context, tenant string, hb HeartbeatInput, key, hash string, now time.Time, minInterval time.Duration) (Dataplane, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.active(tenant, hb.DataplaneID)
	if err != nil {
		return Dataplane{}, false, err
	}
	rk := tenant + "|" + RouteHeartbeat + "|" + key
	if r, ok := m.requests[rk]; ok {
		if r.hash != hash {
			return Dataplane{}, false, ErrConflict
		}
		return p.d, false, nil
	}
	if !rateAllowed(p.d.LastHeartbeatAt, now, minInterval) {
		return Dataplane{}, false, ErrRateLimited
	}
	m.requests[rk] = memReq{hash: hash}
	at, b, k := now, hb.BundleDigest, hb.KillSnapshotDigest
	p.d.LastHeartbeatAt, p.d.BundleDigest, p.d.KillSnapshotDigest = &at, &b, &k
	m.writes++
	return p.d, true, nil
}

func (m *memStore) markRetentionEnsured(_ context.Context, tenant, dp string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.planes[pk(tenant, dp)]
	if !ok {
		return ErrNotFound
	}
	p.d.retentionEnsured = true
	return nil
}

func (m *memStore) prune(context.Context, string, string, time.Time, time.Time, time.Time) (int, int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	return 0, 0, 0, nil
}

func (m *memStore) ensured(tenant, dp string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.planes[pk(tenant, dp)]
	return ok && p.d.retentionEnsured
}

// ---- fakes and helpers ----

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type ensureCall struct{ tenant, dataplane string }

type fakeRetention struct {
	mu    sync.Mutex
	fail  error
	calls []ensureCall
}

func (f *fakeRetention) Ensure(_ context.Context, tenant, dataplane string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ensureCall{tenant, dataplane})
	return f.fail
}

type unit struct {
	svc       *Service
	mem       *memStore
	clock     *fakeClock
	retention *fakeRetention
	pack      *bool
	registry  http.Handler
	dataplane http.Handler
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	u := &unit{mem: newMemStore(), clock: &fakeClock{now: t0}, retention: &fakeRetention{}}
	on := true
	u.pack = &on
	u.svc = newServiceWithStore(u.mem, WithPack(func(context.Context) bool { return *u.pack }), WithClock(u.clock.Now),
		WithSecrets(secrets.NewLocalStub(map[string][]byte{CursorKeySecret: cursorKey})), WithRetention(u.retention), WithConfig(DefaultConfig()))
	u.registry, u.dataplane = NewRegistryHandler(u.svc), NewDataplaneHandler(u.svc)
	return u
}

func actorCtx(t *testing.T, tenant, role string, pt platformv1.PrincipalTypeV1, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principalA, Role: role, PrincipalType: pt, RequestID: requestA, TraceID: traceA,
		SpanID: spanA, IdempotencyKey: key, Environment: "ci"})
}

func adminCtx(t *testing.T, tenant, key string) context.Context {
	return actorCtx(t, tenant, "admin", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, key)
}

func dpCtx(t *testing.T, tenant, dp string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithDataplane(ctx, tenant, dp)
}

type resp struct {
	code int
	body string
}

func call(h http.Handler, ctx context.Context, method, path, body, key string) resp {
	r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return resp{w.Code, w.Body.String()}
}

func stripID(s string) string { return requestID.ReplaceAllString(s, `"request_id":"-"`) }

func (u *unit) register(t *testing.T, tenant, dp, key string) resp {
	t.Helper()
	return call(u.registry, adminCtx(t, tenant, key), http.MethodPost, "/v1/hybrid/dataplanes", `{"dataplane_id":"`+dp+`","display_name":"EU edge"}`, key)
}

func pullBody(tenant, dp, cursor string) string {
	return `{"tenant_id":"` + tenant + `","dataplane_id":"` + dp + `","cursor":"` + cursor + `"}`
}

func (u *unit) pull(t *testing.T, tenant, dp, cursor string) resp {
	t.Helper()
	return call(u.dataplane, dpCtx(t, tenant, dp), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenant, dp, cursor), dp+":"+cursor)
}

func hbBody(dp string, at time.Time, bundle, kill string) string {
	return `{"dataplane_id":"` + dp + `","sent_at":"` + at.Format(time.RFC3339Nano) + `","bundle_digest":"` + bundle + `","kill_snapshot_digest":"` + kill + `"}`
}

func hbKey(dp string, at time.Time) string { return dp + ":" + at.UTC().Format(time.RFC3339Nano) }

func (u *unit) heartbeat(t *testing.T, tenant, dp string, at time.Time, bundle string) resp {
	t.Helper()
	return call(u.dataplane, dpCtx(t, tenant, dp), http.MethodPost, "/v1/hybrid/heartbeat", hbBody(dp, at, bundle, digestB), hbKey(dp, at))
}

func (u *unit) enqueue(dp string, ids ...string) {
	u.mem.mu.Lock()
	defer u.mem.mu.Unlock()
	for _, id := range ids {
		u.mem.items = append(u.mem.items, WorkItem{ID: id, TenantID: tenantA, DataplaneID: dp, Capability: "crm.lookup", Environment: "hybrid-dp", IssuedAt: t0})
	}
}

func itemID(n int) string { return "01920000-0000-7000-8000-" + strings.Repeat("0", 8) + leftPad(n) }

func leftPad(n int) string {
	s := []byte("0000")
	for i := 3; i >= 0 && n > 0; i-- {
		s[i] = "0123456789"[n%10]
		n /= 10
	}
	return string(s)
}

func decodePull(t *testing.T, body string) ([]map[string]any, string) {
	t.Helper()
	var out struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"next_cursor"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Items == nil || out.NextCursor == nil {
		t.Fatalf("pull body %q: %v", body, err)
	}
	return out.Items, *out.NextCursor
}

// ---- tests ----

// TestWorkPullValidation: malformed, unknown-field, null, missing, wrongly typed, case-variant
// and duplicate keys, trailing data, query parameters and a missing or foreign-prefixed
// Idempotency-Key are 400 (presence-checked, strict JSON; never zero-valued).
func TestWorkPullValidation(t *testing.T) {
	u := newUnit(t)
	if r := u.register(t, tenantA, planeA, "reg-1"); r.code != http.StatusCreated {
		t.Fatalf("register: %+v", r)
	}
	ctx := dpCtx(t, tenantA, planeA)
	key := planeA + ":"
	for name, body := range map[string]string{
		"malformed":         `{"tenant_id":`,
		"not an object":     `[]`,
		"empty":             ``,
		"unknown field":     `{"tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `","cursor":"","extra":"x"}`,
		"null cursor":       `{"tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `","cursor":null}`,
		"missing cursor":    `{"tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `"}`,
		"missing tenant":    `{"dataplane_id":"` + planeA + `","cursor":""}`,
		"number cursor":     `{"tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `","cursor":1}`,
		"case variant":      `{"Tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `","cursor":""}`,
		"duplicate key":     `{"tenant_id":"` + tenantA + `","dataplane_id":"` + planeA + `","cursor":"","cursor":""}`,
		"trailing data":     pullBody(tenantA, planeA, "") + `{}`,
		"cursor x":          pullBody(tenantA, planeA, "x"),
		"non-uuid tenant":   `{"tenant_id":"tenant","dataplane_id":"` + planeA + `","cursor":""}`,
		"bad dataplane id":  `{"tenant_id":"` + tenantA + `","dataplane_id":"a/b","cursor":""}`,
		"oversized cursor":  pullBody(tenantA, planeA, strings.Repeat("A", 600)),
		"padded base64 cur": pullBody(tenantA, planeA, "AAAA=="),
	} {
		k := key
		if name == "cursor x" || name == "oversized cursor" || name == "padded base64 cur" {
			k = key + "x"
		}
		if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/work-pull", body, k); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	for name, k := range map[string]string{"missing key": "", "foreign prefix": planeB + ":", "no separator": planeA, "too long": planeA + ":" + strings.Repeat("a", 600), "bad chars": planeA + ": x"} {
		if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), k); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/work-pull?x=1", pullBody(tenantA, planeA, ""), key); r.code != http.StatusBadRequest {
		t.Fatalf("query: %+v", r)
	}
	if r := u.pull(t, tenantA, planeA, ""); r.code != http.StatusOK {
		t.Fatalf("valid pull: %+v", r)
	}
	if u.mem.writes != 1 {
		t.Fatalf("invalid pulls wrote: %d", u.mem.writes)
	}
}

// TestDataplaneIdentityBindingUnit: a body tenant or data plane that differs from the
// certificate identity, an unknown and a retired data plane are one byte-identical 404 for both
// data-plane routes; a request without a certificate identity is 404 too.
func TestDataplaneIdentityBindingUnit(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	u.register(t, tenantA, "retired-1", "reg-r")
	u.register(t, tenantA, "sibling-1", "reg-s")
	if r := call(u.registry, adminCtx(t, tenantA, "ret-1"), http.MethodPost, "/v1/hybrid/dataplanes/retired-1/retire", "", "ret-1"); r.code != http.StatusOK {
		t.Fatalf("retire: %+v", r)
	}
	var bodies []string
	add := func(name string, r resp) {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	ctxA := dpCtx(t, tenantA, planeA)
	add("pull foreign tenant", call(u.dataplane, ctxA, http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantB, planeA, ""), planeA+":"))
	add("pull foreign plane", call(u.dataplane, ctxA, http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeB, ""), planeB+":"))
	add("pull sibling plane", call(u.dataplane, ctxA, http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, "sibling-1", ""), "sibling-1:"))
	add("pull unknown", u.pull(t, tenantA, "unknown-1", ""))
	add("pull retired", u.pull(t, tenantA, "retired-1", ""))
	add("pull cross-tenant registered", u.pull(t, tenantB, planeA, ""))
	add("pull no identity", call(u.dataplane, context.Background(), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), planeA+":"))
	at := t0
	add("heartbeat foreign plane", call(u.dataplane, ctxA, http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeB, at, digestA, digestB), hbKey(planeB, at)))
	add("heartbeat sibling plane", call(u.dataplane, ctxA, http.MethodPost, "/v1/hybrid/heartbeat", hbBody("sibling-1", at, digestA, digestB), hbKey("sibling-1", at)))
	add("heartbeat unknown", u.heartbeat(t, tenantA, "unknown-1", at, digestA))
	add("heartbeat retired", u.heartbeat(t, tenantA, "retired-1", at, digestA))
	add("heartbeat cross-tenant", u.heartbeat(t, tenantB, planeA, at, digestA))
	add("unrouted", call(u.dataplane, ctxA, http.MethodGet, "/v1/hybrid/work-pull", "", ""))
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if r := u.pull(t, tenantA, planeA, ""); r.code != http.StatusOK {
		t.Fatalf("own pull: %+v", r)
	}
}

// TestCursorTamperRejected: next_cursor is HMAC-bound to (tenant, data plane); a tampered,
// truncated, foreign-plane or foreign-tenant cursor is 400; a missing cursor key fails closed
// (503). The cursor round-trips and pages by id.
func TestCursorTamperRejected(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	u.register(t, tenantA, planeB, "reg-b")
	u.enqueue(planeA, itemID(1), itemID(2))
	items, next := decodePull(t, u.pull(t, tenantA, planeA, "").body)
	if len(items) != 2 || items[0]["id"] != itemID(1) || next == "" {
		t.Fatalf("first page %v %q", items, next)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(next)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) string {
		b := bytes.Clone(raw)
		b[i] ^= 0x01
		return base64.RawURLEncoding.EncodeToString(b)
	}
	foreignPlane := encodeCursor(cursorKey, tenantA, planeB, itemID(2))
	foreignTenant := encodeCursor(cursorKey, tenantB, planeA, itemID(2))
	otherKey := encodeCursor([]byte("ffffffffffffffffffffffffffffffff"), tenantA, planeA, itemID(2))
	for name, c := range map[string]string{
		"id byte flipped": flip(0), "mac byte flipped": flip(len(raw) - 1), "truncated": next[:len(next)-2],
		"foreign plane": foreignPlane, "foreign tenant": foreignTenant, "other key": otherKey, "garbage": "not-a-cursor",
	} {
		if r := u.pull(t, tenantA, planeA, c); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// an empty page answers the empty cursor, so the next pass restarts at
	// the head of the queue (UUIDv8 items below a cursor are delivered then, never lost).
	if items, again := decodePull(t, u.pull(t, tenantA, planeA, next).body); len(items) != 0 || again != "" {
		t.Fatalf("empty page %v %q (cursor must reset)", items, again)
	}
	u.enqueue(planeA, itemID(3))
	if items, _ := decodePull(t, u.pull(t, tenantA, planeA, next).body); len(items) != 1 || items[0]["id"] != itemID(3) {
		t.Fatalf("after cursor %v", items)
	}
	noKey := newServiceWithStore(u.mem, WithPack(func(context.Context) bool { return true }), WithClock(u.clock.Now))
	if r := call(NewDataplaneHandler(noKey), dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), planeA+":"); r.code != http.StatusServiceUnavailable {
		t.Fatalf("no cursor key: %+v", r)
	}
	shortKey := newServiceWithStore(u.mem, WithPack(func(context.Context) bool { return true }), WithClock(u.clock.Now),
		WithSecrets(secrets.NewLocalStub(map[string][]byte{CursorKeySecret: []byte("short")})))
	if r := call(NewDataplaneHandler(shortKey), dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), planeA+":"); r.code != http.StatusServiceUnavailable {
		t.Fatalf("short cursor key: %+v", r)
	}
}

// TestWorkPullPagingAndReplayUnit: at most MaxBatch items per pull, ordered by id; the same key
// and body re-reads the queue; the same key with a different body is 409.
func TestWorkPullPagingAndReplayUnit(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	for i := 150; i >= 1; i-- {
		u.enqueue(planeA, itemID(i))
	}
	items, next := decodePull(t, u.pull(t, tenantA, planeA, "").body)
	if len(items) != MaxBatch || items[0]["id"] != itemID(1) || items[99]["id"] != itemID(100) {
		t.Fatalf("page 1: %d items", len(items))
	}
	for _, f := range []string{"id", "capability", "environment", "issued_at"} {
		if _, ok := items[0][f]; !ok || len(items[0]) != 4 {
			t.Fatalf("item shape %v", items[0])
		}
	}
	if items, _ := decodePull(t, u.pull(t, tenantA, planeA, next).body); len(items) != 50 || items[0]["id"] != itemID(101) {
		t.Fatalf("page 2: %d", len(items))
	}
	// Same key, different body: 409.
	if r := call(u.dataplane, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, next), planeA+":"); r.code != http.StatusConflict {
		t.Fatalf("conflict: %+v", r)
	}
}

// TestHeartbeatValidation: presence-checked strict JSON; malformed digests and sent_at; an
// Idempotency-Key that is not exactly <dataplane_id>:<sent_at>; sent_at more than 5 minutes
// from server time (either way) are 400 and write nothing.
func TestHeartbeatValidation(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	ctx := dpCtx(t, tenantA, planeA)
	at := t0
	key := hbKey(planeA, at)
	valid := hbBody(planeA, at, digestA, digestB)
	before := u.mem.writes
	for name, body := range map[string]string{
		"malformed":       `{"dataplane_id":`,
		"empty":           ``,
		"unknown field":   strings.TrimSuffix(valid, "}") + `,"tenant_id":"` + tenantA + `"}`,
		"null digest":     `{"dataplane_id":"` + planeA + `","sent_at":"` + at.Format(time.RFC3339Nano) + `","bundle_digest":null,"kill_snapshot_digest":"` + digestB + `"}`,
		"missing kill":    `{"dataplane_id":"` + planeA + `","sent_at":"` + at.Format(time.RFC3339Nano) + `","bundle_digest":"` + digestA + `"}`,
		"case variant":    strings.Replace(valid, `"bundle_digest"`, `"Bundle_digest"`, 1),
		"duplicate":       strings.TrimSuffix(valid, "}") + `,"bundle_digest":"` + digestA + `"}`,
		"bad digest":      hbBody(planeA, at, "sha256:XYZ", digestB),
		"upper digest":    hbBody(planeA, at, strings.ToUpper(digestA), digestB),
		"md5 digest":      hbBody(planeA, at, "md5:"+strings.Repeat("a", 32), digestB),
		"bad sent_at":     strings.Replace(valid, at.Format(time.RFC3339Nano), "yesterday", 1),
		"numeric sent_at": strings.Replace(valid, `"`+at.Format(time.RFC3339Nano)+`"`, `1759492800`, 1),
		"trailing":        valid + `x`,
	} {
		if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/heartbeat", body, key); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	for name, k := range map[string]string{"missing": "", "other plane": hbKey(planeB, at), "other time": hbKey(planeA, at.Add(time.Second)), "free form": "hb-1"} {
		if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/heartbeat", valid, k); r.code != http.StatusBadRequest {
			t.Fatalf("key %s: %+v", name, r)
		}
	}
	for name, skew := range map[string]time.Duration{"past": -5*time.Minute - time.Second, "future": 5*time.Minute + time.Second} {
		s := at.Add(skew)
		if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeA, s, digestA, digestB), hbKey(planeA, s)); r.code != http.StatusBadRequest {
			t.Fatalf("skew %s: %+v", name, r)
		}
	}
	if u.mem.writes != before {
		t.Fatal("an invalid heartbeat wrote")
	}
	// A non-UTC sent_at is canonicalised: the key carries its UTC RFC3339Nano form.
	local := at.Add(-4 * time.Minute).In(time.FixedZone("x", 5*3600+1800))
	if r := call(u.dataplane, ctx, http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeA, local, digestA, digestB), hbKey(planeA, local)); r.code != http.StatusNoContent {
		t.Fatalf("valid offset heartbeat: %+v", r)
	}
}

// TestHeartbeatReplayUnit: a same-key, same-body retry inside the rate window is 204 with no
// write (replay before the rate bound); the same key with a different body is 409.
func TestHeartbeatReplayUnit(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	if r := u.heartbeat(t, tenantA, planeA, t0, digestA); r.code != http.StatusNoContent || r.body != "" {
		t.Fatalf("first: %+v", r)
	}
	writes := u.mem.writes
	u.clock.advance(time.Second)
	if r := u.heartbeat(t, tenantA, planeA, t0, digestA); r.code != http.StatusNoContent || u.mem.writes != writes {
		t.Fatalf("replay: %+v writes %d", r, u.mem.writes-writes)
	}
	if r := u.heartbeat(t, tenantA, planeA, t0, "sha256:"+strings.Repeat("c", 64)); r.code != http.StatusConflict || u.mem.writes != writes {
		t.Fatalf("conflict: %+v", r)
	}
}

// TestHeartbeatRateBound: at most one accepted heartbeat per data plane per
// HYBRID_HEARTBEAT_MIN_INTERVAL; a faster new heartbeat is 429 and writes nothing; one at the
// interval is accepted. The bound is per data plane.
func TestHeartbeatRateBound(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	u.register(t, tenantA, planeB, "reg-b")
	if r := u.heartbeat(t, tenantA, planeA, t0, digestA); r.code != http.StatusNoContent {
		t.Fatalf("first: %+v", r)
	}
	writes := u.mem.writes
	u.clock.advance(9 * time.Second)
	if r := u.heartbeat(t, tenantA, planeA, t0.Add(9*time.Second), digestA); r.code != http.StatusTooManyRequests || u.mem.writes != writes {
		t.Fatalf("too soon: %+v", r)
	}
	if r := u.heartbeat(t, tenantA, planeB, t0.Add(9*time.Second), digestA); r.code != http.StatusNoContent {
		t.Fatalf("other plane: %+v", r)
	}
	u.clock.advance(time.Second)
	if r := u.heartbeat(t, tenantA, planeA, t0.Add(10*time.Second), digestA); r.code != http.StatusNoContent {
		t.Fatalf("at interval: %+v", r)
	}
	last := t0
	for _, tc := range []struct {
		last *time.Time
		now  time.Time
		ok   bool
	}{{nil, t0, true}, {&last, t0, false}, {&last, t0.Add(10*time.Second - time.Nanosecond), false}, {&last, t0.Add(10 * time.Second), true}, {&last, t0.Add(-time.Second), false}} {
		if got := rateAllowed(tc.last, tc.now, 10*time.Second); got != tc.ok {
			t.Fatalf("rateAllowed(%v, %v) = %v", tc.last, tc.now, got)
		}
	}
	for _, env := range []map[string]string{{"HYBRID_HEARTBEAT_MIN_INTERVAL": "0s"}, {"HYBRID_HEARTBEAT_MIN_INTERVAL": "x"},
		{"HYBRID_STALE_AFTER": "5s"}, {"HYBRID_WORK_RETENTION": "1m"}, {"HYBRID_WORK_RETENTION": "-1h"}} {
		if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("config %v accepted", env)
		}
	}
	cfg, err := ConfigFromEnv(func(string) string { return "" })
	if err != nil || cfg != DefaultConfig() || cfg.HeartbeatMinInterval != 10*time.Second || cfg.StaleAfter != time.Minute || cfg.WorkRetention != 7*24*time.Hour {
		t.Fatalf("defaults %+v %v", cfg, err)
	}
}

// TestStaleness: stale when now - last_heartbeat_at > HYBRID_STALE_AFTER (never heard: stale);
// the registry stale field and the hybrid_dataplanes_stale gauge (no tenant label) derive
// from it; a retired data plane leaves the gauge.
func TestStaleness(t *testing.T) {
	last := t0
	for _, tc := range []struct {
		last  *time.Time
		now   time.Time
		stale bool
	}{{nil, t0, true}, {&last, t0, false}, {&last, t0.Add(time.Minute), false}, {&last, t0.Add(time.Minute + time.Nanosecond), true}} {
		if got := Stale(tc.last, tc.now, time.Minute); got != tc.stale {
			t.Fatalf("Stale(%v, %v) = %v", tc.last, tc.now, got)
		}
	}
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	u.register(t, tenantB, planeB, "reg-b")
	gauge := u.svc.StaleCollector()
	if v := gaugeValue(t, gauge); v != 2 {
		t.Fatalf("never heard: %v", v)
	}
	u.heartbeat(t, tenantA, planeA, t0, digestA)
	if v := gaugeValue(t, gauge); v != 1 {
		t.Fatalf("after heartbeat: %v", v)
	}
	list := func() map[string]any {
		r := call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/dataplanes", "", "")
		var page struct {
			Items []map[string]any `json:"items"`
		}
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &page) != nil || len(page.Items) != 1 {
			t.Fatalf("list: %+v", r)
		}
		return page.Items[0]
	}
	if got := list(); got["stale"] != false || got["bundle_digest"] != digestA || got["kill_snapshot_digest"] != digestB || got["state"] != "active" || got["last_heartbeat_at"] == nil {
		t.Fatalf("fresh row %v", got)
	}
	u.clock.advance(time.Minute + time.Second)
	if got := list(); got["stale"] != true {
		t.Fatalf("silent row %v", got)
	}
	if v := gaugeValue(t, gauge); v != 2 {
		t.Fatalf("silent gauge %v", v)
	}
	call(u.registry, adminCtx(t, tenantB, "ret-b"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeB+"/retire", "", "ret-b")
	if v := gaugeValue(t, gauge); v != 1 {
		t.Fatalf("retired still counted: %v", v)
	}
}

// TestEnqueueValidation: an invalid id, tenant, data plane, capability, environment, issued_at
// or payload ref (outside the tenant prefix, traversal, encoded) is an error before the
// transaction is touched (no row); a nil transaction is an error.
func TestEnqueueValidation(t *testing.T) {
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	good := WorkItem{ID: itemID(1), TenantID: tenantA, DataplaneID: planeA, Capability: "crm.contacts.lookup", Environment: "hybrid-dp",
		IssuedAt: t0, PayloadRef: "tenants/" + tenantA + "/hybrid/work/1.json"}
	if err := validateItem(ctx, good); err != nil {
		t.Fatalf("valid item: %v", err)
	}
	noRef := good
	noRef.PayloadRef = ""
	if err := validateItem(ctx, noRef); err != nil {
		t.Fatalf("no payload ref: %v", err)
	}
	for name, mutate := range map[string]func(*WorkItem){
		"id not uuidv7":       func(w *WorkItem) { w.ID = "01920000-0000-4000-8000-000000000001" },
		"tenant not ctx":      func(w *WorkItem) { w.TenantID = tenantB },
		"data plane":          func(w *WorkItem) { w.DataplaneID = "../x" },
		"capability no dot":   func(w *WorkItem) { w.Capability = "lookup" },
		"capability upper":    func(w *WorkItem) { w.Capability = "CRM.lookup" },
		"capability long":     func(w *WorkItem) { w.Capability = "a." + strings.Repeat("b", 300) },
		"environment":         func(w *WorkItem) { w.Environment = "prod" },
		"issued_at zero":      func(w *WorkItem) { w.IssuedAt = time.Time{} },
		"ref other tenant":    func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantB + "/x.json" },
		"ref no prefix":       func(w *WorkItem) { w.PayloadRef = "hybrid/work/1.json" },
		"ref traversal":       func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantA + "/../" + tenantB + "/x" },
		"ref encoded":         func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantA + "/a%2F..%2Fb" },
		"ref prefix only":     func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantA + "/" },
		"ref absolute":        func(w *WorkItem) { w.PayloadRef = "/tenants/" + tenantA + "/x" },
		"ref too long":        func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantA + "/" + strings.Repeat("a", 1100) },
		"ref double slash":    func(w *WorkItem) { w.PayloadRef = "tenants/" + tenantA + "//x" },
		"ref is payload json": func(w *WorkItem) { w.PayloadRef = `{"secret":"x"}` },
	} {
		w := good
		mutate(&w)
		if err := validateItem(ctx, w); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted: %v", name, err)
		}
		if err := Enqueue(ctx, nil, w); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Enqueue = %v", name, err)
		}
	}
	if err := Enqueue(ctx, nil, good); err == nil {
		t.Fatal("nil transaction accepted")
	}
	if err := validateItem(context.Background(), good); err == nil {
		t.Fatal("no tenant context accepted")
	}
}

// TestRegistryAuthz: unauthenticated 401; an AI (agent) or service principal 403; a role
// without entitlement.manage 403; another tenant's data plane 404 (byte-identical to unknown)
// and absent from the listing; registration needs an Idempotency-Key; replay semantics.
func TestRegistryAuthz(t *testing.T) {
	u := newUnit(t)
	body := `{"dataplane_id":"` + planeA + `","display_name":"EU edge"}`
	post := func(ctx context.Context, key string) resp {
		return call(u.registry, ctx, http.MethodPost, "/v1/hybrid/dataplanes", body, key)
	}
	if r := post(context.Background(), "k1"); r.code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %+v", r)
	}
	for name, pt := range map[string]platformv1.PrincipalTypeV1{"agent": platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		"service": platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "unspecified": platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED} {
		if r := post(actorCtx(t, tenantA, "admin", pt, "k1"), "k1"); r.code != http.StatusForbidden {
			t.Fatalf("%s principal: %+v", name, r)
		}
		if r := call(u.registry, actorCtx(t, tenantA, "admin", pt, ""), http.MethodGet, "/v1/hybrid/dataplanes", "", ""); r.code != http.StatusForbidden {
			t.Fatalf("%s list: %+v", name, r)
		}
	}
	for _, role := range []string{"operator", "reviewer", "auditor", "agent-owner", "nobody"} {
		ctx := actorCtx(t, tenantA, role, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, "k1")
		if r := post(ctx, "k1"); r.code != http.StatusForbidden {
			t.Fatalf("%s: %+v", role, r)
		}
		if r := call(u.registry, ctx, http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", "k1"); r.code != http.StatusForbidden {
			t.Fatalf("%s retire: %+v", role, r)
		}
	}
	if u.mem.writes != 0 {
		t.Fatal("refused requests wrote")
	}
	if r := post(adminCtx(t, tenantA, ""), ""); r.code != http.StatusBadRequest {
		t.Fatalf("no key: %+v", r)
	}
	for name, b := range map[string]string{
		"bad id":       `{"dataplane_id":"a/b","display_name":"x"}`,
		"dot id":       `{"dataplane_id":"..","display_name":"x"}`,
		"empty name":   `{"dataplane_id":"` + planeA + `","display_name":""}`,
		"control name": `{"dataplane_id":"` + planeA + `","display_name":"a\nb"}`,
		"null name":    `{"dataplane_id":"` + planeA + `","display_name":null}`,
		"missing name": `{"dataplane_id":"` + planeA + `"}`,
		"tenant field": `{"dataplane_id":"` + planeA + `","display_name":"x","tenant_id":"` + tenantB + `"}`,
	} {
		if r := call(u.registry, adminCtx(t, tenantA, "k-"+name), http.MethodPost, "/v1/hybrid/dataplanes", b, "k-"+name); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	first := post(adminCtx(t, tenantA, "k1"), "k1")
	if first.code != http.StatusCreated || !strings.Contains(first.body, `"state":"active"`) || !strings.Contains(first.body, `"stale":true`) {
		t.Fatalf("register: %+v", first)
	}
	if r := post(adminCtx(t, tenantA, "k1"), "k1"); r.code != http.StatusCreated || stripID(r.body) != stripID(first.body) {
		t.Fatalf("replay: %+v", r)
	}
	if r := call(u.registry, adminCtx(t, tenantA, "k1"), http.MethodPost, "/v1/hybrid/dataplanes", `{"dataplane_id":"`+planeA+`","display_name":"other"}`, "k1"); r.code != http.StatusConflict {
		t.Fatalf("same key other body: %+v", r)
	}
	if r := post(adminCtx(t, tenantA, "k2"), "k2"); r.code != http.StatusConflict {
		t.Fatalf("existing plane new key: %+v", r)
	}
	if len(u.mem.events) != 1 || u.mem.events[0].Type != "agp.hybrid.dataplane.registered" {
		t.Fatalf("events %+v", u.mem.events)
	}
	// Tenant B sees nothing of tenant A's data plane.
	foreign := call(u.registry, adminCtx(t, tenantB, "kb"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", "kb")
	unknown := call(u.registry, adminCtx(t, tenantB, "kb2"), http.MethodPost, "/v1/hybrid/dataplanes/never-1/retire", "", "kb2")
	if foreign.code != http.StatusNotFound || stripID(foreign.body) != stripID(unknown.body) {
		t.Fatalf("foreign retire %+v unknown %+v", foreign, unknown)
	}
	if r := call(u.registry, adminCtx(t, tenantB, ""), http.MethodGet, "/v1/hybrid/dataplanes", "", ""); r.code != http.StatusOK || strings.Contains(r.body, planeA) {
		t.Fatalf("foreign list: %+v", r)
	}
	// Listing pagination: keyset on dataplane_id.
	for _, id := range []string{"b-1", "c-1", "d-1"} {
		u.register(t, tenantA, id, "k-"+id)
	}
	r := call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/dataplanes?limit=2", "", "")
	if r.code != http.StatusOK || !strings.Contains(r.body, `"next_cursor":"c-1"`) {
		t.Fatalf("page 1: %+v", r)
	}
	r = call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/dataplanes?limit=2&cursor=c-1", "", "")
	if r.code != http.StatusOK || !strings.Contains(r.body, `"dataplane_id":"d-1"`) || !strings.Contains(r.body, `"dataplane_id":"`+planeA+`"`) || !strings.Contains(r.body, `"next_cursor":"`+planeA+`"`) {
		t.Fatalf("page 2: %+v", r)
	}
	for _, q := range []string{"limit=0", "limit=101", "limit=x", "limit=1&limit=2", "cursor=a%2Fb", "other=1"} {
		if r := call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/dataplanes?"+q, "", ""); r.code != http.StatusBadRequest {
			t.Fatalf("%s: %+v", q, r)
		}
	}
	// Retire: idempotent, audited once, needs a key and an empty body.
	if r := call(u.registry, adminCtx(t, tenantA, ""), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", ""); r.code != http.StatusBadRequest {
		t.Fatalf("retire without key: %+v", r)
	}
	if r := call(u.registry, adminCtx(t, tenantA, "r1"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", `{"x":1}`, "r1"); r.code != http.StatusBadRequest {
		t.Fatalf("retire with body: %+v", r)
	}
	for i := 0; i < 2; i++ {
		if r := call(u.registry, adminCtx(t, tenantA, "r1"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", "r1"); r.code != http.StatusOK || !strings.Contains(r.body, `"state":"retired"`) {
			t.Fatalf("retire %d: %+v", i, r)
		}
	}
	retired := 0
	for _, e := range u.mem.events {
		if e.Type == "agp.hybrid.dataplane.retired" {
			retired++
		}
	}
	if retired != 1 {
		t.Fatalf("retired events %d", retired)
	}
}

// TestPackOff404: with agp.hybrid off every registry and data-plane path (known or not) is a
// 404 and writes nothing; Prune reports ErrPackOff and writes nothing.
func TestPackOff404(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	writes := u.mem.writes
	*u.pack = false
	for name, r := range map[string]resp{
		"register": u.register(t, tenantA, planeB, "reg-b"),
		"list":     call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/dataplanes", "", ""),
		"retire":   call(u.registry, adminCtx(t, tenantA, "r"), http.MethodPost, "/v1/hybrid/dataplanes/"+planeA+"/retire", "", "r"),
		"unknown":  call(u.registry, adminCtx(t, tenantA, ""), http.MethodGet, "/v1/hybrid/nope", "", ""),
		"pull":     u.pull(t, tenantA, planeA, ""),
		"hb":       u.heartbeat(t, tenantA, planeA, t0, digestA),
		"anon":     call(u.registry, context.Background(), http.MethodGet, "/v1/hybrid/dataplanes", "", ""),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if _, _, err := u.svc.Prune(ctx, tenantA, planeA, t0); !errors.Is(err, hybridretention.ErrPackOff) {
		t.Fatalf("prune pack off: %v", err)
	}
	if u.mem.writes != writes {
		t.Fatal("pack-off request wrote")
	}
	var _ hybridretention.Pruner = u.svc
}

// TestRetentionEnsuredOnRegistration: a 201 registration ensures exactly one schedule with the
// data plane's id and sets retention_ensured_at; error responses ensure nothing; once ensured,
// a replay or heartbeat does not ensure again.
func TestRetentionEnsuredOnRegistration(t *testing.T) {
	u := newUnit(t)
	if r := u.register(t, tenantA, planeA, "reg-a"); r.code != http.StatusCreated {
		t.Fatalf("register: %+v", r)
	}
	if len(u.retention.calls) != 1 || u.retention.calls[0] != (ensureCall{tenantA, planeA}) || !u.mem.ensured(tenantA, planeA) {
		t.Fatalf("ensure calls %+v ensured %v", u.retention.calls, u.mem.ensured(tenantA, planeA))
	}
	// Error responses: conflict, invalid, forbidden.
	u.register(t, tenantA, planeA, "reg-other")
	call(u.registry, adminCtx(t, tenantA, "bad"), http.MethodPost, "/v1/hybrid/dataplanes", `{"dataplane_id":"x/y","display_name":"x"}`, "bad")
	call(u.registry, actorCtx(t, tenantA, "operator", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, "op"), http.MethodPost, "/v1/hybrid/dataplanes", `{"dataplane_id":"op-1","display_name":"x"}`, "op")
	// Ensured already: replay and heartbeat do not ensure again.
	u.register(t, tenantA, planeA, "reg-a")
	u.heartbeat(t, tenantA, planeA, t0, digestA)
	if len(u.retention.calls) != 1 {
		t.Fatalf("ensure calls %+v", u.retention.calls)
	}
}

// TestRetentionEnsureFailureSelfHeals: a failed ensure leaves the 201 response unchanged and
// retention_ensured_at NULL; a 429 or replayed heartbeat does not retry; the data plane's next
// accepted heartbeat retries and sets it; a registration replay also retries.
func TestRetentionEnsureFailureSelfHeals(t *testing.T) {
	ok := newUnit(t)
	want := ok.register(t, tenantA, planeA, "reg-a")
	u := newUnit(t)
	u.retention.fail = errors.New("temporal unavailable")
	got := u.register(t, tenantA, planeA, "reg-a")
	if got.code != want.code || stripID(got.body) != stripID(want.body) || u.mem.ensured(tenantA, planeA) {
		t.Fatalf("response changed: %+v vs %+v", got, want)
	}
	// Registration replay retries (still failing).
	u.register(t, tenantA, planeA, "reg-a")
	if len(u.retention.calls) != 2 {
		t.Fatalf("replay did not retry: %+v", u.retention.calls)
	}
	u.retention.fail = nil
	if r := u.heartbeat(t, tenantA, planeA, t0, digestA); r.code != http.StatusNoContent {
		t.Fatalf("heartbeat: %+v", r)
	}
	if len(u.retention.calls) != 3 || !u.mem.ensured(tenantA, planeA) {
		t.Fatalf("heartbeat did not self-heal: %+v", u.retention.calls)
	}
	// Another data plane, still failing: rejected heartbeats never retry.
	u.retention.fail = errors.New("down")
	u.register(t, tenantA, planeB, "reg-b")
	calls := len(u.retention.calls)
	u.heartbeat(t, tenantA, planeB, t0, digestA)
	calls++                                                       // the accepted heartbeat retries (fails again)
	u.heartbeat(t, tenantA, planeB, t0, digestA)                  // replay: no retry
	u.heartbeat(t, tenantA, planeB, t0.Add(time.Second), digestA) // 429: no retry
	if len(u.retention.calls) != calls || u.mem.ensured(tenantA, planeB) {
		t.Fatalf("calls %d want %d", len(u.retention.calls), calls)
	}
}

// gaugeValue gathers c and returns the single hybrid_dataplanes_stale sample, which must carry
// no labels (no tenant label).
func gaugeValue(t *testing.T, c prometheus.Collector) float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 1 || families[0].GetName() != "hybrid_dataplanes_stale" || len(families[0].GetMetric()) != 1 ||
		len(families[0].GetMetric()[0].GetLabel()) != 0 {
		t.Fatalf("gauge families %v", families)
	}
	return families[0].GetMetric()[0].GetGauge().GetValue()
}

// TestDataplaneScopeMismatch404: identity() requires the request's tenancy scope to
// equal the certificate identity bound with WithDataplane. A context scoped to another tenant is
// one 404, byte-identical to an unknown data plane, for both data-plane routes and the service
// call, and nothing is recorded (defence in depth behind the listener, which builds tenancy from
// the certificate).
func TestDataplaneScopeMismatch404(t *testing.T) {
	u := newUnit(t)
	u.register(t, tenantA, planeA, "reg-a")
	u.enqueue(planeA, itemID(1))
	scopedB, err := tenancy.WithTenant(context.Background(), tenantB)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := WithDataplane(scopedB, tenantA, planeA)
	unknown := u.pull(t, tenantA, "unknown-1", "")
	if unknown.code != http.StatusNotFound {
		t.Fatalf("unknown: %+v", unknown)
	}
	writes := u.mem.writes
	pull := call(u.dataplane, mismatched, http.MethodPost, "/v1/hybrid/work-pull", pullBody(tenantA, planeA, ""), planeA+":")
	hb := call(u.dataplane, mismatched, http.MethodPost, "/v1/hybrid/heartbeat", hbBody(planeA, t0, digestA, digestB), hbKey(planeA, t0))
	for name, r := range map[string]resp{"pull": pull, "heartbeat": hb} {
		if r.code != http.StatusNotFound || stripID(r.body) != stripID(unknown.body) {
			t.Fatalf("%s with a mismatched scope: %+v (want the unknown-data-plane 404)", name, r)
		}
	}
	if _, err := u.svc.Pull(mismatched, PullInput{TenantID: tenantA, DataplaneID: planeA}, planeA+":"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("service Pull: %v", err)
	}
	if err := u.svc.Heartbeat(mismatched, HeartbeatInput{DataplaneID: planeA, SentAt: t0, BundleDigest: digestA, KillSnapshotDigest: digestB}, hbKey(planeA, t0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("service Heartbeat: %v", err)
	}
	u.mem.mu.Lock()
	defer u.mem.mu.Unlock()
	if u.mem.writes != writes || len(u.mem.requests) != 1 { // only the registration record
		t.Fatalf("a mismatched scope wrote: writes %d -> %d, requests %d", writes, u.mem.writes, len(u.mem.requests))
	}
}
