package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	unitTenant  = "01999999-0000-7000-8000-0000000000a1"
	otherTenant = "01999999-0000-7000-8000-0000000000b2"
	unitActor   = "01999999-0000-7000-8000-0000000001aa"
	unitRequest = "01999999-0000-7000-8000-0000000001b1"
	unitTrace   = "0123456789abcdef0123456789abcdef"
	unitSpan    = "0123456789abcdef"
)

// --- fixtures ----------------------------------------------------------------------------

type feedFixture struct {
	Connector ShadowConnectorV1 `json:"connector"`
	Feed      json.RawMessage   `json:"feed"`
	Expect    struct {
		Discovered  []string       `json:"discovered"`
		Names       []string       `json:"names"`
		Quarantined map[string]int `json:"quarantined"`
	} `json:"expect"`
}

var feedFixtures = []string{"cloud-agent-feed.json", "unusual-sa-feed.json", "mcp-list-feed.json"}

func loadFeed(t *testing.T, name string) feedFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var fx feedFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(fx.Expect.Discovered) == 0 || len(fx.Expect.Discovered) != len(fx.Expect.Names) {
		t.Fatalf("%s: fixture must list discovered items and their names", name)
	}
	return fx
}

func recorded(t *testing.T, fx feedFixture) *RecordedConnector {
	t.Helper()
	c, err := NewRecordedConnector(fx.Connector, fx.Feed)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// --- in-memory store and registry (unit harness) ------------------------------------------

type memEvent struct {
	tenant, action, eventType, key string
	data                           map[string]string
}

type memQuarantine struct {
	tenant string
	rec    QuarantineRecord
}

type memStore struct {
	mu         sync.Mutex
	items      map[string]map[string]ShadowItem // tenant -> id -> item
	quarantine []memQuarantine
	events     []memEvent
	begins     int
	failInsert bool
}

func newMemStore() *memStore { return &memStore{items: map[string]map[string]ShadowItem{}} }

type memTx struct {
	s       *memStore
	tenant  string
	write   bool
	items   []ShadowItem
	qs      []QuarantineRecord
	events  []memEvent
	done    bool
	unlock  func()
	scope   tenancy.Scope
	written bool
}

func (s *memStore) begin(ctx context.Context, write bool, _ string) (storeTx, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return nil, ErrUnavailable
	}
	s.mu.Lock()
	s.begins++
	return &memTx{s: s, tenant: scope.TenantID, write: write, unlock: s.mu.Unlock, scope: scope}, nil
}

func (t *memTx) commit() error {
	if t.done {
		return nil
	}
	t.done = true
	defer t.unlock()
	if t.s.items[t.tenant] == nil {
		t.s.items[t.tenant] = map[string]ShadowItem{}
	}
	for _, item := range t.items {
		t.s.items[t.tenant][item.ID] = item
	}
	for _, q := range t.qs {
		t.s.quarantine = append(t.s.quarantine, memQuarantine{tenant: t.tenant, rec: q})
	}
	t.s.events = append(t.s.events, t.events...)
	return nil
}

func (t *memTx) rollback() {
	if !t.done {
		t.done = true
		t.unlock()
	}
}

func (t *memTx) itemByExternal(connectorID, externalID string) (ShadowItem, error) {
	for _, item := range t.s.items[t.tenant] {
		if item.ConnectorID == connectorID && item.ExternalID == externalID {
			return item, nil
		}
	}
	return ShadowItem{}, ErrNotFound
}

func (t *memTx) item(id string) (ShadowItem, error) {
	item, ok := t.s.items[t.tenant][id]
	if !ok {
		return ShadowItem{}, ErrNotFound
	}
	return item, nil
}

func (t *memTx) listItems() ([]ShadowItem, error) {
	out := make([]ShadowItem, 0, len(t.s.items[t.tenant]))
	for _, item := range t.s.items[t.tenant] {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *memTx) insertItem(item ShadowItem, _ string) error {
	if !t.write {
		return ErrUnavailable
	}
	if t.s.failInsert {
		return ErrUnavailable
	}
	// Mirror the store CHECK shadow_items_observe_only: the store itself refuses a
	// qualify-eligible or covered observation.
	if item.Origin != agent.AttachmentDiscovered || item.AttachmentMode != agent.AttachmentDiscovered || item.CoveragePercent != 0 || item.QualifyEligible {
		return errors.New("check violation shadow_items_observe_only")
	}
	t.items = append(t.items, item)
	return nil
}

func (t *memTx) insertQuarantine(q QuarantineRecord, _ string) (bool, error) {
	for _, existing := range t.s.quarantine {
		if existing.tenant == t.tenant && existing.rec.ConnectorID == q.ConnectorID && existing.rec.ItemSHA256 == q.ItemSHA256 {
			return false, nil
		}
	}
	t.qs = append(t.qs, q)
	return true, nil
}

func (t *memTx) upsertSighting(vendorSighting) error {
	if !t.write {
		return ErrUnavailable
	}
	return nil
}

func (t *memTx) emit(_ context.Context, rec record) error {
	envelopeDigest, err := envelope(rec)
	if err != nil {
		return err
	}
	data := map[string]string{"envelope_sha256": envelopeDigest}
	for k, v := range rec.data {
		data[k] = v
	}
	t.events = append(t.events, memEvent{tenant: rec.scope.TenantID, action: rec.action, eventType: rec.eventType, key: rec.actor.IdempotencyKey, data: data})
	return nil
}

type fakeRegistry struct {
	mu      sync.Mutex
	agents  map[string]map[types.AgentID]agent.Agent
	creates int
	n       int
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{agents: map[string]map[types.AgentID]agent.Agent{}}
}

func (f *fakeRegistry) Get(ctx context.Context, id types.AgentID) (agent.Agent, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return agent.Agent{}, agent.ErrUnauthenticated
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.agents[scope.TenantID][id]
	if !ok {
		return agent.Agent{}, agent.ErrNotFound
	}
	return a, nil
}

// Create applies the registry's own qualify rule (agent.ResolveQualifyEligible).
func (f *fakeRegistry) Create(ctx context.Context, in agent.AgentInput) (agent.Agent, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return agent.Agent{}, agent.ErrUnauthenticated
	}
	eligible, err := agent.ResolveQualifyEligible(in.AttachmentMode, in.QualifyEligible)
	if err != nil {
		return agent.Agent{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The real registry replays a retried idempotency key; the fake replays by name.
	for _, existing := range f.agents[scope.TenantID] {
		if existing.Name == in.Name {
			return existing, nil
		}
	}
	f.creates++
	f.n++
	id := types.AgentID("01999999-0000-7000-8000-" + leftPad(strconv.Itoa(f.n), 12))
	a := agent.Agent{ID: id, TenantID: types.TenantID(scope.TenantID), Name: in.Name, Origin: in.Origin, AttachmentMode: in.AttachmentMode,
		ControlMode: in.ControlMode, ObservationTraces: in.ObservationTraces, SponsorPrincipalID: in.SponsorPrincipalID, QualifyEligible: eligible, Version: 1}
	if f.agents[scope.TenantID] == nil {
		f.agents[scope.TenantID] = map[types.AgentID]agent.Agent{}
	}
	f.agents[scope.TenantID][id] = a
	return a, nil
}

func leftPad(s string, n int) string { return strings.Repeat("0", n-len(s)) + s }

type countingWriter struct {
	mu    sync.Mutex
	calls int
}

func (w *countingWriter) WriteQualification(context.Context, types.AgentID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	return nil
}

func (w *countingWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls
}

type harness struct {
	t        *testing.T
	store    *memStore
	registry *fakeRegistry
	writer   *countingWriter
	svc      *Service
	handler  http.Handler
	pack     bool
	n        int
}

func newHarness(t *testing.T, connectors ...Connector) *harness {
	t.Helper()
	h := &harness{t: t, store: newMemStore(), registry: newFakeRegistry(), writer: &countingWriter{}, pack: true}
	byTenant := map[string][]Connector{unitTenant: connectors}
	h.svc = NewService(nil, h.registry, withStore(h.store),
		WithPack(func(context.Context) bool { return h.pack }),
		WithQualificationWriter(h.writer),
		WithConnectors(func(_ context.Context, tenant string) ([]Connector, error) { return byTenant[tenant], nil }),
		WithIDs(func() (string, error) {
			h.n++
			return "01999999-0000-7000-8000-" + leftPad(strconv.Itoa(1000+h.n), 12), nil
		}),
		WithClock(func() time.Time { return time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC) }))
	h.handler = NewHandler(h.svc)
	return h
}

func mustTenant(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func actorCtx(t *testing.T, tenant, role, key string) context.Context {
	t.Helper()
	return WithActor(mustTenant(t, tenant), Actor{PrincipalID: unitActor, Role: role, RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: key, Environment: "local"})
}

func (h *harness) call(method, path, tenant, key, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req.WithContext(actorCtx(h.t, tenant, "admin", key)))
	return rec
}

func decodeInto[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	return out
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var body struct {
		Code      string   `json:"code"`
		Message   string   `json:"message"`
		RequestID string   `json:"request_id"`
		Details   []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body: %v: %s", err, rec.Body.String())
	}
	if body.Code != code || body.Message != message || !types.Valid(types.PrincipalID(body.RequestID)) {
		t.Fatalf("error = %v, want code %s message %q", body, code, message)
	}
	if body.Details == nil {
		t.Fatalf("error details must always be a list: %s", rec.Body.String())
	}
}

// --- tests -------------------------------------------------------------------------------

// TestConnectorInterfaceHasNoExecute proves by reflection that the connector protocol and
// every shipped implementation expose exactly Descriptor/Pull/Normalize (an allowlist, so a
// new execute-capable method fails the test), that the connector transport refuses every
// method but GET, and that the package never imports an execution surface.
func TestConnectorInterfaceHasNoExecute(t *testing.T) {
	allowed := []string{"Descriptor", "Normalize", "Pull"}
	forbidden := regexp.MustCompile(`(?i)(exec|run|invoke|call|act|apply|write|post|put|patch|delete|send|trigger|dispatch|mutate|do$)`)
	methods := func(typ reflect.Type) []string {
		var names []string
		for i := 0; i < typ.NumMethod(); i++ {
			names = append(names, typ.Method(i).Name)
		}
		sort.Strings(names)
		return names
	}
	iface := reflect.TypeOf((*Connector)(nil)).Elem()
	if got := methods(iface); !reflect.DeepEqual(got, allowed) {
		t.Fatalf("Connector methods = %v, want exactly %v", got, allowed)
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(&RecordedConnector{}), reflect.TypeOf(&HTTPSConnector{})} {
		if !typ.Implements(iface) {
			t.Fatalf("%s does not implement Connector", typ)
		}
		if got := methods(typ); !reflect.DeepEqual(got, allowed) {
			t.Fatalf("%s exported methods = %v, want exactly %v (no execute surface)", typ, got, allowed)
		}
	}
	for _, name := range append(methods(iface), "Descriptor") {
		if name != "Descriptor" && forbidden.MatchString(name) {
			t.Fatalf("connector method %s looks execute-capable", name)
		}
	}
	// Pull and Normalize return data only: their result types carry no func or channel.
	for _, name := range []string{"Pull", "Normalize"} {
		m, _ := iface.MethodByName(name)
		for i := 0; i < m.Type.NumOut(); i++ {
			assertNoFuncFields(t, m.Type.Out(i), map[reflect.Type]bool{})
		}
	}
	// The descriptor contract itself is observe-only.
	if _, ok := reflect.TypeOf(ShadowConnectorV1{}).FieldByName("ObserveOnly"); !ok {
		t.Fatal("ShadowConnectorV1 lacks observe_only")
	}
	fx := loadFeed(t, "cloud-agent-feed.json")
	desc := fx.Connector
	desc.ObserveOnly = false
	if _, err := NewRecordedConnector(desc, fx.Feed); !errors.Is(err, ErrObserveOnly) {
		t.Fatalf("observe_only=false connector err = %v, want ErrObserveOnly", err)
	}
	// The transport refuses every non-GET method before any byte leaves the process.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions, "EXECUTE"} {
		var hits int
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
		req, _ := http.NewRequest(method, srv.URL+"/v1/tools/execute", nil)
		_, err := observeOnlyTransport{base: srv.Client().Transport}.RoundTrip(req)
		srv.Close()
		if !errors.Is(err, ErrObserveOnly) || hits != 0 {
			t.Fatalf("%s through connector transport: err=%v hits=%d, want ErrObserveOnly and zero requests", method, err, hits)
		}
	}
	// No execution surface is importable from the connector package.
	for _, file := range []string{"model.go", "connector.go", "live_stub.go", "service.go", "qualify.go", "cron.go", "http.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == "os/exec" || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/exec") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/cmd/") ||
				strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/modules/dataeval") || strings.Contains(path, "toolgw") {
				t.Fatalf("%s imports execution surface %s", file, path)
			}
		}
	}
	source, err := os.ReadFile("connector.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"MethodPost", "MethodPut", "MethodPatch", "MethodDelete", `"POST"`, `"PUT"`} {
		if strings.Contains(string(source), needle) {
			t.Fatalf("connector.go references %s: connectors issue GET only", needle)
		}
	}
}

func assertNoFuncFields(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	if seen[typ] {
		return
	}
	seen[typ] = true
	switch typ.Kind() {
	case reflect.Func, reflect.Chan, reflect.Interface:
		if typ != reflect.TypeOf((*error)(nil)).Elem() {
			t.Fatalf("connector result carries %s (%s): data only", typ, typ.Kind())
		}
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			assertNoFuncFields(t, typ.Field(i).Type, seen)
		}
	case reflect.Slice, reflect.Array, reflect.Pointer, reflect.Map:
		assertNoFuncFields(t, typ.Elem(), seen)
	}
}

// TestNormalizationUnits: every recorded feed normalizes to exactly the expected
// observations, poison items are quarantined with a sanitized reason (never guessed), and
// feed-level problems fail closed.
func TestNormalizationUnits(t *testing.T) {
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		c := recorded(t, fx)
		feed, err := c.Pull(context.Background())
		if err != nil || feed.Transport != TransportRecorded {
			t.Fatalf("%s pull: %+v %v", name, feed, err)
		}
		norm, err := c.Normalize(feed)
		if err != nil {
			t.Fatalf("%s normalize: %v", name, err)
		}
		var ids, names []string
		for _, obs := range norm.Observations {
			if obs.Kind != fx.Connector.Kind {
				t.Fatalf("%s: observation kind %s", name, obs.Kind)
			}
			ids, names = append(ids, obs.ExternalID), append(names, obs.Name)
		}
		if !reflect.DeepEqual(ids, fx.Expect.Discovered) || !reflect.DeepEqual(names, fx.Expect.Names) {
			t.Fatalf("%s observations = %v %v, want %v %v", name, ids, names, fx.Expect.Discovered, fx.Expect.Names)
		}
		reasons := map[string]int{}
		for _, q := range norm.Quarantined {
			if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(q.ItemSHA256) {
				t.Fatalf("%s: quarantine digest %q", name, q.ItemSHA256)
			}
			reasons[q.Reason]++
		}
		if !reflect.DeepEqual(reasons, fx.Expect.Quarantined) {
			t.Fatalf("%s quarantine = %v, want %v", name, reasons, fx.Expect.Quarantined)
		}
		// Normalized output never carries credential-like text.
		out, _ := json.Marshal(norm)
		if strings.Contains(string(out), "hunter2") || strings.Contains(string(out), "user:pw") {
			t.Fatalf("%s: normalized output leaks credentials: %s", name, out)
		}
	}
	generic, err := NormalizeFeed(KindHTTPInventory, []byte(`{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[{"external_id":"svc-1","name":"billing-agent"}]}`))
	if err != nil || len(generic.Observations) != 1 || generic.Observations[0].Name != "billing-agent" || generic.SourceFeed != "estate-http" {
		t.Fatalf("http_inventory = %+v %v", generic, err)
	}
	many := `{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[` + strings.TrimSuffix(strings.Repeat(`{"external_id":"x","name":"y"},`, MaxFeedItems+1), ",") + `]}`
	for label, tc := range map[string]struct {
		kind, raw, reason string
	}{
		"not json":          {KindHTTPInventory, `{`, ReasonInvalidFeed},
		"trailing value":    {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[]} {}`, ReasonInvalidFeed},
		"unknown envelope":  {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[],"execute":true}`, ReasonInvalidFeed},
		"missing items":     {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a"}`, ReasonInvalidFeed},
		"null items":        {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":null}`, ReasonInvalidFeed},
		"version 2":         {KindHTTPInventory, `{"feed_version":"2","kind":"http_inventory","source_feed":"a","items":[]}`, ReasonInvalidFeed},
		"bad source_feed":   {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"Bad Feed","items":[]}`, ReasonInvalidFeed},
		"kind mismatch":     {KindCloudAgent, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[]}`, ReasonKindMismatch},
		"unknown kind":      {"saas_suite", `{"feed_version":"1","kind":"saas_suite","source_feed":"a","items":[]}`, ReasonKindMismatch},
		"too many items":    {KindHTTPInventory, many, ReasonTooManyItems},
		"items not array":   {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":{}}`, ReasonInvalidFeed},
		"non-object feed":   {KindHTTPInventory, `[]`, ReasonInvalidFeed},
		"oversized feed":    {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[],"pad":"` + strings.Repeat("x", MaxFeedBytes) + `"}`, ReasonInvalidFeed},
		"duplicate key":     {KindHTTPInventory, `{"feed_version":"1","feed_version":"1","kind":"http_inventory","source_feed":"a","items":[]}`, ReasonInvalidFeed},
		"missing version":   {KindHTTPInventory, `{"kind":"http_inventory","source_feed":"a","items":[]}`, ReasonInvalidFeed},
		"source_feed bytes": {KindHTTPInventory, `{"feed_version":"1","kind":"http_inventory","source_feed":1,"items":[]}`, ReasonInvalidFeed},
	} {
		norm, err := NormalizeFeed(tc.kind, []byte(tc.raw))
		if !errors.Is(err, ErrInvalidFeed) || len(norm.Observations) != 0 || len(norm.Quarantined) != 1 || norm.Quarantined[0].Reason != tc.reason {
			t.Fatalf("%s: norm=%+v err=%v, want feed rejected with %s", label, norm, err, tc.reason)
		}
	}
	for label, item := range map[string]string{
		"control chars":   `{"external_id":"a\u0007b","name":"n"}`,
		"empty id":        `{"external_id":"","name":"n"}`,
		"blank name":      `{"external_id":"a","name":"   "}`,
		"long name":       `{"external_id":"a","name":"` + strings.Repeat("n", 257) + `"}`,
		"number id":       `{"external_id":7,"name":"n"}`,
		"null name":       `{"external_id":"a","name":null}`,
		"token id":        `{"external_id":"Bearer abcdef","name":"n"}`,
		"github pat name": `{"external_id":"a","name":"ghp_0123456789"}`,
	} {
		norm, err := NormalizeFeed(KindHTTPInventory, []byte(`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[`+item+`]}`))
		if err != nil || len(norm.Observations) != 0 || len(norm.Quarantined) != 1 {
			t.Fatalf("%s: norm=%+v err=%v, want the item quarantined", label, norm, err)
		}
	}
}

func TestConnectorDescriptorValidation(t *testing.T) {
	base := loadFeed(t, "cloud-agent-feed.json").Connector
	if err := base.Validate(); err != nil {
		t.Fatalf("fixture descriptor: %v", err)
	}
	for label, mutate := range map[string]func(*ShadowConnectorV1){
		"bad id":          func(c *ShadowConnectorV1) { c.ID = "connector-1" },
		"unknown kind":    func(c *ShadowConnectorV1) { c.Kind = "saas_suite" },
		"http endpoint":   func(c *ShadowConnectorV1) { c.Endpoint = "http://inventory.example.invalid/feed" },
		"userinfo":        func(c *ShadowConnectorV1) { c.Endpoint = "https://u:p@inventory.example.invalid/feed" },
		"query":           func(c *ShadowConnectorV1) { c.Endpoint = "https://inventory.example.invalid/feed?token=x" },
		"fragment":        func(c *ShadowConnectorV1) { c.Endpoint = "https://inventory.example.invalid/feed#x" },
		"no host":         func(c *ShadowConnectorV1) { c.Endpoint = "https:///feed" },
		"relative":        func(c *ShadowConnectorV1) { c.Endpoint = "/feed" },
		"bad auth_ref":    func(c *ShadowConnectorV1) { c.AuthRef = "../etc/passwd" },
		"empty auth_ref":  func(c *ShadowConnectorV1) { c.AuthRef = "" },
		"literal token":   func(c *ShadowConnectorV1) { c.AuthRef = "Bearer abc" },
		"observe_only no": func(c *ShadowConnectorV1) { c.ObserveOnly = false },
	} {
		c := base
		mutate(&c)
		err := c.Validate()
		if err == nil {
			t.Fatalf("%s: accepted %+v", label, c)
		}
		if label == "observe_only no" && !errors.Is(err, ErrObserveOnly) {
			t.Fatalf("observe_only=false err = %v", err)
		}
	}
	// The HTTPS connector additionally requires an operator host allowlist (SSRF).
	if _, err := NewHTTPSConnector(base, HTTPSConfig{Secrets: nil}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no secrets/allowlist err = %v", err)
	}
}

// TestSyncRecordedFeedsUnit drives the service with recorded feeds: one discovered agent
// and one discovered item per expected external id, 0 percent coverage, never eligible,
// quarantined poison, idempotent re-sync and redacted events.
func TestSyncRecordedFeedsUnit(t *testing.T) {
	var connectors []Connector
	var fixtures []feedFixture
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		fixtures = append(fixtures, fx)
		connectors = append(connectors, recorded(t, fx))
	}
	h := newHarness(t, connectors...)
	listed := decodeInto[map[string][]ShadowConnectorV1](t, h.call(http.MethodGet, "/v1/shadow/connectors", unitTenant, "", ""), 200)
	if len(listed["items"]) != 3 {
		t.Fatalf("connectors = %+v", listed)
	}
	for _, fx := range fixtures {
		res := decodeInto[SyncResult](t, h.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", unitTenant, "sync-"+fx.Connector.Kind, ""), 200)
		if res.Created != len(fx.Expect.Discovered) || res.Existing != 0 || res.Observed != len(fx.Expect.Discovered) || res.Transport != TransportRecorded {
			t.Fatalf("%s sync = %+v", fx.Connector.Kind, res)
		}
		if !reflect.DeepEqual(res.QuarantineReasons, fx.Expect.Quarantined) {
			t.Fatalf("%s quarantine = %v, want %v", fx.Connector.Kind, res.QuarantineReasons, fx.Expect.Quarantined)
		}
		seen := map[string]bool{}
		for _, item := range res.Items {
			assertDiscovered(t, item)
			seen[item.ExternalID] = true
			a, err := h.registry.Get(mustTenant(t, unitTenant), item.AgentID)
			if err != nil || a.Origin != agent.AttachmentDiscovered || a.AttachmentMode != agent.AttachmentDiscovered || a.QualifyEligible ||
				a.ControlMode != agent.ControlObserve || string(a.SponsorPrincipalID) != unitActor {
				t.Fatalf("registry agent = %+v %v", a, err)
			}
		}
		for _, id := range fx.Expect.Discovered {
			if !seen[id] {
				t.Fatalf("%s: inventory item %s missing", fx.Connector.Kind, id)
			}
		}
		// Re-sync is idempotent: no new agents or items.
		before := h.registry.creates
		again := decodeInto[SyncResult](t, h.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", unitTenant, "sync-again-"+fx.Connector.Kind, ""), 200)
		if again.Created != 0 || again.Existing != len(fx.Expect.Discovered) || h.registry.creates != before {
			t.Fatalf("re-sync = %+v creates %d->%d", again, before, h.registry.creates)
		}
	}
	items := decodeInto[map[string][]ShadowItem](t, h.call(http.MethodGet, "/v1/shadow/items", unitTenant, "", ""), 200)["items"]
	if len(items) != 7 {
		t.Fatalf("items = %d, want 7", len(items))
	}
	got := decodeInto[ShadowItem](t, h.call(http.MethodGet, "/v1/shadow/items/"+items[0].ID, unitTenant, "", ""), 200)
	assertDiscovered(t, got)
	// Cross-tenant and unknown ids are the same 404.
	foreign := h.call(http.MethodGet, "/v1/shadow/items/"+items[0].ID, otherTenant, "", "")
	missing := h.call(http.MethodGet, "/v1/shadow/items/01999999-0000-7000-8000-00000000ffff", unitTenant, "", "")
	wantError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, missing, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if other := decodeInto[map[string][]ShadowItem](t, h.call(http.MethodGet, "/v1/shadow/items", otherTenant, "", ""), 200)["items"]; len(other) != 0 {
		t.Fatalf("other tenant sees %d items", len(other))
	}
	wantError(t, h.call(http.MethodPost, "/v1/shadow/connectors/"+fixtures[0].Connector.ID+"/sync", otherTenant, "k", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	// Events and quarantine are redacted: no external ids, names, UUIDs or credentials.
	uuid := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-`)
	discovered := 0
	for _, ev := range h.store.events {
		if ev.tenant != unitTenant || ev.data["envelope_sha256"] == "" {
			t.Fatalf("event %+v", ev)
		}
		for k, v := range ev.data {
			if uuid.MatchString(v) || strings.Contains(v, "hunter2") || strings.Contains(v, "invoice-triage") || strings.Contains(v, "iam.gserviceaccount") {
				t.Fatalf("event data %s=%q is not redacted", k, v)
			}
		}
		if ev.eventType == eventDiscovered {
			discovered++
			if ev.data["origin"] != "discovered" || ev.data["coverage_percent"] != "0" || ev.data["qualify_eligible"] != "false" {
				t.Fatalf("discovered event %+v", ev.data)
			}
		}
	}
	if discovered != 7 || len(h.store.quarantine) != 7 {
		t.Fatalf("discovered events %d quarantine %d, want 7/7", discovered, len(h.store.quarantine))
	}
	if h.writer.count() != 0 {
		t.Fatal("sync reached the qualification writer")
	}
}

func assertDiscovered(t *testing.T, item ShadowItem) {
	t.Helper()
	if item.Origin != "discovered" || item.AttachmentMode != "discovered" || item.CoveragePercent != 0 || item.QualifyEligible ||
		item.TenantID != unitTenant || item.SourceFeed == "" || !types.Valid(types.PrincipalID(item.ID)) || !types.Valid(item.AgentID) {
		t.Fatalf("item not an honest discovered observation: %+v", item)
	}
}

// TestAuthorizationDeniesBeforeSideEffect: pack off, missing identity, RBAC and malformed
// requests are refused before any store or connector access.
func TestAuthorizationDeniesBeforeSideEffect(t *testing.T) {
	fx := loadFeed(t, "cloud-agent-feed.json")
	pulls := &pullCounter{Connector: recorded(t, fx)}
	h := newHarness(t, pulls)
	syncPath := "/v1/shadow/connectors/" + fx.Connector.ID + "/sync"
	h.pack = false
	for _, path := range []string{"/v1/shadow/items", "/v1/shadow/connectors", "/v1/shadow/nope"} {
		off := h.call(http.MethodGet, path, unitTenant, "", "")
		unknown := httptest.NewRecorder()
		h.handler.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "/v1/unknown", nil).WithContext(actorCtx(t, unitTenant, "admin", "")))
		wantError(t, off, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if off.Body.Len() == 0 || unknown.Code != 404 {
			t.Fatal("pack off must be an indistinguishable 404")
		}
	}
	wantError(t, h.call(http.MethodPost, syncPath, unitTenant, "k1", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	h.pack = true
	// No identity: 401.
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, syncPath, nil).WithContext(mustTenant(t, unitTenant)))
	wantError(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated")
	rec = httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/shadow/items", nil))
	wantError(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated")
	// A role without agent.manage: 403.
	rec = httptest.NewRecorder()
	h.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, syncPath, nil).WithContext(actorCtx(t, unitTenant, "reviewer", "k2")))
	wantError(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	// Malformed: body on a bodiless POST, missing/leaky idempotency key, query strings, bad ids.
	wantError(t, h.call(http.MethodPost, syncPath, unitTenant, "k3", `{}`), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	wantError(t, h.call(http.MethodPost, syncPath, unitTenant, "", ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	wantError(t, h.call(http.MethodPost, syncPath, unitTenant, "my-secret-token", ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	wantError(t, h.call(http.MethodGet, "/v1/shadow/items?origin=hosted", unitTenant, "", ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	wantError(t, h.call(http.MethodGet, "/v1/shadow/items/not-a-uuid", unitTenant, "", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, h.call(http.MethodPost, "/v1/shadow/connectors/not-a-uuid/sync", unitTenant, "k4", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	// There is no edit, delete or execute route: all are the same 404.
	for _, tc := range [][2]string{{http.MethodPatch, "/v1/shadow/items/x"}, {http.MethodDelete, "/v1/shadow/items/x"},
		{http.MethodPost, "/v1/shadow/connectors/" + fx.Connector.ID + "/execute"}, {http.MethodPost, "/v1/shadow/items"}} {
		wantError(t, h.call(tc[0], tc[1], unitTenant, "k5", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	if pulls.n != 0 || h.store.begins != 0 || h.registry.creates != 0 {
		t.Fatalf("side effects before deny: pulls=%d begins=%d creates=%d", pulls.n, h.store.begins, h.registry.creates)
	}
}

type pullCounter struct {
	Connector
	n int
}

func (p *pullCounter) Pull(ctx context.Context) (Feed, error) {
	p.n++
	return p.Connector.Pull(ctx)
}

// TestSyncFailsClosed: a rejected feed is quarantined and creates nothing; a store failure
// mid-sync surfaces as 503 and a retry converges without duplicates.
func TestSyncFailsClosed(t *testing.T) {
	desc := loadFeed(t, "cloud-agent-feed.json").Connector
	bad, err := NewRecordedConnector(desc, []byte(`{"feed_version":"1","kind":"mcp_list","source_feed":"x","items":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, bad)
	wantError(t, h.call(http.MethodPost, "/v1/shadow/connectors/"+desc.ID+"/sync", unitTenant, "bad-1", ""), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "inventory feed rejected")
	if h.registry.creates != 0 || len(h.store.quarantine) != 1 || h.store.quarantine[0].rec.Reason != ReasonKindMismatch {
		t.Fatalf("rejected feed: creates=%d quarantine=%+v", h.registry.creates, h.store.quarantine)
	}
	fx := loadFeed(t, "cloud-agent-feed.json")
	h = newHarness(t, recorded(t, fx))
	h.store.failInsert = true
	wantError(t, h.call(http.MethodPost, "/v1/shadow/connectors/"+desc.ID+"/sync", unitTenant, "flaky-1", ""), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	h.store.failInsert = false
	res := decodeInto[SyncResult](t, h.call(http.MethodPost, "/v1/shadow/connectors/"+desc.ID+"/sync", unitTenant, "flaky-2", ""), 200)
	if res.Created != 3 {
		t.Fatalf("retry = %+v", res)
	}
}
