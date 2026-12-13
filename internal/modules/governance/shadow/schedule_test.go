package shadow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	schedTenantA = "01999999-0000-7000-8000-0000000000c1"
	schedTenantB = "01999999-0000-7000-8000-0000000000c2"
	schedTenantC = "01999999-0000-7000-8000-0000000000c3"
	schedConnX   = "01999999-0000-7000-8000-0000000000d1"
	schedConnY   = "01999999-0000-7000-8000-0000000000d2"
)

// schedRow is an enabled, live registry row as EnabledConnectors returns it (the fake builders read only the id).
func schedRow(id string) ConnectorConfig {
	return ConnectorConfig{ID: id, Kind: KindHTTPInventory, Name: "Inventory feed", Enabled: true,
		Config: ConnectorSettings{Endpoint: "https://inventory.example.invalid/v1/agents"}, AuthRef: "tenants/x/shadow-connectors/feed-ref-a"}
}

// schedRows is a ConnectorRows over fixed rows by tenant; reads counts its calls.
type schedRows struct {
	byTenant map[string][]ConnectorConfig
	reads    int
}

func (r *schedRows) rows(_ context.Context, tenantID string) ([]ConnectorConfig, error) {
	r.reads++
	return append([]ConnectorConfig(nil), r.byTenant[tenantID]...), nil
}

// byID is a ConnectorBuilder over fixed connectors by id; builds counts its calls.
type byID struct {
	connectors map[string]Connector
	builds     int
}

func (b *byID) build(_ string, row ConnectorConfig) (Connector, error) {
	b.builds++
	c, ok := b.connectors[row.ID]
	if !ok {
		return nil, ErrInvalid
	}
	return c, nil
}

func schedActor(string, string) Actor {
	return Actor{PrincipalID: unitActor, Role: "operator", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, Environment: "local"}
}

func loadSet(t *testing.T, tenants []string, rows *schedRows, build *byID) ScheduledSet {
	t.Helper()
	set, err := LoadSchedule(context.Background(), tenants, rows.rows, build.build, schedActor)
	if err != nil {
		t.Fatalf("LoadSchedule: %v", err)
	}
	return set
}

type panicConnector struct{ Connector }

func (panicConnector) Pull(context.Context) (Feed, error) { panic("connector bug") }

type failConnector struct {
	Connector
	err error
}

func (f failConnector) Pull(context.Context) (Feed, error) { return Feed{}, f.err }

// stubConnector is a descriptor-only Connector for the failing and panicking wrappers.
type stubConnector struct{ desc ShadowConnectorV1 }

func (s *stubConnector) Descriptor() ShadowConnectorV1      { return s.desc }
func (s *stubConnector) Pull(context.Context) (Feed, error) { return Feed{}, ErrUnavailable }
func (s *stubConnector) Normalize(Feed) (Normalized, error) { return Normalized{}, ErrUnavailable }

// schedHarness is a Service whose connectors come from a ScheduledSet, over the unit store and registry; resolves
// counts the resolver's calls.
type schedHarness struct {
	store    *memStore
	registry *fakeRegistry
	svc      *Service
	runner   *CronRunner
	n        int
	resolves int
}

func newSchedHarness(t *testing.T, set ScheduledSet, entitled func(tenant string) bool) *schedHarness {
	t.Helper()
	h := &schedHarness{store: newMemStore(), registry: newFakeRegistry()}
	resolve := set.Resolver()
	h.svc = NewService(nil, h.registry, withStore(h.store),
		WithPack(func(ctx context.Context) bool {
			scope, ok := tenancy.FromContext(ctx)
			return ok && entitled(scope.TenantID)
		}),
		WithConnectors(func(ctx context.Context, tenantID string) ([]Connector, error) {
			h.resolves++
			return resolve(ctx, tenantID)
		}),
		WithIDs(func() (string, error) {
			h.n++
			return "01999999-0000-7000-8000-" + leftPad(strconv.Itoa(5000+h.n), 12), nil
		}),
		WithClock(func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }))
	h.runner = &CronRunner{Service: h.svc, Config: CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, Pack: func(context.Context) bool { return true },
		Jobs: set.Jobs, MaxAttempts: 1}
	return h
}

func (h *schedHarness) run(t *testing.T) CronReport {
	t.Helper()
	var report CronReport
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("the pass panicked: %v; a connector that panics must fail its own job only", p)
			}
		}()
		report, err = h.runner.RunOnce(context.Background())
	}()
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	return report
}

func allEntitled(string) bool { return true }

// rows is the comparable shape of a tenant's items: everything but the generated ids and the clock.
func (h *schedHarness) rows(tenant string) []string {
	var out []string
	for _, item := range h.store.items[tenant] {
		out = append(out, strings.Join([]string{item.ConnectorID, item.Kind, item.ExternalID, item.SourceFeed, item.Origin, item.AttachmentMode,
			strconv.Itoa(item.CoveragePercent), strconv.FormatBool(item.QualifyEligible)}, "|"))
	}
	sort.Strings(out)
	return out
}

// TestScheduledRunSyncsEnabledConnectorsOfEveryTenant: one pass syncs the enabled connectors of every listed tenant,
// each under its own tenant (a tenant's items are its own), and a second pass replays without a new row.
func TestScheduledRunSyncsEnabledConnectorsOfEveryTenant(t *testing.T) {
	fxA, fxB := loadFeed(t, "cloud-agent-feed.json"), loadFeed(t, "unusual-sa-feed.json")
	pullsA, pullsB := &pullCounter{Connector: recorded(t, fxA)}, &pullCounter{Connector: recorded(t, fxB)}
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{schedTenantA: {schedRow(fxA.Connector.ID)}, schedTenantB: {schedRow(fxB.Connector.ID)}}}
	set := loadSet(t, []string{schedTenantA, schedTenantB}, rows, &byID{connectors: map[string]Connector{fxA.Connector.ID: pullsA, fxB.Connector.ID: pullsB}})
	if len(set.Rejected) != 0 {
		t.Fatalf("rejected %+v", set.Rejected)
	}
	h := newSchedHarness(t, set, allEntitled)
	report := h.run(t)
	wantA, wantB := len(fxA.Expect.Discovered), len(fxB.Expect.Discovered)
	if report.Skipped || report.Syncs != 2 || report.Created != wantA+wantB || len(report.Failed) != 0 || report.NotEntitled != 0 {
		t.Fatalf("pass 1 = %+v; want 2 syncs creating %d, nothing failed", report, wantA+wantB)
	}
	if pullsA.n != 1 || pullsB.n != 1 {
		t.Fatalf("pulls A=%d B=%d; want 1 and 1", pullsA.n, pullsB.n)
	}
	if len(h.store.items[schedTenantA]) != wantA || len(h.store.items[schedTenantB]) != wantB {
		t.Fatalf("items A=%d B=%d; want %d and %d, each tenant's own", len(h.store.items[schedTenantA]), len(h.store.items[schedTenantB]), wantA, wantB)
	}
	creates := h.registry.creates
	again := h.run(t)
	if again.Syncs != 2 || again.Created != 0 || h.registry.creates != creates {
		t.Fatalf("pass 2 = %+v creates %d -> %d; want a replay with no new row", again, creates, h.registry.creates)
	}
}

// TestScheduledRunBuildsEachConnectorOnce: a run reads each tenant's rows once (a tenant listed twice
// too) and builds each connector once, although every sync resolves the tenant's connectors again.
func TestScheduledRunBuildsEachConnectorOnce(t *testing.T) {
	fxA, fxB, fxC := loadFeed(t, "cloud-agent-feed.json"), loadFeed(t, "unusual-sa-feed.json"), loadFeed(t, "mcp-list-feed.json")
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{
		schedTenantA: {schedRow(fxA.Connector.ID), schedRow(fxC.Connector.ID)},
		schedTenantB: {schedRow(fxB.Connector.ID)},
	}}
	build := &byID{connectors: map[string]Connector{fxA.Connector.ID: recorded(t, fxA), fxB.Connector.ID: recorded(t, fxB), fxC.Connector.ID: recorded(t, fxC)}}
	set := loadSet(t, []string{schedTenantA, schedTenantB, schedTenantA}, rows, build)
	h := newSchedHarness(t, set, allEntitled)
	report := h.run(t)
	if report.Syncs != 3 || len(report.Failed) != 0 {
		t.Fatalf("pass = %+v; want 3 syncs", report)
	}
	if rows.reads != 2 || build.builds != 3 || h.resolves < 3 {
		t.Fatalf("reads %d builds %d resolves %d; want each tenant read once and each connector built once (3) across %d resolutions",
			rows.reads, build.builds, h.resolves, h.resolves)
	}
}

// TestScheduledAndOnDemandWriteTheSameRows: the scheduled pass and the on-demand route are the same Service.Sync, so
// one connector yields the same rows by either path.
func TestScheduledAndOnDemandWriteTheSameRows(t *testing.T) {
	fx := loadFeed(t, "cloud-agent-feed.json")
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{schedTenantA: {schedRow(fx.Connector.ID)}}}
	set := loadSet(t, []string{schedTenantA}, rows, &byID{connectors: map[string]Connector{fx.Connector.ID: recorded(t, fx)}})
	scheduled := newSchedHarness(t, set, allEntitled)
	if report := scheduled.run(t); report.Syncs != 1 {
		t.Fatalf("scheduled pass = %+v", report)
	}
	onDemand := newSchedHarness(t, set, allEntitled)
	out := httptest.NewRecorder()
	NewHandler(onDemand.svc).ServeHTTP(out, httptest.NewRequest(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", nil).
		WithContext(actorCtx(t, schedTenantA, "admin", "on-demand-1")))
	if out.Code != 200 {
		t.Fatalf("on-demand sync status %d", out.Code)
	}
	a, b := scheduled.rows(schedTenantA), onDemand.rows(schedTenantA)
	if len(a) != len(fx.Expect.Discovered) || strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("scheduled rows %q\non-demand rows %q\nwant the same %d rows", a, b, len(fx.Expect.Discovered))
	}
	names := func(h *schedHarness) []string {
		var n []string
		for _, ag := range h.registry.agents[schedTenantA] {
			n = append(n, ag.Name+"|"+ag.Origin+"|"+ag.AttachmentMode+"|"+string(ag.ControlMode)+"|"+strconv.FormatBool(ag.QualifyEligible))
		}
		sort.Strings(n)
		return n
	}
	if strings.Join(names(scheduled), "\n") != strings.Join(names(onDemand), "\n") || len(names(scheduled)) != len(fx.Expect.Names) {
		t.Fatalf("registry agents differ: scheduled %q on-demand %q", names(scheduled), names(onDemand))
	}
}

// TestScheduledFailureIsolation: a connector that fails, one that panics and one that works: the pass records the
// first two by tenant, connector and code only, in the order listed, and still syncs the third.
func TestScheduledFailureIsolation(t *testing.T) {
	fx := loadFeed(t, "cloud-agent-feed.json")
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{
		schedTenantA: {schedRow(schedConnX)}, schedTenantB: {schedRow(schedConnY)}, schedTenantC: {schedRow(fx.Connector.ID)},
	}}
	desc := func(id string) ShadowConnectorV1 {
		return ShadowConnectorV1{ID: id, Kind: KindHTTPInventory, Endpoint: "https://inventory.example.invalid/v1/agents", AuthRef: "feed-ref-a", ObserveOnly: true}
	}
	set := loadSet(t, []string{schedTenantA, schedTenantB, schedTenantC}, rows, &byID{connectors: map[string]Connector{
		schedConnX:      failConnector{Connector: &stubConnector{desc: desc(schedConnX)}, err: ErrAuthenticationRequired},
		schedConnY:      panicConnector{Connector: &stubConnector{desc: desc(schedConnY)}},
		fx.Connector.ID: recorded(t, fx),
	}})
	h := newSchedHarness(t, set, allEntitled)
	report := h.run(t)
	if report.Syncs != 1 || report.Created != len(fx.Expect.Discovered) || len(report.Failed) != 2 {
		t.Fatalf("report = %+v; want one sync and two failed jobs", report)
	}
	want := []CronFailure{
		{TenantID: schedTenantA, ConnectorID: schedConnX, Code: "ERROR_CODE_V1_FAILED_PRECONDITION"},
		{TenantID: schedTenantB, ConnectorID: schedConnY, Code: "ERROR_CODE_V1_UNAVAILABLE"},
	}
	for i := range want {
		if report.Failed[i] != want[i] {
			t.Fatalf("failed[%d] = %+v, want %+v", i, report.Failed[i], want[i])
		}
	}
	if report.Failures["ERROR_CODE_V1_FAILED_PRECONDITION"] != 1 || report.Failures["ERROR_CODE_V1_UNAVAILABLE"] != 1 {
		t.Fatalf("failures by code = %v", report.Failures)
	}
	raw, _ := json.Marshal(report)
	for _, leak := range []string{"example.invalid", "feed-ref-a", "connector bug"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("the report carries %q: %s", leak, raw)
		}
	}
}

// TestScheduledNotEntitledIsNotAFailure: a tenant whose agp.shadow entitlement is off is counted and left alone, not
// reported as a failure; the other tenant still syncs.
func TestScheduledNotEntitledIsNotAFailure(t *testing.T) {
	fx := loadFeed(t, "cloud-agent-feed.json")
	pulls := &pullCounter{Connector: recorded(t, fx)}
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{schedTenantA: {schedRow(fx.Connector.ID)}, schedTenantB: {schedRow(fx.Connector.ID)}}}
	set := loadSet(t, []string{schedTenantA, schedTenantB}, rows, &byID{connectors: map[string]Connector{fx.Connector.ID: pulls}})
	h := newSchedHarness(t, set, func(tenant string) bool { return tenant != schedTenantB })
	report := h.run(t)
	if report.Syncs != 1 || report.NotEntitled != 1 || len(report.Failed) != 0 || len(report.Failures) != 0 || pulls.n != 1 {
		t.Fatalf("report = %+v pulls=%d; want one sync, one not entitled, no failure and one pull", report, pulls.n)
	}
	if len(h.store.items[schedTenantB]) != 0 || len(h.store.items[schedTenantA]) != len(fx.Expect.Discovered) {
		t.Fatalf("items A=%d B=%d", len(h.store.items[schedTenantA]), len(h.store.items[schedTenantB]))
	}
}

// TestScheduleBuildRejectsAndContinues: a row that cannot be built, or whose connector answers for another id, is
// rejected by tenant, connector and code; it is never a job, the others are built, and another tenant resolves none
// of them. A registry read that fails stops the load.
func TestScheduleBuildRejectsAndContinues(t *testing.T) {
	fx, other := loadFeed(t, "cloud-agent-feed.json"), loadFeed(t, "unusual-sa-feed.json")
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{schedTenantA: {schedRow(fx.Connector.ID), schedRow(schedConnX), schedRow(schedConnY)}}}
	set := loadSet(t, []string{schedTenantA}, rows, &byID{connectors: map[string]Connector{
		fx.Connector.ID: recorded(t, fx),
		schedConnY:      recorded(t, other), // answers for another connector id
	}})
	want := []CronFailure{
		{TenantID: schedTenantA, ConnectorID: schedConnX, Code: "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{TenantID: schedTenantA, ConnectorID: schedConnY, Code: "ERROR_CODE_V1_INVALID_ARGUMENT"},
	}
	if len(set.Rejected) != len(want) || set.Rejected[0] != want[0] || set.Rejected[1] != want[1] {
		t.Fatalf("rejected = %+v, want %+v", set.Rejected, want)
	}
	jobs, _ := set.Jobs(context.Background())
	if len(jobs) != 1 || jobs[0].ConnectorID != fx.Connector.ID || jobs[0].TenantID != schedTenantA {
		t.Fatalf("jobs = %+v; want only the connector that was built", jobs)
	}
	if got, _ := set.Resolver()(context.Background(), schedTenantB); len(got) != 0 {
		t.Fatalf("tenant B resolves %d of tenant A's connectors", len(got))
	}
	failing := func(context.Context, string) ([]ConnectorConfig, error) { return nil, ErrUnavailable }
	if _, err := LoadSchedule(context.Background(), []string{schedTenantA}, failing, (&byID{}).build, schedActor); err == nil {
		t.Fatal("a registry read that failed was taken as no connector")
	}
}
