//go:build integration

package shadow

// scheduled discovery against Postgres 18.6. The tenant list (governance 0051) and the registry rows are
// read through the job's login (tenancy_app and shadow_sync_app), each row is built once by the registry's own Build
// into the SaaS inventory adapter (a live HTTPS stub), and the pass writes, through the same login, exactly what the
// on-demand route writes; a login that bypasses row-level security, or lacks either role, is refused.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
)

// jobRunner is the runner the scheduled job builds: the Service over the job's login, whose connectors are the set's
// (built once), behind the SaaS inventory pack.
func jobRunner(db *sql.DB, set ScheduledSet) *CronRunner {
	on := func(context.Context) bool { return true }
	svc := NewService(db, agent.NewService(db, agent.WithPack(on)), WithPack(on), WithConnectors(GateSaaSInventory(on, set.Resolver())))
	return &CronRunner{Service: svc, Config: CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, Pack: on, Jobs: set.Jobs, MaxAttempts: 1}
}

// rows reads a tenant's rows through the tenant-bound transaction, one joined string a row.
func (in *integration) rows(tenant, query string) []string {
	in.t.Helper()
	var out []string
	err := inTenantTx(in.t, in.fx.app, tenant, func(tx *sql.Tx) error {
		rs, err := tx.Query(query)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var a, b, c, d string
			if err := rs.Scan(&a, &b, &c, &d); err != nil {
				return err
			}
			out = append(out, strings.Join([]string{a, b, c, d}, "|"))
		}
		return rs.Err()
	})
	if err != nil {
		in.t.Fatal(err)
	}
	return out
}

// tenantRow records the tenant's organization and tenants row in state (onboarding's rows): governance 0051 lists
// only active tenants.
func (in *integration) tenantRow(tenant, state string) {
	in.t.Helper()
	if _, err := in.fx.admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "sched-"+tenant); err != nil {
		in.t.Fatal(err)
	}
	if _, err := in.fx.admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, $3, $1)`,
		tenant, "sched-"+tenant, state); err != nil {
		in.t.Fatal(err)
	}
}

const (
	itemShape  = `SELECT kind::text, external_id, source_feed || '|' || origin::text || '|' || attachment_mode::text, coverage_percent::text || '|' || qualify_eligible::text FROM shadow_items ORDER BY external_id`
	agentShape = `SELECT name, origin::text, attachment_mode::text || '|' || control_mode::text, qualify_eligible::text FROM agents ORDER BY name`
)

// TestScheduledDiscoveryIntegration: the job's login lists the tenants with an enabled, live connector (not one whose
// connector is disabled or deleted), reads each tenant's rows under its own binding, builds each connector once, and
// one pass syncs every one of them in its own tenant through that login, writing the same rows as the on-demand route
// for another tenant's connector; a second pass replays without a new row and without a new build.
func TestScheduledDiscoveryIntegration(t *testing.T) {
	in := newIntegration(t)
	tenantA, tenantB, tenantC, disabledOnly, deletedOnly, suspended := freshTenant(t), freshTenant(t), freshTenant(t), freshTenant(t), freshTenant(t), freshTenant(t)
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	creds := map[string][]byte{}
	for _, tenant := range []string{tenantA, tenantB, tenantC, disabledOnly, deletedOnly} {
		in.tenantRow(tenant, "active")
	}
	in.tenantRow(suspended, "suspended")
	for _, tenant := range []string{tenantA, tenantB, tenantC} {
		ref, _ := AuthRef(tenant, registryAuthName)
		creds[ref] = []byte(saasToken)
	}
	var saasOn atomic.Bool
	saasOn.Store(true)
	rt := RegistryRuntime{DB: in.fx.app, Egress: saasEgress(t), RootCAs: pki.CertPool, testDial: dialTo(stubAddr(stub), nil), Secrets: secrets.NewLocalStub(creds)}
	h := registryHandler(in, &rt, &saasOn)
	create := func(tenant, key string, enabled bool) ConnectorConfig {
		return decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, key, registryBody("Feed "+key, registryAuthName, enabled)), 201)
	}
	a, b, c := create(tenantA, "sched-a", true), create(tenantB, "sched-b", true), create(tenantC, "sched-c", true)
	create(disabledOnly, "sched-d", false)
	create(suspended, "sched-f", true)
	gone := create(deletedOnly, "sched-e", true)
	if rec := registryCall(t, h, http.MethodDelete, registryBase+"/"+gone.ID, deletedOnly, "sched-e-delete", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}

	tenants, err := ConnectorTenants(context.Background(), in.fx.job)
	if err != nil {
		t.Fatalf("ConnectorTenants as the job: %v", err)
	}
	for tenant, want := range map[string]bool{tenantA: true, tenantB: true, tenantC: true, disabledOnly: false, deletedOnly: false, suspended: false} {
		if slices.Contains(tenants, tenant) != want {
			t.Fatalf("tenant %s listed %t, want %t (%d listed)", tenant, !want, want, len(tenants))
		}
	}
	var builds atomic.Int32
	build := func(tenant string, row ConnectorConfig) (Connector, error) {
		builds.Add(1)
		return row.Build(tenant, rt)
	}
	set, err := LoadSchedule(context.Background(), []string{tenantA, tenantB, disabledOnly}, RegistryRows(in.fx.job), build, schedActor)
	if err != nil || len(set.Rejected) != 0 || builds.Load() != 2 {
		t.Fatalf("load: %v rejected %+v builds %d; want tenants A and B built once each", err, set.Rejected, builds.Load())
	}
	jobs, _ := set.Jobs(context.Background())
	if len(jobs) != 2 || jobs[0] != (CronJob{TenantID: tenantA, ConnectorID: a.ID, Actor: jobs[0].Actor}) || jobs[1].ConnectorID != b.ID || jobs[1].TenantID != tenantB {
		t.Fatalf("jobs = %+v", jobs)
	}
	runner := jobRunner(in.fx.job, set)
	report, err := runner.RunOnce(context.Background())
	if err != nil || report.Skipped || report.Syncs != 2 || report.Created != 4 || len(report.Failed) != 0 || report.NotEntitled != 0 {
		t.Fatalf("scheduled pass = %+v %v; want 2 syncs creating 4", report, err)
	}
	for tenant, id := range map[string]string{tenantA: a.ID, tenantB: b.ID} {
		if n := in.count(tenant, "SELECT count(*) FROM shadow_items"); n != 2 {
			t.Fatalf("tenant %s items = %d, want 2", tenant, n)
		}
		if n := in.count(tenant, "SELECT count(*) FROM shadow_items WHERE connector_id = $1", id); n != 2 {
			t.Fatalf("tenant %s items of its own connector = %d, want 2", tenant, n)
		}
		if n := in.count(tenant, "SELECT count(*) FROM outbox_events WHERE event_type = $1", eventDiscovered); n != 2 {
			t.Fatalf("tenant %s discovered events = %d, want 2", tenant, n)
		}
	}
	// The on-demand route, tenant C's own connector: the same rows.
	if rec := registryCall(t, h, http.MethodPost, "/v1/shadow/connectors/"+c.ID+"/sync", tenantC, "sched-c-sync", ""); rec.Code != 200 {
		t.Fatalf("on-demand sync: %d %s", rec.Code, rec.Body.String())
	}
	for name, query := range map[string]string{"items": itemShape, "agents": agentShape} {
		got, want := in.rows(tenantA, query), in.rows(tenantC, query)
		if len(got) != 2 || strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s: scheduled %q\non-demand %q\nwant the same 2 rows", name, got, want)
		}
	}
	again, err := runner.RunOnce(context.Background())
	if err != nil || again.Syncs != 2 || again.Created != 0 || len(again.Failed) != 0 || builds.Load() != 2 {
		t.Fatalf("second pass = %+v %v builds %d; want a replay and no new build", again, err, builds.Load())
	}
	if st := stub.Stats(); st.NonGET != 0 || st.ExecuteCalls != 0 || st.InventoryGets != 5 {
		t.Fatalf("stub saw %+v, want five GETs only", st)
	}
}

// TestScheduledAndOnDemandRaceIntegration: a scheduled pass and on-demand syncs of the same connector at the same time
// serialize on the per-observation lock: every call succeeds and each external id has one agent and one item.
func TestScheduledAndOnDemandRaceIntegration(t *testing.T) {
	in := newIntegration(t)
	tenant := freshTenant(t)
	fx := loadFeed(t, "cloud-agent-feed.json")
	in.use(tenant, recorded(t, fx))
	rows := &schedRows{byTenant: map[string][]ConnectorConfig{tenant: {schedRow(fx.Connector.ID)}}}
	set, err := LoadSchedule(context.Background(), []string{tenant}, rows.rows, (&byID{connectors: map[string]Connector{fx.Connector.ID: recorded(t, fx)}}).build, schedActor)
	if err != nil {
		t.Fatal(err)
	}
	runner := jobRunner(in.fx.job, set)
	var wg sync.WaitGroup
	codes := make([]int, 3)
	var report CronReport
	var runErr error
	wg.Add(1 + len(codes))
	go func() {
		defer wg.Done()
		report, runErr = runner.RunOnce(context.Background())
	}()
	for i := range codes {
		go func(i int) {
			defer wg.Done()
			codes[i] = in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "race-"+string(rune('a'+i))).Code
		}(i)
	}
	wg.Wait()
	for _, code := range codes {
		if code != 200 {
			t.Fatalf("on-demand codes %v", codes)
		}
	}
	if runErr != nil || report.Syncs != 1 || len(report.Failed) != 0 {
		t.Fatalf("scheduled pass beside on-demand syncs = %+v %v; want one sync and no failure", report, runErr)
	}
	want := len(fx.Expect.Discovered)
	if items, agents := in.count(tenant, "SELECT count(*) FROM shadow_items"), in.count(tenant, "SELECT count(*) FROM agents"); items != want || agents != want {
		t.Fatalf("items=%d agents=%d, want %d each", items, agents, want)
	}
}

// TestScheduleLoginIntegration: the job refuses a login that bypasses row-level security (the owner, and a login in
// both roles whose session starts as a BYPASSRLS role) and the application login alone (not in shadow_sync_app), which cannot list the tenants either; the job's login (tenancy_app
// and shadow_sync_app) is accepted and lists them (positive control).
func TestScheduleLoginIntegration(t *testing.T) {
	fx := mustPG(t)
	ctx := context.Background()
	if err := CheckScheduleLogin(ctx, fx.admin); !errors.Is(err, ErrLoginBypassesRLS) {
		t.Fatalf("superuser login: %v; want ErrLoginBypassesRLS", err)
	}
	if err := CheckScheduleLogin(ctx, fx.switched); !errors.Is(err, ErrLoginBypassesRLS) {
		t.Fatalf("login whose current role has BYPASSRLS: %v; want ErrLoginBypassesRLS", err)
	}
	if err := CheckScheduleLogin(ctx, fx.app); !errors.Is(err, ErrLoginNotScheduler) {
		t.Fatalf("tenancy_app login: %v; want ErrLoginNotScheduler", err)
	}
	if _, err := ConnectorTenants(ctx, fx.app); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tenancy_app lists connector tenants: %v; want ErrUnavailable", err)
	}
	if err := CheckScheduleLogin(ctx, fx.job); err != nil {
		t.Fatalf("job login: %v; want nil", err)
	}
	if _, err := ConnectorTenants(ctx, fx.job); err != nil {
		t.Fatalf("job login lists connector tenants: %v", err)
	}
}
