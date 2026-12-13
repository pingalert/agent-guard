//go:build integration

package archive

// the all-tenants mode against Postgres 18.6 and the memory store, as a test-created
// login whose only role is audit_archive_app (shared migration 0024).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	fleetTenantB = "01999999-0000-7000-8000-00000000c00b"
	fleetTenantC = "01999999-0000-7000-8000-00000000c00c"
	fleetTenantD = "01999999-0000-7000-8000-00000000c00d"
	fleetTenantE = "01999999-0000-7000-8000-00000000c00e"
)

type fleetEnv struct {
	admin, app, job *sql.DB
	open            func(user, password string) *sql.DB
	store           *memoryStore
	f               trailFixture
	a, b, c         string
}

// fleetLogin creates a login (CREATE ROLE name LOGIN PASSWORD ... attrs) with CONNECT on the database,
// runs the admin statements of then, and returns the login's handle.
func fleetLogin(t *testing.T, e fleetEnv, name, attrs string, then ...string) *sql.DB {
	t.Helper()
	password := token(t, 12)
	for _, stmt := range append([]string{"CREATE ROLE " + name + " LOGIN PASSWORD '" + password + "' " + attrs, "GRANT CONNECT ON DATABASE archive TO " + name}, then...) {
		if _, err := e.admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return e.open(name, password)
}

// seedChain appends n unrelated audit events to tenant's chain through tenancy_app.
func seedChain(t *testing.T, app *sql.DB, tenant string, n int) {
	t.Helper()
	ctx := tenantCtx(t, tenant, "", "")
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: time.Now().UTC(), Actor: "system:scheduler", Action: "dataset.sync",
			Resource: "dataset", Outcome: "success", Payload: json.RawMessage(`{"kind":"seed"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// fleetSetup seeds tenants A (the trail fixture), B and C (three events each) and the job login ar069_job,
// a member of audit_archive_app only.
func fleetSetup(t *testing.T) fleetEnv {
	t.Helper()
	f := loadTrail(t)
	admin, app, open := archiveDBOpen(t)
	e := fleetEnv{admin: admin, app: app, open: open, store: newMemoryStore(), f: f, a: f.TenantID, b: fleetTenantB, c: fleetTenantC}
	for _, tenant := range []string{e.a, e.b, e.c} {
		seedTenant(t, admin, tenant)
	}
	seedTrail(t, app, f, e.a, f.AgentID, func(m int) time.Time { return f.windowStart().Add(time.Duration(m) * time.Minute) })
	seedChain(t, app, e.b, 3)
	seedChain(t, app, e.c, 3)
	e.job = fleetLogin(t, e, "ar069_job", "IN ROLE audit_archive_app")
	return e
}

func (e fleetEnv) runner(store object.ObjectStore) *FleetRunner {
	return &FleetRunner{DB: e.job, Store: store, Tenants: PostgresFleetTenants{DB: e.job}, SegmentSize: e.f.SegmentSize}
}

func (e fleetEnv) run(t *testing.T, r *FleetRunner, mode FleetMode) (FleetReport, map[string]TenantOutcome) {
	t.Helper()
	report, err := r.Run(context.Background(), mode)
	if err != nil {
		t.Fatalf("%s run: %v", mode, err)
	}
	byTenant := map[string]TenantOutcome{}
	for _, o := range report.Outcomes {
		byTenant[o.TenantID] = o
	}
	return report, byTenant
}

// rewriteObject changes one event field of the stored object under key, so its digest no longer matches.
func (e fleetEnv) rewriteObject(t *testing.T, key string) {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(e.store.objects[key], &raw); err != nil {
		t.Fatalf("object %s: %v", key, err)
	}
	raw["events"].([]any)[0].(map[string]any)["outcome"] = "tampered"
	e.store.objects[key], _ = json.Marshal(raw)
}

func (e fleetEnv) segmentKey(t *testing.T, tenant string, index int64) string {
	t.Helper()
	var key string
	if err := e.admin.QueryRow("SELECT object_key FROM audit_archive_segments WHERE tenant_id = $1 AND segment_index = $2", tenant, index).Scan(&key); err != nil {
		t.Fatal(err)
	}
	return key
}

// chainOf reads tenant's first events through auditEventsAfter in a transaction bound to it.
func (e fleetEnv) chainOf(t *testing.T, tenant string, limit int) []SegmentEvent {
	t.Helper()
	ctx := tenantCtx(t, tenant, "", "")
	tx, err := e.app.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	evs, err := auditEventsAfter(ctx, tx, tenant, 0, math.MaxInt64, limit)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// failingGet is the memory store with a Get that always fails.
type failingGet struct{ *memoryStore }

func (failingGet) Get(string, string) (object.ObjectRef, []byte, error) {
	return object.ObjectRef{}, nil, errors.New("store down")
}

func TestFleetExportAllTenants(t *testing.T) {
	e := fleetSetup(t)
	ctx := context.Background()
	if err := CheckFleetBinding(ctx, e.job); err != nil {
		t.Fatalf("job login binding: %v", err)
	}
	tenants := []string{e.a, e.b, e.c}
	chain, head := map[string]int{}, map[string]int64{}
	for _, tenant := range tenants {
		chain[tenant] = count(t, e.admin, "SELECT count(*) FROM audit_events WHERE tenant_id = $1", tenant)
		var h int64
		if err := e.admin.QueryRow("SELECT max(sequence) FROM audit_events WHERE tenant_id = $1", tenant).Scan(&h); err != nil {
			t.Fatal(err)
		}
		head[tenant] = h
		if chain[tenant] < 3 {
			t.Fatalf("seed: %s has %d events", tenant, chain[tenant])
		}
	}
	report, got := e.run(t, e.runner(e.store), FleetExport)
	if report.Tenants != 3 || len(got) != 3 || report.ExitCode() != 0 {
		t.Fatalf("export report = %+v (exit %d)", report, report.ExitCode())
	}
	segments := map[string]int{}
	for _, tenant := range tenants {
		o := got[tenant]
		if o.Outcome != FleetOK || o.Events != chain[tenant] {
			t.Fatalf("%s export = %+v, want ok with %d events", tenant, o, chain[tenant])
		}
		var rowCount, archived int
		var last int64
		if err := e.admin.QueryRow("SELECT count(*), coalesce(sum(event_count), 0), coalesce(max(last_sequence), 0) FROM audit_archive_segments WHERE tenant_id = $1",
			tenant).Scan(&rowCount, &archived, &last); err != nil {
			t.Fatal(err)
		}
		segments[tenant] = rowCount
		if archived != chain[tenant] || last != head[tenant] || segments[tenant] != o.Segments {
			t.Fatalf("%s index: %d events to sequence %d in %d rows; want %d to %d in %d", tenant, archived, last, segments[tenant], chain[tenant], head[tenant], o.Segments)
		}
		rows, err := e.admin.Query("SELECT actor FROM audit_events WHERE tenant_id = $1 AND action = $2", tenant, ActionArchiveExport)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var actor string
			if err := rows.Scan(&actor); err != nil {
				t.Fatal(err)
			}
			if actor != actorName(tenant, "00000000-0000-7000-8000-000000004176") {
				t.Fatalf("%s archive_export actor = %s", tenant, actor)
			}
			n++
		}
		rows.Close()
		if n != segments[tenant] {
			t.Fatalf("%s archive_export rows = %d, want %d", tenant, n, segments[tenant])
		}
	}
	// A second run archives only the first run's own audit rows and finds no conflict.
	again, got := e.run(t, e.runner(e.store), FleetExport)
	if again.Tenants != 3 || again.ExitCode() != 0 {
		t.Fatalf("second export report = %+v", again)
	}
	for _, tenant := range tenants {
		if o := got[tenant]; o.Outcome != FleetOK || o.Events != segments[tenant] {
			t.Fatalf("%s second export = %+v, want ok with %d events", tenant, o, segments[tenant])
		}
	}
	// The job login, bound to A, sees nothing of B.
	actx := tenantCtx(t, e.a, "", "")
	tx, err := e.job.BeginTx(actx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tenancy.BindTx(actx, tx); err != nil {
		t.Fatal(err)
	}
	var ownEvents, ownSegments, events, segs int
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1), (SELECT count(*) FROM audit_archive_segments WHERE tenant_id = $1),
        (SELECT count(*) FROM audit_events WHERE tenant_id = $2), (SELECT count(*) FROM audit_archive_segments WHERE tenant_id = $2)`, e.a, e.b).
		Scan(&ownEvents, &ownSegments, &events, &segs); err != nil {
		t.Fatal(err)
	}
	if ownEvents == 0 || ownSegments == 0 || events != 0 || segs != 0 {
		t.Fatalf("job login bound to A: A %d events %d segments; B %d events %d segments", ownEvents, ownSegments, events, segs)
	}
}

func TestFleetBindingRefusals(t *testing.T) {
	e := fleetSetup(t)
	ctx := context.Background()
	if err := CheckFleetBinding(ctx, e.job); err != nil {
		t.Fatalf("job login binding: %v", err)
	}
	if _, err := e.admin.Exec("CREATE TABLE ar069_owned (x integer)"); err != nil {
		t.Fatal(err)
	}
	const nested = "nested membership through tenancy_app"
	refused := []struct {
		name string
		db   func() *sql.DB
	}{
		{"role switch to audit_archive_app", func() *sql.DB {
			return fleetLogin(t, e, "ar069_switch", "IN ROLE audit_archive_app", "ALTER ROLE ar069_switch SET role = 'audit_archive_app'")
		}},
		{"superuser with SET role", func() *sql.DB {
			return fleetLogin(t, e, "ar069_super_switch", "SUPERUSER", "ALTER ROLE ar069_super_switch SET role = 'audit_archive_app'")
		}},
		{"superuser in audit_archive_app", func() *sql.DB { return fleetLogin(t, e, "ar069_super", "SUPERUSER IN ROLE audit_archive_app") }},
		{"BYPASSRLS", func() *sql.DB { return fleetLogin(t, e, "ar069_bypass", "BYPASSRLS IN ROLE audit_archive_app") }},
		{"CREATEROLE", func() *sql.DB { return fleetLogin(t, e, "ar069_createrole", "CREATEROLE IN ROLE audit_archive_app") }},
		{"CREATEDB", func() *sql.DB { return fleetLogin(t, e, "ar069_createdb", "CREATEDB IN ROLE audit_archive_app") }},
		{"REPLICATION", func() *sql.DB { return fleetLogin(t, e, "ar069_replication", "REPLICATION IN ROLE audit_archive_app") }},
		{"pg_read_all_data", func() *sql.DB {
			return fleetLogin(t, e, "ar069_read_all", "IN ROLE audit_archive_app, pg_read_all_data")
		}},
		{"tenancy_app", func() *sql.DB { return fleetLogin(t, e, "ar069_tenancy", "IN ROLE audit_archive_app, tenancy_app") }},
		{"table owner role", func() *sql.DB { return fleetLogin(t, e, "ar069_owner_member", "IN ROLE audit_archive_app, postgres") }},
		{"neither role", func() *sql.DB { return fleetLogin(t, e, "ar069_neither", "") }},
		{"tenancy_app's own login", func() *sql.DB { return e.app }},
		{"owns a table", func() *sql.DB {
			db := fleetLogin(t, e, "ar069_owns", "IN ROLE audit_archive_app")
			if _, err := e.admin.Exec("ALTER TABLE ar069_owned OWNER TO ar069_owns"); err != nil {
				t.Fatal(err)
			}
			return db
		}},
		{nested, func() *sql.DB {
			if _, err := e.admin.Exec("GRANT tenancy_app TO audit_archive_app"); err != nil {
				t.Fatal(err)
			}
			return e.job
		}},
		{"owns the database", func() *sql.DB {
			db := fleetLogin(t, e, "ar069_dbowner", "IN ROLE audit_archive_app")
			if _, err := e.admin.Exec("ALTER DATABASE archive OWNER TO ar069_dbowner"); err != nil {
				t.Fatal(err)
			}
			return db
		}},
		{"owns a schema", func() *sql.DB {
			db := fleetLogin(t, e, "ar069_schema_owner", "IN ROLE audit_archive_app")
			for _, stmt := range []string{"CREATE SCHEMA ar069_owned_schema", "ALTER SCHEMA ar069_owned_schema OWNER TO ar069_schema_owner"} {
				if _, err := e.admin.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			return db
		}},
		{"owns a function", func() *sql.DB {
			db := fleetLogin(t, e, "ar069_fn_owns", "IN ROLE audit_archive_app")
			for _, stmt := range []string{"CREATE FUNCTION public.ar069_owned_fn() RETURNS integer LANGUAGE sql AS 'SELECT 1'", "ALTER FUNCTION public.ar069_owned_fn() OWNER TO ar069_fn_owns"} {
				if _, err := e.admin.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			return db
		}},
		{"kill.tenant_ids() owner without BYPASSRLS", func() *sql.DB {
			for _, stmt := range []string{"CREATE ROLE ar069_fn_owner NOLOGIN", "ALTER FUNCTION kill.tenant_ids() OWNER TO ar069_fn_owner"} {
				if _, err := e.admin.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
			return e.job
		}},
	}
	for _, c := range refused {
		if err := CheckFleetBinding(ctx, c.db()); !errors.Is(err, ErrFleetBinding) {
			t.Errorf("%s: CheckFleetBinding = %v, want ErrFleetBinding", c.name, err)
		}
		if c.name == nested { // revoke it, so later cases see a clean role
			if _, err := e.admin.Exec("REVOKE tenancy_app FROM audit_archive_app"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestFleetVerify(t *testing.T) {
	e := fleetSetup(t)
	if report, _ := e.run(t, e.runner(e.store), FleetExport); report.ExitCode() != 0 {
		t.Fatalf("export = %+v", report)
	}
	seedTenant(t, e.admin, fleetTenantD) // no audit row archived
	report, got := e.run(t, e.runner(e.store), FleetVerify)
	if report.Tenants != 4 || report.ExitCode() != 0 {
		t.Fatalf("first verify = %+v (exit %d)", report, report.ExitCode())
	}
	for _, tenant := range []string{e.a, e.b, e.c} {
		if o := got[tenant]; o.Outcome != FleetOK || o.Segments == 0 {
			t.Fatalf("%s first verify = %+v", tenant, o)
		}
	}
	if o := got[fleetTenantD]; o.Outcome != FleetEmpty {
		t.Fatalf("D first verify = %+v, want empty", o)
	}
	e.rewriteObject(t, e.segmentKey(t, e.b, 0))
	report, got = e.run(t, e.runner(e.store), FleetVerify)
	if report.ExitCode() != FleetExitIntegrity {
		t.Fatalf("second verify exit = %d (%+v)", report.ExitCode(), report)
	}
	if o := got[e.b]; o.Outcome != FleetBroken || o.BrokenAt != "segment:0" || o.Reason != "segment digest mismatch" {
		t.Fatalf("B second verify = %+v", o)
	}
	for _, tenant := range []string{e.a, e.c} {
		if o := got[tenant]; o.Outcome != FleetOK {
			t.Fatalf("%s second verify = %+v", tenant, o)
		}
	}
	if o := got[fleetTenantD]; o.Outcome != FleetEmpty {
		t.Fatalf("D second verify = %+v, want empty", o)
	}
	want := map[string]string{e.a: "verified,verified", e.b: "verified,broken", e.c: "verified,verified", fleetTenantD: "empty,empty"}
	for tenant, outcomes := range want {
		rows, err := e.admin.Query(`SELECT outcome, actor, coalesce(payload_redacted->>'to', '') FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence`,
			tenant, ActionArchiveVerify)
		if err != nil {
			t.Fatal(err)
		}
		var seen []string
		for rows.Next() {
			var outcome, actor, to string
			if err := rows.Scan(&outcome, &actor, &to); err != nil {
				t.Fatal(err)
			}
			if actor != actorName(tenant, ArchivePrincipalID) {
				t.Fatalf("%s archive_verify actor = %s", tenant, actor)
			}
			if outcome == "verified" {
				if _, err := time.Parse(time.RFC3339, to); err != nil {
					t.Fatalf("%s verified row's to %q: %v", tenant, to, err)
				}
			}
			seen = append(seen, outcome)
		}
		rows.Close()
		if strings.Join(seen, ",") != outcomes {
			t.Fatalf("%s archive_verify outcomes = %v, want %s", tenant, seen, outcomes)
		}
		if n := count(t, e.admin, "SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2", tenant, EventArchiveVerify); n != len(seen) {
			t.Fatalf("%s archive-verify events = %d, want %d", tenant, n, len(seen))
		}
	}
}

func TestFleetVerifyAfterOutage(t *testing.T) {
	e := fleetSetup(t)
	start := time.Now().UTC().Add(time.Minute)
	clock := start
	r := e.runner(e.store)
	r.Now = func() time.Time { return clock }
	step := func(mode FleetMode) TenantOutcome {
		t.Helper()
		report, got := e.run(t, r, mode)
		if mode == FleetExport && report.ExitCode() != 0 {
			t.Fatalf("%s at %s = %+v", mode, clock, report)
		}
		return got[e.a]
	}
	step(FleetExport)
	if o := step(FleetVerify); o.Outcome != FleetOK {
		t.Fatalf("verify at T = %+v", o)
	}
	clock = start.Add(24 * time.Hour)
	step(FleetExport)
	var s1 int64
	if err := e.admin.QueryRow("SELECT max(segment_index) FROM audit_archive_segments WHERE tenant_id = $1", e.a).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(5 * 24 * time.Hour)
	step(FleetExport)
	var newest int64
	if err := e.admin.QueryRow("SELECT max(segment_index) FROM audit_archive_segments WHERE tenant_id = $1", e.a).Scan(&newest); err != nil || newest <= s1 {
		t.Fatalf("no newer segment after the first export's segment %d: newest %d (%v)", s1, newest, err)
	}
	e.rewriteObject(t, e.segmentKey(t, e.a, s1))
	report, got := e.run(t, r, FleetVerify)
	if o := got[e.a]; o.Outcome != FleetBroken || o.BrokenAt != fmt.Sprintf("segment:%d", s1) || report.ExitCode() != FleetExitIntegrity {
		t.Fatalf("verify at T+5d = %+v (exit %d), want broken at segment:%d", o, report.ExitCode(), s1)
	}
}

// TestFleetVerifyAfterFailedVerify: a failed verify row written during an outage never anchors the
// widening; the later verify still reaches back to and reports it broken.
func TestFleetVerifyAfterFailedVerify(t *testing.T) {
	e := fleetSetup(t)
	start := time.Now().UTC().Add(time.Minute)
	clock := start
	now := func() time.Time { return clock }
	good := e.runner(e.store)
	good.Now = now
	bad := e.runner(failingGet{e.store})
	bad.Now = now
	e.run(t, good, FleetExport)
	if _, got := e.run(t, good, FleetVerify); got[e.a].Outcome != FleetOK {
		t.Fatalf("verify at T = %+v", got[e.a])
	}
	clock = start.Add(24 * time.Hour)
	e.run(t, good, FleetExport)
	var s1 int64
	if err := e.admin.QueryRow("SELECT max(segment_index) FROM audit_archive_segments WHERE tenant_id = $1", e.a).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	clock = start.Add(4 * 24 * time.Hour)
	if _, got := e.run(t, bad, FleetVerify); got[e.a].Outcome != FleetFailed {
		t.Fatalf("verify at T+4d with the store down = %+v", got[e.a])
	}
	clock = start.Add(5 * 24 * time.Hour)
	e.run(t, good, FleetExport)
	e.rewriteObject(t, e.segmentKey(t, e.a, s1))
	if _, got := e.run(t, good, FleetVerify); got[e.a].Outcome != FleetBroken || got[e.a].BrokenAt != fmt.Sprintf("segment:%d", s1) {
		t.Fatalf("verify at T+5d = %+v, want broken at segment:%d", got[e.a], s1)
	}
}

func TestFleetVerifyFailureRecorded(t *testing.T) {
	e := fleetSetup(t)
	if report, _ := e.run(t, e.runner(e.store), FleetExport); report.ExitCode() != 0 {
		t.Fatalf("export = %+v", report)
	}
	report, got := e.run(t, e.runner(failingGet{e.store}), FleetVerify)
	if report.ExitCode() != 1 {
		t.Fatalf("verify exit = %d (%+v)", report.ExitCode(), report)
	}
	for _, tenant := range []string{e.a, e.b, e.c} {
		if o := got[tenant]; o.Outcome != FleetFailed || o.Reason != "unavailable" || o.AuditFailed {
			t.Fatalf("%s verify = %+v", tenant, o)
		}
		var outcome, reason string
		var n int
		if err := e.admin.QueryRow(`SELECT count(*) OVER (), outcome, coalesce(payload_redacted->>'reason', '') FROM audit_events WHERE tenant_id = $1 AND action = $2`,
			tenant, ActionArchiveVerify).Scan(&n, &outcome, &reason); err != nil {
			t.Fatalf("%s archive_verify row: %v", tenant, err)
		}
		if n != 1 || outcome != "failed" || reason != "unavailable" {
			t.Fatalf("%s archive_verify rows %d, outcome %s, reason %s", tenant, n, outcome, reason)
		}
	}
}

func TestFleetVerifyAuditFailure(t *testing.T) {
	e := fleetSetup(t)
	if report, _ := e.run(t, e.runner(e.store), FleetExport); report.ExitCode() != 0 {
		t.Fatalf("export = %+v", report)
	}
	if _, err := e.admin.Exec("REVOKE INSERT ON outbox_events FROM audit_archive_app"); err != nil {
		t.Fatal(err)
	}
	report, got := e.run(t, e.runner(e.store), FleetVerify)
	if report.ExitCode() != 1 {
		t.Fatalf("verify exit = %d (%+v)", report.ExitCode(), report)
	}
	for _, tenant := range []string{e.a, e.b, e.c} {
		if o := got[tenant]; o.Outcome != FleetOK || !o.AuditFailed {
			t.Fatalf("%s verify = %+v, want ok with audit_failed", tenant, o)
		}
	}
	if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE action = $1", ActionArchiveVerify); n != 0 {
		t.Fatalf("archive_verify rows = %d, want 0", n)
	}
}

func TestFleetSweep(t *testing.T) {
	e := fleetSetup(t)
	link := func(tenant string, age time.Duration) {
		t.Helper()
		ctx := tenantCtx(t, tenant, "", "")
		tx, err := e.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if _, err := AppendAgentTrailTx(ctx, tx, e.f.AgentID, audit.Event{OccurredAt: time.Now().UTC().Add(-age), Actor: "principal:fixture",
			Action: "agent.run.start", Resource: "agent_run", Outcome: "success", Payload: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	link(e.a, 40*24*time.Hour)
	link(e.b, 40*24*time.Hour)
	link(e.b, 24*time.Hour)
	if _, err := e.admin.Exec(`UPDATE tenants SET legal_hold = true, legal_hold_reason = 'litigation', legal_hold_at = now(), legal_hold_actor_id = $2 WHERE id = $1`,
		e.a, e.f.PrincipalID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
        VALUES ($1, $2, 'tenant', $5, 'drill', $3, now(), 'ar069-sweep', $4)`, "01999999-0000-7000-8000-00000000e0e0", fleetTenantE, e.f.PrincipalID, strings.Repeat("f", 64), fleetTenantE); err != nil {
		t.Fatal(err)
	}
	linksA := count(t, e.admin, "SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1", e.a)
	report, got := e.run(t, e.runner(nil), FleetSweep)
	if report.Tenants != 4 || report.ExitCode() != 0 {
		t.Fatalf("sweep = %+v (exit %d)", report, report.ExitCode())
	}
	if o := got[e.a]; o.Outcome != FleetHeld || o.Deleted != 0 {
		t.Fatalf("A sweep = %+v, want held", o)
	}
	if o := got[e.b]; o.Outcome != FleetOK || o.Deleted != 1 {
		t.Fatalf("B sweep = %+v, want ok with 1 deleted", o)
	}
	if o := got[fleetTenantE]; o.Outcome != FleetSkipped {
		t.Fatalf("E sweep = %+v, want skipped", o)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1", e.a); n != linksA {
		t.Fatalf("A links after a held sweep = %d, want %d", n, linksA)
	}
	if n := count(t, e.admin, "SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1", e.b); n != 1 {
		t.Fatalf("B links after the sweep = %d, want the young one", n)
	}
	for tenant, want := range map[string]int{e.a: 1, e.b: 1, fleetTenantE: 0} {
		if n := count(t, e.admin, "SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2", tenant, ActionRetentionSweep); n != want {
			t.Fatalf("%s retention_sweep rows = %d, want %d", tenant, n, want)
		}
	}
}

func TestFleetExportConflict(t *testing.T) {
	e := fleetSetup(t)
	now := time.Now().UTC()
	// A: other bytes under its first segment key (a canonical segment whose first event's outcome differs).
	aSegments, err := BuildSegments(e.a, 0, zeroHash, e.chainOf(t, e.a, e.f.SegmentSize), e.f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	forged := aSegments[0]
	forged.Events = append([]SegmentEvent(nil), forged.Events...)
	forged.Events[0].Outcome = "rewritten"
	if _, err := PutSegment(e.store, forged, now); err != nil {
		t.Fatal(err)
	}
	// B: its first two chain events as segment 0, the orphan of an export cut before its index commit.
	bChain := e.chainOf(t, e.b, e.f.SegmentSize)
	if len(bChain) < 3 {
		t.Fatalf("B chain = %d events", len(bChain))
	}
	orphanSegments, err := BuildSegments(e.b, 0, zeroHash, bChain[:2], e.f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := PutSegment(e.store, orphanSegments[0], now)
	if err != nil {
		t.Fatal(err)
	}
	report, got := e.run(t, e.runner(e.store), FleetExport)
	if report.ExitCode() != FleetExitIntegrity {
		t.Fatalf("export exit = %d (%+v)", report.ExitCode(), report)
	}
	if o := got[e.a]; o.Outcome != FleetBroken || o.Reason != "conflict" {
		t.Fatalf("A export = %+v, want broken conflict", o)
	}
	for _, tenant := range []string{e.b, e.c} {
		if o := got[tenant]; o.Outcome != FleetOK {
			t.Fatalf("%s export = %+v", tenant, o)
		}
	}
	rows, err := e.admin.Query(`SELECT segment_index, segment_sha256, event_count, first_sequence, previous_hash, last_event_hash
        FROM audit_archive_segments WHERE tenant_id = $1 ORDER BY segment_index`, e.b)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		index, first        int64
		sha, previous, last string
		count               int
	}
	var index []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.index, &r.sha, &r.count, &r.first, &r.previous, &r.last); err != nil {
			t.Fatal(err)
		}
		index = append(index, r)
	}
	rows.Close()
	if len(index) != 2 || index[0].sha != orphan.SHA256 || index[0].count != 2 || index[1].first != bChain[2].Sequence || index[1].previous != index[0].last {
		t.Fatalf("B index = %+v (orphan %s)", index, orphan.SHA256)
	}
	bctx := tenantCtx(t, e.b, ArchiveRole, ArchivePrincipalID)
	result, err := (Verifier{Index: PostgresSegmentIndex{DB: e.job}, Store: e.store}).Verify(bctx, e.b, time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Now().UTC().Add(time.Hour))
	if err != nil || !result.OK || result.Segments != 2 || result.Events != len(bChain) {
		t.Fatalf("B verify = %+v %v", result, err)
	}
}
