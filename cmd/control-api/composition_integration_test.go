//go:build integration

// Composition integration tests (plan command 4): the composed control API over
// testcontainers Postgres 18.6 (every embedded migration plus shared 0013, applied directly
// while it is unregistered), Valkey 9.1.2 (the real P0 session store), Temporal Server 1.32.0,
// an in-memory ObjectStore and the repository policies.

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/statuspage"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.temporal.io/sdk/client"
	sdklog "go.temporal.io/sdk/log"
)

const (
	itValkeyImage   = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
	itTemporalImage = "docker.io/temporalio/server:1.32.0@sha256:c3e752127759616bb1615e0f9ba0e21635aeb5fdeb922de4f371c350955f46ae"
	itReviewer      = "01900000-0000-7000-8000-0000000000a2"
	itAdminB        = "01900000-0000-7000-8000-0000000000b1"
	sessReviewer    = "session-reviewer"
	sessB           = "session-b"
	csrfR           = "csrf-token-r"
	csrfB           = "csrf-token-b"
	itTaskQueue     = "platform-workflows"
)

// itObjects is an in-memory ObjectStore that can also erase (legal hold). Like the S3 store, Put
// takes a key relative to the tenant and stores it under tenants/<tenant>/<relative>, while Get
// and Delete take (and require) the full tenant key (the bug class). A Put key that
// already carries the tenants/<tenant>/ prefix is kept as is: synthetic.Service passes one (the S3
// store would prefix it a second time; reported to the controller, not changed here).
type itObjects struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (o *itObjects) Put(ref object.ObjectRef, body []byte) error {
	key := ref.Key
	if !strings.HasPrefix(key, "tenants/"+ref.TenantID+"/") {
		var err error
		if key, err = object.TenantKey(ref.TenantID, ref.Key); err != nil {
			return err
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.m[key] = append([]byte(nil), body...)
	return nil
}
func (o *itObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	b, ok := o.m[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, append([]byte(nil), b...), nil
}
func (o *itObjects) Delete(tenantID, key string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ErrNotFound
	}
	delete(o.m, key)
	return nil
}

func startValkey(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	password := cxToken(t, 12)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: itValkeyImage, Name: "c1-composition-valkey-" + cxToken(t, 6), ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForListeningPort("6379/tcp").WithStartupTimeout(60 * time.Second)}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, _ := c.Host(ctx)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	return host + ":" + port.Port(), password
}

// temporalConfig renders the chart's Temporal server config (as the P4 HITL integration does).
func temporalConfig(t *testing.T) string {
	t.Helper()
	chart := filepath.Join("..", "..", "deploy", "helm", "platform")
	out, err := exec.Command("helm", "template", "platform", chart, "-f", filepath.Join(chart, "values-ci.yaml"),
		"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=registry.example.invalid/worker-temporal@sha256:"+strings.Repeat("a", 64),
		"--show-only", "templates/temporal.yaml").Output()
	if err != nil {
		t.Fatalf("helm template: %v", err)
	}
	_, rest, ok := strings.Cut(string(out), "config.yaml: |\n")
	if !ok {
		t.Fatal("temporal config not rendered")
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if line != "" && !strings.HasPrefix(line, "    ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "    "))
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err = os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func startTemporal(t *testing.T) client.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	config := temporalConfig(t)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "c1-composition-temporal-" + cxToken(t, 6), Image: itTemporalImage, ExposedPorts: []string{"7233/tcp"},
		Env:        map[string]string{"BIND_ON_IP": "127.0.0.1", "TEMPORAL_SERVER_CONFIG_FILE_PATH": "/etc/temporal/config/config.yaml"},
		Files:      []testcontainers.ContainerFile{{HostFilePath: config, ContainerFilePath: "/etc/temporal/config/config.yaml", FileMode: 0o644}},
		WaitingFor: wait.ForListeningPort("7233/tcp").WithStartupTimeout(90 * time.Second)}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, _ := c.Host(ctx)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "7233/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := host + ":" + port.Port()
	ns, _ := exectemporal.NamespaceFor("ci")
	quiet := sdklog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var tc client.Client
	var namespaces client.NamespaceClient
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		if namespaces, err = client.NewNamespaceClient(client.Options{HostPort: addr, Logger: quiet}); err == nil {
			if tc, err = client.DialContext(ctx, client.Options{HostPort: addr, Namespace: ns, Logger: quiet}); err == nil {
				break
			}
			namespaces.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial temporal: %v", err)
		}
	}
	t.Cleanup(func() { tc.Close(); namespaces.Close() })
	if err = exectemporal.Bootstrap(ctx, tc, namespaces, ns, 24*time.Hour, 60, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	return tc
}

// compFx is a composed control API over live dependencies.
type compFx struct {
	admin, app *sql.DB
	srv        *httptest.Server
	d          *deps
	sm         *statusMetrics
	temporal   client.Client
	objects    *itObjects
}

func enablePacks(t *testing.T, admin *sql.DB, tenant string, ids ...kernel.PackID) {
	t.Helper()
	for _, id := range ids {
		if _, err := admin.Exec(`INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ($1,$2,'enabled')
			ON CONFLICT (tenant_id, pack_id) DO UPDATE SET state = 'enabled'`, tenant, string(id)); err != nil {
			t.Fatal(err)
		}
	}
}

func newCompFx(t *testing.T, withTemporal bool, configure ...func(*deps)) *compFx {
	t.Helper()
	admin, _, app := cxPostgres(t)
	addr, password := startValkey(t)
	sessions, err := identity.NewValkeyStore(addr, password, "session:")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, s := range []identity.Session{
		liveSession(sessionA, tenantA, principalA, csrfA, "admins"),
		liveSession(sessReviewer, tenantA, itReviewer, csrfR, "readers"),
		liveSession(sessB, tenantB, itAdminB, csrfB, "admins"),
	} {
		if err := sessions.PutSession(ctx, s, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	policies, err := loadPolicies(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	tele, err := telemetry.New(telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	objects := &itObjects{m: map[string][]byte{}}
	d := &deps{cfg: config{environment: "ci", maxInflight: 64, statusPage: true},
		roles: fixedRoles{doc: rolemap.Document{Groups: map[string]string{"admins": "admin", "readers": "reviewer"}}},
		db:    app, objects: objects, ents: entitlement.NewPostgres(app, nil, nil, install), install: install, resolved: resolved,
		sessions: sessions, policies: policies, risk: policies.riskMap, tele: tele}
	fx := &compFx{admin: admin, app: app, d: d, objects: objects}
	if withTemporal {
		fx.temporal = startTemporal(t)
		d.temporal = &temporalDeps{executor: fx.temporal, signals: fx.temporal, schedules: fx.temporal.ScheduleClient(), taskQueue: itTaskQueue}
	}
	d.metrics = newCompositionMetrics()
	d.inflight = &atomic.Int64{}
	probed := []telemetry.Dependency{{Name: "postgres", Required: true, Check: app.PingContext}}
	fx.sm = &statusMetrics{db: app, inflight: d.inflight, maxInflight: d.cfg.maxInflight, metrics: d.metrics,
		gatherer:  tele.Gatherer(),
		readiness: func(ctx context.Context) (int, int) { return tele.ProbeReadiness(ctx, probed) }}
	d.status = fx.sm
	for _, setup := range configure {
		setup(d)
	}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	fx.srv = httptest.NewServer(comp.handler)
	t.Cleanup(fx.srv.Close)
	enablePacks(t, admin, tenantA, composedPackIDs()...)
	return fx
}

type itResp struct {
	code int
	body string
}

func (fx *compFx) call(t *testing.T, method, path, body, session, csrf, key string) itResp {
	t.Helper()
	r, err := http.NewRequest(method, fx.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrf != "" {
		r.Header.Set(csrfHeader, csrf)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return itResp{resp.StatusCode, string(raw)}
}

func stripID(body string) string { return requestIDField.ReplaceAllString(body, `"request_id":"-"`) }

// TestComposition is the plan's composition integration requirement.
func TestComposition(t *testing.T) {
	fx := newCompFx(t, true)

	t.Run("every inventoried route needs a real session", func(t *testing.T) {
		for _, e := range mountInventory {
			if e.Chain != chainHuman {
				continue
			}
			for _, pattern := range e.Routes {
				method, path := concrete(pattern)
				if got := fx.call(t, method, path, `{}`, "", "", ""); got.code != http.StatusUnauthorized {
					t.Fatalf("%s without a session = %d", pattern, got.code)
				}
				if got := fx.call(t, method, path, `{}`, "forged-session", csrfA, ""); got.code != http.StatusUnauthorized {
					t.Fatalf("%s with a forged session = %d", pattern, got.code)
				}
			}
		}
	})

	t.Run("one route per group serves an entitled tenant", func(t *testing.T) {
		for _, tc := range []struct {
			method, path, body string
			want               int
		}{
			{"GET", "/v1/agents", "", 200}, {"GET", "/v1/tools", "", 200}, {"GET", "/v1/delegations", "", 200},
			{"GET", "/v1/agents/capability-graph", "", 200}, {"GET", "/v1/approvals", "", 200}, {"GET", "/v1/a2a/peer-calls", "", 200},
			{"GET", "/v1/shadow/items", "", 200}, {"GET", "/v1/marketplace/listings", "", 200},
			{"POST", "/v1/risk/scores", `{"tool_name":"crm.contact.update","base_risk":2,"labels":[],"environment":"staging","blast_radius":1,"reversible":true,"trust_score":70,"chain_depth":1}`, 200},
			{"GET", "/status", "", 200},
		} {
			got := fx.call(t, tc.method, tc.path, tc.body, sessionA, csrfA, "")
			if got.code != tc.want {
				t.Fatalf("%s %s = %d %s", tc.method, tc.path, got.code, got.body)
			}
		}
	})

	t.Run("pack off 404 byte-identical and cross-tenant 404", func(t *testing.T) {
		absent := fx.call(t, "GET", "/v1/definitely-absent", "", sessB, "", "")
		off := fx.call(t, "GET", "/v1/agents", "", sessB, "", "")
		if off.code != 404 || stripID(off.body) != stripID(absent.body) {
			t.Fatalf("pack off %d %q vs absent %q", off.code, off.body, absent.body)
		}
		offPost := fx.call(t, "POST", "/v1/agents", `{}`, sessB, "", "")
		if offPost.code != 404 || stripID(offPost.body) != stripID(absent.body) {
			t.Fatalf("pack-off POST without CSRF %d %q", offPost.code, offPost.body)
		}
		created := fx.call(t, "POST", "/v1/agents", `{"name":"composition","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"`+principalA+`"}`, sessionA, csrfA, "c1-create-agent")
		if created.code != http.StatusCreated {
			t.Fatalf("create agent = %d %s", created.code, created.body)
		}
		var ag struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(created.body), &ag)
		enablePacks(t, fx.admin, tenantB, "agp.core")
		foreign := fx.call(t, "GET", "/v1/agents/"+ag.ID, "", sessB, "", "")
		missing := fx.call(t, "GET", "/v1/agents/01900000-0000-7000-8000-000000000777", "", sessB, "", "")
		if foreign.code != 404 || stripID(foreign.body) != stripID(missing.body) {
			t.Fatalf("cross-tenant %d %q vs missing %q", foreign.code, foreign.body, missing.body)
		}
		if own := fx.call(t, "GET", "/v1/agents/"+ag.ID, "", sessionA, "", ""); own.code != 200 {
			t.Fatalf("own agent = %d", own.code)
		}
	})

	t.Run("status page reads live saturation and backlog", func(t *testing.T) {
		seedOutbox(t, fx.admin, tenantA, 2)
		seedOutbox(t, fx.admin, tenantB, 3)
		fx.sm.sampleSaturation()
		fx.sm.sampleBacklog(context.Background())
		fx.sm.sampleGolden(context.Background())
		got := fx.call(t, "GET", "/status", "", "", "", "")
		var page statuspage.PageV1
		if err := json.Unmarshal([]byte(got.body), &page); err != nil {
			t.Fatal(err)
		}
		tiles := map[statuspage.Signal]statuspage.Tile{}
		for _, tile := range page.Tiles {
			tiles[tile.Signal] = tile
		}
		if tl := tiles[statuspage.SignalOutboxBacklog]; tl.Status != statuspage.StatusOK || tl.Value == nil || *tl.Value < 5 {
			t.Fatalf("backlog tile %+v", tl)
		}
		if tl := tiles[statuspage.SignalSaturation]; tl.Status != statuspage.StatusOK || tl.Value == nil {
			t.Fatalf("saturation tile %+v", tl)
		}
		// readiness is self-probed against the live database; one golden sample is still warm-up.
		if tl := tiles[statuspage.SignalDependencyReadiness]; tl.Status != statuspage.StatusOK || tl.Value == nil || *tl.Value != 1 {
			t.Fatalf("dependency readiness tile %+v", tl)
		}
		if tl := tiles[statuspage.SignalRequestRate]; tl.Status != statuspage.StatusUnknown || tl.Value != nil {
			t.Fatalf("request rate tile %+v", tl)
		}
	})

	t.Run("ext_proc round trip with the real session store", func(t *testing.T) {
		d := *fx.d
		d.cfg.extprocEnabled = true
		d.gateway = &fakeGateway{}
		srv, registered, err := newExtprocServer(&d)
		if err != nil || registered == nil {
			t.Fatalf("ext_proc not registered: %v", err)
		}
		c := extprocClient(t, srv)
		resp, err := firstReply(t, c, extprocHeaders(""))
		if err != nil || resp.GetImmediateResponse() == nil {
			t.Fatalf("no session not denied: %v %v", resp, err)
		}
		resp, err = firstReply(t, c, extprocHeaders(sessionA))
		if err != nil {
			t.Fatal(err)
		}
		if ir := resp.GetImmediateResponse(); ir != nil && ir.GetStatus().GetCode() == 401 {
			t.Fatalf("live session denied: %v", resp)
		}
	})
}

// seedOutbox inserts n unpublished rows for tenant as the superuser with triggers skipped for
// this transaction only (the audit guard is not what these tests exercise).
func seedOutbox(t *testing.T, admin *sql.DB, tenant string, n int) {
	t.Helper()
	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		id := servicePrincipalID(fmt.Sprintf("%s-%d-%d", tenant, i, time.Now().UnixNano()))
		if _, err := tx.Exec(`INSERT INTO outbox_events (id, tenant_id, event_type, aggregate_type, aggregate_id, payload, idempotency_key)
			VALUES ($1,$2,'c1.test','test',$4,'{}'::jsonb,$3)`, id, tenant, "c1-"+id, id); err != nil {
			t.Fatal(err)
		}
	}
	// A published and a poisoned row are not backlog.
	for _, extra := range []string{"published_at = now()", "poisoned = true"} {
		id := servicePrincipalID(fmt.Sprintf("%s-%s-%d", tenant, extra, time.Now().UnixNano()))
		if _, err := tx.Exec(`INSERT INTO outbox_events (id, tenant_id, event_type, aggregate_type, aggregate_id, payload, idempotency_key)
			VALUES ($1,$2,'c1.test','test',$4,'{}'::jsonb,$3)`, id, tenant, "c1-"+id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`UPDATE outbox_events SET `+extra+` WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestBacklogCountsAcrossTenants: the SECURITY DEFINER function (owner: the superuser migration
// owner) returns the exact install-wide count of unpublished, non-poisoned rows for two
// tenants, called by tenancy_app with no tenant bound, and returns nothing but that integer.
func TestBacklogCountsAcrossTenants(t *testing.T) {
	admin, _, app := cxPostgres(t)
	seedOutbox(t, admin, tenantA, 2)
	seedOutbox(t, admin, tenantB, 3)
	n, ok := readBacklog(context.Background(), app)
	if !ok || n != 5 {
		t.Fatalf("backlog = %d,%v want 5", n, ok)
	}
	// tenancy_app cannot read the rows themselves without a tenant (FORCE RLS) ...
	var visible int
	if err := app.QueryRow(`SELECT count(*) FROM outbox_events`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("app sees %d rows (%v)", visible, err)
	}
	// ... and the function's result is one bigint column, one row.
	rows, err := app.Query(`SELECT * FROM public.platform_outbox_backlog_count()`)
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := rows.ColumnTypes()
	count := 0
	for rows.Next() {
		count++
	}
	rows.Close()
	if len(cols) != 1 || cols[0].DatabaseTypeName() != "INT8" || count != 1 {
		t.Fatalf("function shape: %d cols (%v), %d rows", len(cols), cols[0].DatabaseTypeName(), count)
	}
	m := newCompositionMetrics()
	sm := &statusMetrics{db: app, metrics: m}
	sm.sampleBacklog(context.Background())
	if got := metricValue(t, m, "platform_outbox_backlog", "scope", "install"); got != 5 {
		t.Fatalf("gauge = %v", got)
	}
	// 0013 is registered (the runner applied it above). Its down file removes the function and
	// the role; the runner only downs an empty initial schema, so the shipped embedded down/up
	// SQL is exercised here, the up again proving idempotent role creation.
	down, err := migrate.EmbeddedSQL("0013_outbox_backlog_count.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(string(down)); err != nil {
		t.Fatalf("0013 down: %v", err)
	}
	if backlogProbe(context.Background(), app) {
		t.Fatal("probe true after down migration")
	}
	var roles int
	_ = admin.QueryRow(`SELECT count(*) FROM pg_roles WHERE rolname = 'platform_metrics'`).Scan(&roles)
	if roles != 0 {
		t.Fatal("platform_metrics role survived the down migration")
	}
	up, err := migrate.EmbeddedSQL("0013_outbox_backlog_count.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(string(up)); err != nil {
		t.Fatalf("0013 up again: %v", err)
	}
}

// TestBacklogProbeRequiresBypassingOwner: re-owned to a plain role (neither superuser nor
// BYPASSRLS), the function would count only the rows visible to its owner, so the probe fails
// and the gauge is absent (tile unknown).
func TestBacklogProbeRequiresBypassingOwner(t *testing.T) {
	admin, _, app := cxPostgres(t)
	seedOutbox(t, admin, tenantA, 1)
	m := newCompositionMetrics()
	sm := &statusMetrics{db: app, metrics: m}
	sm.sampleBacklog(context.Background())
	if !metricPresent(t, m, "platform_outbox_backlog") {
		t.Fatal("gauge absent with a superuser owner")
	}
	// c1_plain can read the table (so the function itself succeeds) but is subject to FORCE RLS:
	// with no tenant bound it would count 0. Only the owner probe keeps that 0 off the page.
	for _, stmt := range []string{`CREATE ROLE c1_plain NOLOGIN`, `GRANT SELECT ON outbox_events TO c1_plain`,
		`ALTER FUNCTION public.platform_outbox_backlog_count() OWNER TO c1_plain`} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	var underRLS int64
	if err := app.QueryRow(`SELECT public.platform_outbox_backlog_count()`).Scan(&underRLS); err != nil || underRLS != 0 {
		t.Fatalf("re-owned function = %d (%v), want the silent RLS undercount 0", underRLS, err)
	}
	sm.sampleBacklog(context.Background())
	if metricPresent(t, m, "platform_outbox_backlog") {
		t.Fatal("gauge published with a non-bypassing owner")
	}
	if _, ok := sm.Snapshot(context.Background())[statuspage.SignalOutboxBacklog]; ok {
		t.Fatal("backlog reading present with a non-bypassing owner")
	}
	// Not granted: the probe also fails.
	if _, err := admin.Exec(`ALTER FUNCTION public.platform_outbox_backlog_count() OWNER TO postgres`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`REVOKE platform_metrics FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if backlogProbe(context.Background(), app) {
		t.Fatal("probe true without EXECUTE")
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
