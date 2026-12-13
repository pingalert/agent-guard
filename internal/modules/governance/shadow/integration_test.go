//go:build integration

package shadow

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin *sql.DB
	app   *sql.DB
	job   *sql.DB // the scheduled job's login: tenancy_app and shadow_sync_app
	// switched is a login in both roles whose session starts as a BYPASSRLS role (ALTER ROLE ... SET role): its
	// current role, not its session login, bypasses row-level security.
	switched *sql.DB
}

var (
	pgOnce sync.Once
	pg     *pgFixture
	pgErr  error
	pgStop func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgStop != nil {
		pgStop()
	}
	os.Exit(code)
}

type atomicWriter struct{ n atomic.Int32 }

func (w *atomicWriter) WriteQualification(context.Context, types.AgentID) error {
	w.n.Add(1)
	return nil
}

type integration struct {
	t          *testing.T
	fx         *pgFixture
	agents     *agent.Service
	svc        *Service
	handler    http.Handler
	writer     *atomicWriter
	connectors map[string][]Connector
	mu         sync.Mutex
	shadowOn   atomic.Bool
}

func newIntegration(t *testing.T) *integration {
	t.Helper()
	fx := mustPG(t)
	in := &integration{t: t, fx: fx, writer: &atomicWriter{}, connectors: map[string][]Connector{}}
	in.shadowOn.Store(true)
	in.agents = agent.NewService(fx.app, agent.WithPack(func(context.Context) bool { return true }))
	in.svc = NewService(fx.app, in.agents,
		WithPack(func(context.Context) bool { return in.shadowOn.Load() }),
		WithQualificationWriter(in.writer),
		WithConnectors(func(_ context.Context, tenant string) ([]Connector, error) {
			in.mu.Lock()
			defer in.mu.Unlock()
			return in.connectors[tenant], nil
		}))
	in.handler = NewHandler(in.svc)
	return in
}

func (in *integration) use(tenant string, connectors ...Connector) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.connectors[tenant] = connectors
}

func (in *integration) call(method, path, tenant, key string) *httptest.ResponseRecorder {
	in.t.Helper()
	rec := httptest.NewRecorder()
	in.handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil).WithContext(actorCtx(in.t, tenant, "admin", key)))
	return rec
}

func (in *integration) agentCtx(tenant, key string) context.Context {
	return agent.WithActor(mustTenant(in.t, tenant), agent.Actor{PrincipalID: unitActor, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: key, Environment: "local"})
}

func (in *integration) count(tenant, query string, args ...any) int {
	in.t.Helper()
	var n int
	if err := inTenantTx(in.t, in.fx.app, tenant, func(tx *sql.Tx) error { return tx.QueryRow(query, args...).Scan(&n) }); err != nil {
		in.t.Fatal(err)
	}
	return n
}

func freshTenant(t *testing.T) string {
	t.Helper()
	return mustID(t)
}

// TestRecordedFeedsCreateDiscoveredRowsIntegration: every recorded feed creates exactly
// its expected inventory items as tenant-scoped discovered rows (a missing item fails),
// with registry agents, redacted atomic audit and events, quarantine, idempotent re-sync,
// cross-tenant 404 and zero runs.
func TestRecordedFeedsCreateDiscoveredRowsIntegration(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	var fixtures []feedFixture
	var connectors []Connector
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		fixtures = append(fixtures, fx)
		connectors = append(connectors, recorded(t, fx))
	}
	in.use(tenant, connectors...)
	for _, fx := range fixtures {
		res := decodeInto[SyncResult](t, in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "rec-"+fx.Connector.Kind), 200)
		if res.Created != len(fx.Expect.Discovered) || res.Transport != TransportRecorded {
			t.Fatalf("%s: %+v", fx.Connector.Kind, res)
		}
		for i, id := range fx.Expect.Discovered {
			var item ShadowItem
			err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				var err error
				item, err = scanItem(tx.QueryRow("SELECT "+itemColumns+" FROM shadow_items WHERE connector_id = $1 AND external_id = $2", fx.Connector.ID, id))
				return err
			})
			if err != nil {
				t.Fatalf("%s: inventory item %s missing from store: %v", fx.Connector.Kind, id, err)
			}
			if item.Origin != "discovered" || item.AttachmentMode != "discovered" || item.CoveragePercent != 0 || item.QualifyEligible || string(item.TenantID) != tenant {
				t.Fatalf("stored item %+v", item)
			}
			a, err := in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
			if err != nil || a.Origin != "discovered" || a.AttachmentMode != "discovered" || a.QualifyEligible || a.ControlMode != "observe" || a.Name != fx.Expect.Names[i] {
				t.Fatalf("registry agent %+v %v", a, err)
			}
			_, itemKey := observationKeys(fx.Connector.ID, id)
			assertAtomic(t, in.fx.app, tenant, "shadow_items", item.ID, "agp.shadow.item.discover", itemKey)
		}
		again := decodeInto[SyncResult](t, in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "rec2-"+fx.Connector.Kind), 200)
		if again.Created != 0 || again.Existing != len(fx.Expect.Discovered) {
			t.Fatalf("re-sync %+v", again)
		}
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_items"); n != 7 {
		t.Fatalf("shadow_items = %d, want 7", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM agents WHERE origin = 'discovered'"); n != 7 {
		t.Fatalf("discovered agents = %d, want 7 (no duplicates on re-sync)", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_quarantine"); n != 7 {
		t.Fatalf("quarantine = %d, want 7", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM audit_events WHERE action = 'agp.shadow.item.quarantine' AND payload_redacted::text NOT LIKE '%hunter2%'"); n != 7 {
		t.Fatalf("quarantine audit rows = %d", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM agent_runs"); n != 0 {
		t.Fatalf("agent_runs = %d: inventory must never run anything", n)
	}
	// Tenant isolation: the other tenant sees nothing and a foreign id is the same 404.
	if n := in.count(other, "SELECT count(*) FROM shadow_items"); n != 0 {
		t.Fatalf("other tenant sees %d rows", n)
	}
	items := decodeInto[map[string][]ShadowItem](t, in.call(http.MethodGet, "/v1/shadow/items", tenant, ""), 200)["items"]
	foreign := in.call(http.MethodGet, "/v1/shadow/items/"+items[0].ID, other, "")
	missing := in.call(http.MethodGet, "/v1/shadow/items/"+mustID(t), other, "")
	wantError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if strings.Replace(foreign.Body.String(), unitRequest, "", 1) != strings.Replace(missing.Body.String(), unitRequest, "", 1) {
		t.Fatalf("foreign 404 differs from missing: %s vs %s", foreign.Body, missing.Body)
	}
	// RLS is forced on both tables.
	for _, table := range []string{"shadow_items", "shadow_quarantine"} {
		var forced bool
		if err := in.fx.admin.QueryRow("SELECT relforcerowsecurity FROM pg_class WHERE relname = $1", table).Scan(&forced); err != nil || !forced {
			t.Fatalf("%s RLS not forced: %v", table, err)
		}
	}
	if in.writer.n.Load() != 0 {
		t.Fatal("sync reached the qualification writer")
	}
}

// TestAuthenticatedLiveStubCreatesDiscoveredRowNoQualifyOrExecute is the live HTTPS path:
// a TLS 1.3 inventory server with a runtime-generated certificate and bearer
// authentication serves the feeds, the connector pulls them over verified HTTPS, and
// tenant-scoped discovered rows are created; QUALIFY is refused, unauthenticated and
// bad-certificate pulls fail closed, and the stub records zero execute calls.
func TestAuthenticatedLiveStubCreatesDiscoveredRowNoQualifyOrExecute(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	pki := mustPKI(t, "127.0.0.1")
	stub := startStub(t, pki)
	report := map[string]any{"server_certificate": "generated at test time (ECDSA P-256, in memory, never written to disk)", "authentication": "bearer credential resolved through SecretProvider auth_ref"}
	var connectors []Connector
	var fixtures []feedFixture
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		fixtures = append(fixtures, fx)
		connectors = append(connectors, liveConnector(t, stub, fx.Connector.Kind, HTTPSConfig{Secrets: tokenProvider(fx.Connector.AuthRef, stubToken), RootCAs: pki.CertPool}))
	}
	in.use(tenant, connectors...)
	var feeds []map[string]any
	var tlsVersion string
	for _, fx := range fixtures {
		// Prove the path is live HTTPS before syncing through the service.
		feed, err := connectors[len(feeds)].Pull(context.Background())
		if err != nil || feed.Transport != TransportHTTPS || feed.TLSVersion != "TLS1.3" || feed.PeerSHA256 != pki.FingerprintSHA256 {
			t.Fatalf("%s live pull: %+v %v", fx.Connector.Kind, feed, err)
		}
		tlsVersion = feed.TLSVersion
		res := decodeInto[SyncResult](t, in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "live-"+fx.Connector.Kind), 200)
		if res.Transport != TransportHTTPS || res.Created != len(fx.Expect.Discovered) {
			t.Fatalf("%s live sync %+v", fx.Connector.Kind, res)
		}
		got := map[string]bool{}
		for _, item := range res.Items {
			if item.Origin != "discovered" || item.AttachmentMode != "discovered" || item.CoveragePercent != 0 || item.QualifyEligible || string(item.TenantID) != tenant {
				t.Fatalf("live item %+v", item)
			}
			got[item.ExternalID] = true
		}
		for _, id := range fx.Expect.Discovered {
			if !got[id] {
				t.Fatalf("%s: live inventory item %s missing", fx.Connector.Kind, id)
			}
		}
		feeds = append(feeds, map[string]any{"kind": fx.Connector.Kind, "transport": res.Transport, "observed": res.Observed, "created": res.Created, "quarantined": res.Quarantined})
	}
	report["feeds"] = feeds
	report["tls_version"] = tlsVersion
	report["peer_certificate_sha256"] = pki.FingerprintSHA256
	report["endpoint_scheme"] = strings.SplitN(stub.URL("cloud_agent"), ":", 2)[0]
	rows := []map[string]any{}
	err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		r, err := tx.Query("SELECT origin::text, attachment_mode::text, coverage_percent, qualify_eligible, kind::text FROM shadow_items ORDER BY observed_at, id")
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var origin, mode, kind string
			var coverage int
			var eligible bool
			if err := r.Scan(&origin, &mode, &coverage, &eligible, &kind); err != nil {
				return err
			}
			rows = append(rows, map[string]any{"origin": origin, "attachment_mode": mode, "coverage_percent": coverage, "qualify_eligible": eligible, "kind": kind, "tenant_scoped": true})
		}
		return r.Err()
	})
	if err != nil || len(rows) != 7 {
		t.Fatalf("live rows = %d %v", len(rows), err)
	}
	report["rows"] = rows
	report["rows_total"] = len(rows)
	otherRows := in.count(other, "SELECT count(*) FROM shadow_items")
	report["other_tenant_rows"] = otherRows
	if otherRows != 0 {
		t.Fatal("rows leaked to another tenant")
	}
	// QUALIFY is refused before the qualification writer (the qualification HTTP client).
	item := decodeInto[map[string][]ShadowItem](t, in.call(http.MethodGet, "/v1/shadow/items", tenant, ""), 200)["items"][0]
	q := in.call(http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", tenant, "live-qualify")
	wantError(t, q, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "discovered agents cannot qualify")
	a, err := in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	_, err = in.agents.Update(in.agentCtx(tenant, "live-registry-flip"), item.AgentID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: a.AttachmentMode,
		ControlMode: a.ControlMode, ObservationTraces: a.ObservationTraces, SponsorPrincipalID: a.SponsorPrincipalID, QualifyEligible: &yes})
	registryStatus, _ := agent.StatusOf(err)
	if !errors.Is(err, agent.ErrDiscoveredCannotQualify) {
		t.Fatalf("registry qualify flip err = %v", err)
	}
	// Re-attaching the shadow-created agent to hosted (the registry PATCH path) is refused
	// by the store and the row stays discovered and ineligible.
	a, err = in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = in.agents.Update(in.agentCtx(tenant, "live-registry-reattach"), item.AgentID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: "hosted",
		ControlMode: "enforce", ObservationTraces: "required", SponsorPrincipalID: a.SponsorPrincipalID, QualifyEligible: &yes})
	reattachStatus, _ := agent.StatusOf(err)
	if err == nil {
		t.Fatal("registry re-attached a shadow-created agent to hosted")
	}
	assertStillDiscovered(t, in, tenant, item.AgentID, "live re-attach")
	after, _ := in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
	report["registry_reattach_hosted"] = map[string]any{"refused": true, "status": reattachStatus,
		"row_after": map[string]any{"origin": after.Origin, "attachment_mode": after.AttachmentMode, "qualify_eligible": after.QualifyEligible}}
	report["qualify_attempt"] = map[string]any{"http_status": q.Code, "code": "ERROR_CODE_V1_FAILED_PRECONDITION", "qualification_writes": int(in.writer.n.Load())}
	report["registry_qualify_eligible_update"] = map[string]any{"status": registryStatus}
	// Unauthenticated and bad-certificate pulls fail closed and write nothing.
	probe, err := http.Get(strings.Replace(stub.URL("cloud_agent"), "https://", "http://", 1))
	plainStatus := 0
	if err == nil {
		plainStatus = probe.StatusCode
		probe.Body.Close()
	}
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pki.CertPool, MinVersion: tls.VersionTLS13}}, Timeout: 5 * time.Second}
	resp, err := anon.Get(stub.URL("cloud_agent"))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated probe: %v %v", resp, err)
	}
	resp.Body.Close()
	report["unauthenticated_probe_status"] = resp.StatusCode
	report["plain_http_probe_status"] = plainStatus
	badTenant := freshTenant(t)
	otherPKI := mustPKI(t, "127.0.0.1")
	fx := fixtures[0]
	in.use(badTenant,
		liveConnector(t, stub, fx.Connector.Kind, HTTPSConfig{Secrets: tokenProvider(fx.Connector.AuthRef, stubToken), RootCAs: otherPKI.CertPool}))
	badCert := in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", badTenant, "live-badcert")
	wantError(t, badCert, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "connector authentication required")
	in.use(badTenant,
		liveConnector(t, stub, fx.Connector.Kind, HTTPSConfig{Secrets: tokenProvider(fx.Connector.AuthRef, "wrong-token-0123456789abcdef"), RootCAs: pki.CertPool}))
	badToken := in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", badTenant, "live-wrongkey")
	wantError(t, badToken, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "connector authentication required")
	if n := in.count(badTenant, "SELECT count(*) FROM shadow_items") + in.count(badTenant, "SELECT count(*) FROM agents"); n != 0 {
		t.Fatalf("failed authentication wrote %d rows", n)
	}
	report["bad_certificate_sync_status"] = badCert.Code
	report["bad_token_sync_status"] = badToken.Code
	stats := stub.Stats()
	runs := in.count(tenant, "SELECT count(*) FROM agent_runs")
	report["stub"] = stats
	report["execute_calls"] = stats.ExecuteCalls
	report["agent_runs"] = runs
	if stats.ExecuteCalls != 0 || stats.NonGET != 0 || runs != 0 || in.writer.n.Load() != 0 {
		t.Fatalf("execute surface reached: stub=%+v runs=%d writes=%d", stats, runs, in.writer.n.Load())
	}
	if stats.InventoryGets < 6 || stats.Unauthorized < 2 {
		t.Fatalf("stub stats %+v", stats)
	}
	if path := os.Getenv("SHADOW_LIVE_REPORT"); path != "" {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDiscoveredBlockedFromQualifiedWriteIntegration runs the store-level cases of
// discovered-qualify.json against real Postgres as the application role.
func TestDiscoveredBlockedFromQualifiedWriteIntegration(t *testing.T) {
	qf := loadQualifyFixture(t)
	in := newIntegration(t)
	tenant := freshTenant(t)
	fx := loadFeed(t, "mcp-list-feed.json")
	in.use(tenant, recorded(t, fx))
	res := decodeInto[SyncResult](t, in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "q-sync"), 200)
	item := res.Items[0]
	hosted, err := in.agents.Create(in.agentCtx(tenant, "q-hosted"), agent.AgentInput{Name: "hosted-agent", Origin: "hosted", AttachmentMode: "hosted",
		ControlMode: "enforce", ObservationTraces: "required", SponsorPrincipalID: unitActor})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, tc := range qf.Cases {
		var err error
		switch tc.Via {
		case "sql_agents":
			err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE agents SET qualify_eligible = true WHERE id = $1", string(item.AgentID))
				return err
			})
		case "sql_shadow_items":
			err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE shadow_items SET qualify_eligible = true WHERE id = $1", item.ID)
				return err
			})
		case "sql_insert_shadow_item":
			err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				_, err := tx.Exec(`INSERT INTO shadow_items (id, tenant_id, agent_id, connector_id, kind, external_id, source_feed, origin, attachment_mode,
					coverage_percent, qualify_eligible, observed_at, idempotency_key) VALUES ($1, $2, $3, $4, 'mcp_list', 'x-eligible', 'mcp-server-list',
					'discovered', 'discovered', 0, true, now(), 'q-insert')`, mustID(t), tenant, string(item.AgentID), fx.Connector.ID)
				return err
			})
		case "registry_update":
			a, gerr := in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
			if gerr != nil {
				t.Fatal(gerr)
			}
			yes := tc.QualifyEligible
			_, err = in.agents.Update(in.agentCtx(tenant, "q-update"), item.AgentID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: a.AttachmentMode,
				ControlMode: a.ControlMode, ObservationTraces: a.ObservationTraces, SponsorPrincipalID: a.SponsorPrincipalID, QualifyEligible: &yes})
		case "registry_create":
			yes := tc.QualifyEligible
			_, err = in.agents.Create(in.agentCtx(tenant, "q-create"), agent.AgentInput{Name: "x", Origin: "discovered", AttachmentMode: "discovered",
				ControlMode: "observe", ObservationTraces: "off", SponsorPrincipalID: unitActor, QualifyEligible: &yes})
		case "registry_reattach":
			// PATCH /v1/agents/{id} path: re-attach the shadow-created agent to hosted.
			a, gerr := in.agents.Get(in.agentCtx(tenant, ""), item.AgentID)
			if gerr != nil {
				t.Fatal(gerr)
			}
			var eligible *bool
			if tc.QualifyEligible {
				yes := true
				eligible = &yes
			}
			_, err = in.agents.Update(in.agentCtx(tenant, "q-"+tc.Name), item.AgentID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: "hosted",
				ControlMode: "enforce", ObservationTraces: "required", SponsorPrincipalID: a.SponsorPrincipalID, QualifyEligible: eligible})
		case "sql_agents_reattach":
			err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE agents SET attachment_mode = 'hosted', qualify_eligible = true WHERE id = $1", string(item.AgentID))
				return err
			})
		case "sql_agents_reattach_owner":
			_, err = in.fx.admin.Exec("UPDATE agents SET attachment_mode = 'hosted', qualify_eligible = true WHERE id = $1", string(item.AgentID))
		case "sql_agents_origin":
			err = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE agents SET origin = 'hosted' WHERE id = $1", string(item.AgentID))
				return err
			})
		case "sql_agents_origin_owner":
			_, err = in.fx.admin.Exec("UPDATE agents SET origin = 'hosted' WHERE id = $1", string(item.AgentID))
		case "service":
			err = in.svc.Qualify(actorCtx(t, tenant, "admin", "q-svc"), item.ID)
		case "http":
			wantError(t, in.call(http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", tenant, "q-http"), tc.ExpectStatus, tc.ExpectCode, "discovered agents cannot qualify")
			ran++
			continue
		default:
			t.Fatalf("unknown case %s", tc.Via)
		}
		if tc.ExpectSQLState != "" {
			assertPQ(t, err, tc.ExpectSQLState)
		} else if status, code := StatusOf(err); err == nil || status != tc.ExpectStatus || code != tc.ExpectCode {
			t.Fatalf("%s: err = %v (%d %s)", tc.Name, err, status, code)
		}
		assertStillDiscovered(t, in, tenant, item.AgentID, tc.Name)
		ran++
	}
	if ran != len(qf.Cases) {
		t.Fatalf("ran %d of %d cases", ran, len(qf.Cases))
	}
	// Further store guards: coverage other than 0, a non-discovered agent, and even the
	// owner role cannot flip an item (the CHECK holds without the grant restriction).
	insert := `INSERT INTO shadow_items (id, tenant_id, agent_id, connector_id, kind, external_id, source_feed, origin, attachment_mode,
		coverage_percent, qualify_eligible, observed_at, idempotency_key) VALUES ($1, $2, $3, $4, 'mcp_list', $5, 'mcp-server-list', $6, 'discovered', $7, false, now(), $5)`
	for label, args := range map[string][]any{
		"coverage 40":   {string(item.AgentID), "x-cov", "discovered", 40},
		"hosted agent":  {string(hosted.ID), "x-hosted", "discovered", 0},
		"origin hosted": {string(item.AgentID), "x-origin", "hosted", 0},
	} {
		err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
			_, err := tx.Exec(insert, mustID(t), tenant, args[0], fx.Connector.ID, args[1], args[2], args[3])
			return err
		})
		if err == nil {
			t.Fatalf("%s: store accepted a non-observe-only shadow item", label)
		}
		assertPQ(t, err, "23514")
	}
	_, err = in.fx.admin.Exec("UPDATE shadow_items SET qualify_eligible = true WHERE id = $1", item.ID)
	assertPQ(t, err, "23514")
	_, err = in.fx.admin.Exec("UPDATE shadow_items SET coverage_percent = 80 WHERE id = $1", item.ID)
	assertPQ(t, err, "23514")
	if in.writer.n.Load() != int32(qf.ExpectQualificationWrites) {
		t.Fatalf("qualification writes = %d", in.writer.n.Load())
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_items WHERE qualify_eligible OR coverage_percent <> 0"); n != 0 {
		t.Fatalf("%d eligible/covered shadow items", n)
	}
}

// TestShadowPackOffReturns404Integration: with agp.shadow off every route is the same 404,
// nothing is written, and retained observations remain.
func TestShadowPackOffReturns404Integration(t *testing.T) {
	in := newIntegration(t)
	tenant := freshTenant(t)
	fx := loadFeed(t, "unusual-sa-feed.json")
	in.use(tenant, recorded(t, fx))
	decodeInto[SyncResult](t, in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "off-seed"), 200)
	before := in.count(tenant, "SELECT count(*) FROM shadow_items")
	in.shadowOn.Store(false)
	defer in.shadowOn.Store(true)
	unknown := in.call(http.MethodGet, "/v1/unknown-route", tenant, "")
	for _, tc := range [][2]string{{http.MethodGet, "/v1/shadow/items"}, {http.MethodGet, "/v1/shadow/connectors"},
		{http.MethodPost, "/v1/shadow/connectors/" + fx.Connector.ID + "/sync"}, {http.MethodPost, "/v1/shadow/items/" + mustID(t) + "/qualify"}} {
		rec := in.call(tc[0], tc[1], tenant, "off-"+tc[0])
		wantError(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if rec.Body.String() != unknown.Body.String() {
			t.Fatalf("%s %s off body differs from an unknown route", tc[0], tc[1])
		}
	}
	if after := in.count(tenant, "SELECT count(*) FROM shadow_items"); after != before || before != 2 {
		t.Fatalf("rows %d -> %d with the pack off", before, after)
	}
}

// TestConcurrentSyncsConvergeIntegration: concurrent syncs of one connector serialize on
// the per-observation lock and the registry key; exactly one agent and one item exist per
// external id whatever the interleaving.
func TestConcurrentSyncsConvergeIntegration(t *testing.T) {
	in := newIntegration(t)
	tenant := freshTenant(t)
	fx := loadFeed(t, "cloud-agent-feed.json")
	in.use(tenant, recorded(t, fx))
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = in.call(http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", tenant, "race-"+string(rune('a'+i))).Code
		}(i)
	}
	wg.Wait()
	for _, code := range codes {
		if code != 200 {
			t.Fatalf("concurrent sync codes %v", codes)
		}
	}
	if items, agents := in.count(tenant, "SELECT count(*) FROM shadow_items"), in.count(tenant, "SELECT count(*) FROM agents"); items != 3 || agents != 3 {
		t.Fatalf("items=%d agents=%d, want 3/3", items, agents)
	}
	if n := in.count(tenant, "SELECT count(*) FROM outbox_events WHERE event_type = $1", eventDiscovered); n != 3 {
		t.Fatalf("discovered events = %d, want 3", n)
	}
}

// TestShadowCronOffDesiredWorkloadZero: the optional cron is off by default. The Go runner
// does nothing (no job listing, no pull, no write) unless both the pack and the cron are
// on, and the chart renders no CronJob by default or with either switch off; enabling it
// without what the job needs fails the render (: the CronJob itself is pinned by
// scripts/helm/shadow_sync_render_test.py).
func TestShadowCronOffDesiredWorkloadZero(t *testing.T) {
	for _, tc := range []struct {
		pack bool
		cfg  CronConfig
		want int
	}{
		{false, CronConfig{}, 0},
		{true, CronConfig{}, 0},
		{false, CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, 0},
		{true, CronConfig{Enabled: true, Schedule: ""}, 0},
		{true, CronConfig{Enabled: true, Schedule: "not a schedule"}, 0},
		{true, CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, 1},
	} {
		if got := DesiredWorkload(tc.pack, tc.cfg); got != tc.want {
			t.Fatalf("DesiredWorkload(%v, %+v) = %d, want %d", tc.pack, tc.cfg, got, tc.want)
		}
	}
	fx := loadFeed(t, "cloud-agent-feed.json")
	pulls := &pullCounter{Connector: recorded(t, fx)}
	h := newHarness(t, pulls)
	listed := 0
	jobs := func(context.Context) ([]CronJob, error) {
		listed++
		return []CronJob{{TenantID: unitTenant, ConnectorID: fx.Connector.ID, Actor: Actor{PrincipalID: unitActor, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, Environment: "local"}}}, nil
	}
	for _, off := range []CronRunner{
		{Service: h.svc, Config: CronConfig{}, Pack: func(context.Context) bool { return true }, Jobs: jobs},
		{Service: h.svc, Config: CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, Pack: func(context.Context) bool { return false }, Jobs: jobs},
		{Service: h.svc, Config: CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, Jobs: jobs},
	} {
		report, err := off.RunOnce(context.Background())
		if err != nil || !report.Skipped || report.Syncs != 0 {
			t.Fatalf("cron off report %+v %v", report, err)
		}
	}
	if listed != 0 || pulls.n != 0 || h.store.begins != 0 || h.registry.creates != 0 {
		t.Fatalf("cron off did work: listed=%d pulls=%d begins=%d creates=%d", listed, pulls.n, h.store.begins, h.registry.creates)
	}
	// Positive control: pack and cron on performs one observe-only pull per job.
	on := CronRunner{Service: h.svc, Config: CronConfig{Enabled: true, Schedule: "17 */6 * * *"}, Pack: func(context.Context) bool { return true }, Jobs: jobs}
	report, err := on.RunOnce(context.Background())
	if err != nil || report.Skipped || report.Syncs != 1 || report.Created != 3 || pulls.n != 1 {
		t.Fatalf("cron on report %+v %v pulls=%d", report, err, pulls.n)
	}
	// Chart: default render has no shadow workload; switches off render none; enabling
	// all three fails closed.
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("helm 4.3.0 is required for the chart assertion (toolchain pin)")
	}
	chart := filepath.Join("..", "..", "..", "..", "deploy", "helm", "platform")
	out, err := exec.Command(helm, "template", "shadow-cron", chart).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	assertNoShadowWorkload(t, "default", string(out))
	tmp := t.TempDir()
	if out, err := exec.Command("cp", "-R", chart, tmp).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v %s", err, out)
	}
	admitted := filepath.Join(tmp, "platform")
	schemaPath := filepath.Join(admitted, "values.schema.json")
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err = json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	// Stand-in for a future chart that admits agp in the closed schema and lets the
	// governance plane be enabled (today templates/validate.yaml refuses it; blocked_by).
	schema["properties"].(map[string]any)["agp"] = map[string]any{"type": "object"}
	raw, _ = json.Marshal(schema)
	if err = os.WriteFile(schemaPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(admitted, "templates", "validate.yaml")); err != nil {
		t.Fatal(err)
	}
	for label, sets := range map[string][]string{
		"pack off, cron on":       {"modules.governance.enabled=true", "agp.shadow.enabled=false", "agp.shadow.cron.enabled=true"},
		"pack on, cron off":       {"modules.governance.enabled=true", "agp.shadow.enabled=true", "agp.shadow.cron.enabled=false"},
		"governance off, all on":  {"modules.governance.enabled=false", "agp.shadow.enabled=true", "agp.shadow.cron.enabled=true"},
		"fragment defaults (off)": {"modules.governance.enabled=true"},
	} {
		args := []string{"template", "shadow-cron", admitted}
		for _, s := range sets {
			args = append(args, "--set", s)
		}
		out, err := exec.Command(helm, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: helm template: %v\n%s", label, err, out)
		}
		assertNoShadowWorkload(t, label, string(out))
	}
	out, err = exec.Command(helm, "template", "shadow-cron", admitted, "--set", "modules.governance.enabled=true", "--set", "agp.shadow.enabled=true",
		"--set", "agp.shadow.cron.enabled=true").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "agp.shadow.cron.enabled needs agp.shadow.saas_inventory.enabled") {
		t.Fatalf("enabled cron without its inputs must fail the render closed, got err=%v\n%s", err, out)
	}
}

// assertStillDiscovered reads the registry row back: whatever was attempted, a
// shadow-created agent stays origin/attachment discovered and never QUALIFY-eligible.
func assertStillDiscovered(t *testing.T, in *integration, tenant string, id types.AgentID, label string) {
	t.Helper()
	a, err := in.agents.Get(in.agentCtx(tenant, ""), id)
	if err != nil || a.Origin != "discovered" || a.AttachmentMode != "discovered" || a.QualifyEligible || agent.RequireQualifyEligible(a) == nil {
		t.Fatalf("%s: registry row after attempt = %+v %v; want discovered and ineligible", label, a, err)
	}
}

func assertNoShadowWorkload(t *testing.T, label, manifest string) {
	t.Helper()
	for _, doc := range strings.Split(manifest, "\n---") {
		kind := ""
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, "kind: ") {
				kind = strings.TrimPrefix(line, "kind: ")
			}
		}
		if (kind == "CronJob" || kind == "Job" || kind == "Deployment" || kind == "StatefulSet" || kind == "DaemonSet") && strings.Contains(doc, "shadow") {
			t.Fatalf("%s: rendered a shadow workload (%s)", label, kind)
		}
	}
}

// --- helpers ---------------------------------------------------------------------------

func assertAtomic(t *testing.T, db *sql.DB, tenant, table, id, action, key string) {
	t.Helper()
	err := inTenantTx(t, db, tenant, func(tx *sql.Tx) error {
		var rowXmin, auditXmin, outboxXmin, payload string
		err := tx.QueryRow(`SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text FROM `+table+` r
			JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
			JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
			WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload)
		if err != nil {
			return err
		}
		if rowXmin != auditXmin || rowXmin != outboxXmin {
			return errors.New("row, audit and outbox committed in different transactions")
		}
		if strings.Contains(payload, unitActor) || strings.Contains(payload, tenant) || !strings.Contains(payload, "envelope_sha256") ||
			strings.Contains(payload, "iam.gserviceaccount") || strings.Contains(payload, "arn:aws") {
			return errors.New("audit payload not redacted or not bound to its envelope: " + payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s atomicity: %v", action, err)
	}
}

func inTenantTx(t *testing.T, db *sql.DB, tenant string, fn func(*sql.Tx) error) error {
	t.Helper()
	ctx := mustTenant(t, tenant)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	return fn(tx)
}

func assertPQ(t *testing.T, err error, code string) {
	t.Helper()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
		t.Fatalf("err = %v, want SQLSTATE %s", err, code)
	}
}

func mustID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func mustPG(t *testing.T) *pgFixture {
	t.Helper()
	pgOnce.Do(func() { pg, pgErr = startPG(t) })
	if pgErr != nil {
		t.Fatal(pgErr)
	}
	return pg
}

// startPG builds the schema with the real embedded per-module runner, then connects as
// the non-superuser, non-BYPASSRLS application role. The container name is unique because
// other agents share the Docker daemon, and it is removed by that exact handle.
func startPG(t *testing.T) (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword, jobPassword, suffix := randomHex(t, 18), randomHex(t, 18), randomHex(t, 18), randomHex(t, 4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p6-shadow-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "shadow"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		pgStop = func() { _ = container.Terminate(context.Background()) }
	}
	if err != nil {
		return nil, err
	}
	host, err := container.Host(ctx)
	if err != nil {
		return nil, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	mapped, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return nil, err
	}
	fx := &pgFixture{}
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "shadow")); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return nil, err
	}
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version < 4 {
			return nil, errors.New("governance migrations did not reach 0004_shadow_inventory")
		}
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE shadow TO tenancy_app",
		"CREATE ROLE shadow_sync_job LOGIN PASSWORD " + pq.QuoteLiteral(jobPassword) + " IN ROLE tenancy_app, shadow_sync_app",
		"GRANT CONNECT ON DATABASE shadow TO shadow_sync_job",
		"CREATE ROLE shadow_sync_bypass NOLOGIN BYPASSRLS",
		"CREATE ROLE shadow_sync_switched LOGIN PASSWORD " + pq.QuoteLiteral(jobPassword) + " IN ROLE tenancy_app, shadow_sync_app, shadow_sync_bypass",
		"ALTER ROLE shadow_sync_switched SET role = 'shadow_sync_bypass'",
		"GRANT CONNECT ON DATABASE shadow TO shadow_sync_switched"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "shadow")); err != nil {
		return nil, err
	}
	if fx.job, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "shadow_sync_job", jobPassword, "shadow")); err != nil {
		return nil, err
	}
	if fx.switched, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "shadow_sync_switched", jobPassword, "shadow")); err != nil {
		return nil, err
	}
	return fx, fx.app.PingContext(ctx)
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}
