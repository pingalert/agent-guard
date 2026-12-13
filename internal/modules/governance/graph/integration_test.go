//go:build integration

package graph

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA    = "01999999-0000-7000-8000-000000000001"
	tenantB    = "01999999-0000-7000-8000-000000000002"
	humanAlice = "01999999-0000-7000-8000-0000000000a0"
	sponsorID  = "01999999-0000-7000-8000-0000000000a5"
	requestID  = "01999999-0000-7000-8000-0000000000b1"
	traceID    = "0123456789abcdef0123456789abcdef"
	spanID     = "0123456789abcdef"
)

var clock = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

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

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

// startFixture builds the schema with the real embedded per-module runner (agent, tool and
// delegation migrations already on main; this module adds none -- the graph is a read-time
// composition, never a new source of truth), then connects as the non-superuser,
// non-BYPASSRLS application role, exactly like the sibling governance integration tests.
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
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "capabilitygraph"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "capabilitygraph"))
	if err != nil {
		return fx, err
	}
	fx.admin = admin
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE capabilitygraph TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "capabilitygraph"))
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

// env wires the real agent, tool and delegation registries plus this module's own Service
// over one migrated database, exactly the composition cmd/control-api would perform (not
// mounted by this change -- see http.go doc, same precedent as agent/tool/delegation).
type env struct {
	agents      *agent.Service
	tools       *tool.Service
	delegations *delegation.Service
	svc         *Service
	handler     http.Handler
	ids         chan string
}

func newEnv(t *testing.T, db *sql.DB, graphPackOn bool, ids ...string) *env {
	t.Helper()
	e := &env{ids: make(chan string, 64)}
	for _, id := range ids {
		e.ids <- id
	}
	next := func() (string, error) {
		select {
		case id := <-e.ids:
			return id, nil
		default:
			return "", ErrUnavailable
		}
	}
	now := func() time.Time { return clock }
	e.agents = agent.NewService(db, agent.WithPack(func(context.Context) bool { return true }), agent.WithIDs(next), agent.WithClock(now))
	e.tools = tool.NewService(db, tool.WithPack(func(context.Context) bool { return true }), tool.WithIDs(next), tool.WithClock(now))
	e.delegations = delegation.NewService(db, delegation.WithPack(func(context.Context) bool { return true }), delegation.WithIDs(next), delegation.WithClock(now),
		delegation.WithSponsors(delegation.AgentRegistry{Agents: e.agents}))
	e.svc = NewService(
		WithPack(func(context.Context) bool { return graphPackOn }),
		WithAgents(AgentRegistry{Agents: e.agents}),
		WithTools(ToolRegistry{Tools: e.tools}),
		WithDelegations(DelegationRegistry{Delegations: e.delegations, Now: now}),
	)
	e.handler = NewHandler(e.svc)
	return e
}

func baseCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func withAgentActor(ctx context.Context, principal, role, key string) context.Context {
	return agent.WithActor(ctx, agent.Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func withToolActor(ctx context.Context, principal, role, key string) context.Context {
	return tool.WithActor(ctx, tool.Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func withDelegationActor(ctx context.Context, principal, role, key string) context.Context {
	return delegation.WithActor(ctx, delegation.Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func withGraphActor(ctx context.Context, principal, role string) context.Context {
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, Environment: "local"})
}

func strp(s string) *string         { return &s }
func strsp(s []string) *[]string    { return &s }
func timep(tm time.Time) *time.Time { return &tm }

func serve(t *testing.T, h http.Handler, ctx context.Context, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func createAgent(t *testing.T, e *env, tenant, id, origin, key string) {
	t.Helper()
	createAgentWithAttachmentMode(t, e, tenant, id, origin, origin, key)
}

// createAgentWithAttachmentMode lets origin and attachment_mode differ (they are
// independent, mutable columns in the agent registry -- nothing ties them together).
func createAgentWithAttachmentMode(t *testing.T, e *env, tenant, id, origin, attachmentMode, key string) {
	t.Helper()
	ctx := withAgentActor(baseCtx(t, tenant), humanAlice, "admin", key)
	if _, err := e.agents.Create(ctx, agent.AgentInput{
		Name: "agent-" + origin + "-" + attachmentMode, Origin: origin, AttachmentMode: attachmentMode, ControlMode: "enforce", ObservationTraces: "required",
		SponsorPrincipalID: types.PrincipalID(sponsorID),
	}); err != nil {
		t.Fatalf("create agent (origin=%s, attachment_mode=%s): %v", origin, attachmentMode, err)
	}
}

func createDelegation(t *testing.T, e *env, tenant, grantee, key string) {
	t.Helper()
	ctx := withDelegationActor(baseCtx(t, tenant), humanAlice, "admin", key)
	if _, err := e.delegations.Create(ctx, delegation.CreateInput{
		GrantorPrincipalID: strp(humanAlice), GranteePrincipalID: strp(grantee),
		Capabilities: strsp([]string{"github.pr.merge"}), Environments: strsp([]string{"staging"}),
		ExpiresAt: timep(clock.Add(48 * time.Hour)), SponsorPrincipalID: strp(sponsorID),
	}); err != nil {
		t.Fatalf("create delegation for %s: %v", grantee, err)
	}
}

// TestRegisteredGraphRendersHostedAttachedExcludesDiscovered is the named integration test:
// "Hosted and attached registered fixtures render through API/UI; discovered SaaS is
// absent." A discovered-origin agent, its delegation and its grantee id must never appear
// anywhere in the served response body.
func TestRegisteredGraphRendersHostedAttachedExcludesDiscovered(t *testing.T) {
	fx := mustFixture(t)
	const (
		hostedID     = "01999999-0000-7000-8000-0000000000e1"
		attachedID   = "01999999-0000-7000-8000-0000000000e2"
		discoveredID = "01999999-0000-7000-8000-0000000000e3"
		toolRowID    = "01999999-0000-7000-8000-0000000000c1"
		dHosted      = "01999999-0000-7000-8000-00000000d101"
		dAttached    = "01999999-0000-7000-8000-00000000d102"
		dDiscovered  = "01999999-0000-7000-8000-00000000d103"
	)
	e := newEnv(t, fx.app, true, hostedID, attachedID, discoveredID, toolRowID, dHosted, dAttached, dDiscovered)

	createAgent(t, e, tenantA, hostedID, "hosted", "create-hosted")
	createAgent(t, e, tenantA, attachedID, "attached", "create-attached")
	createAgent(t, e, tenantA, discoveredID, "discovered", "create-discovered")

	toolCtx := withToolActor(baseCtx(t, tenantA), humanAlice, "admin", "create-tool")
	if _, err := e.tools.Create(toolCtx, tool.ToolInput{Name: "github.pr.merge", Description: "merge a pull request"}); err != nil {
		t.Fatalf("create tool: %v", err)
	}

	createDelegation(t, e, tenantA, hostedID, "delegate-hosted")
	createDelegation(t, e, tenantA, attachedID, "delegate-attached")
	createDelegation(t, e, tenantA, discoveredID, "delegate-discovered")

	rec := serve(t, e.handler, withGraphActor(baseCtx(t, tenantA), humanAlice, "admin"), http.MethodGet, "/v1/agents/capability-graph")
	if rec.Code != 200 {
		t.Fatalf("graph = %d %s", rec.Code, rec.Body.String())
	}
	var g CapabilityGraphV1
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	if err := Validate(g); err != nil {
		t.Fatalf("served graph invalid: %v", err)
	}

	agentRefs := nodeIDs(g, NodeAgent)
	if !agentRefs[hostedID] || !agentRefs[attachedID] {
		t.Fatalf("hosted and attached agents must be present: %+v", g.Nodes)
	}
	if agentRefs[discoveredID] {
		t.Fatalf("discovered agent must be absent: %+v", g.Nodes)
	}
	if !nodeIDs(g, NodeTool)["github.pr.merge"] {
		t.Fatalf("registered tool must be present: %+v", g.Nodes)
	}
	body := rec.Body.String()
	if strings.Contains(body, discoveredID) || strings.Contains(body, dDiscovered) {
		t.Fatalf("discovered agent/delegation id leaked into response: %s", body)
	}
	if !edgeExists(g, "agent:"+hostedID, "delegation:"+dHosted) || !edgeExists(g, "agent:"+attachedID, "delegation:"+dAttached) {
		t.Fatalf("hosted/attached grantee edges missing: %+v", g.Edges)
	}
	if !edgeExists(g, "delegation:"+dHosted, "tool:github.pr.merge") || !edgeExists(g, "delegation:"+dAttached, "tool:github.pr.merge") {
		t.Fatalf("mediated tool edges missing: %+v", g.Edges)
	}
}

// TestGraphTenantIsolation: tenant B's request never surfaces tenant A's rows -- RLS applies
// to every upstream read this module composes, same as every other AGP list endpoint.
func TestGraphTenantIsolation(t *testing.T) {
	fx := mustFixture(t)
	const (
		agentID = "01999999-0000-7000-8000-0000000000f1"
		dID     = "01999999-0000-7000-8000-00000000d201"
	)
	e := newEnv(t, fx.app, true, agentID, dID)
	createAgent(t, e, tenantA, agentID, "hosted", "iso-create-hosted")
	createDelegation(t, e, tenantA, agentID, "iso-delegate-hosted")

	rec := serve(t, e.handler, withGraphActor(baseCtx(t, tenantB), humanAlice, "admin"), http.MethodGet, "/v1/agents/capability-graph")
	if rec.Code != 200 {
		t.Fatalf("graph = %d %s", rec.Code, rec.Body.String())
	}
	var g CapabilityGraphV1
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	if len(g.Nodes) != 0 || len(g.Edges) != 0 {
		t.Fatalf("tenant B must see none of tenant A's rows: %+v", g)
	}
	if strings.Contains(rec.Body.String(), agentID) {
		t.Fatalf("tenant A's agent id leaked into tenant B's response: %s", rec.Body.String())
	}
}

// TestGraphExcludesRegisteredOriginWithDiscoveredAttachmentMode is the named integration
// case for independent columns: an agent created directly with {origin: hosted,
// attachment_mode: discovered} through the real agent.Service (proving origin and
// attachment_mode really are independent, persisted columns, not just a Go-struct gap) must
// contribute neither an agent node nor its delegation's node/edge to the served graph.
func TestGraphExcludesRegisteredOriginWithDiscoveredAttachmentMode(t *testing.T) {
	fx := mustFixture(t)
	const (
		mixedAgentID    = "01999999-0000-7000-8000-0000000000f5"
		registeredID    = "01999999-0000-7000-8000-0000000000f6"
		mixedDelID      = "01999999-0000-7000-8000-00000000d301"
		registeredDelID = "01999999-0000-7000-8000-00000000d302"
	)
	e := newEnv(t, fx.app, true, mixedAgentID, registeredID, mixedDelID, registeredDelID)
	createAgentWithAttachmentMode(t, e, tenantA, mixedAgentID, "hosted", "discovered", "mixed-create")
	createAgent(t, e, tenantA, registeredID, "hosted", "registered-create") // positive control

	createDelegation(t, e, tenantA, mixedAgentID, "mixed-delegate")
	createDelegation(t, e, tenantA, registeredID, "registered-delegate")

	rec := serve(t, e.handler, withGraphActor(baseCtx(t, tenantA), humanAlice, "admin"), http.MethodGet, "/v1/agents/capability-graph")
	if rec.Code != 200 {
		t.Fatalf("graph = %d %s", rec.Code, rec.Body.String())
	}
	var g CapabilityGraphV1
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	if err := Validate(g); err != nil {
		t.Fatalf("served graph invalid: %v", err)
	}
	agentRefs := nodeIDs(g, NodeAgent)
	delegationRefs := nodeIDs(g, NodeDelegation)
	if agentRefs[mixedAgentID] || delegationRefs[mixedDelID] {
		t.Fatalf("origin=hosted/attachment_mode=discovered agent (and its delegation) must be absent: %+v", g.Nodes)
	}
	if !agentRefs[registeredID] || !delegationRefs[registeredDelID] {
		t.Fatalf("the fully-registered positive control must still be present: %+v", g.Nodes)
	}
	body := rec.Body.String()
	if strings.Contains(body, mixedAgentID) || strings.Contains(body, mixedDelID) {
		t.Fatalf("mixed-attachment-mode agent/delegation id leaked into response: %s", body)
	}
}

// TestPackOffGraph404 is the named integration test: with agp.graph off, the route is an
// indistinguishable 404, same as an unknown path -- even though real, registered data exists
// underneath.
func TestPackOffGraph404(t *testing.T) {
	fx := mustFixture(t)
	const agentID = "01999999-0000-7000-8000-0000000000f9"
	seed := newEnv(t, fx.app, true, agentID)
	createAgent(t, seed, tenantA, agentID, "hosted", "packoff-create-hosted")

	off := newEnv(t, fx.app, false)
	known := serve(t, off.handler, withGraphActor(baseCtx(t, tenantA), humanAlice, "admin"), http.MethodGet, "/v1/agents/capability-graph")
	unknown := serve(t, off.handler, withGraphActor(baseCtx(t, tenantA), humanAlice, "admin"), http.MethodGet, "/v1/agents/does-not-exist")
	if known.Code != 404 || unknown.Code != 404 {
		t.Fatalf("pack off: known=%d unknown=%d", known.Code, unknown.Code)
	}
	if known.Body.String() != unknown.Body.String() {
		t.Fatalf("pack-off route must be byte-identical to an unknown route: %q vs %q", known.Body.String(), unknown.Body.String())
	}
	if strings.Contains(known.Body.String(), agentID) {
		t.Fatalf("no registered data must ever leak while the pack is off: %s", known.Body.String())
	}
}
