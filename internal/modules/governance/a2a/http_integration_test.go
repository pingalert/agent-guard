//go:build integration

package a2a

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// A2A HTTP against real Postgres: the governance migrations (0001 agents,
// 0005 delegations, 0007 a2a_peer_calls) applied by the real per-module runner, tenant RLS
// as the non-BYPASSRLS application role, the audit hash chain and the outbox guard. The
// agent registry and the P4 Delegation resource are the real services, consumed through
// their public APIs.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	tenantL   = "01999999-0000-7000-8000-000000000003"
	requestID = "01999999-0000-7000-8000-0000000000b1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
	missingID = "01999999-0000-7000-8000-0000000000ff"
	operator  = "01999999-0000-7000-8000-0000000000c9"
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

// env wires the real agent registry, the P4 Delegation service and the A2A service over
// the migrated database. IDs come from one queue shared by all three.
type env struct {
	agents  *agent.Service
	grants  *delegation.Service
	svc     *Service
	handler http.Handler
	ids     chan string
}

func newEnv(t *testing.T, db *sql.DB, a2aOn bool, ids ...string) *env {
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
	on := func(context.Context) bool { return true }
	e.agents = agent.NewService(db, agent.WithPack(on), agent.WithIDs(next), agent.WithClock(now))
	e.grants = delegation.NewService(db, delegation.WithPack(on), delegation.WithIDs(next), delegation.WithClock(now),
		delegation.WithSponsors(delegation.AgentRegistry{Agents: e.agents}))
	guard, err := kill.NewGuard(kill.PostgresChecker{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = NewService(db, WithPack(func(context.Context) bool { return a2aOn }), WithIDs(next), WithClock(now),
		WithAgents(AgentRegistry{Agents: e.agents}), WithGrants(DelegationRegistry{Delegations: e.grants}), WithKillGuard(guard))
	e.handler = NewHandler(e.svc)
	return e
}

func actorCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func withKey(ctx context.Context, key string) context.Context {
	actor, _ := actorFrom(ctx)
	actor.IdempotencyKey = key
	return WithActor(ctx, actor)
}

func serveReq(t *testing.T, h http.Handler, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch b := body.(type) {
	case nil:
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (e *env) call(t *testing.T, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return serveReq(t, e.handler, ctx, method, path, body)
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != code || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("body = %s (want %s)", rec.Body.String(), code)
	}
}

func (e *env) createAgent(t *testing.T, tenant, principal string, body json.RawMessage, key string) {
	t.Helper()
	var in agent.AgentInput
	if err := json.Unmarshal(body, &in); err != nil {
		t.Fatal(err)
	}
	ctx := actorCtx(t, tenant, principal, "admin", key)
	actor, _ := actorFrom(ctx)
	if _, err := e.agents.Create(agent.WithActor(ctx, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey, Environment: actor.Environment}), in); err != nil {
		t.Fatalf("agent create: %v", err)
	}
}

// grant creates a P4 Delegation through its public service as the actor in ctx.
func (e *env) grant(t *testing.T, ctx context.Context, body map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	var in delegation.CreateInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	actor, _ := actorFrom(ctx)
	if _, err := e.grants.Create(delegation.WithActor(ctx, delegation.Actor(actor)), in); err != nil {
		t.Fatalf("delegation create: %v", err)
	}
}

func peerBody(caller, callee, capability, environment, tier string) map[string]any {
	return map[string]any{"caller_agent_id": caller, "callee_agent_id": callee, "capability": capability, "environment": environment, "trust_tier": tier}
}

func decodePeer(t *testing.T, rec *httptest.ResponseRecorder) PeerCall {
	t.Helper()
	var p PeerCall
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return p
}

// seedScenario creates the fixture's three agents and Alice's prod-write grant to Agent-A. Alice
// grants as an operator: granting needs delegation.grant, which the agent-owner does not hold
// (rbac.matrix.v2); TestAgentOwnerPeerCallOnV1RootedChain keeps the agent-owner's case.
func seedScenario(t *testing.T, e *env, s scenario, tenant, prefix string) context.Context {
	t.Helper()
	e.createAgent(t, tenant, s.Alice, s.AgentA0, prefix+"-agent-a")
	e.createAgent(t, tenant, s.Alice, s.AgentB0, prefix+"-agent-b")
	e.createAgent(t, tenant, s.Alice, s.AgentC0, prefix+"-agent-c")
	alice := actorCtx(t, tenant, s.Alice, "operator", prefix+"-grant-a")
	e.grant(t, alice, s.Grant)
	return alice
}

// TestAgentOwnerPeerCallOnV1RootedChain (Decided 1): the agent-owner keeps
// a2a.grant. A delegation it granted under the v1 matrix (inserted as fixture SQL, as v1 stored
// it: v2 refuses the agent-owner's POST of a delegation) still roots Agent-A's authority, so the
// agent-owner's POST of a PeerCall on that chain succeeds; its new delegation is refused.
func TestAgentOwnerPeerCallOnV1RootedChain(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000009f1", "01999999-0000-7000-8000-0000000009f2", "01999999-0000-7000-8000-0000000009f3"
	const d1, p1 = "01999999-0000-7000-8000-00000000d991", "01999999-0000-7000-8000-00000000c991"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, p1)
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "v1-a"), renamed(t, s.AgentB0, "v1-b"), renamed(t, s.AgentC0, "v1-c")
	e.createAgent(t, tenantA, s.Alice, s.AgentA0, "v1-agent-a")
	e.createAgent(t, tenantA, s.Alice, s.AgentB0, "v1-agent-b")
	e.createAgent(t, tenantA, s.Alice, s.AgentC0, "v1-agent-c")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment
	if _, err := fx.admin.Exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities, environments,
		not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
		VALUES ($1, $2, $3, $4, ARRAY[$5::text], ARRAY[$6::text], $7, $8, 1, $9, $7, 'v1-owner-grant')`,
		d1, tenantA, s.Alice, agentA, cap, prod, clock.Add(-time.Hour), clock.Add(24*time.Hour), s.Sponsor); err != nil {
		t.Fatal(err)
	}
	owner := actorCtx(t, tenantA, s.Alice, "agent-owner", "v1-owner-peer")
	rec := e.call(t, owner, http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write"))
	if rec.Code != 201 {
		t.Fatalf("agent-owner PeerCall on its v1 chain = %d %s", rec.Code, rec.Body.String())
	}
	if p := decodePeer(t, rec); p.ID != p1 || string(p.RootPrincipalID) != s.Alice || p.ChainDepth != 2 || p.SourceID != d1 {
		t.Fatalf("PeerCall = %+v", p)
	}
	// The same agent-owner cannot root a new chain: delegation.grant is refused before the database.
	grant := map[string]any{}
	for k, v := range s.Grant {
		grant[k] = v
	}
	grant["grantee_principal_id"] = agentB
	raw, _ := json.Marshal(grant)
	var in delegation.CreateInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	actor, _ := actorFrom(withKey(owner, "v1-owner-grant-b"))
	if _, err := e.grants.Create(delegation.WithActor(withKey(owner, "v1-owner-grant-b"), delegation.Actor(actor)), in); !errors.Is(err, delegation.ErrForbidden) {
		t.Fatalf("agent-owner delegation create = %v, want ErrForbidden", err)
	}
}

func rowCount(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAgentBCannotInheritAliceProdWriteIfNotGranted (fixture alice-agent-b-prod-write.json,
// A2A resource side; the gateway side is the toolgw integration test of the same name):
// Alice grants Agent-A prod-write and does not grant Agent-B. Agent-B holds no authority, so
// no peer call can originate from it; a peer call from A at internal leaves B unable to
// hand on prod-write (upgrade 403); only Alice, the root of A's authority, may create A's
// hops; a staging grant never becomes prod-write; an observe-mode callee cannot receive
// prod-write (412); depth 4 is 412 and never persisted; unknown and other-tenant agents are
// the same 404.
func TestAgentBCannotInheritAliceProdWriteIfNotGranted(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const p1, p2, p3 = "01999999-0000-7000-8000-00000000c101", "01999999-0000-7000-8000-00000000c102", "01999999-0000-7000-8000-00000000c103"
	e := newEnv(t, fx.app, true, s.AgentA, s.AgentB, s.AgentC, "01999999-0000-7000-8000-00000000d501", p1, p2, p3)
	alice := seedScenario(t, e, s, tenantA, "inherit")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment

	// Agent-B was not granted: it originates nothing, at any tier.
	for _, tier := range []string{"prod-write", "internal", "untrusted"} {
		wantStatus(t, e.call(t, withKey(alice, "b-origin-"+tier), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentB, s.AgentA, cap, prod, tier)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	// Only the root of A's authority (Alice) may create A's hops.
	wantStatus(t, e.call(t, actorCtx(t, tenantA, operator, "admin", "not-root"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, cap, prod, "prod-write")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// A hands B internal (downgrade): depth 2.
	rec := e.call(t, withKey(alice, "a-b-internal"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, cap, prod, "internal"))
	if rec.Code != 201 || decodePeer(t, rec).ChainDepth != int(s.Expect["peer_call_depth"].(float64)) || decodePeer(t, rec).TrustTier != TierInternal ||
		string(decodePeer(t, rec).RootPrincipalID) != s.Alice || decodePeer(t, rec).ID != p1 {
		t.Fatalf("A->B internal = %d %s", rec.Code, rec.Body.String())
	}
	// B holds internal only: it cannot upgrade its callee (enforce-mode A) to prod-write.
	rec = e.call(t, withKey(alice, "b-a-upgrade"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentB, s.AgentA, cap, prod, "prod-write"))
	wantStatus(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if !strings.Contains(rec.Body.String(), "trust tier exceeds") {
		t.Fatalf("upgrade message = %s", rec.Body.String())
	}
	// B -> C internal (observe-mode callee may take internal): depth 3.
	rec = e.call(t, withKey(alice, "b-c-internal"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentB, s.AgentC, cap, prod, "internal"))
	if rec.Code != 201 || decodePeer(t, rec).ChainDepth != 3 {
		t.Fatalf("B->C internal = %d %s", rec.Code, rec.Body.String())
	}
	// C sits at depth 3: its hop would be depth 4 -> 412, never persisted.
	rec = e.call(t, withKey(alice, "c-a-depth4"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentC, s.AgentA, cap, prod, "internal"))
	wantStatus(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if !strings.Contains(rec.Body.String(), "a2a depth exceeded") {
		t.Fatalf("depth 4 = %s", rec.Body.String())
	}
	if n := rowCount(t, fx.admin, "SELECT count(*) FROM a2a_peer_calls WHERE chain_depth > 3"); n != 0 {
		t.Fatalf("depth-4 row persisted: %d", n)
	}
	if _, err := fx.admin.Exec(`INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id, capability, environment,
		trust_tier, chain_depth, created_at, expires_at, idempotency_key, source_kind, source_id)
		VALUES ($1,$2,$3,$4,$5,'github.pr.merge','prod-saas','internal',4,now(),now()+interval '1 hour','raw-depth-4','peer_call',$6)`,
		missingID, tenantA, s.AgentC, s.AgentA, s.Alice, p2); err == nil {
		t.Fatal("schema accepted chain_depth 4")
	}
	// An observe-mode callee cannot receive prod-write.
	wantStatus(t, e.call(t, withKey(alice, "a-c-prod"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentC, cap, prod, "prod-write")), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	// A staging grant confers internal: A cannot hand prod-write in staging.
	wantStatus(t, e.call(t, withKey(alice, "a-b-staging-prod"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, cap, "staging", "prod-write")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// A capability or environment Alice never granted is no authority at all.
	wantStatus(t, e.call(t, withKey(alice, "a-b-other-cap"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, "dataset.write", prod, "internal")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	wantStatus(t, e.call(t, withKey(alice, "a-b-dedicated"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, cap, "dedicated", "internal")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// Unknown and other-tenant agents are the same 404.
	unknown := e.call(t, withKey(alice, "a-unknown"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, missingID, cap, prod, "internal"))
	wantStatus(t, unknown, 404, "ERROR_CODE_V1_NOT_FOUND")
	other := newEnv(t, fx.app, true, "01999999-0000-7000-8000-0000000000fa")
	other.createAgent(t, tenantB, s.Alice, s.AgentB0, "foreign-agent")
	foreign := e.call(t, withKey(alice, "a-foreign"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, "01999999-0000-7000-8000-0000000000fa", cap, prod, "internal"))
	wantStatus(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
	if foreign.Body.String() != unknown.Body.String() {
		t.Fatalf("cross-tenant agent 404 differs: %s vs %s", foreign.Body.String(), unknown.Body.String())
	}

	// Only an explicit prod-write grant from A gives B prod-write.
	rec = e.call(t, withKey(alice, "a-b-prod"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(s.AgentA, s.AgentB, cap, prod, "prod-write"))
	if rec.Code != 201 || decodePeer(t, rec).TrustTier != TierProdWrite || decodePeer(t, rec).ChainDepth != 2 {
		t.Fatalf("A->B prod-write = %d %s", rec.Code, rec.Body.String())
	}
	if n := rowCount(t, fx.admin, "SELECT count(*) FROM a2a_peer_calls WHERE caller_agent_id IN ($1::uuid, $2::uuid, $3::uuid)", s.AgentA, s.AgentB, s.AgentC); n != 3 {
		t.Fatalf("peer calls persisted = %d, want 3 (denies write nothing)", n)
	}
	assertAtomic(t, fx.app, tenantA, p1, "agp.a2a.peer-call.create", "a-b-internal", s)
}

// TestPeerCallLifecycle: replay returns the original, the same key with a different body is
// 409, cross-tenant GET/revoke are byte-identical to a missing id, lists are tenant-scoped,
// revoke is a terminal compare-and-set (replay returns the revoked row, a second revoke is
// 412, a key reused for another operation is 409), rows are immutable in the schema, and
// coverage reports the callees' observe/enforce modes with the P3 percentages.
func TestPeerCallLifecycle(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000001f1", "01999999-0000-7000-8000-0000000001f2", "01999999-0000-7000-8000-0000000001f3"
	const p1, p2 = "01999999-0000-7000-8000-00000000c201", "01999999-0000-7000-8000-00000000c202"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000d601", p1, p2)
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "life-a"), renamed(t, s.AgentB0, "life-b"), renamed(t, s.AgentC0, "life-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, e, s, tenantL, "life")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment

	body := peerBody(agentA, agentB, cap, prod, "prod-write")
	created := e.call(t, withKey(alice, "life-create"), http.MethodPost, "/v1/a2a/peer-calls", body)
	if created.Code != 201 || decodePeer(t, created).ID != p1 || decodePeer(t, created).State != StateActive ||
		!decodePeer(t, created).ExpiresAt.Equal(clock.Add(time.Hour)) || string(decodePeer(t, created).TenantID) != tenantL {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	if strings.Contains(created.Body.String(), "life-create") {
		t.Fatal("idempotency key returned")
	}
	if again := e.call(t, withKey(alice, "life-create"), http.MethodPost, "/v1/a2a/peer-calls", body); again.Code != 201 || again.Body.String() != created.Body.String() {
		t.Fatalf("replay = %d %s", again.Code, again.Body.String())
	}
	wantStatus(t, e.call(t, withKey(alice, "life-create"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "internal")), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	expires := clock.Add(2 * time.Hour)
	body2 := peerBody(agentA, agentC, cap, prod, "internal")
	body2["expires_at"] = expires.Format(time.RFC3339)
	second := e.call(t, withKey(alice, "life-create-2"), http.MethodPost, "/v1/a2a/peer-calls", body2)
	if second.Code != 201 || !decodePeer(t, second).ExpiresAt.Equal(expires) {
		t.Fatalf("second = %d %s", second.Code, second.Body.String())
	}
	assertAtomic(t, fx.app, tenantL, p1, "agp.a2a.peer-call.create", "life-create", s)

	got := e.call(t, withKey(alice, "life-get"), http.MethodGet, "/v1/a2a/peer-calls/"+p1, nil)
	if got.Code != 200 || got.Body.String() != created.Body.String() {
		t.Fatalf("get = %d %s", got.Code, got.Body.String())
	}
	foreignCtx := actorCtx(t, tenantB, s.Alice, "admin", "foreign")
	foreign := e.call(t, foreignCtx, http.MethodGet, "/v1/a2a/peer-calls/"+p1, nil)
	missing := e.call(t, foreignCtx, http.MethodGet, "/v1/a2a/peer-calls/"+missingID, nil)
	malformed := e.call(t, foreignCtx, http.MethodGet, "/v1/a2a/peer-calls/not-a-uuid", nil)
	wantStatus(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
	if foreign.Body.String() != missing.Body.String() || foreign.Body.String() != malformed.Body.String() || strings.Contains(foreign.Body.String(), tenantL) {
		t.Fatalf("cross-tenant 404 differs from missing: %s | %s | %s", foreign.Body.String(), missing.Body.String(), malformed.Body.String())
	}
	foreignRevoke := e.call(t, withKey(foreignCtx, "foreign-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil)
	missingRevoke := e.call(t, withKey(foreignCtx, "missing-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+missingID+"/revoke", nil)
	wantStatus(t, foreignRevoke, 404, "ERROR_CODE_V1_NOT_FOUND")
	if foreignRevoke.Body.String() != missingRevoke.Body.String() {
		t.Fatalf("cross-tenant revoke differs: %s vs %s", foreignRevoke.Body.String(), missingRevoke.Body.String())
	}
	if listed := e.call(t, foreignCtx, http.MethodGet, "/v1/a2a/peer-calls", nil); listed.Code != 200 || strings.Contains(listed.Body.String(), p1) {
		t.Fatalf("foreign list = %s", listed.Body.String())
	}
	if listed := e.call(t, alice, http.MethodGet, "/v1/a2a/peer-calls", nil); listed.Code != 200 || !strings.Contains(listed.Body.String(), p1) || !strings.Contains(listed.Body.String(), p2) {
		t.Fatalf("list = %s", listed.Body.String())
	}

	// Coverage: B is attached+enforce+required (80, enforce); C is attached+observe+optional (40, observe).
	cov := e.call(t, alice, http.MethodGet, "/v1/a2a/coverage", nil)
	var coverage Coverage
	if err := json.Unmarshal(cov.Body.Bytes(), &coverage); err != nil || cov.Code != 200 {
		t.Fatalf("coverage = %d %s", cov.Code, cov.Body.String())
	}
	if coverage.Total != 2 || coverage.Enforce != 1 || coverage.Observe != 1 || coverage.Unknown != 0 || coverage.EnforcePercent == nil || *coverage.EnforcePercent != 50 {
		t.Fatalf("coverage summary = %+v", coverage)
	}
	for _, item := range coverage.Items {
		want := map[string][2]any{p1: {"enforce", 80}, p2: {"observe", 40}}[item.PeerCallID]
		if item.Mode != want[0] || item.CoveragePercent == nil || *item.CoveragePercent != want[1] {
			t.Fatalf("coverage item = %+v", item)
		}
	}
	if foreignCov := e.call(t, foreignCtx, http.MethodGet, "/v1/a2a/coverage", nil); foreignCov.Code != 200 || !strings.Contains(foreignCov.Body.String(), `"enforce_percent":null`) {
		t.Fatalf("foreign coverage = %s", foreignCov.Body.String())
	}

	// Revoke: terminal compare-and-set.
	revoked := e.call(t, withKey(alice, "life-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil)
	if revoked.Code != 200 || decodePeer(t, revoked).State != StateRevoked || decodePeer(t, revoked).RevokedAt == nil {
		t.Fatalf("revoke = %d %s", revoked.Code, revoked.Body.String())
	}
	if again := e.call(t, withKey(alice, "life-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", "{}"); again.Code != 200 || again.Body.String() != revoked.Body.String() {
		t.Fatalf("revoke replay = %d %s", again.Code, again.Body.String())
	}
	wantStatus(t, e.call(t, withKey(alice, "life-revoke-2"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	wantStatus(t, e.call(t, withKey(alice, "life-revoke"), http.MethodPost, "/v1/a2a/peer-calls/"+p2+"/revoke", nil), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	wantStatus(t, e.call(t, withKey(alice, "life-create"), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	assertAtomic(t, fx.app, tenantL, p1, "agp.a2a.peer-call.revoke", "life-revoke", s)
	if cov = e.call(t, alice, http.MethodGet, "/v1/a2a/coverage", nil); !strings.Contains(cov.Body.String(), `"total":1`) {
		t.Fatalf("revoked peer call still covered: %s", cov.Body.String())
	}
	// Schema: no un-revoke, no delete, no field edits.
	for _, stmt := range []string{
		"UPDATE a2a_peer_calls SET state = 'active', revoked_at = NULL WHERE id = $1",
		"DELETE FROM a2a_peer_calls WHERE id = $1",
		"UPDATE a2a_peer_calls SET trust_tier = 'prod-write' WHERE id = $1",
	} {
		if _, err := fx.admin.Exec(stmt, p1); err == nil {
			t.Fatalf("schema allowed: %s", stmt)
		}
	}
	if _, err := fx.admin.Exec("UPDATE a2a_peer_calls SET trust_tier = 'prod-write' WHERE id = $1", p2); err == nil {
		t.Fatal("schema allowed a tier upgrade in place")
	}
}

// TestPeerCallExpiryClampedToSource: a PeerCall never outlives the grant it rests
// on. With Alice's grant to Agent-A expiring 30 minutes after now, A's hop (default one hour,
// or an explicit two hours) expires with the grant and records the grant as its source; B's
// onward hop rests on A's PeerCall and is clamped to it in turn.
func TestPeerCallExpiryClampedToSource(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC = "01999999-0000-7000-8000-0000000004f1", "01999999-0000-7000-8000-0000000004f2", "01999999-0000-7000-8000-0000000004f3"
	const grant, p1, p2, p3 = "01999999-0000-7000-8000-00000000d901", "01999999-0000-7000-8000-00000000c501", "01999999-0000-7000-8000-00000000c502", "01999999-0000-7000-8000-00000000c503"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, grant, p1, p2, p3)
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "clamp-a"), renamed(t, s.AgentB0, "clamp-b"), renamed(t, s.AgentC0, "clamp-c")
	s.Grant["grantee_principal_id"] = agentA
	grantEnds := clock.Add(30 * time.Minute)
	s.Grant["expires_at"] = grantEnds.Format(time.RFC3339)
	alice := seedScenario(t, e, s, tenantL, "clamp")
	cap, prod := s.ProdWrite.Capability, s.ProdWrite.Environment

	rec := e.call(t, withKey(alice, "clamp-default"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, cap, prod, "prod-write"))
	got := decodePeer(t, rec)
	if rec.Code != 201 || !got.ExpiresAt.Equal(grantEnds) || got.SourceKind != SourceDelegation || got.SourceID != grant {
		t.Fatalf("default expiry not clamped: %d %s", rec.Code, rec.Body.String())
	}
	explicit := peerBody(agentA, agentC, cap, prod, "internal")
	explicit["expires_at"] = clock.Add(2 * time.Hour).Format(time.RFC3339)
	rec = e.call(t, withKey(alice, "clamp-explicit"), http.MethodPost, "/v1/a2a/peer-calls", explicit)
	if rec.Code != 201 || !decodePeer(t, rec).ExpiresAt.Equal(grantEnds) {
		t.Fatalf("explicit expiry not clamped: %d %s", rec.Code, rec.Body.String())
	}
	// B's onward hop rests on A's PeerCall p1.
	onward := peerBody(agentB, agentC, cap, prod, "internal")
	onward["expires_at"] = clock.Add(20 * time.Hour).Format(time.RFC3339)
	rec = e.call(t, withKey(alice, "clamp-onward"), http.MethodPost, "/v1/a2a/peer-calls", onward)
	got = decodePeer(t, rec)
	if rec.Code != 201 || got.SourceKind != SourcePeerCall || got.SourceID != p1 || got.ExpiresAt.After(grantEnds) || got.ChainDepth != 3 {
		t.Fatalf("onward hop = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := fx.admin.Exec("UPDATE a2a_peer_calls SET source_kind = 'grant' WHERE id = $1", p1); err == nil {
		t.Fatal("schema allowed editing the source")
	}
}

func renamed(t *testing.T, raw json.RawMessage, name string) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["name"] = name
	out, _ := json.Marshal(m)
	return out
}

// TestA2APackOffReturns404: with agp.a2a off every A2A path — create, list, get of an
// existing row, revoke, coverage and unknown paths — is the same 404 as a missing resource,
// nothing is written, and the retained row is intact when the pack comes back.
func TestA2APackOffReturns404(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC, p1 = "01999999-0000-7000-8000-0000000002f1", "01999999-0000-7000-8000-0000000002f2", "01999999-0000-7000-8000-0000000002f3", "01999999-0000-7000-8000-00000000c301"
	on := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000d701", p1)
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "off-a"), renamed(t, s.AgentB0, "off-b"), renamed(t, s.AgentC0, "off-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, on, s, tenantA, "off")
	if rec := on.call(t, withKey(alice, "off-create"), http.MethodPost, "/v1/a2a/peer-calls", peerBody(agentA, agentB, s.ProdWrite.Capability, s.ProdWrite.Environment, "internal")); rec.Code != 201 {
		t.Fatalf("seed = %d %s", rec.Code, rec.Body.String())
	}
	before := rowCount(t, fx.admin, "SELECT count(*) FROM a2a_peer_calls")
	events := rowCount(t, fx.admin, "SELECT count(*) FROM outbox_events")

	off := newEnv(t, fx.app, false, "01999999-0000-7000-8000-00000000c3ff")
	var bodies []string
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/a2a/peer-calls"}, {http.MethodGet, "/v1/a2a/peer-calls"}, {http.MethodGet, "/v1/a2a/peer-calls/" + p1},
		{http.MethodGet, "/v1/a2a/peer-calls/" + missingID}, {http.MethodPost, "/v1/a2a/peer-calls/" + p1 + "/revoke"},
		{http.MethodGet, "/v1/a2a/coverage"}, {http.MethodGet, "/v1/a2a/nope"},
	} {
		rec := off.call(t, withKey(alice, "off-"+tc.method+tc.path), tc.method, tc.path, peerBody(agentA, agentC, s.ProdWrite.Capability, s.ProdWrite.Environment, "internal"))
		wantStatus(t, rec, 404, "ERROR_CODE_V1_NOT_FOUND")
		bodies = append(bodies, rec.Body.String())
	}
	for _, b := range bodies {
		if b != bodies[0] {
			t.Fatalf("pack-off 404 bodies differ: %s vs %s", b, bodies[0])
		}
	}
	if rowCount(t, fx.admin, "SELECT count(*) FROM a2a_peer_calls") != before || rowCount(t, fx.admin, "SELECT count(*) FROM outbox_events") != events {
		t.Fatal("pack-off request wrote state")
	}
	if got := on.call(t, withKey(alice, "off-back"), http.MethodGet, "/v1/a2a/peer-calls/"+p1, nil); got.Code != 200 || decodePeer(t, got).State != StateActive {
		t.Fatalf("retained row after pack-off = %d %s", got.Code, got.Body.String())
	}
}

// TestConcurrentPeerCallRaces: (1) two creates with the same key and body race; the
// advisory lock is held until both are blocked on it (observed through pg_stat_activity
// lock waits), then exactly one row and one event exist and both responses are the same
// 201. (2) two revokes with different keys race on one row held FOR UPDATE; exactly one
// wins (200), the other's compare-and-set finds no active row (412), one revoke event.
func TestConcurrentPeerCallRaces(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t)
	const agentA, agentB, agentC, p1 = "01999999-0000-7000-8000-0000000003f1", "01999999-0000-7000-8000-0000000003f2", "01999999-0000-7000-8000-0000000003f3", "01999999-0000-7000-8000-00000000c401"
	e := newEnv(t, fx.app, true, agentA, agentB, agentC, "01999999-0000-7000-8000-00000000d801", p1, "01999999-0000-7000-8000-00000000c402")
	s.AgentA, s.AgentB, s.AgentC = agentA, agentB, agentC
	s.AgentA0, s.AgentB0, s.AgentC0 = renamed(t, s.AgentA0, "race-a"), renamed(t, s.AgentB0, "race-b"), renamed(t, s.AgentC0, "race-c")
	s.Grant["grantee_principal_id"] = agentA
	alice := seedScenario(t, e, s, tenantA, "race")
	body := peerBody(agentA, agentB, s.ProdWrite.Capability, s.ProdWrite.Environment, "prod-write")

	waitBlocked := func(pattern string, holder *sql.Tx) {
		deadline := time.Now().Add(30 * time.Second)
		for rowCount(t, fx.admin, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1`, pattern) < 2 {
			if time.Now().After(deadline) {
				_ = holder.Rollback()
				t.Fatalf("writers never blocked on %s", pattern)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	holder, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantA+":a2a:race-create"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		code int
		body string
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			rec := serveReq(t, e.handler, withKey(alice, "race-create"), http.MethodPost, "/v1/a2a/peer-calls", body)
			results <- result{rec.Code, rec.Body.String()}
		}()
	}
	waitBlocked("SELECT pg_advisory_xact_lock%", holder)
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	a, b := <-results, <-results
	if a.code != 201 || b.code != 201 || a.body != b.body {
		t.Fatalf("same-key race = %d %s | %d %s", a.code, a.body, b.code, b.body)
	}
	if n := rowCount(t, fx.admin, "SELECT count(*) FROM a2a_peer_calls WHERE idempotency_key = 'race-create'"); n != 1 {
		t.Fatalf("same-key rows = %d", n)
	}
	if n := rowCount(t, fx.admin, "SELECT count(*) FROM outbox_events WHERE idempotency_key = 'race-create'"); n != 1 {
		t.Fatalf("same-key events = %d", n)
	}

	holder, err = fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec("SELECT 1 FROM a2a_peer_calls WHERE id = $1 FOR UPDATE", p1); err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 2)
	for _, key := range []string{"race-revoke-a", "race-revoke-b"} {
		go func(key string) {
			codes <- serveReq(t, e.handler, withKey(alice, key), http.MethodPost, "/v1/a2a/peer-calls/"+p1+"/revoke", nil).Code
		}(key)
	}
	waitBlocked("UPDATE a2a_peer_calls%", holder)
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := []int{<-codes, <-codes}
	if !(got[0] == 200 && got[1] == 412 || got[0] == 412 && got[1] == 200) {
		t.Fatalf("revoke race = %v, want one 200 and one 412", got)
	}
	if n := rowCount(t, fx.admin, "SELECT count(*) FROM outbox_events WHERE event_type = 'agp.a2a.peer-call.revoked' AND aggregate_id = $1", p1); n != 1 {
		t.Fatalf("revoke events = %d", n)
	}
}

// TestRunnerRegistersA2A: the real per-module runner applies governance 0007 and
// a2a_peer_calls has tenant_id NOT NULL and forced RLS; an unbound session sees nothing.
func TestRunnerRegistersA2A(t *testing.T) {
	fx := mustFixture(t)
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	governance := 0
	for _, v := range versions {
		if v.Module == "governance" {
			governance = v.Version
		}
	}
	if governance < 7 {
		t.Fatalf("governance version = %d, want >= 7 (0007_a2a)", governance)
	}
	var enabled, forced bool
	var nullable string
	if err = fx.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
		JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id' WHERE c.relname = 'a2a_peer_calls'`).Scan(&enabled, &forced, &nullable); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced || nullable != "NO" {
		t.Fatalf("rls=%t forced=%t nullable=%s", enabled, forced, nullable)
	}
	if n := rowCount(t, fx.app, "SELECT count(*) FROM a2a_peer_calls"); n != 0 {
		t.Fatalf("unbound session sees %d peer calls", n)
	}
}

func boundCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// assertAtomic proves the row (or its revoke update), audit row and outbox event share one
// transaction, one event per key, and a redacted payload bound to its envelope and request.
func assertAtomic(t *testing.T, db *sql.DB, tenant, id, action, key string, s scenario) {
	t.Helper()
	ctx := boundCtx(t, tenant)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var rowXmin, auditXmin, outboxXmin, payload string
	var events int
	err = tx.QueryRowContext(ctx, `SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text, (SELECT count(*) FROM outbox_events WHERE idempotency_key = $3)
		FROM a2a_peer_calls r
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
		WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload, &events)
	if err != nil {
		t.Fatalf("%s atomicity lookup: %v", action, err)
	}
	if rowXmin == "" || rowXmin != auditXmin || rowXmin != outboxXmin || events != 1 {
		t.Fatalf("%s transaction split row=%s audit=%s outbox=%s events=%d", action, rowXmin, auditXmin, outboxXmin, events)
	}
	for _, leak := range []string{s.Alice, s.Sponsor, s.AgentA, s.AgentB, s.AgentC, tenant} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload not redacted: %s", payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") || !strings.Contains(payload, "trust_tier") {
		t.Fatalf("audit payload not bound to its envelope/request: %s", payload)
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

// startFixture builds the schema with the real embedded per-module runner, then connects as
// the non-superuser, non-BYPASSRLS application role.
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
	suffix, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p6-a2a-pg-" + suffix, Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "a2a"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "a2a"))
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
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE a2a TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "a2a"))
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
