//go:build integration

package delegation

import (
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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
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

type scenario struct {
	Alice           string          `json:"alice_principal_id"`
	Sponsor         string          `json:"sponsor_principal_id"`
	RegistrySponsor string          `json:"registry_sponsor_principal_id"`
	AgentID         string          `json:"agent_id"`
	Agent           json.RawMessage `json:"agent"`
	Delegation      map[string]any  `json:"delegation"`
	Expect          map[string]any  `json:"expect"`
}

func loadScenario(t *testing.T, name string) scenario {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var s scenario
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// env wires the real agent registry and delegation service over the migrated database.
type env struct {
	agents   *agent.Service
	svc      *Service
	handler  http.Handler
	sponsors AgentRegistry
	ids      chan string
}

func newEnv(t *testing.T, db *sql.DB, identityOn bool, ids ...string) *env {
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
	e.sponsors = AgentRegistry{Agents: e.agents}
	e.svc = NewService(db, WithPack(func(context.Context) bool { return identityOn }), WithIDs(next), WithClock(now), WithSponsors(e.sponsors))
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

func (e *env) call(t *testing.T, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return serve(t, e.handler, ctx, method, path, body)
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

func decodeView(t *testing.T, rec *httptest.ResponseRecorder) View {
	t.Helper()
	var v View
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return v
}

// svcResolver proves stored grants through the shared chain checker using only this
// module's public service API and the agent registry adapter.
type svcResolver struct {
	ctx context.Context
	e   *env
}

func (r svcResolver) Delegations(_ context.Context, grantor, grantee string) ([]shared.Delegation, error) {
	items, err := r.e.svc.List(r.ctx)
	if err != nil {
		return nil, err
	}
	var out []shared.Delegation
	for _, v := range items {
		if string(v.GrantorPrincipalID) == grantor && string(v.GranteePrincipalID) == grantee {
			out = append(out, v.Delegation)
		}
	}
	return out, nil
}

func (r svcResolver) AgentSponsor(_ context.Context, id string) (string, bool, error) {
	return r.e.sponsors.AgentSponsor(r.ctx, id)
}

func withKey(ctx context.Context, key string) context.Context {
	actor, _ := actorFrom(ctx)
	actor.IdempotencyKey = key
	return WithActor(ctx, actor)
}

// TestAliceAgentToolHappyPath: Alice delegates github.pr.merge in staging to her agent
// (depth 1, sponsor ok, audit+outbox atomic); Alice→agent→tool then passes the shared
// chain check at depth 2. Replays return the original, a different body with the same key
// is 409, cross-tenant reads are the same 404 as missing, sub-delegations record depth 2
// and 3, depth 4 is 412, widening is 400, only the root human may extend the chain, and
// revocation is terminal (412 on a second revoke) and denies at the checker.
func TestAliceAgentToolHappyPath(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "alice-agent-tool.json")
	const sub1, sub2, sub3 = "01999999-0000-7000-8000-0000000000e9", "01999999-0000-7000-8000-0000000000ea", "01999999-0000-7000-8000-0000000000eb"
	const d1, d2, d3, d4 = "01999999-0000-7000-8000-00000000d101", "01999999-0000-7000-8000-00000000d102", "01999999-0000-7000-8000-00000000d103", "01999999-0000-7000-8000-00000000d104"
	e := newEnv(t, fx.app, true, s.AgentID, d1, d2, d3, d4)
	e.createAgent(t, tenantA, s.Alice, s.Agent, "happy-agent")

	// Granting needs delegation.grant: Alice as an agent-owner is refused before
	// the database; she grants as an operator.
	wantStatus(t, e.call(t, actorCtx(t, tenantA, s.Alice, "agent-owner", "happy-owner"), http.MethodPost, "/v1/delegations", s.Delegation), 403,
		"ERROR_CODE_V1_PERMISSION_DENIED")
	alice := actorCtx(t, tenantA, s.Alice, "operator", "happy-create")
	created := e.call(t, alice, http.MethodPost, "/v1/delegations", s.Delegation)
	if created.Code != int(s.Expect["status"].(float64)) {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	view := decodeView(t, created)
	if view.ID != d1 || view.ChainDepth != int(s.Expect["chain_depth"].(float64)) || view.SponsorStatus != s.Expect["sponsor_status"] ||
		view.State != shared.StateActive || string(view.TenantID) != tenantA || view.ParentID != "" {
		t.Fatalf("view = %+v", view)
	}
	replay := e.call(t, alice, http.MethodPost, "/v1/delegations", s.Delegation)
	if replay.Code != 201 || replay.Body.String() != created.Body.String() {
		t.Fatalf("replay = %d %s", replay.Code, replay.Body.String())
	}
	changed := map[string]any{}
	for k, v := range s.Delegation {
		changed[k] = v
	}
	changed["environments"] = []string{"ci"}
	wantStatus(t, e.call(t, alice, http.MethodPost, "/v1/delegations", changed), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	assertAtomic(t, fx.app, tenantA, d1, "agp.delegation.create", "happy-create")

	// Alice→agent→tool through the shared checker (the gateway runs the same checker).
	checker := shared.Checker{Resolver: svcResolver{ctx: alice, e: e}, Now: func() time.Time { return clock }}
	subject := shared.Subject{Principal: shared.Principal{ID: s.AgentID, Kind: shared.KindAgent}, Chain: []shared.Principal{{ID: s.Alice, Kind: shared.KindUser}},
		Capability: "github.pr.merge", Environment: "staging", Privileged: true}
	decision, err := checker.Check(context.Background(), subject)
	if err != nil || decision.Depth != int(s.Expect["invocation_depth"].(float64)) || decision.OrphanSponsor || decision.Delegations[0] != d1 {
		t.Fatalf("Alice→agent→tool = %+v %v", decision, err)
	}

	got := e.call(t, withKey(alice, "happy-get"), http.MethodGet, "/v1/delegations/"+d1, nil)
	if got.Code != 200 || decodeView(t, got).ID != d1 {
		t.Fatalf("get = %d %s", got.Code, got.Body.String())
	}
	foreign := e.call(t, actorCtx(t, tenantB, s.Alice, "admin", "foreign"), http.MethodGet, "/v1/delegations/"+d1, nil)
	missing := e.call(t, actorCtx(t, tenantB, s.Alice, "admin", "foreign"), http.MethodGet, "/v1/delegations/"+missingID, nil)
	wantStatus(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
	if foreign.Body.String() != missing.Body.String() || strings.Contains(foreign.Body.String(), tenantA) {
		t.Fatalf("cross-tenant 404 differs from missing: %s vs %s", foreign.Body.String(), missing.Body.String())
	}
	wantStatus(t, e.call(t, actorCtx(t, tenantB, s.Alice, "admin", "foreign-revoke"), http.MethodPost, "/v1/delegations/"+d1+"/revoke", nil), 404, "ERROR_CODE_V1_NOT_FOUND")
	if listed := e.call(t, actorCtx(t, tenantB, s.Alice, "admin", "foreign-list"), http.MethodGet, "/v1/delegations", nil); listed.Code != 200 || strings.Contains(listed.Body.String(), d1) {
		t.Fatalf("foreign list = %s", listed.Body.String())
	}
	// A depth-1 grant of someone else's authority is 403.
	other := map[string]any{}
	for k, v := range s.Delegation {
		other[k] = v
	}
	other["grantor_principal_id"] = operator
	wantStatus(t, e.call(t, withKey(alice, "not-my-authority"), http.MethodPost, "/v1/delegations", other), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// Sub-delegations: depth 2 and 3 recorded; 4 is FAILED_PRECONDITION.
	sub := func(parent, grantor, grantee, key string, caps []string) *httptest.ResponseRecorder {
		body := map[string]any{"grantor_principal_id": grantor, "grantee_principal_id": grantee, "parent_delegation_id": parent,
			"capabilities": caps, "environments": []string{"staging"}, "expires_at": "2026-10-20T00:00:00Z", "sponsor_principal_id": s.Sponsor}
		return e.call(t, withKey(alice, key), http.MethodPost, "/v1/delegations", body)
	}
	wantStatus(t, sub(d1, s.AgentID, sub1, "widen", []string{"github.pr.merge", "dataset.write"}), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantStatus(t, sub(d1, sub2, sub1, "wrong-grantor", []string{"github.pr.merge"}), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantStatus(t, e.call(t, actorCtx(t, tenantA, operator, "admin", "not-root"), http.MethodPost, "/v1/delegations", map[string]any{
		"grantor_principal_id": s.AgentID, "grantee_principal_id": sub1, "parent_delegation_id": d1, "capabilities": []string{"github.pr.merge"},
		"environments": []string{"staging"}, "expires_at": "2026-10-20T00:00:00Z", "sponsor_principal_id": s.Sponsor}), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	wantStatus(t, sub(missingID, s.AgentID, sub1, "missing-parent", []string{"github.pr.merge"}), 404, "ERROR_CODE_V1_NOT_FOUND")
	rec := sub(d1, s.AgentID, sub1, "depth-2", []string{"github.pr.merge"})
	if rec.Code != 201 || decodeView(t, rec).ChainDepth != 2 || decodeView(t, rec).ParentID != d1 {
		t.Fatalf("depth 2 = %d %s", rec.Code, rec.Body.String())
	}
	rec = sub(d2, sub1, sub2, "depth-3", []string{"github.pr.merge"})
	if rec.Code != 201 || decodeView(t, rec).ChainDepth != 3 {
		t.Fatalf("depth 3 = %d %s", rec.Code, rec.Body.String())
	}
	rec = sub(d3, sub2, sub3, "depth-4", []string{"github.pr.merge"})
	wantStatus(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if !strings.Contains(rec.Body.String(), "delegation depth exceeded") {
		t.Fatalf("depth 4 = %s", rec.Body.String())
	}
	var rows int
	if err = fx.admin.QueryRow("SELECT count(*) FROM delegations WHERE chain_depth > 3").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("depth-4 row persisted: %d %v", rows, err)
	}
	if _, err = fx.admin.Exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities, environments,
		not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,'{github.pr.merge}','{staging}',now(),now()+interval '1 hour',4,$6,now(),'raw-depth-4')`, d4, tenantA, sub2, sub3, d3, s.Sponsor); err == nil {
		t.Fatal("schema accepted chain_depth 4")
	}

	// Revocation: terminal compare-and-set; replay returns the revoked grant; the checker denies.
	revoked := e.call(t, withKey(alice, "revoke-1"), http.MethodPost, "/v1/delegations/"+d1+"/revoke", nil)
	if revoked.Code != 200 || decodeView(t, revoked).State != shared.StateRevoked {
		t.Fatalf("revoke = %d %s", revoked.Code, revoked.Body.String())
	}
	if again := e.call(t, withKey(alice, "revoke-1"), http.MethodPost, "/v1/delegations/"+d1+"/revoke", "{}"); again.Code != 200 || again.Body.String() != revoked.Body.String() {
		t.Fatalf("revoke replay = %d %s", again.Code, again.Body.String())
	}
	wantStatus(t, e.call(t, withKey(alice, "revoke-2"), http.MethodPost, "/v1/delegations/"+d1+"/revoke", nil), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	wantStatus(t, e.call(t, withKey(alice, "revoke-1"), http.MethodPost, "/v1/delegations/"+d2+"/revoke", nil), 409, "ERROR_CODE_V1_ALREADY_EXISTS")
	assertAtomic(t, fx.app, tenantA, d1, "agp.delegation.revoke", "revoke-1")
	if _, err = checker.Check(context.Background(), subject); !errors.Is(err, shared.ErrRevoked) {
		t.Fatalf("revoked grant still allowed: %v", err)
	}
	// The revoked parent also breaks every sub-delegation below it.
	deep := shared.Subject{Principal: shared.Principal{ID: sub1, Kind: shared.KindService}, Chain: []shared.Principal{{ID: s.Alice, Kind: shared.KindUser}, {ID: s.AgentID, Kind: shared.KindAgent}},
		Capability: "github.pr.merge", Environment: "staging"}
	if _, err = checker.Check(context.Background(), deep); err == nil {
		t.Fatal("sub-delegation under a revoked parent allowed")
	}
	if _, err = fx.admin.Exec("UPDATE delegations SET state = 'active', revoked_at = NULL WHERE id = $1", d1); err == nil {
		t.Fatal("schema allowed un-revoking")
	}
	if _, err = fx.admin.Exec("DELETE FROM delegations WHERE id = $1", d3); err == nil {
		t.Fatal("schema allowed deleting a grant")
	}
	// An expired parent cannot be extended.
	expiredCtx := withKey(alice, "expired-parent")
	late := NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithIDs(func() (string, error) { return d4, nil }),
		WithClock(func() time.Time { return time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC) }), WithSponsors(e.sponsors))
	if _, err = late.Create(expiredCtx, CreateInput{GrantorPrincipalID: ptr(sub1), GranteePrincipalID: ptr(sub2), ParentDelegationID: ptr(d2),
		Capabilities: &[]string{"github.pr.merge"}, Environments: &[]string{"staging"}, ExpiresAt: tptr(time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)),
		SponsorPrincipalID: ptr(s.Sponsor)}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("expired parent = %v", err)
	}
	// Pack off: every delegation path is 404 and nothing is read.
	off := newEnv(t, fx.app, false)
	wantStatus(t, off.call(t, withKey(alice, "off"), http.MethodGet, "/v1/delegations/"+d2, nil), 404, "ERROR_CODE_V1_NOT_FOUND")
}

// TestOrphanSponsorFlagged: a grant whose sponsor is not the grantee agent's registry
// sponsor is recorded and flagged orphan (response, audit and event), never silently; the
// shared checker denies privileged tools on it (orphan_sponsor) and flags the rest; a
// deleted agent is orphan too.
func TestOrphanSponsorFlagged(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "orphan-sponsor.json")
	const d1 = "01999999-0000-7000-8000-00000000d201"
	e := newEnv(t, fx.app, true, s.AgentID, d1)
	e.createAgent(t, tenantA, s.Alice, s.Agent, "orphan-agent")
	alice := actorCtx(t, tenantA, s.Alice, "admin", "orphan-create")
	rec := e.call(t, alice, http.MethodPost, "/v1/delegations", s.Delegation)
	if rec.Code != int(s.Expect["status"].(float64)) {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	if v := decodeView(t, rec); v.SponsorStatus != s.Expect["sponsor_status"] || v.ChainDepth != 1 {
		t.Fatalf("view = %+v", v)
	}
	assertAtomic(t, fx.app, tenantA, d1, "agp.delegation.create", "orphan-create")
	payload := auditPayload(t, fx.app, tenantA, "agp.delegation.create", "orphan-create")
	if !strings.Contains(payload, `"sponsor_status": "orphan"`) && !strings.Contains(payload, `"sponsor_status":"orphan"`) {
		t.Fatalf("orphan not flagged in audit: %s", payload)
	}
	checker := shared.Checker{Resolver: svcResolver{ctx: alice, e: e}, Now: func() time.Time { return clock }}
	subject := shared.Subject{Principal: shared.Principal{ID: s.AgentID, Kind: shared.KindAgent}, Chain: []shared.Principal{{ID: s.Alice, Kind: shared.KindUser}},
		Capability: "github.pr.merge", Environment: "staging", Privileged: true}
	if _, err := checker.Check(context.Background(), subject); !errors.Is(err, shared.ErrOrphanSponsor) || shared.ErrOrphanSponsor.Reason != s.Expect["privileged_reason"] {
		t.Fatalf("privileged orphan = %v", err)
	}
	subject.Capability, subject.Privileged = "dataset.read", false
	if decision, err := checker.Check(context.Background(), subject); err != nil || !decision.OrphanSponsor {
		t.Fatalf("plain orphan = %+v %v", decision, err)
	}

	// Re-sponsoring the agent to the grant's sponsor clears the flag; deleting it orphans again.
	actor, _ := actorFrom(alice)
	var in agent.AgentUpdate
	if err := json.Unmarshal(s.Agent, &in); err != nil {
		t.Fatal(err)
	}
	in.SponsorPrincipalID = "01999999-0000-7000-8000-0000000000a5"
	actor.IdempotencyKey = "orphan-fix"
	if _, err := e.agents.Update(agent.WithActor(alice, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey, Environment: actor.Environment}), types.AgentID(s.AgentID), 1, in); err != nil {
		t.Fatal(err)
	}
	if v := decodeView(t, e.call(t, withKey(alice, "orphan-get-1"), http.MethodGet, "/v1/delegations/"+d1, nil)); v.SponsorStatus != SponsorOK {
		t.Fatalf("re-sponsored = %+v", v)
	}
	actor.IdempotencyKey = "orphan-delete"
	if err := e.agents.Delete(agent.WithActor(alice, agent.Actor{PrincipalID: actor.PrincipalID, Role: actor.Role, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey, Environment: actor.Environment}), types.AgentID(s.AgentID), 2); err != nil {
		t.Fatal(err)
	}
	if v := decodeView(t, e.call(t, withKey(alice, "orphan-get-2"), http.MethodGet, "/v1/delegations/"+d1, nil)); v.SponsorStatus != SponsorOrphan {
		t.Fatalf("deleted agent = %+v", v)
	}
}

// TestConcurrentRevokeCompareAndSet: two revokes with different keys race on one grant.
// The row is held with FOR UPDATE until both revokes are blocked on it (observed through
// pg_stat_activity lock waits; the loop polls that condition); on release exactly one wins (200) and the other's compare-and-set
// finds no active row (412). Exactly one revoke event is written.
func TestConcurrentRevokeCompareAndSet(t *testing.T) {
	fx := mustFixture(t)
	s := loadScenario(t, "alice-agent-tool.json")
	const agentID, grant = "01999999-0000-7000-8000-0000000000f7", "01999999-0000-7000-8000-00000000d401"
	e := newEnv(t, fx.app, true, agentID, grant)
	var in agent.AgentInput
	if err := json.Unmarshal(s.Agent, &in); err != nil {
		t.Fatal(err)
	}
	in.Name = "race-bot"
	body, _ := json.Marshal(in)
	e.createAgent(t, tenantA, s.Alice, body, "race-agent")
	create := map[string]any{}
	for k, v := range s.Delegation {
		create[k] = v
	}
	create["grantee_principal_id"] = agentID
	alice := actorCtx(t, tenantA, s.Alice, "admin", "race-create")
	if rec := e.call(t, alice, http.MethodPost, "/v1/delegations", create); rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	holder, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec("SELECT 1 FROM delegations WHERE id = $1 FOR UPDATE", grant); err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 2)
	for _, key := range []string{"race-revoke-a", "race-revoke-b"} {
		go func(key string) {
			codes <- serve(t, e.handler, withKey(alice, key), http.MethodPost, "/v1/delegations/"+grant+"/revoke", nil).Code
		}(key)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		var updates int
		if err = fx.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE 'UPDATE delegations%'`).Scan(&updates); err != nil {
			t.Fatal(err)
		}
		if updates >= 2 {
			break
		}
		if time.Now().After(deadline) {
			_ = holder.Rollback()
			t.Fatal("revokes never blocked on the row")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := []int{<-codes, <-codes}
	if !(got[0] == 200 && got[1] == 412 || got[0] == 412 && got[1] == 200) {
		t.Fatalf("race outcomes = %v, want one 200 and one 412", got)
	}
	var events int
	if err = fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE event_type = 'agp.delegation.revoked' AND aggregate_id = $1", grant).Scan(&events); err != nil || events != 1 {
		t.Fatalf("revoke events = %d %v", events, err)
	}
}

// TestRunnerRegistersAgpIdentity: the real per-module runner applies governance 0005 and
// the delegations table has tenant_id NOT NULL and forced RLS.
func TestRunnerRegistersAgpIdentity(t *testing.T) {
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
	if governance < 5 {
		t.Fatalf("governance version = %d, want >= 5 (0005_agp_identity)", governance)
	}
	var enabled, forced bool
	var nullable string
	if err = fx.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
		JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id' WHERE c.relname = 'delegations'`).Scan(&enabled, &forced, &nullable); err != nil {
		t.Fatal(err)
	}
	if !enabled || !forced || nullable != "NO" {
		t.Fatalf("rls=%t forced=%t nullable=%s", enabled, forced, nullable)
	}
	var visible int
	if err = fx.app.QueryRow("SELECT count(*) FROM delegations").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound tenant sees %d delegations: %v", visible, err)
	}
}

func ptr(s string) *string        { return &s }
func tptr(t time.Time) *time.Time { return &t }

func boundCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func auditPayload(t *testing.T, db *sql.DB, tenant, action, key string) string {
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
	var payload string
	if err = tx.QueryRowContext(ctx, `SELECT a.payload_redacted::text FROM audit_events a JOIN outbox_events o ON o.tenant_id = a.tenant_id AND a.xmin = o.xmin
		WHERE a.action = $1 AND o.idempotency_key = $2`, action, key).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

// assertAtomic proves the grant row (or its revoke update), audit row and outbox event
// share one transaction, one event per key, and a redacted payload.
func assertAtomic(t *testing.T, db *sql.DB, tenant, id, action, key string) {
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
	var rowXmin, auditXmin, outboxXmin string
	var events int
	err = tx.QueryRowContext(ctx, `SELECT r.xmin::text, a.xmin::text, o.xmin::text, (SELECT count(*) FROM outbox_events WHERE idempotency_key = $3)
		FROM delegations r
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
		WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &events)
	if err != nil {
		t.Fatalf("%s atomicity lookup: %v", action, err)
	}
	if rowXmin == "" || rowXmin != auditXmin || rowXmin != outboxXmin || events != 1 {
		t.Fatalf("%s transaction split row=%s audit=%s outbox=%s events=%d", action, rowXmin, auditXmin, outboxXmin, events)
	}
	payload := auditPayload(t, db, tenant, action, key)
	for _, leak := range []string{"01999999-0000-7000-8000-0000000000a0", "01999999-0000-7000-8000-0000000000a5", tenant} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload not redacted: %s", payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") {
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

// startFixture builds the schema with the real embedded per-module runner, then connects
// as the non-superuser, non-BYPASSRLS application role.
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
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "delegations"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "delegations"))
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
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE delegations TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "delegations"))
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
