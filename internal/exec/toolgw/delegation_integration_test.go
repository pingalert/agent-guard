//go:build integration

package toolgw

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
)

// gateway delegation checks against real Postgres (the governance 0005
// migration applied by the real runner, tenant RLS, the audit chain and outbox guard).
// The DoD case runs as part of TestGatewayChecksDelegationEveryCall under -tags=integration.

func init() {
	integrationDelegationCases = append(integrationDelegationCases, gatewayDelegationPostgres)
}

// delegationScenario is the governance module's recorded fixture (read as data; exec never
// imports internal/modules).
type delegationScenario struct {
	Alice           string          `json:"alice_principal_id"`
	Sponsor         string          `json:"sponsor_principal_id"`
	RegistrySponsor string          `json:"registry_sponsor_principal_id"`
	AgentID         string          `json:"agent_id"`
	Agent           json.RawMessage `json:"agent"`
	Delegation      struct {
		Capabilities []string `json:"capabilities"`
		Environments []string `json:"environments"`
	} `json:"delegation"`
}

func loadDelegationScenario(t *testing.T, name string) delegationScenario {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "modules", "governance", "delegation", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var s delegationScenario
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

var delegationTools = []toolFixture{
	{Name: "github.pr.merge", Description: "Merge a pull request", JSONSchema: mergeSchema, BaseRisk: "high", Reversibility: "irreversible", Environments: []string{"staging"}},
	{Name: "dataset.read", Description: "Read a dataset", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
}

func inTenant(t *testing.T, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx)) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	fn(ctx, tx)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func seedAgent(t *testing.T, db *sql.DB, tenant, id, sponsor string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'hosted','hosted','enforce','required',$4,true,$5,$5,$6)`, id, tenant, "agent-"+id[len(id)-4:], sponsor, now, "seed-agent-"+id); err != nil {
			t.Fatal(err)
		}
	})
}

func seedGrant(t *testing.T, db *sql.DB, tenant, id, grantor, grantee, parent, sponsor string, depth int, caps, envs []string, notBefore, expires time.Time) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		var parentID any
		if parent != "" {
			parentID = parent
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
			environments, not_before, expires_at, chain_depth, sponsor_principal_id, created_at, idempotency_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),$12)`, id, tenant, grantor, grantee, parentID, pq.Array(caps), pq.Array(envs),
			notBefore, expires, depth, sponsor, "seed-grant-"+id); err != nil {
			t.Fatal(err)
		}
	})
}

func newDelegationGateway(t *testing.T, fx *pgFixture, trusted *policy.TrustedContext, identityOn bool) (*Gateway, *listenerExecutor, *sideEffectListener) {
	t.Helper()
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trusted}, Capabilities: PostgresCapabilities{DB: fx.app}, Policy: allowAllPolicy(),
		Recorder: PostgresRecorder{DB: fx.app}, PackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: quietLogger(),
		IdentityPackEnabled: func(context.Context) bool { return identityOn },
	})
	if err != nil {
		t.Fatal(err)
	}
	return gw, executor, listener
}

func delegationAudit(t *testing.T, db *sql.DB, tenant string) []string {
	t.Helper()
	var out []string
	for _, row := range auditRows(t, db, tenant) {
		out = append(out, row.Action+":"+row.Outcome+":"+row.Reason)
	}
	return out
}

// gatewayDelegationPostgres (DoD): Alice→agent→tool executes through the real delegation
// table; revoking the grant denies the very next call (checked every call, no caching);
// expired, over-depth, orphan-sponsor and cross-tenant chains deny before any side effect
// with an audited reason; a non-privileged orphan is flagged in audit and proceeds; a
// retryable executor error emits tool.retry (audit + outbox, one transaction).
func gatewayDelegationPostgres(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := startPostgres(t)
	happy := loadDelegationScenario(t, "alice-agent-tool.json")
	orphan := loadDelegationScenario(t, "orphan-sponsor.json")
	const grant, orphanGrant, expiredGrant = "01999999-0000-7000-8000-00000000d301", "01999999-0000-7000-8000-00000000d302", "01999999-0000-7000-8000-00000000d303"
	const expiredAgent = "01999999-0000-7000-8000-0000000000ec"
	for _, tenant := range []string{tenantA, tenantB} {
		seedTools(t, fx.app, tenant, delegationTools)
	}
	seedAgent(t, fx.app, tenantA, happy.AgentID, happy.Sponsor)
	seedAgent(t, fx.app, tenantA, orphan.AgentID, orphan.RegistrySponsor)
	seedAgent(t, fx.app, tenantA, expiredAgent, happy.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, fx.app, tenantA, grant, happy.Alice, happy.AgentID, "", happy.Sponsor, 1, happy.Delegation.Capabilities, happy.Delegation.Environments, now.Add(-time.Hour), now.Add(time.Hour))
	seedGrant(t, fx.app, tenantA, orphanGrant, orphan.Alice, orphan.AgentID, "", orphan.Sponsor, 1, orphan.Delegation.Capabilities, orphan.Delegation.Environments, now.Add(-time.Hour), now.Add(time.Hour))
	seedGrant(t, fx.app, tenantA, expiredGrant, happy.Alice, expiredAgent, "", happy.Sponsor, 1, happy.Delegation.Capabilities, happy.Delegation.Environments, now.Add(-2*time.Hour), now.Add(-time.Second))
	if err := InstallDelegationChecker(fx.app); err != nil {
		t.Fatal(err)
	}
	if err := RegisterRetryEmitter(PostgresRetryEmitter{DB: fx.app}); err != nil {
		t.Fatal(err)
	}

	gw, executor, listener := newDelegationGateway(t, fx, trustedAgent(tenantA, happy.AgentID), true)
	effects := func() int64 { return executor.calls.Load() + listener.hits.Load() }
	call := func(gw *Gateway, agentID, capability, key string, args any, chain ...string) int {
		return post(t, gw, invocation(delegatedEnvelope(agentID, capability, "staging", key, chain...), 1, args, false)).Code
	}
	if code := call(gw, happy.AgentID, "github.pr.merge", "pg-happy-1", mergeArgs, happy.Alice); code != 200 || effects() != 2 {
		t.Fatalf("Alice→agent→tool = %d effects=%d", code, effects())
	}
	if code := call(gw, happy.AgentID, "dataset.read", "pg-happy-2", readArgs, happy.Alice); code != 200 || effects() != 4 {
		t.Fatalf("second call = %d", code)
	}
	// Revoke between calls: the next call is denied (the check reads the table every call).
	inTenant(t, fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, "UPDATE delegations SET state = 'revoked', revoked_at = now() WHERE id = $1", grant); err != nil {
			t.Fatal(err)
		}
	})
	before := len(delegationAudit(t, fx.admin, tenantA))
	if code := call(gw, happy.AgentID, "github.pr.merge", "pg-revoked", mergeArgs, happy.Alice); code != 403 || effects() != 4 {
		t.Fatalf("revoked = %d effects=%d", code, effects())
	}
	if got := delegationAudit(t, fx.admin, tenantA)[before:]; len(got) != 1 || got[0] != "agp.tool.invoke:denied:delegation_revoked" {
		t.Fatalf("revoked audit = %v", got)
	}

	expiredGW, _, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, expiredAgent), true)
	orphanGW, orphanExec, orphanListener := newDelegationGateway(t, fx, trustedAgent(tenantA, orphan.AgentID), true)
	cases := []struct {
		name   string
		gw     *Gateway
		agent  string
		cap    string
		args   any
		chain  []string
		status int
		audit  string
	}{
		{"expired", expiredGW, expiredAgent, "github.pr.merge", mergeArgs, []string{happy.Alice}, 403, "agp.tool.invoke:denied:delegation_expired"},
		{"depth 4", gw, happy.AgentID, "github.pr.merge", mergeArgs, []string{happy.Alice, orphan.AgentID, expiredAgent}, 412, "agp.tool.invoke:denied:delegation_depth_exceeded"},
		{"privileged orphan", orphanGW, orphan.AgentID, "github.pr.merge", mergeArgs, []string{orphan.Alice}, 403, "agp.tool.invoke:denied:orphan_sponsor"},
	}
	for i, tc := range cases {
		before := len(delegationAudit(t, fx.admin, tenantA))
		base := effects() + orphanExec.calls.Load() + orphanListener.hits.Load()
		if code := call(tc.gw, tc.agent, tc.cap, fmt.Sprintf("pg-deny-%d", i), tc.args, tc.chain...); code != tc.status {
			t.Fatalf("%s = %d, want %d", tc.name, code, tc.status)
		}
		if effects()+orphanExec.calls.Load()+orphanListener.hits.Load() != base {
			t.Fatalf("%s: side effect before deny", tc.name)
		}
		if got := delegationAudit(t, fx.admin, tenantA)[before:]; len(got) != 1 || got[0] != tc.audit {
			t.Fatalf("%s audit = %v, want %s", tc.name, got, tc.audit)
		}
	}
	// Non-privileged orphan: flagged (audited) and executed.
	before = len(delegationAudit(t, fx.admin, tenantA))
	if code := call(orphanGW, orphan.AgentID, "dataset.read", "pg-orphan-read", readArgs, orphan.Alice); code != 200 {
		t.Fatalf("flagged orphan = %d", code)
	}
	got := delegationAudit(t, fx.admin, tenantA)[before:]
	if len(got) < 2 || got[0] != "agp.tool.invoke:flagged:orphan_sponsor" || got[1] != "agp.tool.invoke:allowed:policy_allow" {
		t.Fatalf("orphan flag audit = %v", got)
	}

	// Cross-tenant: the same principal ids authenticated in tenant B see no grant under RLS.
	gwB, execB, _ := newDelegationGateway(t, fx, trustedAgent(tenantB, happy.AgentID), true)
	envB := delegatedEnvelope(happy.AgentID, "github.pr.merge", "staging", "pg-tenant-b", happy.Alice)
	envB["tenant_id"] = tenantB
	assertErrorV1(t, post(t, gwB, invocation(envB, 1, mergeArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if execB.calls.Load() != 0 {
		t.Fatal("tenant B executed on tenant A's grant")
	}
	if rows := delegationAudit(t, fx.admin, tenantB); len(rows) != 1 || rows[0] != "agp.tool.invoke:denied:delegation_missing" {
		t.Fatalf("tenant B audit = %v", rows)
	}

	// Retry producer against Postgres: one tool.retry event with its audit row, same tx.
	flaky := &flakyExecutor{failures: 1}
	if err := RegisterExecutor(flaky); err != nil {
		t.Fatal(err)
	}
	if code := call(orphanGW, orphan.AgentID, "dataset.read", "pg-retry", readArgs, orphan.Alice); code != 200 || flaky.calls.Load() != 2 {
		t.Fatalf("retry = %d attempts=%d", code, flaky.calls.Load())
	}
	var events int
	var sameTx bool
	if err := fx.admin.QueryRow(`SELECT count(*), bool_and(a.xmin = o.xmin) FROM outbox_events o
		JOIN audit_events a ON a.tenant_id = o.tenant_id AND a.action = 'agp.tool.retry' AND a.xmin = o.xmin
		WHERE o.tenant_id = $1 AND o.event_type = 'tool.retry'`, tenantA).Scan(&events, &sameTx); err != nil || events != 1 || !sameTx {
		t.Fatalf("tool.retry outbox events = %d sameTx=%t err=%v", events, sameTx, err)
	}
	for _, payload := range outboxPayloads(t, fx.admin, tenantA) {
		if strings.HasPrefix(payload, "tool.retry ") && (strings.Contains(payload, "pull_number") || strings.Contains(payload, "support-tickets")) {
			t.Fatalf("tool.retry leaked arguments: %s", payload)
		}
	}
}

type countingResolver struct {
	inner delegation.Resolver
	calls *atomic.Int64
}

func (c countingResolver) Delegations(ctx context.Context, a, b string) ([]delegation.Delegation, error) {
	c.calls.Add(1)
	return c.inner.Delegations(ctx, a, b)
}
func (c countingResolver) AgentSponsor(ctx context.Context, a string) (string, bool, error) {
	c.calls.Add(1)
	return c.inner.AgentSponsor(ctx, a)
}

// TestIdentityPackOffSkipsDelegationChecker: with agp.identity off the registered
// Postgres-backed checker is never consulted; an agent with no delegation at all runs the
// unchanged P3 pipeline (capability -> OPA -> execute) and no delegation audit is written.
// Turning the pack on for the same gateway configuration denies the same call.
func TestIdentityPackOffSkipsDelegationChecker(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, delegationTools)
	var lookups atomic.Int64
	if err := RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{
		Resolver: countingResolver{inner: PostgresDelegations{DB: fx.app}, calls: &lookups}, Now: time.Now}}); err != nil {
		t.Fatal(err)
	}
	off, executor, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, agentP4), false)
	rec := post(t, off, invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", "pack-off-1"), 1, mergeArgs, false))
	if rec.Code != 200 || executor.calls.Load() != 1 || lookups.Load() != 0 {
		t.Fatalf("pack off = %d executed=%d lookups=%d", rec.Code, executor.calls.Load(), lookups.Load())
	}
	for _, row := range delegationAudit(t, fx.admin, tenantA) {
		if strings.Contains(row, "delegation") || strings.Contains(row, "orphan") {
			t.Fatalf("pack off wrote a delegation audit row: %s", row)
		}
	}
	on, onExec, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, agentP4), true)
	assertErrorV1(t, post(t, on, invocation(delegatedEnvelope(agentP4, "github.pr.merge", "staging", "pack-on-1"), 1, mergeArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if onExec.calls.Load() != 0 {
		t.Fatal("pack on executed without a delegation")
	}
}

// seedGrantPile inserts n depth-1 grants from grantor to grantee in one tenant-bound transaction: ids base+1 to base+n,
// created one second apart from created, all in state and the [notBefore, expires) window.
func seedGrantPile(t *testing.T, db *sql.DB, tenant string, base, n int, grantor, grantee, sponsor, state string, caps, envs []string, notBefore, expires, created time.Time) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities,
			environments, not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, revoked_at, idempotency_key)
			SELECT format('01999999-0000-7000-8000-%s', lpad(to_hex($1::int + n), 12, '0'))::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7, $8, 1,
			$9::uuid, $10::text, $11::timestamptz + n * interval '1 second', CASE WHEN $10::text = 'revoked' THEN $11::timestamptz END,
			format('seed-pile-%s-%s', $1::int, n)
			FROM generate_series(1, $12::int) AS n`, base, tenant, grantor, grantee, pq.Array(caps), pq.Array(envs), notBefore, expires,
			sponsor, state, created, n); err != nil {
			t.Fatal(err)
		}
	})
}

// TestDelegationWindowRanksLiveGrants: R3 reads at most 64 grants of a pair. A live grant (active and
// not_before <= now < expires_at) is never left out of that window behind older expired, revoked or not-yet-valid
// grants; a pair with no live grant still denies with the reason of the grant that got furthest (delegation_expired);
// and the window is judged at the checker's own instant, to the microsecond the table stores.
func TestDelegationWindowRanksLiveGrants(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := startPostgres(t)
	s := loadDelegationScenario(t, "alice-agent-tool.json")
	seedTools(t, fx.app, tenantA, delegationTools)
	const (
		expiredPile = "01999999-0000-7000-8000-0000000000f1"
		allExpired  = "01999999-0000-7000-8000-0000000000f2"
		revokedPile = "01999999-0000-7000-8000-0000000000f3"
		futurePile  = "01999999-0000-7000-8000-0000000000f4"
		clockPile   = "01999999-0000-7000-8000-0000000000f5"
		lateExpired = "01999999-0000-7000-8000-00000000d4f2"
		clockGrant  = "01999999-0000-7000-8000-00000000d4f5"
	)
	now := time.Now().UTC()
	old := now.Add(-3 * time.Hour)
	caps, envs := s.Delegation.Capabilities, s.Delegation.Environments
	for _, agent := range []string{expiredPile, allExpired, revokedPile, futurePile, clockPile} {
		seedAgent(t, fx.app, tenantA, agent, s.Sponsor)
	}
	seedGrantPile(t, fx.app, tenantA, 0x10000, 70, s.Alice, expiredPile, s.Sponsor, "active", caps, envs, old, now.Add(-time.Hour), old)
	seedGrantPile(t, fx.app, tenantA, 0x20000, 70, s.Alice, allExpired, s.Sponsor, "active", caps, envs, old, now.Add(-time.Hour), old)
	seedGrantPile(t, fx.app, tenantA, 0x30000, 64, s.Alice, revokedPile, s.Sponsor, "revoked", caps, envs, old, now.Add(time.Hour), old)
	seedGrantPile(t, fx.app, tenantA, 0x40000, 64, s.Alice, futurePile, s.Sponsor, "active", caps, envs, now.Add(time.Hour), now.Add(2*time.Hour), old)
	seedGrantPile(t, fx.app, tenantA, 0x50000, 64, s.Alice, clockPile, s.Sponsor, "active", caps, envs, old, now.Add(-time.Hour), old)
	for i, agent := range []string{expiredPile, revokedPile, futurePile} {
		seedGrant(t, fx.app, tenantA, fmt.Sprintf("01999999-0000-7000-8000-00000000d4e%d", i+1), s.Alice, agent, "", s.Sponsor, 1, caps, envs,
			now.Add(-time.Hour), now.Add(time.Hour))
	}
	seedGrant(t, fx.app, tenantA, lateExpired, s.Alice, allExpired, "", s.Sponsor, 1, caps, envs, now.Add(-2*time.Hour), now.Add(-time.Minute))
	// The clock case: the checker's instant is 700 ns past a whole microsecond x, and the grant expires at x + 1 µs.
	x := now.Truncate(time.Second).Add(30 * time.Minute)
	seedGrant(t, fx.app, tenantA, clockGrant, s.Alice, clockPile, "", s.Sponsor, 1, caps, envs, old, x.Add(time.Microsecond))
	if err := InstallDelegationChecker(fx.app); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		name   string
		agent  string
		status int
		audit  string
	}{
		{"70 expired grants, then a live one", expiredPile, 200, "agp.tool.invoke:allowed:policy_allow"},
		{"71 expired grants and nothing live", allExpired, 403, "agp.tool.invoke:denied:delegation_expired"},
		{"64 revoked grants in their window, then a live one", revokedPile, 200, "agp.tool.invoke:allowed:policy_allow"},
		{"64 grants not yet valid, then a live one", futurePile, 200, "agp.tool.invoke:allowed:policy_allow"},
	} {
		gw, _, _ := newDelegationGateway(t, fx, trustedAgent(tenantA, tc.agent), true)
		before := len(delegationAudit(t, fx.admin, tenantA))
		rec := post(t, gw, invocation(delegatedEnvelope(tc.agent, "github.pr.merge", "staging", fmt.Sprintf("window-%d", i), s.Alice), 1, mergeArgs, false))
		got := delegationAudit(t, fx.admin, tenantA)[before:]
		if rec.Code != tc.status || len(got) == 0 || got[0] != tc.audit {
			t.Errorf("%s: status %d audit %v, want %d %s", tc.name, rec.Code, got, tc.status, tc.audit)
		}
	}

	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	// Delegations (no instant given) ranks at the gateway's wall clock: the live grant leads the pile.
	rows, err := (PostgresDelegations{DB: fx.app}).Delegations(ctx, s.Alice, expiredPile)
	if err != nil || len(rows) != 64 || rows[0].ID != "01999999-0000-7000-8000-00000000d4e1" {
		first := ""
		if len(rows) > 0 {
			first = rows[0].ID
		}
		t.Errorf("Delegations of the expired pile: %d rows, first %q, err %v; want 64 led by the live grant", len(rows), first, err)
	}
	at := x.Add(700 * time.Nanosecond)
	checker := delegation.Checker{Resolver: PostgresDelegations{DB: fx.app}, Now: func() time.Time { return at }}
	decision, err := checker.Check(ctx, delegation.Subject{
		Principal: delegation.Principal{ID: clockPile, Kind: delegation.KindAgent}, Chain: []delegation.Principal{{ID: s.Alice, Kind: delegation.KindUser}},
		Capability: "github.pr.merge", Environment: "staging", Privileged: true,
	})
	if err != nil || len(decision.Delegations) != 1 || decision.Delegations[0] != clockGrant {
		t.Errorf("clock: at %s the grant expiring %s: decision %+v err %v, want allowed on it", at.Format(time.RFC3339Nano),
			x.Add(time.Microsecond).Format(time.RFC3339Nano), decision, err)
	}
}
