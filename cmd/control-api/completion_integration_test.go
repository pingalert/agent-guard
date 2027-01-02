//go:build integration

// the demo composition completion against PostgreSQL 18.6 and Valkey 9.1.2
// (Testcontainers, newCompFx): the runtime registry drives started agent runs to a terminal
// state, the mock model gateway completes and debits the Valkey budget, login and logout are
// audited, the cost roll-up is served across tenants, missing entitlement rows read enabled only
// with CONTROL_API_PACKS_DEFAULT, and marketplace approvals verify against the configured key.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// withCompletion configures the completion seams and composes them (as newBoot does) before
// compose; the boot cleanup (the runtime consumer) runs before the containers stop.
func withCompletion(t *testing.T, set func(*completionConfig)) func(*deps) {
	return func(d *deps) {
		set(&d.cfg.completion)
		b := &boot{}
		t.Cleanup(b.close)
		if err := d.composeCompletion(b); err != nil {
			t.Fatal(err)
		}
	}
}

func (fx *compFx) countRows(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func runState(t *testing.T, fx *aeFx, run string) string {
	t.Helper()
	got := fx.call(t, http.MethodGet, "/v1/agents/"+fx.agentID+"/runs/"+run, "", sessionA, "", "")
	var body struct {
		State string `json:"state"`
	}
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &body) != nil {
		t.Fatalf("GET run = %d %s", got.code, got.body)
	}
	return body.State
}

func waitRunState(t *testing.T, fx *aeFx, run, want string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		state := runState(t, fx, run)
		if state == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s is %s, want %s", run, state, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func waitMetric(t *testing.T, m *compositionMetrics, name, label, value string, want float64) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for metricValue(t, m, name, label, value) != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s{%s=%q} = %v, want %v", name, label, value, metricValue(t, m, name, label, value), want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRuntimeConsumesStartedRun (F6, F7, F9): with CONTROL_API_RUNTIME=script a started run is
// adopted after commit and reaches succeeded with its end audit row and run.succeeded event; a
// start rolled back after the hook is abandoned; an idempotent replay starts the adapter once.
// (The denied-start case left with the run-start qualification gate,.)
func TestRuntimeConsumesStartedRun(t *testing.T) {
	fx := newRunTaintFx(t, false, withCompletion(t, func(c *completionConfig) { c.runtime, c.runtimeScript = "script", demoScript(t) }))
	if fx.d.runtime == nil {
		t.Fatal("runtime not composed")
	}
	m := fx.d.metrics
	plain := fx.version(t, "runtime-plain", nil)
	t.Run("succeeds", func(t *testing.T) {
		endAudits := fx.audits(t, "agp.agent.run.end")
		got := fx.start(t, plain.id, "rt-succeeds")
		if got.code != http.StatusCreated {
			t.Fatalf("start = %d %s", got.code, got.body)
		}
		run := runID(t, got)
		waitRunState(t, fx, run, "succeeded")
		waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "adopted", 1)
		if n := fx.audits(t, "agp.agent.run.end"); n != endAudits+1 {
			t.Fatalf("agp.agent.run.end audit rows %d, want %d", n, endAudits+1)
		}
		if n := fx.countRows(t, `SELECT count(*) FROM outbox_events WHERE event_type = 'agp.agent.run.succeeded' AND idempotency_key = $1`,
			"runtime/end/succeeded/"+run); n != 1 {
			t.Fatalf("agp.agent.run.succeeded events %d", n)
		}
	})
	t.Run("rolled_back_abandoned", func(t *testing.T) {
		// The hook runs before commit: a start that rolls back after it (a later hook fails) was
		// already enqueued, never becomes visible and is abandoned without reaching the adapter.
		svc := agent.NewService(fx.app, agent.WithPack(func(context.Context) bool { return true }), fx.d.runtimeStartHook(),
			agent.WithRunStartHook(func(context.Context, agent.AgentRun) error { return agent.ErrPrecondition }))
		ctx, err := tenancy.WithTenant(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		ctx = agent.WithActor(ctx, agent.Actor{PrincipalID: principalA, Role: "admin", RequestID: "01900000-0000-7000-8000-0000000ab001",
			TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "rt-rolled-back", Environment: aeEnv})
		if _, err := svc.StartRun(ctx, types.AgentID(fx.agentID), agent.RunInput{AgentVersionID: types.AgentVersionID(plain.id), Purpose: aePurpose,
			Environment: aeEnv}); err == nil {
			t.Fatal("start with a failing later hook committed")
		}
		waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "abandoned", 1)
		if n := fx.countRows(t, `SELECT count(*) FROM agent_runs WHERE idempotency_key = 'rt-rolled-back'`); n != 0 {
			t.Fatalf("rolled-back run persisted (%d)", n)
		}
	})
	t.Run("replay", func(t *testing.T) {
		adopted := metricValue(t, m, "control_api_runtime_handoffs_total", "result", "adopted")
		first := fx.start(t, plain.id, "rt-replay")
		second := fx.start(t, plain.id, "rt-replay")
		if first.code != http.StatusCreated || second.code/100 != 2 || runID(t, first) != runID(t, second) {
			t.Fatalf("replay = %d %s / %d %s", first.code, first.body, second.code, second.body)
		}
		run := runID(t, first)
		waitRunState(t, fx, run, "succeeded")
		waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "adopted", adopted+1)
		if n := fx.countRows(t, `SELECT count(*) FROM outbox_events WHERE event_type = 'agp.agent.run.succeeded' AND idempotency_key = $1`,
			"runtime/end/succeeded/"+run); n != 1 {
			t.Fatalf("replayed run ended %d times", n)
		}
		time.Sleep(200 * time.Millisecond) // a second adoption would be counted by now
		if got := metricValue(t, m, "control_api_runtime_handoffs_total", "result", "adopted"); got != adopted+1 {
			t.Fatalf("replay adopted %v times", got-adopted)
		}
	})
}

// TestRuntimeUnsetLeavesRunRunning (F5): without CONTROL_API_RUNTIME a started run stays running.
func TestRuntimeUnsetLeavesRunRunning(t *testing.T) {
	fx := newRunTaintFx(t, false)
	if fx.d.runtime != nil {
		t.Fatal("runtime composed with the variable unset")
	}
	v := fx.version(t, "runtime-unset", nil)
	got := fx.start(t, v.id, "rt-unset")
	if got.code != http.StatusCreated {
		t.Fatalf("start = %d %s", got.code, got.body)
	}
	time.Sleep(300 * time.Millisecond) // nothing may move it
	if state := runState(t, fx, runID(t, got)); state != "running" {
		t.Fatalf("run state %s, want running", state)
	}
}

// TestModelGatewayMockCompletion (F15, F16): the mock gateway completes through the mounted
// route and debits the tenant's spend in the Postgres ledger, which Valkey caches; the spend survives a
// lost cache; an exhausted budget is 429 and writes nothing; a tenant without exec.modelgw gets the
// indistinguishable 404.
func TestModelGatewayMockCompletion(t *testing.T) {
	addr, password := startValkey(t)
	fx := newCompFx(t, false, func(d *deps) { d.cfg.valkeyAddr, d.cfg.valkeyPassword = addr, password },
		withCompletion(t, func(c *completionConfig) { c.gatewayMock = true }))
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenantA, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
		t.Fatal(err)
	}
	budgetKey := modelgw.BudgetKey("", tenantA)
	path := "/api/v1/model-gateway/completions"
	// ledger reads tenant A's balance and entry count as the owner.
	ledger := func(t *testing.T) (spent, revision, entries int64) {
		t.Helper()
		if err := fx.admin.QueryRow("SELECT spent_micros, revision FROM model_spend_balances WHERE tenant_id = $1", tenantA).
			Scan(&spent, &revision); err != nil {
			t.Fatalf("tenant A's spend balance: %v", err)
		}
		if err := fx.admin.QueryRow("SELECT count(*) FROM model_spend_ledger WHERE tenant_id = $1", tenantA).Scan(&entries); err != nil {
			t.Fatal(err)
		}
		return spent, revision, entries
	}
	t.Run("ok", func(t *testing.T) {
		got := fx.call(t, http.MethodPost, path, completionBody("mock-echo", "prompts/demo.txt", "it-1"), sessionA, csrfA, "")
		var resp modelgw.ModelResponse
		if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &resp) != nil || !strings.HasPrefix(resp.Output, "mock-echo sha256=") ||
			resp.CostMicros != 12 || strings.Contains(got.body, "hello gateway") {
			t.Fatalf("completion = %d %s", got.code, got.body)
		}
		if spent := fmt.Sprint(valkeyCmd(t, addr, password, "GET", budgetKey)); spent != "12" {
			t.Fatalf("budget %s = %s, want 12", budgetKey, spent)
		}
		if spent, revision, _ := ledger(t); spent != 12 || revision != 2 {
			t.Fatalf("ledger balance = %d at revision %d, want 12 at 2", spent, revision)
		}
	})
	t.Run("valkey_lost", func(t *testing.T) {
		valkeyCmd(t, addr, password, "DEL", budgetKey, modelgw.BudgetRevisionKey("", tenantA))
		got := fx.call(t, http.MethodPost, path, completionBody("mock-echo", "prompts/demo.txt", "it-1b"), sessionA, csrfA, "")
		if got.code != http.StatusOK {
			t.Fatalf("completion after the cache was lost = %d %s", got.code, got.body)
		}
		if spent, revision, _ := ledger(t); spent != 24 || revision != 4 {
			t.Fatalf("ledger balance = %d at revision %d, want 24 at 4", spent, revision)
		}
		if spent := fmt.Sprint(valkeyCmd(t, addr, password, "GET", budgetKey)); spent != "24" {
			t.Fatalf("budget %s = %s, want 24 (rewritten from the ledger)", budgetKey, spent)
		}
	})
	t.Run("budget_exceeded", func(t *testing.T) {
		// An operator correction (P-10): the tenant bound in the same transaction.
		tx, err := fx.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec("SELECT set_config('app.tenant_id', $1, true)", tenantA); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("INSERT INTO model_spend_ledger (tenant_id, id, kind, micros) VALUES ($1, $2, 'correction', 999476)",
			tenantA, "01999999-0000-7000-8000-0000000c0fee"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		got := fx.call(t, http.MethodPost, path, completionBody("mock-echo", "prompts/demo.txt", "it-2"), sessionA, csrfA, "")
		if got.code != http.StatusTooManyRequests {
			t.Fatalf("exhausted budget = %d %s", got.code, got.body)
		}
		if spent, revision, entries := ledger(t); spent != 999500 || revision != 5 || entries != 5 {
			t.Fatalf("ledger after the refusal = %d at revision %d with %d entries, want 999500 at 5 with 5", spent, revision, entries)
		}
	})
	t.Run("pack_off_404", func(t *testing.T) {
		got := fx.call(t, http.MethodPost, path, completionBody("mock-echo", "prompts/demo.txt", "it-3"), sessB, csrfB, "")
		if got.code != http.StatusNotFound {
			t.Fatalf("tenant without exec.modelgw = %d %s", got.code, got.body)
		}
	})
}

// fakeIdP is a minimal identity.LoginAdapter: it echoes the pending nonce for tenant A.
type fakeIdP struct{}

func (fakeIdP) Begin(state, _, _ string) (identity.BeginResult, error) {
	return identity.BeginResult{Location: "https://idp.example/authorize?state=" + url.QueryEscape(state)}, nil
}

func (fakeIdP) Finish(_ context.Context, in identity.FinishInput) (identity.IdentityClaims, error) {
	return identity.IdentityClaims{Issuer: "https://idp.example", Subject: "alice", TenantID: tenantA, Groups: []string{"admins"}, Nonce: in.Nonce}, nil
}

// recordingSessions records the session ids written through it.
type recordingSessions struct {
	identity.SessionStore
	mu  sync.Mutex
	ids []string
}

func (r *recordingSessions) PutSession(ctx context.Context, s identity.Session, ttl time.Duration) error {
	r.mu.Lock()
	r.ids = append(r.ids, s.ID)
	r.mu.Unlock()
	return r.SessionStore.PutSession(ctx, s, ttl)
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// login drives /auth/login and /auth/callback against base and returns the callback response.
func login(t *testing.T, base string) *http.Response {
	t.Helper()
	resp, err := noRedirect.Get(base + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || loc.Query().Get("state") == "" {
		t.Fatalf("login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	cb, err := noRedirect.Get(base + "/auth/callback?code=c-1&state=" + url.QueryEscape(loc.Query().Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	cb.Body.Close()
	return cb
}

func cookieValue(resp *http.Response, name string) string {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// TestLoginLogoutAudited (F19, F20): with a database every login and logout appends one audit
// row whose actor is the tenant/principal digest; the session id and the raw principal are never
// stored; when the audit append fails the login is 503 and the session is deleted.
func TestLoginLogoutAudited(t *testing.T) {
	fx := newCompFx(t, false, func(d *deps) { d.login.OIDC = fakeIdP{} }, withCompletion(t, func(*completionConfig) {}))
	var sid, csrf, principal string
	t.Run("login", func(t *testing.T) {
		before := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'identity.login'`)
		cb := login(t, fx.srv.URL)
		sid, csrf = cookieValue(cb, "ag_session"), cookieValue(cb, "ag_csrf")
		if cb.StatusCode != http.StatusFound || sid == "" || csrf == "" {
			t.Fatalf("callback = %d", cb.StatusCode)
		}
		session, err := fx.d.sessions.GetSession(context.Background(), sid)
		if err != nil {
			t.Fatal(err)
		}
		principal = session.PrincipalID
		sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantA + ":" + principal))
		if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'identity.login' AND tenant_id = $1 AND actor = $2
			AND resource = 'session' AND outcome = 'ok' AND payload_redacted->>'event_type' = 'identity.session.created'`, tenantA,
			"principal:"+hex.EncodeToString(sum[:])); n != 1 {
			t.Fatalf("login audit rows %d, want 1", n)
		}
		if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'identity.login'`); n != before+1 {
			t.Fatalf("login audit rows %d, want %d", n, before+1)
		}
		if got := metricValue(t, fx.d.metrics, "control_api_identity_audit_total", "result", "ok"); got < 1 {
			t.Fatalf("identity audit ok counted %v", got)
		}
	})
	t.Run("logout", func(t *testing.T) {
		r, err := http.NewRequest(http.MethodPost, fx.srv.URL+"/auth/logout", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sid})
		r.Header.Set(csrfHeader, csrf)
		r.Header.Set("Idempotency-Key", "logout-"+sid[:8])
		resp, err := noRedirect.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("logout = %d", resp.StatusCode)
		}
		if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'identity.logout' AND tenant_id = $1
			AND payload_redacted->>'event_type' = 'identity.session.revoked'`, tenantA); n != 1 {
			t.Fatalf("logout audit rows %d, want 1", n)
		}
	})
	t.Run("no_session_id", func(t *testing.T) {
		for _, secret := range []string{sid, principal, "logout-" + sid[:8]} {
			if n := fx.countRows(t, `SELECT count(*) FROM audit_events e WHERE e.action LIKE 'identity.%' AND position($1 in e::text) > 0`, secret); n != 0 {
				t.Fatalf("an identity audit row stores %q", secret)
			}
		}
	})
	t.Run("audit_down", func(t *testing.T) {
		bad, err := sql.Open("postgres", "postgres://tenancy_app:unused@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
		if err != nil {
			t.Fatal(err)
		}
		defer bad.Close()
		store := &recordingSessions{SessionStore: fx.d.sessions}
		srv := httptest.NewServer(identity.NewHandler(identity.Config{IssuerName: "agent-guard", PublicBase: func() string { return "" }},
			identity.Deps{OIDC: fakeIdP{}, Store: store, Audit: identityAuditSink{db: bad}}))
		defer srv.Close()
		cb := login(t, srv.URL)
		if cb.StatusCode != http.StatusServiceUnavailable || cookieValue(cb, "ag_session") != "" {
			t.Fatalf("login with the audit down = %d", cb.StatusCode)
		}
		store.mu.Lock()
		ids := append([]string(nil), store.ids...)
		store.mu.Unlock()
		if len(ids) == 0 {
			t.Fatal("no session was minted")
		}
		for _, id := range ids {
			if _, err := fx.d.sessions.GetSession(context.Background(), id); err == nil {
				t.Fatal("session kept after the audit append failed")
			}
		}
	})
}

func recordCost(t *testing.T, db *sql.DB, tenant, agentID, run string, micros int64, key string) {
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
	if _, err = (sre.Store{}).RecordCost(ctx, tx, tenant, agentID, run, micros, time.Now().UTC(), key); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestCostRollupMounted (F22): the mounted roll-up answers 200 for the tenant's own run, 401
// without a session, 403 for a reviewer, 404 with agp.sre off and 404 for another tenant's run.
func TestCostRollupMounted(t *testing.T) {
	fx := newCompFx(t, false)
	const (
		agentA, runA = "01900000-0000-7000-8000-00000000c5a1", "01900000-0000-7000-8000-00000000e5a1"
		agentB, runB = "01900000-0000-7000-8000-00000000c5b1", "01900000-0000-7000-8000-00000000e5b1"
	)
	recordCost(t, fx.app, tenantA, agentA, runA, 700, "it-cost-a1")
	recordCost(t, fx.app, tenantA, agentA, runA, 34, "it-cost-a2")
	recordCost(t, fx.app, tenantB, agentB, runB, 5, "it-cost-b1")
	pathA, pathB := "/v1/sre/cost-rollups/"+runA, "/v1/sre/cost-rollups/"+runB
	t.Run("ok", func(t *testing.T) {
		got := fx.call(t, http.MethodGet, pathA, "", sessionA, "", "")
		want := `{"org_id":"` + tenantA + `","agent_id":"` + agentA + `","run_id":"` + runA + `","micros":734}`
		if got.code != http.StatusOK || strings.TrimSpace(got.body) != want {
			t.Fatalf("roll-up = %d %s, want %s", got.code, got.body, want)
		}
	})
	t.Run("unauthenticated_401", func(t *testing.T) {
		if got := fx.call(t, http.MethodGet, pathA, "", "", "", ""); got.code != http.StatusUnauthorized {
			t.Fatalf("no session = %d", got.code)
		}
	})
	t.Run("reviewer_403", func(t *testing.T) {
		if got := fx.call(t, http.MethodGet, pathA, "", sessReviewer, "", ""); got.code != http.StatusForbidden {
			t.Fatalf("reviewer = %d %s", got.code, got.body)
		}
	})
	t.Run("pack_off_404", func(t *testing.T) {
		if got := fx.call(t, http.MethodGet, pathB, "", sessB, "", ""); got.code != http.StatusNotFound {
			t.Fatalf("agp.sre off = %d %s", got.code, got.body)
		}
	})
	t.Run("foreign_run_404", func(t *testing.T) {
		enablePacks(t, fx.admin, tenantB, sre.Pack)
		absent := fx.call(t, http.MethodGet, "/v1/sre/cost-rollups/01900000-0000-7000-8000-00000000e5ff", "", sessB, "", "")
		foreign := fx.call(t, http.MethodGet, pathA, "", sessB, "", "")
		if foreign.code != http.StatusNotFound || absent.code != http.StatusNotFound || stripID(foreign.body) != stripID(absent.body) {
			t.Fatalf("foreign run = %d %s; unknown = %d %s", foreign.code, foreign.body, absent.code, absent.body)
		}
		if got := fx.call(t, http.MethodGet, pathB, "", sessB, "", ""); got.code != http.StatusOK {
			t.Fatalf("own run of tenant B = %d %s", got.code, got.body)
		}
	})
}

// recompose builds a second composition over fx's database and sessions (fresh metrics).
func (fx *compFx) recompose(t *testing.T) *compFx {
	t.Helper()
	d := &deps{cfg: fx.d.cfg, db: fx.app, objects: fx.d.objects, ents: entitlement.NewPostgres(fx.app, nil, nil, fx.d.install),
		install: fx.d.install, resolved: fx.d.resolved, sessions: fx.d.sessions, roles: fx.d.roles, policies: fx.d.policies, risk: fx.d.risk,
		metrics: newCompositionMetrics()}
	d.cfg.completion = completionConfig{}
	comp, err := compose(d)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(comp.handler)
	t.Cleanup(srv.Close)
	return &compFx{admin: fx.admin, app: fx.app, srv: srv, d: d, objects: fx.objects}
}

func getWith(t *testing.T, base, path, session string) int {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestPacksDefaultMounted (F2, F3): tenant B has no entitlement rows: with the flag a pack-gated
// route answers 200, without it 404; an explicit off row stays 404 with the flag.
func TestPacksDefaultMounted(t *testing.T) {
	fx := newCompFx(t, false, withCompletion(t, func(c *completionConfig) { c.packsDefault = true }))
	unset := fx.recompose(t)
	path := autonomy.Route
	if code := getWith(t, fx.srv.URL, path, sessB); code != http.StatusOK {
		t.Fatalf("flag on, missing row = %d", code)
	}
	if code := getWith(t, unset.srv.URL, path, sessB); code != http.StatusNotFound {
		t.Fatalf("flag unset, missing row = %d", code)
	}
	if _, err := fx.admin.Exec(`INSERT INTO entitlements (tenant_id, pack_id, state) VALUES ($1,$2,'off')`, tenantB, string(autonomy.PackID)); err != nil {
		t.Fatal(err)
	}
	if code := getWith(t, fx.srv.URL, path, sessB); code != http.StatusNotFound {
		t.Fatalf("flag on, explicit off row = %d", code)
	}
}

func signStatement(t *testing.T, key *ecdsa.PrivateKey, listing marketplace.Listing) string {
	t.Helper()
	sum := sha256.Sum256(marketplace.Statement(listing))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// TestMarketplaceApprovalVerified (F32): a listing signed with the configured key is approved;
// another key under the same id is refused 412; with no verifier configured every approval is
// 412 untrusted key.
func TestMarketplaceApprovalVerified(t *testing.T) {
	trusted, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&trusted.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "demo-2026"
	ring, err := marketplace.NewKeyRing(map[string]string{keyID: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	fx := newCompFx(t, false, func(d *deps) { d.cfg.completion.marketplaceKeys, d.cfg.completion.marketplaceKeyID = ring, keyID })
	created := fx.call(t, http.MethodPost, "/v1/agents", `{"name":"listed-agent","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"`+principalA+`"}`,
		sessionA, csrfA, "mk-agent")
	var a struct {
		ID string `json:"id"`
	}
	if created.code != http.StatusCreated || json.Unmarshal([]byte(created.body), &a) != nil {
		t.Fatalf("agent = %d %s", created.code, created.body)
	}
	// The marketplace's own SPDX fixture (an approval needs an SBOM).
	var sbomFixture struct {
		SBOMBase64 string `json:"sbom_base64"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "modules", "governance", "marketplace", "testdata", "clone-version-pin.json"))
	if err != nil || json.Unmarshal(raw, &sbomFixture) != nil || sbomFixture.SBOMBase64 == "" {
		t.Fatalf("sbom fixture: %v", err)
	}
	listing := func(label string) marketplace.Listing {
		t.Helper()
		v := fx.call(t, http.MethodPost, "/v1/agents/"+a.ID+"/versions", `{"artifact_digest":"`+aeDigest("mk/"+label+"/a")+`","config_digest":"`+aeDigest("mk/"+label+"/c")+`"}`,
			sessionA, csrfA, "mk-version-"+label)
		var version struct {
			ID string `json:"id"`
		}
		if v.code != http.StatusCreated || json.Unmarshal([]byte(v.body), &version) != nil {
			t.Fatalf("version = %d %s", v.code, v.body)
		}
		l := fx.call(t, http.MethodPost, "/v1/marketplace/listings", `{"agent_id":"`+a.ID+`","agent_version_id":"`+version.ID+`","sbom":"`+sbomFixture.SBOMBase64+`"}`, sessionA, csrfA, "mk-listing-"+label)
		var out marketplace.Listing
		if l.code != http.StatusCreated || json.Unmarshal([]byte(l.body), &out) != nil {
			t.Fatalf("listing = %d %s", l.code, l.body)
		}
		return out
	}
	approve := func(via *compFx, l marketplace.Listing, sig, label string) itResp {
		t.Helper()
		body := `{"signature":"` + sig + `","signing_key_id":"` + keyID + `"}`
		return via.call(t, http.MethodPost, "/v1/marketplace/listings/"+l.ID+"/approve", body, sessionA, csrfA, "mk-approve-"+label)
	}
	t.Run("approved", func(t *testing.T) {
		l := listing("ok")
		got := approve(fx, l, signStatement(t, trusted, l), "ok")
		if got.code != http.StatusOK || !strings.Contains(got.body, `"state":"approved"`) {
			t.Fatalf("approve = %d %s", got.code, got.body)
		}
	})
	t.Run("other_key_412", func(t *testing.T) {
		l := listing("other")
		if got := approve(fx, l, signStatement(t, other, l), "other"); got.code != http.StatusPreconditionFailed ||
			!strings.Contains(got.body, "signature verification failed") {
			t.Fatalf("approve with another key = %d %s", got.code, got.body)
		}
	})
	t.Run("unset_412", func(t *testing.T) {
		unset := fx.recompose(t)
		l := listing("unset")
		got := approve(unset, l, signStatement(t, trusted, l), "unset")
		if got.code != http.StatusPreconditionFailed || !strings.Contains(got.body, "not trusted") {
			t.Fatalf("approve without a verifier = %d %s", got.code, got.body)
		}
	})
}
