//go:build integration

package policyadvisor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Postgres 18.6 integration: the advisor against the real decision log (rows written the way
// the Tool Gateway writes them: decisionlog.InsertTx next to its agp.tool.invoke audit row),
// the real delegations and approval requests tables, forced RLS, the tenancy_app role, and the
// real Policy Studio draft store. The embedded runner applies governance 0020.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin, app *sql.DB
	container  testcontainers.Container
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

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	random := func() (string, error) {
		buf := make([]byte, 18)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		return hex.EncodeToString(buf), nil
	}
	password, err := random()
	if err != nil {
		return nil, err
	}
	appPassword, err := random()
	if err != nil {
		return nil, err
	}
	// A name of its own: other agents run Postgres containers on the same Docker.
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "d16c-advisor-pg-" + password[:8], Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "advisor"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
	fx := &pgFixture{container: container}
	if err != nil {
		return fx, err
	}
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "advisor")); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for err = fx.admin.PingContext(ctx); err != nil && time.Now().Before(deadline); err = fx.admin.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE advisor TO tenancy_app"} {
		if _, err = fx.admin.ExecContext(ctx, stmt); err != nil {
			return fx, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "advisor")); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

// ---- people ----------------------------------------------------------------------------------

const (
	operator1 = "01900000-0000-7000-8000-0000000000c1"
	admin1    = "01900000-0000-7000-8000-0000000000c3"
	auditor1  = "01900000-0000-7000-8000-0000000000c4"
	owner1    = "01900000-0000-7000-8000-0000000000c5"
	reviewer1 = "01900000-0000-7000-8000-0000000000c6"
	sponsor1  = "01900000-0000-7000-8000-0000000000c8"
	requestID = "01900000-0000-7000-8000-0000000000f1"
	traceID   = "0af7651916cd43dd8448eb211c80319c"
	spanID    = "b7ad6b7169203331"
	bundle    = "demo-authz-v1@sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

type actorSpec struct {
	tenant, role, principal string
	kind                    platformv1.PrincipalTypeV1
}

func human(tenant, role, principal string) actorSpec {
	return actorSpec{tenant: tenant, role: role, principal: principal, kind: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}
}

func operator(tenant string) actorSpec { return human(tenant, "operator", operator1) }
func auditor(tenant string) actorSpec  { return human(tenant, "auditor", auditor1) }
func approver(tenant string) actorSpec { return human(tenant, "change-approver", auditor1) }

var keySeq int

// as binds the tenant and the caller for the advisor, the studio and the maker-checker module,
// the way the control-API bridge does from one verified identity.
func as(t testing.TB, a actorSpec) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), a.tenant)
	if err != nil {
		t.Fatal(err)
	}
	keySeq++
	key := fmt.Sprintf("it-%d-%d", time.Now().UnixNano(), keySeq)
	ctx = sod.WithActor(ctx, sod.Actor{PrincipalID: a.principal, Role: a.role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: key, Environment: "local"})
	ctx = policystudio.WithActor(ctx, policystudio.Actor{PrincipalID: a.principal, Role: a.role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: key, Environment: "local", PrincipalType: a.kind})
	return WithActor(ctx, Actor{PrincipalID: a.principal, Role: a.role, RequestID: requestID, TraceID: traceID, PrincipalType: a.kind})
}

func on(context.Context) bool  { return true }
func off(context.Context) bool { return false }

// ---- the world of one test -------------------------------------------------------------------

// world is one tenant with a clock the test moves. now is noon UTC of the day before the test
// runs, so every seeded time is in the past and "a day" is a whole UTC date.
type world struct {
	t       *testing.T
	fx      *pgFixture
	tenant  string
	mu      sync.Mutex
	now     time.Time
	advisor *Service
	handler http.Handler
	studio  http.Handler
	drafts  *policystudio.Service
	// signer is the policy signing key of this world's publisher; verifier is its public half,
	// which the draft store needs to start a draft from the current version.
	signer   *policyversion.Signer
	verifier *policyversion.Verifier
	// changes and proposer are the maker-checker module and a studio that files change requests
	// with it, built by the first call of proposed.
	changes  *sod.Service
	proposer http.Handler
}

func newID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newWorld(t *testing.T, opts ...Option) *world {
	t.Helper()
	w := &world{t: t, fx: mustFixture(t), tenant: newID(t), now: time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if w.signer, err = policyversion.NewSigner(key); err != nil {
		t.Fatal(err)
	}
	if w.verifier, err = policyversion.NewVerifier(w.signer.Public()); err != nil {
		t.Fatal(err)
	}
	w.drafts = policystudio.NewService(w.fx.app, policystudio.WithPack(on), policystudio.WithSandbox(policy.TemplateSandbox{}), policystudio.WithClock(w.clock),
		policystudio.WithVerifier(w.verifier))
	w.studio = policystudio.NewHandler(w.drafts)
	// Most tests run back to back on a frozen clock: the "run now" throttle is off unless a test
	// turns it on (TestRunNowIsThrottledAndAudited).
	w.advisor = NewService(w.fx.app, append([]Option{WithPack(on), WithClock(w.clock), WithDrafts(w.drafts), WithRunInterval(0)}, opts...)...)
	w.handler = NewHandler(w.advisor)
	return w
}

// sibling is another tenant on the same clock and services.
func (w *world) sibling() *world {
	return &world{t: w.t, fx: w.fx, tenant: newID(w.t), now: w.now, advisor: w.advisor, handler: w.handler, studio: w.studio, drafts: w.drafts,
		signer: w.signer, verifier: w.verifier}
}

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

// ago is a time before the world's now.
func (w *world) ago(d time.Duration) time.Time { return w.clock().Add(-d) }

func (w *world) appTx(fn func(context.Context, *sql.Tx) error) error {
	ctx, err := tenancy.WithTenant(context.Background(), w.tenant)
	if err != nil {
		return err
	}
	tx, err := w.fx.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// agent registers an agent and returns its id.
func (w *world) agent(name string) string {
	w.t.Helper()
	id := newID(w.t)
	if _, err := w.fx.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,'hosted','hosted','enforce','required',$4,true,now(),now(),$5)`, id, w.tenant, name, sponsor1, "seed-agent-"+id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// tool registers a capability in the tenant's tool registry, as a live tool.
func (w *world) tool(name string) string {
	w.t.Helper()
	id := newID(w.t)
	if _, err := w.fx.admin.Exec(`INSERT INTO tools (id, tenant_id, name, description, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,'seeded',now(),now(),$4)`, id, w.tenant, name, "seed-tool-"+id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// run registers a version and a run of an agent and returns the run's id.
func (w *world) agentRun(agentID string) string {
	w.t.Helper()
	version, run := newID(w.t), newID(w.t)
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err := w.fx.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ($1,$2,$3,1,$4,$4,now(),$5)`, version, w.tenant, agentID, digest, "seed-version-"+version); err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.fx.admin.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
		VALUES ($1,$2,$3,'support','local','running',now(),$4)`, run, w.tenant, version, "seed-run-"+run); err != nil {
		w.t.Fatal(err)
	}
	return run
}

// decide records one decision exactly as the gateway does: the agp.tool.invoke audit row and
// the decision row in one tenant-bound transaction of the application role.
func (w *world) decide(at time.Time, e decisionlog.Entry) string {
	w.t.Helper()
	if e.Environment == "" {
		e.Environment = "local"
	}
	if e.PrincipalType == "" {
		e.PrincipalType = decisionlog.PrincipalUser
		if e.AgentID != "" {
			e.PrincipalType = decisionlog.PrincipalAgent
		}
	}
	e.ToolVersion, e.PolicyBundle = 1, bundle
	var id string
	err := w.appTx(func(ctx context.Context, tx *sql.Tx) error {
		written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "principal:" + strings.Repeat("ab", 32),
			Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: e.Outcome, RequestID: newID(w.t), TraceID: traceID, PolicyBundle: bundle,
			Payload: json.RawMessage(`{"reason":"recorded"}`)})
		if err != nil {
			return err
		}
		e.AuditEventID, e.OccurredAt, e.RequestID, e.TraceID = written.ID, written.OccurredAt, written.RequestID, written.TraceID
		id, err = decisionlog.InsertTx(ctx, tx, e)
		return err
	})
	if err != nil {
		w.t.Fatalf("decide %s/%s: %v", e.Outcome, e.Reason, err)
	}
	return id
}

// held is the hold itself: the risk gate refused the call until a person approves it.
func (w *world) held(agentID, capability string, at time.Time) string {
	score := 85
	return w.decide(at, decisionlog.Entry{Outcome: decisionlog.OutcomeDenied, Stage: "risk", Reason: HoldReason, Capability: capability, AgentID: agentID,
		RiskScore: &score, RiskDecision: "approve"})
}

// approved is one call a person approved: the hold, then the call the approval released a
// second later. It returns the released call's decision id.
func (w *world) approved(agentID, capability string, at time.Time) string {
	w.held(agentID, capability, at)
	return w.decide(at.Add(time.Second), decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "approval", Reason: "policy_allow",
		Reasons: []string{"capability_allowed"}, Capability: capability, AgentID: agentID, ApprovalID: newID(w.t)})
}

func (w *world) allowed(agentID, capability string, at time.Time) string {
	return w.decide(at, decisionlog.Entry{Outcome: decisionlog.OutcomeAllowed, Stage: "policy", Reason: "policy_allow", Reasons: []string{"capability_allowed"},
		Capability: capability, AgentID: agentID})
}

func (w *world) denied(agentID, capability, stage, reason string, at time.Time) string {
	return w.decide(at, decisionlog.Entry{Outcome: decisionlog.OutcomeDenied, Stage: stage, Reason: reason, Capability: capability, AgentID: agentID})
}

// grant is a delegation row as the delegations module stores it.
type grant struct {
	grantee      string
	capabilities []string
	created      time.Time
	notBefore    time.Time
	expires      time.Time
	revoked      bool
}

func (w *world) grant(g grant) string {
	w.t.Helper()
	id := newID(w.t)
	if g.notBefore.IsZero() {
		g.notBefore = g.created
	}
	if g.expires.IsZero() {
		g.expires = w.clock().Add(30 * 24 * time.Hour)
	}
	state, revokedAt := "active", any(nil)
	if g.revoked {
		state, revokedAt = "revoked", w.ago(time.Hour)
	}
	if _, err := w.fx.admin.Exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities, environments,
		not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, revoked_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,ARRAY['local'],$6,$7,1,$8,$9,$10,$11,$12)`, id, w.tenant, operator1, g.grantee, pq.Array(g.capabilities),
		g.notBefore, g.expires, sponsor1, state, g.created, revokedAt, "seed-grant-"+id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// approvalRequest is an approval request a person decided (denied) or let expire.
func (w *world) approvalRequest(requester, runID, capability, state string, decided time.Time) {
	w.t.Helper()
	id := newID(w.t)
	var decider any
	if state == "denied" || state == "approved" {
		decider = auditor1
	}
	if _, err := w.fx.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, state, requester_principal_id, decider_principal_id, created_at, expires_at, decided_at,
		idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,1,'tool',$5,'local',$6,$7,85,$8,$9,$10,$11,$12,$13,$14,$7)`, id, w.tenant, runID, capability, newID(w.t),
		"tenants/"+w.tenant+"/hitl/approvals/"+id, strings.Repeat("c", 64), state, requester, decider, decided.Add(-time.Minute),
		decided.Add(time.Hour), decided, "seed-approval-"+id); err != nil {
		w.t.Fatal(err)
	}
}

// ---- calls -----------------------------------------------------------------------------------

type response struct {
	code int
	raw  string
	body map[string]any
}

func (r response) details() string { return fmt.Sprint(r.body["details"]) }

func serve(h http.Handler, ctx context.Context, method, path, body string) response {
	r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	out := response{code: rec.Code, raw: rec.Body.String()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (w *world) call(a actorSpec, method, path, body string) response {
	w.t.Helper()
	return serve(w.handler, as(w.t, a), method, path, body)
}

func (w *world) must(a actorSpec, want int, method, path, body string) response {
	w.t.Helper()
	got := w.call(a, method, path, body)
	if got.code != want {
		w.t.Fatalf("%s %s = %d %s, want %d", method, path, got.code, got.raw, want)
	}
	return got
}

// tick is one periodic run of the tenant, as the runner in control-api makes it.
func (w *world) tick() bool {
	w.t.Helper()
	ran, _ := w.pass()
	return ran
}

// pass is tick with what the run reports as kept back by its limits.
func (w *world) pass() (bool, int) {
	w.t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), w.tenant)
	if err != nil {
		w.t.Fatal(err)
	}
	ran, left, err := w.advisor.RunTenant(ctx)
	if err != nil {
		w.t.Fatalf("run: %v", err)
	}
	return ran, left
}

// proposals lists the tenant's proposals of one status through the route.
func (w *world) proposals(status string) []Proposal {
	w.t.Helper()
	got := w.must(auditor(w.tenant), http.StatusOK, "GET", "/v1/policy/advisor/proposals?limit=200&status="+status, "")
	var page Page
	dec := json.NewDecoder(strings.NewReader(got.raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&page); err != nil {
		w.t.Fatalf("list: %v in %s", err, got.raw)
	}
	return page.Items
}

// ofRule lists the tenant's open proposals of one rule through the route's own filter.
func (w *world) ofRule(rule string) []Proposal {
	w.t.Helper()
	got := w.must(auditor(w.tenant), http.StatusOK, "GET", "/v1/policy/advisor/proposals?limit=200&rule="+rule, "")
	var page Page
	if err := json.Unmarshal([]byte(got.raw), &page); err != nil {
		w.t.Fatal(err)
	}
	return page.Items
}

// open runs the tenant and returns its open proposals.
func (w *world) open() []Proposal {
	w.t.Helper()
	if !w.tick() {
		w.t.Fatal("the tenant was not run")
	}
	return w.proposals(StatusOpen)
}

// only requires exactly one open proposal after a run and returns it.
func (w *world) only() Proposal {
	w.t.Helper()
	items := w.open()
	if len(items) != 1 {
		w.t.Fatalf("open proposals = %d, want 1: %+v", len(items), items)
	}
	return items[0]
}

func (w *world) count(query string, args ...any) int {
	w.t.Helper()
	var n int
	if err := w.fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func params(t testing.TB, p Proposal) map[string]any {
	t.Helper()
	out, ok := p.Action.Params.(map[string]any)
	if !ok {
		t.Fatalf("params of %s are %T", p.ID, p.Action.Params)
	}
	return out
}

var uuidShape = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// audits reads the tenant's audit rows of one action; none may carry an id.
func (w *world) audits(action string) []map[string]string {
	w.t.Helper()
	rows, err := w.fx.admin.Query(`SELECT outcome, actor, resource, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence`,
		w.tenant, action)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var outcome, actor, resource, payload string
		if err = rows.Scan(&outcome, &actor, &resource, &payload); err != nil {
			w.t.Fatal(err)
		}
		if uuidShape.MatchString(payload) || uuidShape.MatchString(actor) || uuidShape.MatchString(resource) {
			w.t.Fatalf("audit row %s carries an id: %s %s %s", action, actor, resource, payload)
		}
		m := map[string]string{}
		if err = json.Unmarshal([]byte(payload), &m); err != nil {
			w.t.Fatal(err)
		}
		m["_outcome"], m["_actor"], m["_resource"] = outcome, actor, resource
		out = append(out, m)
	}
	return out
}

// draft reads a draft through the studio's own route.
func (w *world) draft(id string) map[string]any {
	w.t.Helper()
	got := serve(w.studio, as(w.t, operator(w.tenant)), "GET", "/v1/policy/drafts/"+id, "")
	if got.code != http.StatusOK {
		w.t.Fatalf("draft %s = %d %s", id, got.code, got.raw)
	}
	return got.body
}

// overlay is a draft's overlay as canonical JSON text.
func (w *world) overlay(id string) string {
	w.t.Helper()
	raw, err := json.Marshal(w.draft(id)["overlay"])
	if err != nil {
		w.t.Fatal(err)
	}
	canonical, err := policyversion.CanonicalJSON(raw)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(canonical)
}

// ---- the maker-checker module, to publish a version ------------------------------------------

type fakeWorkflows struct{}

func (fakeWorkflows) StartChange(context.Context, string, string, time.Duration) error { return nil }
func (fakeWorkflows) SignalChange(context.Context, string, string, string) error       { return nil }

type memObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (m *memObjects) Put(ref object.ObjectRef, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	m.objects[ref.Key] = append([]byte(nil), body...)
	return nil
}

func (m *memObjects) Get(_ string, key string) (object.ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	body, ok := m.objects[key]
	if !ok {
		return object.ObjectRef{}, nil, errors.New("missing")
	}
	return object.ObjectRef{Key: key}, body, nil
}

// publish takes an overlay through the studio's whole lifecycle (draft, test run, proposal,
// the change-approver's approval, the signed version) and returns the published draft's id.
func (w *world) publish(overlay string) string {
	w.t.Helper()
	id, approve := w.proposed(overlay)
	approve()
	return id
}

// proposed takes an overlay as far as a proposed draft (draft, test run, proposal) and returns
// the draft's id and what approves and publishes it.
func (w *world) proposed(overlay string) (string, func()) {
	t := w.t
	t.Helper()
	if w.changes == nil {
		source, err := os.ReadFile("../../../../../policies/governance/maker_checker.rego")
		if err != nil {
			t.Fatal(err)
		}
		makerChecker, err := sod.NewPolicy(string(source), sod.DefaultCapConfig())
		if err != nil {
			t.Fatal(err)
		}
		w.changes = sod.NewService(w.fx.app, sod.WithPack(on), sod.WithObjects(&memObjects{}), sod.WithWorkflows(fakeWorkflows{}), sod.WithPolicy(makerChecker),
			sod.WithCapConfig(sod.DefaultCapConfig()), sod.WithClock(w.clock),
			sod.WithOverlayPublisher(policystudio.NewPublisher(policystudio.WithPublisherPack(on), policystudio.WithSigner(w.signer))))
		w.proposer = policystudio.NewHandler(policystudio.NewService(w.fx.app, policystudio.WithPack(on), policystudio.WithSandbox(policy.TemplateSandbox{}),
			policystudio.WithChangeRequests(w.changes), policystudio.WithVerifier(w.verifier), policystudio.WithClock(w.clock)))
	}
	studio, changes := w.proposer, w.changes
	step := func(h http.Handler, a actorSpec, want int, method, path, body string) map[string]any {
		t.Helper()
		got := serve(h, as(t, a), method, path, body)
		if got.code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, got.code, got.raw, want)
		}
		return got.body
	}
	op := operator(w.tenant)
	created := step(studio, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	id := created["id"].(string)
	step(studio, op, http.StatusOK, "PUT", "/v1/policy/drafts/"+id, `{"revision":1,"overlay":`+overlay+`,"test_cases":[]}`)
	step(studio, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", "")
	proposed := step(studio, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/propose", "")
	changeID := proposed["change_request_id"].(string)
	return id, func() {
		t.Helper()
		step(sod.NewHandler(changes), approver(w.tenant), http.StatusOK, "POST", "/v1/change-requests/"+changeID+"/approve", "")
		if outcome, err := (sod.WorkflowActivities{Service: changes}).ExecuteChange(context.Background(), w.tenant, changeID); err != nil || outcome != sod.ExecExecuted {
			t.Fatalf("execute = %q %v", outcome, err)
		}
		if state := w.draft(id)["state"]; state != policystudio.StatePublished {
			t.Fatalf("draft after publish is %v", state)
		}
	}
}
