//go:build integration

package sod

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Postgres 18.6 integration (plan command 7): the maker-checker service against the real
// store, forced RLS and the tenancy_app role. The embedded runner applies registered
// governance 0016; SQL mutants edit both canonical and embedded copies.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantB   = "01900000-0000-7000-8000-0000000000b1"
	operator1 = "01900000-0000-7000-8000-0000000000c1"
	operator2 = "01900000-0000-7000-8000-0000000000c2"
	admin1    = "01900000-0000-7000-8000-0000000000c3"
	auditor1  = "01900000-0000-7000-8000-0000000000c4"
	secLead1  = "01900000-0000-7000-8000-0000000000c5"
	approver1 = "01900000-0000-7000-8000-0000000000c6"
)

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
	password, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, err := randomHex(18)
	if err != nil {
		return nil, err
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "sod"},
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "sod")); err != nil {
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE sod TO tenancy_app"} {
		if _, err = fx.admin.ExecContext(ctx, stmt); err != nil {
			return fx, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "sod")); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

// ---- helpers -------------------------------------------------------------------------------

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
}

var keySeq struct {
	sync.Mutex
	n int
}

func nextKey() string {
	keySeq.Lock()
	defer keySeq.Unlock()
	keySeq.n++
	return fmt.Sprintf("it-key-%d-%d", time.Now().UnixNano(), keySeq.n)
}

func as(t *testing.T, tenant, role, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: nextKey(), Environment: "local"})
}

type harness struct {
	svc     *Service
	objects *memObjects
	flows   *fakeWorkflows
	clock   *clock
	handler http.Handler
}

func newHarness(t *testing.T, fx *pgFixture, opts ...Option) *harness {
	t.Helper()
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{objects: &memObjects{}, flows: &fakeWorkflows{}, clock: &clock{now: time.Now().UTC().Truncate(time.Microsecond)}}
	base := []Option{WithPack(func(context.Context) bool { return true }), WithObjects(h.objects), WithWorkflows(h.flows),
		WithPolicy(policy), WithCapConfig(DefaultCapConfig()), WithClock(h.clock.Now)}
	h.svc = NewService(fx.app, append(base, opts...)...)
	h.handler = NewHandler(h.svc)
	return h
}

func (h *harness) do(t *testing.T, ctx context.Context, method, path, body string) (int, map[string]any) {
	t.Helper()
	code, raw := call(t, h.handler, ctx, method, path, body)
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return code, out
}

func (h *harness) create(t *testing.T, tenant, role, maker string, kind Kind, payload map[string]any, extra string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": kind, "payload": payload})
	raw := string(body)
	if extra != "" {
		raw = strings.TrimSuffix(raw, "}") + "," + extra + "}"
	}
	code, out := h.do(t, as(t, tenant, role, maker), http.MethodPost, "/v1/change-requests", raw)
	if code != http.StatusCreated {
		t.Fatalf("create %s by %s = %d %v", kind, role, code, out)
	}
	return out["id"].(string)
}

func (h *harness) decide(t *testing.T, tenant, role, principal, id, verb string) (int, map[string]any) {
	t.Helper()
	return h.do(t, as(t, tenant, role, principal), http.MethodPost, "/v1/change-requests/"+id+"/"+verb, "")
}

func auditRows(t *testing.T, fx *pgFixture, tenant, action string) []map[string]any {
	t.Helper()
	rows, err := fx.admin.Query(`SELECT outcome, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence`, tenant, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var outcome, payload string
		if err = rows.Scan(&outcome, &payload); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		_ = json.Unmarshal([]byte(payload), &m)
		m["_outcome"] = outcome
		out = append(out, m)
	}
	return out
}

// ---- tests ---------------------------------------------------------------------------------

// TestIndependentApprovalPolicyQualifyKillRecoveryAuditorVisible (plan command 7): a policy
// change and a kill recovery each need an independent checker (the qualification override
// half left with the data plane);
// self-approval and conflicting roles are refused and audited; the approved change runs
// through the target's public contract only; an auditor sees every request, its maker and
// checker, its evidence object and the audit trail.
func TestIndependentApprovalPolicyQualifyKillRecoveryAuditorVisible(t *testing.T) {
	fx := mustFixture(t)
	var mu sync.Mutex
	var targetCalls []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		targetCalls = append(targetCalls, r.Method+" "+r.URL.Path+" key="+r.Header.Get("Idempotency-Key")+" auth="+r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	authorize := func(r *http.Request) error { r.Header.Set("Authorization", "Bearer workload"); return nil }
	killExec, err := NewHTTPExecutor(KindKillRecovery, target.URL, target.Client(), authorize)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, fx, WithExecutor(KindKillRecovery, killExec))
	acts := WorkflowActivities{Service: h.svc}
	tenant := tenantA

	// 1. Policy change: tool high_consequence (the source (i) value tool-gw reads).
	policyID := h.create(t, tenant, "operator", operator1, KindPolicyChange, map[string]any{"target": "tool_high_consequence",
		"tool_name": "dataset.purge", "tool_version": 3, "high_consequence": true}, "")
	if code, out := h.decide(t, tenant, "change-approver", operator1, policyID, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "[self_approval]" {
		t.Fatalf("maker approving as change-approver = %d %v, want 403 self_approval", code, out)
	}
	if code, out := h.decide(t, tenant, "operator", operator2, policyID, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "[conflicting_roles]" {
		t.Fatalf("second operator approving = %d %v, want 403 conflicting_roles", code, out)
	}
	if code, out := h.decide(t, tenant, "change-approver", auditor1, policyID, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("independent change-approver approve = %d %v", code, out)
	}
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, policyID); err != nil || outcome != ExecExecuted {
		t.Fatalf("execute policy change = %q %v", outcome, err)
	}
	source := NewConsequenceSource(fx.app)
	if !source.HighConsequence(context.Background(), tenant, "dataset.purge", 3) {
		t.Fatal("approved high_consequence=true not read back")
	}
	offID := h.create(t, tenant, "admin", admin1, KindPolicyChange, map[string]any{"target": "tool_high_consequence",
		"tool_name": "dataset.purge", "tool_version": 3, "high_consequence": false}, "")
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, offID, "approve"); code != http.StatusOK {
		t.Fatalf("second policy change approve = %d", code)
	}
	if _, err := acts.ExecuteChange(context.Background(), tenant, offID); err != nil {
		t.Fatal(err)
	}
	if source.HighConsequence(context.Background(), tenant, "dataset.purge", 3) {
		t.Fatal("approved high_consequence=false not read back")
	}
	if !source.HighConsequence(context.Background(), tenant, "dataset.purge", 4) || !source.HighConsequence(context.Background(), tenantB, "dataset.purge", 3) {
		t.Fatal("a registry miss (other version, other tenant) must be high consequence")
	}

	// 2. Kill recovery through the P3 public kill recovery API.
	killID, agentVersion := "01900000-0000-7000-8000-0000000000d3", "01900000-0000-7000-8000-0000000000d2"
	recoveryID := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": killID, "scope": "agent", "scope_id": agentVersion}, "")
	if code, _ := h.decide(t, tenant, "operator", operator1, recoveryID, "approve"); code != http.StatusForbidden {
		t.Fatalf("kill recovery self-approval = %d", code)
	}
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, recoveryID, "approve"); code != http.StatusOK {
		t.Fatalf("kill recovery approve = %d", code)
	}
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, recoveryID); err != nil || outcome != ExecExecuted {
		t.Fatalf("execute kill recovery = %q %v", outcome, err)
	}
	mu.Lock()
	calls := strings.Join(targetCalls, "\n")
	mu.Unlock()
	for _, want := range []string{"POST /v1/kill/" + killID + "/ack key=sod-exec:" + recoveryID + ":ack auth=Bearer workload", "POST /v1/kill/" + killID + "/reenable key=sod-exec:" + recoveryID + ":reenable"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("target calls missing %q:\n%s", want, calls)
		}
	}
	if again, _ := acts.ExecuteChange(context.Background(), tenant, recoveryID); again != ExecExecuted || strings.Count(calls, "/reenable") != 1 {
		t.Fatalf("re-running an executed change: %q", again)
	}

	// 3. Auditor visibility: every request, its maker and checker, evidence and audit trail.
	code, list := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests?state=approved", "")
	if code != http.StatusOK {
		t.Fatalf("auditor list = %d", code)
	}
	items := list["items"].([]any)
	seen := map[string]bool{}
	for _, raw := range items {
		item := raw.(map[string]any)
		id := item["id"].(string)
		seen[id] = true
		if item["checker_principal_id"] == nil || item["checker_principal_id"] == item["maker_principal_id"] || item["evidence_ref"] == nil {
			t.Fatalf("auditor view %v", item)
		}
		key := strings.TrimPrefix(item["evidence_ref"].(string), "tenants/"+tenant+"/")
		body, ok := h.objects.objects[key]
		if !ok {
			t.Fatalf("evidence object %s missing", key)
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != item["evidence_sha256"] {
			t.Fatalf("evidence %s does not match the bound sha256", key)
		}
		var ev Evidence
		if err := json.Unmarshal(body, &ev); err != nil || ev.MakerPrincipalID != item["maker_principal_id"] || ev.CheckerPrincipalID != item["checker_principal_id"] ||
			string(ev.Kind) != item["kind"] || ev.PayloadDigest != item["payload_digest"] || ev.Decision != StateApproved {
			t.Fatalf("evidence %+v vs %v", ev, item)
		}
	}
	for _, id := range []string{policyID, offID, recoveryID} {
		if !seen[id] {
			t.Fatalf("auditor list misses %s", id)
		}
	}
	if code, one := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+recoveryID, ""); code != http.StatusOK || one["execution_state"] != ExecExecuted {
		t.Fatalf("auditor get = %d %v", code, one)
	}
	if code, _ := h.do(t, as(t, tenantB, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+recoveryID, ""); code != http.StatusNotFound {
		t.Fatalf("cross-tenant get = %d, want 404", code)
	}
	if got := len(auditRows(t, fx, tenant, "agp.change.approve")); got < 3 {
		t.Fatalf("approve audit rows = %d", got)
	}
	denies := auditRows(t, fx, tenant, "agp.change.deny")
	reasons := map[string]int{}
	for _, d := range denies {
		reasons[fmt.Sprint(d["reason"])]++
		if d["_outcome"] != "deny" {
			t.Fatalf("deny audit outcome %v", d)
		}
	}
	if reasons[ReasonSelfApproval] < 2 || reasons[ReasonConflictingRoles] < 1 {
		t.Fatalf("deny audit reasons %v", reasons)
	}
	if got := len(auditRows(t, fx, tenant, "agp.change.execute")); got < 3 {
		t.Fatalf("execute audit rows = %d", got)
	}
}

// TestMakerRoleAndAuditorNeverMaker: an auditor or security lead cannot open a change (403,
// audited), and an unknown kind is 400.
func TestMakerRoleAndAuditorNeverMaker(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	payload, _ := json.Marshal(map[string]any{"kind": KindAuditAdmin, "payload": map[string]any{"action": "retention_change", "target": "audit-events"}})
	for _, role := range []string{"auditor", "security-lead", "operator"} {
		if code, out := h.do(t, as(t, tenantA, role, auditor1), http.MethodPost, "/v1/change-requests", string(payload)); code != http.StatusForbidden {
			t.Fatalf("%s maker = %d %v", role, code, out)
		}
	}
	if code, _ := h.do(t, as(t, tenantA, "admin", admin1), http.MethodPost, "/v1/change-requests", `{"kind":"badge_grant","payload":{}}`); code != http.StatusBadRequest {
		t.Fatalf("unknown kind = %d", code)
	}
}

// TestBreakGlassChainServerSide: the renewal cap end to end. The chain is derived from the
// subject's approved grants; renewal_of (even naming another subject's grant) is ignored and
// its presence audited; the third renewal needs a security lead, whose approval is audited
// as break_glass.chain_reset and starts a new chain.
func TestBreakGlassChainServerSide(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := tenantB
	subject := "01900000-0000-7000-8000-0000000000e1"
	start := time.Now().UTC().Truncate(time.Second)
	grant := func(at time.Time, days int, checkerRole, checker, extra string) (int, map[string]any) {
		h.clock.set(at)
		id := h.create(t, tenant, "operator", operator1, KindBreakGlass, map[string]any{"target_type": "agent", "target_id": subject,
			"reason": "incident containment", "expires_at": at.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339Nano)}, extra)
		return h.decide(t, tenant, checkerRole, checker, id, "approve")
	}
	if code, _ := grant(start, 7, "change-approver", auditor1, ""); code != http.StatusOK {
		t.Fatalf("first grant = %d", code)
	}
	if code, _ := grant(start.Add(6*24*time.Hour), 7, "change-approver", auditor1, `"renewal_of":"01900000-0000-7000-8000-0000000000ff"`); code != http.StatusOK {
		t.Fatalf("first renewal = %d", code)
	}
	if code, _ := grant(start.Add(14*24*time.Hour), 7, "change-approver", auditor1, ""); code != http.StatusOK {
		t.Fatalf("second renewal at exactly 21 days = %d", code)
	}
	code, out := grant(start.Add(18*24*time.Hour), 2, "change-approver", auditor1, `"renewal_of":"01900000-0000-7000-8000-0000000000fe"`)
	if code != http.StatusPreconditionFailed || fmt.Sprint(out["details"]) != "["+ReasonRenewalCap+"]" {
		t.Fatalf("third renewal with a change-approver = %d %v, want 412 %s", code, out, ReasonRenewalCap)
	}
	if code, _ = grant(start.Add(18*24*time.Hour), 2, "security-lead", operator1, ""); code != http.StatusForbidden {
		t.Fatalf("maker as security lead = %d, want 403 self_approval", code)
	}
	code, out = grant(start.Add(18*24*time.Hour), 2, "security-lead", secLead1, "")
	if code != http.StatusOK || out["chain_reset"] != true {
		t.Fatalf("third renewal with a security lead = %d %v", code, out)
	}
	if code, _ = grant(start.Add(19*24*time.Hour), 7, "change-approver", auditor1, ""); code != http.StatusOK {
		t.Fatalf("first renewal of the reset chain = %d", code)
	}
	if code, _ = grant(start.Add(19*24*time.Hour), 7, "security-lead", secLead1, ""); code != http.StatusForbidden {
		t.Fatalf("security lead inside the cap = %d, want 403", code)
	}
	resets := auditRows(t, fx, tenant, ActionChainReset)
	if len(resets) != 1 || resets[0]["chain_renewal"] != "3" {
		t.Fatalf("chain reset audit %v", resets)
	}
	present := map[string]int{}
	for _, row := range auditRows(t, fx, tenant, "agp.change.request") {
		present[fmt.Sprint(row["renewal_of_present"])]++
	}
	if present["true"] != 2 || present["false"] < 4 {
		t.Fatalf("renewal_of presence audit %v", present)
	}
	var resetRows int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1 AND chain_reset AND checker_role = 'security-lead'`, tenant).Scan(&resetRows); err != nil || resetRows != 1 {
		t.Fatalf("reset rows %d %v", resetRows, err)
	}
}

// TestHighConsequenceChangeRequiresChangeRequest: tool_high_consequence is written only with
// an approved policy_change whose payload names exactly that value; a direct write without
// one, with a pending or mismatched request, or reusing a request, is refused by the store.
func TestHighConsequenceChangeRequiresChangeRequest(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-0000000000a9"
	insert := func(crID string, flag bool, revision int) error {
		ctx, _ := tenancy.WithTenant(context.Background(), tenant)
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
			VALUES ($1, 'files.delete', 1, $2, $3, $4, now())
			ON CONFLICT (tenant_id, tool_name, tool_version) DO UPDATE SET high_consequence = EXCLUDED.high_consequence, revision = EXCLUDED.revision,
				change_request_id = EXCLUDED.change_request_id`, tenant, flag, revision, crID); err != nil {
			return err
		}
		return tx.Commit()
	}
	isForbidden := func(err error) bool {
		var pqErr *pq.Error
		return errors.As(err, &pqErr) && (pqErr.Code == "42501" || pqErr.Code == "23503" || pqErr.Code == "40001")
	}
	if err := insert("01900000-0000-7000-8000-0000000000aa", false, 1); !isForbidden(err) {
		t.Fatalf("write without a change request: %v", err)
	}
	pending := h.create(t, tenant, "operator", operator1, KindPolicyChange, map[string]any{"target": "tool_high_consequence",
		"tool_name": "files.delete", "tool_version": 1, "high_consequence": false}, "")
	if err := insert(pending, false, 1); !isForbidden(err) {
		t.Fatalf("write with a pending change request: %v", err)
	}
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, pending, "approve"); code != http.StatusOK {
		t.Fatal("approve")
	}
	if err := insert(pending, true, 1); !isForbidden(err) {
		t.Fatalf("write with a mismatched value: %v", err)
	}
	if err := insert(pending, false, 1); err != nil {
		t.Fatalf("write with the approved value: %v", err)
	}
	if err := insert(pending, false, 2); !isForbidden(err) {
		t.Fatalf("reusing the change request: %v", err)
	}
	if outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), tenant, pending); err == nil && outcome == ExecExecuted {
		t.Fatalf("executing an already applied change again succeeded")
	}
}

// rlsTable records an exact eligible owner predicate and a legal app-role transition.
type rlsTable struct {
	name, predicate, update string
	args                    []any
	immutable               bool
	insertOther             func(ctx context.Context, tx *sql.Tx) error
}

// TestSoDTablesCrossTenantRLS: prove each exact mutable UPDATE
// changes one eligible owner app-role row, roll back and recount, then require the
// identical foreign UPDATE to succeed with zero rows. Co-approvals deny app UPDATE
// to both tenants by privilege; their SELECT/INSERT isolation is tested separately.
func TestSoDTablesCrossTenantRLS(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	owner := "01900000-0000-7000-8000-0000000000a7"
	other := "01900000-0000-7000-8000-0000000000a6"
	policyChange := func(version int, flag bool) string {
		id := h.create(t, owner, "operator", operator1, KindPolicyChange, map[string]any{"target": "tool_high_consequence",
			"tool_name": "files.copy", "tool_version": version, "high_consequence": flag}, "")
		if code, _ := h.decide(t, owner, "change-approver", auditor1, id, "approve"); code != http.StatusOK {
			t.Fatal("approve policy change")
		}
		return id
	}
	crID := policyChange(1, true)
	if _, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), owner, crID); err != nil {
		t.Fatal(err)
	}
	nextCR := policyChange(1, false)
	insertCR := policyChange(2, true)
	killCR := h.create(t, owner, "operator", operator1, KindKillRecovery, map[string]any{
		"kill_id": "01900000-0000-7000-8000-0000000000d4", "scope": "agent", "scope_id": "01900000-0000-7000-8000-0000000000d5"}, "")
	if code, _ := h.decide(t, owner, "change-approver", auditor1, killCR, "approve"); code != http.StatusOK {
		t.Fatal("approve kill recovery")
	}
	approvalID := seedApproval(t, fx, owner)
	if _, err := fx.admin.Exec(`INSERT INTO hitl_approval_co_approvals (tenant_id, approval_id, approver_principal_id, call_digest, decided_at, idempotency_key)
		VALUES ($1, $2, $3, $4, now(), 'rls-co-1')`, owner, approvalID, auditor1, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	tables := []rlsTable{
		{name: "sod_change_requests", predicate: `tenant_id = $1 AND id = $2 AND kind = 'kill_recovery' AND state = 'approved' AND execution_state = 'waiting'`,
			args: []any{owner, killCR}, update: `UPDATE sod_change_requests SET execution_state = 'recorded', executed_at = now() WHERE `,
			insertOther: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
					created_at, expires_at, idempotency_key, request_sha256) VALUES ('01900000-0000-7000-8000-0000000000ee', $1, 'audit_admin', 'audit:x:y', '{}',
					repeat('a', 64), $2, 'admin', now(), now() + interval '1 day', 'rls-insert', repeat('b', 64))`, owner, admin1)
				return err
			}},
		{name: "tool_high_consequence", predicate: `tenant_id = $1 AND change_request_id = $2 AND tool_name = 'files.copy' AND tool_version = 1 AND high_consequence AND revision = 1`,
			args: []any{owner, crID, nextCR}, update: `UPDATE tool_high_consequence SET high_consequence = false, revision = revision + 1, change_request_id = $3, updated_at = now() WHERE `,
			insertOther: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
					VALUES ($1, 'files.copy', 2, true, 1, $2, now())`, owner, insertCR)
				return err
			}},
		{name: "hitl_approval_co_approvals", predicate: `tenant_id = $1 AND approval_id = $2 AND approver_principal_id = '01900000-0000-7000-8000-0000000000c4'`,
			args: []any{owner, approvalID}, update: `UPDATE hitl_approval_co_approvals SET decided_at = now() WHERE `, immutable: true,
			insertOther: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO hitl_approval_co_approvals (tenant_id, approval_id, approver_principal_id, call_digest, decided_at, idempotency_key)
					VALUES ($1, $2, $3, repeat('d', 64), now(), 'rls-co-2')`, owner, approvalID, secLead1)
				return err
			}},
	}
	run := func(tenant string, fn func(context.Context, *sql.Tx) error) error {
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			return err
		}
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		return fn(ctx, tx)
	}
	permissionDenied := func(err error) bool {
		var pg *pq.Error
		return errors.As(err, &pg) && pg.Code == "42501" && strings.Contains(pg.Message, "permission denied for table hitl_approval_co_approvals")
	}
	for _, table := range tables {
		t.Run(table.name, func(t *testing.T) {
			count := `SELECT count(*) FROM ` + table.name + ` WHERE ` + table.predicate
			update := table.update + table.predicate
			eligibleOwner := func() {
				t.Helper()
				var rows int
				err := run(owner, func(ctx context.Context, tx *sql.Tx) error {
					return tx.QueryRowContext(ctx, count, table.args[:2]...).Scan(&rows)
				})
				if err != nil || rows != 1 {
					t.Fatalf("exact owner app predicate matches %d rows (%v)", rows, err)
				}
			}
			eligibleOwner()
			// This INSERT is valid for the owner, so foreign refusal is not an invalid fixture.
			if err := run(owner, table.insertOther); err != nil {
				t.Fatalf("legal owner INSERT: %v", err)
			}
			err := run(owner, func(ctx context.Context, tx *sql.Tx) error {
				if table.immutable {
					var allowed bool
					if err := tx.QueryRowContext(ctx, `SELECT has_column_privilege(current_user, 'hitl_approval_co_approvals', 'decided_at', 'UPDATE')`).Scan(&allowed); err != nil || allowed {
						t.Fatalf("append-only app UPDATE privilege = %v (%v)", allowed, err)
					}
				}
				res, err := tx.ExecContext(ctx, update, table.args...)
				if table.immutable {
					if !permissionDenied(err) {
						t.Fatalf("owner immutable UPDATE must be permission denied: %v", err)
					}
					return nil
				}
				if err != nil {
					return err
				}
				if affected, err := res.RowsAffected(); err != nil || affected != 1 {
					t.Fatalf("legal owner UPDATE affected %d (%v)", affected, err)
				}
				var remaining int
				if err := tx.QueryRowContext(ctx, count, table.args[:2]...).Scan(&remaining); err != nil || remaining != 0 {
					t.Fatalf("owner transition leaves %d eligible rows (%v)", remaining, err)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("legal owner app UPDATE: %v", err)
			}
			var seen int
			if err := run(other, func(ctx context.Context, tx *sql.Tx) error {
				return tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table.name).Scan(&seen)
			}); err != nil || seen != 0 {
				t.Fatalf("other tenant sees %d rows (%v)", seen, err)
			}
			if err := run(other, table.insertOther); err == nil {
				t.Fatal("other tenant inserted the owner's row")
			}
			eligibleOwner() // Owner transition rolled back: exact foreign predicate remains eligible.
			var affected int64
			err = run(other, func(ctx context.Context, tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, update, table.args...)
				if err != nil {
					return err
				}
				affected, err = res.RowsAffected()
				return err
			})
			if table.immutable {
				if !permissionDenied(err) {
					t.Fatalf("foreign immutable UPDATE must be permission denied: %v", err)
				}
			} else if err != nil || affected != 0 {
				t.Fatalf("foreign legal UPDATE affected %d (%v)", affected, err)
			}
		})
	}
}

// seedApproval inserts one pending HITL approval request of tenant (as admin) for the
// co-approval table checks.
func seedApproval(t *testing.T, fx *pgFixture, tenant string) string {
	t.Helper()
	id := "01900000-0000-7000-8000-0000000000ef"
	if _, err := fx.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1, $2::uuid, $3, 'dataset.purge', 1, 'dataset', $3, 'local', 'tenants/' || $2::text || '/hitl/approvals/x', repeat('a', 64), 75, $4,
		now(), now() + interval '1 day', 'rls-approval', repeat('b', 64))`, id, tenant, "01900000-0000-7000-8000-0000000000e9", operator1); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestPolicySecondCheckEnforced: the reviewed OPA policy is a second, independent check; a
// policy that denies refuses an approval the Go matrix would allow (and audits it), and an
// unevaluable policy is 503.
func TestPolicySecondCheckEnforced(t *testing.T) {
	fx := mustFixture(t)
	deny, err := NewPolicy("package governance.maker_checker\n\nimport rego.v1\n\ndecision := {\"allow\": false, \"reason\": \"conflicting_roles\"}\n", DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, fx, WithPolicy(deny))
	tenant := "01900000-0000-7000-8000-0000000000a5"
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": "01900000-0000-7000-8000-0000000000d7", "scope": "agent", "scope_id": "x1"}, "")
	if code, out := h.decide(t, tenant, "change-approver", auditor1, id, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "[conflicting_roles]" {
		t.Fatalf("approve under a denying policy = %d %v", code, out)
	}
	broken, err := NewPolicy("package governance.maker_checker\n\nimport rego.v1\n\ndecision := 7\n", DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	h2 := newHarness(t, fx, WithPolicy(broken))
	if code, _ := h2.decide(t, tenant, "change-approver", auditor1, id, "approve"); code != http.StatusServiceUnavailable {
		t.Fatalf("approve under an unevaluable policy = %d, want 503", code)
	}
}

// TestDBRefusesSelfApproval: the store itself refuses a checker equal to the maker, an auditor
// or security-lead maker, and a reset by a non security-lead, whatever writes the row.
func TestDBRefusesSelfApproval(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-0000000000a4"
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": "01900000-0000-7000-8000-0000000000d8", "scope": "agent", "scope_id": "x2"}, "")
	exec := func(query string, args ...any) error {
		ctx, _ := tenancy.WithTenant(context.Background(), tenant)
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, query, args...); err != nil {
			return err
		}
		return tx.Commit()
	}
	evidence := "tenants/" + tenant + "/sod/" + tenant + "/" + id + ".json"
	if err := exec(`UPDATE sod_change_requests SET state = 'approved', checker_principal_id = maker_principal_id, checker_role = 'change-approver',
		decided_at = now(), evidence_ref = $2, evidence_sha256 = repeat('a', 64) WHERE id = $1`, id, evidence); err == nil {
		t.Fatal("the store accepted a checker equal to the maker")
	}
	if err := exec(`UPDATE sod_change_requests SET state = 'approved', checker_principal_id = $2, checker_role = 'change-approver', chain_reset = true,
		decided_at = now(), evidence_ref = $3, evidence_sha256 = repeat('a', 64) WHERE id = $1`, id, auditor1, evidence); err == nil {
		t.Fatal("the store accepted a chain reset by a change-approver")
	}
	if err := exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		created_at, expires_at, idempotency_key, request_sha256) VALUES ('01900000-0000-7000-8000-0000000000ec', $1, 'audit_admin', 'audit:x:y', '{}',
		repeat('a', 64), $2, 'auditor', now(), now() + interval '1 day', 'db-auditor-maker', repeat('b', 64))`, tenant, auditor1); err == nil {
		t.Fatal("the store accepted an auditor maker")
	}
	if err := exec(`UPDATE sod_change_requests SET state = 'approved', checker_principal_id = $2, checker_role = 'change-approver',
		decided_at = now(), evidence_ref = $3, evidence_sha256 = repeat('a', 64) WHERE id = $1`, id, auditor1, evidence); err != nil {
		t.Fatalf("a valid independent decision: %v", err)
	}
	if err := exec(`UPDATE sod_change_requests SET checker_principal_id = $2 WHERE id = $1`, id, operator2); err == nil {
		t.Fatal("a terminal decision changed")
	}
}

// denyRows are the agp.change.deny audit rows of tenant.
func denyRows(t *testing.T, fx *pgFixture, tenant string) []map[string]any {
	t.Helper()
	return auditRows(t, fx, tenant, "agp.change.deny")
}

// TestAuditorNeverDecides: an auditor can neither approve nor reject a
// change request of any kind (403 conflicting_roles, audited, the request stays pending) but
// still lists and reads it; a change-approver then approves it. A change-approver never opens
// a change request.
func TestAuditorNeverDecides(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-0000000040a1"
	now := h.clock.Now()
	pending := map[Kind]string{
		KindPolicyChange: h.create(t, tenant, "operator", operator1, KindPolicyChange, validPayload(KindPolicyChange, now), ""),
		KindKillRecovery: h.create(t, tenant, "operator", operator1, KindKillRecovery, validPayload(KindKillRecovery, now), ""),
		KindAuditAdmin:   h.create(t, tenant, "admin", admin1, KindAuditAdmin, validPayload(KindAuditAdmin, now), ""),
		KindBreakGlass:   h.create(t, tenant, "operator", operator1, KindBreakGlass, validPayload(KindBreakGlass, now), ""),
	}
	for kind, id := range pending {
		for _, verb := range []string{"approve", "reject"} {
			before := len(denyRows(t, fx, tenant))
			code, out := h.decide(t, tenant, "auditor", auditor1, id, verb)
			if code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonConflictingRoles+"]" {
				t.Fatalf("%s %s by an auditor = %d %v, want 403 %s", kind, verb, code, out, ReasonConflictingRoles)
			}
			rows := denyRows(t, fx, tenant)
			if len(rows) != before+1 || rows[len(rows)-1]["reason"] != ReasonConflictingRoles || rows[len(rows)-1]["kind"] != string(kind) {
				t.Fatalf("%s %s by an auditor: deny audit %v (had %d)", kind, verb, rows, before)
			}
		}
		code, one := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests/"+id, "")
		if code != http.StatusOK || one["state"] != StatePending || one["checker_role"] != nil {
			t.Fatalf("%s read by the auditor = %d %v, want 200 pending", kind, code, one)
		}
		code, list := h.do(t, as(t, tenant, "auditor", auditor1), http.MethodGet, "/v1/change-requests?state=pending", "")
		listed := false
		items, _ := list["items"].([]any)
		for _, item := range items {
			if m, _ := item.(map[string]any); m["id"] == id {
				listed = true
			}
		}
		if code != http.StatusOK || !listed {
			t.Fatalf("%s listed for the auditor = %d %v", kind, code, list)
		}
		code, out := h.decide(t, tenant, "change-approver", approver1, id, "approve")
		if code != http.StatusOK || out["state"] != StateApproved || out["checker_role"] != "change-approver" {
			t.Fatalf("%s approved by a change-approver = %d %v", kind, code, out)
		}
	}
	countRows := func() int {
		var n int
		if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, kind := range Kinds {
		rowsBefore, deniesBefore := countRows(), len(denyRows(t, fx, tenant))
		body, _ := json.Marshal(map[string]any{"kind": kind, "payload": validPayload(kind, h.clock.Now())})
		code, out := h.do(t, as(t, tenant, "change-approver", approver1), http.MethodPost, "/v1/change-requests", string(body))
		if code != http.StatusForbidden || fmt.Sprint(out["details"]) != "["+ReasonConflictingRoles+"]" {
			t.Fatalf("%s opened by a change-approver = %d %v, want 403 %s", kind, code, out, ReasonConflictingRoles)
		}
		rows := denyRows(t, fx, tenant)
		if len(rows) != deniesBefore+1 || rows[len(rows)-1]["reason"] != ReasonConflictingRoles {
			t.Fatalf("%s opened by a change-approver: deny audit %v", kind, rows)
		}
		if got := countRows(); got != rowsBefore {
			t.Fatalf("%s opened by a change-approver wrote a row: %d, was %d", kind, got, rowsBefore)
		}
	}
}

// TestDBRefusesAuditorChecker (governance 0032): as tenancy_app with the tenant bound,
// the store refuses a new decision by an auditor or an adjudicator (on update and on insert,
// with the trigger's own message), refuses a change-approver maker, and records a
// change-approver decision.
func TestDBRefusesAuditorChecker(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := "01900000-0000-7000-8000-0000000040a2"
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": "01900000-0000-7000-8000-0000000040d1", "scope": "agent", "scope_id": "x3"}, "")
	exec := func(query string, args ...any) error {
		ctx, _ := tenancy.WithTenant(context.Background(), tenant)
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, query, args...); err != nil {
			return err
		}
		return tx.Commit()
	}
	triggerRefusal := func(err error, role, what string) {
		t.Helper()
		var pe *pq.Error
		want := "checker role " + role + " may not decide a change request"
		if !errors.As(err, &pe) || pe.Code != "23514" || pe.Message != want {
			t.Fatalf("%s: %v, want 23514 %q", what, err, want)
		}
	}
	decide := func(role string) error {
		return exec(`UPDATE sod_change_requests SET state = 'approved', checker_principal_id = $2, checker_role = $3, decided_at = now(),
			evidence_ref = 'tenants/' || tenant_id::text || '/sod/' || tenant_id::text || '/' || id::text || '.json', evidence_sha256 = repeat('a', 64)
			WHERE id = $1`, id, auditor1, role)
	}
	for _, role := range []string{"auditor", "adjudicator"} {
		triggerRefusal(decide(role), role, "decide as "+role)
	}
	insert := func(rowID, key, makerRole, checkerRole string) error {
		if checkerRole == "" {
			return exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
				created_at, expires_at, idempotency_key, request_sha256) VALUES ($1, $2, 'audit_admin', 'audit:x:y', '{}',
				repeat('a', 64), $3, $4, now(), now() + interval '1 day', $5, repeat('b', 64))`, rowID, tenant, admin1, makerRole, key)
		}
		return exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
			checker_principal_id, checker_role, state, decided_at, evidence_ref, evidence_sha256, created_at, expires_at, idempotency_key, request_sha256)
			VALUES ($1, $2, 'audit_admin', 'audit:x:y', '{}', repeat('a', 64), $3, $4, $5, $6, 'approved', now(), $8, repeat('a', 64),
			now() - interval '1 hour', now() + interval '1 day', $7, repeat('b', 64))`, rowID, tenant, admin1, makerRole, auditor1, checkerRole, key,
			"tenants/"+tenant+"/sod/"+tenant+"/"+rowID+".json")
	}
	triggerRefusal(insert("01900000-0000-7000-8000-0000000040e1", "db-auditor-checker", "admin", "auditor"), "auditor", "insert a decision by an auditor")
	triggerRefusal(insert("01900000-0000-7000-8000-0000000040e2", "db-adjudicator-checker", "admin", "adjudicator"), "adjudicator",
		"insert a decision by an adjudicator")
	if err := insert("01900000-0000-7000-8000-0000000040e3", "db-approver-checker", "admin", "change-approver"); err != nil {
		t.Fatalf("insert a decision by a change-approver: %v", err)
	}
	var pe *pq.Error
	if err := insert("01900000-0000-7000-8000-0000000040e4", "db-approver-maker", "change-approver", ""); !errors.As(err, &pe) || pe.Code != "23514" ||
		pe.Constraint != "sod_change_requests_maker_role" {
		t.Fatalf("a change-approver maker: %v, want 23514 sod_change_requests_maker_role", err)
	}
	if err := decide("change-approver"); err != nil {
		t.Fatalf("a change-approver decision: %v", err)
	}
	var state, checker string
	if err := fx.admin.QueryRow(`SELECT state, checker_role FROM sod_change_requests WHERE id = $1`, id).Scan(&state, &checker); err != nil ||
		state != StateApproved || checker != "change-approver" {
		t.Fatalf("decided row: %s %s %v", state, checker, err)
	}
}

// fakeOverlayPublisher writes one audit row in the execute transaction and then reports what
// it was told to.
type fakeOverlayPublisher struct {
	published bool
	err       error
	calls     []string
}

func (f *fakeOverlayPublisher) PublishOverlay(ctx context.Context, tx *sql.Tx, change ChangeRequest, at time.Time) (bool, error) {
	f.calls = append(f.calls, change.ID)
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: change.TenantID, OccurredAt: at, Actor: "service:fake-publisher",
		Action: "test.overlay.publish", Resource: "policy_version", Outcome: "success", PolicyBundle: "test", Payload: []byte(`{}`)}); err != nil {
		return false, err
	}
	return f.published, f.err
}

// TestPolicyOverlayTargetExecution: the second policy_change target goes through the same two
// people as the first and is executed only by the OverlayPublisher. Without one it fails
// closed; a refusal keeps the publisher's record; an error keeps nothing of it; every outcome
// is terminal. Such a request can never write the tool high_consequence flag.
func TestPolicyOverlayTargetExecution(t *testing.T) {
	fx := mustFixture(t)
	tenant := "01900000-0000-7000-8000-0000000000ac"
	overlayPayload := func(draft string) map[string]any {
		return map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": strings.Repeat("1a", 32),
			"draft_id": draft, "content_digest": strings.Repeat("2b", 32), "base_version": 0, "source_version": 0, "summary": "capabilities +1 -0 ~0"}
	}
	fakeRows := func() int {
		return len(auditRows(t, fx, tenant, "test.overlay.publish"))
	}
	approved := func(h *harness, draft string) string {
		id := h.create(t, tenant, "operator", operator1, KindPolicyChange, overlayPayload(draft), "")
		if code, out := h.decide(t, tenant, "change-approver", operator1, id, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "[self_approval]" {
			t.Fatalf("maker approving a policy_overlay change = %d %v", code, out)
		}
		if code, out := h.decide(t, tenant, "operator", operator2, id, "approve"); code != http.StatusForbidden || fmt.Sprint(out["details"]) != "[conflicting_roles]" {
			t.Fatalf("second operator approving a policy_overlay change = %d %v", code, out)
		}
		if code, out := h.decide(t, tenant, "change-approver", auditor1, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
			t.Fatalf("change-approver approving a policy_overlay change = %d %v", code, out)
		}
		return id
	}
	executionState := func(id string) string {
		var state string
		if err := fx.admin.QueryRow(`SELECT execution_state FROM sod_change_requests WHERE id = $1`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}

	// No publisher composed: failed, terminal.
	bare := newHarness(t, fx)
	id := approved(bare, "01900000-0000-7000-8000-0000000000d1")
	acts := WorkflowActivities{Service: bare.svc}
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecFailed || executionState(id) != ExecFailed {
		t.Fatalf("execute without a publisher = %q %v (%s)", outcome, err, executionState(id))
	}
	// The approved request names target policy_overlay, so the flag's trigger refuses it.
	ctx, _ := tenancy.WithTenant(context.Background(), tenant)
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
		VALUES ($1, 'files.delete', 1, true, 1, $2, now())`, tenant, id)
	_ = tx.Rollback()
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Fatalf("a policy_overlay change request wrote tool_high_consequence: %v", err)
	}

	// Published: executed, with the publisher's record, exactly once.
	ok := &fakeOverlayPublisher{published: true}
	h := newHarness(t, fx, WithOverlayPublisher(ok))
	acts = WorkflowActivities{Service: h.svc}
	id = approved(h, "01900000-0000-7000-8000-0000000000d2")
	before := fakeRows()
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecExecuted || executionState(id) != ExecExecuted || fakeRows() != before+1 {
		t.Fatalf("execute published = %q %v", outcome, err)
	}
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecExecuted || len(ok.calls) != 1 {
		t.Fatalf("second execute = %q %v, publisher called %d times", outcome, err, len(ok.calls))
	}
	// The first target is not routed to the publisher.
	flag := h.create(t, tenant, "operator", operator1, KindPolicyChange, map[string]any{"target": "tool_high_consequence", "tool_name": "files.move",
		"tool_version": 1, "high_consequence": true}, "")
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, flag, "approve"); code != http.StatusOK {
		t.Fatal("approve")
	}
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, flag); err != nil || outcome != ExecExecuted || len(ok.calls) != 1 {
		t.Fatalf("tool_high_consequence execute = %q %v, publisher called %d times", outcome, err, len(ok.calls))
	}

	// Refused: failed, and the publisher's own record is kept.
	refuse := &fakeOverlayPublisher{}
	h = newHarness(t, fx, WithOverlayPublisher(refuse))
	acts = WorkflowActivities{Service: h.svc}
	id = approved(h, "01900000-0000-7000-8000-0000000000d3")
	before = fakeRows()
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecFailed || executionState(id) != ExecFailed || fakeRows() != before+1 {
		t.Fatalf("execute refused = %q %v", outcome, err)
	}

	// An error: nothing the publisher wrote is kept, and the change is still recorded failed.
	broken := &fakeOverlayPublisher{published: true, err: errors.New("signing failed")}
	h = newHarness(t, fx, WithOverlayPublisher(broken))
	acts = WorkflowActivities{Service: h.svc}
	id = approved(h, "01900000-0000-7000-8000-0000000000d4")
	before = fakeRows()
	executes := len(auditRows(t, fx, tenant, "agp.change.execute"))
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecFailed || executionState(id) != ExecFailed || fakeRows() != before {
		t.Fatalf("execute with a failing publisher = %q %v (%s), %d publisher rows kept", outcome, err, executionState(id), fakeRows()-before)
	}
	rows := auditRows(t, fx, tenant, "agp.change.execute")
	if len(rows) != executes+1 || rows[len(rows)-1]["execution_state"] != ExecFailed {
		t.Fatalf("execute audit rows %v", rows[executes:])
	}
	// the audit row carries the real outcome of the failed execution.
	var outcomes []string
	orows, oerr := fx.admin.Query(`SELECT outcome FROM audit_events WHERE tenant_id = $1 AND action = 'agp.change.execute' ORDER BY sequence`, tenant)
	if oerr != nil {
		t.Fatal(oerr)
	}
	for orows.Next() {
		var o string
		if oerr = orows.Scan(&o); oerr != nil {
			t.Fatal(oerr)
		}
		outcomes = append(outcomes, o)
	}
	_ = orows.Close()
	if len(outcomes) != executes+1 || outcomes[len(outcomes)-1] != "failed" {
		t.Fatalf("execute audit outcomes %v, want the last to be failed", outcomes)
	}
	// the failing publish was attempted executeAttempts times (the execute transaction is
	// all or nothing, so a transient error is retried) before the failure was recorded; a second
	// execute of the failed change calls it no more.
	if outcome, err := acts.ExecuteChange(context.Background(), tenant, id); err != nil || outcome != ExecFailed || len(broken.calls) != executeAttempts {
		t.Fatalf("second execute of a failed change = %q %v, publisher called %d times, want %d", outcome, err, len(broken.calls), executeAttempts)
	}
}

// raceExecutor applies the change (counted) and then kills the execute transaction's backend, so
// the SoD transaction can no longer record the outcome: the L-2 race, an executor that applied
// the change while the SoD record failed to commit.
type raceExecutor struct {
	fx      *pgFixture
	applied int
}

func (e *raceExecutor) Execute(ctx context.Context, change ChangeRequest) error {
	e.applied++
	_, err := e.fx.admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE usename = 'tenancy_app' AND datname = 'sod' AND state LIKE 'idle in transaction%'`)
	return err
}

// TestExecutorAppliedButRecordFailedIsNotRecordedFailed (L-2): when the executor of a
// kill_recovery applied the change and the SoD transaction then failed, the change must not
// be recorded execution_failed (the recovery really took effect): it stays approved and
// waiting for a later, idempotent execute.
func TestExecutorAppliedButRecordFailedIsNotRecordedFailed(t *testing.T) {
	prev := executeBackoff
	executeBackoff = time.Millisecond
	t.Cleanup(func() { executeBackoff = prev })
	fx := mustFixture(t)
	tenant := "01900000-0000-7000-8000-0000000000ad"
	exec := &raceExecutor{fx: fx}
	h := newHarness(t, fx, WithExecutor(KindKillRecovery, exec))
	id := h.create(t, tenant, "operator", operator1, KindKillRecovery, map[string]any{"kill_id": "01900000-0000-7000-8000-0000000000e1",
		"scope": "agent", "scope_id": "01900000-0000-7000-8000-0000000000e2"}, "")
	if code, _ := h.decide(t, tenant, "change-approver", auditor1, id, "approve"); code != http.StatusOK {
		t.Fatalf("approve = %d", code)
	}
	state := func() string {
		var s string
		if err := fx.admin.QueryRow(`SELECT execution_state FROM sod_change_requests WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(context.Background(), tenant, id)
	if err == nil || outcome == ExecFailed || state() == ExecFailed {
		t.Fatalf("applied-but-unrecorded change = %q %v, state %s: must not be recorded failed", outcome, err, state())
	}
	if state() != ExecWaiting || exec.applied != executeAttempts {
		t.Fatalf("state %s, executor ran %d times, want waiting and %d", state(), exec.applied, executeAttempts)
	}
}
