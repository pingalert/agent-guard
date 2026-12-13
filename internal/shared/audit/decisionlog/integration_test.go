//go:build integration

package decisionlog

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// integration: the decision table of shared migration 0018 (applied by the real
// migration runner with every module migration, so the agents table the reads join is the
// governance one) and the two read routes, against PostgreSQL 18.6. Rows are written the way
// the gateway writes them: an agp.tool.invoke audit row through the P0 AuditWriter and its
// decision row through InsertTx, in one transaction as the RLS-bound application role.

const itPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type itFixture struct {
	admin *sql.DB
	app   *sql.DB
}

var (
	itOnce      sync.Once
	itShared    *itFixture
	itErr       error
	itContainer testcontainers.Container
)

// TestMain terminates the package's one Postgres container (by its own reference) after the
// tests.
func TestMain(m *testing.M) {
	code := m.Run()
	if itShared != nil {
		_ = itShared.app.Close()
		_ = itShared.admin.Close()
	}
	if itContainer != nil {
		_ = itContainer.Terminate(context.Background())
	}
	os.Exit(code)
}

func mustFixture(t *testing.T) *itFixture {
	t.Helper()
	itOnce.Do(func() { itShared, itErr = startITPostgres() })
	if itErr != nil {
		t.Fatalf("postgres fixture: %v", itErr)
	}
	return itShared
}

func itHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func itDSN(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/decisionlog"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startITPostgres() (*itFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, err := itHex(18)
	if err != nil {
		return nil, err
	}
	appPassword, _ := itHex(18)
	suffix, _ := itHex(4)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "d16a-decisionlog-pg-" + suffix, Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "decisionlog"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	itContainer = container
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
	fx := &itFixture{}
	if fx.admin, err = sql.Open("postgres", itDSN(host, mapped.Port(), "postgres", password)); err != nil {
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE decisionlog TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if fx.app, err = sql.Open("postgres", itDSN(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		return nil, err
	}
	return fx, fx.app.PingContext(ctx)
}

// Each test owns its tenants: the package's database is shared.
const (
	tenantLink   = "01999999-0000-7000-8000-00000000d101"
	tenantOther  = "01999999-0000-7000-8000-00000000d102"
	tenantList   = "01999999-0000-7000-8000-00000000d201"
	tenantForgn  = "01999999-0000-7000-8000-00000000d202"
	tenantBulk   = "01999999-0000-7000-8000-00000000d301"
	tenantEmpty  = "01999999-0000-7000-8000-00000000d401"
	itAuditor    = "01999999-0000-7000-8000-00000000d0a1"
	itSponsor    = "01999999-0000-7000-8000-00000000d0a2"
	itTrace      = "0123456789abcdef0123456789abcdef"
	bundleV1     = "demo-authz-v1@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	bundleV2     = "demo-authz-v2@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	agentA       = "01999999-0000-7000-8000-0000000a0001"
	agentB       = "01999999-0000-7000-8000-0000000a0002"
	agentUnknown = "01999999-0000-7000-8000-0000000a00ff" // not in the registry
	agentForeign = "01999999-0000-7000-8000-0000000a0f01"
	runOne       = "01999999-0000-7000-8000-0000000e0001"
	runTwo       = "01999999-0000-7000-8000-0000000e0002"
	versionA     = "01999999-0000-7000-8000-0000000c0001"
	grantOne     = "01999999-0000-7000-8000-0000000d0001"
	approvalOne  = "01999999-0000-7000-8000-0000000b0001"
	killOne      = "01999999-0000-7000-8000-0000000f0001"
)

func itID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func itTenantTx(t testing.TB, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx) error) error {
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
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// appendInvoke appends the audit row a gateway decision writes (action agp.tool.invoke unless
// action says otherwise) and returns it.
func appendInvoke(ctx context.Context, tx *sql.Tx, at time.Time, action, outcome string) (audit.Event, error) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return audit.Event{}, err
	}
	return (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "principal:" + strings.Repeat("ab", 32), Action: action,
		Resource: "agp.tool", Outcome: outcome, RequestID: requestID, TraceID: itTrace, PolicyBundle: bundleV1,
		Payload: json.RawMessage(`{"capability":"kb.search","reason":"recorded"}`)})
}

// record writes one decision as the gateway does and returns the decision row's id.
func record(t testing.TB, db *sql.DB, tenant string, at time.Time, e Entry) string {
	t.Helper()
	var id string
	err := itTenantTx(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", e.Outcome)
		if err != nil {
			return err
		}
		e.AuditEventID, e.OccurredAt, e.RequestID = written.ID, written.OccurredAt, written.RequestID
		if e.TraceID == "-" {
			e.TraceID = ""
		} else {
			e.TraceID = written.TraceID
		}
		id, err = InsertTx(ctx, tx, e)
		return err
	})
	if err != nil {
		t.Fatalf("record %s/%s: %v", e.Outcome, e.Reason, err)
	}
	return id
}

func seedITAgent(t testing.TB, db *sql.DB, tenant, id, name string) {
	t.Helper()
	if err := itTenantTx(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'hosted','hosted','enforce','required',$4,true,now(),now(),$5)`, id, tenant, name, itSponsor, "seed-agent-"+id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func itContext(t testing.TB, tenant, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: itAuditor, Role: role, RequestID: itID(t), TraceID: itTrace})
}

func getOK[T any](t testing.TB, handler http.Handler, ctx context.Context, target string) T {
	t.Helper()
	rec := unitGet(handler, ctx, target)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("GET %s = %d %s", target, rec.Code, rec.Body.String())
	}
	var out T
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	return out
}

func readAudits(t testing.TB, db *sql.DB, tenant, resource string) []map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = $2
		AND outcome = 'allowed' ORDER BY sequence`, tenant, resource)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var raw string
		if err = rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		payload := map[string]string{}
		if err = json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, payload)
	}
	return out
}

func ptrTo[T any](v T) *T { return &v }

// TestDecisionRowIsBoundToItsAuditRow: a decision row is written only next to an
// agp.tool.invoke audit row of the same tenant, timestamp and outcome, once; it is tenant data
// under forced RLS; and it is append-only for the application role and for the owner.
func TestDecisionRowIsBoundToItsAuditRow(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	entry := func() Entry {
		return Entry{Outcome: OutcomeDenied, Stage: "policy", Reason: "policy_unmatched", Reasons: []string{"unmatched", "risk_high"}, Capability: "kb.search",
			ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: bundleV1}
	}
	id := record(t, fx.app, tenantLink, at, entry())

	var (
		tenant, auditEvent, outcome, reasons string
		occurred                             time.Time
		version                              sql.NullInt64
		agent                                sql.NullString
	)
	if err := fx.admin.QueryRow(`SELECT d.tenant_id::text, d.audit_event_id::text, d.outcome, array_to_string(d.reasons, ','), d.occurred_at, d.tool_version, d.agent_id::text
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id AND e.occurred_at = d.occurred_at
		AND e.action = 'agp.tool.invoke' AND e.outcome = d.outcome AND e.xmin = d.xmin WHERE d.id = $1`, id).
		Scan(&tenant, &auditEvent, &outcome, &reasons, &occurred, &version, &agent); err != nil {
		t.Fatalf("the decision row and its audit row are not one transaction: %v", err)
	}
	if tenant != tenantLink || outcome != OutcomeDenied || reasons != "unmatched,risk_high" || !occurred.Equal(at) || version.Int64 != 1 || agent.Valid {
		t.Fatalf("row = %s %s %s %v %v %v", tenant, outcome, reasons, occurred, version, agent)
	}

	// Tenant data: nothing without a bound tenant, nothing under another tenant.
	var visible int
	if err := fx.app.QueryRow(`SELECT count(*) FROM policy_decisions`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound tenant sees %d rows: %v", visible, err)
	}
	if err := itTenantTx(t, fx.app, tenantOther, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM policy_decisions`).Scan(&visible)
	}); err != nil || visible != 0 {
		t.Fatalf("another tenant sees %d rows: %v", visible, err)
	}

	refused := func(name string, write func(context.Context, *sql.Tx) error) {
		t.Helper()
		if err := itTenantTx(t, fx.app, tenantLink, write); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	refused("an outcome the audit row does not record", func(ctx context.Context, tx *sql.Tx) error {
		written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", OutcomeDenied)
		if err != nil {
			t.Fatal(err)
		}
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID, e.Outcome = written.ID, written.OccurredAt, written.RequestID, OutcomeAllowed
		_, err = InsertTx(ctx, tx, e)
		return err
	})
	refused("an agp.tool.execute row", func(ctx context.Context, tx *sql.Tx) error {
		written, err := appendInvoke(ctx, tx, at, "agp.tool.execute", OutcomeDenied)
		if err != nil {
			t.Fatal(err)
		}
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID = written.ID, written.OccurredAt, written.RequestID
		_, err = InsertTx(ctx, tx, e)
		return err
	})
	refused("another timestamp than the audit row's", func(ctx context.Context, tx *sql.Tx) error {
		written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", OutcomeDenied)
		if err != nil {
			t.Fatal(err)
		}
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID = written.ID, written.OccurredAt.Add(time.Second), written.RequestID
		_, err = InsertTx(ctx, tx, e)
		return err
	})
	refused("a second row for one audit row", func(ctx context.Context, tx *sql.Tx) error {
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID = auditEvent, at, itID(t)
		_, err := InsertTx(ctx, tx, e)
		return err
	})
	refused("an audit event that does not exist", func(ctx context.Context, tx *sql.Tx) error {
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID = itID(t), at, itID(t)
		_, err := InsertTx(ctx, tx, e)
		return err
	})
	// Another tenant cannot attach a row to this tenant's audit event.
	if err := itTenantTx(t, fx.app, tenantOther, func(ctx context.Context, tx *sql.Tx) error {
		e := entry()
		e.AuditEventID, e.OccurredAt, e.RequestID = auditEvent, at, itID(t)
		_, err := InsertTx(ctx, tx, e)
		return err
	}); err == nil {
		t.Fatal("a row for another tenant's audit event was accepted")
	}
	// A tenant_id other than the bound one is refused whatever the caller writes.
	refused("a row for another tenant", func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons, capability,
			environment, dry_run, principal_type, policy_bundle, request_id) VALUES ($1,$2,$3,$4,'denied','policy','policy_unmatched','{unmatched}','kb.search',
			'local',false,'user','b','r')`, itID(t), tenantOther, auditEvent, at)
		return err
	})

	// Append-only: the application role may only read and insert; the triggers refuse an
	// update, a delete and a truncate for everyone, the owner included.
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		var has bool
		if err := fx.admin.QueryRow(`SELECT has_table_privilege('tenancy_app', 'policy_decisions', $1)`, privilege).Scan(&has); err != nil || has != want {
			t.Fatalf("tenancy_app %s = %t (%v), want %t", privilege, has, err, want)
		}
	}
	refused("an update by the application role", func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE policy_decisions SET outcome = 'allowed' WHERE id = $1`, id)
		return err
	})
	refused("a delete by the application role", func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM policy_decisions WHERE id = $1`, id)
		return err
	})
	for _, stmt := range []string{`UPDATE policy_decisions SET reason = 'changed' WHERE id = '` + id + `'`, `DELETE FROM policy_decisions WHERE id = '` + id + `'`,
		`TRUNCATE policy_decisions`} {
		if _, err := fx.admin.Exec(stmt); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatalf("owner %q: %v, want the immutability trigger", stmt, err)
		}
	}
	var rls, forced bool
	if err := fx.admin.QueryRow(`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'policy_decisions'`).Scan(&rls, &forced); err != nil || !rls || !forced {
		t.Fatalf("RLS enabled=%t forced=%t: %v", rls, forced, err)
	}
	var still int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`, tenantLink).Scan(&still); err != nil || still != 1 {
		t.Fatalf("rows after the refused writes = %d: %v", still, err)
	}
}

// listSeed is the tenant of the list and summary tests. Ages are before now; row n is rows[n-1].
type listSeed struct {
	now  time.Time
	ids  []string
	ages []time.Duration
}

func (s listSeed) at(n int) time.Time { return s.now.Add(-s.ages[n-1]) }

func seedListTenant(t *testing.T, fx *itFixture) listSeed {
	t.Helper()
	seedITAgent(t, fx.app, tenantList, agentA, "support-copilot")
	seedITAgent(t, fx.app, tenantList, agentB, "second-agent")
	seedITAgent(t, fx.app, tenantForgn, agentForeign, "foreign-agent")
	seed := listSeed{now: time.Now().UTC().Truncate(time.Second)}
	asAgent := func(agent, run string, e Entry) Entry {
		e.PrincipalType, e.AgentID, e.AgentRunID = PrincipalAgent, agent, run
		if run != "" {
			e.AgentVersionID = versionA
		}
		return e
	}
	base := func(outcome, stage, reason, capability, bundle string) Entry {
		return Entry{Outcome: outcome, Stage: stage, Reason: reason, Capability: capability, ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser,
			PolicyBundle: bundle, ActionID: itID(t)}
	}
	rows := []struct {
		age   time.Duration
		entry Entry
	}{
		// 1: an allowed call of agent A in run one, on grant one, risk 12 in the allow band.
		{time.Minute, func() Entry {
			e := asAgent(agentA, runOne, base(OutcomeAllowed, "policy", "policy_allow", "kb.search", bundleV1))
			e.Reasons, e.DelegationID, e.RiskScore, e.RiskDecision = []string{"capability_allowed"}, grantOne, ptrTo(12), "allow"
			return e
		}()},
		// 2: a policy deny with two reasons.
		{2 * time.Minute, func() Entry {
			e := asAgent(agentA, runOne, base(OutcomeDenied, "policy", "policy_risk_high", "crm.export", bundleV1))
			e.Reasons = []string{"risk_high", "unmatched"}
			return e
		}()},
		// 3: a risk hold, score 79 in the approve band.
		{3 * time.Minute, func() Entry {
			e := asAgent(agentA, runTwo, base(OutcomeDenied, "risk", "hitl_required", "billing.lookup", bundleV1))
			e.DelegationID, e.RiskScore, e.RiskDecision = grantOne, ptrTo(79), "approve"
			return e
		}()},
		// 4: the resumed call, released by approval one.
		{4 * time.Minute, func() Entry {
			e := asAgent(agentA, runTwo, base(OutcomeAllowed, "approval", "policy_allow", "billing.lookup", bundleV1))
			e.Reasons, e.DelegationID, e.ApprovalID, e.RiskScore, e.RiskDecision = []string{"capability_allowed"}, grantOne, approvalOne, ptrTo(79), "approve"
			return e
		}()},
		// 5 and 6 share one timestamp (the keyset's tiebreak is the id).
		{5 * time.Minute, func() Entry {
			e := asAgent(agentB, "", base(OutcomeDenied, "kill", "kill_switch", "kb.search", bundleV2))
			e.KillID = killOne
			return e
		}()},
		{5 * time.Minute, asAgent(agentB, "", base(OutcomeDenied, "delegation", "delegation_missing", "repo.read_file", bundleV2))},
		// 7: the executor of an allowed call failed.
		{7 * time.Minute, asAgent(agentA, runOne, base(OutcomeFailed, "executor", "executor_error", "kb.search", bundleV2))},
		// 8: an agent the registry does not know; no trace id.
		{8 * time.Minute, func() Entry {
			e := asAgent(agentUnknown, "", base(OutcomeFlagged, "delegation", "orphan_sponsor", "kb.search", bundleV2))
			e.TraceID = "-"
			return e
		}()},
		// 9: a user's dry run of a tool that does not exist.
		{9 * time.Minute, func() Entry {
			e := base(OutcomeDenied, "capability", "no_capability", "nope.tool", bundleV2)
			e.DryRun, e.ActionID = true, ""
			return e
		}()},
		// 10 and 11 are outside the default window.
		{30 * time.Hour, asAgent(agentA, runOne, base(OutcomeDenied, "policy", "policy_unmatched", "kb.search", bundleV1))},
		{20 * 24 * time.Hour, func() Entry {
			e := base(OutcomeAllowed, "policy", "policy_allow", "kb.search", bundleV1)
			e.PrincipalType = PrincipalService
			return e
		}()},
	}
	for _, row := range rows {
		seed.ages = append(seed.ages, row.age)
		seed.ids = append(seed.ids, record(t, fx.app, tenantList, seed.now.Add(-row.age), row.entry))
	}
	// Another tenant's decisions, inside the same window, by an agent of its own.
	record(t, fx.app, tenantForgn, seed.now.Add(-time.Minute), asAgent(agentForeign, "", base(OutcomeDenied, "policy", "policy_unmatched", "kb.search", bundleV1)))
	record(t, fx.app, tenantForgn, seed.now.Add(-2*time.Minute), asAgent(agentForeign, "", base(OutcomeAllowed, "policy", "policy_allow", "kb.search", bundleV1)))
	return seed
}

var (
	listSeedOnce sync.Once
	listSeeded   listSeed
)

func listFixture(t *testing.T) (*itFixture, listSeed, http.Handler) {
	t.Helper()
	fx := mustFixture(t)
	listSeedOnce.Do(func() { listSeeded = seedListTenant(t, fx) })
	if len(listSeeded.ids) != 11 {
		t.Fatal("the list tenant was not seeded")
	}
	seed := listSeeded
	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return seed.now })))
	return fx, seed, handler
}

// rowsOf names the seeded rows of a page ("1 2 3"); an unknown id is "?".
func (s listSeed) rowsOf(items []Decision) string {
	var out []string
	for _, item := range items {
		name := "?"
		for i, id := range s.ids {
			if id == item.ID {
				name = fmt.Sprint(i + 1)
			}
		}
		out = append(out, name)
	}
	return strings.Join(out, " ")
}

// sameOrder compares a page with the expected rows, where rows 5 and 6 (one timestamp) may
// come in either order.
func sameOrder(got, want string) bool {
	return got == want || strings.Replace(got, "6 5", "5 6", 1) == want
}

func TestListFiltersOneByOneAndCombined(t *testing.T) {
	fx, seed, handler := listFixture(t)
	ctx := itContext(t, tenantList, "auditor")
	rfc := func(at time.Time) string { return url.QueryEscape(at.Format(time.RFC3339Nano)) }
	wide := "from=" + rfc(seed.now.Add(-31*24*time.Hour))
	for name, tc := range map[string]struct{ query, want string }{
		"default window: the last 24 hours":    {"", "1 2 3 4 5 6 7 8 9"},
		"blank form fields are absent":         {"?from=&to=&outcome=&reason=&capability=&agent_id=&run_id=&stage=&policy_bundle=&limit=&cursor=", "1 2 3 4 5 6 7 8 9"},
		"outcome":                              {"?outcome=denied", "2 3 5 6 9"},
		"outcome failed":                       {"?outcome=failed", "7"},
		"reason":                               {"?reason=policy_allow", "1 4"},
		"capability":                           {"?capability=kb.search", "1 5 7 8"},
		"agent_id":                             {"?agent_id=" + agentA, "1 2 3 4 7"},
		"run_id":                               {"?run_id=" + runTwo, "3 4"},
		"stage":                                {"?stage=delegation", "6 8"},
		"policy_bundle":                        {"?policy_bundle=" + url.QueryEscape(bundleV2), "5 6 7 8 9"},
		"outcome, agent and bundle":            {"?outcome=denied&agent_id=" + agentA + "&policy_bundle=" + url.QueryEscape(bundleV1), "2 3"},
		"capability, stage and a wide window":  {"?capability=kb.search&stage=policy&" + wide, "1 10 11"},
		"reason, run and capability":           {"?reason=policy_allow&run_id=" + runTwo + "&capability=billing.lookup", "4"},
		"filters that match nothing together":  {"?outcome=allowed&stage=kill", ""},
		"the widest window":                    {"?" + wide, "1 2 3 4 5 6 7 8 9 10 11"},
		"an explicit window, closed both ends": {"?from=" + rfc(seed.at(8)) + "&to=" + rfc(seed.at(3)), "3 4 5 6 7 8"},
		"only to: the 24 hours before it":      {"?to=" + rfc(seed.at(10).Add(time.Minute)), "10"},
		"only from":                            {"?from=" + rfc(seed.at(2)), "1 2"},
		"an agent of another tenant":           {"?agent_id=" + agentForeign, ""},
		"a capability nobody called":           {"?capability=payments.refund.execute", ""},
	} {
		page := getOK[Page](t, handler, ctx, "/v1/policy-decisions"+tc.query)
		if got := seed.rowsOf(page.Items); !sameOrder(got, tc.want) || page.NextCursor != nil || page.Items == nil {
			t.Errorf("%s: rows %q (next %v), want %q", name, got, page.NextCursor, tc.want)
		}
	}

	// Every field of the contract, with null for what a row does not have.
	page := getOK[Page](t, handler, ctx, "/v1/policy-decisions")
	byRow := map[int]Decision{}
	for _, item := range page.Items {
		for i, id := range seed.ids {
			if id == item.ID {
				byRow[i+1] = item
			}
		}
	}
	one, four, five, eight, nine := byRow[1], byRow[4], byRow[5], byRow[8], byRow[9]
	if !one.At.Equal(seed.at(1)) || one.At.Location() != time.UTC || one.Outcome != "allowed" || one.Stage != "policy" || one.Reason != "policy_allow" ||
		!reflect.DeepEqual(one.Reasons, []string{"capability_allowed"}) || one.Capability != "kb.search" || one.ToolVersion == nil || *one.ToolVersion != 1 ||
		one.Environment != "local" || one.DryRun || one.PrincipalType != "agent" || one.AgentID == nil || *one.AgentID != agentA ||
		one.AgentName == nil || *one.AgentName != "support-copilot" || one.AgentVersionID == nil || *one.AgentVersionID != versionA ||
		one.AgentRunID == nil || *one.AgentRunID != runOne || one.ActionID == nil || one.RiskScore == nil || *one.RiskScore != 12 ||
		one.RiskDecision == nil || *one.RiskDecision != "allow" || one.PolicyBundle != bundleV1 || one.DelegationID == nil || *one.DelegationID != grantOne ||
		one.ApprovalID != nil || one.KillID != nil || one.RequestID == "" || one.TraceID == nil || *one.TraceID != itTrace || one.AuditEventID == "" {
		t.Errorf("row 1 = %+v", one)
	}
	if four.Stage != "approval" || four.ApprovalID == nil || *four.ApprovalID != approvalOne || four.RiskScore == nil || *four.RiskScore != 79 || *four.RiskDecision != "approve" {
		t.Errorf("row 4 = %+v", four)
	}
	if five.KillID == nil || *five.KillID != killOne || five.AgentName == nil || *five.AgentName != "second-agent" || five.AgentRunID != nil || five.AgentVersionID != nil ||
		five.RiskScore != nil || five.RiskDecision != nil || !reflect.DeepEqual(five.Reasons, []string{"kill_switch"}) {
		t.Errorf("row 5 = %+v", five)
	}
	if eight.AgentID == nil || *eight.AgentID != agentUnknown || eight.AgentName != nil || eight.TraceID != nil || eight.Outcome != "flagged" {
		t.Errorf("row 8 = %+v", eight)
	}
	if nine.PrincipalType != "user" || nine.AgentID != nil || nine.AgentName != nil || nine.ActionID != nil || !nine.DryRun || nine.DelegationID != nil {
		t.Errorf("row 9 = %+v", nine)
	}
	// The raw JSON spells an absent value null and never omits a field.
	raw := unitGet(handler, ctx, "/v1/policy-decisions?stage=capability").Body.String()
	for _, field := range []string{`"agent_id":null`, `"agent_name":null`, `"agent_version_id":null`, `"agent_run_id":null`, `"action_id":null`, `"risk_score":null`,
		`"risk_decision":null`, `"delegation_id":null`, `"approval_id":null`, `"kill_id":null`, `"next_cursor":null`, `"dry_run":true`, `"reasons":["no_capability"]`} {
		if !strings.Contains(raw, field) {
			t.Errorf("JSON lacks %s: %s", field, raw)
		}
	}
	if empty := unitGet(handler, ctx, "/v1/policy-decisions?outcome=allowed&stage=kill").Body.String(); strings.TrimSpace(empty) != `{"items":[],"next_cursor":null}` {
		t.Errorf("empty page = %s", empty)
	}

	// Another tenant sees only its own rows, under every filter.
	foreign := itContext(t, tenantForgn, "auditor")
	theirs := getOK[Page](t, handler, foreign, "/v1/policy-decisions")
	if len(theirs.Items) != 2 || seed.rowsOf(theirs.Items) != "? ?" || *theirs.Items[0].AgentName != "foreign-agent" {
		t.Fatalf("another tenant's page = %+v", theirs.Items)
	}
	for _, query := range []string{"?agent_id=" + agentA, "?run_id=" + runOne, "?capability=billing.lookup", "?" + wide + "&policy_bundle=" + url.QueryEscape(bundleV2)} {
		if got := getOK[Page](t, handler, foreign, "/v1/policy-decisions"+query); len(got.Items) != 0 {
			t.Fatalf("another tenant reads %d rows with %s", len(got.Items), query)
		}
	}
	if got := getOK[Page](t, handler, itContext(t, tenantEmpty, "auditor"), "/v1/policy-decisions?"+wide); len(got.Items) != 0 || got.NextCursor != nil {
		t.Fatalf("a tenant with no decisions reads %+v", got)
	}

	// The window: 31 days is the widest, and the default follows the clock.
	assertError(t, unitGet(handler, ctx, "/v1/policy-decisions?from="+rfc(seed.now.Add(-31*24*time.Hour-time.Second))), http.StatusBadRequest,
		"ERROR_CODE_V1_INVALID_ARGUMENT", "time range exceeds 31 days")
	later := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }),
		WithClock(func() time.Time { return seed.now.Add(24*time.Hour - 5*time.Minute) })))
	if got := seed.rowsOf(getOK[Page](t, later, ctx, "/v1/policy-decisions").Items); !sameOrder(got, "1 2 3 4 5 6") {
		t.Fatalf("the default window a day later = %q", got)
	}
}

func TestListPagesByKeyset(t *testing.T) {
	_, seed, handler := listFixture(t)
	ctx := itContext(t, tenantList, "operator")
	walk := func(query string, limit int) (string, int) {
		t.Helper()
		var rows []Decision
		cursor, pages := "", 0
		for {
			target := "/v1/policy-decisions?limit=" + fmt.Sprint(limit) + query
			if cursor != "" {
				target += "&cursor=" + url.QueryEscape(cursor)
			}
			page := getOK[Page](t, handler, ctx, target)
			pages++
			if len(page.Items) > limit || (page.NextCursor != nil && len(page.Items) != limit) {
				t.Fatalf("page of %d with limit %d (next %v)", len(page.Items), limit, page.NextCursor)
			}
			rows = append(rows, page.Items...)
			if page.NextCursor == nil {
				break
			}
			if cursor = *page.NextCursor; pages > 20 {
				t.Fatal("paging does not end")
			}
		}
		for i := 1; i < len(rows); i++ {
			if rows[i].At.After(rows[i-1].At) || (rows[i].At.Equal(rows[i-1].At) && rows[i].ID >= rows[i-1].ID) {
				t.Fatalf("rows %d and %d are not newest first by (at, id)", i-1, i)
			}
		}
		return seed.rowsOf(rows), pages
	}
	whole := seed.rowsOf(getOK[Page](t, handler, ctx, "/v1/policy-decisions").Items)
	for limit, wantPages := range map[int]int{1: 9, 2: 5, 4: 3, 5: 2, 9: 1, 200: 1} {
		// Every row once, in the order of the unpaged read, also across the two rows that share
		// a timestamp.
		if got, pages := walk("", limit); got != whole || pages != wantPages {
			t.Errorf("limit %d: %q in %d pages, want %q in %d", limit, got, pages, whole, wantPages)
		}
	}
	if got, pages := walk("&outcome=denied", 2); !sameOrder(got, "2 3 5 6 9") || pages != 3 {
		t.Errorf("filtered paging = %q in %d pages", got, pages)
	}
	if got, pages := walk("&agent_id="+agentA+"&from="+url.QueryEscape(seed.now.Add(-31*24*time.Hour).Format(time.RFC3339)), 2); got != "1 2 3 4 7 10" || pages != 3 {
		t.Errorf("paging over a wide window = %q in %d pages", got, pages)
	}
	// The default page is 50 and the cursor of the last row of a full page is honoured even
	// when nothing follows it.
	first := getOK[Page](t, handler, ctx, "/v1/policy-decisions?limit=8")
	if first.NextCursor == nil {
		t.Fatal("a full page before the last row has no cursor")
	}
	last := getOK[Page](t, handler, ctx, "/v1/policy-decisions?limit=8&cursor="+url.QueryEscape(*first.NextCursor))
	if seed.rowsOf(last.Items) != "9" || last.NextCursor != nil {
		t.Fatalf("the last page = %q", seed.rowsOf(last.Items))
	}
	// A cursor is not tied to a tenant's data: another tenant's cursor reads only one's own.
	foreign := getOK[Page](t, handler, itContext(t, tenantForgn, "auditor"), "/v1/policy-decisions?limit=1")
	if foreign.NextCursor == nil {
		t.Fatal("no cursor in the other tenant")
	}
	for _, item := range getOK[Page](t, handler, ctx, "/v1/policy-decisions?cursor="+url.QueryEscape(*foreign.NextCursor)).Items {
		if seed.rowsOf([]Decision{item}) == "?" {
			t.Fatal("a cursor of another tenant returned a foreign row")
		}
	}
}

func TestSummaryGroupings(t *testing.T) {
	_, seed, handler := listFixture(t)
	ctx := itContext(t, tenantList, "auditor")
	// line is "<key>[|<key>]=<count>/<allowed>/<denied>" per group, in order.
	lines := func(s Summary) string {
		var out []string
		for _, g := range s.Groups {
			var keys []string
			for _, name := range s.GroupBy {
				value, ok := g.Keys[name]
				if !ok {
					t.Fatalf("group lacks key %s: %+v", name, g.Keys)
				}
				if value == nil {
					keys = append(keys, "null")
				} else {
					keys = append(keys, *value)
				}
			}
			if len(g.Keys) != len(s.GroupBy) {
				t.Fatalf("group keys %v for group_by %v", g.Keys, s.GroupBy)
			}
			out = append(out, fmt.Sprintf("%s=%d/%d/%d", strings.Join(keys, "|"), g.Count, g.Allowed, g.Denied))
		}
		return strings.Join(out, " ")
	}
	short := strings.NewReplacer(agentA, "A", agentB, "B", agentUnknown, "U", bundleV1, "v1", bundleV2, "v2")
	wide := "&from=" + url.QueryEscape(seed.now.Add(-31*24*time.Hour).Format(time.RFC3339))
	for name, tc := range map[string]struct {
		query string
		want  string
		total int64
	}{
		"outcome":       {"group_by=outcome", "denied=5/0/5 allowed=2/2/0 failed=1/0/0 flagged=1/0/0", 9},
		"capability":    {"group_by=capability", "kb.search=4/1/1 billing.lookup=2/1/1 crm.export=1/0/1 nope.tool=1/0/1 repo.read_file=1/0/1", 9},
		"reason":        {"group_by=reason", "policy_allow=2/2/0 delegation_missing=1/0/1 executor_error=1/0/0 hitl_required=1/0/1 kill_switch=1/0/1 no_capability=1/0/1 orphan_sponsor=1/0/0 policy_risk_high=1/0/1", 9},
		"stage":         {"group_by=stage", "delegation=2/0/1 policy=2/1/1 approval=1/1/0 capability=1/0/1 executor=1/0/0 kill=1/0/1 risk=1/0/1", 9},
		"policy_bundle": {"group_by=policy_bundle", "v2=5/0/3 v1=4/2/2", 9},
		// A null key (a caller that is not an agent) sorts after the named ones of its count.
		"agent_id":                      {"group_by=agent_id", "A=5/2/2 B=2/0/2 U=1/0/0 null=1/0/1", 9},
		"capability and outcome":        {"group_by=capability,outcome", "billing.lookup|allowed=1/1/0 billing.lookup|denied=1/0/1 crm.export|denied=1/0/1 kb.search|allowed=1/1/0 kb.search|denied=1/0/1 kb.search|failed=1/0/0 kb.search|flagged=1/0/0 nope.tool|denied=1/0/1 repo.read_file|denied=1/0/1", 9},
		"outcome and agent":             {"group_by=outcome,agent_id", "allowed|A=2/2/0 denied|A=2/0/2 denied|B=2/0/2 denied|null=1/0/1 failed|A=1/0/0 flagged|U=1/0/0", 9},
		"agent and reason, one agent":   {"group_by=agent_id,reason&agent_id=" + agentB, "B|delegation_missing=1/0/1 B|kill_switch=1/0/1", 2},
		"reason of an agent's denials":  {"group_by=reason&outcome=denied&agent_id=" + agentA, "hitl_required=1/0/1 policy_risk_high=1/0/1", 2},
		"a wide window":                 {"group_by=outcome" + wide, "denied=6/0/6 allowed=3/3/0 failed=1/0/0 flagged=1/0/0", 11},
		"stage of one capability, wide": {"group_by=stage&capability=kb.search" + wide, "policy=3/2/1 delegation=1/0/0 executor=1/0/0 kill=1/0/1", 6},
		"nothing matches":               {"group_by=reason&outcome=allowed&stage=kill", "", 0},
		"blank filters are absent":      {"group_by=policy_bundle&outcome=&reason=&from=&to=", "v2=5/0/3 v1=4/2/2", 9},
	} {
		summary := getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?"+tc.query)
		if got := short.Replace(lines(summary)); got != tc.want || summary.Total != tc.total || summary.Truncated || summary.Groups == nil {
			t.Errorf("%s:\n got %s (total %d, truncated %t)\nwant %s (total %d)", name, got, summary.Total, summary.Truncated, tc.want, tc.total)
		}
	}

	// from, to and group_by are echoed; first_at and last_at bound each group; agent_name is
	// resolved when agent_id is a key (either position) and null otherwise.
	byAgent := getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?group_by=agent_id")
	if !byAgent.From.Equal(seed.now.Add(-24*time.Hour)) || !byAgent.To.Equal(seed.now) || !reflect.DeepEqual(byAgent.GroupBy, []string{"agent_id"}) {
		t.Fatalf("summary header = %v %v %v", byAgent.From, byAgent.To, byAgent.GroupBy)
	}
	a, b, unknown, none := byAgent.Groups[0], byAgent.Groups[1], byAgent.Groups[2], byAgent.Groups[3]
	if *a.AgentName != "support-copilot" || !a.FirstAt.Equal(seed.at(7)) || !a.LastAt.Equal(seed.at(1)) || *b.AgentName != "second-agent" ||
		!b.FirstAt.Equal(seed.at(5)) || !b.LastAt.Equal(seed.at(5)) || unknown.AgentName != nil || none.AgentName != nil || none.Keys["agent_id"] != nil {
		t.Fatalf("agent groups = %+v", byAgent.Groups)
	}
	second := getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?group_by=outcome,agent_id")
	if !reflect.DeepEqual(second.GroupBy, []string{"outcome", "agent_id"}) || *second.Groups[0].AgentName != "support-copilot" || *second.Groups[2].AgentName != "second-agent" ||
		second.Groups[3].AgentName != nil {
		t.Fatalf("agent as the second key = %+v", second.Groups)
	}
	if byReason := getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?group_by=reason"); byReason.Groups[0].AgentName != nil {
		t.Fatal("agent_name without an agent key")
	}
	raw := unitGet(handler, ctx, "/v1/policy-decisions/summary?group_by=reason&outcome=allowed&stage=kill").Body.String()
	if !strings.Contains(raw, `"groups":[]`) || !strings.Contains(raw, `"total":0`) || !strings.Contains(raw, `"truncated":false`) || !strings.Contains(raw, `"group_by":["reason"]`) {
		t.Fatalf("empty summary = %s", raw)
	}

	// Another tenant's summary counts only its own two rows.
	theirs := getOK[Summary](t, handler, itContext(t, tenantForgn, "admin"), "/v1/policy-decisions/summary?group_by=outcome,agent_id")
	if got := strings.ReplaceAll(lines(theirs), agentForeign, "F"); got != "allowed|F=1/1/0 denied|F=1/0/1" || theirs.Total != 2 || *theirs.Groups[0].AgentName != "foreign-agent" {
		t.Fatalf("another tenant's summary = %s (total %d)", got, theirs.Total)
	}
}

// TestReadsAreAuthorizedAndAudited: each successful read appends one audit.read row in the
// reader's tenant, with counts and filter names and never a filter value; a refused read, a
// pack-off read and an invalid read append nothing.
func TestReadsAreAuthorizedAndAudited(t *testing.T) {
	fx, seed, handler := listFixture(t)
	count := func() (int, int) {
		return len(readAudits(t, fx.admin, tenantList, resourceList)), len(readAudits(t, fx.admin, tenantList, resourceSummary))
	}
	lists, summaries := count()

	for _, role := range []string{"admin", "auditor", "operator", "agent-owner"} {
		ctx := itContext(t, tenantList, role)
		getOK[Page](t, handler, ctx, "/v1/policy-decisions?limit=1")
		getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?group_by=outcome")
	}
	if l, s := count(); l != lists+4 || s != summaries+4 {
		t.Fatalf("audit.read rows after four roles = %d lists, %d summaries (from %d, %d)", l, s, lists, summaries)
	}
	lists, summaries = count()

	getOK[Page](t, handler, itContext(t, tenantList, "auditor"), "/v1/policy-decisions?limit=3&outcome=denied&agent_id="+agentA+"&capability=crm.export&run_id="+runOne)
	getOK[Summary](t, handler, itContext(t, tenantList, "auditor"), "/v1/policy-decisions/summary?group_by=capability,reason&stage=policy&policy_bundle="+url.QueryEscape(bundleV1))
	listRows, summaryRows := readAudits(t, fx.admin, tenantList, resourceList), readAudits(t, fx.admin, tenantList, resourceSummary)
	gotList, gotSummary := listRows[len(listRows)-1], summaryRows[len(summaryRows)-1]
	wantList := map[string]string{"items": "1", "more": "false", "filters": "outcome,capability,agent_id,run_id",
		"window_from": seed.now.Add(-24 * time.Hour).Format(time.RFC3339), "window_to": seed.now.Format(time.RFC3339)}
	wantSummary := map[string]string{"groups": "2", "truncated": "false", "group_by": "capability,reason", "filters": "stage,policy_bundle",
		"window_from": seed.now.Add(-24 * time.Hour).Format(time.RFC3339), "window_to": seed.now.Format(time.RFC3339)}
	if !reflect.DeepEqual(gotList, wantList) || !reflect.DeepEqual(gotSummary, wantSummary) {
		t.Fatalf("read audit payloads\n list    %v\n want    %v\n summary %v\n want    %v", gotList, wantList, gotSummary, wantSummary)
	}
	// The row is the reader's: a hashed actor, the request id, the RBAC label, no id anywhere.
	var actor, requestID, bundle, payload string
	if err := fx.admin.QueryRow(`SELECT actor, request_id, policy_bundle, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read'
		AND resource = 'policy_decisions' ORDER BY sequence DESC LIMIT 1`, tenantList).Scan(&actor, &requestID, &bundle, &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(actor, "principal:") || strings.Contains(actor, itAuditor) || requestID == "" || !strings.HasPrefix(bundle, "rbac.matrix.v2:") ||
		strings.Contains(payload, agentA) || strings.Contains(payload, runOne) || strings.Contains(payload, "crm.export") {
		t.Fatalf("read audit row = %s %s %s %s", actor, requestID, bundle, payload)
	}
	// No decision row for a read: audit.read is not a gateway decision.
	var decisions int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id WHERE e.action <> 'agp.tool.invoke'`).Scan(&decisions); err != nil || decisions != 0 {
		t.Fatalf("decision rows of other actions = %d: %v", decisions, err)
	}

	lists, summaries = count()
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		ctx := itContext(t, tenantList, role)
		assertError(t, unitGet(handler, ctx, "/v1/policy-decisions"), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		assertError(t, unitGet(handler, ctx, "/v1/policy-decisions/summary?group_by=outcome"), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	off := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return false })))
	assertError(t, unitGet(off, itContext(t, tenantList, "auditor"), "/v1/policy-decisions"), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, unitGet(off, itContext(t, tenantList, "auditor"), "/v1/policy-decisions/summary?group_by=outcome"), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	assertError(t, unitGet(handler, itContext(t, tenantList, "auditor"), "/v1/policy-decisions?outcome=nope"), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	assertError(t, unitGet(handler, itContext(t, tenantList, "auditor"), "/v1/policy-decisions/summary?group_by=tool"), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	if l, s := count(); l != lists || s != summaries {
		t.Fatalf("refused reads appended audit rows: %d lists, %d summaries (from %d, %d)", l, s, lists, summaries)
	}
}

// TestSummaryIsCappedAndIndexesServeTheFilters: a summary with more than MaxGroups groups
// returns the MaxGroups largest, flags the cut and still totals every row; and each filter of
// the contract is served by the index the migration names for it.
func TestSummaryIsCappedAndIndexesServeTheFilters(t *testing.T) {
	fx := mustFixture(t)
	const (
		bulkAgent = "01999999-0000-7000-8000-0000000a0b01"
		bulkRun   = "01999999-0000-7000-8000-0000000e0b01"
		rareTool  = "rare.tool"
		rareV     = "demo-authz-v9@sha256:9999999999999999999999999999999999999999999999999999999999999999"
	)
	now := time.Now().UTC().Truncate(time.Second)
	// 320 allowed rows over 201 capabilities (the first 119 twice), then three rare rows.
	for i := 0; i < 320; i++ {
		record(t, fx.app, tenantBulk, now.Add(-time.Duration(i+10)*time.Second), Entry{Outcome: OutcomeAllowed, Stage: "policy", Reason: "policy_allow",
			Capability: fmt.Sprintf("bulk.tool%03d", i%201), ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: bundleV1})
	}
	for i := 0; i < 3; i++ {
		record(t, fx.app, tenantBulk, now.Add(-time.Duration(i+1)*time.Second), Entry{Outcome: OutcomeDenied, Stage: "kill", Reason: "kill_switch", Capability: rareTool,
			ToolVersion: 1, Environment: "local", PrincipalType: PrincipalAgent, AgentID: bulkAgent, AgentRunID: bulkRun, PolicyBundle: rareV, KillID: killOne})
	}
	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return now })))
	ctx := itContext(t, tenantBulk, "auditor")
	summary := getOK[Summary](t, handler, ctx, "/v1/policy-decisions/summary?group_by=capability")
	if len(summary.Groups) != MaxGroups || !summary.Truncated || summary.Total != 323 {
		t.Fatalf("capped summary: %d groups, truncated %t, total %d", len(summary.Groups), summary.Truncated, summary.Total)
	}
	if first := summary.Groups[0]; *first.Keys["capability"] != rareTool || first.Count != 3 || first.Denied != 3 || summary.Groups[1].Count != 2 ||
		*summary.Groups[1].Keys["capability"] != "bulk.tool000" || summary.Groups[MaxGroups-1].Count != 1 {
		t.Fatalf("capped summary order: %+v ... %+v", summary.Groups[:2], summary.Groups[MaxGroups-1])
	}
	for i := 1; i < len(summary.Groups); i++ {
		if summary.Groups[i].Count > summary.Groups[i-1].Count {
			t.Fatalf("groups %d and %d are not ordered by count", i-1, i)
		}
	}
	if audits := readAudits(t, fx.admin, tenantBulk, resourceSummary); len(audits) != 1 || audits[0]["truncated"] != "true" || audits[0]["groups"] != "200" {
		t.Fatalf("read audit of the capped summary = %v", audits)
	}
	// A list page of the default size has a cursor here (323 rows), and the maximum page is 200.
	if page := getOK[Page](t, handler, ctx, "/v1/policy-decisions"); len(page.Items) != DefaultPage || page.NextCursor == nil {
		t.Fatalf("default page = %d rows", len(page.Items))
	}
	if page := getOK[Page](t, handler, ctx, "/v1/policy-decisions?limit=200"); len(page.Items) != MaxPage || page.NextCursor == nil {
		t.Fatalf("maximum page = %d rows", len(page.Items))
	}

	if _, err := fx.admin.Exec(`ANALYZE policy_decisions`); err != nil {
		t.Fatal(err)
	}
	// plan explains a statement as the application role with the tenant bound, with
	// sequential and bitmap scans discouraged so the plan names the index it reads in order.
	plan := func(q *query) string {
		t.Helper()
		var lines []string
		if err := itTenantTx(t, fx.app, tenantBulk, func(ctx context.Context, tx *sql.Tx) error {
			for _, stmt := range []string{`SET LOCAL enable_seqscan = off`, `SET LOCAL enable_bitmapscan = off`} {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return err
				}
			}
			rows, err := tx.QueryContext(ctx, `EXPLAIN (COSTS OFF) `+q.text.String(), q.args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var line string
				if err = rows.Scan(&line); err != nil {
					return err
				}
				lines = append(lines, line)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}
	window := Filter{From: now.Add(-24 * time.Hour), To: now}
	with := func(set func(*Filter)) Filter {
		f := window
		set(&f)
		return f
	}
	for name, tc := range map[string]struct {
		filter Filter
		index  string
	}{
		"no filter":     {window, "policy_decisions_time"},
		"capability":    {with(func(f *Filter) { f.Capability = rareTool }), "policy_decisions_capability"},
		"reason":        {with(func(f *Filter) { f.Reason = "kill_switch" }), "policy_decisions_reason"},
		"outcome":       {with(func(f *Filter) { f.Outcome = OutcomeDenied }), "policy_decisions_outcome"},
		"stage":         {with(func(f *Filter) { f.Stage = "kill" }), "policy_decisions_stage"},
		"policy_bundle": {with(func(f *Filter) { f.PolicyBundle = rareV }), "policy_decisions_bundle"},
		"agent_id":      {with(func(f *Filter) { f.AgentID = bulkAgent }), "policy_decisions_agent"},
		"run_id":        {with(func(f *Filter) { f.RunID = bulkRun }), "policy_decisions_run"},
	} {
		q, err := listQuery(tenantBulk, tc.filter, DefaultPage)
		if err != nil {
			t.Fatal(err)
		}
		got := plan(q)
		// The page is read in index order: the keyset needs no sort.
		if !strings.Contains(got, "using "+tc.index+" ") || strings.Contains(got, "Sort") || strings.Contains(got, "Seq Scan on policy_decisions") {
			t.Errorf("list with %s is not served in order by %s:\n%s", name, tc.index, got)
		}
	}
	// Every grouping aggregates one tenant's window: an index range scan bounded by the tenant
	// and the two ends of the window, never a scan of the table. policy_decisions_time is the
	// index built for it; on a table this small PostgreSQL 18 may as well skip-scan one of the
	// other (tenant_id, <low-cardinality column>, occurred_at) indexes, so the index name is
	// not pinned here. A filter narrows the summary through its own index.
	for _, groupBy := range [][]string{{GroupCapability}, {GroupReason, GroupOutcome}, {GroupAgentID}, {GroupStage, GroupPolicyBundle}} {
		got := plan(summaryQuery(tenantBulk, window, groupBy))
		if !strings.Contains(got, "Scan using policy_decisions_") || !strings.Contains(got, "Index Cond: ((tenant_id = ") || !strings.Contains(got, "(occurred_at >= ") ||
			!strings.Contains(got, "(occurred_at <= ") || strings.Contains(got, "Seq Scan on policy_decisions") {
			t.Errorf("summary by %v does not read the window as an index range scan:\n%s", groupBy, got)
		}
	}
	if got := plan(summaryQuery(tenantBulk, with(func(f *Filter) { f.Capability = rareTool }), []string{GroupReason})); !strings.Contains(got, "using policy_decisions_capability ") {
		t.Errorf("a summary of one capability does not use policy_decisions_capability:\n%s", got)
	}
	// The run timeline's join from an audit row to its decision row uses the unique index.
	var joinPlan []string
	if err := itTenantTx(t, fx.app, tenantBulk, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `EXPLAIN (COSTS OFF) SELECT d.risk_score FROM policy_decisions d WHERE d.audit_event_id = $1 AND d.tenant_id = $2`, itID(t), tenantBulk)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err = rows.Scan(&line); err != nil {
				return err
			}
			joinPlan = append(joinPlan, line)
		}
		return rows.Err()
	}); err != nil || !strings.Contains(strings.Join(joinPlan, "\n"), "policy_decisions_audit_event") {
		t.Fatalf("the audit-event lookup does not use its unique index (%v):\n%s", err, strings.Join(joinPlan, "\n"))
	}
}
