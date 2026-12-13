//go:build integration

package riskcontext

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/testkit/rlsprobe"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Postgres 18.6 integration (plan command 2): the same contracts as the unit tests, against
// the real store, forced RLS and the tenancy_app role; approval atomicity; cross-tenant
// isolation; the invoke-time read and its worst-case fallback when the source fails.

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type pgFixture struct {
	admin, app *sql.DB
	appDSN     string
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

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// requireRiskContext asserts the embedded runner applied governance 0013_risk_context
// (registered in the merge round after 0012); there is no direct-apply path any more.
func requireRiskContext(ctx context.Context, admin *sql.DB) error {
	versions, err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Versions(ctx)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version >= 13 {
			return nil
		}
	}
	return fmt.Errorf("governance below 13: 0013_risk_context was not applied by the runner")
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
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "riskcontext"},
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "riskcontext")); err != nil {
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
	if err = requireRiskContext(ctx, fx.admin); err != nil {
		return fx, err
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE riskcontext TO tenancy_app"} {
		if _, err = fx.admin.ExecContext(ctx, stmt); err != nil {
			return fx, err
		}
	}
	fx.appDSN = postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "riskcontext")
	if fx.app, err = sql.Open("postgres", fx.appDSN); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

// --- seeding (as tenancy_app, tenant-bound) ----------------------------------------------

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

func newUUID(t *testing.T) string {
	t.Helper()
	raw, err := randomHex(16)
	if err != nil {
		t.Fatal(err)
	}
	return raw[0:8] + "-" + raw[8:12] + "-7" + raw[13:16] + "-8" + raw[17:20] + "-" + raw[20:32]
}

func seedAgent(t *testing.T, db *sql.DB, tenant string) string {
	t.Helper()
	id := newUUID(t)
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
			sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'hosted','hosted','enforce','optional',$4,true,now(),now(),$5)`, id, tenant, "rc-agent-"+id, alice, "rc-agent-"+id); err != nil {
			t.Fatal(err)
		}
	})
	return id
}

// seedTool registers name with versions 1..n and returns it.
func seedTool(t *testing.T, db *sql.DB, tenant, name string, versions int) string {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		toolID := newUUID(t)
		if _, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,$3,'rc fixture',1,now(),now(),$4)`, toolID, tenant, name, "rc-tool-"+toolID); err != nil {
			t.Fatal(err)
		}
		for v := 1; v <= versions; v++ {
			id := newUUID(t)
			if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, base_risk, reversibility, environments,
				created_at, idempotency_key, classification) VALUES ($1,$2,$3,$4,'{"type":"object"}'::jsonb,'low','reversible',$5,now(),$6,'legacy')`,
				id, tenant, toolID, v, pq.Array([]string{"local"}), "rc-version-"+id); err != nil {
				t.Fatal(err)
			}
		}
	})
	return name
}

func uniqueTool(t *testing.T, prefix string) string {
	t.Helper()
	raw, _ := randomHex(4)
	return prefix + ".t" + raw
}

// --- harness over Postgres ---------------------------------------------------------------

type pgHarness struct {
	t       *testing.T
	fx      *pgFixture
	svc     *Service
	handler http.Handler
	now     time.Time
}

func newPGHarness(t *testing.T) *pgHarness {
	t.Helper()
	h := &pgHarness{t: t, fx: mustFixture(t), now: time.Now().UTC()}
	h.svc = NewService(h.fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return h.now }))
	h.handler = NewHandler(h.svc)
	return h
}

func (h *pgHarness) harness() *harness {
	return &harness{t: h.t, svc: h.svc, handler: h.handler, now: h.now}
}

func (h *pgHarness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func key(t *testing.T, prefix string) string {
	t.Helper()
	raw, _ := randomHex(6)
	return prefix + "-" + raw
}

// TestApproveAtomic: an approval writes the value, the decided proposal, its audit row and
// agp.risk.context.changed in ONE transaction (same xmin); a refused approval writes none of
// them. Audit and event payloads carry no principal or tenant identifiers.
func TestApproveAtomic(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	agent := seedAgent(t, h.fx.app, tenantA)
	p, rec := hh.propose(human(alice, key(t, "atomic")), trustBody(agent, 85, 0))
	mustStatus(t, rec, http.StatusCreated, "")
	audits, events := h.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantA), h.count(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, tenantA)

	// Refused (self-approval): nothing written.
	mustStatus(t, hh.do(human(alice, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusForbidden, ReasonSelfApproval)
	if a, e := h.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantA), h.count(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, tenantA); a != audits || e != events {
		t.Fatalf("refused approval wrote audit %d->%d events %d->%d", audits, a, events, e)
	}
	if h.count(`SELECT count(*) FROM agent_trust_scores WHERE agent_id = $1`, agent) != 0 {
		t.Fatal("refused approval wrote a value")
	}

	mustStatus(t, hh.do(human(bob, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusOK, "")
	var valueX, proposalX, auditX, eventX string
	var score, revision int
	var proposedBy, approvedBy string
	if err := h.fx.admin.QueryRow(`SELECT xmin::text, trust_score, revision, proposed_by::text, approved_by::text FROM agent_trust_scores WHERE agent_id = $1`, agent).
		Scan(&valueX, &score, &revision, &proposedBy, &approvedBy); err != nil {
		t.Fatal(err)
	}
	if score != 85 || revision != 1 || proposedBy != alice || approvedBy != bob {
		t.Fatalf("value = %d r%d %s/%s", score, revision, proposedBy, approvedBy)
	}
	if err := h.fx.admin.QueryRow(`SELECT xmin::text FROM risk_context_proposals WHERE id = $1 AND state = 'approved' AND decided_by = $2`, p.ID, bob).Scan(&proposalX); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := h.fx.admin.QueryRow(`SELECT xmin::text, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.risk.context.approve' ORDER BY sequence DESC LIMIT 1`, tenantA).
		Scan(&auditX, &payload); err != nil {
		t.Fatal(err)
	}
	var eventPayload string
	if err := h.fx.admin.QueryRow(`SELECT xmin::text, payload::text FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 AND aggregate_id = $3`, tenantA, EventChanged, p.ID).
		Scan(&eventX, &eventPayload); err != nil {
		t.Fatal(err)
	}
	if valueX != proposalX || valueX != auditX || valueX != eventX {
		t.Fatalf("approval not one transaction: value=%s proposal=%s audit=%s event=%s", valueX, proposalX, auditX, eventX)
	}
	for _, id := range []string{alice, bob, agent} {
		if strings.Contains(payload, id) || strings.Contains(eventPayload, id) {
			t.Fatalf("payload carries identifier %s: audit=%s event=%s", id, payload, eventPayload)
		}
	}
	var ev struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(eventPayload), &ev); err != nil || ev.Data["revision"] != "1" || ev.Data["value"] != "85" || ev.Data["kind"] != KindTrust {
		t.Fatalf("changed event data = %s (%v)", eventPayload, err)
	}
	// The proposal create was audited too, by the proposer, before the approval.
	if h.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.risk.context.propose'`, tenantA) < 1 {
		t.Fatal("proposal create not audited")
	}
}

// TestMakerCheckerPostgres: the unit contracts against the real store: replay, 409 key reuse
// (F30), self-approval, revision conflict under concurrent approvals, expiry, and the
// database's own two-person and append-only guards.
func TestMakerCheckerPostgres(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	agent := seedAgent(t, h.fx.app, tenantA)
	tool := seedTool(t, h.fx.app, tenantA, uniqueTool(t, "payments.refund"), 1)

	k := key(t, "replay")
	first, rec := hh.propose(human(alice, k), blastBody(tool, 1, 2, 0))
	mustStatus(t, rec, http.StatusCreated, "")
	again, rec := hh.propose(human(alice, k), blastBody(tool, 1, 2, 0))
	mustStatus(t, rec, http.StatusCreated, "")
	if again.ID != first.ID || h.count(`SELECT count(*) FROM risk_context_proposals WHERE subject = $1`, tool+"@1") != 1 {
		t.Fatalf("replay created a second proposal: %s vs %s", again.ID, first.ID)
	}
	_, rec = hh.propose(human(alice, k), blastBody(tool, 1, 3, 0))
	mustStatus(t, rec, http.StatusConflict, ReasonKeyReuse)
	_, rec = hh.propose(human(bob, k), blastBody(tool, 1, 2, 0))
	mustStatus(t, rec, http.StatusConflict, ReasonKeyReuse)

	_, rec = hh.propose(human(alice, key(t, "v")), trustBody(missing, 50, 0))
	mustStatus(t, rec, http.StatusNotFound, "")
	_, rec = hh.propose(human(alice, key(t, "v")), blastBody(tool, 2, 3, 0))
	mustStatus(t, rec, http.StatusNotFound, "")
	_, rec = hh.propose(human(alice, key(t, "v")), trustBody(agent, 101, 0))
	mustStatus(t, rec, http.StatusBadRequest, "")

	mustStatus(t, hh.do(human(alice, ""), http.MethodPost, approvePath(first.ID), ""), http.StatusForbidden, ReasonSelfApproval)

	// Concurrent approvals of two proposals on the same base: exactly one wins, one is 409.
	second, _ := hh.propose(human(alice, key(t, "race")), blastBody(tool, 1, 4, 0))
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, id := range []string{first.ID, second.ID} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			req := (&harness{t: t, handler: h.handler}).do
			codes <- req(human(carol, ""), http.MethodPost, approvePath(id), "").Code
		}(id)
	}
	wg.Wait()
	close(codes)
	got := map[int]int{}
	for c := range codes {
		got[c]++
	}
	if got[http.StatusOK] != 1 || got[http.StatusConflict] != 1 {
		t.Fatalf("concurrent approvals = %v, want one 200 and one 409", got)
	}
	if h.count(`SELECT revision FROM tool_blast_radius WHERE tool_name = $1 AND tool_version = 1`, tool) != 1 {
		t.Fatal("concurrent approvals advanced the revision twice")
	}

	// Expiry: a proposal 7 days old is recorded expired and refused.
	old, _ := hh.propose(human(alice, key(t, "exp")), trustBody(agent, 40, 0))
	h.now = h.now.Add(ProposalTTL)
	mustStatus(t, (&harness{t: t, handler: h.handler}).do(human(bob, ""), http.MethodPost, approvePath(old.ID), ""), http.StatusPreconditionFailed, ReasonExpired)
	if h.count(`SELECT count(*) FROM risk_context_proposals WHERE id = $1 AND state = 'expired' AND decided_by IS NULL`, old.ID) != 1 ||
		h.count(`SELECT count(*) FROM outbox_events WHERE event_type = $1 AND aggregate_id = $2`, EventExpired, old.ID) != 1 {
		t.Fatal("expiry not recorded with its event")
	}
	if h.count(`SELECT count(*) FROM agent_trust_scores WHERE agent_id = $1`, agent) != 0 {
		t.Fatal("expired proposal wrote a value")
	}

	// Database guards (as the application role).
	inTenantErr := func(stmt string, args ...any) error {
		ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
		tx, err := h.fx.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, stmt, args...)
		return err
	}
	for name, stmt := range map[string]string{
		"self_approved_value":   `INSERT INTO agent_trust_scores (tenant_id, agent_id, trust_score, revision, updated_at, proposed_by, approved_by) VALUES ('` + tenantA + `', '` + agent + `', 50, 1, now(), '` + alice + `', '` + alice + `')`,
		"delete_proposal":       `DELETE FROM risk_context_proposals WHERE id = '` + first.ID + `'`,
		"rewrite_value":         `UPDATE risk_context_proposals SET value = 1 WHERE id = '` + second.ID + `'`,
		"reopen_decided":        `UPDATE risk_context_proposals SET state = 'pending', decided_by = NULL, decided_at = NULL WHERE state <> 'pending'`,
		"skip_revision":         `UPDATE tool_blast_radius SET revision = revision + 2 WHERE tool_name = '` + tool + `'`,
		"delete_value":          `DELETE FROM tool_blast_radius WHERE tool_name = '` + tool + `'`,
		"self_approve_proposal": `UPDATE risk_context_proposals SET state = 'approved', decided_by = proposed_by, decided_at = now() WHERE id = '` + second.ID + `'`,
	} {
		if err := inTenantErr(stmt); err == nil {
			t.Fatalf("%s: the database accepted it", name)
		}
	}
}

// TestRiskContextCrossTenant: another tenant's proposals, values and registry subjects are
// 404 through the API and never used by the invoke-time read; an unbound session sees nothing.
func TestRiskContextCrossTenant(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	agent := seedAgent(t, h.fx.app, tenantA)
	tool := seedTool(t, h.fx.app, tenantA, uniqueTool(t, "crm.contact"), 1)
	p, _ := hh.propose(human(alice, key(t, "xt")), trustBody(agent, 95, 0))
	mustStatus(t, hh.do(human(bob, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusOK, "")
	q, _ := hh.propose(human(alice, key(t, "xt")), blastBody(tool, 1, 1, 0))
	mustStatus(t, hh.do(human(bob, ""), http.MethodPost, approvePath(q.ID), ""), http.StatusOK, "")
	pending, _ := hh.propose(human(alice, key(t, "xt")), trustBody(agent, 10, 1))

	other := func(principal, k string) caller { c := human(principal, k); c.tenant = tenantB; return c }
	notFound := hh.do(other(carol, ""), http.MethodGet, "/v1/risk/context/agents/"+missing, "").Body.String()
	for name, rec := range map[string]string{
		"get_trust": hh.do(other(carol, ""), http.MethodGet, "/v1/risk/context/agents/"+agent, "").Body.String(),
		"approve":   hh.do(other(carol, ""), http.MethodPost, approvePath(pending.ID), "").Body.String(),
		"reject":    hh.do(other(carol, ""), http.MethodPost, rejectPath(pending.ID), "").Body.String(),
		"get_blast": hh.do(other(carol, ""), http.MethodGet, "/v1/risk/context/tools/"+tool+"/versions/1", "").Body.String(),
		"propose_for": func() string {
			_, r := hh.propose(other(carol, key(t, "xt-b")), trustBody(agent, 99, 0))
			return r.Body.String()
		}(),
	} {
		var e struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal([]byte(rec), &e)
		if e.Code != "ERROR_CODE_V1_NOT_FOUND" || rec != notFound {
			t.Fatalf("%s from tenant B = %s, want the byte-identical missing-resource 404 %s", name, rec, notFound)
		}
	}
	if h.count(`SELECT count(*) FROM risk_context_proposals WHERE id = $1 AND state = 'pending'`, pending.ID) != 1 {
		t.Fatal("tenant B changed tenant A's proposal")
	}

	src := NewSource(h.fx.app)
	if blast, trust := src.Resolve(context.Background(), tenantA, agent, tool, 1); blast != 1 || trust != 95 {
		t.Fatalf("tenant A read = (%d,%d), want (1,95)", blast, trust)
	}
	if blast, trust := src.Resolve(context.Background(), tenantB, agent, tool, 1); blast != WorstBlast || trust != WorstTrust {
		t.Fatalf("tenant B read of A's values = (%d,%d), want worst case", blast, trust)
	}
	// RLS: the application role without a bound tenant sees no row at all.
	var n int
	if err := h.fx.app.QueryRow(`SELECT (SELECT count(*) FROM agent_trust_scores) + (SELECT count(*) FROM tool_blast_radius) + (SELECT count(*) FROM risk_context_proposals)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unbound session saw %d rows (%v)", n, err)
	}
	for _, table := range []string{"agent_trust_scores", "tool_blast_radius", "risk_context_proposals"} {
		var forced bool
		var nullable string
		if err := h.fx.admin.QueryRow(`SELECT c.relforcerowsecurity, a.attnotnull::text FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
			WHERE c.relname = $1 AND a.attname = 'tenant_id'`, table).Scan(&forced, &nullable); err != nil || !forced || nullable != "true" {
			t.Fatalf("%s: forced RLS=%v tenant_id NOT NULL=%s (%v)", table, forced, nullable, err)
		}
	}
	// for each mutable table, an UPDATE that is legal for tenant A (a value revision
	// advanced by one; a pending proposal decided by a second person) affects A's row and is rolled
	// back; the identical UPDATE bound to tenant B succeeds with zero rows.
	dbs := rlsprobe.TenantDBs{App: h.fx.app, Admin: h.fx.admin}
	for _, probe := range []rlsprobe.TenantUpdate{
		{Table: "agent_trust_scores", Count: `SELECT count(*) FROM agent_trust_scores WHERE tenant_id = $1 AND agent_id = $2`,
			Update:    `UPDATE agent_trust_scores SET trust_score = 50, revision = revision + 1, updated_at = now() WHERE tenant_id = $1 AND agent_id = $2`,
			CountArgs: []any{tenantA, agent}},
		{Table: "tool_blast_radius", Count: `SELECT count(*) FROM tool_blast_radius WHERE tenant_id = $1 AND tool_name = $2 AND tool_version = 1`,
			Update:    `UPDATE tool_blast_radius SET blast_radius = 2, revision = revision + 1, updated_at = now() WHERE tenant_id = $1 AND tool_name = $2 AND tool_version = 1`,
			CountArgs: []any{tenantA, tool}},
		{Table: "risk_context_proposals", Count: `SELECT count(*) FROM risk_context_proposals WHERE tenant_id = $1 AND id = $2 AND state = 'pending'`,
			Update:    `UPDATE risk_context_proposals SET state = 'rejected', decided_by = $3, decided_at = now() WHERE tenant_id = $1 AND id = $2 AND state = 'pending'`,
			CountArgs: []any{tenantA, pending.ID}, UpdateArgs: []any{tenantA, pending.ID, bob}},
	} {
		rlsprobe.AssertTenantUpdateIsolated(t, dbs, tenantA, tenantB, probe)
	}
}

// TestResolveFromPostgres: the invoke-time read returns approved values; a stale value (its
// agent soft-deleted) is worst case; a locked, unreadable or closed source is worst case.
func TestResolveFromPostgres(t *testing.T) {
	h := newPGHarness(t)
	hh := h.harness()
	agent := seedAgent(t, h.fx.app, tenantA)
	tool := seedTool(t, h.fx.app, tenantA, uniqueTool(t, "files.share"), 1)
	for _, body := range []string{trustBody(agent, 70, 0), blastBody(tool, 1, 2, 0)} {
		p, _ := hh.propose(human(alice, key(t, "rs")), body)
		mustStatus(t, hh.do(human(bob, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusOK, "")
	}
	// the default 50ms read limit can be exceeded under heavy host load (it fails safe to
	// the worst case, which flakes the assertions below); only the locked-source subtest needs a
	// short limit, so the shared source gets a generous one via the test-only option.
	src := NewSource(h.fx.app, WithResolveTimeout(5*time.Second))
	if blast, trust := src.Resolve(context.Background(), tenantA, agent, tool, 1); blast != 2 || trust != 70 {
		t.Fatalf("approved read = (%d,%d), want (2,70)", blast, trust)
	}
	if blast, trust := src.Resolve(context.Background(), tenantA, "", tool, 1); blast != 2 || trust != WorstTrust {
		t.Fatalf("non-agent read = (%d,%d), want (2,0)", blast, trust)
	}

	t.Run("locked_source_times_out", func(t *testing.T) {
		lock, err := h.fx.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback() }()
		if _, err = lock.Exec("LOCK TABLE agent_trust_scores IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		short := NewSource(h.fx.app, WithResolveTimeout(50*time.Millisecond))
		if blast, trust := short.Resolve(context.Background(), tenantA, agent, tool, 1); blast != WorstBlast || trust != WorstTrust {
			t.Fatalf("locked read = (%d,%d), want worst case", blast, trust)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("locked read took %s", time.Since(start))
		}
	})
	t.Run("closed_db", func(t *testing.T) {
		db, err := sql.Open("postgres", h.fx.appDSN)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		if blast, trust := NewSource(db).Resolve(context.Background(), tenantA, agent, tool, 1); blast != WorstBlast || trust != WorstTrust {
			t.Fatalf("closed db read = (%d,%d), want worst case", blast, trust)
		}
	})
	t.Run("stale_tool", func(t *testing.T) {
		// Its own tool, so the agent-side subtests are unaffected: approved blast 3, then the
		// tool is soft-deleted and its value is never used again (worst case), trust unchanged.
		gone := seedTool(t, h.fx.app, tenantA, uniqueTool(t, "files.purge"), 1)
		p, _ := hh.propose(human(alice, key(t, "rs-tool")), blastBody(gone, 1, 3, 0))
		mustStatus(t, hh.do(human(bob, ""), http.MethodPost, approvePath(p.ID), ""), http.StatusOK, "")
		if blast, trust := src.Resolve(context.Background(), tenantA, agent, gone, 1); blast != 3 || trust != 70 {
			t.Fatalf("live tool read = (%d,%d), want (3,70)", blast, trust)
		}
		inTenant(t, h.fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) {
			if _, err := tx.ExecContext(ctx, `UPDATE tools SET deleted_at = now() WHERE name = $1`, gone); err != nil {
				t.Fatal(err)
			}
		})
		if blast, trust := src.Resolve(context.Background(), tenantA, agent, gone, 1); blast != WorstBlast || trust != 70 {
			t.Fatalf("deleted tool read = (%d,%d), want (5,70)", blast, trust)
		}
	})
	t.Run("stale_agent", func(t *testing.T) {
		inTenant(t, h.fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) {
			if _, err := tx.ExecContext(ctx, `UPDATE agents SET deleted_at = now() WHERE id = $1`, agent); err != nil {
				t.Fatal(err)
			}
		})
		if blast, trust := src.Resolve(context.Background(), tenantA, agent, tool, 1); blast != 2 || trust != WorstTrust {
			t.Fatalf("deleted agent read = (%d,%d), want (2,0)", blast, trust)
		}
	})
}

// TestRiskContextMigrationDownUp: 0013 down removes every object and up re-creates it.
func TestRiskContextMigrationDownUp(t *testing.T) {
	fx := mustFixture(t)
	down, err := os.ReadFile("../../../../migrations/modules/governance/0013_risk_context.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile("../../../../migrations/modules/governance/0013_risk_context.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }() // leave the shared fixture untouched
	if _, err = tx.Exec(string(down)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = tx.QueryRow(`SELECT count(*) FROM pg_class WHERE relname IN ('agent_trust_scores','tool_blast_radius','risk_context_proposals')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("after down: %d tables (%v)", n, err)
	}
	if _, err = tx.Exec(string(up)); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(`SELECT count(*) FROM pg_class WHERE relname IN ('agent_trust_scores','tool_blast_radius','risk_context_proposals')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("after up: %d tables (%v)", n, err)
	}
}
