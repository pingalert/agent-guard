//go:build integration

package deprovision

// cascade integration: its own PostgreSQL 18.6 migrated with the embedded
// runner (governance 0033 included), the application role tenancy_app under FORCE RLS, the real
// delegation and HITL services built without WithPack, and the workflows in Temporal's test
// environment over the real activities.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	sdktemporal "go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA = "01999999-0000-7000-8000-0000000000a1"
	tenantB = "01999999-0000-7000-8000-0000000000a2"
	// cascadeActorDigest inputs: the delegation audit actor of the cascade service principal.
	cascadeServicePrincipal = "00000000-0000-7000-8000-000000004174"
	testEnvironment         = "ci"
)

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

func startFixture() (*pgFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := hexOf(18), hexOf(18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "cascades"},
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
	if fx.admin, err = sql.Open("postgres", dsn(host, mapped.Port(), "postgres", password)); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = fx.admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE cascades TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", dsn(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

func dsn(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/cascades"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func hexOf(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func newID(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func keyOf(cascadeID, rowID string) string { return "deprovision:" + sha(cascadeID+":"+rowID) }

// asApp runs fn as tenancy_app in a transaction bound to tenant ("" binds none).
func asApp(t *testing.T, tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
	t.Helper()
	fx := mustFixture(t)
	ctx := context.Background()
	if tenant != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if tenant != "" {
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func mustApp(t *testing.T, tenant string, fn func(ctx context.Context, tx *sql.Tx) error) {
	t.Helper()
	if err := asApp(t, tenant, fn); err != nil {
		t.Fatal(err)
	}
}

func exec(query string, args ...any) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
}

// insertGrant seeds one active delegation of grantor (parent "" for a root at depth 1).
func insertGrant(t *testing.T, tenant, id, grantor, parent string, depth int) {
	t.Helper()
	var p any
	if parent != "" {
		p = parent
	}
	now := time.Now().UTC()
	mustApp(t, tenant, exec(`INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, parent_id, capabilities,
		environments, not_before, expires_at, chain_depth, sponsor_principal_id, state, created_at, idempotency_key)
		VALUES ($1, $2, $3, $4, $5, '{github.pr.merge}', '{ci}', $6, $7, $8, $9, 'active', $6, $10)`,
		id, tenant, grantor, newID(t), p, now.Add(-time.Hour), now.Add(24*time.Hour), depth, newID(t), "seed:"+id))
}

func revokeGrantRaw(t *testing.T, tenant, id string) {
	t.Helper()
	mustApp(t, tenant, exec(`UPDATE delegations SET state = 'revoked', revoked_at = now() WHERE id = $1`, id))
}

func grantState(t *testing.T, id string) (state string, revoked bool) {
	t.Helper()
	var at sql.NullTime
	if err := mustFixture(t).admin.QueryRow(`SELECT state, revoked_at FROM delegations WHERE id = $1`, id).Scan(&state, &at); err != nil {
		t.Fatal(err)
	}
	return state, at.Valid
}

// request states for insertRequest.
type reqShape struct {
	state, token, resume string
	past                 bool
}

var (
	reqPending      = reqShape{state: "pending", token: "none", resume: "waiting"}
	reqPendingPast  = reqShape{state: "pending", token: "none", resume: "waiting", past: true}
	reqApproved     = reqShape{state: "approved", token: "none", resume: "waiting"}
	reqApprovedTokn = reqShape{state: "approved", token: "issued", resume: "waiting"}
	reqDenied       = reqShape{state: "denied", token: "none", resume: "waiting"}
)

// insertRequest seeds one approval request filed by requester.
func insertRequest(t *testing.T, tenant, id, requester string, shape reqShape) {
	t.Helper()
	now := time.Now().UTC()
	created, expires := now.Add(-time.Minute), now.Add(24*time.Hour)
	if shape.past {
		created, expires = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	}
	var decider, decided, jti any
	if shape.state != "pending" {
		decided = now.Add(-30 * time.Second)
	}
	if shape.state == "approved" || shape.state == "denied" {
		decider = newID(t)
	}
	if shape.token != "none" {
		jti = newID(t)
	}
	mustApp(t, tenant, exec(`INSERT INTO hitl_approval_requests (id, tenant_id, kind, agent_run_id, capability, tool_version, resource_type,
		resource_id, environment, args_ref, args_sha256, risk_score, risk_breakdown, state, requester_principal_id, decider_principal_id,
		created_at, expires_at, decided_at, token_state, token_jti, resume_state, idempotency_key, request_sha256, requester_principal_type, run_bound)
		VALUES ($1, $2, 'tool_invoke', $3, 'github.pr.merge', 1, 'repository', $4, 'ci', $5, $6, 80, '[]'::jsonb, $7, $8, $9,
		$10, $11, $12, $13, $14, $15, $16, $6, 'user', false)`,
		id, tenant, newID(t), newID(t), "tenants/"+tenant+"/hitl/approvals/"+id, sha(id), shape.state, requester, decider,
		created, expires, decided, shape.token, jti, shape.resume, "seed:"+id))
}

func requestRow(t *testing.T, id string) (state, token, resume string, decided, resumed, decider bool) {
	t.Helper()
	var d, r sql.NullTime
	var who sql.NullString
	if err := mustFixture(t).admin.QueryRow(`SELECT state, token_state, resume_state, decided_at, resumed_at, decider_principal_id::text
		FROM hitl_approval_requests WHERE id = $1`, id).Scan(&state, &token, &resume, &d, &r, &who); err != nil {
		t.Fatal(err)
	}
	return state, token, resume, d.Valid, r.Valid, who.Valid
}

// writes counts the tenant's audit rows and outbox events (as the owner).
func writes(t *testing.T, tenant string) int {
	t.Helper()
	var n int
	if err := mustFixture(t).admin.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1) +
		(SELECT count(*) FROM outbox_events WHERE tenant_id = $1)`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func services(t *testing.T, opts ...int) (*delegation.Service, *hitl.Service) {
	t.Helper()
	db := mustFixture(t).app
	if len(opts) == 1 {
		return delegation.NewService(db, delegation.WithCascadePageSize(opts[0])), hitl.NewService(db, hitl.WithCascadePageSize(opts[0]))
	}
	return delegation.NewService(db), hitl.NewService(db)
}

// revokeAll loops RevokeGrantsPage until a page is done; it returns the pages and the count.
func revokeAll(t *testing.T, d *delegation.Service, tenant, login, cascade string) (pages, revoked int, err error) {
	t.Helper()
	after := ""
	for {
		p, err := d.RevokeGrantsPage(context.Background(), tenant, login, cascade, testEnvironment, after)
		if err != nil {
			return pages, revoked, err
		}
		pages, revoked = pages+1, revoked+p.Revoked
		if p.Done {
			return pages, revoked, nil
		}
		after = p.Last
	}
}

func settleAll(t *testing.T, h *hitl.Service, tenant, login, cascade string) (pages, settled int, err error) {
	t.Helper()
	after := ""
	for {
		p, err := h.SettleRequestsPage(context.Background(), tenant, login, cascade, testEnvironment, after)
		if err != nil {
			return pages, settled, err
		}
		pages, settled = pages+1, settled+p.Settled
		if p.Done {
			return pages, settled, nil
		}
		after = p.Last
	}
}

func sorted(ids ...string) []string {
	out := append([]string(nil), ids...)
	slices.Sort(out)
	return out
}

// TestRevokeGrantsOfChain (F11, F12, F13, F37): every active grant of L and every active
// descendant (also under a root revoked by someone else) is revoked with its audit row and event;
// the revoked root is never selected; another grantor's and another tenant's grants stay active.
func TestRevokeGrantsOfChain(t *testing.T) {
	login, other, cascade := newID(t), newID(t), newID(t)
	g1, g2, g3, g4, g5, g6, m1, b1 := newID(t), newID(t), newID(t), newID(t), newID(t), newID(t), newID(t), newID(t)
	insertGrant(t, tenantA, g1, login, "", 1)
	insertGrant(t, tenantA, g2, newID(t), g1, 2)
	insertGrant(t, tenantA, g3, newID(t), g2, 3)
	insertGrant(t, tenantA, g4, login, "", 1)
	insertGrant(t, tenantA, g5, login, "", 1)
	insertGrant(t, tenantA, g6, newID(t), g5, 2)
	revokeGrantRaw(t, tenantA, g5)
	insertGrant(t, tenantA, m1, other, "", 1)
	insertGrant(t, tenantB, b1, login, "", 1)
	d, _ := services(t)
	if _, revoked, err := revokeAll(t, d, tenantA, login, cascade); err != nil || revoked != 5 {
		t.Fatalf("revoke = %d %v", revoked, err)
	}
	for _, id := range []string{g1, g2, g3, g4, g6} {
		if state, at := grantState(t, id); state != "revoked" || !at {
			t.Fatalf("grant %s: %s revoked_at %v", id, state, at)
		}
	}
	for _, id := range []string{m1, b1} {
		if state, _ := grantState(t, id); state != "active" {
			t.Fatalf("grant %s of another grantor or tenant is %s", id, state)
		}
	}
	actor := "principal:" + sha("ent-harness/actor/v1:"+tenantA+":"+cascadeServicePrincipal)
	for _, id := range []string{g1, g2, g3, g4, g6} {
		var eventType, subject, reason string
		if err := mustFixture(t).admin.QueryRow(`SELECT event_type, aggregate_id, payload->'data'->>'reason' FROM outbox_events
			WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, keyOf(cascade, id)).Scan(&eventType, &subject, &reason); err != nil {
			t.Fatalf("event of %s: %v", id, err)
		}
		if eventType != "agp.delegation.revoked" || subject != id || reason != "grantor_deprovisioned" {
			t.Fatalf("event of %s: %s %s %s", id, eventType, subject, reason)
		}
	}
	var audits int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.delegation.revoke'
		AND actor = $2 AND payload_redacted->>'reason' = 'grantor_deprovisioned' AND occurred_at > now() - interval '5 minutes'`,
		tenantA, actor).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits < 5 {
		t.Fatalf("cascade revocation audit rows %d, want at least 5 (actor %s)", audits, actor)
	}
	var g5Key int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, keyOf(cascade, g5)).Scan(&g5Key); err != nil || g5Key != 0 {
		t.Fatalf("g5 (revoked by someone else) got a cascade event: %d %v", g5Key, err)
	}
	listed, err := d.CascadeRevocations(context.Background(), tenantA, login, cascade)
	if err != nil {
		t.Fatal(err)
	}
	if want := sorted(g1, g2, g3, g4, g6); !slices.Equal(listed, want) {
		t.Fatalf("CascadeRevocations %v, want %v", listed, want)
	}
}

// TestRevokeGrantsOfIdempotent (F14): a second loop writes nothing and the evidence list is
// unchanged.
func TestRevokeGrantsOfIdempotent(t *testing.T) {
	login, cascade := newID(t), newID(t)
	g1, g2 := newID(t), newID(t)
	insertGrant(t, tenantA, g1, login, "", 1)
	insertGrant(t, tenantA, g2, newID(t), g1, 2)
	d, _ := services(t)
	if _, n, err := revokeAll(t, d, tenantA, login, cascade); err != nil || n != 2 {
		t.Fatalf("first run = %d %v", n, err)
	}
	first, err := d.CascadeRevocations(context.Background(), tenantA, login, cascade)
	if err != nil {
		t.Fatal(err)
	}
	before := writes(t, tenantA)
	if _, n, err := revokeAll(t, d, tenantA, login, cascade); err != nil || n != 2 {
		t.Fatalf("second run = %d %v", n, err)
	}
	if after := writes(t, tenantA); after != before {
		t.Fatalf("second run wrote %d rows", after-before)
	}
	second, err := d.CascadeRevocations(context.Background(), tenantA, login, cascade)
	if err != nil || !slices.Equal(first, second) || len(first) != 2 {
		t.Fatalf("evidence list %v -> %v %v", first, second, err)
	}
}

// TestRevokeGrantsOfPaged (F37): with the page size lowered to 2, seven grants and five open
// requests are all settled over several pages, and a re-run writes nothing.
func TestRevokeGrantsOfPaged(t *testing.T) {
	login, cascade := newID(t), newID(t)
	var grants, requests []string
	for i := 0; i < 7; i++ {
		id := newID(t)
		insertGrant(t, tenantA, id, login, "", 1)
		grants = append(grants, id)
	}
	for i := 0; i < 5; i++ {
		id := newID(t)
		shape := reqPending
		if i%2 == 1 {
			shape = reqApproved
		}
		insertRequest(t, tenantA, id, login, shape)
		requests = append(requests, id)
	}
	d, h := services(t, 2)
	pages, n, err := revokeAll(t, d, tenantA, login, cascade)
	if err != nil || n != 7 || pages < 4 {
		t.Fatalf("grants: pages %d revoked %d %v", pages, n, err)
	}
	pages, n, err = settleAll(t, h, tenantA, login, cascade)
	if err != nil || n != 5 || pages < 3 {
		t.Fatalf("requests: pages %d settled %d %v", pages, n, err)
	}
	for _, id := range grants {
		if state, _ := grantState(t, id); state != "revoked" {
			t.Fatalf("grant %s %s", id, state)
		}
	}
	for _, id := range requests {
		if state, _, resume, _, _, _ := requestRow(t, id); state == "pending" || (state == "approved" && resume != "failed") {
			t.Fatalf("request %s %s %s", id, state, resume)
		}
	}
	listed, err := d.CascadeRevocations(context.Background(), tenantA, login, cascade)
	if err != nil || !slices.Equal(listed, sorted(grants...)) {
		t.Fatalf("paged evidence list %v %v", listed, err)
	}
	settled, err := h.CascadeSettlements(context.Background(), tenantA, login, cascade)
	if err != nil || len(settled) != 5 {
		t.Fatalf("paged settlements %v %v", settled, err)
	}
	before := writes(t, tenantA)
	if _, n, err = revokeAll(t, d, tenantA, login, cascade); err != nil || n != 7 {
		t.Fatalf("grants re-run %d %v", n, err)
	}
	if _, n, err = settleAll(t, h, tenantA, login, cascade); err != nil || n != 5 {
		t.Fatalf("requests re-run %d %v", n, err)
	}
	if after := writes(t, tenantA); after != before {
		t.Fatalf("re-run wrote %d rows", after-before)
	}
}

// TestSettleRequestsOfStates (F15-F18): pending (also past its window) is expired, approved with
// no token has its resume failed, an issued token is left in flight, and another requester's or
// another tenant's requests stay pending.
func TestSettleRequestsOfStates(t *testing.T) {
	login, other, cascade := newID(t), newID(t), newID(t)
	r1, r2, r3, r4, r5, m1, b1 := newID(t), newID(t), newID(t), newID(t), newID(t), newID(t), newID(t)
	insertRequest(t, tenantA, r1, login, reqPending)
	insertRequest(t, tenantA, r2, login, reqApproved)
	insertRequest(t, tenantA, r3, login, reqApprovedTokn)
	insertRequest(t, tenantA, r4, login, reqDenied)
	insertRequest(t, tenantA, r5, login, reqPendingPast)
	insertRequest(t, tenantA, m1, other, reqPending)
	insertRequest(t, tenantB, b1, login, reqPending)
	_, h := services(t)
	if _, n, err := settleAll(t, h, tenantA, login, cascade); err != nil || n != 3 {
		t.Fatalf("settle = %d %v", n, err)
	}
	for _, id := range []string{r1, r5} {
		if state, _, _, decided, _, decider := requestRow(t, id); state != "expired" || !decided || decider {
			t.Fatalf("pending %s: %s decided %v decider %v", id, state, decided, decider)
		}
	}
	if state, token, resume, _, resumed, _ := requestRow(t, r2); state != "approved" || token != "none" || resume != "failed" || !resumed {
		t.Fatalf("approved r2: %s %s %s resumed %v", state, token, resume, resumed)
	}
	if state, token, resume, _, _, _ := requestRow(t, r3); state != "approved" || token != "issued" || resume != "waiting" {
		t.Fatalf("in-flight r3 changed: %s %s %s", state, token, resume)
	}
	if state, _, _, _, _, _ := requestRow(t, r4); state != "denied" {
		t.Fatalf("denied r4 changed: %s", state)
	}
	for _, id := range []string{m1, b1} {
		if state, _, _, _, _, _ := requestRow(t, id); state != "pending" {
			t.Fatalf("another requester's or tenant's request %s is %s", id, state)
		}
	}
	rows, err := mustFixture(t).admin.Query(`SELECT action, actor, payload_redacted->>'reason' FROM audit_events WHERE tenant_id = $1
		AND actor = 'service:deprovision-cascade' AND action IN ('agp.approval.expire', 'agp.approval.resume') AND occurred_at > now() - interval '5 minutes'`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for rows.Next() {
		var action, actor, reason string
		if err := rows.Scan(&action, &actor, &reason); err != nil {
			t.Fatal(err)
		}
		if reason != "requester_deprovisioned" {
			t.Fatalf("audit %s reason %s", action, reason)
		}
		actions[action]++
	}
	rows.Close()
	if actions["agp.approval.expire"] < 2 || actions["agp.approval.resume"] < 1 {
		t.Fatalf("cascade approval audit rows %v", actions)
	}
	// A raw issueToken compare-and-set on r2 changes no row: its resume is over.
	var affected int64
	mustApp(t, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $1
			WHERE id = $2::uuid AND state = 'approved' AND token_state = 'none' AND resume_state = 'waiting'`, newID(t), r2)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		return err
	})
	if affected != 0 {
		t.Fatalf("issueToken on a cancelled resume changed %d rows", affected)
	}
	settled, err := h.CascadeSettlements(context.Background(), tenantA, login, cascade)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{r1: hitl.SettleCancelled, r2: hitl.SettleResumeCancelled, r3: hitl.SettleInFlight, r5: hitl.SettleCancelled}
	if len(settled) != len(want) {
		t.Fatalf("settlements %v", settled)
	}
	for i, s := range settled {
		if want[s.ApprovalID] != s.Result || (i > 0 && settled[i-1].ApprovalID >= s.ApprovalID) {
			t.Fatalf("settlements %v, want %v ordered by id", settled, want)
		}
	}
}

// TestSettleRequestsOfIdempotent (F19): a second loop writes nothing and the list is unchanged.
func TestSettleRequestsOfIdempotent(t *testing.T) {
	login, cascade := newID(t), newID(t)
	r1, r2 := newID(t), newID(t)
	insertRequest(t, tenantA, r1, login, reqPending)
	insertRequest(t, tenantA, r2, login, reqApproved)
	_, h := services(t)
	if _, n, err := settleAll(t, h, tenantA, login, cascade); err != nil || n != 2 {
		t.Fatalf("first run = %d %v", n, err)
	}
	first, err := h.CascadeSettlements(context.Background(), tenantA, login, cascade)
	if err != nil {
		t.Fatal(err)
	}
	before := writes(t, tenantA)
	if _, n, err := settleAll(t, h, tenantA, login, cascade); err != nil || n != 2 {
		t.Fatalf("second run = %d %v", n, err)
	}
	if after := writes(t, tenantA); after != before {
		t.Fatalf("second run wrote %d rows", after-before)
	}
	second, err := h.CascadeSettlements(context.Background(), tenantA, login, cascade)
	if err != nil || !slices.Equal(first, second) || len(first) != 2 {
		t.Fatalf("settlements %v -> %v %v", first, second, err)
	}
}

// scimUser creates an active SCIM user in tenant and deprovisions it (inactive, with a recorded
// deactivated_at), returning its id and that instant.
func scimUser(t *testing.T, tenant string) (string, time.Time) {
	t.Helper()
	store := scim.NewPostgresStore(mustFixture(t).app)
	id := newID(t)
	ctx := context.Background()
	if err := store.Create(ctx, scim.Principal{ID: id, TenantID: tenant, ExternalID: "ext-" + id, Kind: "user", UserName: "user-" + id[len(id)-6:] + "@example.invalid", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.Disable(ctx, tenant, id); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := mustFixture(t).admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return id, at
}

// oneLogin is the one login of a row, or none for "".
func oneLogin(login string) []string {
	if login == "" {
		return nil
	}
	return []string{login}
}

// seedCascade records a pending cascade for a freshly deprovisioned SCIM user of tenant.
func seedCascade(t *testing.T, tenant, login string, sessions int, created time.Time) (cascadeID, scimID string) {
	t.Helper()
	scimID, at := scimUser(t, tenant)
	cascadeID = newID(t)
	mustApp(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return InsertTx(ctx, tx, Request{ID: cascadeID, TenantID: tenant, SCIMPrincipalID: scimID, DeactivatedAt: at,
			Logins: oneLogin(login), SessionsRevoked: sessions, CreatedAt: created})
	})
	return cascadeID, scimID
}

type cascadeRecord struct {
	state                        string
	completed, attempted         bool
	evidence, digest, sig, keyID sql.NullString
	completedAt                  sql.NullTime
}

func cascadeState(t *testing.T, id string) cascadeRecord {
	t.Helper()
	var r cascadeRecord
	var attempted sql.NullTime
	if err := mustFixture(t).admin.QueryRow(`SELECT state, completed_at, last_attempt_at, evidence::text, evidence_sha256, signature, key_id
		FROM principal_deprovision_cascades WHERE id = $1`, id).Scan(&r.state, &r.completedAt, &attempted, &r.evidence, &r.digest, &r.sig, &r.keyID); err != nil {
		t.Fatal(err)
	}
	r.completed, r.attempted = r.completedAt.Valid, attempted.Valid
	return r
}

func cascadeAudits(t *testing.T, tenant, scimID string) []string {
	t.Helper()
	rows, err := mustFixture(t).admin.Query(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1
		AND action = 'identity.principal.deprovision_cascade' AND payload_redacted->>'principal_sha256' = $2 ORDER BY sequence`, tenant, sha(scimID))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func newSigner(t *testing.T) (*decisionlog.VerdictSigner, *decisionlog.VerdictKeyring) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := decisionlog.ParseVerdictSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return signer, decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
}

func activities(t *testing.T, signer *decisionlog.VerdictSigner, opts ...Option) *WorkflowActivities {
	t.Helper()
	d, h := services(t)
	all := []Option{WithDelegations(d), WithApprovals(h), WithAgents(agent.NewService(mustFixture(t).app)), WithEnvironment(testEnvironment)}
	if signer != nil {
		all = append(all, WithSigner(signer))
	}
	return NewWorkflowActivities(mustFixture(t).app, append(all, opts...)...)
}

// runSteps runs every step of the cascade through the activities until done.
func runSteps(a *WorkflowActivities, tenant, cascade string) error {
	for _, step := range deprovisionwf.CascadeSteps {
		after := ""
		for {
			p, err := a.RunStepPage(context.Background(), tenant, cascade, step, after)
			if err != nil {
				return err
			}
			if p.Done {
				break
			}
			after = p.Last
		}
	}
	return nil
}

// runWorkflow runs CascadeWorkflowName over a in Temporal's test environment.
func runWorkflow(t *testing.T, a *WorkflowActivities, tenant, cascade string) (deprovisionwf.CascadeResult, error) {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	plugin, err := deprovisionwf.NewPlugin(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range plugin.Workflows() {
		env.RegisterWorkflowWithOptions(d.Func, workflow.RegisterOptions{Name: d.Name})
	}
	if err = env.SetTypedSearchAttributesOnStart(sdktemporal.NewSearchAttributes(exectemporal.TenantIDKey.ValueSet(tenant))); err != nil {
		t.Fatal(err)
	}
	env.ExecuteWorkflow(deprovisionwf.CascadeWorkflowName, deprovisionwf.CascadeInput{TenantID: tenant, CascadeID: cascade})
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err = env.GetWorkflowError(); err != nil {
		return deprovisionwf.CascadeResult{}, err
	}
	var got deprovisionwf.CascadeResult
	if err = env.GetWorkflowResult(&got); err != nil {
		t.Fatal(err)
	}
	return got, nil
}

// TestCascadeWorkflowEndToEnd (F20): the workflow over the real activities revokes, settles and
// completes once with evidence whose digest and signature verify with the evidence keyring, and
// one audit row; running it again returns completed and adds nothing.
func TestCascadeWorkflowEndToEnd(t *testing.T) {
	login := newID(t)
	g1, g2, r1, r2, r3 := newID(t), newID(t), newID(t), newID(t), newID(t)
	insertGrant(t, tenantA, g1, login, "", 1)
	insertGrant(t, tenantA, g2, newID(t), g1, 2)
	insertRequest(t, tenantA, r1, login, reqPending)
	insertRequest(t, tenantA, r2, login, reqApproved)
	insertRequest(t, tenantA, r3, login, reqApprovedTokn)
	cascade, scimID := seedCascade(t, tenantA, login, 2, time.Now().UTC())
	signer, ring := newSigner(t)
	a := activities(t, signer)
	got, err := runWorkflow(t, a, tenantA, cascade)
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != deprovisionwf.StateCompleted || got.Counts[deprovisionwf.StepDelegations] != 2 || got.Counts[deprovisionwf.StepApprovals] != 2 {
		t.Fatalf("result %+v", got)
	}
	rec := cascadeState(t, cascade)
	if rec.state != "completed" || !rec.completed || !rec.attempted || !rec.evidence.Valid || !rec.sig.Valid || rec.keyID.String != signer.KeyID() {
		t.Fatalf("row %+v", rec)
	}
	canonical, err := policyversion.CanonicalJSONWithin([]byte(rec.evidence.String), maxEvidenceBytes, maxEvidenceBytes)
	if err != nil {
		t.Fatal(err)
	}
	if sha(string(canonical)) != rec.digest.String {
		t.Fatalf("evidence_sha256 %s is not the digest of the stored evidence", rec.digest.String)
	}
	if reason := ring.VerifyBytes(EvidenceDomain, canonical, rec.keyID.String, rec.sig.String, rec.completedAt.Time); !decisionlog.VerdictValid(reason) {
		t.Fatalf("evidence signature: %s", reason)
	}
	for _, want := range []string{
		`"delegations":[{"id":"` + sorted(g1, g2)[0] + `","result":"revoked"},{"id":"` + sorted(g1, g2)[1] + `","result":"revoked"}]`,
		`"login_principal_id":"` + login + `"`, `"sessions_revoked":2`, `"outcome":"completed"`, `"scim_principal_id":"` + scimID + `"`,
		`"agents":[]`,
	} {
		if !strings.Contains(string(canonical), want) {
			t.Fatalf("evidence %s lacks %s", canonical, want)
		}
	}
	settled := map[string]string{r1: hitl.SettleCancelled, r2: hitl.SettleResumeCancelled, r3: hitl.SettleInFlight}
	for id, result := range settled {
		if !strings.Contains(string(canonical), `{"id":"`+id+`","result":"`+result+`"}`) {
			t.Fatalf("evidence %s lacks %s %s", canonical, id, result)
		}
	}
	audits := cascadeAudits(t, tenantA, scimID)
	if len(audits) != 1 {
		t.Fatalf("cascade audit rows %v", audits)
	}
	for _, want := range []string{`"delegations":"2"`, `"approvals":"3"`, `"evidence_sha256":"` + rec.digest.String + `"`, `"key_id":"` + signer.KeyID() + `"`, `"sessions_revoked":"2"`} {
		if !strings.Contains(audits[0], want) {
			t.Fatalf("cascade audit payload %s lacks %s", audits[0], want)
		}
	}
	if strings.Contains(audits[0], scimID) || strings.Contains(audits[0], login) || strings.Contains(audits[0], cascade) {
		t.Fatalf("cascade audit payload carries an id: %s", audits[0])
	}
	before := writes(t, tenantA)
	again, err := runWorkflow(t, a, tenantA, cascade)
	if err != nil || again.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("second run %+v %v", again, err)
	}
	if after := writes(t, tenantA); after != before || cascadeState(t, cascade).evidence.String != rec.evidence.String {
		t.Fatalf("second run wrote %d rows or changed the evidence", after-before)
	}
}

// TestCompleteCascadeOnce (F21): a second completion (as the sweep would) returns completed with
// no error, one audit row and the evidence unchanged.
func TestCompleteCascadeOnce(t *testing.T) {
	login := newID(t)
	insertGrant(t, tenantA, newID(t), login, "", 1)
	cascade, scimID := seedCascade(t, tenantA, login, 0, time.Now().UTC())
	signer, _ := newSigner(t)
	a := activities(t, signer)
	if _, err := a.BeginCascade(context.Background(), tenantA, cascade); err != nil {
		t.Fatal(err)
	}
	if err := runSteps(a, tenantA, cascade); err != nil {
		t.Fatal(err)
	}
	first, err := a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateCompleted)
	if err != nil || first != deprovisionwf.StateCompleted {
		t.Fatalf("first completion %s %v", first, err)
	}
	evidence := cascadeState(t, cascade).evidence.String
	second, err := a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateSuperseded)
	if err != nil || second != deprovisionwf.StateCompleted {
		t.Fatalf("second completion %s %v", second, err)
	}
	if len(cascadeAudits(t, tenantA, scimID)) != 1 || cascadeState(t, cascade).evidence.String != evidence {
		t.Fatalf("second completion wrote: audits %d", len(cascadeAudits(t, tenantA, scimID)))
	}
}

// TestCascadeConcurrentRuns (F21): two full activity sequences on one row at once, then two
// completions at once: no error, one evidence record, one revocation audit row per item, one
// cascade audit row.
func TestCascadeConcurrentRuns(t *testing.T) {
	login := newID(t)
	var grants []string
	for i := 0; i < 4; i++ {
		id := newID(t)
		insertGrant(t, tenantA, id, login, "", 1)
		grants = append(grants, id)
	}
	insertRequest(t, tenantA, newID(t), login, reqPending)
	cascade, scimID := seedCascade(t, tenantA, login, 1, time.Now().UTC())
	signer, _ := newSigner(t)
	a := activities(t, signer)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.BeginCascade(context.Background(), tenantA, cascade); err != nil {
				errs <- err
				return
			}
			if err := runSteps(a, tenantA, cascade); err != nil {
				errs <- err
				return
			}
			if _, err := a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateCompleted); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if state, err := a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateCompleted); err != nil || state != deprovisionwf.StateCompleted {
				errs <- fmt.Errorf("completion %s %v", state, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(cascadeAudits(t, tenantA, scimID)) != 1 || cascadeState(t, cascade).state != "completed" {
		t.Fatalf("concurrent runs: audits %d state %s", len(cascadeAudits(t, tenantA, scimID)), cascadeState(t, cascade).state)
	}
	for _, id := range grants {
		var n int
		if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, keyOf(cascade, id)).Scan(&n); err != nil || n != 1 {
			t.Fatalf("grant %s events %d %v", id, n, err)
		}
	}
}

// TestCompleteCascadeSignerFailure (F38): a tenant-scoped signer errors; the row stays pending
// with no cascade audit row.
func TestCompleteCascadeSignerFailure(t *testing.T) {
	cascade, scimID := seedCascade(t, tenantA, "", 0, time.Now().UTC())
	signer, _ := newSigner(t)
	ring, err := decisionlog.ParseVerdictKeyring([]byte(`{"keys":[{"key_id":"` + signer.KeyID() + `","public_key":"` +
		hex.EncodeToString(signer.PublicKey()) + `","status":"active","tenant_id":"` + tenantA + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = ring.RequireScope(signer, tenantA); err != nil {
		t.Fatal(err)
	}
	a := activities(t, signer)
	if _, err = a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateCompleted); err == nil {
		t.Fatal("a failing signer completed the cascade")
	}
	if rec := cascadeState(t, cascade); rec.state != "pending" || rec.evidence.Valid || len(cascadeAudits(t, tenantA, scimID)) != 0 {
		t.Fatalf("after a signer failure: %+v audits %d", rec, len(cascadeAudits(t, tenantA, scimID)))
	}
}

// stubPrincipals answers Get with a fixed error.
type stubPrincipals struct{ err error }

func (s stubPrincipals) Get(context.Context, string, string) (scim.Principal, error) {
	return scim.Principal{}, s.err
}

// TestCascadeSupersededWhenReactivated (F22): a reactivated principal, or one that no longer
// resolves, supersedes the cascade (nothing touched, steps {}); any other read error fails
// BeginCascade and changes nothing.
func TestCascadeSupersededWhenReactivated(t *testing.T) {
	login := newID(t)
	g1, r1 := newID(t), newID(t)
	insertGrant(t, tenantA, g1, login, "", 1)
	insertRequest(t, tenantA, r1, login, reqPending)
	cascade, scimID := seedCascade(t, tenantA, login, 0, time.Now().UTC())
	store := scim.NewPostgresStore(mustFixture(t).app)
	p, err := store.Get(context.Background(), tenantA, scimID)
	if err != nil {
		t.Fatal(err)
	}
	again := p
	again.Active = true
	if err = store.Update(context.Background(), p, again); err != nil {
		t.Fatal(err)
	}
	signer, _ := newSigner(t)
	got, err := runWorkflow(t, activities(t, signer), tenantA, cascade)
	if err != nil || got.Outcome != deprovisionwf.StateSuperseded {
		t.Fatalf("reactivated: %+v %v", got, err)
	}
	if state, _ := grantState(t, g1); state != "active" {
		t.Fatalf("superseded cascade revoked %s", g1)
	}
	if state, _, _, _, _, _ := requestRow(t, r1); state != "pending" {
		t.Fatalf("superseded cascade settled %s", r1)
	}
	if rec := cascadeState(t, cascade); rec.state != "superseded" || !strings.Contains(rec.evidence.String, `"steps": {}`) {
		t.Fatalf("superseded row %+v", rec)
	}

	gone, _ := seedCascade(t, tenantA, login, 0, time.Now().UTC())
	a := activities(t, signer)
	a.principals = stubPrincipals{err: scim.ErrNotFound}
	if got, err = runWorkflow(t, a, tenantA, gone); err != nil || got.Outcome != deprovisionwf.StateSuperseded {
		t.Fatalf("missing principal: %+v %v", got, err)
	}
	if state, _ := grantState(t, g1); state != "active" {
		t.Fatal("a cascade of a missing principal revoked a grant")
	}

	failing, _ := seedCascade(t, tenantA, login, 0, time.Now().UTC())
	a.principals = stubPrincipals{err: scim.ErrUnavailable}
	if _, err = a.BeginCascade(context.Background(), tenantA, failing); err == nil {
		t.Fatal("BeginCascade ignored a principal read failure")
	}
	if rec := cascadeState(t, failing); rec.state != "pending" || rec.attempted {
		t.Fatalf("a failed BeginCascade changed the row: %+v", rec)
	}
}

// TestCascadeWithoutLoginPrincipal (F23): no login: completed, every step empty (the agents step
// runs and finds no agent of the SCIM principal:).
func TestCascadeWithoutLoginPrincipal(t *testing.T) {
	cascade, _ := seedCascade(t, tenantA, "", 0, time.Now().UTC())
	before := writes(t, tenantA)
	got, err := runWorkflow(t, activities(t, nil), tenantA, cascade)
	if err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("no login: %+v %v", got, err)
	}
	rec := cascadeState(t, cascade)
	if rec.state != "completed" || rec.sig.Valid || !strings.Contains(rec.evidence.String, `"steps": {"agents": [], "approvals": [], "delegations": []}`) ||
		!strings.Contains(rec.evidence.String, `"login_principal_id": null`) {
		t.Fatalf("no-login row %+v", rec)
	}
	if after := writes(t, tenantA); after != before+1 {
		t.Fatalf("a no-login cascade wrote %d rows, want its one audit row", after-before)
	}
}

// TestPendingCascadesAge (F24): the sweep lists pending rows at least 5 minutes old, never a
// completed one, at most 50, least recently attempted first.
func TestPendingCascadesAge(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	tenant := newID(t)
	young, _ := seedCascade(t, tenant, "", 0, now.Add(-4*time.Minute))
	old, _ := seedCascade(t, tenant, "", 0, now.Add(-6*time.Minute))
	done, _ := seedCascade(t, tenant, "", 0, now.Add(-time.Hour))
	a := activities(t, nil, WithClock(func() time.Time { return now }))
	if _, err := a.CompleteCascade(context.Background(), tenant, done, deprovisionwf.StateSuperseded); err != nil {
		t.Fatal(err)
	}
	got, err := a.PendingCascades(context.Background(), tenant)
	if err != nil || !slices.Equal(got, []string{old}) {
		t.Fatalf("pending %v %v, want only %s (young %s, done %s)", got, err, old, young, done)
	}

	batch := newID(t)
	var ids []string
	for i := 0; i < 51; i++ {
		id, _ := seedCascade(t, batch, "", 0, now.Add(-time.Hour+time.Duration(i)*time.Second))
		ids = append(ids, id)
	}
	for _, id := range ids[:50] {
		mustApp(t, batch, exec(`UPDATE principal_deprovision_cascades SET last_attempt_at = $2 WHERE id = $1`, id, now.Add(-time.Minute)))
	}
	got, err = a.PendingCascades(context.Background(), batch)
	if err != nil || len(got) != 50 || got[0] != ids[50] {
		t.Fatalf("batch: %d ids, first %v, want the never-attempted %s first (%v)", len(got), got[:min(1, len(got))], ids[50], err)
	}
}

// TestCascadeTableTenancy (F30): bound to B, tenant A's rows are invisible, unchangeable and
// never listed; inserts naming A, or with no tenant bound, are refused.
func TestCascadeTableTenancy(t *testing.T) {
	cascade, scimID := seedCascade(t, tenantA, "", 0, time.Now().UTC().Add(-time.Hour))
	mustApp(t, tenantB, func(ctx context.Context, tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM principal_deprovision_cascades WHERE tenant_id = $1`, tenantA).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("bound to B, %d of A's rows are visible", n)
		}
		res, err := tx.ExecContext(ctx, `UPDATE principal_deprovision_cascades SET last_attempt_at = now() WHERE id = $1`, cascade)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			return fmt.Errorf("bound to B, an UPDATE of A's row affected %d rows", n)
		}
		return nil
	})
	if ids, err := Pending(context.Background(), mustFixture(t).app, tenantB, scimID); err != nil || len(ids) != 0 {
		t.Fatalf("Pending of A's principal bound to B: %v %v", ids, err)
	}
	listed, err := pendingCascades(context.Background(), mustFixture(t).app, tenantB, time.Now().Add(time.Hour))
	if err != nil || slices.Contains(listed, cascade) {
		t.Fatalf("B's sweep lists A's row: %v %v", listed, err)
	}
	if ids, err := Pending(context.Background(), mustFixture(t).app, tenantA, scimID); err != nil || !slices.Equal(ids, []string{cascade}) {
		t.Fatalf("Pending of A's principal bound to A: %v %v", ids, err)
	}
	otherSCIM, at := scimUser(t, tenantA)
	insert := `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, sessions_revoked, created_at)
		VALUES ($1, $2, $3, $4, 0, now())`
	for _, bind := range []string{tenantB, ""} {
		if err := asApp(t, bind, exec(insert, newID(t), tenantA, otherSCIM, at)); err == nil {
			t.Fatalf("an insert naming A bound to %q was accepted", bind)
		}
	}
}

func pqCode(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return ""
}

// TestCascadeTableGuards (F29): rows are inserted pending for a deprovisioned user of the
// tenant, only last_attempt_at changes while pending, a completed row is final, and no role
// deletes or truncates.
func TestCascadeTableGuards(t *testing.T) {
	insert := `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, sessions_revoked, created_at)
		VALUES ($1, $2, $3, $4, 0, now())`
	scimID, at := scimUser(t, tenantA)
	completed := `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, sessions_revoked, created_at,
		state, completed_at, evidence, evidence_sha256) VALUES ($1, $2, $3, $4, 0, now(), 'completed', now(), '{"steps": {}}'::jsonb, $5)`
	if err := asApp(t, tenantA, exec(completed, newID(t), tenantA, scimID, at, sha("x"))); pqCode(err) != "23514" {
		t.Fatalf("a completed insert = %v (%s), want 23514", err, pqCode(err))
	}
	store := scim.NewPostgresStore(mustFixture(t).app)
	active := newID(t)
	if err := store.Create(context.Background(), scim.Principal{ID: active, TenantID: tenantA, ExternalID: "ext-" + active, Kind: "user", UserName: "active@example.invalid", Active: true}); err != nil {
		t.Fatal(err)
	}
	group := newID(t)
	if err := store.Create(context.Background(), scim.Principal{ID: group, TenantID: tenantA, ExternalID: "ext-" + group, Kind: "group", DisplayName: "Group", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.Disable(context.Background(), tenantA, group); err != nil {
		t.Fatal(err)
	}
	var groupAt time.Time
	if err := mustFixture(t).admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, group).Scan(&groupAt); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]any{
		"active user":       {active, at},
		"group":             {group, groupAt},
		"missing principal": {newID(t), at},
		"other instant":     {scimID, at.Add(time.Second)},
	} {
		if err := asApp(t, tenantA, exec(insert, append([]any{newID(t), tenantA}, args...)...)); pqCode(err) != "23514" {
			t.Fatalf("%s: insert = %v (%s), want 23514", name, err, pqCode(err))
		}
	}
	cascade := newID(t)
	mustApp(t, tenantA, exec(insert, cascade, tenantA, scimID, at))
	mustApp(t, tenantA, exec(`UPDATE principal_deprovision_cascades SET last_attempt_at = now() WHERE id = $1`, cascade))
	if _, err := activities(t, nil).CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateSuperseded); err != nil {
		t.Fatal(err)
	}
	final := cascadeState(t, cascade)
	for name, update := range map[string]string{
		"back to pending":   `UPDATE principal_deprovision_cascades SET state = 'pending', completed_at = NULL, evidence = NULL, evidence_sha256 = NULL WHERE id = $1`,
		"evidence rewrite":  `UPDATE principal_deprovision_cascades SET evidence = '{"steps": {"x": []}}'::jsonb WHERE id = $1`,
		"login rewrite":     `UPDATE principal_deprovision_cascades SET login_principal_id = '` + newID(t) + `' WHERE id = $1`,
		"attempt after end": `UPDATE principal_deprovision_cascades SET last_attempt_at = now() WHERE id = $1`,
	} {
		if err := asApp(t, tenantA, exec(update, cascade)); pqCode(err) != "42501" {
			t.Fatalf("%s: %v (%s), want 42501", name, err, pqCode(err))
		}
	}
	if after := cascadeState(t, cascade); after != final {
		t.Fatalf("a refused update changed the row: %+v -> %+v", final, after)
	}
	admin := mustFixture(t).admin
	if _, err := admin.Exec(`DELETE FROM principal_deprovision_cascades WHERE id = $1`, cascade); pqCode(err) != "42501" {
		t.Fatalf("owner DELETE = %v", err)
	}
	if _, err := admin.Exec(`TRUNCATE principal_deprovision_cascades`); pqCode(err) != "42501" {
		t.Fatalf("owner TRUNCATE = %v", err)
	}
	for privilege, want := range map[string]bool{"SELECT": true, "INSERT": true, "DELETE": false, "TRUNCATE": false} {
		var got bool
		if err := admin.QueryRow(`SELECT has_table_privilege('tenancy_app', 'principal_deprovision_cascades', $1)`, privilege).Scan(&got); err != nil || got != want {
			t.Fatalf("tenancy_app %s = %v %v, want %v", privilege, got, err, want)
		}
	}
}

// TestCascadeKeysPreoccupied (F36): an event of another type under an approval's or a grant's
// cascade key (an agent.manage holder can choose its Idempotency-Key) fails the step and leaves
// the row and the cascade as they were.
func TestCascadeKeysPreoccupied(t *testing.T) {
	login, attacker := newID(t), newID(t)
	g1, r1 := newID(t), newID(t)
	insertGrant(t, tenantA, g1, login, "", 1)
	insertRequest(t, tenantA, r1, login, reqPending)
	cascade, _ := seedCascade(t, tenantA, login, 0, time.Now().UTC())
	creator := delegation.NewService(mustFixture(t).app, delegation.WithPack(func(context.Context) bool { return true }),
		delegation.WithSponsors(okSponsors{}))
	for _, key := range []string{keyOf(cascade, r1), keyOf(cascade, g1)} {
		ctx, err := tenancy.WithTenant(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		ctx = delegation.WithActor(ctx, delegation.Actor{PrincipalID: attacker, Role: "admin", RequestID: newID(t),
			TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: testEnvironment})
		grantee, sponsor := newID(t), newID(t)
		expires := time.Now().UTC().Add(time.Hour)
		if _, err = creator.Create(ctx, delegation.CreateInput{GrantorPrincipalID: &attacker, GranteePrincipalID: &grantee,
			Capabilities: &[]string{"github.pr.merge"}, Environments: &[]string{"ci"}, ExpiresAt: &expires, SponsorPrincipalID: &sponsor}); err != nil {
			t.Fatalf("pre-occupying create: %v", err)
		}
	}
	a := activities(t, nil)
	if _, err := a.BeginCascade(context.Background(), tenantA, cascade); err != nil {
		t.Fatal(err)
	}
	// The agents step's own pre-occupied key is TestEngageKeyPreoccupied's and the agent package's
	// TestSuspendKeyPreoccupied.
	for _, step := range []string{deprovisionwf.StepDelegations, deprovisionwf.StepApprovals} {
		if _, err := a.RunStepPage(context.Background(), tenantA, cascade, step, ""); err == nil {
			t.Fatalf("step %s accepted a pre-occupied key", step)
		}
	}
	if state, _ := grantState(t, g1); state != "active" {
		t.Fatalf("grant %s", state)
	}
	if state, _, _, _, _, _ := requestRow(t, r1); state != "pending" {
		t.Fatalf("request %s", state)
	}
	if rec := cascadeState(t, cascade); rec.state != "pending" {
		t.Fatalf("cascade %s", rec.state)
	}
}

// okSponsors reports every agent sponsored by whoever the grant names (the pre-occupying create
// needs a sponsor source; its status is irrelevant here).
type okSponsors struct{}

func (okSponsors) AgentSponsor(context.Context, string) (string, bool, error) { return "", false, nil }

// ----: the agents step and the sweep's sponsor kills ---------------------------

// sweepClock is a settable clock shared by the agent service and the activities.
type sweepClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *sweepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *sweepClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// agentAdmin is an agent registry admin context of tenant (for seeding and re-sponsoring).
func agentAdmin(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return agent.WithActor(ctx, agent.Actor{PrincipalID: newID(t), Role: "admin", RequestID: newID(t), TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: "seed-" + newID(t), Environment: testEnvironment})
}

// agentRegistry is the agent registry with the pack on (seeding and re-sponsoring through the API's service).
func agentRegistry(t *testing.T, opts ...agent.Option) *agent.Service {
	t.Helper()
	return agent.NewService(mustFixture(t).app, append([]agent.Option{agent.WithPack(func(context.Context) bool { return true })}, opts...)...)
}

// seedAgent registers a live agent of sponsor in tenant.
func seedAgent(t *testing.T, tenant, sponsor string) string {
	t.Helper()
	a, err := agentRegistry(t).Create(agentAdmin(t, tenant), agent.AgentInput{Name: "agent-" + newID(t)[30:], Origin: agent.AttachmentHosted,
		AttachmentMode: agent.AttachmentHosted, ControlMode: agent.ControlEnforce, ObservationTraces: agent.TracesRequired,
		SponsorPrincipalID: types.PrincipalID(sponsor)})
	if err != nil {
		t.Fatal(err)
	}
	return string(a.ID)
}

// responsor makes id's sponsor a fresh principal as an admin (an admin re-sponsor of a suspended agent).
func responsor(t *testing.T, tenant, id string) {
	t.Helper()
	reg := agentRegistry(t)
	ctx := agentAdmin(t, tenant)
	a, err := reg.Get(ctx, types.AgentID(id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.Update(ctx, a.ID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: a.AttachmentMode, ControlMode: a.ControlMode,
		ObservationTraces: a.ObservationTraces, SponsorPrincipalID: types.PrincipalID(newID(t))}); err != nil {
		t.Fatal(err)
	}
}

type agentRecord struct {
	state                    string
	cascade, killCascade     sql.NullString
	killed, attempted, grace sql.NullTime
}

func agentRow(t *testing.T, id string) agentRecord {
	t.Helper()
	var r agentRecord
	if err := mustFixture(t).admin.QueryRow(`SELECT state, suspension_cascade_id::text, sponsor_kill_cascade_id::text, sponsor_killed_at,
		sponsor_kill_attempted_at, sponsor_grace_until FROM agents WHERE id = $1`, id).Scan(&r.state, &r.cascade, &r.killCascade, &r.killed, &r.attempted, &r.grace); err != nil {
		t.Fatal(err)
	}
	return r
}

// activeSCIMUser creates an active SCIM user of tenant; deprovisionUser deactivates it and records its
// cascade (pending, login "" for none).
func activeSCIMUser(t *testing.T, tenant string) string {
	t.Helper()
	id := newID(t)
	if err := scim.NewPostgresStore(mustFixture(t).app).Create(context.Background(), scim.Principal{ID: id, TenantID: tenant, ExternalID: "ext-" + id,
		Kind: "user", UserName: "user-" + id[len(id)-6:] + "@example.invalid", Active: true}); err != nil {
		t.Fatal(err)
	}
	return id
}

func deprovisionUser(t *testing.T, tenant, scimID, login string) string {
	t.Helper()
	if err := scim.NewPostgresStore(mustFixture(t).app).Disable(context.Background(), tenant, scimID); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := mustFixture(t).admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, scimID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	cascadeID := newID(t)
	mustApp(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return InsertTx(ctx, tx, Request{ID: cascadeID, TenantID: tenant, SCIMPrincipalID: scimID, DeactivatedAt: at, Logins: oneLogin(login),
			CreatedAt: time.Now().UTC()})
	})
	return cascadeID
}

// TestCascadeSuspendsSponsoredAgents (F1, F2, F3, F20): the workflow suspends the live agents of the login and
// the SCIM principal; another sponsor's agent, a deleted agent and tenant B's agents of the same sponsors stay
// active; the evidence lists the two suspended agents and its signature verifies.
func TestCascadeSuspendsSponsoredAgents(t *testing.T) {
	tenant, other := newID(t), newID(t)
	login := newID(t)
	scimID := activeSCIMUser(t, tenant)
	byLogin, byScim, byOther := seedAgent(t, tenant, login), seedAgent(t, tenant, scimID), seedAgent(t, tenant, newID(t))
	deleted := seedAgent(t, tenant, login)
	reg := agentRegistry(t)
	ctx := agentAdmin(t, tenant)
	if d, err := reg.Get(ctx, types.AgentID(deleted)); err != nil {
		t.Fatal(err)
	} else if err = reg.Delete(ctx, d.ID, d.Version); err != nil {
		t.Fatal(err)
	}
	foreignLogin, foreignScim := seedAgent(t, other, login), seedAgent(t, other, scimID)
	cascade := deprovisionUser(t, tenant, scimID, login)
	signer, ring := newSigner(t)
	got, err := runWorkflow(t, activities(t, signer), tenant, cascade)
	if err != nil || got.Outcome != deprovisionwf.StateCompleted || got.Counts[deprovisionwf.StepAgents] != 2 {
		t.Fatalf("result %+v %v", got, err)
	}
	for _, id := range []string{byLogin, byScim} {
		if r := agentRow(t, id); r.state != agent.StateSuspendedPendingSponsor || r.cascade.String != cascade || !r.grace.Valid {
			t.Fatalf("agent %s not suspended: %+v", id, r)
		}
	}
	for _, id := range []string{byOther, deleted, foreignLogin, foreignScim} {
		if r := agentRow(t, id); r.state != agent.StateActive || r.cascade.Valid {
			t.Fatalf("agent %s touched: %+v", id, r)
		}
	}
	rec := cascadeState(t, cascade)
	canonical, err := policyversion.CanonicalJSONWithin([]byte(rec.evidence.String), maxEvidenceBytes, maxEvidenceBytes)
	if err != nil {
		t.Fatal(err)
	}
	ids := sorted(byLogin, byScim)
	if want := `"agents":[{"id":"` + ids[0] + `","result":"suspended_pending_sponsor"},{"id":"` + ids[1] + `","result":"suspended_pending_sponsor"}]`; !strings.Contains(string(canonical), want) {
		t.Fatalf("evidence %s lacks %s", canonical, want)
	}
	if reason := ring.VerifyBytes(EvidenceDomain, canonical, rec.keyID.String, rec.sig.String, rec.completedAt.Time); !decisionlog.VerdictValid(reason) {
		t.Fatalf("evidence signature: %s", reason)
	}
}

// TestCascadeSuspendsWithoutLogin (F2, F20): a cascade with no login still suspends the SCIM principal's agents and
// lists them in its evidence.
func TestCascadeSuspendsWithoutLogin(t *testing.T) {
	tenant := newID(t)
	scimID := activeSCIMUser(t, tenant)
	a := seedAgent(t, tenant, scimID)
	cascade := deprovisionUser(t, tenant, scimID, "")
	got, err := runWorkflow(t, activities(t, nil), tenant, cascade)
	if err != nil || got.Outcome != deprovisionwf.StateCompleted || got.Counts[deprovisionwf.StepAgents] != 1 {
		t.Fatalf("result %+v %v", got, err)
	}
	if r := agentRow(t, a); r.state != agent.StateSuspendedPendingSponsor || r.cascade.String != cascade {
		t.Fatalf("agent not suspended: %+v", r)
	}
	rec := cascadeState(t, cascade)
	if want := `"agents": [{"id": "` + a + `", "result": "suspended_pending_sponsor"}], "approvals": [], "delegations": []`; !strings.Contains(rec.evidence.String, want) {
		t.Fatalf("evidence %s lacks %s", rec.evidence.String, want)
	}
}

// killService is a real kill.Service over the fixture's Postgres, publishing to two file stores with a P-256
// key generated at run time (no Valkey).
func killService(t *testing.T) *kill.Service {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kill.NewSigner("sponsor-kill-test", key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{"sponsor-kill-test": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: mustFixture(t).app}, Primary: primary, Fallback: fallback,
		Signer: signer, Verifier: verifier, TTL: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return kill.NewService(mustFixture(t).app, pub)
}

// killFixture is one tenant with a sponsorless agent suspended at start (168-hour grace) and the activities over
// the agents service and the given kill engager, both on clock.
type killFixture struct {
	tenant, agent, cascade string
	clock                  *sweepClock
	agents                 *agent.Service
	acts                   *WorkflowActivities
}

func newKillFixture(t *testing.T, engager KillEngager, opts ...agent.Option) *killFixture {
	t.Helper()
	f := &killFixture{tenant: newID(t), clock: &sweepClock{now: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)}}
	f.agents = agent.NewService(mustFixture(t).app, append([]agent.Option{agent.WithClock(f.clock.Now)}, opts...)...)
	all := []Option{WithAgents(f.agents), WithEnvironment(testEnvironment), WithClock(f.clock.Now)}
	if engager != nil {
		all = append(all, WithKills(engager))
	}
	f.acts = NewWorkflowActivities(mustFixture(t).app, all...)
	f.agent, f.cascade = f.suspend(t)
	return f
}

// suspend seeds one agent of a fresh sponsor and suspends it for a fresh cascade at the fixture's clock.
func (f *killFixture) suspend(t *testing.T) (string, string) {
	t.Helper()
	sponsor, cascade := newID(t), newID(t)
	id := seedAgent(t, f.tenant, sponsor)
	if _, err := f.agents.SuspendSponsoredPage(context.Background(), f.tenant, []string{sponsor}, cascade, testEnvironment, ""); err != nil {
		t.Fatal(err)
	}
	return id, cascade
}

// claim moves the clock past the grace and claims.
func (f *killFixture) claim(t *testing.T) []deprovisionwf.SponsorKill {
	t.Helper()
	f.clock.Set(f.clock.Now().Add(200 * time.Hour))
	kills, err := f.acts.ClaimSponsorKills(context.Background(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	return kills
}

func killRows(t *testing.T, tenant, agentID string) int {
	t.Helper()
	var n int
	if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM kill_records WHERE tenant_id = $1 AND scope_id = $2`, tenant, agentID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestEngageSponsorKill (F14, F15): the claimed kill is engaged once at agent scope by the cascade actor with
// SponsorKillReason, recorded on the agent, and the next claim lists nothing; a mark of tenant B's agent bound to
// A is ErrPrecondition and leaves B's row unchanged.
func TestEngageSponsorKill(t *testing.T) {
	svc := killService(t)
	f := newKillFixture(t, svc)
	if kills := f.claim(t); len(kills) != 1 || kills[0] != (deprovisionwf.SponsorKill{AgentID: f.agent, CascadeID: f.cascade}) {
		t.Fatalf("claim %v", kills)
	}
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err != nil {
		t.Fatal(err)
	}
	var scope, scopeID, actor, reason, key string
	if err := mustFixture(t).admin.QueryRow(`SELECT scope, scope_id, actor_principal_id::text, reason, idempotency_key FROM kill_records WHERE tenant_id = $1`,
		f.tenant).Scan(&scope, &scopeID, &actor, &reason, &key); err != nil {
		t.Fatalf("kill record: %v", err)
	}
	if scope != "agent" || scopeID != f.agent || actor != cascadeServicePrincipal || reason != SponsorKillReason || key != agent.SponsorKillKey(f.cascade, f.agent) {
		t.Fatalf("kill record %s %s %s %q %s", scope, scopeID, actor, reason, key)
	}
	if n := killRows(t, f.tenant, f.agent); n != 1 {
		t.Fatalf("%d kill records", n)
	}
	if r := agentRow(t, f.agent); !r.killed.Valid || r.killCascade.String != f.cascade || !r.attempted.Valid {
		t.Fatalf("kill not recorded: %+v", r)
	}
	if kills, err := f.acts.ClaimSponsorKills(context.Background(), f.tenant); err != nil || len(kills) != 0 {
		t.Fatalf("next claim %v %v", kills, err)
	}
	// Tenant B's claimed agent, marked bound to A.
	b := newKillFixture(t, svc)
	b.claim(t)
	before := agentRow(t, b.agent)
	if err := f.agents.MarkSponsorKilled(context.Background(), f.tenant, b.agent, b.cascade); !errors.Is(err, agent.ErrPrecondition) {
		t.Fatalf("B's mark bound to A = %v", err)
	}
	if after := agentRow(t, b.agent); after.killed.Valid || after.killCascade != before.killCascade {
		t.Fatalf("B's row changed: %+v", after)
	}
}

// lossyEngager engages through the real kill service, then reports failure (a lost response).
type lossyEngager struct{ svc *kill.Service }

func (l lossyEngager) Engage(ctx context.Context, in kill.EngageInput) (kill.KillRecord, bool, error) {
	if _, _, err := l.svc.Engage(ctx, in); err != nil {
		return kill.KillRecord{}, false, err
	}
	return kill.KillRecord{}, false, errors.New("response lost")
}

// TestEngageSponsorKillIdempotent (F16): an engage whose kill committed but whose answer was lost, retried with
// the clock moved, replays the same kill: one kill_records row, then recorded; a later call engages nothing.
func TestEngageSponsorKillIdempotent(t *testing.T) {
	svc := killService(t)
	f := newKillFixture(t, lossyEngager{svc: svc})
	f.claim(t)
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err == nil {
		t.Fatal("the lossy engage reported success")
	}
	if n, r := killRows(t, f.tenant, f.agent), agentRow(t, f.agent); n != 1 || r.killed.Valid {
		t.Fatalf("after the lost answer: %d records, %+v", n, r)
	}
	f.clock.Set(f.clock.Now().Add(15*time.Minute + 7*time.Second))
	retry := NewWorkflowActivities(mustFixture(t).app, WithAgents(f.agents), WithKills(svc), WithEnvironment(testEnvironment), WithClock(f.clock.Now))
	for range 2 {
		if err := retry.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err != nil {
			t.Fatal(err)
		}
	}
	if n, r := killRows(t, f.tenant, f.agent), agentRow(t, f.agent); n != 1 || !r.killed.Valid {
		t.Fatalf("after the retries: %d records, %+v", n, r)
	}
}

// directKill engages a kill of agentID through the kill service as the cascade actor under key, with reason.
func directKill(t *testing.T, svc *kill.Service, tenant, agentID, key, reason string) error {
	t.Helper()
	ctx, err := killContext(context.Background(), tenant, key)
	if err != nil {
		t.Fatal(err)
	}
	scope := string(kill.ScopeAgent)
	_, _, err = svc.Engage(ctx, kill.EngageInput{Scope: &scope, ScopeID: &agentID, Reason: &reason})
	return err
}

// TestEngageSponsorKillAfterUnmarkedEngage (F16): a kill engaged under SponsorKillKey by the cascade actor and
// left unmarked is replayed by EngageSponsorKill: one kill_records row, and the kill is recorded.
func TestEngageSponsorKillAfterUnmarkedEngage(t *testing.T) {
	svc := killService(t)
	f := newKillFixture(t, svc)
	f.claim(t)
	if err := directKill(t, svc, f.tenant, f.agent, agent.SponsorKillKey(f.cascade, f.agent), SponsorKillReason); err != nil {
		t.Fatal(err)
	}
	f.clock.Set(f.clock.Now().Add(time.Hour))
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err != nil {
		t.Fatal(err)
	}
	if n, r := killRows(t, f.tenant, f.agent), agentRow(t, f.agent); n != 1 || !r.killed.Valid {
		t.Fatalf("%d records, %+v", n, r)
	}
}

// countEngager counts engages and passes them to the real kill service.
type countEngager struct {
	svc   *kill.Service
	calls int
}

func (c *countEngager) Engage(ctx context.Context, in kill.EngageInput) (kill.KillRecord, bool, error) {
	c.calls++
	return c.svc.Engage(ctx, in)
}

// TestEngageSponsorKillUnclaimed (F37): an active, unclaimed agent is never engaged and its mark is
// ErrPrecondition; an already recorded pair returns nil without a second engage.
func TestEngageSponsorKillUnclaimed(t *testing.T) {
	engager := &countEngager{svc: killService(t)}
	f := newKillFixture(t, engager)
	active := seedAgent(t, f.tenant, newID(t))
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, active, f.cascade); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unclaimed engage = %v, want ErrInvalidRequest", err)
	}
	// The suspended agent is not claimed yet either.
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("suspended, unclaimed engage = %v, want ErrInvalidRequest", err)
	}
	if engager.calls != 0 || killRows(t, f.tenant, active) != 0 || killRows(t, f.tenant, f.agent) != 0 {
		t.Fatalf("engaged %d times", engager.calls)
	}
	if err := f.agents.MarkSponsorKilled(context.Background(), f.tenant, active, f.cascade); !errors.Is(err, agent.ErrPrecondition) {
		t.Fatalf("unclaimed mark = %v, want ErrPrecondition", err)
	}
	if r := agentRow(t, active); r.killed.Valid || r.killCascade.Valid || r.attempted.Valid {
		t.Fatalf("unclaimed row changed: %+v", r)
	}
	f.claim(t)
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err != nil {
		t.Fatal(err)
	}
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err != nil {
		t.Fatalf("recorded pair = %v, want nil", err)
	}
	if engager.calls != 1 || killRows(t, f.tenant, f.agent) != 1 {
		t.Fatalf("engaged %d times, %d records", engager.calls, killRows(t, f.tenant, f.agent))
	}
}

// TestEngageKeyPreoccupied (F34): a kill pre-engaged under the sponsor kill's key with another reason makes the
// engage fail and leaves the kill unrecorded (pending).
func TestEngageKeyPreoccupied(t *testing.T) {
	svc := killService(t)
	f := newKillFixture(t, svc)
	f.claim(t)
	if err := directKill(t, svc, f.tenant, f.agent, agent.SponsorKillKey(f.cascade, f.agent), "another reason"); err != nil {
		t.Fatal(err)
	}
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); err == nil {
		t.Fatal("a pre-occupied kill key was accepted")
	}
	if r := agentRow(t, f.agent); r.killed.Valid || r.killCascade.String != f.cascade {
		t.Fatalf("row %+v", r)
	}
}

// failingEngager fails every engage of the agents it names, and otherwise passes to the real service.
type failingEngager struct {
	svc  *kill.Service
	fail map[string]bool
}

func (e failingEngager) Engage(ctx context.Context, in kill.EngageInput) (kill.KillRecord, bool, error) {
	if e.svc == nil || (in.ScopeID != nil && e.fail[*in.ScopeID]) {
		return kill.KillRecord{}, false, kill.ErrUnavailable
	}
	return e.svc.Engage(ctx, in)
}

// TestEngageSponsorKillEngagerFails (F39): a failing kill service is returned as an error; the kill stays
// unrecorded and its attempt is stamped.
func TestEngageSponsorKillEngagerFails(t *testing.T) {
	f := newKillFixture(t, failingEngager{})
	f.claim(t)
	if err := f.acts.EngageSponsorKill(context.Background(), f.tenant, f.agent, f.cascade); !errors.Is(err, kill.ErrUnavailable) {
		t.Fatalf("engage = %v, want the kill service's error", err)
	}
	if r := agentRow(t, f.agent); r.killed.Valid || !r.attempted.Valid {
		t.Fatalf("row %+v", r)
	}
}

// TestSweepKillsRotate (F35): with a batch of 2, three claimed kills and an engager that always fails for the first
// two, the second sweep engages the third.
func TestSweepKillsRotate(t *testing.T) {
	engager := failingEngager{svc: killService(t), fail: map[string]bool{}}
	f := newKillFixture(t, engager, agent.WithSponsorKillBatch(2))
	agents := []string{f.agent}
	for range 2 {
		f.clock.Set(f.clock.Now().Add(time.Hour))
		// UUIDv7 ids order by millisecond only: a later millisecond makes each id larger than the last.
		time.Sleep(3 * time.Millisecond)
		id, _ := f.suspend(t)
		agents = append(agents, id)
	}
	if !slices.IsSorted(agents) {
		t.Fatalf("agent ids not ascending: %v", agents)
	}
	engager.fail[agents[0]], engager.fail[agents[1]] = true, true
	sweep := func() {
		f.clock.Set(f.clock.Now().Add(200 * time.Hour))
		kills, err := f.acts.ClaimSponsorKills(context.Background(), f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range kills {
			f.clock.Set(f.clock.Now().Add(time.Second))
			_ = f.acts.EngageSponsorKill(context.Background(), f.tenant, k.AgentID, k.CascadeID)
		}
	}
	sweep()
	if r := agentRow(t, agents[2]); r.killed.Valid {
		t.Fatalf("the third was engaged in the first sweep: %+v", r)
	}
	sweep()
	if r := agentRow(t, agents[2]); !r.killed.Valid {
		t.Fatalf("the third was not engaged in the second sweep: %+v", r)
	}
	for _, id := range agents[:2] {
		if r := agentRow(t, id); r.killed.Valid || !r.attempted.Valid {
			t.Fatalf("failing kill %s: %+v", id, r)
		}
	}
}

// TestClaimResponsorRace (F31): (1) a re-sponsor holding the agent's row when the claim runs, then
// committing, leaves nothing claimed; (2) a claim followed by an admin re-sponsor is still engaged.
func TestClaimResponsorRace(t *testing.T) {
	fx := mustFixture(t)
	svc := killService(t)
	f := newKillFixture(t, svc)
	f.clock.Set(f.clock.Now().Add(200 * time.Hour))
	ctx, err := tenancy.WithTenant(context.Background(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	// The reinstatement's statements (updateAgent, then reinstateQuery), written out.
	if _, err = tx.ExecContext(ctx, `UPDATE agents SET sponsor_principal_id = $2, version = version + 1, updated_at = now() WHERE id = $1 AND deleted_at IS NULL`,
		f.agent, newID(t)); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agents SET state = 'active', sponsor_grace_until = NULL WHERE id = $1 AND state = 'suspended_pending_sponsor'`, f.agent); err != nil {
		t.Fatal(err)
	}
	type claimed struct {
		kills []deprovisionwf.SponsorKill
		err   error
	}
	done := make(chan claimed, 1)
	go func() {
		kills, err := f.acts.ClaimSponsorKills(context.Background(), f.tenant)
		done <- claimed{kills, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := fx.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%WITH due AS%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the claim never waited on the re-sponsor's row lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || len(got.kills) != 0 {
		t.Fatalf("claim racing a re-sponsor: %v %v", got.kills, got.err)
	}
	if r := agentRow(t, f.agent); r.killCascade.Valid || r.state != agent.StateActive {
		t.Fatalf("re-sponsored agent claimed: %+v", r)
	}

	// (2) Claim first, then the admin re-sponsor: the kill is engaged anyway.
	g := newKillFixture(t, svc)
	if kills := g.claim(t); len(kills) != 1 {
		t.Fatalf("claim %v", kills)
	}
	responsor(t, g.tenant, g.agent)
	if err := g.acts.EngageSponsorKill(context.Background(), g.tenant, g.agent, g.cascade); err != nil {
		t.Fatal(err)
	}
	if n, r := killRows(t, g.tenant, g.agent), agentRow(t, g.agent); n != 1 || r.state != agent.StateActive || !r.killed.Valid {
		t.Fatalf("claimed then re-sponsored: %d records, %+v", n, r)
	}
}
