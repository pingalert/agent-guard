//go:build integration

package compliance

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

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
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/compliance"}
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
		Name: "s9-compliance-pg-" + suffix, Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "compliance"},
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE compliance TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if fx.app, err = sql.Open("postgres", itDSN(host, mapped.Port(), "tenancy_app", appPassword)); err != nil {
		return nil, err
	}
	return fx, fx.app.PingContext(ctx)
}

const (
	tenantA   = "01999999-0000-7000-8000-00000000c101"
	tenantB   = "01999999-0000-7000-8000-00000000c102"
	itAuditor = "01999999-0000-7000-8000-00000000c0a1"
	itDecider = "01999999-0000-7000-8000-00000000c0a2"
	itTrace   = "0123456789abcdef0123456789abcdef"
	itBundle  = "demo-authz-v1@sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

func itID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func itTenantTx(t testing.TB, db *sql.DB, tenant string, fn func(context.Context, *sql.Tx) error) {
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
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func appendAudit(ctx context.Context, tx *sql.Tx, at time.Time, action, outcome string) (audit.Event, error) {
	return (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "principal:" + strings.Repeat("ab", 32), Action: action,
		Resource: "agp.tool", Outcome: outcome, RequestID: "req-" + action, TraceID: itTrace, PolicyBundle: itBundle,
		Payload: json.RawMessage(`{"capability":"kb.search"}`)})
}

func recordDecision(t testing.TB, db *sql.DB, tenant string, at time.Time, outcome string) {
	t.Helper()
	itTenantTx(t, db, tenant, func(ctx context.Context, tx *sql.Tx) error {
		written, err := appendAudit(ctx, tx, at, "agp.tool.invoke", outcome)
		if err != nil {
			return err
		}
		_, err = decisionlog.InsertTx(ctx, tx, decisionlog.Entry{AuditEventID: written.ID, OccurredAt: written.OccurredAt, RequestID: written.RequestID, TraceID: written.TraceID,
			Outcome: outcome, Stage: "policy", Reason: "policy_unmatched", Capability: "kb.search", ToolVersion: 1, Environment: "local",
			PrincipalType: decisionlog.PrincipalUser, PolicyBundle: itBundle})
		return err
	})
}

func seedApproval(t testing.TB, fx *itFixture, tenant, state string, decided time.Time) {
	t.Helper()
	id := itID(t)
	_, err := fx.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id, environment, args_ref,
		args_sha256, risk_score, state, requester_principal_id, decider_principal_id, created_at, expires_at, decided_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,'kb.search',1,'doc',$4,'local',$5,$6,50,$7,$8,$9,$10,$11,$12,$13,$6)`,
		id, tenant, itID(t), itID(t), "tenants/"+tenant+"/hitl/approvals/"+id, strings.Repeat("a", 64), state, itAuditor, itDecider,
		decided.Add(-time.Hour), decided.Add(time.Hour), decided, "seed-"+id)
	if err != nil {
		t.Fatal(err)
	}
}

func seedKill(t testing.TB, fx *itFixture, tenant, scope string, at time.Time) {
	t.Helper()
	id := itID(t)
	scopeID := id
	if scope == "tenant" {
		scopeID = tenant
	}
	if _, err := fx.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,'drill',$5,$6,$7,$8)`, id, tenant, scope, scopeID, itAuditor, at, "seed-"+id, strings.Repeat("b", 64)); err != nil {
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

func exportAudits(t testing.TB, fx *itFixture, tenant, outcome string) int {
	t.Helper()
	var n int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'compliance_report' AND outcome = $2`, tenant, outcome).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReportCountsWindowTenantIsolationAndAudit(t *testing.T) {
	fx := mustFixture(t)
	t0 := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Hour)
	from, to := t0, t0.Add(10*time.Hour)
	// Tenant A: inside the window, plus rows exactly at `to` and before `from` (both excluded).
	recordDecision(t, fx.app, tenantA, t0.Add(time.Hour), "allowed")
	recordDecision(t, fx.app, tenantA, t0.Add(2*time.Hour), "allowed")
	recordDecision(t, fx.app, tenantA, t0.Add(3*time.Hour), "denied")
	recordDecision(t, fx.app, tenantA, from, "flagged") // lower bound is inclusive
	recordDecision(t, fx.app, tenantA, to, "failed")    // upper bound is exclusive
	recordDecision(t, fx.app, tenantA, t0.Add(-time.Second), "failed")
	// Tenant B has other facts that must not leak into A.
	recordDecision(t, fx.app, tenantB, t0.Add(time.Hour), "denied")
	seedApproval(t, fx, tenantA, "approved", t0.Add(time.Hour))
	seedApproval(t, fx, tenantA, "denied", t0.Add(2*time.Hour))
	seedApproval(t, fx, tenantA, "denied", t0.Add(3*time.Hour))
	seedApproval(t, fx, tenantA, "approved", to.Add(time.Hour))
	seedApproval(t, fx, tenantB, "approved", t0.Add(time.Hour))
	seedKill(t, fx, tenantA, "agent", t0.Add(time.Hour))
	seedKill(t, fx, tenantA, "tool", to.Add(time.Hour))
	seedKill(t, fx, tenantB, "tenant", t0.Add(time.Hour))
	itTenantTx(t, fx.app, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := appendAudit(ctx, tx, t0.Add(time.Hour), AttestationDeniedAction, "denied"); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, t0.Add(2*time.Hour), AttestationDeniedAction, "denied")
		return err
	})
	itTenantTx(t, fx.app, tenantB, func(ctx context.Context, tx *sql.Tx) error {
		_, err := appendAudit(ctx, tx, t0.Add(time.Hour), AttestationDeniedAction, "denied")
		return err
	})

	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }))
	h := NewHandler(svc)
	query := "/v1/compliance/report?from=" + url.QueryEscape(from.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(to.Format(time.RFC3339Nano))

	rec := unitGet(h, itContext(t, tenantA, "auditor"), query)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("report = %d %s", rec.Code, rec.Body.String())
	}
	var r Report
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.TenantID != tenantA || r.Decisions.Total != 4 || r.Decisions.ByOutcome["allowed"] != 2 || r.Decisions.ByOutcome["denied"] != 1 ||
		r.Decisions.ByOutcome["flagged"] != 1 || r.Decisions.ByOutcome["failed"] != 0 {
		t.Errorf("decisions = %+v", r.Decisions)
	}
	if r.Approvals != (Approvals{Granted: 1, Refused: 2}) {
		t.Errorf("approvals = %+v", r.Approvals)
	}
	if r.KillEvents.Total != 1 || r.KillEvents.ByScope["agent"] != 1 || r.KillEvents.ByScope["tool"] != 0 {
		t.Errorf("kills = %+v", r.KillEvents)
	}
	if r.AttestationFailures != 2 {
		t.Errorf("attestation failures = %d", r.AttestationFailures)
	}
	if !r.AuditChain.OK || r.AuditChain.Events < 8 || len(r.AuditChain.Head) != 64 {
		t.Errorf("chain = %+v", r.AuditChain)
	}
	if len(r.EvidenceIndex.Rows) < 20 || r.Signature != nil || len(r.ManifestSHA256) != 64 {
		t.Errorf("evidence rows %d, signature %v, manifest %q", len(r.EvidenceIndex.Rows), r.Signature, r.ManifestSHA256)
	}

	// The digest is the digest of the canonical body, and is stable for the same data. The
	// first export's own audit row falls after the window, so the same query gives the same body.
	if again, err := seal(r.Body, nil); err != nil || again.ManifestSHA256 != r.ManifestSHA256 {
		t.Errorf("manifest does not match its body: %v", err)
	}
	var second Report
	rec2 := unitGet(h, itContext(t, tenantA, "admin"), query)
	if err := json.Unmarshal(rec2.Body.Bytes(), &second); err != nil || second.ManifestSHA256 != r.ManifestSHA256 {
		t.Errorf("same data, different digest: %v %s vs %s", err, second.ManifestSHA256, r.ManifestSHA256)
	}

	// One audit row per export, in the caller's tenant only; none for the other tenant.
	if n := exportAudits(t, fx, tenantA, "allowed"); n != 2 {
		t.Errorf("audit rows (A) = %d, want 2", n)
	}
	if n := exportAudits(t, fx, tenantB, "allowed"); n != 0 {
		t.Errorf("audit rows (B) = %d", n)
	}

	// Tenant B sees only its own facts.
	var b Report
	recB := unitGet(h, itContext(t, tenantB, "auditor"), query)
	if err := json.Unmarshal(recB.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Decisions.Total != 1 || b.Approvals.Granted != 1 || b.Approvals.Refused != 0 || b.KillEvents.ByScope["tenant"] != 1 || b.AttestationFailures != 1 || b.TenantID != tenantB {
		t.Errorf("tenant B report = %+v", b.Body)
	}

	// CSV carries the same facts.
	csvRec := unitGet(h, itContext(t, tenantA, "auditor"), query+"&format=csv")
	if csvRec.Code != 200 || !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") || !strings.Contains(csvRec.Body.String(), "decisions,total,4\n") ||
		!strings.Contains(csvRec.Body.String(), "manifest,manifest_sha256,"+r.ManifestSHA256) {
		t.Errorf("csv = %d %s", csvRec.Code, csvRec.Body.String())
	}

	// Refusals: forbidden and invalid are audited as denied; a wide window is a 400.
	if rec := unitGet(h, itContext(t, tenantA, "reviewer"), query); rec.Code != 403 {
		t.Errorf("reviewer = %d", rec.Code)
	}
	if rec := unitGet(h, itContext(t, tenantA, "auditor"), "/v1/compliance/report?format=xml"); rec.Code != 400 {
		t.Errorf("invalid = %d", rec.Code)
	}
	if rec := unitGet(h, itContext(t, tenantA, "auditor"), "/v1/compliance/report?from=2020-01-01T00:00:00Z&to=2026-01-01T00:00:00Z"); rec.Code != 400 {
		t.Errorf("wide = %d", rec.Code)
	}
	if n := exportAudits(t, fx, tenantA, "denied"); n != 3 {
		t.Errorf("denied audit rows = %d, want 3", n)
	}
}

func TestChainTamperIsReported(t *testing.T) {
	fx := mustFixture(t)
	const tenant = "01999999-0000-7000-8000-00000000c103"
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := 0; i < 4; i++ {
		recordDecision(t, fx.app, tenant, t0.Add(time.Duration(i)*time.Minute), "allowed")
	}
	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }))
	rep, err := svc.Report(itContext(t, tenant, "auditor"), t0.Add(-time.Minute), t0.Add(30*time.Minute), "json")
	if err != nil || !rep.AuditChain.OK || rep.AuditChain.Events != 4 {
		t.Fatalf("clean chain = %+v %v", rep.AuditChain, err)
	}
	// Tamper as the owner (the application role cannot): change a stored actor.
	tx, err := fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"SET LOCAL session_replication_role = replica",
		"UPDATE audit_events SET actor = 'principal:' || repeat('cd', 32) WHERE tenant_id = '" + tenant + "' AND sequence = (SELECT min(sequence) + 2 FROM audit_events WHERE tenant_id = '" + tenant + "')"} {
		if _, err = tx.Exec(stmt); err != nil {
			_ = tx.Rollback()
			t.Skipf("cannot tamper in this fixture: %v", err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.Report(itContext(t, tenant, "auditor"), t0.Add(-time.Minute), t0.Add(30*time.Minute), "json")
	if err != nil || rep.AuditChain.OK || rep.AuditChain.BrokenA == 0 || rep.AuditChain.Reason != "event hash mismatch" {
		t.Fatalf("tampered chain = %+v %v", rep.AuditChain, err)
	}
}

func TestChainTruncationIsNotTampering(t *testing.T) {
	fx := mustFixture(t)
	const tenant = "01999999-0000-7000-8000-00000000c104"
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i := 0; i < 5; i++ {
		recordDecision(t, fx.app, tenant, t0.Add(time.Duration(i)*time.Minute), "allowed")
	}
	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithChainCap(3))
	rep, err := svc.Report(itContext(t, tenant, "auditor"), t0.Add(-time.Minute), t0.Add(30*time.Minute), "json")
	c := rep.AuditChain
	if err != nil || !c.OK || !c.Truncated || c.RowsChecked != 3 || c.Cap != 3 || c.Events != 3 || c.BrokenA != 0 {
		t.Fatalf("truncated chain = %+v %v", c, err)
	}
	// A future `to` is clamped to now.
	rep, err = NewService(fx.app, WithPack(func(context.Context) bool { return true })).Report(itContext(t, tenant, "auditor"), t0, time.Now().Add(48*time.Hour), "json")
	if err != nil || rep.Window.To.After(time.Now().Add(time.Minute)) || rep.AuditChain.Truncated {
		t.Fatalf("clamp = %+v %v", rep.Window, err)
	}
}

// TestComplianceVerifyRouteChecksAReportTheServerReturned (verify route): the auditor posts the report
// JSON the server returned. Nothing is rebuilt or signed: an untouched report is valid, a changed
// manifest_sha256 or body is not, a keyring without the key says unknown_key, another tenant's report is
// refused, and the call follows the report's access order and audits one row without report content.
func TestComplianceVerifyRouteChecksAReportTheServerReturned(t *testing.T) {
	fx := mustFixture(t)
	const tenant, foreign = "01999999-0000-7000-8000-00000000c105", "01999999-0000-7000-8000-00000000c106"
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	recordDecision(t, fx.app, tenant, t0.Add(time.Minute), "allowed")
	recordDecision(t, fx.app, tenant, t0.Add(2*time.Minute), "denied")
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	other, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("6b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	on := WithPack(func(context.Context) bool { return true })
	signed := NewHandler(NewService(fx.app, on, WithSigner(signer), WithKeyring(decisionlog.OneKeyVerdictKeyring(signer.PublicKey()))))
	window := "?from=" + url.QueryEscape(t0.Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(t0.Add(time.Hour).Format(time.RFC3339Nano))
	const report, verify = "/v1/compliance/report", "/v1/compliance/report/verify"

	rec := unitGet(signed, itContext(t, tenant, "auditor"), report+window)
	held := rec.Body.String()
	var r Report
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil || r.Signature == nil {
		t.Fatalf("report = %d %s", rec.Code, held)
	}
	raw, _ := canonical(r.Body)
	if !decisionlog.VerifyBytes(signer.PublicKey(), SignatureDomain, raw, r.Signature.Value) {
		t.Fatal("the report's signature does not verify offline")
	}
	post := func(h http.Handler, ctx context.Context, body string) (int, Verification) {
		rec := unitPost(h, ctx, verify, body)
		var v Verification
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return rec.Code, v
	}
	auditor := itContext(t, tenant, "auditor")
	if code, v := post(signed, auditor, held); code != 200 || v != (Verification{Valid: true, KeyID: signer.KeyID(), Reason: "verified"}) {
		t.Errorf("untouched report = %d %+v", code, v)
	}
	// A tampered manifest_sha256, and a tampered figure, are not valid.
	bad := strings.Replace(held, r.ManifestSHA256, strings.Repeat("0", 64), 1)
	if code, v := post(signed, auditor, bad); code != 200 || v.Valid || v.Reason != ReasonManifestMismatch {
		t.Errorf("tampered manifest = %d %+v", code, v)
	}
	bad = strings.Replace(held, `"total":2`, `"total":9`, 1)
	if code, v := post(signed, auditor, bad); code != 200 || v.Valid || v.Reason != ReasonManifestMismatch {
		t.Errorf("tampered figure = %d %+v", code, v)
	}
	// A document that is not the one the server returned does not verify, whatever it still contains.
	if code, v := post(signed, auditor, strings.Replace(held, `{"version"`, `{"auditor_note":"x","version"`, 1)); code != 200 || v.Valid || v.Reason != ReasonInvalidBody {
		t.Errorf("extra member = %d %+v", code, v)
	}
	// A keyring without the signing key does not vouch for it.
	foreignRing := NewHandler(NewService(fx.app, on, WithSigner(signer), WithKeyring(decisionlog.OneKeyVerdictKeyring(other.PublicKey()))))
	if code, v := post(foreignRing, auditor, held); code != 200 || v.Valid || v.Reason != "unknown_key" {
		t.Errorf("foreign keyring = %d %+v", code, v)
	}
	// Another tenant's report is not this tenant's to check.
	if code, v := post(signed, itContext(t, foreign, "auditor"), held); code != 200 || v.Valid || v.Reason != ReasonTenantMismatch {
		t.Errorf("other tenant = %d %+v", code, v)
	}
	// Access order: authorization, then the body; refusals are audited as denied.
	if code, _ := post(signed, itContext(t, tenant, "reviewer"), held); code != 403 {
		t.Errorf("reviewer = %d", code)
	}
	if code, _ := post(signed, auditor, "{"); code != 400 {
		t.Errorf("bad body = %d", code)
	}
	// One report export, five verifications answered in tenant (the other tenant's is audited there); two refusals.
	if n := exportAudits(t, fx, tenant, "allowed"); n != 6 {
		t.Errorf("allowed audit rows = %d, want 6", n)
	}
	if n := exportAudits(t, fx, tenant, "denied"); n != 2 {
		t.Errorf("denied audit rows = %d, want 2", n)
	}
	var leaked int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND resource = 'compliance_report' AND payload_redacted::text LIKE '%' || $2 || '%'`, tenant, r.ManifestSHA256).Scan(&leaked); err != nil || leaked != 0 {
		t.Errorf("an audit row carries report content: %d %v", leaked, err)
	}
}
