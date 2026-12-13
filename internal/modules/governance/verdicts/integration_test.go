//go:build integration

package verdicts

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// integration, against PostgreSQL 18.6 with every migration applied by the real runner:
// decision rows written and signed as the gateway writes them (an agp.tool.invoke audit row and
// decisionlog.InsertSignedTx in one tenant-bound transaction), a signed policy version and a
// Policy Studio draft, and the three routes over the Policy Studio's real evaluator.

const itPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

type itFixture struct {
	admin, app *sql.DB
	appDSN     string
}

var (
	itOnce      sync.Once
	itShared    *itFixture
	itErr       error
	itContainer testcontainers.Container
)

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

func itHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func itDSN(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/verdicts"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func startITPostgres() (*itFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := itHex(18), itHex(18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "s6-verdicts-pg-" + itHex(4), Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "verdicts"},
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE verdicts TO tenancy_app"} {
		if _, err = fx.admin.Exec(stmt); err != nil {
			return nil, err
		}
	}
	fx.appDSN = itDSN(host, mapped.Port(), "tenancy_app", appPassword)
	if fx.app, err = sql.Open("postgres", fx.appDSN); err != nil {
		return nil, err
	}
	return fx, fx.app.PingContext(ctx)
}

const (
	itAuditor = "01999999-0000-7000-8000-00000000e0a1"
	itMaker   = "01999999-0000-7000-8000-00000000e0a2"
	itChecker = "01999999-0000-7000-8000-00000000e0a3"
	itTrace   = "0123456789abcdef0123456789abcdef"
	itCap     = "dataset.read"
)

func itID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func tenantCtx(t testing.TB, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// recordDecision writes one decision row the way the gateway does and returns its id.
func recordDecision(t *testing.T, db *sql.DB, tenant string, signer *decisionlog.VerdictSigner, label string, input []byte, policyOutcome string) string {
	t.Helper()
	return recordSteer(t, db, tenant, signer, label, input, policyOutcome, "")
}

// recordSteer is recordDecision for a steered call when alternative is set (outcome steered).
func recordSteer(t *testing.T, db *sql.DB, tenant string, signer *decisionlog.VerdictSigner, label string, input []byte, policyOutcome, alternative string) string {
	t.Helper()
	return recordSteerAs(t, db, tenant, signer, label, input, policyOutcome, alternative, func(*decisionlog.Entry) {})
}

// recordSteerAs is recordSteer with the entry adjusted before it is written (the steer's
// arguments and reason, the stage).
func recordSteerAs(t *testing.T, db *sql.DB, tenant string, signer *decisionlog.VerdictSigner, label string, input []byte, policyOutcome, alternative string, adjust func(*decisionlog.Entry)) string {
	t.Helper()
	ctx := tenantCtx(t, tenant)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	outcome, reason := decisionlog.OutcomeAllowed, "policy_allow"
	if policyOutcome == "deny" {
		outcome = decisionlog.OutcomeDenied
	}
	if alternative != "" {
		outcome, reason = decisionlog.OutcomeSteered, "policy_steer"
	}
	entry := decisionlog.Entry{Outcome: outcome, Stage: "policy", Reason: reason, Capability: itCap, Environment: "staging",
		PrincipalType: decisionlog.PrincipalUser, PolicyBundle: label, Input: input, PolicyOutcome: policyOutcome, AlternativeTool: alternative}
	adjust(&entry)
	written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: time.Now().UTC(), Actor: "principal:" + strings.Repeat("ab", 32),
		Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: entry.Outcome, RequestID: itID(t), TraceID: itTrace, PolicyBundle: label,
		Payload: json.RawMessage(`{"capability":"dataset.read","reason":"recorded"}`)})
	if err != nil {
		t.Fatal(err)
	}
	entry.AuditEventID, entry.OccurredAt, entry.RequestID = written.ID, written.OccurredAt, written.RequestID
	id, err := decisionlog.InsertSignedTx(ctx, tx, entry, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// policyInput is what the gateway's first gate evaluates for a user's dataset.read in staging.
func policyInput(t *testing.T, principal string) []byte {
	t.Helper()
	raw, err := json.Marshal(policy.Input{Principal: policy.Principal{ID: principal, Type: "PRINCIPAL_TYPE_V1_USER"}, Purpose: "support.triage",
		Capability: itCap, Resource: policy.Resource{Type: "dataset", ID: "01999999-0000-7000-8000-0000000000d1"}, Environment: "staging",
		Classification: []string{"internal"}, Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW", Score: 10}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type content struct {
	tpl                                   policytemplates.Template
	overlay                               []byte
	overlayDigest, contentDigest, version string
}

func deriveContent(t *testing.T, overlay string) content {
	t.Helper()
	return deriveTemplate(t, "tool-access", overlay)
}

func deriveTemplate(t *testing.T, templateID, overlay string) content {
	t.Helper()
	tpl, err := policytemplates.Get(templateID)
	if err != nil {
		t.Fatal(err)
	}
	canonical, violations, err := tpl.Validate([]byte(overlay))
	if err != nil {
		t.Fatalf("overlay %s: %v %v", overlay, violations, err)
	}
	overlayDigest := policyversion.SourceDigest(canonical)
	contentDigest, err := policyversion.ContentDigest(tpl.ID, tpl.Digest, overlayDigest)
	if err != nil {
		t.Fatal(err)
	}
	return content{tpl: tpl, overlay: canonical, overlayDigest: overlayDigest, contentDigest: contentDigest}
}

// asFixture inserts a row the way only the fixture may: as the owner, with the guard triggers and
// foreign keys of the studio's tables off for this transaction (the version's change request and
// draft rows are not what this test is about).
func asFixture(t *testing.T, admin *sql.DB, query string, args ...any) {
	t.Helper()
	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec("SET LOCAL session_replication_role = replica"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// publishVersion stores version 1 of the tenant, signed with the policy signing key, and returns
// its audit label.
func publishVersion(t *testing.T, admin *sql.DB, signer *policyversion.Signer, tenant string, c content) string {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	signed := policyversion.Signed{TenantID: tenant, Version: 1, TemplateID: c.tpl.ID, TemplateDigest: c.tpl.Digest, OverlayDigest: c.overlayDigest, PublishedAt: at}
	signature, err := signer.Sign(signed)
	if err != nil {
		t.Fatal(err)
	}
	asFixture(t, admin, `INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest,
		signing_key_id, signature, change_request_id, draft_id, published_at, published_by, approved_by)
		VALUES ($1, 1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		tenant, c.tpl.ID, c.tpl.Digest, string(c.overlay), c.overlayDigest, c.contentDigest, signer.KeyID(), signature, itID(t), itID(t), at, itMaker, itChecker)
	return c.tpl.ID + "-v1@" + c.contentDigest
}

func insertDraft(t *testing.T, admin *sql.DB, tenant string, c content) string {
	t.Helper()
	id := itID(t)
	at := time.Now().UTC()
	asFixture(t, admin, `INSERT INTO policy_drafts (id, tenant_id, template_id, template_digest, overlay, overlay_digest, content_digest,
		test_cases, cases_digest, base_version, source_version, state, revision, created_by, updated_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, '[]'::jsonb, $8, 1, 0, 'draft', 1, $9, $9, $10, $10)`,
		id, tenant, c.tpl.ID, c.tpl.Digest, string(c.overlay), c.overlayDigest, c.contentDigest, policyversion.SourceDigest([]byte("[]")), itMaker, at)
	return id
}

type itEnv struct {
	fx       *itFixture
	tenant   string
	verdicts *decisionlog.VerdictSigner
	handler  http.Handler
}

func newEnv(t *testing.T, key *decisionlog.VerdictSigner, policyKey *policyversion.Signer, extra ...Option) itEnv {
	t.Helper()
	fx := mustFixture(t)
	studioOpts := []policystudio.Option{policystudio.WithPack(func(context.Context) bool { return true }), policystudio.WithSandbox(policy.TemplateSandbox{})}
	if policyKey != nil {
		verifier, err := policyversion.NewVerifier(policyKey.Public())
		if err != nil {
			t.Fatal(err)
		}
		studioOpts = append(studioOpts, policystudio.WithVerifier(verifier))
	}
	opts := []Option{WithPack(func(context.Context) bool { return true }), WithEvaluator(policystudio.NewService(fx.app, studioOpts...))}
	if key != nil {
		opts = append(opts, WithKey(key))
	}
	opts = append(opts, extra...)
	return itEnv{fx: fx, tenant: itID(t), verdicts: key, handler: NewHandler(NewService(fx.app, opts...))}
}

func (e itEnv) call(t *testing.T, role, method, target, body string) (int, map[string]any) {
	t.Helper()
	ctx := WithActor(tenantCtx(t, e.tenant), Actor{PrincipalID: itAuditor, Role: role, RequestID: itID(t), TraceID: itTrace})
	req := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: %d %s", method, target, rec.Code, rec.Body.String())
	}
	return rec.Code, out
}

// audits returns the tenant's audit rows of the routes: action, resource, outcome, payload.
func (e itEnv) audits(t *testing.T) []map[string]any {
	t.Helper()
	rows, err := e.fx.admin.Query(`SELECT action, resource, outcome, payload_redacted::text FROM audit_events
		WHERE tenant_id = $1 AND resource = 'policy_decision' ORDER BY occurred_at, id`, e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var action, resource, outcome, payload string
		if err = rows.Scan(&action, &resource, &outcome, &payload); err != nil {
			t.Fatal(err)
		}
		var p map[string]any
		_ = json.Unmarshal([]byte(payload), &p)
		out = append(out, map[string]any{"action": action, "resource": resource, "outcome": outcome, "payload": p})
	}
	return out
}

func mustSigner(t *testing.T, seed string) *decisionlog.VerdictSigner {
	t.Helper()
	s, err := decisionlog.ParseVerdictSeed([]byte(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func policySigner(t *testing.T) *policyversion.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := policyversion.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const (
	allowOverlay = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}]}`
	denyOverlay  = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["dataset.read"]}`
)

// TestVerifyAndPublicKey: a signed row verifies with the public key the route serves; the stored
// signature fails once one byte of it (or of the row's signed fields) changes; a row signed with
// another key is unknown_key; an unsigned row is unsigned; every verification is audited.
func TestVerifyAndPublicKey(t *testing.T) {
	key := mustSigner(t, strings.Repeat("3c", 32))
	e := newEnv(t, key, nil)
	label := "platform-authz-v1@sha256:" + strings.Repeat("0f", 32)
	signed := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	foreign := recordDecision(t, e.fx.app, e.tenant, mustSigner(t, strings.Repeat("4d", 32)), label, nil, "")
	unsigned := recordDecision(t, e.fx.app, e.tenant, nil, label, nil, "")

	code, pk := e.call(t, "auditor", http.MethodGet, "/v1/governance/verdicts/public-key", "")
	if code != 200 || pk["algorithm"] != "ed25519" || pk["key_id"] != key.KeyID() || pk["public_key"] != hex.EncodeToString(key.PublicKey()) {
		t.Fatalf("public key = %d %v", code, pk)
	}

	code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+signed+"/verify", "")
	if code != 200 || got["valid"] != true || got["key_id"] != key.KeyID() || got["reason"] != VerifyVerified || got["signed_at"] == nil ||
		got["verdict_version"] != float64(2) || got["stage_signed"] != true {
		t.Fatalf("verify signed = %d %v", code, got)
	}
	// Independently of the route: the public key verifies the stored signature over the row's
	// canonical verdict, and not after one byte of the signature changes.
	var (
		tenantID, outcome, bundle, signature string
		input, policyOutcome                 sql.NullString
		at                                   time.Time
	)
	if err := e.fx.admin.QueryRow(`SELECT tenant_id::text, occurred_at, outcome, policy_bundle, input_json::text, policy_outcome, signature FROM policy_decisions WHERE id = $1`, signed).
		Scan(&tenantID, &at, &outcome, &bundle, &input, &policyOutcome, &signature); err != nil {
		t.Fatal(err)
	}
	canonical, ok := decisionlog.CanonicalInput([]byte(input.String))
	if !ok {
		t.Fatal("stored input is not canonical JSON")
	}
	// A row is signed as a v2 verdict: the stored stage is part of the signed set.
	verdict := decisionlog.NewVerdict(signed, tenantID, at, canonical, bundle, outcome, policyOutcome.String, "").WithStage("policy")
	pub, _ := hex.DecodeString(pk["public_key"].(string))
	if !decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict, signature) {
		t.Fatal("the served public key does not verify the stored signature")
	}
	raw := []byte(signature)
	raw[10] ^= 0x01 // one base64 character, so one byte of the signature
	if decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict, string(raw)) {
		t.Fatal("a signature with one byte changed verifies")
	}
	if !policyOutcome.Valid || policyOutcome.String != "allow" {
		t.Fatalf("stored policy outcome = %v", policyOutcome)
	}
	verdict.Outcome = decisionlog.OutcomeDenied
	if decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict, signature) {
		t.Fatal("the signature verifies another outcome")
	}
	verdict = decisionlog.NewVerdict(signed, tenantID, at, canonical, bundle, outcome, "deny", "").WithStage("policy")
	if decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict, signature) {
		t.Fatal("the signature verifies another policy outcome")
	}
	verdict = decisionlog.NewVerdict(signed, tenantID, at, canonical, bundle, outcome, policyOutcome.String, "")
	if decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict, signature) || decisionlog.VerifyVerdict(ed25519.PublicKey(pub), verdict.WithStage("approval"), signature) {
		t.Fatal("the signature verifies without its stage or over another stage")
	}

	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+foreign+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyUnknownKey {
		t.Fatalf("verify foreign = %d %v", code, got)
	}
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+unsigned+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyUnsigned ||
		got["signed_at"] != nil || got["key_id"] != nil {
		t.Fatalf("verify unsigned = %d %v", code, got)
	}
	// Another tenant's decision, and a malformed id, are a plain 404.
	other := recordDecision(t, e.fx.app, itID(t), key, label, nil, "")
	if code, _ = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+other+"/verify", ""); code != 404 {
		t.Fatalf("other tenant's decision = %d", code)
	}
	if code, _ = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/not-an-id/verify", ""); code != 404 {
		t.Fatalf("malformed id = %d", code)
	}
	// A role that may not read the decision log is refused before anything is read.
	if code, _ = e.call(t, "viewer", http.MethodGet, "/v1/governance/decisions/"+signed+"/verify", ""); code != 403 {
		t.Fatalf("viewer = %d", code)
	}
	rows := e.audits(t)
	if len(rows) != 4 {
		t.Fatalf("audit rows = %v", rows)
	}
	for i, want := range []struct{ id, outcome, reason string }{{signed, "allowed", VerifyVerified}, {foreign, "allowed", VerifyUnknownKey},
		{unsigned, "allowed", VerifyUnsigned}, {other, "denied", "not_found"}} {
		p := rows[i]["payload"].(map[string]any)
		if rows[i]["action"] != ActionVerify || p["decision_sha256"] != SubjectDigest(want.id) || rows[i]["outcome"] != want.outcome || p["reason"] != want.reason {
			t.Fatalf("audit row %d = %v", i, rows[i])
		}
	}

	// Without a key: the public key is 503 verdict_signing_unavailable and a signed row cannot be
	// verified.
	none := newEnv(t, nil, nil)
	none.tenant = e.tenant
	if code, got = none.call(t, "auditor", http.MethodGet, "/v1/governance/verdicts/public-key", ""); code != 503 || got["details"].([]any)[0] != ReasonKeyUnavailable {
		t.Fatalf("public key without a key = %d %v", code, got)
	}
	if code, got = none.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+signed+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyNotAvailable {
		t.Fatalf("verify without a key = %d %v", code, got)
	}
}

// TestReplay: a decision without a stored input replays as input_unavailable; against the
// recorded version (named, and by default) the outcome is the same; against a draft that denies
// the capability it is not; every replay and every refusal is audited and nothing else is
// written.
func TestReplay(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("5e", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	allow, deny := deriveContent(t, allowOverlay), deriveContent(t, denyOverlay)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, allow)
	draft := insertDraft(t, e.fx.admin, e.tenant, deny)
	decided := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	noInput := recordDecision(t, e.fx.app, e.tenant, key, label, nil, "")
	platform := recordDecision(t, e.fx.app, e.tenant, key, "platform-authz-v1@sha256:"+strings.Repeat("0f", 32), policyInput(t, itAuditor), "allow")
	decisionsBefore := e.count(t, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`)
	replay := func(id, body string) (int, map[string]any) {
		return e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+id+"/replay", body)
	}

	code, got := replay(noInput, `{}`)
	if code != 200 || got["reason"] != ReasonInputUnavailable || got["same"] != false || got["recorded"] != nil || got["replayed"] != nil {
		t.Fatalf("replay without input = %d %v", code, got)
	}
	code, got = replay(decided, `{"policy_version":"1"}`)
	if code != 200 || got["recorded"] != "allow" || got["replayed"] != "allow" || got["same"] != true || got["reason"] != "capability_allowed" || got["policy"] != label {
		t.Fatalf("replay against the recorded version = %d %v", code, got)
	}
	if code, got = replay(decided, ``); code != 200 || got["same"] != true || got["policy"] != label {
		t.Fatalf("replay against the recorded policy by default = %d %v", code, got)
	}
	code, got = replay(decided, `{"draft_id":"`+draft+`"}`)
	if code != 200 || got["recorded"] != "allow" || got["replayed"] != "deny" || got["same"] != false || got["reason"] != "unmatched" ||
		got["policy"] != "draft:"+deny.contentDigest {
		t.Fatalf("replay against a draft that flips the rule = %d %v", code, got)
	}

	// Refusals: both targets (400, before anything is read), an unknown version and draft (404),
	// the platform default as the recorded policy (412), a bad version string (400).
	for _, tc := range []struct {
		id, body string
		code     int
		reason   string
	}{
		{decided, `{"policy_version":"1","draft_id":"` + draft + `"}`, 400, ReasonTargetConflict},
		{decided, `{"policy_version":"01"}`, 400, ""},
		{decided, `{"surprise":true}`, 400, ""},
		{decided, `{"policy_version":"2"}`, 404, "policy_version_not_found"},
		{decided, `{"draft_id":"` + itID(t) + `"}`, 404, "draft_not_found"},
		{platform, `{}`, 412, ReasonRecordedPolicyUnavailable},
		{itID(t), `{}`, 404, ""},
	} {
		code, got = replay(tc.id, tc.body)
		details, _ := got["details"].([]any)
		if code != tc.code || (tc.reason != "" && (len(details) == 0 || details[0] != tc.reason)) {
			t.Fatalf("replay %s = %d %v, want %d %s", tc.body, code, got, tc.code, tc.reason)
		}
	}
	if code, _ = e.call(t, "viewer", http.MethodPost, "/v1/governance/decisions/"+decided+"/replay", `{}`); code != 403 {
		t.Fatalf("viewer replay = %d", code)
	}

	// Audit: one row per replay and per refusal that reached the decision (not the 400s, which
	// are refused before it is read); nothing else was written.
	var replays []map[string]any
	for _, row := range e.audits(t) {
		if row["action"] == ActionReplay {
			replays = append(replays, row)
		}
	}
	want := []struct{ outcome, reason, target string }{
		{"denied", ReasonInputUnavailable, "recorded"}, {"allowed", "capability_allowed", "version"}, {"allowed", "capability_allowed", "recorded"},
		{"allowed", "unmatched", "draft"}, {"denied", "policy_version_not_found", ""}, {"denied", "draft_not_found", ""},
		{"denied", ReasonRecordedPolicyUnavailable, ""}, {"denied", "not_found", ""},
	}
	if len(replays) != len(want) {
		t.Fatalf("replay audit rows = %d %v", len(replays), replays)
	}
	for i, w := range want {
		p := replays[i]["payload"].(map[string]any)
		if replays[i]["outcome"] != w.outcome || p["reason"] != w.reason || (w.target != "" && p["target"] != w.target) {
			t.Fatalf("replay audit row %d = %v, want %+v", i, replays[i], w)
		}
	}
	if p := replays[3]["payload"].(map[string]any); p["same"] != "false" || p["recorded"] != "allow" || p["replayed"] != "deny" ||
		p["decision_sha256"] != SubjectDigest(decided) || p["draft_sha256"] != SubjectDigest(draft) {
		t.Fatalf("draft replay audit = %v", p)
	}
	if after := e.count(t, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`); after != decisionsBefore {
		t.Fatalf("a replay wrote decision rows: %d -> %d", decisionsBefore, after)
	}

	// The studio checks a version as it always does: without the policy public key it is
	// source_version_unverified, never evaluated.
	unverified := newEnv(t, key, nil)
	unverified.tenant = e.tenant
	if code, got = unverified.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+decided+"/replay", `{"policy_version":"1"}`); code != 412 ||
		got["details"].([]any)[0] != policystudio.ReasonSourceUnverified {
		t.Fatalf("replay against an unverifiable version = %d %v", code, got)
	}
}

func (e itEnv) count(t *testing.T, query string) int {
	t.Helper()
	var n int
	if err := e.fx.admin.QueryRow(query, e.tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestStoredInputIsBounded: the table itself refuses an input without a policy outcome, an input
// that is not an object, an unknown outcome (the checks of governance 0023) and an input over
// governance 0025's bound of 262144 bytes of jsonb text.
func TestStoredInputIsBounded(t *testing.T) {
	fx := mustFixture(t)
	tenant := itID(t)
	ctx := tenantCtx(t, tenant)
	for name, c := range map[string]struct {
		input   string
		outcome any
	}{
		"input without outcome": {`{"a":"b"}`, nil},
		"array input":           {`["a"]`, "allow"},
		"unknown outcome":       {`{"a":"b"}`, "maybe"},
		"over the bound":        {`{"a":"` + strings.Repeat("x", 262144) + `"}`, "allow"},
	} {
		tx, err := fx.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: time.Now().UTC(), Actor: "principal:" + strings.Repeat("ab", 32),
			Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: "allowed", RequestID: itID(t), TraceID: itTrace, PolicyBundle: "x",
			Payload: json.RawMessage(`{"capability":"dataset.read"}`)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(`INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons, capability,
			environment, dry_run, principal_type, policy_bundle, request_id, input_json, policy_outcome)
			VALUES ($1, $2, $3, $4, 'allowed', 'policy', 'policy_allow', '{policy_allow}', 'dataset.read', 'staging', false, 'user', 'x', $5, $6::jsonb, $7)`,
			itID(t), tenant, written.ID, written.OccurredAt, written.RequestID, c.input, c.outcome)
		_ = tx.Rollback()
		if err == nil || !strings.Contains(err.Error(), "policy_decisions_") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

// TestReplayWithOneConnection (M1): the replay reads the decision, ends that transaction, runs
// the evaluator (which opens its own transaction from the same pool) and appends its audit row
// in a third; with a pool of one connection it completes instead of waiting for itself.
func TestReplayWithOneConnection(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("6a", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveContent(t, allowOverlay))
	decided := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	one, err := sql.Open("postgres", e.fx.appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	one.SetMaxOpenConns(1)
	verifier, err := policyversion.NewVerifier(policyKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	studio := policystudio.NewService(one, policystudio.WithPack(func(context.Context) bool { return true }), policystudio.WithSandbox(policy.TemplateSandbox{}),
		policystudio.WithVerifier(verifier))
	svc := NewService(one, WithPack(func(context.Context) bool { return true }), WithKey(key), WithEvaluator(studio))
	ctx, cancel := context.WithTimeout(WithActor(tenantCtx(t, e.tenant), Actor{PrincipalID: itAuditor, Role: "auditor", RequestID: itID(t), TraceID: itTrace}), 30*time.Second)
	defer cancel()
	got, err := svc.Replay(ctx, decided, ReplayInput{})
	if err != nil || !got.Same || got.Recorded == nil || *got.Recorded != "allow" {
		t.Fatalf("replay with one connection = %+v, %v", got, err)
	}
	if rows := e.audits(t); len(rows) != 1 || rows[0]["action"] != ActionReplay || rows[0]["outcome"] != "allowed" {
		t.Fatalf("audit rows = %v", rows)
	}
}

// TestReplayTrustsOnlyAVerifiedRow (S3): the stored signature is verified before the recorded
// outcome or the input is trusted. An unsigned row replays as unsigned, a row whose input was
// changed after signing as signature_invalid, one signed with another key as unknown_key; none is
// evaluated and each is audited. Another tenant's draft is draft_not_found (RLS).
func TestReplayTrustsOnlyAVerifiedRow(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("7c", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveContent(t, allowOverlay))
	unsigned := recordDecision(t, e.fx.app, e.tenant, nil, label, policyInput(t, itAuditor), "allow")
	foreign := recordDecision(t, e.fx.app, e.tenant, mustSigner(t, strings.Repeat("8d", 32)), label, policyInput(t, itAuditor), "allow")
	tampered := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET input_json = jsonb_set(input_json, '{purpose}', '"other.purpose"') WHERE id = $1`, tampered)
	// policy_outcome is signed too: a row whose recorded side was changed does not replay.
	flipped := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET policy_outcome = 'deny' WHERE id = $1`, flipped)
	if code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+flipped+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyInvalid {
		t.Fatalf("verify of a changed policy outcome = %d %v", code, got)
	}
	for id, want := range map[string]string{unsigned: VerifyUnsigned, tampered: ReasonSignatureInvalid, flipped: ReasonSignatureInvalid, foreign: VerifyUnknownKey} {
		code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+id+"/replay", `{}`)
		if code != 200 || got["reason"] != want || got["same"] != false || got["recorded"] != nil || got["replayed"] != nil || got["policy"] != nil {
			t.Fatalf("replay of a %s row = %d %v", want, code, got)
		}
	}
	otherTenant := itID(t)
	otherDraft := insertDraft(t, e.fx.admin, otherTenant, deriveContent(t, denyOverlay))
	signed := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+signed+"/replay", `{"draft_id":"`+otherDraft+`"}`)
	if details, _ := got["details"].([]any); code != 404 || len(details) == 0 || details[0] != "draft_not_found" {
		t.Fatalf("replay against another tenant's draft = %d %v", code, got)
	}
	reasons := map[string]int{}
	for _, row := range e.audits(t) {
		if row["action"] == ActionReplay && row["outcome"] == "denied" {
			reasons[row["payload"].(map[string]any)["reason"].(string)]++
		}
	}
	if reasons[VerifyUnsigned] != 1 || reasons[ReasonSignatureInvalid] != 2 || reasons[VerifyUnknownKey] != 1 || reasons["draft_not_found"] != 1 {
		t.Fatalf("replay refusals audited = %v", reasons)
	}
}

// TestKeyRotation (rotation): after the verdict key is rotated (the new key active, the old
// one retired in the keyring), a row the old key signed still verifies (valid, retired_key, not
// unknown_key) and still replays; the public-key route serves the keyring with the current key
// first; a key outside the keyring stays unknown_key, and a row the retired key signed after its
// not_after is key_expired (not valid, not replayed).
func TestKeyRotation(t *testing.T) {
	oldKey, newKey, policyKey := mustSigner(t, strings.Repeat("1e", 32)), mustSigner(t, strings.Repeat("2f", 32)), policySigner(t)
	entry := func(s *decisionlog.VerdictSigner, status, notAfter string) decisionlog.VerdictKeyringKey {
		k := decisionlog.VerdictKeyringKey{KeyID: s.KeyID(), PublicKey: hex.EncodeToString(s.PublicKey()), Status: status}
		if notAfter != "" {
			k.NotAfter = &notAfter
		}
		return k
	}
	keyring := func(keys ...decisionlog.VerdictKeyringKey) *decisionlog.VerdictKeyring {
		raw, err := json.Marshal(map[string]any{"keys": keys})
		if err != nil {
			t.Fatal(err)
		}
		ring, err := decisionlog.ParseVerdictKeyring(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ring
	}
	// The keyring file lists the old key first; the route still leads with the current key.
	e := newEnv(t, newKey, policyKey, WithKeyring(keyring(entry(oldKey, decisionlog.VerdictKeyRetired, ""), entry(newKey, decisionlog.VerdictKeyActive, ""))))
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveContent(t, allowOverlay))
	before := recordDecision(t, e.fx.app, e.tenant, oldKey, label, policyInput(t, itAuditor), "allow")
	after := recordDecision(t, e.fx.app, e.tenant, newKey, label, policyInput(t, itAuditor), "allow")
	stranger := recordDecision(t, e.fx.app, e.tenant, mustSigner(t, strings.Repeat("3a", 32)), label, policyInput(t, itAuditor), "allow")

	code, pk := e.call(t, "auditor", http.MethodGet, "/v1/governance/verdicts/public-key", "")
	keys, _ := pk["keys"].([]any)
	if code != 200 || pk["key_id"] != newKey.KeyID() || len(keys) != 2 {
		t.Fatalf("public key = %d %v", code, pk)
	}
	first, second := keys[0].(map[string]any), keys[1].(map[string]any)
	if first["key_id"] != newKey.KeyID() || first["status"] != "active" || second["key_id"] != oldKey.KeyID() || second["status"] != "retired" ||
		second["public_key"] != hex.EncodeToString(oldKey.PublicKey()) || second["not_after"] != nil {
		t.Fatalf("keyring served = %v", keys)
	}
	for id, want := range map[string]struct {
		valid  bool
		reason string
	}{before: {true, VerifyRetiredKey}, after: {true, VerifyVerified}, stranger: {false, VerifyUnknownKey}} {
		if code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+id+"/verify", ""); code != 200 || got["valid"] != want.valid || got["reason"] != want.reason {
			t.Fatalf("verify (want %s) = %d %v", want.reason, code, got)
		}
	}
	if code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+before+"/replay", `{}`); code != 200 || got["same"] != true || got["recorded"] != "allow" {
		t.Fatalf("replay of a retired key's row = %d %v", code, got)
	}
	// The old key stopped signing before the row was decided: key_expired, not replayed.
	bounded := newEnv(t, newKey, policyKey, WithKeyring(keyring(entry(newKey, decisionlog.VerdictKeyActive, ""), entry(oldKey, decisionlog.VerdictKeyRetired, "2020-01-01T00:00:00Z"))))
	bounded.tenant = e.tenant
	if code, got := bounded.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+before+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyKeyExpired {
		t.Fatalf("verify after not_after = %d %v", code, got)
	}
	if code, got := bounded.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+before+"/replay", `{}`); code != 200 || got["reason"] != VerifyKeyExpired || got["recorded"] != nil {
		t.Fatalf("replay after not_after = %d %v", code, got)
	}
}

const (
	steerArgsOverlay   = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the summary.","args":{"limit":5,"format":"short"}}]}`
	otherArgsOverlay   = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the summary.","args":{"limit":9,"format":"short"}}]}`
	otherReasonOverlay = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the digest.","args":{"limit":5,"format":"short"}}]}`
	steerOverlay       = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the summary."}]}`
	noSteerOverlay     = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}]}`
	otherSteer         = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"steers":[{"capability":"dataset.read","tool":"dataset.export","reason":"Export it."}]}`
)

// TestSteeredDecision (x): a steered row signs its alternative tool, so changing
// alternative_tool afterwards fails verification; a replay accepts exactly the alternative the
// signed row recorded, so the steer replays the same against its own version, and differently
// against a draft without the steer or with another alternative.
func TestSteeredDecision(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9a", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", steerOverlay))
	noSteer := insertDraft(t, e.fx.admin, e.tenant, deriveTemplate(t, "tool-steer", noSteerOverlay))
	another := insertDraft(t, e.fx.admin, e.tenant, deriveTemplate(t, "tool-steer", otherSteer))
	// The gateway records the steer's reason beside its tool.
	steered := recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "steer", "dataset.summary",
		func(en *decisionlog.Entry) { en.AlternativeReason = "Read the summary." })

	if code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+steered+"/verify", ""); code != 200 || got["valid"] != true {
		t.Fatalf("verify steered = %d %v", code, got)
	}
	code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{}`)
	if code != 200 || got["recorded"] != "steer" || got["replayed"] != "steer" || got["same"] != true ||
		got["recorded_alternative"] != "dataset.summary" || got["replayed_alternative"] != "dataset.summary" || got["policy"] != label {
		t.Fatalf("replay of a steer against its version = %d %v", code, got)
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{"draft_id":"`+noSteer+`"}`)
	if code != 200 || got["replayed"] != "allow" || got["same"] != false || got["replayed_alternative"] != nil {
		t.Fatalf("replay of a steer against a draft without it = %d %v", code, got)
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{"draft_id":"`+another+`"}`)
	if code != 200 || got["replayed"] != "deny" || got["same"] != false || got["reason"] != "steer_target_not_allowed" {
		t.Fatalf("replay of a steer against another alternative = %d %v", code, got)
	}
	// A row whose alternative_tool changed after signing does not verify, and is not replayed.
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET alternative_tool = 'dataset.export' WHERE id = $1`, steered)
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+steered+"/verify", ""); code != 200 || got["valid"] != false || got["reason"] != VerifyInvalid {
		t.Fatalf("verify of a changed alternative = %d %v", code, got)
	}
	if code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{}`); code != 200 || got["reason"] != ReasonSignatureInvalid {
		t.Fatalf("replay of a changed alternative = %d %v", code, got)
	}
}

// TestHistoryDecisionReplays: a decision made by a tool-history
// version, whose stored input holds a full window of bounded history entries (larger than the
// 32 KiB check governance 0023 had), is stored whole, verifies, and replays against its version
// with the same outcome: the replay evaluator compiles the template with its library. A draft
// without the egress list replays it as an allow.
func TestHistoryDecisionReplays(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("7c", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	const historyOverlay = `{"capabilities":[{"capability":"http.post","principal_types":["agent"],"max_risk":"medium"}],
		"sensitive_read_tools":["vault.read_secret"],"egress_tools":["http.post"]}`
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-history", historyOverlay))
	noEgress := insertDraft(t, e.fx.admin, e.tenant, deriveTemplate(t, "tool-history",
		`{"capabilities":[{"capability":"http.post","principal_types":["agent"],"max_risk":"medium"}],"sensitive_read_tools":["vault.read_secret"]}`))

	labels := make([]string, policy.MaxHistoryTaintLabels)
	for i := range labels {
		labels[i] = "t" + strings.Repeat("a", 29) + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	at := time.Date(2026, 10, 15, 10, 0, 0, 123456000, time.UTC)
	history := make([]policy.HistoryEntry, policy.MaxHistory)
	for i := range history {
		history[i] = policy.HistoryEntry{Seq: i + 1, Tool: "a." + strings.Repeat("b", policy.MaxHistoryTool-2), Outcome: "flagged",
			TaintLabels: labels, At: at.Add(time.Duration(i) * time.Second), RunID: itID(t)}
	}
	history[5].Tool, history[5].Outcome = "vault.read_secret", "denied"
	agent := itID(t)
	raw, err := json.Marshal(policy.Input{Principal: policy.Principal{ID: agent, Type: "PRINCIPAL_TYPE_V1_AGENT"}, Purpose: "support.agent",
		Capability: "http.post", Resource: policy.Resource{Type: "tool", ID: itID(t)}, Environment: "staging", Classification: []string{"internal"},
		Risk: policy.Risk{Level: "RISK_LEVEL_V1_LOW", Score: 10}, History: history})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 32768 {
		t.Fatalf("the input is %d bytes: not above governance 0023's bound", len(raw))
	}
	decided := recordDecision(t, e.fx.app, e.tenant, key, label, raw, "deny")
	if n := e.count(t, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1 AND input_json IS NOT NULL AND policy_outcome = 'deny'`); n != 1 {
		t.Fatalf("the input was not stored: %d rows", n)
	}
	if code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+decided+"/verify", ""); code != 200 || got["valid"] != true {
		t.Fatalf("verify = %d %v", code, got)
	}
	code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+decided+"/replay", `{"policy_version":"1"}`)
	if code != 200 || got["recorded"] != "deny" || got["replayed"] != "deny" || got["same"] != true || got["reason"] != "egress_after_sensitive_read" || got["policy"] != label {
		t.Fatalf("replay against the recorded tool-history version = %d %v", code, got)
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+decided+"/replay", `{"draft_id":"`+noEgress+`"}`)
	if code != 200 || got["replayed"] != "allow" || got["same"] != false {
		t.Fatalf("replay against a draft without the egress list = %d %v", code, got)
	}
}

// TestSteerArgsAndReasonAreSignedAndReplayed: the steer's arguments (canonical JSON) and
// reason are stored on the row and signed; a replay compares both with the target's and reports
// them; changing either after signing fails verification; the replay's audit row names the
// recorded and the replayed alternative. A row recorded before the change (tool only) still
// verifies, and replays as not the same against a policy that names a reason.
func TestSteerArgsAndReasonAreSignedAndReplayed(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9b", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", steerArgsOverlay))
	otherArgs := insertDraft(t, e.fx.admin, e.tenant, deriveTemplate(t, "tool-steer", otherArgsOverlay))
	otherReason := insertDraft(t, e.fx.admin, e.tenant, deriveTemplate(t, "tool-steer", otherReasonOverlay))
	withArgs := func(en *decisionlog.Entry) {
		en.AlternativeArgs, en.AlternativeReason = []byte(`{ "format": "short", "limit": 5 }`), "Read the summary."
	}
	steered := recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "steer", "dataset.summary", withArgs)
	var args, reason string
	if err := e.fx.admin.QueryRow(`SELECT alternative_args, alternative_reason FROM policy_decisions WHERE id = $1`, steered).Scan(&args, &reason); err != nil ||
		args != `{"format":"short","limit":5}` || reason != "Read the summary." {
		t.Fatalf("stored steer extras = %q %q %v", args, reason, err)
	}
	if code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+steered+"/verify", ""); code != 200 || got["valid"] != true {
		t.Fatalf("verify = %d %v", code, got)
	}
	code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{}`)
	if code != 200 || got["same"] != true || got["recorded_alternative"] != "dataset.summary" || got["replayed_alternative"] != "dataset.summary" ||
		got["recorded_stage"] != "policy" || got["stage_replayed"] != "policy" || got["recorded_alternative_reason"] != "Read the summary." ||
		got["replayed_alternative_reason"] != "Read the summary." {
		t.Fatalf("replay against the recorded version = %d %v", code, got)
	}
	for _, field := range []string{"recorded_alternative_args", "replayed_alternative_args"} {
		if m, ok := got[field].(map[string]any); !ok || m["format"] != "short" || m["limit"] != float64(5) {
			t.Fatalf("%s = %v", field, got[field])
		}
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{"draft_id":"`+otherArgs+`"}`)
	if code != 200 || got["replayed"] != "steer" || got["same"] != false || got["replayed_alternative"] != "dataset.summary" {
		t.Fatalf("replay against other arguments = %d %v", code, got)
	}
	if m, _ := got["replayed_alternative_args"].(map[string]any); m["limit"] != float64(9) {
		t.Fatalf("replayed arguments = %v", got["replayed_alternative_args"])
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{"draft_id":"`+otherReason+`"}`)
	if code != 200 || got["replayed"] != "steer" || got["same"] != false || got["replayed_alternative_reason"] != "Read the digest." {
		t.Fatalf("replay against another reason = %d %v", code, got)
	}
	var payload string
	if err := e.fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.policy.decision.replay'
		AND payload_redacted->>'same' = 'false' ORDER BY sequence DESC LIMIT 1`, e.tenant).Scan(&payload); err != nil ||
		!strings.Contains(payload, `"recorded_alternative":"dataset.summary"`) || !strings.Contains(payload, `"replayed_alternative":"dataset.summary"`) ||
		!strings.Contains(payload, `"alternative_reason_same":"false"`) || !strings.Contains(payload, `"alternative_args_same":"true"`) {
		t.Fatalf("replay audit row = %s %v", payload, err)
	}
	// Changing the arguments or the reason after signing fails verification, and the row is not replayed.
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET alternative_args = '{"format":"long","limit":5}' WHERE id = $1`, steered)
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+steered+"/verify", ""); got["valid"] != false || got["reason"] != VerifyInvalid {
		t.Fatalf("verify after the arguments changed = %d %v", code, got)
	}
	if code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+steered+"/replay", `{}`); got["reason"] != ReasonSignatureInvalid {
		t.Fatalf("replay after the arguments changed = %d %v", code, got)
	}
	other := recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "steer", "dataset.summary", withArgs)
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET alternative_reason = 'Read it.' WHERE id = $1`, other)
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+other+"/verify", ""); got["valid"] != false || got["reason"] != VerifyInvalid {
		t.Fatalf("verify after the reason changed = %d %v", code, got)
	}
	asFixture(t, e.fx.admin, `UPDATE policy_decisions SET alternative_reason = NULL WHERE id = $1`, other)
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+other+"/verify", ""); got["valid"] != false || got["reason"] != VerifyInvalid {
		t.Fatalf("verify after the reason was dropped = %d %v", code, got)
	}

	// A row recorded before the change stores the tool alone: it verifies as it did, and a
	// replay against a policy that names a reason and arguments is not the same.
	legacy := recordSteer(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "steer", "dataset.summary")
	if code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+legacy+"/verify", ""); code != 200 || got["valid"] != true {
		t.Fatalf("verify of a tool-only steer = %d %v", code, got)
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+legacy+"/replay", `{}`)
	if code != 200 || got["same"] != false || got["replayed"] != "steer" || got["recorded_alternative_args"] != nil || got["recorded_alternative_reason"] != nil {
		t.Fatalf("replay of a tool-only steer = %d %v", code, got)
	}
}

// TestReplayOfALaterStageDecision: a decision made at a gate after the policy replays
// the policy stage only. The response names the recorded stage and the replayed one, replays the
// policy's answer, and is never the same, with reason stage_not_replayed; a policy-stage
// decision is unchanged.
func TestReplayOfALaterStageDecision(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9c", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", noSteerOverlay))
	// The policy allowed, then the delegation gate denied: outcome denied, stage delegation,
	// policy_outcome allow.
	denied := recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow", "", func(en *decisionlog.Entry) {
		en.Outcome, en.Stage, en.Reason = decisionlog.OutcomeDenied, "delegation", "delegation_not_found"
	})
	code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+denied+"/replay", `{}`)
	if code != 200 || got["same"] != false || got["reason"] != ReasonStageNotReplayed || got["recorded_stage"] != "delegation" || got["stage_replayed"] != "policy" ||
		got["recorded"] != "allow" || got["replayed"] != "allow" {
		t.Fatalf("replay of a delegation denial = %d %v", code, got)
	}
	var payload string
	if err := e.fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.policy.decision.replay'
		ORDER BY sequence DESC LIMIT 1`, e.tenant).Scan(&payload); err != nil || !strings.Contains(payload, `"recorded_stage":"delegation"`) ||
		!strings.Contains(payload, `"stage_replayed":"policy"`) || !strings.Contains(payload, `"same":"false"`) {
		t.Fatalf("replay audit row = %s %v", payload, err)
	}
	policyStage := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+policyStage+"/replay", `{}`)
	if code != 200 || got["same"] != true || got["recorded_stage"] != "policy" || got["stage_replayed"] != "policy" || got["reason"] == ReasonStageNotReplayed {
		t.Fatalf("replay of a policy-stage decision = %d %v", code, got)
	}
}

// TestReplayOfARewrittenStageIsNotSame: the stage column is not signed, so a delegation
// denial whose stage is rewritten to policy is caught by its signed outcome and policy outcome
// (a policy allow cannot end in a denial at the policy stage) and replays as not the same.
func TestReplayOfARewrittenStageIsNotSame(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9c", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", noSteerOverlay))
	// policy_decisions rows are immutable, so the tampered state is recorded directly: a row
	// signed with a later gate's outcome over a policy allow, carrying the stage policy.
	for _, outcome := range []string{decisionlog.OutcomeDenied, decisionlog.OutcomeFailed, decisionlog.OutcomeFlagged} {
		id := recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow", "", func(en *decisionlog.Entry) {
			en.Outcome, en.Stage, en.Reason = outcome, "policy", "rewritten"
		})
		code, got := e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+id+"/replay", `{}`)
		if code != 200 || got["same"] != false || got["reason"] != ReasonStageOutcomeMismatch || got["recorded_stage"] != "policy" {
			t.Fatalf("replay of a rewritten stage (%s) = %d %v", outcome, code, got)
		}
	}
}

// rewriteStage tampers a stored decision the way only the database owner can: the stage (and
// approval_id) of an immutable row, with its triggers off for this transaction.
func rewriteStage(t *testing.T, admin *sql.DB, id, stage string) {
	t.Helper()
	asFixture(t, admin, `UPDATE policy_decisions SET stage = $2, approval_id = NULL WHERE id = $1::uuid`, id, stage)
}

// resignV1 replaces a stored row's signature with a v1 verdict signature (no stage), as a row
// signed before verdict v2 carries.
func resignV1(t *testing.T, admin *sql.DB, key *decisionlog.VerdictSigner, id string) {
	t.Helper()
	var (
		tenantID, outcome, bundle string
		input, policyOutcome      sql.NullString
		at                        time.Time
	)
	if err := admin.QueryRow(`SELECT tenant_id::text, occurred_at, outcome, policy_bundle, input_json::text, policy_outcome FROM policy_decisions WHERE id = $1`, id).
		Scan(&tenantID, &at, &outcome, &bundle, &input, &policyOutcome); err != nil {
		t.Fatal(err)
	}
	canonical, ok := decisionlog.CanonicalInput([]byte(input.String))
	if !ok {
		t.Fatal("stored input is not canonical JSON")
	}
	signature, err := key.Sign(decisionlog.NewVerdict(id, tenantID, at, canonical, bundle, outcome, policyOutcome.String, ""))
	if err != nil {
		t.Fatal(err)
	}
	asFixture(t, admin, `UPDATE policy_decisions SET signature = $2 WHERE id = $1::uuid`, id, signature)
}

// TestApprovalReleasedAllowRewrittenToPolicyIsCaught: an allow released by
// an approval or a capped pre-approval signs the same (allow, allowed) pair as a policy allow, so
// with the stage outside the signed set a stage rewritten to policy replayed as same. A v2 verdict
// signs the stage: the rewritten row verifies as invalid_signature and is not replayed, while the
// untouched row verifies with stage_signed and replays as stage_not_replayed with
// recorded_stage_signed true.
func TestApprovalReleasedAllowRewrittenToPolicyIsCaught(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9d", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", noSteerOverlay))
	for _, stage := range []string{"approval", "pre_approval"} {
		released := func() string {
			return recordSteerAs(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow", "", func(en *decisionlog.Entry) {
				en.Stage, en.Reason = stage, "approved"
			})
		}
		honest := released()
		code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+honest+"/verify", "")
		if code != 200 || got["valid"] != true || got["verdict_version"] != float64(2) || got["stage_signed"] != true {
			t.Fatalf("%s: verify = %d %v", stage, code, got)
		}
		code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+honest+"/replay", `{}`)
		if code != 200 || got["same"] != false || got["reason"] != ReasonStageNotReplayed || got["recorded_stage"] != stage || got["recorded_stage_signed"] != true {
			t.Fatalf("%s: replay = %d %v", stage, code, got)
		}
		tampered := released()
		rewriteStage(t, e.fx.admin, tampered, "policy")
		code, got = e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+tampered+"/verify", "")
		if code != 200 || got["valid"] != false || got["reason"] != VerifyInvalid || got["verdict_version"] != nil || got["stage_signed"] != false {
			t.Fatalf("%s rewritten to policy: verify = %d %v", stage, code, got)
		}
		code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+tampered+"/replay", `{}`)
		if code != 200 || got["same"] != false || got["reason"] != ReasonSignatureInvalid || got["recorded"] != nil {
			t.Fatalf("%s rewritten to policy: replay = %d %v", stage, code, got)
		}
	}
}

// TestV1VerdictCompatibilityWindow: a row signed before verdict v2 (a v1 signature, no
// stage) still verifies while the v1 window is open, as verdict_version 1 with stage_signed
// false, and replays with recorded_stage_signed false (its stage is then checked only against its
// signed outcomes: the residual the window leaves). Once the window closes before the row was
// decided it verifies as verdict_v1_retired and is not replayed; a v2 row is unaffected.
func TestV1VerdictCompatibilityWindow(t *testing.T) {
	key, policyKey := mustSigner(t, strings.Repeat("9e", 32)), policySigner(t)
	e := newEnv(t, key, policyKey)
	label := publishVersion(t, e.fx.admin, policyKey, e.tenant, deriveTemplate(t, "tool-steer", noSteerOverlay))
	legacy := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	resignV1(t, e.fx.admin, key, legacy)
	current := recordDecision(t, e.fx.app, e.tenant, key, label, policyInput(t, itAuditor), "allow")
	code, got := e.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+legacy+"/verify", "")
	if code != 200 || got["valid"] != true || got["reason"] != VerifyVerified || got["verdict_version"] != float64(1) || got["stage_signed"] != false {
		t.Fatalf("v1 row, window open: verify = %d %v", code, got)
	}
	code, got = e.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+legacy+"/replay", `{}`)
	if code != 200 || got["recorded_stage_signed"] != false || got["recorded"] != "allow" {
		t.Fatalf("v1 row, window open: replay = %d %v", code, got)
	}
	ring := decisionlog.OneKeyVerdictKeyring(key.PublicKey())
	ring.SetV1NotAfter(time.Now().Add(-time.Hour))
	closed := newEnv(t, key, policyKey, WithKeyring(ring))
	closed.tenant = e.tenant
	code, got = closed.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+legacy+"/verify", "")
	if code != 200 || got["valid"] != false || got["reason"] != VerifyV1Retired || got["verdict_version"] != float64(1) {
		t.Fatalf("v1 row, window closed: verify = %d %v", code, got)
	}
	code, got = closed.call(t, "auditor", http.MethodPost, "/v1/governance/decisions/"+legacy+"/replay", `{}`)
	if code != 200 || got["reason"] != VerifyV1Retired || got["recorded"] != nil || got["same"] != false {
		t.Fatalf("v1 row, window closed: replay = %d %v", code, got)
	}
	code, got = closed.call(t, "auditor", http.MethodGet, "/v1/governance/decisions/"+current+"/verify", "")
	if code != 200 || got["valid"] != true || got["verdict_version"] != float64(2) {
		t.Fatalf("v2 row, window closed: verify = %d %v", code, got)
	}
}
