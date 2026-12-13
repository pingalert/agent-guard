//go:build integration

package policystudio

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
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

// Postgres 18.6 integration: the Policy Studio against the real store, forced RLS, the
// tenancy_app role and the real maker-checker service (internal/modules/governance/sod). The
// change request is driven to approval through sod's own HTTP handler and executed through
// sod.WorkflowActivities.ExecuteChange, which is exactly what the Temporal workflow calls; no
// Temporal is needed. The embedded runner applies governance 0019.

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

func hexText(t testing.TB, n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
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
		Name: "d16b1-studio-pg-" + password[:8], Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "studio"},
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
	if fx.admin, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "studio")); err != nil {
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE studio TO tenancy_app"} {
		if _, err = fx.admin.ExecContext(ctx, stmt); err != nil {
			return fx, err
		}
	}
	if fx.app, err = sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "studio")); err != nil {
		return fx, err
	}
	return fx, fx.app.PingContext(ctx)
}

// ---- fakes of what the maker-checker module needs --------------------------------------------

type fakeWorkflows struct {
	mu      sync.Mutex
	started []string
}

func (f *fakeWorkflows) StartChange(_ context.Context, _, id string, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, id)
	return nil
}

func (f *fakeWorkflows) SignalChange(context.Context, string, string, string) error { return nil }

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

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Tick returns an instant that is one microsecond later on every read, like a real clock whose
// readings never coincide. The frozen Now stays for the tests that compare exact timestamps.
func (c *clock) Tick() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(time.Microsecond)
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// ---- harness ---------------------------------------------------------------------------------

type harness struct {
	fx         *pgFixture
	studio     *Service
	handler    http.Handler
	changes    *sod.Service
	sodHandler http.Handler
	acts       sod.WorkflowActivities
	signer     *policyversion.Signer
	verifier   *policyversion.Verifier
	flows      *fakeWorkflows
	clock      *clock
}

type harnessOptions struct {
	ticking    bool                 // the clock advances one microsecond on every read
	noSigner   bool                 // the publisher holds no signing key
	noVerifier bool                 // the studio holds no public key
	packOff    bool                 // agp.policy is off for the publisher
	publisher  sod.OverlayPublisher // replaces the real publisher
	wrap       func(*Publisher) sod.OverlayPublisher
	verdictKey *decisionlog.VerdictSigner // the studio verifies recorded decisions with its public half
}

func newHarness(t *testing.T, fx *pgFixture, o harnessOptions) *harness {
	t.Helper()
	source, err := os.ReadFile("../../../../../policies/governance/maker_checker.rego")
	if err != nil {
		t.Fatal(err)
	}
	makerChecker, err := sod.NewPolicy(string(source), sod.DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{fx: fx, flows: &fakeWorkflows{}, clock: &clock{now: time.Now().UTC().Truncate(time.Microsecond)}}
	now := h.clock.Now
	if o.ticking {
		now = h.clock.Tick
	}
	h.signer, h.verifier = testVerifier(t)
	publisherOpts := []PublisherOption{WithPublisherPack(on)}
	if o.packOff {
		publisherOpts = []PublisherOption{WithPublisherPack(off)}
	}
	if !o.noSigner {
		publisherOpts = append(publisherOpts, WithSigner(h.signer))
	}
	var publisher sod.OverlayPublisher = NewPublisher(publisherOpts...)
	if o.wrap != nil {
		publisher = o.wrap(NewPublisher(publisherOpts...))
	}
	if o.publisher != nil {
		publisher = o.publisher
	}
	h.changes = sod.NewService(fx.app, sod.WithPack(on), sod.WithObjects(&memObjects{}), sod.WithWorkflows(h.flows), sod.WithPolicy(makerChecker),
		sod.WithCapConfig(sod.DefaultCapConfig()), sod.WithClock(now), sod.WithOverlayPublisher(publisher))
	h.sodHandler = sod.NewHandler(h.changes)
	h.acts = sod.WorkflowActivities{Service: h.changes}
	studioOpts := []Option{WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(h.changes), WithClock(now)}
	if !o.noVerifier {
		studioOpts = append(studioOpts, WithVerifier(h.verifier))
	}
	if o.verdictKey != nil {
		studioOpts = append(studioOpts, WithVerdictKey(o.verdictKey.KeyID(), o.verdictKey.PublicKey()))
	}
	h.studio = NewService(fx.app, studioOpts...)
	h.handler = NewHandler(h.studio)
	return h
}

func newTenant(t *testing.T) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func operator(tenant string) actorSpec { return human(tenant, "operator", operator1) }
func auditor(tenant string) actorSpec  { return human(tenant, "auditor", auditor1) }
func approver(tenant string) actorSpec { return human(tenant, "change-approver", auditor1) }

func (h *harness) do(t *testing.T, a actorSpec, method, path, body string) (int, map[string]any) {
	t.Helper()
	return call(t, h.handler, as(t, a), method, path, body)
}

func (h *harness) must(t *testing.T, a actorSpec, want int, method, path, body string) map[string]any {
	t.Helper()
	code, out := h.do(t, a, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d %v, want %d", method, path, code, out, want)
	}
	return out
}

func putBody(revision any, overlay string, cases []Case) string {
	if cases == nil {
		cases = []Case{}
	}
	raw, _ := json.Marshal(map[string]any{"revision": revision, "overlay": json.RawMessage(overlay), "test_cases": cases})
	return string(raw)
}

// draftWith creates a draft from the template and gives it an overlay and cases.
func (h *harness) draftWith(t *testing.T, tenant, overlay string, cases []Case) map[string]any {
	t.Helper()
	created := h.must(t, operator(tenant), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	return h.must(t, operator(tenant), http.StatusOK, "PUT", "/v1/policy/drafts/"+created["id"].(string), putBody(created["revision"], overlay, cases))
}

// proposed creates, tests and proposes a draft; it returns the draft id and its change request.
func (h *harness) proposed(t *testing.T, tenant, overlay string) (string, string) {
	t.Helper()
	draft := h.draftWith(t, tenant, overlay, nil)
	id := draft["id"].(string)
	if tested := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", ""); tested["can_propose"] != true {
		t.Fatalf("a tested draft cannot be proposed: %v", tested["test_run"])
	}
	out := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/propose", "")
	return id, out["change_request_id"].(string)
}

func (h *harness) decide(t *testing.T, a actorSpec, changeID, verb string) (int, map[string]any) {
	t.Helper()
	return call(t, h.sodHandler, as(t, a), "POST", "/v1/change-requests/"+changeID+"/"+verb, "")
}

func (h *harness) approve(t *testing.T, tenant, changeID string) {
	t.Helper()
	if code, out := h.decide(t, approver(tenant), changeID, "approve"); code != http.StatusOK || out["state"] != sod.StateApproved {
		t.Fatalf("change-approver approve = %d %v", code, out)
	}
}

func (h *harness) execute(t *testing.T, tenant, changeID string) string {
	t.Helper()
	outcome, err := h.acts.ExecuteChange(context.Background(), tenant, changeID)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return outcome
}

// publish takes an overlay all the way to a published version and returns its draft id.
func (h *harness) publish(t *testing.T, tenant, overlay string) string {
	t.Helper()
	id, changeID := h.proposed(t, tenant, overlay)
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, "")
		t.Fatalf("execute = %s, draft %v", outcome, draft["publish_failure"])
	}
	return id
}

func overlayAllowing(capabilities ...string) string {
	var rules []string
	for _, c := range capabilities {
		rules = append(rules, fmt.Sprintf(`{"capability":%q,"principal_types":["agent","user"],"max_risk":"medium"}`, c))
	}
	return `{"capabilities":[` + strings.Join(rules, ",") + `]}`
}

// storedVersion is a version row read the way the Tool Gateway will read it: plain columns,
// the overlay as jsonb text.
type storedVersion struct {
	signed               policyversion.Signed
	overlay              string
	contentDigest        string
	keyID, signature     string
	changeID, draftID    string
	publishedBy, approBy string
	source               sql.NullInt64
}

func (h *harness) stored(t *testing.T, tenant string, n int) storedVersion {
	t.Helper()
	var v storedVersion
	err := h.fx.admin.QueryRow(`SELECT tenant_id::text, version, template_id, template_digest, overlay::text, overlay_digest, content_digest,
		signing_key_id, signature, published_at, change_request_id::text, draft_id::text, published_by::text, approved_by::text, source_version
		FROM policy_versions WHERE tenant_id = $1 AND version = $2`, tenant, n).
		Scan(&v.signed.TenantID, &v.signed.Version, &v.signed.TemplateID, &v.signed.TemplateDigest, &v.overlay, &v.signed.OverlayDigest, &v.contentDigest,
			&v.keyID, &v.signature, &v.signed.PublishedAt, &v.changeID, &v.draftID, &v.publishedBy, &v.approBy, &v.source)
	if err != nil {
		t.Fatalf("version %d of %s: %v", n, tenant, err)
	}
	return v
}

// verify is the gateway's check of a stored version: the overlay still has the signed digest
// and the signature verifies over the canonical signed fields with the public key.
func (h *harness) verify(v storedVersion) error {
	digest, err := policyversion.OverlayDigest([]byte(v.overlay))
	if err != nil {
		return err
	}
	if digest != v.signed.OverlayDigest {
		return errors.New("overlay digest mismatch")
	}
	return h.verifier.Verify(v.signed, v.keyID, v.signature)
}

func (h *harness) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := h.fx.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

var uuidShape = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func (h *harness) audits(t *testing.T, tenant string) map[string][]map[string]any {
	t.Helper()
	rows, err := h.fx.admin.Query(`SELECT action, outcome, actor, resource, payload_redacted::text FROM audit_events WHERE tenant_id = $1 ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]map[string]any{}
	for rows.Next() {
		var action, outcome, actor, resource, payload string
		if err = rows.Scan(&action, &outcome, &actor, &resource, &payload); err != nil {
			t.Fatal(err)
		}
		if uuidShape.MatchString(payload) || uuidShape.MatchString(actor) || uuidShape.MatchString(resource) {
			t.Fatalf("audit row %s carries an id: %s %s %s", action, actor, resource, payload)
		}
		m := map[string]any{}
		_ = json.Unmarshal([]byte(payload), &m)
		m["_outcome"], m["_actor"], m["_resource"] = outcome, actor, resource
		out[action] = append(out[action], m)
	}
	return out
}

func (h *harness) events(t *testing.T, tenant string) []string {
	t.Helper()
	rows, err := h.fx.admin.Query(`SELECT event_type, payload->'data' FROM outbox_events WHERE tenant_id = $1 AND event_type LIKE 'agp.policy.%' ORDER BY id`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var kind, data string
		if err = rows.Scan(&kind, &data); err != nil {
			t.Fatal(err)
		}
		if uuidShape.MatchString(data) {
			t.Fatalf("event %s carries an id in its data: %s", kind, data)
		}
		out = append(out, kind)
	}
	return out
}

// appTx runs fn as tenancy_app bound to tenant and commits.
func (h *harness) appTx(tenant string, fn func(context.Context, *sql.Tx) error) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := h.fx.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func sqlState(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return ""
}

// ---- tests -----------------------------------------------------------------------------------

// TestDraftTestProposeApprovePublish is the whole lifecycle of one change: a draft is edited
// and validated, cannot be proposed without a passing run of exactly its content, is frozen
// once proposed, cannot be approved by its maker or by a second maker, and is published as a
// signed version 1 by the auditor's approval. The signature verifies with the public key and
// fails after any signed field, or the overlay, is altered.
func TestDraftTestProposeApprovePublish(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)

	// No version yet: the platform default is in force.
	current := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/current", "")
	if current["source"] != SourcePlatformDefault || current["version"] != nil {
		t.Fatalf("current before any publish: %v", current)
	}
	if code, out := h.do(t, op, "POST", "/v1/policy/drafts", `{"source":"current"}`); code != http.StatusPreconditionFailed || details(out) != "["+ReasonNoVersion+"]" {
		t.Fatalf("draft from the current version with none = %d %v", code, out)
	}

	created := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	id := created["id"].(string)
	path := "/v1/policy/drafts/" + id
	if created["state"] != StateDraft || created["revision"] != float64(1) || fmt.Sprint(created["overlay"]) != "map[capabilities:[]]" || created["test_run"] != nil ||
		created["can_propose"] != false || created["base_version"] != float64(0) || created["created_by"] != operator1 {
		t.Fatalf("created draft %v", created)
	}

	// The overlay is validated against the template's schema; a refusal names where.
	code, out := h.do(t, op, "PUT", path, putBody(1, `{"capabilities":[{"capability":"kb.search","principal_types":["robot"],"max_risk":"high"}]}`, nil))
	if code != http.StatusBadRequest || details(out) != "["+ReasonOverlayInvalid+" /capabilities/0/max_risk /capabilities/0/principal_types/0]" {
		t.Fatalf("invalid overlay = %d %v", code, out)
	}
	if code, out = h.do(t, op, "PUT", path, putBody(1, demoOverlay, []Case{{Name: "x", Input: json.RawMessage(`{"nope":1}`), ExpectedOutcome: "allow"}})); code != http.StatusBadRequest ||
		details(out) != "["+ReasonCasesInvalid+" /test_cases/0/input]" {
		t.Fatalf("invalid case = %d %v", code, out)
	}
	if code, out = h.do(t, op, "PUT", path, putBody(7, demoOverlay, nil)); code != http.StatusConflict || details(out) != "["+ReasonRevisionConflict+"]" {
		t.Fatalf("stale revision = %d %v", code, out)
	}
	updated := h.must(t, op, http.StatusOK, "PUT", path, putBody(1, demoOverlay, demoCases()))
	if updated["revision"] != float64(2) || len(updated["test_cases"].([]any)) != 3 || updated["content_digest"] == created["content_digest"] {
		t.Fatalf("updated draft %v", updated)
	}

	// Proposing needs a passing run of exactly this content.
	if code, out = h.do(t, op, "POST", path+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTestRunMissing+"]" {
		t.Fatalf("propose without a run = %d %v", code, out)
	}
	tested := h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	run := tested["test_run"].(map[string]any)
	if run["passed"] != true || run["current"] != true || run["content_digest"] != tested["content_digest"] || run["cases_digest"] != tested["cases_digest"] ||
		len(run["cases"].([]any)) != 3 || len(run["template_tests"].([]any)) < 18 || tested["can_propose"] != true || tested["revision"] != float64(3) {
		t.Fatalf("test run %v", run)
	}
	first := run["cases"].([]any)[0].(map[string]any)
	if first["status"] != CasePassed || first["actual"].(map[string]any)["outcome"] != "allow" {
		t.Fatalf("first case %v", first)
	}
	// A failing case: the run is stored, says what the decision was, and blocks proposing.
	failing := append(demoCases(), Case{Name: "crm.export should be allowed", Input: caseInputJSON("crm.export", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "allow"})
	h.must(t, op, http.StatusOK, "PUT", path, putBody(3, demoOverlay, failing))
	if code, out = h.do(t, op, "POST", path+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTestRunStale+"]" {
		t.Fatalf("propose after the cases changed = %d %v", code, out)
	}
	failed := h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	run = failed["test_run"].(map[string]any)
	last := run["cases"].([]any)[3].(map[string]any)
	if run["passed"] != false || run["cases_failed"] != float64(1) || last["status"] != CaseFailed || fmt.Sprint(last["actual"].(map[string]any)["reasons"]) != "[unmatched]" || failed["can_propose"] != false {
		t.Fatalf("failing run %v", run)
	}
	if code, out = h.do(t, op, "POST", path+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTestRunFailed+"]" {
		t.Fatalf("propose with a failed run = %d %v", code, out)
	}
	// Fixed, tested, then the overlay changes: the run is stale again.
	h.must(t, op, http.StatusOK, "PUT", path, putBody(5, demoOverlay, demoCases()))
	h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	h.must(t, op, http.StatusOK, "PUT", path, putBody(7, overlayAllowing("kb.search"), demoCases()[:1]))
	if code, out = h.do(t, op, "POST", path+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTestRunStale+"]" {
		t.Fatalf("propose after the overlay changed = %d %v", code, out)
	}
	stale := h.must(t, op, http.StatusOK, "GET", path, "")
	if stale["test_run"].(map[string]any)["current"] != false || stale["can_propose"] != false {
		t.Fatalf("a stale run reads as current: %v", stale["test_run"])
	}
	h.must(t, op, http.StatusOK, "PUT", path, putBody(8, demoOverlay, demoCases()))
	ready := h.must(t, op, http.StatusOK, "POST", path+"/test", "")

	// The diff the approver will read, and the proposal.
	diff := h.must(t, auditor(tenant), http.StatusOK, "GET", path+"/diff", "")
	if diff["summary"] != "capabilities +3 -0 ~0; deny_capabilities +1 -0" || diff["identical"] != false || diff["from"].(map[string]any)["version"] != float64(0) {
		t.Fatalf("draft diff %v", diff)
	}
	proposed := h.must(t, op, http.StatusOK, "POST", path+"/propose", "")
	changeID, _ := proposed["change_request_id"].(string)
	if proposed["state"] != StateProposed || !validUUID(changeID) || proposed["can_propose"] != false || len(h.flows.started) != 1 || h.flows.started[0] != changeID {
		t.Fatalf("proposed draft %v, workflows %v", proposed, h.flows.started)
	}
	change, err := h.changes.Get(as(t, auditor(tenant)), changeID)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(change.Payload)
	wantPayload := map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": trimDigest(ready["template_digest"].(string)),
		"draft_id": id, "content_digest": trimDigest(ready["content_digest"].(string)), "base_version": float64(0), "source_version": float64(0),
		"summary": "capabilities +3 -0 ~0; deny_capabilities +1 -0"}
	if wantRaw, _ := json.Marshal(wantPayload); string(payload) != string(wantRaw) || change.Kind != sod.KindPolicyChange || change.Subject != "policy-overlay:"+id ||
		change.MakerPrincipalID != operator1 || change.State != sod.StatePending || len(payload) > 1024 || strings.Contains(string(payload), "kb.search") {
		t.Fatalf("change request %+v payload %s", change, payload)
	}

	// A proposed draft is frozen.
	for _, w := range [][3]string{{"PUT", path, putBody(proposed["revision"], overlayAllowing("kb.search"), nil)}, {"DELETE", path, ""}, {"POST", path + "/test", ""}, {"POST", path + "/propose", ""}} {
		if code, out = h.do(t, op, w[0], w[1], w[2]); code != http.StatusPreconditionFailed || details(out) != "["+ReasonNotEditable+"]" {
			t.Fatalf("%s %s on a proposed draft = %d %v", w[0], w[1], code, out)
		}
	}
	if code, out = h.do(t, op, "POST", path+"/reopen", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonChangePending+"]" {
		t.Fatalf("reopen while the change request is pending = %d %v", code, out)
	}
	// Executing before the approval does nothing.
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 0 {
		t.Fatalf("execute of a pending change = %s", outcome)
	}

	// Two people: the maker never approves, whatever role they present; nor does another maker.
	if code, out = h.decide(t, human(tenant, "change-approver", operator1), changeID, "approve"); code != http.StatusForbidden || details(out) != "[self_approval]" {
		t.Fatalf("the maker approving as auditor = %d %v", code, out)
	}
	if code, out = h.decide(t, human(tenant, "operator", operator2), changeID, "approve"); code != http.StatusForbidden || details(out) != "[conflicting_roles]" {
		t.Fatalf("a second operator approving = %d %v", code, out)
	}
	if code, out = h.decide(t, human(tenant, "admin", admin1), changeID, "approve"); code != http.StatusForbidden {
		t.Fatalf("an admin approving = %d %v", code, out)
	}
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
	// Exactly once: a second execute changes nothing.
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 1 {
		t.Fatalf("second execute = %s", outcome)
	}

	// The version row, read as the gateway will read it.
	v := h.stored(t, tenant, 1)
	if v.signed.TemplateID != "tool-access" || v.signed.TemplateDigest != ready["template_digest"] || v.contentDigest != ready["content_digest"] ||
		v.signed.OverlayDigest != ready["overlay_digest"] || v.keyID != h.signer.KeyID() || v.changeID != changeID || v.draftID != id ||
		v.publishedBy != operator1 || v.approBy != auditor1 || v.source.Valid {
		t.Fatalf("stored version %+v", v)
	}
	if err = h.verify(v); err != nil {
		t.Fatalf("the published signature does not verify: %v", err)
	}
	for name, alter := range map[string]func(*storedVersion){
		"tenant":          func(v *storedVersion) { v.signed.TenantID = newTenant(t) },
		"version":         func(v *storedVersion) { v.signed.Version = 2 },
		"template id":     func(v *storedVersion) { v.signed.TemplateID = "tool-access-2" },
		"template digest": func(v *storedVersion) { v.signed.TemplateDigest = policyversion.SourceDigest([]byte("other")) },
		"overlay digest":  func(v *storedVersion) { v.signed.OverlayDigest = policyversion.SourceDigest([]byte("other")) },
		"published time":  func(v *storedVersion) { v.signed.PublishedAt = v.signed.PublishedAt.Add(time.Microsecond) },
		"overlay":         func(v *storedVersion) { v.overlay = strings.Replace(v.overlay, "crm.export", "crm.exporx", 1) },
		"signature":       func(v *storedVersion) { v.signature = "AAAA" + v.signature[4:] },
	} {
		altered := v
		alter(&altered)
		if err = h.verify(altered); err == nil {
			t.Errorf("the signature still verifies after the %s was altered", name)
		}
	}
	other, _ := testVerifier(t)
	if _, wrong := testVerifier(t); wrong.Verify(v.signed, v.keyID, v.signature) == nil || other.KeyID() == v.keyID {
		t.Error("another key verifies the signature")
	}

	// The studio's view of it.
	current = h.must(t, auditor(tenant), http.StatusOK, "GET", "/v1/policy/versions/current", "")
	view := current["version"].(map[string]any)
	if current["source"] != SourceTenant || view["version"] != float64(1) || view["signature_status"] != SignatureVerified || view["current"] != true ||
		view["published_by"] != operator1 || view["approved_by"] != auditor1 || view["source_version"] != nil || view["published_at"] != formatTime(v.signed.PublishedAt) ||
		fmt.Sprint(view["overlay"].(map[string]any)["deny_capabilities"]) != "[crm.export]" {
		t.Fatalf("current version %v", view)
	}
	list := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions", "")["items"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["overlay"] != nil || list[0].(map[string]any)["signature"] != v.signature {
		t.Fatalf("version list %v", list)
	}
	published := h.must(t, op, http.StatusOK, "GET", path, "")
	if published["state"] != StatePublished || published["published_version"] != float64(1) || published["publish_failure"] != nil {
		t.Fatalf("published draft %v", published)
	}
	for _, w := range [][3]string{{"PUT", path, putBody(published["revision"], demoOverlay, nil)}, {"DELETE", path, ""}, {"POST", path + "/reopen", ""}} {
		if code, _ = h.do(t, op, w[0], w[1], w[2]); code != http.StatusPreconditionFailed {
			t.Fatalf("%s on a published draft = %d", w[0], code)
		}
	}
	// The same content again is not a change.
	again := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"current"}`)
	if again["base_version"] != float64(1) || again["content_digest"] != ready["content_digest"] {
		t.Fatalf("draft from the current version %v", again)
	}
	h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+again["id"].(string)+"/test", "")
	if code, out = h.do(t, op, "POST", "/v1/policy/drafts/"+again["id"].(string)+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonNoChange+"]" {
		t.Fatalf("proposing the current content = %d %v", code, out)
	}

	// Audit rows and events: one per write, none carrying an id.
	audits := h.audits(t, tenant)
	for action, n := range map[string]int{ActionDraftCreate: 2, ActionDraftUpdate: 5, ActionDraftTest: 5, ActionDraftPropose: 1, ActionPublish: 1} {
		if len(audits[action]) != n {
			t.Errorf("%d %s audit rows, want %d", len(audits[action]), action, n)
		}
	}
	publishRow := audits[ActionPublish][0]
	if publishRow["_outcome"] != "success" || publishRow["_actor"] != publisherActor || publishRow["version"] != "1" || publishRow["signing_key_id"] != h.signer.KeyID() ||
		publishRow["content_digest"] != ready["content_digest"] {
		t.Errorf("publish audit row %v", publishRow)
	}
	if tests := audits[ActionDraftTest]; tests[1]["_outcome"] != "failed" || tests[0]["_outcome"] != "passed" || tests[0]["cases"] != "3" {
		t.Errorf("test audit rows %v", tests)
	}
	events := h.events(t, tenant)
	for kind, n := range map[string]int{EventDraftCreated: 2, EventDraftUpdated: 5, EventDraftTested: 5, EventDraftProposed: 1, EventVersionPublished: 1} {
		if got := len(slices.DeleteFunc(slices.Clone(events), func(e string) bool { return e != kind })); got != n {
			t.Errorf("%d %s events, want %d (%v)", got, kind, n, events)
		}
	}
}

// TestPublishFailsClosedWithoutASigningKey: with no key in the process that executes, an
// approved change publishes nothing, ends failed and returns the draft to editing with the
// reason; with no public key in the control plane, proposing is a clear 503 and the rest of
// the studio works.
func TestPublishFailsClosedWithoutASigningKey(t *testing.T) {
	fx := mustFixture(t)
	tenant := newTenant(t)
	op := operator(tenant)

	unsigned := newHarness(t, fx, harnessOptions{noSigner: true})
	id, changeID := unsigned.proposed(t, tenant, demoOverlay)
	unsigned.approve(t, tenant, changeID)
	if outcome := unsigned.execute(t, tenant, changeID); outcome != sod.ExecFailed {
		t.Fatalf("execute without a signing key = %s, want failed", outcome)
	}
	if n := unsigned.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("%d versions were written without a signing key", n)
	}
	draft := unsigned.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+id, "")
	if draft["state"] != StateDraft || draft["publish_failure"] != RefusedNoSigner || draft["change_request_id"] != nil || draft["can_propose"] != true {
		t.Fatalf("draft after a refused publish %v", draft)
	}
	change, _ := unsigned.changes.Get(as(t, auditor(tenant)), changeID)
	if change.State != sod.StateApproved || change.ExecutionState != sod.ExecFailed {
		t.Fatalf("change request %s/%s", change.State, change.ExecutionState)
	}
	refusals := unsigned.audits(t, tenant)[ActionPublish]
	if len(refusals) != 1 || refusals[0]["_outcome"] != "refused" || refusals[0]["reason"] != RefusedNoSigner {
		t.Fatalf("refusal audit %v", refusals)
	}
	if current := unsigned.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/current", ""); current["source"] != SourcePlatformDefault {
		t.Fatalf("current %v", current)
	}
	// The burnt approval cannot be executed again; a new proposal with a key publishes.
	if outcome := unsigned.execute(t, tenant, changeID); outcome != sod.ExecFailed {
		t.Fatalf("second execute = %s", outcome)
	}
	signed := newHarness(t, fx, harnessOptions{})
	reproposed := signed.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/propose", "")
	signed.approve(t, tenant, reproposed["change_request_id"].(string))
	if outcome := signed.execute(t, tenant, reproposed["change_request_id"].(string)); outcome != sod.ExecExecuted {
		t.Fatalf("execute with a key = %s", outcome)
	}
	if err := signed.verify(signed.stored(t, tenant, 1)); err != nil {
		t.Fatal(err)
	}

	// A control plane without the public key: everything but propose and rollback works.
	blind := newHarness(t, fx, harnessOptions{noVerifier: true})
	other := blind.draftWith(t, tenant, overlayAllowing("kb.search"), nil)
	otherPath := "/v1/policy/drafts/" + other["id"].(string)
	blind.must(t, op, http.StatusOK, "POST", otherPath+"/test", "")
	for _, path := range []string{otherPath + "/propose", "/v1/policy/versions/1/rollback"} {
		if code, out := blind.do(t, op, "POST", path, ""); code != http.StatusServiceUnavailable || details(out) != "["+ReasonSigningUnavailable+"]" {
			t.Fatalf("POST %s without the public key = %d %v", path, code, out)
		}
	}
	if n := blind.count(t, `SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant); n != 2 {
		t.Fatalf("%d change requests exist, want the 2 filed with a key", n)
	}
	if view := blind.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/1", ""); view["signature_status"] != SignatureNotConfigured {
		t.Fatalf("signature status without the public key: %v", view["signature_status"])
	}
	blind.must(t, op, http.StatusNoContent, "DELETE", otherPath, "")
	// A control plane holding another key reads the signature as made by an unknown key.
	_, stranger := testVerifier(t)
	foreign := NewHandler(NewService(fx.app, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithVerifier(stranger)))
	if code, view := call(t, foreign, as(t, op), "GET", "/v1/policy/versions/1", ""); code != http.StatusOK || view["signature_status"] != SignatureUnknownKey {
		t.Fatalf("signature status with another key: %d %v", code, view["signature_status"])
	}
}

// TestPublishRefusesAnOvertakenBase: an approval is for the difference from the version that
// was current when the change was proposed. Once another change has been published, executing
// it publishes nothing (base_changed), ends the request failed and returns the draft to its
// maker; proposed again, the request names the new base and a new summary, and it publishes.
func TestPublishRefusesAnOvertakenBase(t *testing.T) {
	fx := mustFixture(t)
	// refused asserts everything a base_changed refusal leaves behind.
	refused := func(t *testing.T, h *harness, tenant, draftID, changeID string, versions int) map[string]any {
		t.Helper()
		if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed {
			t.Fatalf("execute on an overtaken base = %s, want failed", outcome)
		}
		if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != versions {
			t.Fatalf("%d versions after the refusal, want %d", n, versions)
		}
		draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+draftID, "")
		if draft["state"] != StateDraft || draft["publish_failure"] != RefusedBaseChanged || draft["change_request_id"] != nil || draft["published_version"] != nil ||
			draft["can_propose"] != true {
			t.Fatalf("draft after the refusal %v", draft)
		}
		change, _ := h.changes.Get(as(t, auditor(tenant)), changeID)
		if change.State != sod.StateApproved || change.ExecutionState != sod.ExecFailed {
			t.Fatalf("change request %s/%s", change.State, change.ExecutionState)
		}
		rows := h.audits(t, tenant)[ActionPublish]
		if last := rows[len(rows)-1]; len(rows) != versions+1 || last["_outcome"] != "refused" || last["reason"] != RefusedBaseChanged || last["version"] != nil {
			t.Fatalf("publish audit rows %v", rows)
		}
		if events := h.events(t, tenant); len(slices.DeleteFunc(events, func(e string) bool { return e != EventVersionPublished })) != versions {
			t.Fatalf("a refused publish announced a version")
		}
		// The burnt approval is never executed again.
		if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != versions {
			t.Fatalf("second execute = %s", outcome)
		}
		return draft
	}
	payloadOf := func(t *testing.T, h *harness, tenant, changeID string) map[string]any {
		t.Helper()
		change, err := h.changes.Get(as(t, auditor(tenant)), changeID)
		if err != nil {
			t.Fatal(err)
		}
		return change.Payload
	}

	t.Run("two proposals from the same base", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{})
		tenant := newTenant(t)
		op := operator(tenant)
		// Both are proposed while the tenant has no version. The first denies crm.export.
		_, firstChange := h.proposed(t, tenant, demoOverlay)
		secondID, secondChange := h.proposed(t, tenant, overlayAllowing("kb.search", "payments.refund"))
		before := payloadOf(t, h, tenant, secondChange)
		if before["base_version"] != float64(0) || before["summary"] != "capabilities +2 -0 ~0" {
			t.Fatalf("second proposal %v", before)
		}
		h.approve(t, tenant, firstChange)
		if outcome := h.execute(t, tenant, firstChange); outcome != sod.ExecExecuted {
			t.Fatalf("execute the first = %s", outcome)
		}
		// Approved afterwards, on a summary that says nothing of the deny it would remove.
		h.approve(t, tenant, secondChange)
		refused(t, h, tenant, secondID, secondChange, 1)
		if current := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/current", ""); current["version"].(map[string]any)["version"] != float64(1) {
			t.Fatalf("current %v", current["version"])
		}
		// Proposed again: the new request is against version 1 and names what it removes.
		again := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+secondID+"/propose", "")
		newChange := again["change_request_id"].(string)
		after := payloadOf(t, h, tenant, newChange)
		if newChange == secondChange || again["publish_failure"] != nil || after["base_version"] != float64(1) ||
			after["summary"] != "capabilities +1 -2 ~0; deny_capabilities +0 -1" {
			t.Fatalf("second proposal, proposed again: %v %v", again, after)
		}
		h.approve(t, tenant, newChange)
		if outcome := h.execute(t, tenant, newChange); outcome != sod.ExecExecuted {
			t.Fatalf("execute the new proposal = %s", outcome)
		}
		second := h.stored(t, tenant, 2)
		if err := h.verify(second); err != nil {
			t.Fatal(err)
		}
		if second.changeID != newChange || second.draftID != secondID {
			t.Fatalf("version 2 %+v", second)
		}
		if draft := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+secondID, ""); draft["state"] != StatePublished || draft["published_version"] != float64(2) {
			t.Fatalf("draft after the second publish %v", draft)
		}
	})

	t.Run("a rollback overtaken by another publish", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{})
		tenant := newTenant(t)
		op := operator(tenant)
		h.publish(t, tenant, demoOverlay)
		h.publish(t, tenant, overlayAllowing("kb.search", "crm.export"))
		rollback := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
		rollbackID, rollbackChange := rollback["id"].(string), rollback["change_request_id"].(string)
		before := payloadOf(t, h, tenant, rollbackChange)
		if before["action"] != sod.OverlayRollback || before["base_version"] != float64(2) || before["summary"] != "capabilities +2 -1 ~0; deny_capabilities +1 -0" {
			t.Fatalf("rollback proposal %v", before)
		}
		// Another change is published as version 3 before the rollback is executed.
		h.publish(t, tenant, overlayAllowing("kb.search", "crm.export", "payments.refund"))
		h.approve(t, tenant, rollbackChange)
		if draft := refused(t, h, tenant, rollbackID, rollbackChange, 3); draft["source_version"] != float64(1) {
			t.Fatalf("rollback draft after the refusal %v", draft)
		}
		// Proposed again it is still a rollback to version 1, now against version 3.
		again := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+rollbackID+"/propose", "")
		newChange := again["change_request_id"].(string)
		after := payloadOf(t, h, tenant, newChange)
		if newChange == rollbackChange || after["action"] != sod.OverlayRollback || after["source_version"] != float64(1) || after["base_version"] != float64(3) ||
			after["summary"] != "capabilities +2 -2 ~0; deny_capabilities +1 -0" {
			t.Fatalf("rollback, proposed again: %v", after)
		}
		h.approve(t, tenant, newChange)
		if outcome := h.execute(t, tenant, newChange); outcome != sod.ExecExecuted {
			t.Fatalf("execute the new rollback = %s", outcome)
		}
		first, fourth := h.stored(t, tenant, 1), h.stored(t, tenant, 4)
		if err := h.verify(fourth); err != nil {
			t.Fatal(err)
		}
		if fourth.signed.OverlayDigest != first.signed.OverlayDigest || !fourth.source.Valid || fourth.source.Int64 != 1 || fourth.changeID != newChange {
			t.Fatalf("version 4 %+v", fourth)
		}
	})
}

// failAfter runs the real publisher and then reports an error: everything it wrote must go.
type failAfter struct{ real *Publisher }

func (f failAfter) PublishOverlay(ctx context.Context, tx *sql.Tx, change sod.ChangeRequest, at time.Time) (bool, error) {
	if ok, err := f.real.PublishOverlay(ctx, tx, change, at); err != nil || !ok {
		return ok, errors.New("publisher did not publish")
	}
	return false, errors.New("failure after the version was inserted")
}

// failOnce reports an error from its first publish (after the real publisher wrote, so the
// rollback must undo it) and delegates every later one.
type failOnce struct {
	real  *Publisher
	mu    sync.Mutex
	calls int
}

func (f *failOnce) PublishOverlay(ctx context.Context, tx *sql.Tx, change sod.ChangeRequest, at time.Time) (bool, error) {
	f.mu.Lock()
	f.calls++
	first := f.calls == 1
	f.mu.Unlock()
	ok, err := f.real.PublishOverlay(ctx, tx, change, at)
	if first {
		return false, errors.New("transient failure after the version was inserted")
	}
	return ok, err
}

// TestTransientPublishFailureKeepsTheApproval: an execute step whose first publish
// attempt fails part-way is retried in the same activity, so the approval is not burned: the
// change is executed and exactly one version is published.
func TestTransientPublishFailureKeepsTheApproval(t *testing.T) {
	fx := mustFixture(t)
	flaky := &failOnce{}
	h := newHarness(t, fx, harnessOptions{wrap: func(p *Publisher) sod.OverlayPublisher { flaky.real = p; return flaky }})
	tenant := newTenant(t)
	id, changeID := h.proposed(t, tenant, demoOverlay)
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute after one transient failure = %s", outcome)
	}
	if flaky.calls != 2 {
		t.Fatalf("publish attempts = %d, want 2", flaky.calls)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != 1 {
		t.Fatalf("%d versions after a retried publish", n)
	}
	if len(h.audits(t, tenant)[ActionPublish]) != 1 {
		t.Fatal("a retried publish left other than one publish record")
	}
	if draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, ""); draft["state"] != StatePublished {
		t.Fatalf("draft after a retried publish %v", draft)
	}
}

// TestStrandedChangeReopensAfterTheDeadline: a change request approved but still
// waiting to execute (its execute step and the record of its failure both failed) holds its
// draft only until StrandedAfter has passed since the decision; then reopen answers 200 with
// execution_stranded, and the stranded request can never publish the reopened draft.
func TestStrandedChangeReopensAfterTheDeadline(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)
	id, changeID := h.proposed(t, tenant, demoOverlay)
	h.approve(t, tenant, changeID)
	path := "/v1/policy/drafts/" + id
	h.clock.advance(StrandedAfter - time.Second)
	if code, out := h.do(t, op, "POST", path+"/reopen", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonChangePending+"]" {
		t.Fatalf("reopen before the deadline = %d %v", code, out)
	}
	h.clock.advance(time.Second)
	reopened := h.must(t, op, http.StatusOK, "POST", path+"/reopen", "")
	if reopened["state"] != StateDraft || reopened["publish_failure"] != ClosedStranded || reopened["change_request_id"] != nil || reopened["can_propose"] != true {
		t.Fatalf("reopened stranded draft %v", reopened)
	}
	// The stranded request runs late after all: it publishes nothing.
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed {
		t.Fatalf("late execute of the stranded request = %s", outcome)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("the stranded request published %d versions", n)
	}
	if draft := h.must(t, op, http.StatusOK, "GET", path, ""); draft["state"] != StateDraft || draft["publish_failure"] != ClosedStranded {
		t.Fatalf("draft after the late execute %v", draft)
	}
}

// TestPublishIsAllOrNothing: the execute step re-checks the draft, and a publish that fails
// part-way leaves no version, no published draft and no publish record.
func TestPublishIsAllOrNothing(t *testing.T) {
	fx := mustFixture(t)

	t.Run("an error after the insert rolls it back", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{wrap: func(p *Publisher) sod.OverlayPublisher { return failAfter{p} }})
		tenant := newTenant(t)
		id, changeID := h.proposed(t, tenant, demoOverlay)
		h.approve(t, tenant, changeID)
		if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed {
			t.Fatalf("execute = %s", outcome)
		}
		if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != 0 {
			t.Fatalf("%d versions survived a failed publish", n)
		}
		if len(h.audits(t, tenant)[ActionPublish]) != 0 || slices.Contains(h.events(t, tenant), EventVersionPublished) {
			t.Fatal("a failed publish left its audit row or event")
		}
		// the execution row says the execution failed, not success.
		if rows := h.audits(t, tenant)["agp.change.execute"]; len(rows) != 1 || rows[0]["_outcome"] != "failed" || rows[0]["execution_state"] != sod.ExecFailed {
			t.Fatalf("execute audit rows %v", rows)
		}
		draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, "")
		if draft["state"] != StateProposed || draft["published_version"] != nil {
			t.Fatalf("draft after a failed publish %v", draft)
		}
		// The change request is closed as failed, so the draft can be reopened and proposed again.
		reopened := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/reopen", "")
		if reopened["state"] != StateDraft || reopened["publish_failure"] != ClosedFailed || reopened["can_propose"] != true {
			t.Fatalf("reopened draft %v", reopened)
		}
	})

	t.Run("a draft changed after the approval is refused", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{})
		tenant := newTenant(t)
		id, changeID := h.proposed(t, tenant, demoOverlay)
		h.approve(t, tenant, changeID)
		// Only a superuser with the guard disabled can change a proposed draft at all.
		for _, stmt := range []string{`ALTER TABLE policy_drafts DISABLE TRIGGER policy_drafts_guard`,
			`UPDATE policy_drafts SET overlay = '{"capabilities":[{"capability":"crm.export","principal_types":["agent"],"max_risk":"medium"}]}'::jsonb WHERE id = '` + id + `'`,
			`ALTER TABLE policy_drafts ENABLE TRIGGER policy_drafts_guard`} {
			if _, err := fx.admin.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed {
			t.Fatalf("execute of a changed draft = %s", outcome)
		}
		if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant); n != 0 {
			t.Fatalf("a changed draft was published")
		}
		refusals := h.audits(t, tenant)[ActionPublish]
		if len(refusals) != 1 || refusals[0]["reason"] != RefusedDraftChanged || refusals[0]["_outcome"] != "refused" {
			t.Fatalf("refusal %v", refusals)
		}
		var state, failure string
		if err := fx.admin.QueryRow(`SELECT state, publish_failure FROM policy_drafts WHERE id = $1`, id).Scan(&state, &failure); err != nil || state != StateDraft || failure != RefusedDraftChanged {
			t.Fatalf("draft %s %s %v", state, failure, err)
		}
	})

	t.Run("the pack off for the tenant", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{packOff: true})
		tenant := newTenant(t)
		id, changeID := h.proposed(t, tenant, demoOverlay)
		h.approve(t, tenant, changeID)
		if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 0 {
			t.Fatalf("execute with the pack off = %s", outcome)
		}
		if refusals := h.audits(t, tenant)[ActionPublish]; len(refusals) != 1 || refusals[0]["reason"] != RefusedPackOff {
			t.Fatalf("refusal %v", refusals)
		}
		if draft := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, ""); draft["state"] != StateProposed {
			t.Fatalf("draft %v", draft["state"])
		}
	})

	t.Run("a change request filed around the studio publishes nothing", func(t *testing.T) {
		h := newHarness(t, fx, harnessOptions{})
		tenant := newTenant(t)
		draft := h.draftWith(t, tenant, demoOverlay, nil)
		id := draft["id"].(string)
		// The maker files the request directly, with exactly the payload the studio would file,
		// for a draft that has no test run and was never proposed.
		kind := sod.KindPolicyChange
		payload := map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": trimDigest(draft["template_digest"].(string)),
			"draft_id": id, "content_digest": trimDigest(draft["content_digest"].(string)), "base_version": 0, "source_version": 0, "summary": "capabilities +3 -0 ~0"}
		change, err := h.changes.Create(as(t, operator(tenant)), sod.CreateInput{Kind: &kind, Payload: &payload})
		if err != nil {
			t.Fatal(err)
		}
		h.approve(t, tenant, change.ID)
		if outcome := h.execute(t, tenant, change.ID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 0 {
			t.Fatalf("execute of a request the studio did not file = %s", outcome)
		}
		if refusals := h.audits(t, tenant)[ActionPublish]; len(refusals) != 1 || refusals[0]["reason"] != RefusedNotProposed {
			t.Fatalf("refusal %v", refusals)
		}
		// The draft is untouched and still editable.
		if after := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, ""); after["state"] != StateDraft || after["revision"] != draft["revision"] || after["publish_failure"] != nil {
			t.Fatalf("draft %v", after)
		}
		// Nor does a request naming a draft that does not exist.
		payload["draft_id"] = newTenant(t)
		missing, err := h.changes.Create(as(t, operator(tenant)), sod.CreateInput{Kind: &kind, Payload: &payload})
		if err != nil {
			t.Fatal(err)
		}
		// approving it is refused with a reason (412 draft_missing) and audited as a deny;
		// the request stays pending, and rejecting it is still possible.
		code, out := h.decide(t, approver(tenant), missing.ID, "approve")
		if details, _ := out["details"].([]any); code != http.StatusPreconditionFailed || len(details) != 1 || details[0] != sod.ReasonDraftMissing {
			t.Fatalf("approve of a request naming no draft = %d %v", code, out)
		}
		if denies := h.audits(t, tenant)["agp.change.deny"]; len(denies) != 1 || denies[0]["reason"] != sod.ReasonDraftMissing || denies[0]["_outcome"] != "deny" {
			t.Fatalf("deny audit %v", denies)
		}
		if state := h.count(t, `SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1 AND state = 'pending'`, tenant); state != 1 {
			t.Fatalf("pending requests = %d, want the one naming no draft", state)
		}
		if code, out = h.decide(t, approver(tenant), missing.ID, "reject"); code != http.StatusOK || out["state"] != sod.StateRejected {
			t.Fatalf("reject of a request naming no draft = %d %v", code, out)
		}
	})
}

// TestStoreGuards: the database itself refuses a version that is not the next number, that no
// approved policy_overlay change request names, or that anything tries to change; and the two
// targets of policy_change cannot stand in for each other.
func TestStoreGuards(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	tenant := newTenant(t)
	h.publish(t, tenant, demoOverlay)
	v := h.stored(t, tenant, 1)
	insert := func(version int, changeID, draftID, contentDigest string) error {
		return h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest,
				signing_key_id, signature, change_request_id, draft_id, published_at, published_by, approved_by)
				VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, now(), $12, $13)`, tenant, version, v.signed.TemplateID, v.signed.TemplateDigest, v.overlay,
				v.signed.OverlayDigest, contentDigest, v.keyID, v.signature, changeID, draftID, v.publishedBy, v.approBy)
			return err
		})
	}
	// A second proposed and approved draft, not yet executed.
	draftID, changeID := h.proposed(t, tenant, overlayAllowing("kb.search"))
	h.approve(t, tenant, changeID)
	var contentDigest string
	if err := fx.admin.QueryRow(`SELECT content_digest FROM policy_drafts WHERE id = $1`, draftID).Scan(&contentDigest); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"a number that is not the next":        {insert(3, changeID, draftID, contentDigest), "40001"},
		"the number of an existing version":    {insert(1, changeID, draftID, contentDigest), "40001"},
		"content the request does not name":    {insert(2, changeID, draftID, v.contentDigest), "42501"},
		"a change request already used":        {insert(2, v.changeID, v.draftID, v.contentDigest), "42501"},
		"a change request that does not exist": {insert(2, newTenant(t), draftID, contentDigest), "42501"},
		"a draft the request did not propose":  {insert(2, changeID, v.draftID, contentDigest), "42501"},
		"an overlay that is not the draft's":   {insert(2, changeID, draftID, contentDigest), "42501"},
		"an update": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE policy_versions SET signature = 'AAAA'`)
			return err
		}), "42501"},
		"a delete": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM policy_versions`)
			return err
		}), "42501"},
		"a draft marked published by hand": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'published', published_version = 1, revision = revision + 1 WHERE id = $1`, draftID)
			return err
		}), "42501"},
		"a proposed draft edited by hand": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET overlay = '{"capabilities":[]}'::jsonb, revision = revision + 1 WHERE id = $1`, draftID)
			return err
		}), "40001"},
		"a proposed draft deleted": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM policy_drafts WHERE id = $1`, draftID)
			return err
		}), "40001"},
		"a published draft changed": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'draft', change_request_id = NULL, published_version = NULL, revision = revision + 1 WHERE id = $1`, v.draftID)
			return err
		}), "40001"},
		"a revision that does not advance by one": {h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET updated_at = now() WHERE id = $1`, draftID)
			return err
		}), "40001"},
	} {
		if got := sqlState(tc.err); got != tc.code {
			t.Errorf("%s: SQLSTATE %q (%v), want %s", name, got, tc.err, tc.code)
		}
	}
	// A superuser cannot rewrite or remove a version either (the guard is a trigger).
	if _, err := fx.admin.Exec(`UPDATE policy_versions SET signature = 'AAAA' WHERE tenant_id = $1`, tenant); sqlState(err) != "40001" {
		t.Errorf("superuser update: %v", err)
	}
	if _, err := fx.admin.Exec(`DELETE FROM policy_versions WHERE tenant_id = $1`, tenant); sqlState(err) != "40001" {
		t.Errorf("superuser delete: %v", err)
	}
	// A draft cannot be marked proposed without a passing run of its content.
	fresh := h.draftWith(t, tenant, overlayAllowing("repo.read_file"), nil)
	err := h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'proposed', change_request_id = $1, revision = revision + 1 WHERE id = $2`, changeID, fresh["id"])
		return err
	})
	if sqlState(err) != "23514" {
		t.Errorf("proposing an untested draft by hand: %v", err)
	}

	// The approved policy_overlay request cannot write the tool high_consequence flag...
	err = h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tool_high_consequence (tenant_id, tool_name, tool_version, high_consequence, revision, change_request_id, updated_at)
			VALUES ($1, 'files.delete', 1, true, 1, $2, now())`, tenant, changeID)
		return err
	})
	if sqlState(err) != "42501" {
		t.Errorf("a policy_overlay change request wrote tool_high_consequence: %v", err)
	}
	// ...and an approved tool_high_consequence request cannot publish a policy version.
	kind := sod.KindPolicyChange
	payload := map[string]any{"target": "tool_high_consequence", "tool_name": "files.delete", "tool_version": 1, "high_consequence": true}
	flag, err := h.changes.Create(as(t, operator(tenant)), sod.CreateInput{Kind: &kind, Payload: &payload})
	if err != nil {
		t.Fatal(err)
	}
	h.approve(t, tenant, flag.ID)
	if got := sqlState(insert(2, flag.ID, draftID, contentDigest)); got != "42501" {
		t.Errorf("a tool_high_consequence change request published a version: %s", got)
	}
	if outcome := h.execute(t, tenant, flag.ID); outcome != sod.ExecExecuted || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 1 {
		t.Errorf("the tool_high_consequence target = %s", outcome)
	}
	// The untouched request still publishes version 2.
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
	if err = h.verify(h.stored(t, tenant, 2)); err != nil {
		t.Fatal(err)
	}
}

// TestVersionRowsAreTenantBound: a version row cannot be written for another tenant in SQL. For
// the application role the insert guard answers first (it sees no change request of that
// tenant). With the guard out of the way, in a transaction that is rolled back, the row-level
// security WITH CHECK alone refuses the row, and only because of its tenant.
func TestVersionRowsAreTenantBound(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	a, b := newTenant(t), newTenant(t)
	h.publish(t, a, demoOverlay)
	v := h.stored(t, a, 1)
	// A copy of tenant a's version 1 as the given number, still naming tenant a.
	const copyOf = `INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest,
		signing_key_id, signature, change_request_id, draft_id, published_at, published_by, approved_by)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, now(), $12, $13)`
	args := func(version int) []any {
		return []any{a, version, v.signed.TemplateID, v.signed.TemplateDigest, v.overlay, v.signed.OverlayDigest, v.contentDigest, v.keyID, v.signature,
			v.changeID, v.draftID, v.publishedBy, v.approBy}
	}
	for _, version := range []int{1, 2} {
		err := h.appTx(b, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, copyOf, args(version)...)
			return err
		})
		if got := sqlState(err); got != "42501" && got != "40001" {
			t.Fatalf("tenant b inserting version %d for tenant a: SQLSTATE %q (%v)", version, got, err)
		}
	}
	// The policy by itself: bound to tenant b the row is refused by row-level security; bound
	// to tenant a the same row passes it and stops at the next constraint.
	for _, want := range []struct{ name, bound, code, text string }{{"tenant b", b, "42501", "row-level security"}, {"tenant a", a, "23505", "policy_versions"}} {
		tx, err := fx.admin.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{`ALTER TABLE policy_versions DISABLE TRIGGER policy_versions_guard`, `SET LOCAL ROLE tenancy_app`} {
			if _, err = tx.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, want.bound); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(copyOf, args(2)...)
		if rerr := tx.Rollback(); rerr != nil {
			t.Fatal(rerr)
		}
		if sqlState(err) != want.code || !strings.Contains(err.Error(), want.text) {
			t.Fatalf("without the guard, bound to %s: %v, want %s (%s)", want.name, err, want.code, want.text)
		}
	}
	var enabled string
	if err := fx.admin.QueryRow(`SELECT tgenabled FROM pg_trigger WHERE tgname = 'policy_versions_guard'`).Scan(&enabled); err != nil || enabled != "O" {
		t.Fatalf("the version guard is not enabled after the test: %q %v", enabled, err)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id IN ($1, $2)`, a, b); n != 1 {
		t.Fatalf("%d version rows, want tenant a's one", n)
	}
}

// TestConcurrentPublishesNumberVersionsInOrder: approved changes of one tenant, proposed from
// the same base and executed at the same moment, publish exactly one version; the others are
// refused (base_changed). Proposed again one at a time they get the numbers 2..n, each once,
// each with a signature over its own number.
func TestConcurrentPublishesNumberVersionsInOrder(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant, otherTenant := newTenant(t), newTenant(t)
	const n = 8
	type pending struct{ tenant, draft, change string }
	var all []pending
	for i := range n {
		draftID, changeID := h.proposed(t, tenant, overlayAllowing(fmt.Sprintf("tool%d.call", i)))
		h.approve(t, tenant, changeID)
		all = append(all, pending{tenant, draftID, changeID})
	}
	for i := range 2 {
		draftID, changeID := h.proposed(t, otherTenant, overlayAllowing(fmt.Sprintf("other%d.call", i)))
		h.approve(t, otherTenant, changeID)
		all = append(all, pending{otherTenant, draftID, changeID})
	}
	var wg sync.WaitGroup
	outcomes := make([]string, len(all))
	errs := make([]error, len(all))
	start := make(chan struct{})
	for i, p := range all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			outcomes[i], errs[i] = h.acts.ExecuteChange(context.Background(), p.tenant, p.change)
		}()
	}
	close(start)
	wg.Wait()
	won := map[string]int{}
	var overtaken []pending
	for i, p := range all {
		switch {
		case errs[i] == nil && outcomes[i] == sod.ExecExecuted:
			won[p.tenant]++
		case errs[i] == nil && outcomes[i] == sod.ExecFailed:
			overtaken = append(overtaken, p)
		default:
			t.Fatalf("execute %d = %q %v", i, outcomes[i], errs[i])
		}
	}
	if won[tenant] != 1 || won[otherTenant] != 1 {
		t.Fatalf("published at the same moment from one base: %v, want one per tenant", won)
	}
	for _, tenantID := range []string{tenant, otherTenant} {
		if got := h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenantID); got != 1 {
			t.Fatalf("%d versions after the concurrent executes, want 1", got)
		}
	}
	for _, p := range overtaken {
		path := "/v1/policy/drafts/" + p.draft
		if draft := h.must(t, operator(p.tenant), http.StatusOK, "GET", path, ""); draft["state"] != StateDraft || draft["publish_failure"] != RefusedBaseChanged {
			t.Fatalf("overtaken draft %v", draft)
		}
		changeID := h.must(t, operator(p.tenant), http.StatusOK, "POST", path+"/propose", "")["change_request_id"].(string)
		h.approve(t, p.tenant, changeID)
		if outcome := h.execute(t, p.tenant, changeID); outcome != sod.ExecExecuted {
			t.Fatalf("execute of a draft proposed again = %s", outcome)
		}
	}
	for tenantID, want := range map[string]int{tenant: n, otherTenant: 2} {
		rows, err := h.fx.admin.Query(`SELECT version FROM policy_versions WHERE tenant_id = $1 ORDER BY published_at, version`, tenantID)
		if err != nil {
			t.Fatal(err)
		}
		var numbers []int
		for rows.Next() {
			var v int
			_ = rows.Scan(&v)
			numbers = append(numbers, v)
		}
		rows.Close()
		expected := make([]int, want)
		for i := range expected {
			expected[i] = i + 1
		}
		sorted := slices.Sorted(slices.Values(numbers))
		if !slices.Equal(sorted, expected) {
			t.Fatalf("tenant versions %v, want %v", numbers, expected)
		}
		seen := map[string]bool{}
		for _, number := range expected {
			v := h.stored(t, tenantID, number)
			if err = h.verify(v); err != nil {
				t.Fatalf("version %d: %v", number, err)
			}
			if seen[v.changeID] || seen[v.signed.OverlayDigest] {
				t.Fatalf("version %d repeats a change request or an overlay", number)
			}
			seen[v.changeID], seen[v.signed.OverlayDigest] = true, true
		}
	}
	current := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/versions/current", "")
	if current["version"].(map[string]any)["version"] != float64(n) {
		t.Fatalf("current %v", current["version"].(map[string]any)["version"])
	}
}

// TestRollbackRepublishesAnEarlierVersion: a rollback is the same kind of change request, for
// an earlier version's content, decided by the same two people and published as a new version.
func TestRollbackRepublishesAnEarlierVersion(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)
	h.publish(t, tenant, demoOverlay)
	h.publish(t, tenant, overlayAllowing("kb.search", "crm.export"))

	for path, want := range map[string]int{"/v1/policy/versions/9/rollback": http.StatusNotFound, "/v1/policy/versions/0/rollback": http.StatusNotFound,
		"/v1/policy/versions/x/rollback": http.StatusNotFound, "/v1/policy/versions/2/rollback": http.StatusPreconditionFailed} {
		if code, out := h.do(t, op, "POST", path, ""); code != want {
			t.Fatalf("POST %s = %d %v, want %d", path, code, out, want)
		}
	}
	if code, out := h.do(t, human(tenant, "agent-owner", owner1), "POST", "/v1/policy/versions/1/rollback", ""); code != http.StatusForbidden || details(out) != "["+ReasonConflictingRoles+"]" {
		t.Fatalf("rollback by an agent-owner = %d %v", code, out)
	}
	spec := op
	spec.key = "rollback-" + hexText(t, 6)
	draft := h.must(t, spec, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
	changeID := draft["change_request_id"].(string)
	first := h.stored(t, tenant, 1)
	if draft["state"] != StateProposed || draft["source_version"] != float64(1) || draft["base_version"] != float64(2) || draft["overlay_digest"] != first.signed.OverlayDigest ||
		draft["test_run"].(map[string]any)["passed"] != true {
		t.Fatalf("rollback draft %v", draft)
	}
	// The same request again is the same draft and the same change request.
	if again := h.must(t, spec, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", ""); again["id"] != draft["id"] || again["change_request_id"] != changeID {
		t.Fatalf("replayed rollback %v", again)
	}
	if n := h.count(t, `SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant); n != 3 {
		t.Fatalf("%d change requests, want 3", n)
	}
	change, _ := h.changes.Get(as(t, auditor(tenant)), changeID)
	if change.Payload["action"] != "rollback" || change.Payload["source_version"] != float64(1) || change.Payload["base_version"] != float64(2) ||
		change.Payload["summary"] != "capabilities +2 -1 ~0; deny_capabilities +1 -0" {
		t.Fatalf("rollback change request %v", change.Payload)
	}
	if code, out := h.decide(t, human(tenant, "change-approver", operator1), changeID, "approve"); code != http.StatusForbidden || details(out) != "[self_approval]" {
		t.Fatalf("the maker approving a rollback = %d %v", code, out)
	}
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute rollback = %s", outcome)
	}
	third := h.stored(t, tenant, 3)
	if err := h.verify(third); err != nil {
		t.Fatal(err)
	}
	if third.signed.OverlayDigest != first.signed.OverlayDigest || third.contentDigest != first.contentDigest || !third.source.Valid || third.source.Int64 != 1 ||
		third.signature == first.signature || third.changeID != changeID {
		t.Fatalf("version 3 %+v", third)
	}
	view := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/3", "")
	if view["source_version"] != float64(1) || view["current"] != true || view["signature_status"] != SignatureVerified {
		t.Fatalf("version 3 view %v", view)
	}
	if older := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/2", ""); older["current"] != false {
		t.Fatalf("version 2 still current")
	}
	// Diffs.
	diff := h.must(t, auditor(tenant), http.StatusOK, "GET", "/v1/policy/versions/2/diff/3", "")
	if diff["summary"] != "capabilities +2 -1 ~0; deny_capabilities +1 -0" || diff["identical"] != false || diff["template_changed"] != false || len(diff["sections"].([]any)) != 2 {
		t.Fatalf("diff 2..3 %v", diff)
	}
	section := diff["sections"].([]any)[0].(map[string]any)
	if section["property"] != "capabilities" || section["kind"] != DiffKeyed || len(section["added"].([]any)) != 2 || len(section["removed"].([]any)) != 1 ||
		section["removed"].([]any)[0].(map[string]any)["capability"] != "crm.export" {
		t.Fatalf("diff section %v", section)
	}
	if same := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/1/diff/3", ""); same["identical"] != true || same["summary"] != "no changes" || len(same["sections"].([]any)) != 0 {
		t.Fatalf("diff 1..3 %v", same)
	}
	if fromDefault := h.must(t, op, http.StatusOK, "GET", "/v1/policy/versions/0/diff/1", ""); fromDefault["summary"] != "capabilities +3 -0 ~0; deny_capabilities +1 -0" || fromDefault["identical"] != false {
		t.Fatalf("diff 0..1 %v", fromDefault)
	}
	for _, path := range []string{"/v1/policy/versions/1/diff/9", "/v1/policy/versions/9/diff/1", "/v1/policy/versions/1/diff/0", "/v1/policy/versions/a/diff/1", "/v1/policy/versions/-1/diff/1"} {
		if code, _ := h.do(t, op, "GET", path, ""); code != http.StatusNotFound {
			t.Fatalf("GET %s = %d", path, code)
		}
	}
	// Rolling back to what is already current is not a change; an edited rollback draft is an
	// ordinary proposal.
	if code, out := h.do(t, op, "POST", "/v1/policy/versions/1/rollback", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonNoChange+"]" {
		t.Fatalf("rollback to the current content = %d %v", code, out)
	}
	audits := h.audits(t, tenant)
	if rows := audits[ActionRollback]; len(rows) != 1 || rows[0]["source_version"] != "1" || rows[0]["action"] != "rollback" {
		t.Fatalf("rollback audit %v", rows)
	}
	if publishes := audits[ActionPublish]; len(publishes) != 3 || publishes[2]["action"] != "rollback" || publishes[2]["source_version"] != "1" || publishes[2]["version"] != "3" {
		t.Fatalf("publish audit %v", publishes)
	}
	if !slices.Contains(h.events(t, tenant), EventRollbackProposed) {
		t.Fatal("no rollback event")
	}
}

// TestReopenAfterRejectionOrExpiry: a proposed draft returns to editing only once its change
// request is closed without publishing.
func TestReopenAfterRejectionOrExpiry(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)

	id, changeID := h.proposed(t, tenant, demoOverlay)
	path := "/v1/policy/drafts/" + id
	if code, out := h.decide(t, approver(tenant), changeID, "reject"); code != http.StatusOK || out["state"] != sod.StateRejected {
		t.Fatalf("reject = %d %v", code, out)
	}
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecFailed || h.count(t, `SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, tenant) != 0 {
		t.Fatalf("a rejected change executed: %s", outcome)
	}
	if code, _ := h.do(t, auditor(tenant), "POST", path+"/reopen", ""); code != http.StatusForbidden {
		t.Fatalf("an auditor reopening = %d", code)
	}
	reopened := h.must(t, op, http.StatusOK, "POST", path+"/reopen", "")
	if reopened["state"] != StateDraft || reopened["publish_failure"] != ClosedRejected || reopened["change_request_id"] != nil || reopened["can_propose"] != true {
		t.Fatalf("reopened draft %v", reopened)
	}
	if code, out := h.do(t, op, "POST", path+"/reopen", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonNotProposed+"]" {
		t.Fatalf("reopening a draft that is not proposed = %d %v", code, out)
	}
	// Editable again, and proposable again with a new change request.
	edited := h.must(t, op, http.StatusOK, "PUT", path, putBody(reopened["revision"], overlayAllowing("kb.search"), nil))
	h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	second := h.must(t, op, http.StatusOK, "POST", path+"/propose", "")
	if second["change_request_id"] == changeID || second["publish_failure"] != nil || edited["source_version"] != float64(0) {
		t.Fatalf("second proposal %v", second)
	}
	// Past its decision window the request expires (the workflow's expire activity).
	h.clock.advance(sod.DefaultTimeout + time.Minute)
	if state, err := h.acts.ExpireChange(context.Background(), tenant, second["change_request_id"].(string)); err != nil || state != sod.StateExpired {
		t.Fatalf("expire = %s %v", state, err)
	}
	expired := h.must(t, op, http.StatusOK, "POST", path+"/reopen", "")
	if expired["state"] != StateDraft || expired["publish_failure"] != ClosedExpired {
		t.Fatalf("draft after expiry %v", expired)
	}
	h.must(t, op, http.StatusNoContent, "DELETE", path, "")
	if code, _ := h.do(t, op, "GET", path, ""); code != http.StatusNotFound {
		t.Fatalf("a deleted draft is still read: %d", code)
	}
	if rows := h.audits(t, tenant)[ActionDraftReopen]; len(rows) != 2 || rows[0]["closed"] != ClosedRejected || rows[1]["closed"] != ClosedExpired {
		t.Fatalf("reopen audit %v", rows)
	}
}

// TestTenantIsolationAndCapabilities: one tenant never reads, edits, proposes or rolls back
// another's drafts and versions, through the API or through SQL; reads need agent.manage or
// audit.read and writes need agent.manage.
func TestTenantIsolationAndCapabilities(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx, harnessOptions{})
	a, b := newTenant(t), newTenant(t)
	h.publish(t, a, demoOverlay)
	open := h.draftWith(t, a, overlayAllowing("kb.search"), demoCases()[:1])
	openPath := "/v1/policy/drafts/" + open["id"].(string)

	// Tenant b sees none of it: the same answers as for things that do not exist.
	for _, path := range []string{openPath, openPath + "/diff", "/v1/policy/versions/1", "/v1/policy/versions/0/diff/1"} {
		if code, _ := h.do(t, operator(b), "GET", path, ""); code != http.StatusNotFound {
			t.Fatalf("tenant b GET %s = %d", path, code)
		}
	}
	for _, w := range [][3]string{{"PUT", openPath, putBody(open["revision"], demoOverlay, nil)}, {"DELETE", openPath, ""}, {"POST", openPath + "/test", ""},
		{"POST", openPath + "/propose", ""}, {"POST", openPath + "/reopen", ""}, {"POST", "/v1/policy/versions/1/rollback", ""}} {
		if code, _ := h.do(t, operator(b), w[0], w[1], w[2]); code != http.StatusNotFound {
			t.Fatalf("tenant b %s %s = %d", w[0], w[1], code)
		}
	}
	if code, out := h.do(t, operator(b), "POST", "/v1/policy/drafts", `{"source":"version","version":1}`); code != http.StatusNotFound {
		t.Fatalf("tenant b drafting from tenant a's version = %d %v", code, out)
	}
	if items := h.must(t, operator(b), http.StatusOK, "GET", "/v1/policy/drafts", "")["items"].([]any); len(items) != 0 {
		t.Fatalf("tenant b lists %d drafts", len(items))
	}
	if items := h.must(t, operator(b), http.StatusOK, "GET", "/v1/policy/versions", "")["items"].([]any); len(items) != 0 {
		t.Fatalf("tenant b lists %d versions", len(items))
	}
	if current := h.must(t, operator(b), http.StatusOK, "GET", "/v1/policy/versions/current", ""); current["source"] != SourcePlatformDefault {
		t.Fatalf("tenant b current %v", current)
	}
	// Numbers are per tenant: tenant b's first version is 1 and tenant a's are unchanged.
	h.publish(t, b, overlayAllowing("repo.read_file"))
	if va, vb := h.stored(t, a, 1), h.stored(t, b, 1); va.signed.OverlayDigest == vb.signed.OverlayDigest || h.verify(va) != nil || h.verify(vb) != nil {
		t.Fatal("the two tenants' first versions")
	}
	// A signature of tenant a does not verify as tenant b's.
	swapped := h.stored(t, a, 1)
	swapped.signed.TenantID = b
	if h.verify(swapped) == nil {
		t.Fatal("tenant a's signature verifies for tenant b")
	}
	// SQL as the application role: forced RLS on both tables.
	for _, table := range []string{"policy_drafts", "policy_versions"} {
		var mine, theirs, unbound int
		if err := h.appTx(b, func(ctx context.Context, tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&mine); err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, a).Scan(&theirs)
		}); err != nil {
			t.Fatal(err)
		}
		if err := fx.app.QueryRow(`SELECT count(*) FROM ` + table).Scan(&unbound); err != nil {
			t.Fatal(err)
		}
		if mine != 1 || theirs != 0 || unbound != 0 {
			t.Fatalf("%s: tenant b sees %d of its own, %d of tenant a's, %d with no tenant bound", table, mine, theirs, unbound)
		}
	}
	err := h.appTx(b, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO policy_drafts (id, tenant_id, template_id, template_digest, overlay, overlay_digest, content_digest, test_cases,
			cases_digest, base_version, source_version, state, revision, created_by, updated_by, created_at, updated_at)
			SELECT $1, $2, template_id, template_digest, overlay, overlay_digest, content_digest, test_cases, cases_digest, 0, 0, 'draft', 1, created_by, updated_by, now(), now()
			FROM policy_drafts LIMIT 1`, newTenant(t), a)
		return err
	})
	if sqlState(err) != "42501" {
		t.Fatalf("tenant b inserting a draft for tenant a: %v", err)
	}
	if n, _ := h.appRows(b, `UPDATE policy_drafts SET updated_at = now(), revision = revision + 1 WHERE tenant_id = $1`, a); n != 0 {
		t.Fatalf("tenant b updated %d of tenant a's drafts", n)
	}
	if n, _ := h.appRows(b, `DELETE FROM policy_drafts WHERE tenant_id = $1`, a); n != 0 {
		t.Fatalf("tenant b deleted %d of tenant a's drafts", n)
	}

	// Capabilities, against a real draft of the caller's own tenant.
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		for _, path := range []string{openPath, "/v1/policy/drafts", "/v1/policy/versions", "/v1/policy/versions/current", "/v1/policy/versions/1"} {
			if code, _ := h.do(t, human(a, role, reviewer1), "GET", path, ""); code != http.StatusForbidden {
				t.Fatalf("%s GET %s = %d", role, path, code)
			}
		}
	}
	for _, path := range []string{openPath, openPath + "/diff", "/v1/policy/drafts?state=draft", "/v1/policy/versions", "/v1/policy/versions/1"} {
		if code, _ := h.do(t, auditor(a), "GET", path, ""); code != http.StatusOK {
			t.Fatalf("auditor GET %s = %d", path, code)
		}
	}
	for _, w := range [][3]string{{"PUT", openPath, putBody(open["revision"], demoOverlay, nil)}, {"DELETE", openPath, ""}, {"POST", openPath + "/test", ""}, {"POST", openPath + "/propose", ""}} {
		if code, _ := h.do(t, auditor(a), w[0], w[1], w[2]); code != http.StatusForbidden {
			t.Fatalf("auditor %s %s = %d", w[0], w[1], code)
		}
	}
	// An agent-owner edits and tests a draft, and cannot propose it; an admin can.
	owner := human(a, "agent-owner", owner1)
	tested := h.must(t, owner, http.StatusOK, "POST", openPath+"/test", "")
	if code, out := h.do(t, owner, "POST", openPath+"/propose", ""); code != http.StatusForbidden || details(out) != "["+ReasonConflictingRoles+"]" {
		t.Fatalf("agent-owner propose = %d %v", code, out)
	}
	if tested["updated_by"] != owner1 {
		t.Fatalf("updated_by %v", tested["updated_by"])
	}
	if out := h.must(t, human(a, "admin", admin1), http.StatusOK, "POST", openPath+"/propose", ""); out["state"] != StateProposed {
		t.Fatalf("admin propose %v", out)
	}
	// With the pack off every route is the absent route's 404, with the data still there.
	dark := NewHandler(NewService(fx.app, WithPack(off), WithChangeRequests(h.changes), WithVerifier(h.verifier)))
	for _, pattern := range Routes {
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("{id}", open["id"].(string), "{n}", "1", "{a}", "0", "{b}", "1").Replace(path)
		if code, out := call(t, dark, as(t, human(a, "admin", admin1)), method, path, `{}`); code != http.StatusNotFound || details(out) != "[]" {
			t.Fatalf("pack off: %s = %d %v", pattern, code, out)
		}
	}
}

func (h *harness) appRows(tenant, query string, args ...any) (int64, error) {
	var n int64
	err := h.appTx(tenant, func(ctx context.Context, tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, err = result.RowsAffected()
		return err
	})
	return n, err
}

// TestIdempotencyAndLimits: a repeated write with the same key and request is the same
// result, the same key for another request is 409, and a tenant's open drafts are bounded.
func TestIdempotencyAndLimits(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	keyed := func(key string) actorSpec {
		spec := operator(tenant)
		spec.key = key + "-" + tenant[len(tenant)-6:]
		return spec
	}
	first := h.must(t, keyed("create"), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	if again := h.must(t, keyed("create"), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`); again["id"] != first["id"] {
		t.Fatalf("a replayed create made another draft")
	}
	path := "/v1/policy/drafts/" + first["id"].(string)
	if code, out := h.do(t, keyed("create"), "PUT", path, putBody(1, demoOverlay, nil)); code != http.StatusConflict || details(out) != "["+ReasonKeyReuse+"]" {
		t.Fatalf("a key reused for another request = %d %v", code, out)
	}
	if code, out := h.do(t, human(tenant, "admin", admin1).withKey(keyed("create").key), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`); code != http.StatusConflict {
		t.Fatalf("a key reused by another principal = %d %v", code, out)
	}
	updated := h.must(t, keyed("update"), http.StatusOK, "PUT", path, putBody(1, demoOverlay, nil))
	if again := h.must(t, keyed("update"), http.StatusOK, "PUT", path, putBody(1, demoOverlay, nil)); again["revision"] != updated["revision"] {
		t.Fatalf("a replayed update advanced the revision: %v", again["revision"])
	}
	tested := h.must(t, keyed("test"), http.StatusOK, "POST", path+"/test", "")
	if again := h.must(t, keyed("test"), http.StatusOK, "POST", path+"/test", ""); again["revision"] != tested["revision"] {
		t.Fatalf("a replayed test advanced the revision")
	}
	proposed := h.must(t, keyed("propose"), http.StatusOK, "POST", path+"/propose", "")
	if again := h.must(t, keyed("propose"), http.StatusOK, "POST", path+"/propose", ""); again["change_request_id"] != proposed["change_request_id"] {
		t.Fatalf("a replayed propose filed another change request")
	}
	if n := h.count(t, `SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant); n != 1 || len(h.flows.started) != 1 {
		t.Fatalf("%d change requests, %d workflows started", n, len(h.flows.started))
	}
	// One audit row and one event per write, however often it was sent.
	audits := h.audits(t, tenant)
	if len(audits[ActionDraftCreate]) != 1 || len(audits[ActionDraftUpdate]) != 1 || len(audits[ActionDraftTest]) != 1 || len(audits[ActionDraftPropose]) != 1 {
		t.Fatalf("audit rows %d %d %d %d", len(audits[ActionDraftCreate]), len(audits[ActionDraftUpdate]), len(audits[ActionDraftTest]), len(audits[ActionDraftPropose]))
	}
	// A deleted draft's key replays as done.
	extra := h.must(t, operator(tenant), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	h.must(t, keyed("delete"), http.StatusNoContent, "DELETE", "/v1/policy/drafts/"+extra["id"].(string), "")
	h.must(t, keyed("delete"), http.StatusNoContent, "DELETE", "/v1/policy/drafts/"+extra["id"].(string), "")

	// Open drafts are bounded; published ones do not count.
	crowded := newTenant(t)
	for i := range MaxOpenDrafts {
		if code, out := h.do(t, operator(crowded), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`); code != http.StatusCreated {
			t.Fatalf("draft %d = %d %v", i, code, out)
		}
	}
	if code, out := h.do(t, operator(crowded), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTooManyDrafts+"]" {
		t.Fatalf("draft %d = %d %v", MaxOpenDrafts+1, code, out)
	}
	if items := h.must(t, operator(crowded), http.StatusOK, "GET", "/v1/policy/drafts", "")["items"].([]any); len(items) != MaxOpenDrafts {
		t.Fatalf("%d drafts listed", len(items))
	}
	// The process's test-run slots are bounded: with all of them taken a run is refused, not queued.
	var releases []func()
	for range MaxConcurrentTestRuns {
		release, err := h.studio.acquireRun()
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	busy := h.must(t, operator(tenant), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	if code, out := h.do(t, operator(tenant), "POST", "/v1/policy/drafts/"+busy["id"].(string)+"/test", ""); code != http.StatusServiceUnavailable || details(out) != "["+ReasonTestBusy+"]" {
		t.Fatalf("a test run with every slot taken = %d %v", code, out)
	}
	for _, release := range releases {
		release()
	}
	h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+busy["id"].(string)+"/test", "")
}

func (a actorSpec) withKey(key string) actorSpec {
	a.key = key
	return a
}

// ---- AmendDraftTx, the second writer of drafts ---------------------------------------

// amendAs calls AmendDraftTx the way another module does: in a tenant-bound transaction of its
// own, as the caller the bridge bound, and commits.
func (h *harness) amendAs(t *testing.T, a actorSpec, key string, amend func(string, json.RawMessage) (json.RawMessage, error)) (string, error) {
	t.Helper()
	ctx := as(t, a)
	tx, err := h.fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	id, err := h.studio.AmendDraftTx(ctx, tx, key, "tool-access", amend)
	if err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// denying is an amendment that adds one capability to deny_capabilities.
func denying(capability string) func(string, json.RawMessage) (json.RawMessage, error) {
	return func(_ string, overlay json.RawMessage) (json.RawMessage, error) {
		var doc map[string]any
		if err := json.Unmarshal(overlay, &doc); err != nil {
			return nil, err
		}
		list, _ := doc["deny_capabilities"].([]any)
		doc["deny_capabilities"] = append(list, capability)
		return json.Marshal(doc)
	}
}

func overlayText(t *testing.T, draft map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(draft["overlay"])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAmendDraftTxMakesTheTestRunStale: an amendment is held to what UpdateDraft is held to. A
// draft with a passing, current test run cannot be proposed after an amendment changed its
// overlay: the run is kept and no longer current, and propose answers 412 test_run_stale until
// the draft is tested again. An amendment that changes nothing leaves the run current.
func TestAmendDraftTxMakesTheTestRunStale(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)
	id := h.draftWith(t, tenant, overlayAllowing("kb.search"), nil)["id"].(string)
	path := "/v1/policy/drafts/" + id
	tested := h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	if run := tested["test_run"].(map[string]any); tested["can_propose"] != true || run["passed"] != true || run["current"] != true {
		t.Fatalf("a tested draft: %v", tested)
	}
	revision := tested["revision"].(float64)

	same := func(_ string, overlay json.RawMessage) (json.RawMessage, error) { return overlay, nil }
	if got, err := h.amendAs(t, op, "policy-advisor:convert:same", same); err != nil || got != id {
		t.Fatalf("an amendment that changes nothing = %q %v", got, err)
	}
	if unchanged := h.must(t, op, http.StatusOK, "GET", path, ""); unchanged["revision"] != revision || unchanged["can_propose"] != true {
		t.Fatalf("an amendment that changes nothing touched the draft: %v", unchanged)
	}

	h.clock.advance(time.Minute)
	if got, err := h.amendAs(t, op, "policy-advisor:convert:deny", denying("crm.export")); err != nil || got != id {
		t.Fatalf("amendment = %q %v", got, err)
	}
	amended := h.must(t, op, http.StatusOK, "GET", path, "")
	run := amended["test_run"].(map[string]any)
	if amended["revision"] != revision+1 || amended["state"] != StateDraft || amended["can_propose"] != false || run["passed"] != true || run["current"] != false ||
		run["content_digest"] == amended["content_digest"] || !strings.Contains(overlayText(t, amended), `"deny_capabilities":["crm.export"]`) {
		t.Fatalf("the amended draft: %v", amended)
	}
	if code, out := h.do(t, op, "POST", path+"/propose", ""); code != http.StatusPreconditionFailed || details(out) != "["+ReasonTestRunStale+"]" {
		t.Fatalf("propose after an amendment = %d %v", code, out)
	}
	if n := h.count(t, `SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1`, tenant); n != 0 || len(h.flows.started) != 0 {
		t.Fatalf("a refused propose filed %d change requests", n)
	}
	// Tested again, the amended content can be proposed: the test run is the only way there.
	if again := h.must(t, op, http.StatusOK, "POST", path+"/test", ""); again["can_propose"] != true {
		t.Fatalf("the amended draft, tested: %v", again["test_run"])
	}
	if proposed := h.must(t, op, http.StatusOK, "POST", path+"/propose", ""); proposed["state"] != StateProposed {
		t.Fatalf("propose after the new test run: %v", proposed)
	}
}

// TestAmendDraftTxLeavesAProposedDraftAlone: a proposed draft is frozen for the second writer
// too. In a tenant whose only unpublished draft is proposed, an amendment starts a new draft and
// the proposed row stays byte for byte what it was, at the same revision; the following
// amendment goes to the draft that was started; the proposed draft is then published as it was
// proposed.
func TestAmendDraftTxLeavesAProposedDraftAlone(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	op := operator(tenant)
	proposedID, changeID := h.proposed(t, tenant, overlayAllowing("kb.search"))
	row := func() string {
		t.Helper()
		var out string
		if err := h.fx.admin.QueryRow(`SELECT to_jsonb(d)::text FROM policy_drafts d WHERE tenant_id = $1 AND id = $2`, tenant, proposedID).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := row()

	h.clock.advance(time.Minute)
	started, err := h.amendAs(t, op, "policy-advisor:convert:first", denying("crm.export"))
	if err != nil || !validUUID(started) || started == proposedID {
		t.Fatalf("amendment = %q %v (the proposed draft is %s)", started, err, proposedID)
	}
	if after := row(); after != before {
		t.Fatalf("the proposed draft changed:\n got %s\nwant %s", after, before)
	}
	// The draft that was started holds the template's default overlay and the amendment, not the
	// proposed draft's content: nothing is published yet.
	fresh := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+started, "")
	if fresh["state"] != StateDraft || fresh["revision"] != float64(1) || fresh["base_version"] != float64(0) || fresh["test_run"] != nil ||
		fresh["change_request_id"] != nil || fresh["can_propose"] != false || overlayText(t, fresh) != `{"capabilities":[],"deny_capabilities":["crm.export"]}` {
		t.Fatalf("the started draft: %v", fresh)
	}
	h.clock.advance(time.Minute)
	if again, err := h.amendAs(t, op, "policy-advisor:convert:second", denying("crm.erase")); err != nil || again != started {
		t.Fatalf("the second amendment = %q %v, want the started draft %s", again, err, started)
	}
	if after := row(); after != before {
		t.Fatalf("the proposed draft changed on the second amendment:\n got %s\nwant %s", after, before)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, tenant); n != 2 {
		t.Fatalf("%d drafts, want the proposed one and the started one", n)
	}
	still := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+proposedID, "")
	if still["state"] != StateProposed || still["change_request_id"] != changeID {
		t.Fatalf("the proposed draft: %v", still)
	}
	// The proposed draft is published as it was proposed.
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
	published := h.must(t, op, http.StatusOK, "GET", "/v1/policy/drafts/"+proposedID, "")
	if published["state"] != StatePublished || strings.Contains(overlayText(t, published), "deny_capabilities") {
		t.Fatalf("the published draft: %v", published)
	}
}

// TestLifecycleWithAClockThatAdvances walks the whole lifecycle with a clock whose every reading
// is later than the last, as a real clock is. The frozen clock of the other tests hides a request
// that reads the clock twice and writes the earlier reading last (policy_drafts_times:
// updated_at >= created_at); the rollback did exactly that and answered 503 on every call.
func TestLifecycleWithAClockThatAdvances(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{ticking: true})
	tenant := newTenant(t)
	op := operator(tenant)

	// Create, update, test run, propose, approve, publish (version 1).
	h.publish(t, tenant, demoOverlay)

	// A second change, edited once before it is tested.
	draft := h.draftWith(t, tenant, demoOverlay, nil)
	id := draft["id"].(string)
	path := "/v1/policy/drafts/" + id
	edited := h.must(t, op, http.StatusOK, "PUT", path, putBody(draft["revision"], overlayAllowing("kb.search", "crm.export"), nil))
	if edited["revision"] == draft["revision"] {
		t.Fatalf("draft not updated: %v", edited)
	}
	h.must(t, op, http.StatusOK, "POST", path+"/test", "")
	proposed := h.must(t, op, http.StatusOK, "POST", path+"/propose", "")
	h.approve(t, tenant, proposed["change_request_id"].(string))
	if outcome := h.execute(t, tenant, proposed["change_request_id"].(string)); outcome != sod.ExecExecuted {
		t.Fatalf("execute version 2 = %s", outcome)
	}

	// Rollback proposed, approved and published, with source_version set.
	rolled := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/versions/1/rollback", "")
	rollChange := rolled["change_request_id"].(string)
	if rolled["state"] != StateProposed || rolled["source_version"] != float64(1) {
		t.Fatalf("rollback draft %v", rolled)
	}
	h.approve(t, tenant, rollChange)
	if outcome := h.execute(t, tenant, rollChange); outcome != sod.ExecExecuted {
		t.Fatalf("execute rollback = %s", outcome)
	}
	if third := h.stored(t, tenant, 3); !third.source.Valid || third.source.Int64 != 1 {
		t.Fatalf("version 3 %+v", third)
	}
	if n := h.count(t, `SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND updated_at < created_at`, tenant); n != 0 {
		t.Fatalf("%d drafts updated before they were created", n)
	}

	// Reopen after a rejection, then propose again.
	id2, change2 := h.proposed(t, tenant, overlayAllowing("kb.search"))
	if code, out := h.decide(t, approver(tenant), change2, "reject"); code != http.StatusOK || out["state"] != sod.StateRejected {
		t.Fatalf("reject = %d %v", code, out)
	}
	reopened := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id2+"/reopen", "")
	if reopened["state"] != StateDraft {
		t.Fatalf("reopened draft %v", reopened)
	}
	h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id2+"/test", "")
	h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id2+"/propose", "")
}

// TestChangeApproverReadsWhatItApproves: a change-approver holds only
// change_request.decide; it reads the proposed draft, its diff and the versions it is asked to
// approve, cannot edit or propose, and approves the change request.
func TestChangeApproverReadsWhatItApproves(t *testing.T) {
	h := newHarness(t, mustFixture(t), harnessOptions{})
	tenant := newTenant(t)
	id, changeID := h.proposed(t, tenant, demoOverlay)
	path := "/v1/policy/drafts/" + id
	ca := approver(tenant)
	draft := h.must(t, ca, http.StatusOK, "GET", path, "")
	if draft["state"] != StateProposed || draft["change_request_id"] != changeID {
		t.Fatalf("draft read by the change-approver: %v", draft)
	}
	for _, read := range []string{path + "/diff", "/v1/policy/versions", "/v1/policy/versions/current"} {
		h.must(t, ca, http.StatusOK, "GET", read, "")
	}
	if code, out := h.do(t, ca, "PUT", path, putBody(draft["revision"], overlayAllowing("kb.search"), nil)); code != http.StatusForbidden {
		t.Fatalf("PUT the draft as change-approver = %d %v, want 403", code, out)
	}
	if code, out := h.do(t, ca, "POST", path+"/propose", ""); code != http.StatusForbidden {
		t.Fatalf("propose as change-approver = %d %v, want 403", code, out)
	}
	if code, out := h.decide(t, ca, changeID, "approve"); code != http.StatusOK || out["state"] != sod.StateApproved || out["checker_role"] != "change-approver" {
		t.Fatalf("approve as change-approver = %d %v", code, out)
	}
}
