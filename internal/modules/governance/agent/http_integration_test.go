//go:build integration

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"gopkg.in/yaml.v3"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	tenantC   = "01999999-0000-7000-8000-000000000003"
	tenantD   = "01999999-0000-7000-8000-000000000004"
	agentID   = "01999999-0000-7000-8000-0000000000a1"
	versionID = "01999999-0000-7000-8000-0000000000c1"
	runID     = "01999999-0000-7000-8000-0000000000e1"
	principal = "01999999-0000-7000-8000-0000000000aa"
	requestID = "01999999-0000-7000-8000-0000000000b1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
	missingID = "01999999-0000-7000-8000-0000000000ff"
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

const hostedBody = `{"name":"support-triage","origin":"hosted","attachment_mode":"hosted","control_mode":"observe","observation_traces":"required","sponsor_principal_id":"01999999-0000-7000-8000-0000000000aa"}`

func TestAgentCRUDHTTPGolden(t *testing.T) {
	fx := mustFixture(t)
	handler := newHandler(t, fx.app, true, []string{agentID, versionID, runID})
	golden := loadGolden(t)

	created := call(t, handler, http.MethodPost, "/v1/agents", tenantA, "admin", "create-golden", "", bytes.NewBufferString(hostedBody))
	assertGolden(t, golden["create"], created)
	replay := call(t, handler, http.MethodPost, "/v1/agents", tenantA, "admin", "create-golden", "", bytes.NewBufferString(hostedBody))
	assertGolden(t, golden["create"], replay)
	// Create, audit and outbox committed in one transaction; the replay added no second event.
	assertAtomic(t, fx.app, tenantA, "agents", agentID, "agp.agent.create", "create-golden")
	got := call(t, handler, http.MethodGet, "/v1/agents/"+agentID, tenantA, "agent-owner", "get-golden", "", nil)
	assertGolden(t, golden["get"], got)

	updated := call(t, handler, http.MethodPatch, "/v1/agents/"+agentID, tenantA, "admin", "update-golden", "1",
		bytes.NewBufferString(`{"name":"support-triage-v2","attachment_mode":"hosted","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"01999999-0000-7000-8000-0000000000aa"}`))
	assertGolden(t, golden["update"], updated)
	stale := call(t, handler, http.MethodPatch, "/v1/agents/"+agentID, tenantA, "admin", "stale-golden", "1", bytes.NewBufferString(`{"name":"stale","attachment_mode":"hosted","control_mode":"observe","observation_traces":"off","sponsor_principal_id":"01999999-0000-7000-8000-0000000000aa"}`))
	assertError(t, stale, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	noMatch := call(t, handler, http.MethodPatch, "/v1/agents/"+agentID, tenantA, "admin", "nomatch-golden", "", bytes.NewBufferString(`{"name":"x","attachment_mode":"hosted","control_mode":"observe","observation_traces":"off","sponsor_principal_id":"01999999-0000-7000-8000-0000000000aa"}`))
	assertError(t, noMatch, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "if-match required")
	originPatch := call(t, handler, http.MethodPatch, "/v1/agents/"+agentID, tenantA, "admin", "origin-golden", "2", bytes.NewBufferString(`{"name":"x","origin":"discovered","attachment_mode":"hosted","control_mode":"observe","observation_traces":"off","sponsor_principal_id":"01999999-0000-7000-8000-0000000000aa"}`))
	assertError(t, originPatch, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	reused := call(t, handler, http.MethodPost, "/v1/agents", tenantA, "admin", "update-golden", "", bytes.NewBufferString(hostedBody))
	assertError(t, reused, 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")

	version := call(t, handler, http.MethodPost, "/v1/agents/"+agentID+"/versions", tenantA, "operator", "version-golden", "",
		bytes.NewBufferString(`{"artifact_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","config_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}`))
	assertGolden(t, golden["version_create"], version)
	gotVersion := call(t, handler, http.MethodGet, "/v1/agents/"+agentID+"/versions/"+versionID, tenantA, "agent-owner", "version-get", "", nil)
	assertGolden(t, golden["version_get"], gotVersion)
	versions := call(t, handler, http.MethodGet, "/v1/agents/"+agentID+"/versions", tenantA, "agent-owner", "version-list", "", nil)
	assertGolden(t, golden["version_list"], versions)
	editVersion := call(t, handler, http.MethodPatch, "/v1/agents/"+agentID+"/versions/"+versionID, tenantA, "admin", "version-edit", "1", bytes.NewBufferString(`{"artifact_digest":"sha256:0"}`))
	assertError(t, editVersion, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")

	run := call(t, handler, http.MethodPost, "/v1/agents/"+agentID+"/runs", tenantA, "operator", "run-golden", "",
		bytes.NewBufferString(`{"agent_version_id":"`+versionID+`","purpose":"evaluate","environment":"local"}`))
	assertGolden(t, golden["run_start"], run)
	gotRun := call(t, handler, http.MethodGet, "/v1/agents/"+agentID+"/runs/"+runID, tenantA, "agent-owner", "run-get", "", nil)
	assertGolden(t, golden["run_get"], gotRun)
	foreignVersionRun := call(t, handler, http.MethodPost, "/v1/agents/"+agentID+"/runs", tenantA, "operator", "run-missing-version", "",
		bytes.NewBufferString(`{"agent_version_id":"`+missingID+`","purpose":"evaluate","environment":"local"}`))
	assertError(t, foreignVersionRun, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")

	listed := call(t, handler, http.MethodGet, "/v1/agents", tenantA, "agent-owner", "list-golden", "", nil)
	assertGolden(t, golden["list"], listed)

	assertAtomic(t, fx.app, tenantA, "agent_runs", runID, "agp.agent.run.start", "run-golden")

	// Cross-tenant reads are indistinguishable from a missing resource and never disclose tenant data.
	for _, path := range []string{"/v1/agents/" + agentID, "/v1/agents/" + agentID + "/versions/" + versionID, "/v1/agents/" + agentID + "/runs/" + runID} {
		foreign := call(t, handler, http.MethodGet, path, tenantB, "admin", "foreign-read", "", nil)
		missing := call(t, handler, http.MethodGet, strings.Replace(path, agentID, missingID, 1), tenantA, "admin", "missing-read", "", nil)
		assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		assertError(t, missing, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
		if foreign.Body.String() != missing.Body.String() {
			t.Fatalf("foreign and missing differ: %s vs %s", foreign.Body.String(), missing.Body.String())
		}
		if strings.Contains(foreign.Body.String(), tenantA) || strings.Contains(foreign.Body.String(), "support-triage") {
			t.Fatal("foreign 404 disclosed the other tenant")
		}
	}
	forbidden := call(t, handler, http.MethodGet, "/v1/agents/"+agentID, tenantA, "reviewer", "reviewer-read", "", nil)
	assertError(t, forbidden, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")

	deleted := call(t, handler, http.MethodDelete, "/v1/agents/"+agentID, tenantA, "admin", "delete-golden", "2", nil)
	if deleted.Code != 204 || deleted.Body.Len() != 0 {
		t.Fatalf("delete status = %d body = %q", deleted.Code, deleted.Body.String())
	}
	gone := call(t, handler, http.MethodGet, "/v1/agents/"+agentID, tenantA, "admin", "gone-golden", "", nil)
	assertError(t, gone, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	empty := call(t, handler, http.MethodGet, "/v1/agents", tenantA, "admin", "list-empty", "", nil)
	assertGolden(t, golden["list_after_delete"], empty)
	var retained int
	if err := fx.admin.QueryRow("SELECT count(*) FROM agent_versions WHERE agent_id = $1", agentID).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("soft delete lost immutable versions: %d %v", retained, err)
	}
	if _, err := fx.admin.Exec("UPDATE agent_versions SET config_digest = config_digest WHERE id = $1", versionID); err == nil {
		t.Fatal("agent version mutated")
	}

	unknown := loadDiscoveredFixture(t)["unknown_attachment_mode"]
	raw, _ := json.Marshal(unknown.Request)
	bad := call(t, handler, http.MethodPost, "/v1/agents", tenantA, "admin", "bad-mode", "", bytes.NewReader(raw))
	assertError(t, bad, unknown.Status, unknown.Code, unknown.Message)

	disabled := newHandler(t, fx.app, false, nil)
	for _, path := range []string{"/v1/agents", "/v1/agents/" + agentID} {
		hidden := call(t, disabled, http.MethodGet, path, tenantA, "admin", "pack-off", "", nil)
		assertError(t, hidden, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	assertOpenAPIExamples(t, golden)
}

func TestListFilterByOrigin(t *testing.T) {
	fx := mustFixture(t)
	ids := []string{
		"01999999-0000-7000-8000-0000000001a1", "01999999-0000-7000-8000-0000000001a2", "01999999-0000-7000-8000-0000000001a3",
		"01999999-0000-7000-8000-0000000001a4", "01999999-0000-7000-8000-0000000001a5", "01999999-0000-7000-8000-0000000001b1",
	}
	handler := newHandler(t, fx.app, true, ids)
	create := func(tenant, key, origin, attachment string) string {
		body := `{"name":"` + key + `","origin":"` + origin + `","attachment_mode":"` + attachment + `","control_mode":"observe","observation_traces":"optional","sponsor_principal_id":"` + principal + `"}`
		rec := call(t, handler, http.MethodPost, "/v1/agents", tenant, "admin", key, "", bytes.NewBufferString(body))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", key, rec.Code, rec.Body.String())
		}
		var agent Agent
		if err := json.Unmarshal(rec.Body.Bytes(), &agent); err != nil {
			t.Fatal(err)
		}
		if agent.QualifyEligible != (attachment != "discovered") {
			t.Fatalf("%s qualify_eligible = %t", key, agent.QualifyEligible)
		}
		return string(agent.ID)
	}
	hosted := create(tenantC, "hosted-one", "hosted", "hosted")
	shadowOne := create(tenantC, "shadow-one", "discovered", "discovered")
	// A discovered agent later attached for mediation keeps its honest origin.
	onboarded := create(tenantC, "shadow-onboarded", "discovered", "attached")
	protocol := create(tenantC, "mcp-bridge", "protocol", "protocol")
	shadowTwo := create(tenantC, "shadow-two", "discovered", "discovered")
	foreignShadow := create(tenantD, "foreign-shadow", "discovered", "discovered")

	list := func(tenant, query string) []string {
		rec := call(t, handler, http.MethodGet, "/v1/agents"+query, tenant, "agent-owner", "", "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s = %d %s", query, rec.Code, rec.Body.String())
		}
		var body struct {
			Items []Agent `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, item := range body.Items {
			if query != "" && item.Origin != strings.TrimPrefix(query, "?origin=") {
				t.Fatalf("filter %s returned origin %s", query, item.Origin)
			}
			out = append(out, string(item.ID))
		}
		return out
	}
	equal := func(name string, got, want []string) {
		t.Helper()
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s = %v, want %v", name, got, want)
		}
	}
	equal("discovered", list(tenantC, "?origin=discovered"), []string{shadowOne, onboarded, shadowTwo})
	equal("hosted", list(tenantC, "?origin=hosted"), []string{hosted})
	equal("protocol", list(tenantC, "?origin=protocol"), []string{protocol})
	equal("external", list(tenantC, "?origin=external"), []string{})
	equal("all", list(tenantC, ""), []string{hosted, shadowOne, onboarded, protocol, shadowTwo})
	equal("foreign tenant", list(tenantD, "?origin=discovered"), []string{foreignShadow})

	del := call(t, handler, http.MethodDelete, "/v1/agents/"+shadowTwo, tenantC, "admin", "delete-shadow-two", "1", nil)
	if del.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", del.Code, del.Body.String())
	}
	equal("discovered after delete", list(tenantC, "?origin=discovered"), []string{shadowOne, onboarded})

	for _, query := range []string{"?origin=shadow", "?origin=", "?origin=hosted&origin=discovered", "?kind=hosted"} {
		rec := call(t, handler, http.MethodGet, "/v1/agents"+query, tenantC, "admin", "", "", nil)
		assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
}

func TestDiscoveredQualifyHTTPNoWrite(t *testing.T) {
	fx := mustFixture(t)
	cases := loadDiscoveredFixture(t)
	seedID := "01999999-0000-7000-8000-0000000002a1"
	handler := newHandler(t, fx.app, true, []string{seedID, "01999999-0000-7000-8000-0000000002a2"})
	counts := func() [3]int {
		var out [3]int
		for i, table := range []string{"agents", "audit_events", "outbox_events"} {
			if err := fx.admin.QueryRow("SELECT count(*) FROM "+table+" WHERE tenant_id = $1", tenantB).Scan(&out[i]); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	before := counts()
	raw, _ := json.Marshal(cases["create"].Request)
	rec := call(t, handler, http.MethodPost, "/v1/agents", tenantB, "admin", "discovered-qualify-create", "", bytes.NewReader(raw))
	assertError(t, rec, cases["create"].Status, cases["create"].Code, cases["create"].Message)
	if counts() != before {
		t.Fatal("discovered+qualify create wrote state")
	}

	raw, _ = json.Marshal(cases["patch"].Seed)
	seeded := call(t, handler, http.MethodPost, "/v1/agents", tenantB, "admin", "discovered-seed", "", bytes.NewReader(raw))
	if seeded.Code != http.StatusCreated || !strings.Contains(seeded.Body.String(), `"qualify_eligible":false`) {
		t.Fatalf("seed = %d %s", seeded.Code, seeded.Body.String())
	}
	before = counts()
	raw, _ = json.Marshal(cases["patch"].Request)
	rec = call(t, handler, http.MethodPatch, "/v1/agents/"+seedID, tenantB, "admin", "discovered-qualify-patch", "1", bytes.NewReader(raw))
	assertError(t, rec, cases["patch"].Status, cases["patch"].Code, cases["patch"].Message)
	if counts() != before {
		t.Fatal("discovered+qualify patch wrote state")
	}
	var eligible bool
	var version int
	if err := fx.admin.QueryRow("SELECT qualify_eligible, version FROM agents WHERE id = $1", seedID).Scan(&eligible, &version); err != nil || eligible || version != 1 {
		t.Fatalf("seed changed: eligible=%t version=%d err=%v", eligible, version, err)
	}
	// The database refuses the combination even if a future code path skipped the guard.
	if _, err := fx.admin.Exec("UPDATE agents SET qualify_eligible = true WHERE id = $1", seedID); err == nil {
		t.Fatal("schema accepted a qualify-eligible discovered agent")
	}
	// Onboarding for mediation (discovered -> attached) makes the agent eligible; origin stays discovered.
	rec = call(t, handler, http.MethodPatch, "/v1/agents/"+seedID, tenantB, "admin", "discovered-onboard", "1",
		bytes.NewBufferString(`{"name":"shadow-helpdesk-bot","attachment_mode":"attached","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"`+principal+`","qualify_eligible":true}`))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"qualify_eligible":true`) || !strings.Contains(rec.Body.String(), `"origin":"discovered"`) {
		t.Fatalf("onboard = %d %s", rec.Code, rec.Body.String())
	}
}

// TestRunnerRegistersAgpCore proves the governance manifest registers 0001_agp_core with the
// real per-module runner (this file's fixture is built by Runner.Up, not a direct SQL apply)
// and that every new control table has tenant_id NOT NULL and forced RLS.
func TestRunnerRegistersAgpCore(t *testing.T) {
	fx := mustFixture(t)
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	governance := 0
	for _, v := range versions {
		if v.Module == "governance" {
			governance = v.Version
		}
	}
	// Later governance migrations (0002_agp_tools) apply on top of 0001.
	if governance < 1 {
		t.Fatalf("governance version = %d, want >= 1", governance)
	}
	for _, table := range []string{"agents", "agent_versions", "agent_runs"} {
		var forced, enabled bool
		var nullable string
		if err := fx.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
			JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id'
			WHERE c.relname = $1`, table).Scan(&enabled, &forced, &nullable); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if !enabled || !forced || nullable != "NO" {
			t.Fatalf("%s rls=%t forced=%t tenant nullable=%s", table, enabled, forced, nullable)
		}
	}
	// Without a bound tenant the application role sees nothing.
	var visible int
	if err := fx.app.QueryRow("SELECT count(*) FROM agents").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound tenant sees %d agents: %v", visible, err)
	}
}

func assertAtomic(t *testing.T, db *sql.DB, tenant, table, id, action, key string) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var rowXmin, auditXmin, outboxXmin string
	var events int
	err = tx.QueryRowContext(ctx, `SELECT r.xmin::text, a.xmin::text, o.xmin::text, (SELECT count(*) FROM outbox_events WHERE idempotency_key = $3)
		FROM `+table+` r
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
		WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &events)
	if err != nil {
		t.Fatalf("%s atomicity lookup: %v", action, err)
	}
	if rowXmin == "" || rowXmin != auditXmin || rowXmin != outboxXmin {
		t.Fatalf("%s transaction split row=%s audit=%s outbox=%s", action, rowXmin, auditXmin, outboxXmin)
	}
	if events != 1 {
		t.Fatalf("%s outbox rows = %d, want 1", action, events)
	}
	var payload string
	if err = tx.QueryRowContext(ctx, "SELECT payload_redacted::text FROM audit_events WHERE action = $1", action).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload, principal) || strings.Contains(payload, "support-triage") || !strings.Contains(payload, "envelope_sha256") {
		t.Fatalf("audit payload not redacted or not bound to its envelope: %s", payload)
	}
}

func newHandler(t *testing.T, db *sql.DB, enabled bool, ids []string) http.Handler {
	t.Helper()
	var n, ticks int
	clock := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	svc := NewService(db, WithClock(func() time.Time {
		current := clock.Add(time.Duration(ticks) * time.Second)
		ticks++
		return current
	}), WithIDs(func() (string, error) {
		if n >= len(ids) {
			return "", ErrUnavailable
		}
		id := ids[n]
		n++
		return id, nil
	}), WithPack(func(context.Context) bool { return enabled }))
	return NewHandler(svc)
}

func call(t *testing.T, handler http.Handler, method, path, tenant, role, key, match string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	ctx, err := tenancy.WithTenant(req.Context(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx = WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
	req = req.WithContext(ctx)
	if match != "" {
		req.Header.Set("If-Match", match)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body = %s", rec.Code, status, rec.Body.String())
	}
	var body struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != code || body.Message != message || len(body.RequestID) != 36 {
		t.Fatalf("error = %+v, want %s %s", body, code, message)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("error response is cacheable")
	}
}

func assertGolden(t *testing.T, want any, rec *httptest.ResponseRecorder) {
	t.Helper()
	spec, ok := want.(map[string]any)
	if !ok {
		t.Fatal("golden case missing")
	}
	status := int(spec["status"].(float64))
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body = %s", rec.Code, status, rec.Body.String())
	}
	got := canonicalJSON(t, rec.Body.Bytes())
	raw, err := json.Marshal(spec["body"])
	if err != nil {
		t.Fatal(err)
	}
	if expected := canonicalJSON(t, raw); got != expected {
		t.Fatalf("body = %s\nwant %s", got, expected)
	}
}

func canonicalJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func loadGolden(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "crud.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// assertOpenAPIExamples binds the published examples to the golden HTTP bodies.
func assertOpenAPIExamples(t *testing.T, golden map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "api", "openapi", "platform-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	paths, _ := doc["paths"].(map[string]any)
	for _, tc := range []struct{ path, method, status, golden string }{
		{"/v1/agents", "post", "201", "create"},
		{"/v1/agents/{id}/versions", "post", "201", "version_create"},
		{"/v1/agents/{id}/runs", "post", "201", "run_start"},
	} {
		item, _ := paths[tc.path].(map[string]any)
		op, _ := item[tc.method].(map[string]any)
		responses, _ := op["responses"].(map[string]any)
		response, _ := responses[tc.status].(map[string]any)
		content, _ := response["content"].(map[string]any)
		body, _ := content["application/json"].(map[string]any)
		if body["example"] == nil {
			t.Fatalf("OpenAPI example missing for %s %s", tc.method, tc.path)
		}
		gotRaw, _ := json.Marshal(body["example"])
		wantRaw, _ := json.Marshal(golden[tc.golden].(map[string]any)["body"])
		if canonicalJSON(t, gotRaw) != canonicalJSON(t, wantRaw) {
			t.Fatalf("OpenAPI example %s %s = %s\nwant %s", tc.method, tc.path, gotRaw, wantRaw)
		}
	}
	for _, path := range []string{"/v1/agents/{id}/qualify", "/v1/agents/{id}/qualifications"} {
		if _, ok := paths[path]; ok {
			t.Fatalf("OpenAPI publishes a qualification mutation %s owned by another task", path)
		}
	}
}

func mustFixture(t *testing.T) *pgFixture {
	t.Helper()
	fixtureOnce.Do(func() { fixture, fixtureErr = startFixture() })
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixture
}

// startFixture builds the schema with the real embedded per-module runner, exactly as the
// migration Job would, then connects as the non-superuser, non-BYPASSRLS application role.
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
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "agents"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second)}, Started: true})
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
	admin, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "agents"))
	if err != nil {
		return fx, err
	}
	fx.admin = admin
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = admin.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = admin.Exec("GRANT CONNECT ON DATABASE agents TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "agents"))
	if err != nil {
		return fx, err
	}
	fx.app = app
	if err = app.PingContext(ctx); err != nil {
		return fx, err
	}
	return fx, nil
}

func postgresDSN(host, port, user, password, database string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/" + database}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

const (
	digestAgentID   = "01999999-0000-7000-8000-0000000017a1"
	digestVersionID = "01999999-0000-7000-8000-0000000017c1"
	plainVersionID  = "01999999-0000-7000-8000-0000000017c2"
	digestModel     = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	digestPrompt    = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	digestTool      = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
	digestPolicy    = "sha256:6666666666666666666666666666666666666666666666666666666666666666"
	digestArtifact  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestConfig    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// TestVersionRuntimeDigestsRoundTrip: the four runtime digests are stored,
// read back by get and list, carried by the audit row and the event, and omitted when not
// registered; an invalid digest is 400 with no row.
func TestVersionRuntimeDigestsRoundTrip(t *testing.T) {
	fx := mustFixture(t)
	handler := newHandler(t, fx.app, true, []string{digestAgentID, digestVersionID, plainVersionID})
	created := call(t, handler, http.MethodPost, "/v1/agents", tenantD, "admin", "digest-agent", "", bytes.NewBufferString(hostedBody))
	if created.Code != http.StatusCreated {
		t.Fatalf("create agent = %d %s", created.Code, created.Body.String())
	}
	body := `{"artifact_digest":"` + digestArtifact + `","config_digest":"` + digestConfig + `","model_digest":"` + digestModel +
		`","prompt_digest":"` + digestPrompt + `","tool_digest":"` + digestTool + `","policy_digest":"` + digestPolicy + `"}`
	want := map[string]string{"model_digest": digestModel, "prompt_digest": digestPrompt, "tool_digest": digestTool, "policy_digest": digestPolicy}
	assertDigests := func(name string, raw []byte, want map[string]string) {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, key := range []string{"model_digest", "prompt_digest", "tool_digest", "policy_digest"} {
			value, present := got[key]
			if expected, ok := want[key]; ok {
				if value != expected {
					t.Fatalf("%s %s = %v, want %s", name, key, value, expected)
				}
			} else if present {
				t.Fatalf("%s rendered unregistered %s = %v", name, key, value)
			}
		}
	}
	version := call(t, handler, http.MethodPost, "/v1/agents/"+digestAgentID+"/versions", tenantD, "operator", "digest-version", "", bytes.NewBufferString(body))
	if version.Code != http.StatusCreated {
		t.Fatalf("create version = %d %s", version.Code, version.Body.String())
	}
	assertDigests("create", version.Body.Bytes(), want)
	got := call(t, handler, http.MethodGet, "/v1/agents/"+digestAgentID+"/versions/"+digestVersionID, tenantD, "agent-owner", "digest-get", "", nil)
	assertDigests("get", got.Body.Bytes(), want)
	replay := call(t, handler, http.MethodPost, "/v1/agents/"+digestAgentID+"/versions", tenantD, "operator", "digest-version", "", bytes.NewBufferString(body))
	assertDigests("replay", replay.Body.Bytes(), want)

	plain := call(t, handler, http.MethodPost, "/v1/agents/"+digestAgentID+"/versions", tenantD, "operator", "digest-plain", "",
		bytes.NewBufferString(`{"artifact_digest":"`+digestArtifact+`","config_digest":"`+digestConfig+`","policy_digest":null}`))
	if plain.Code != http.StatusCreated {
		t.Fatalf("create plain version = %d %s", plain.Code, plain.Body.String())
	}
	assertDigests("plain", plain.Body.Bytes(), nil)
	listed := call(t, handler, http.MethodGet, "/v1/agents/"+digestAgentID+"/versions", tenantD, "agent-owner", "digest-list", "", nil)
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &list); err != nil || len(list.Items) != 2 {
		t.Fatalf("list = %s %v", listed.Body.String(), err)
	}
	assertDigests("list[0]", list.Items[0], want)
	assertDigests("list[1]", list.Items[1], nil)

	// The audit row and the event carry registered digests only.
	ctx, err := tenancy.WithTenant(context.Background(), tenantD)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.app.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for key, digests := range map[string]map[string]string{"digest-version": want, "digest-plain": nil} {
		var event, audited string
		if err = tx.QueryRowContext(ctx, `SELECT o.payload->>'data', a.payload_redacted::text FROM outbox_events o
			JOIN audit_events a ON a.tenant_id = o.tenant_id AND a.action = 'agp.agent.version.create' AND a.request_id = $2 AND a.payload_redacted->>'envelope_sha256' = o.payload->'data'->>'envelope_sha256'
			WHERE o.idempotency_key = $1`, key, requestID).Scan(&event, &audited); err != nil {
			t.Fatalf("%s event lookup: %v", key, err)
		}
		assertDigests(key+" event", []byte(event), digests)
		assertDigests(key+" audit", []byte(audited), digests)
	}

	t.Run("invalid_400", func(t *testing.T) {
		for i, bad := range []string{`"model_digest":""`, `"prompt_digest":"sha256:abc"`, `"tool_digest":"SHA256:` + strings.Repeat("a", 64) + `"`, `"policy_digest":"sha256:` + strings.Repeat("A", 64) + `"`, `"model_digest":7`} {
			rec := call(t, handler, http.MethodPost, "/v1/agents/"+digestAgentID+"/versions", tenantD, "operator", "digest-bad-"+strconv.Itoa(i), "",
				bytes.NewBufferString(`{"artifact_digest":"`+digestArtifact+`","config_digest":"`+digestConfig+`",`+bad+`}`))
			assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
		}
		var rows int
		if err := fx.admin.QueryRow("SELECT count(*) FROM agent_versions WHERE agent_id = $1", digestAgentID).Scan(&rows); err != nil || rows != 2 {
			t.Fatalf("invalid digests wrote rows: %d %v", rows, err)
		}
	})
}

// TestAgentVersionDigestMigration (governance 0017): the four columns are nullable text with
// named sha256 CHECK constraints, and the 0001 immutability trigger refuses a digest UPDATE.
func TestAgentVersionDigestMigration(t *testing.T) {
	fx := mustFixture(t)
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	governance := 0
	for _, v := range versions {
		if v.Module == "governance" {
			governance = v.Version
		}
	}
	if governance < 17 {
		t.Fatalf("governance version = %d, want >= 17", governance)
	}
	const agent, version = "01999999-0000-7000-8000-0000000017a2", "01999999-0000-7000-8000-0000000017c3"
	if _, err = fx.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'digest-migration', 'hosted', 'hosted', 'observe', 'required', $3, true, 1, now(), now(), 'digest-migration')`, agent, tenantC, principal); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	insert := func(id, column, value string) error {
		_, err := fx.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key, `+column+`)
			VALUES ($1, $2, $3, (SELECT coalesce(max(ordinal), 0) + 1 FROM agent_versions WHERE agent_id = $3), $4, $5, now(), $7, $6)`, id, tenantC, agent, digestArtifact, digestConfig, value, "digest-"+id)
		return err
	}
	for i, column := range []string{"model_digest", "prompt_digest", "tool_digest", "policy_digest"} {
		for j, bad := range []string{"", "sha256:", "sha256:abc", "sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 65)} {
			id := "01999999-0000-7000-8000-00000000" + strconv.Itoa(3000+i*10+j)
			err := insert(id, column, bad)
			var pqErr *pq.Error
			if !errors.As(err, &pqErr) || pqErr.Code != "23514" || pqErr.Constraint != "agent_versions_"+column {
				t.Fatalf("%s = %q: err = %v, want check violation of agent_versions_%s", column, bad, err, column)
			}
		}
	}
	if _, err = fx.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key, model_digest, prompt_digest, tool_digest, policy_digest)
		VALUES ($1, $2, $3, 1, $4, $5, now(), 'digest-all', $6, $7, $8, $9)`, version, tenantC, agent, digestArtifact, digestConfig, digestModel, digestPrompt, digestTool, digestPolicy); err != nil {
		t.Fatalf("valid digests refused: %v", err)
	}
	if err = insert("01999999-0000-7000-8000-0000000017c4", "policy_digest", "sha256:"+strings.Repeat("0", 64)); err != nil {
		t.Fatalf("valid single digest refused: %v", err)
	}
	if _, err = fx.admin.Exec(`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
		VALUES ('01999999-0000-7000-8000-0000000017c5', $1, $2, 3, $3, $4, now(), 'digest-null')`, tenantC, agent, digestArtifact, digestConfig); err != nil {
		t.Fatalf("null digests refused: %v", err)
	}
	for _, column := range []string{"model_digest", "prompt_digest", "tool_digest", "policy_digest"} {
		if _, err = fx.admin.Exec(`UPDATE agent_versions SET `+column+` = $2 WHERE id = $1`, version, digestConfig); err == nil {
			t.Fatalf("%s updated on an immutable version", column)
		}
		var dataType, nullable string
		var def sql.NullString
		if err = fx.admin.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name = 'agent_versions' AND column_name = $1`, column).Scan(&dataType, &nullable, &def); err != nil {
			t.Fatalf("%s: %v", column, err)
		}
		if dataType != "text" || nullable != "YES" || def.Valid {
			t.Fatalf("%s type=%s nullable=%s default=%v", column, dataType, nullable, def)
		}
	}
	var stored string
	if err = fx.admin.QueryRow(`SELECT model_digest FROM agent_versions WHERE id = $1`, version).Scan(&stored); err != nil || stored != digestModel {
		t.Fatalf("model digest = %q %v", stored, err)
	}
}
