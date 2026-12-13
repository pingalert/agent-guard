//go:build integration

package tenancy_test

import (
	"bytes"
	"context"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/metering"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	lcPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	operatorTenant  = "01999999-0000-7000-8000-0000000000e1"
	lcPrincipal     = "01999999-0000-7000-8000-0000000000aa"
	lcTrace         = "0123456789abcdef0123456789abcdef"
	lcSpan          = "0123456789abcdef"
	absentTenant    = "01999999-0000-7000-8000-0000000000ff"
)

type lifecycleFixture struct {
	admin     *sql.DB
	app       *sql.DB
	container testcontainers.Container
	lifecycle *tenancy.Lifecycle
	handler   http.Handler
	runs      http.Handler
}

var (
	keySeq int
	keyMu  sync.Mutex
)

func nextKey(prefix string) string {
	keyMu.Lock()
	defer keyMu.Unlock()
	keySeq++
	return fmt.Sprintf("%s-%d", prefix, keySeq)
}

func requestID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func actorCtx(t *testing.T, tenant, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return tenancy.WithLifecycleActor(ctx, tenancy.LifecycleActor{PrincipalID: lcPrincipal, Role: role, RequestID: requestID(t), TraceID: lcTrace, SpanID: lcSpan, IdempotencyKey: key})
}

func serve(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type lifecycleView struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	Slug           string `json:"slug"`
	State          string `json:"state"`
	Revision       int64  `json:"lifecycle_revision"`
	StateChangedAt string `json:"state_changed_at"`
	LegalHold      struct {
		Held    bool    `json:"held"`
		Reason  string  `json:"reason"`
		HeldAt  *string `json:"held_at"`
		ActorID string  `json:"actor_id"`
	} `json:"legal_hold"`
}

func decodeView(t *testing.T, rec *httptest.ResponseRecorder) lifecycleView {
	t.Helper()
	var view lifecycleView
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&view); err != nil {
		t.Fatalf("lifecycle view: %v body=%s", err, rec.Body.String())
	}
	return view
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d body = %s, want %d", rec.Code, rec.Body.String(), status)
	}
	parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
	if err != nil || parsed.GetCode().String() != code {
		t.Fatalf("ErrorV1 = %v, %v; want %s body=%s", parsed, err, code, rec.Body.String())
	}
}

// onboard creates a tenant through the public API from the operator's authenticated tenant.
func onboard(t *testing.T, fx *lifecycleFixture, slug string) lifecycleView {
	t.Helper()
	key := nextKey("onboard")
	body := `{"slug":"` + slug + `","organization_name":"Org ` + slug + `"}`
	rec := serve(t, fx.handler, actorCtx(t, operatorTenant, "admin", key), http.MethodPost, "/api/v1/tenants", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("onboard status = %d body = %s", rec.Code, rec.Body.String())
	}
	view := decodeView(t, rec)
	if view.State != "active" || view.Slug != slug || view.LegalHold.Held || view.Revision != 1 || view.ID == operatorTenant {
		t.Fatalf("onboarded view = %+v", view)
	}
	replay := serve(t, fx.handler, actorCtx(t, operatorTenant, "admin", key), http.MethodPost, "/api/v1/tenants", body)
	if replay.Code != http.StatusCreated || decodeView(t, replay).ID != view.ID {
		t.Fatalf("onboard replay = %d %s, want same tenant %s", replay.Code, replay.Body.String(), view.ID)
	}
	return view
}

func usageEvents(t *testing.T, fx *lifecycleFixture, tenant string) int {
	t.Helper()
	var count int
	if err := fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type LIKE 'platform.usage.%'", tenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestSuspendBlocksNewRuns(t *testing.T) {
	fx := mustLifecycleFixture(t)
	raw, err := os.ReadFile("testdata/suspend-blocks-runs.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Schema string `json:"schema"`
		Steps  []struct {
			Action          string `json:"action"`
			Kind            string `json:"kind"`
			WantStatus      int    `json:"want_status"`
			WantUsageEvents int    `json:"want_usage_events"`
			WantState       string `json:"want_state"`
		} `json:"steps"`
	}
	if err = json.Unmarshal(raw, &fixture); err != nil || fixture.Schema != "tenant-lifecycle-suspend-fixture/v1" {
		t.Fatalf("fixture: %v", err)
	}
	tenant := onboard(t, fx, "suspend-runs")
	if got := usageEvents(t, fx, tenant.ID); got != 0 {
		t.Fatalf("usage events before any run = %d", got)
	}
	for i, step := range fixture.Steps {
		key := nextKey("step")
		ctx := actorCtx(t, tenant.ID, "admin", key)
		var rec *httptest.ResponseRecorder
		switch step.Action {
		case "admit":
			rec = serve(t, fx.runs, ctx, http.MethodPost, "/runs/"+step.Kind, "")
			if rec.Code != step.WantStatus {
				t.Fatalf("step %d admit %s: status %d body %s, want %d", i, step.Kind, rec.Code, rec.Body.String(), step.WantStatus)
			}
			if rec.Code == http.StatusPreconditionFailed {
				assertError(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
			}
			if got := usageEvents(t, fx, tenant.ID); got != step.WantUsageEvents {
				t.Fatalf("step %d: usage events = %d, want %d (a refused run must not meter)", i, got, step.WantUsageEvents)
			}
			continue
		case "suspend", "resume":
			rec = serve(t, fx.handler, ctx, http.MethodPost, "/api/v1/tenants/"+tenant.ID+"/"+step.Action, "")
		case "offboard_begin":
			rec = serve(t, fx.handler, ctx, http.MethodPost, "/api/v1/tenants/"+tenant.ID+"/offboard", `{"stage":"begin"}`)
		default:
			t.Fatalf("unknown fixture action %s", step.Action)
		}
		if rec.Code != step.WantStatus {
			t.Fatalf("step %d %s: status %d body %s, want %d", i, step.Action, rec.Code, rec.Body.String(), step.WantStatus)
		}
		if rec.Code == http.StatusPreconditionFailed {
			assertError(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
		} else if view := decodeView(t, rec); view.State != step.WantState {
			t.Fatalf("step %d %s: state %s, want %s", i, step.Action, view.State, step.WantState)
		}
		var state string
		if err := fx.admin.QueryRow("SELECT state FROM tenants WHERE id=$1", tenant.ID).Scan(&state); err != nil || state != step.WantState {
			t.Fatalf("step %d: persisted state %s (%v), want %s", i, state, err, step.WantState)
		}
	}

	// Stored usage events are PlatformCloudEventV1 with only {tenant_id,dimension,count,window};
	// the P0 outbox redacts the tenant_id data value, the tenantid extension stays canonical.
	rows, err := fx.admin.Query("SELECT payload::text FROM outbox_events WHERE tenant_id=$1 AND event_type LIKE 'platform.usage.%'", tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			t.Fatal(err)
		}
		event, err := contracts.ParseCloudEventJSON([]byte(payload))
		if err != nil || event.Tenantid != tenant.ID {
			t.Fatalf("stored usage event invalid: %v %s", err, payload)
		}
		if err := metering.ValidateUsageEvent(event); err != nil {
			t.Fatalf("stored usage event: %v %s", err, payload)
		}
		for _, forbidden := range []string{"price", "cost", "amount", "currency"} {
			if strings.Contains(strings.ToLower(payload), forbidden) {
				t.Fatalf("stored usage event carries %s: %s", forbidden, payload)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Cross-tenant lifecycle calls are indistinguishable from absent tenants.
	other := onboard(t, fx, "other-tenant")
	foreign := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("foreign")), http.MethodPost, "/api/v1/tenants/"+other.ID+"/suspend", "")
	absent := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("absent")), http.MethodPost, "/api/v1/tenants/"+absentTenant+"/suspend", "")
	assertError(t, foreign, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	assertError(t, absent, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	if strings.Contains(foreign.Body.String(), other.ID) || foreign.Body.String()[:strings.Index(foreign.Body.String(), "request_id")] != absent.Body.String()[:strings.Index(absent.Body.String(), "request_id")] {
		t.Fatalf("foreign %s differs from absent %s", foreign.Body.String(), absent.Body.String())
	}
	var otherState string
	if err := fx.admin.QueryRow("SELECT state FROM tenants WHERE id=$1", other.ID).Scan(&otherState); err != nil || otherState != "active" {
		t.Fatalf("foreign suspend changed other tenant: %s %v", otherState, err)
	}
	// Reusing an idempotency key for a different lifecycle action conflicts.
	reused := nextKey("reuse")
	if rec := serve(t, fx.handler, actorCtx(t, other.ID, "admin", reused), http.MethodPost, "/api/v1/tenants/"+other.ID+"/suspend", ""); rec.Code != http.StatusOK {
		t.Fatalf("suspend other = %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(t, fx.handler, actorCtx(t, other.ID, "admin", reused), http.MethodPost, "/api/v1/tenants/"+other.ID+"/suspend", ""); rec.Code != http.StatusOK || decodeView(t, rec).State != "suspended" {
		t.Fatalf("suspend replay = %d %s", rec.Code, rec.Body.String())
	}
	assertError(t, serve(t, fx.handler, actorCtx(t, other.ID, "admin", reused), http.MethodPost, "/api/v1/tenants/"+other.ID+"/resume", ""), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	assertError(t, serve(t, fx.handler, actorCtx(t, other.ID, "operator", nextKey("rbac")), http.MethodPost, "/api/v1/tenants/"+other.ID+"/resume", ""), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
}

func TestLegalHoldBlocksOffboardEndToEnd(t *testing.T) {
	fx := mustLifecycleFixture(t)
	tenant := onboard(t, fx, "legal-hold")
	path := "/api/v1/tenants/" + tenant.ID
	hold := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("hold")), http.MethodPost, path+"/legal-hold", `{"held":true,"reason":"Litigation matter 2026-17"}`)
	if hold.Code != http.StatusOK {
		t.Fatalf("hold = %d %s", hold.Code, hold.Body.String())
	}
	held := decodeView(t, hold)
	if !held.LegalHold.Held || held.LegalHold.Reason != "Litigation matter 2026-17" || held.LegalHold.HeldAt == nil || held.LegalHold.ActorID != lcPrincipal {
		t.Fatalf("legal hold view = %+v", held.LegalHold)
	}
	assertError(t, serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("hold-again")), http.MethodPost, path+"/legal-hold", `{"held":true,"reason":"again"}`), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	auditBefore := auditCount(t, fx, tenant.ID)
	blocked := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("offboard-held")), http.MethodPost, path+"/offboard", `{"stage":"begin"}`)
	assertError(t, blocked, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if !strings.Contains(blocked.Body.String(), "legal hold") || strings.Contains(blocked.Body.String(), "Litigation") {
		t.Fatalf("blocked offboard message = %s", blocked.Body.String())
	}
	var state string
	if err := fx.admin.QueryRow("SELECT state FROM tenants WHERE id=$1", tenant.ID).Scan(&state); err != nil || state != "active" {
		t.Fatalf("held offboard changed state to %s: %v", state, err)
	}
	var denied int
	if err := fx.admin.QueryRow("SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='tenant.offboard' AND outcome='denied'", tenant.ID).Scan(&denied); err != nil || denied != 1 {
		t.Fatalf("denied offboard audit rows = %d: %v", denied, err)
	}
	if got := auditCount(t, fx, tenant.ID); got != auditBefore+1 {
		t.Fatalf("audit rows %d -> %d, want exactly one denial row", auditBefore, got)
	}
	// Defense in depth: even a raw app-role UPDATE cannot offboard a held tenant.
	err := withTenantTx(fx.app, tenant.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE tenants SET state='offboarding' WHERE id=$1", tenant.ID)
		return err
	})
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("raw held offboard UPDATE = %v, want 23514", err)
	}
	err = withTenantTx(fx.app, tenant.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE tenants SET state='offboarded' WHERE id=$1", tenant.ID)
		return err
	})
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("raw illegal active->offboarded UPDATE = %v, want 23514", err)
	}
	// Suspend is not destructive and remains available under hold.
	if rec := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("suspend-held")), http.MethodPost, path+"/suspend", ""); rec.Code != http.StatusOK {
		t.Fatalf("suspend under hold = %d %s", rec.Code, rec.Body.String())
	}
	release := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("release")), http.MethodPost, path+"/legal-hold", `{"held":false}`)
	if release.Code != http.StatusOK || decodeView(t, release).LegalHold.Held {
		t.Fatalf("release = %d %s", release.Code, release.Body.String())
	}
	begin := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("offboard-begin")), http.MethodPost, path+"/offboard", `{"stage":"begin"}`)
	if begin.Code != http.StatusOK || decodeView(t, begin).State != "offboarding" {
		t.Fatalf("offboard begin = %d %s", begin.Code, begin.Body.String())
	}
	// A hold placed during offboarding blocks completion.
	if rec := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("hold-2")), http.MethodPost, path+"/legal-hold", `{"held":true,"reason":"Regulator request"}`); rec.Code != http.StatusOK {
		t.Fatalf("hold during offboarding = %d %s", rec.Code, rec.Body.String())
	}
	assertError(t, serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("complete-held")), http.MethodPost, path+"/offboard", `{"stage":"complete"}`), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if rec := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("release-2")), http.MethodPost, path+"/legal-hold", `{"held":false}`); rec.Code != http.StatusOK {
		t.Fatalf("release 2 = %d %s", rec.Code, rec.Body.String())
	}
	complete := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("complete")), http.MethodPost, path+"/offboard", `{"stage":"complete"}`)
	if complete.Code != http.StatusOK || decodeView(t, complete).State != "offboarded" {
		t.Fatalf("offboard complete = %d %s", complete.Code, complete.Body.String())
	}
	// Offboarded is terminal, retains data, and never deletes audit rows.
	assertError(t, serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("resume-off")), http.MethodPost, path+"/resume", ""), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if rec := serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", nextKey("hold-off")), http.MethodPost, path+"/legal-hold", `{"held":true,"reason":"Post-offboard retention"}`); rec.Code != http.StatusOK {
		t.Fatalf("hold on offboarded tenant = %d %s", rec.Code, rec.Body.String())
	}
	get := serve(t, fx.handler, actorCtx(t, tenant.ID, "auditor", ""), http.MethodGet, path+"/lifecycle", "")
	if get.Code != http.StatusForbidden {
		t.Fatalf("non-admin lifecycle read = %d", get.Code)
	}
	get = serve(t, fx.handler, actorCtx(t, tenant.ID, "admin", ""), http.MethodGet, path+"/lifecycle", "")
	if view := decodeView(t, get); get.Code != http.StatusOK || view.State != "offboarded" || !view.LegalHold.Held {
		t.Fatalf("lifecycle read = %d %s", get.Code, get.Body.String())
	}
	if got := auditCount(t, fx, tenant.ID); got < auditBefore+8 {
		t.Fatalf("audit rows after offboard = %d, want append-only growth from %d", got, auditBefore)
	}
	assertAuditChain(t, fx, tenant.ID)
	for _, table := range []string{"audit_events", "tenants", "organizations", "outbox_events"} {
		var canDelete bool
		if err := fx.admin.QueryRow("SELECT has_table_privilege('tenancy_app', $1, 'DELETE')", table).Scan(&canDelete); err != nil || canDelete {
			t.Fatalf("app role can DELETE %s: %v", table, err)
		}
	}
	// Every lifecycle mutation committed audit then outbox in one transaction.
	var events int
	if err := fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type LIKE 'platform.tenant.%'", tenant.ID).Scan(&events); err != nil || events != 9 {
		t.Fatalf("lifecycle events = %d: %v", events, err)
	}
	var unsafe int
	if err := fx.admin.QueryRow("SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND payload_redacted::text ~* '(Litigation|Regulator|Post-offboard)'", tenant.ID).Scan(&unsafe); err != nil || unsafe != 0 {
		t.Fatalf("legal hold reason leaked into audit payloads: %d %v", unsafe, err)
	}
	var provisioned int
	if err := fx.admin.QueryRow("SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND event_type='platform.tenant.provisioned' AND aggregate_id=$2", operatorTenant, tenant.ID).Scan(&provisioned); err != nil || provisioned != 1 {
		t.Fatalf("operator provisioned events = %d: %v", provisioned, err)
	}
}

func auditCount(t *testing.T, fx *lifecycleFixture, tenant string) int {
	t.Helper()
	var count int
	if err := fx.admin.QueryRow("SELECT count(*) FROM audit_events WHERE tenant_id=$1", tenant).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func assertAuditChain(t *testing.T, fx *lifecycleFixture, tenant string) {
	t.Helper()
	rows, err := fx.admin.Query("SELECT previous_hash, event_hash FROM audit_events WHERE tenant_id=$1 ORDER BY sequence", tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	previous := strings.Repeat("0", 64)
	for rows.Next() {
		var prev, hash string
		if err := rows.Scan(&prev, &hash); err != nil {
			t.Fatal(err)
		}
		if prev != previous {
			t.Fatalf("audit chain broken: %s != %s", prev, previous)
		}
		previous = hash
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func withTenantTx(db *sql.DB, tenant string, run func(*sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
		return err
	}
	if err = run(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// runStarter is the reference admission pattern for AgentRun/EvaluationRun/ingest owners:
// the lifecycle gate and the usage metering event share the run's own transaction.
func runStarter(fx *lifecycleFixture) http.Handler {
	dims := map[string]metering.Dimension{"agent_run": metering.DimensionGateway, "evaluation_run": metering.DimensionEval, "ingest": metering.DimensionIngest}
	recorder := metering.Journal{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /runs/{kind}", func(w http.ResponseWriter, r *http.Request) {
		kind := tenancy.WorkKind(r.PathValue("kind"))
		actor, _ := tenancy.LifecycleActorFrom(r.Context())
		tx, err := fx.app.BeginTx(r.Context(), nil)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback()
		if err = tenancy.BindTx(r.Context(), tx); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if err = fx.lifecycle.AdmitTx(r.Context(), tx, kind); err != nil {
			tenancy.WriteLifecycleError(w, r, err)
			return
		}
		now := time.Now().UTC()
		usage := metering.Usage{Dimension: dims[string(kind)], Count: 1, WindowStart: now.Truncate(time.Hour), WindowEnd: now.Truncate(time.Hour).Add(time.Hour)}
		meta := metering.Meta{PrincipalID: actor.PrincipalID, RequestID: actor.RequestID, TraceID: actor.TraceID, SpanID: actor.SpanID, IdempotencyKey: actor.IdempotencyKey}
		if err = recorder.RecordTx(r.Context(), tx, usage, meta); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if err = tx.Commit(); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	// The HTTP guard rejects before any work for suspended tenants; AdmitTx closes the race.
	return tenancy.RequireActiveTenant(fx.lifecycle, mux)
}

// mustLifecycleFixture starts an isolated database per test; the package's internal
// tests already own TestMain, so cleanup is registered on the test instead.
func mustLifecycleFixture(t *testing.T) *lifecycleFixture {
	t.Helper()
	fx, err := startLifecycleFixture()
	t.Cleanup(func() {
		if fx == nil {
			return
		}
		if fx.app != nil {
			_ = fx.app.Close()
		}
		if fx.admin != nil {
			_ = fx.admin.Close()
		}
		if fx.container != nil {
			_ = fx.container.Terminate(context.Background())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return fx
}

func startLifecycleFixture() (*lifecycleFixture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password := randomSecret()
	appPassword := randomSecret()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: lcPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "lifecycle"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if err != nil {
		return nil, err
	}
	fx := &lifecycleFixture{container: container}
	host, err := container.Host(ctx)
	if err != nil {
		return fx, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return fx, err
	}
	dsn := func(user, pass string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, port.Port()), Path: "/lifecycle", RawQuery: "sslmode=disable"}
		return u.String()
	}
	if fx.admin, err = sql.Open("postgres", dsn("postgres", password)); err != nil {
		return fx, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if err = fx.admin.PingContext(ctx); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	// The real embedded migration chain, including the tenant lifecycle migration.
	if err = (migrate.Runner{DB: fx.admin, LockTimeout: 10 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = fx.admin.Exec("GRANT CONNECT ON DATABASE lifecycle TO tenancy_app"); err != nil {
		return fx, err
	}
	if fx.app, err = sql.Open("postgres", dsn("tenancy_app", appPassword)); err != nil {
		return fx, err
	}
	if err = fx.app.PingContext(ctx); err != nil {
		return fx, err
	}
	store, err := tenancy.NewPostgres(fx.app, tenancy.TopologyPooled)
	if err != nil {
		return fx, err
	}
	fx.lifecycle = tenancy.NewLifecycle(fx.app, store, metering.Journal{})
	fx.handler = tenancy.NewLifecycleHandler(fx.lifecycle)
	fx.runs = runStarter(fx)
	return fx, nil
}

func randomSecret() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
