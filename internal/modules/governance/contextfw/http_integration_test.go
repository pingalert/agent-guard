//go:build integration

package contextfw

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const postgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"

const (
	tenantA   = "01999999-0000-7000-8000-000000000001"
	tenantB   = "01999999-0000-7000-8000-000000000002"
	requestID = "01999999-0000-7000-8000-0000000000b1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
	admin     = "01999999-0000-7000-8000-0000000000c9"
	agentA1   = "01999999-0000-7000-8000-0000000000a1"
	sourceD1  = "01999999-0000-7000-8000-0000000000d1"
	missingSr = "01999999-0000-7000-8000-0000000000dd"
)

var clock = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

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

type env struct {
	svc     *Service
	handler http.Handler
}

func newEnv(t *testing.T, db *sql.DB, packOn bool) *env {
	t.Helper()
	svc := NewService(db, WithPack(func(context.Context) bool { return packOn }), WithClock(func() time.Time { return clock }))
	return &env{svc: svc, handler: NewHandler(svc)}
}

func actorCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "staging"})
}

func (e *env) call(t *testing.T, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader).WithContext(ctx)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func aclPath(source string) string { return "/v1/context/sources/" + source + "/acl" }

func fixtureACLBody(t *testing.T) map[string]any {
	t.Helper()
	fx := loadACLFixture(t)
	return map[string]any{"allow_principals": fx.ACL.AllowPrincipals, "allow_purposes": fx.ACL.AllowPurposes,
		"max_classification": fx.ACL.MaxClassification, "allow_regions": fx.ACL.AllowRegions}
}

// requestBody renders a fixture case request as the public POST body (tenant and key are
// never in the body).
func requestBody(t *testing.T, name string) (map[string]any, string) {
	t.Helper()
	fx := loadACLFixture(t)
	base, _ := json.Marshal(fx.BaseRequest)
	var req RetrievalRequest
	_ = json.Unmarshal(base, &req)
	for _, c := range fx.Cases {
		if c.Name == name {
			if err := json.Unmarshal(c.Override, &req); err != nil {
				t.Fatal(err)
			}
		}
	}
	return map[string]any{"principal": req.Principal, "purpose": req.Purpose, "source_id": req.SourceID, "query_ref": req.QueryRef,
		"classification": req.Classification, "destination": map[string]any{"kind": req.Destination.Kind, "id": req.Destination.ID, "region": req.Destination.Region}}, req.Principal
}

func putFixtureACL(t *testing.T, e *env, tenant, key string) SourceACL {
	t.Helper()
	rec := e.call(t, actorCtx(t, tenant, admin, "admin", key), http.MethodPut, aclPath(sourceD1), fixtureACLBody(t))
	if rec.Code != http.StatusOK {
		t.Fatalf("put acl: %d %s", rec.Code, rec.Body.String())
	}
	var acl SourceACL
	if err := json.Unmarshal(rec.Body.Bytes(), &acl); err != nil {
		t.Fatal(err)
	}
	return acl
}

func errorDetails(t *testing.T, rec *httptest.ResponseRecorder) (string, []string) {
	t.Helper()
	var e struct {
		Code    string   `json:"code"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return e.Code, e.Details
}

func freshDB(t *testing.T) *sql.DB {
	t.Helper()
	fx := mustFixture(t)
	for _, stmt := range []string{"TRUNCATE context_source_acls", "ALTER TABLE context_retrievals DISABLE TRIGGER context_retrievals_guard",
		"DELETE FROM context_retrievals", "ALTER TABLE context_retrievals ENABLE TRIGGER context_retrievals_guard"} {
		if _, err := fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return fx.app
}

func count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := mustFixture(t).admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestContextPackOffReturns404: with agp.context off every route, known or not, is the
// same 404 body as an unknown path, before authentication, and nothing is written.
func TestContextPackOffReturns404(t *testing.T) {
	db := freshDB(t)
	on, off := newEnv(t, db, true), newEnv(t, db, false)
	putFixtureACL(t, on, tenantA, "acl-packoff-seed")
	acls, events := count(t, "SELECT count(*) FROM context_source_acls"), count(t, "SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.context.%'")
	ctx := actorCtx(t, tenantA, admin, "admin", "packoff-1")
	body, _ := requestBody(t, "allowed")
	unknown := off.call(t, ctx, http.MethodGet, "/v1/context/nope", nil)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", unknown.Code)
	}
	cases := []struct {
		ctx          context.Context
		method, path string
		body         any
	}{
		{ctx, http.MethodGet, aclPath(sourceD1), nil},
		{ctx, http.MethodPut, aclPath(sourceD1), fixtureACLBody(t)},
		{ctx, http.MethodPost, "/v1/context/retrievals", body},
		{ctx, http.MethodGet, "/v1/context/retrievals", nil},
		{context.Background(), http.MethodPost, "/v1/context/retrievals", body},
	}
	for _, c := range cases {
		rec := off.call(t, c.ctx, c.method, c.path, c.body)
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() && c.ctx == ctx {
			t.Fatalf("%s %s pack off: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
		if code, _ := errorDetails(t, rec); code != "ERROR_CODE_V1_NOT_FOUND" {
			t.Fatalf("pack off code %s", code)
		}
	}
	if count(t, "SELECT count(*) FROM context_source_acls") != acls || count(t, "SELECT count(*) FROM context_retrievals") != 0 ||
		count(t, "SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.context.%'") != events {
		t.Fatal("pack off wrote state")
	}
	// Pack on, the same GET succeeds: the 404 above was the pack, not a missing row.
	if rec := on.call(t, ctx, http.MethodGet, aclPath(sourceD1), nil); rec.Code != http.StatusOK {
		t.Fatalf("pack on get: %d", rec.Code)
	}
}

// TestRetrievalAuthorizeAllowAndDeny: over the real database, the fixture ACL allows the
// baseline request (201, recorded, audited) and every deny case is 403 with its fixed
// reason in details, recorded as a deny row with its own audit row and event, before any
// chunk could be returned.
func TestRetrievalAuthorizeAllowAndDeny(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)
	acl := putFixtureACL(t, e, tenantA, "acl-authz-1")
	if acl.Version != 1 || acl.PolicyDigest == "" || acl.MaxClassification != "confidential" {
		t.Fatalf("acl view %+v", acl)
	}
	for _, c := range loadACLFixture(t).Cases {
		if c.Expect.Reason == ReasonNotFound || c.Expect.Reason == ReasonDestination || c.Name == "classification_unknown" || c.Name == "classification_missing" {
			continue // 404 and 400 classes are covered by the cross-tenant and validation tests
		}
		t.Run(c.Name, func(t *testing.T) {
			body, principal := requestBody(t, c.Name)
			key := "authz-" + c.Name
			rec := e.call(t, actorCtx(t, tenantA, principal, "admin", key), http.MethodPost, "/v1/context/retrievals", body)
			if c.Expect.Allow {
				if rec.Code != http.StatusCreated {
					t.Fatalf("allow: %d %s", rec.Code, rec.Body.String())
				}
				var r Retrieval
				_ = json.Unmarshal(rec.Body.Bytes(), &r)
				if r.Decision != DecisionAllow || r.PolicyDigest != acl.PolicyDigest || r.MaxClassification != "confidential" || !slices.Equal(r.AllowRegions, []string{"eu-west-1"}) {
					t.Fatalf("allow view %+v", r)
				}
				assertAtomic(t, tenantA, r.ID, "agp.context.retrieval.authorize", key)
				return
			}
			code, details := errorDetails(t, rec)
			if rec.Code != http.StatusForbidden || code != "ERROR_CODE_V1_PERMISSION_DENIED" || !slices.Equal(details, []string{c.Expect.Reason}) {
				t.Fatalf("deny: %d %s", rec.Code, rec.Body.String())
			}
			var id string
			if err := mustFixture(t).admin.QueryRow("SELECT id::text FROM context_retrievals WHERE idempotency_key = $1 AND decision = 'deny' AND reason = $2", key, c.Expect.Reason).Scan(&id); err != nil {
				t.Fatalf("deny not recorded: %v", err)
			}
			assertAtomic(t, tenantA, id, "agp.context.retrieval.authorize", key)
		})
	}
	// The caller may only authorize retrievals for itself (no confused deputy): 403, no row.
	body, _ := requestBody(t, "allowed")
	rec := e.call(t, actorCtx(t, tenantA, admin, "admin", "authz-deputy"), http.MethodPost, "/v1/context/retrievals", body)
	if rec.Code != http.StatusForbidden || count(t, "SELECT count(*) FROM context_retrievals WHERE idempotency_key = 'authz-deputy'") != 0 {
		t.Fatalf("deputy: %d", rec.Code)
	}
}

// TestContextCrossTenantNotFoundByteIdentical: tenant B reading tenant A's ACL or
// authorizing a retrieval from A's source gets the byte-identical 404 of a source that
// does not exist; nothing is recorded for B.
func TestContextCrossTenantNotFoundByteIdentical(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)
	putFixtureACL(t, e, tenantA, "acl-xt-1")
	ctxB := actorCtx(t, tenantB, agentA1, "admin", "xt-1")
	foreign := e.call(t, ctxB, http.MethodGet, aclPath(sourceD1), nil)
	missing := e.call(t, ctxB, http.MethodGet, aclPath(missingSr), nil)
	malformed := e.call(t, ctxB, http.MethodGet, aclPath("not-a-uuid"), nil)
	if foreign.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() || malformed.Body.String() != missing.Body.String() {
		t.Fatalf("GET foreign=%d %s missing=%s", foreign.Code, foreign.Body.String(), missing.Body.String())
	}
	body, _ := requestBody(t, "allowed")
	body["query_ref"] = "tenants/" + tenantB + "/context/queries/q1.json"
	foreignPost := e.call(t, ctxB, http.MethodPost, "/v1/context/retrievals", body)
	body["source_id"] = missingSr
	missingPost := e.call(t, actorCtx(t, tenantB, agentA1, "admin", "xt-2"), http.MethodPost, "/v1/context/retrievals", body)
	if foreignPost.Code != http.StatusNotFound || foreignPost.Body.String() != missingPost.Body.String() || foreignPost.Body.String() != missing.Body.String() {
		t.Fatalf("POST foreign=%d %s missing=%s", foreignPost.Code, foreignPost.Body.String(), missingPost.Body.String())
	}
	if count(t, "SELECT count(*) FROM context_retrievals WHERE tenant_id = $1", tenantB) != 0 {
		t.Fatal("cross-tenant retrieval recorded")
	}
}

// TestContextIdempotencyAndValidation: a true replay returns the original (201 or the
// same 403), the same key with a different body is 409, and missing/null/unknown/
// malformed input is 400, a wrong role 403, no identity 401.
func TestContextIdempotencyAndValidation(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)
	putFixtureACL(t, e, tenantA, "acl-idem-1")
	body, principal := requestBody(t, "allowed")
	ctx := actorCtx(t, tenantA, principal, "admin", "idem-allow")
	first := e.call(t, ctx, http.MethodPost, "/v1/context/retrievals", body)
	again := e.call(t, ctx, http.MethodPost, "/v1/context/retrievals", body)
	if first.Code != http.StatusCreated || again.Code != http.StatusCreated || first.Body.String() != again.Body.String() {
		t.Fatalf("replay: %d %d\n%s\n%s", first.Code, again.Code, first.Body.String(), again.Body.String())
	}
	changed, _ := requestBody(t, "pii_allowed_region")
	if rec := e.call(t, ctx, http.MethodPost, "/v1/context/retrievals", changed); rec.Code != http.StatusConflict {
		t.Fatalf("different body same key: %d", rec.Code)
	}
	denyBody, _ := requestBody(t, "purpose_mismatch")
	denyCtx := actorCtx(t, tenantA, principal, "admin", "idem-deny")
	d1 := e.call(t, denyCtx, http.MethodPost, "/v1/context/retrievals", denyBody)
	d2 := e.call(t, denyCtx, http.MethodPost, "/v1/context/retrievals", denyBody)
	if d1.Code != http.StatusForbidden || d1.Body.String() != d2.Body.String() || count(t, "SELECT count(*) FROM context_retrievals WHERE idempotency_key = 'idem-deny'") != 1 {
		t.Fatalf("deny replay: %d %s / %s", d1.Code, d1.Body.String(), d2.Body.String())
	}
	if count(t, "SELECT count(*) FROM outbox_events WHERE idempotency_key IN ('idem-allow','idem-deny')") != 2 {
		t.Fatal("replay emitted another event")
	}
	// ACL replay and conflict.
	aclCtx := actorCtx(t, tenantA, admin, "admin", "acl-idem-1")
	if rec := e.call(t, aclCtx, http.MethodPut, aclPath(sourceD1), fixtureACLBody(t)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"version":1`) {
		t.Fatalf("acl replay: %d %s", rec.Code, rec.Body.String())
	}
	other := fixtureACLBody(t)
	other["max_classification"] = "internal"
	if rec := e.call(t, aclCtx, http.MethodPut, aclPath(sourceD1), other); rec.Code != http.StatusConflict {
		t.Fatalf("acl different body: %d", rec.Code)
	}
	invalid := map[string]any{
		"missing field":     `{"principal":"` + principal + `","purpose":"support.answer","source_id":"` + sourceD1 + `","classification":["internal"],"destination":{"kind":"model","id":"m","region":"eu-west-1"}}`,
		"null field":        strings.Replace(mustJSON(body), `"purpose":"support.answer"`, `"purpose":null`, 1),
		"unknown field":     strings.Replace(mustJSON(body), `{`, `{"tenant_id":"`+tenantB+`",`, 1),
		"trailing":          mustJSON(body) + `{}`,
		"malformed":         `{"principal":`,
		"bad class":         strings.Replace(mustJSON(body), `["internal"]`, `["restricted"]`, 1),
		"empty class":       strings.Replace(mustJSON(body), `["internal"]`, `[]`, 1),
		"bad destination":   strings.Replace(mustJSON(body), `"model"`, `"webhook"`, 1),
		"foreign query ref": strings.Replace(mustJSON(body), "tenants/"+tenantA, "tenants/"+tenantB, 1),
		"traversal ref":     strings.Replace(mustJSON(body), "context/queries/q1.json", "../../x", 1),
		"bad source":        strings.Replace(mustJSON(body), sourceD1, "nope", 1),
	}
	for name, raw := range invalid {
		rec := e.call(t, actorCtx(t, tenantA, principal, "admin", "inv-"+strings.ReplaceAll(name, " ", "-")), http.MethodPost, "/v1/context/retrievals", raw)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	aclInvalid := map[string]string{
		"missing regions":   `{"allow_principals":["` + agentA1 + `"],"allow_purposes":["support.answer"],"max_classification":"internal"}`,
		"null principals":   `{"allow_principals":null,"allow_purposes":["support.answer"],"max_classification":"internal","allow_regions":[]}`,
		"empty principals":  `{"allow_principals":[],"allow_purposes":["support.answer"],"max_classification":"internal","allow_regions":[]}`,
		"bad max":           `{"allow_principals":["` + agentA1 + `"],"allow_purposes":["support.answer"],"max_classification":"restricted","allow_regions":[]}`,
		"duplicate purpose": `{"allow_principals":["` + agentA1 + `"],"allow_purposes":["a.b","a.b"],"max_classification":"internal","allow_regions":[]}`,
		"bad region":        `{"allow_principals":["` + agentA1 + `"],"allow_purposes":["a.b"],"max_classification":"internal","allow_regions":["EU WEST"]}`,
	}
	for name, raw := range aclInvalid {
		if rec := e.call(t, actorCtx(t, tenantA, admin, "admin", "acl-inv"), http.MethodPut, aclPath(sourceD1), raw); rec.Code != http.StatusBadRequest {
			t.Fatalf("acl %s: %d", name, rec.Code)
		}
	}
	if rec := e.call(t, actorCtx(t, tenantA, admin, "reviewer", "acl-rbac"), http.MethodPut, aclPath(sourceD1), fixtureACLBody(t)); rec.Code != http.StatusForbidden {
		t.Fatalf("reviewer put: %d", rec.Code)
	}
	noActor, _ := tenancy.WithTenant(context.Background(), tenantA)
	if rec := e.call(t, noActor, http.MethodGet, aclPath(sourceD1), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no actor: %d", rec.Code)
	}
	if rec := e.call(t, actorCtx(t, tenantA, admin, "admin", "bad key token=x"), http.MethodPut, aclPath(sourceD1), fixtureACLBody(t)); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsafe key: %d", rec.Code)
	}
}

// TestACLConcurrentUpdatesSerialize: concurrent PUTs with distinct keys on one source are
// serialized (per-source lock): all succeed and the versions are exactly 1..N.
func TestACLConcurrentUpdatesSerialize(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)
	const n = 6
	var wg sync.WaitGroup
	codes := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := e.call(t, actorCtx(t, tenantA, admin, "admin", "acl-race-"+string(rune('a'+i))), http.MethodPut, aclPath(sourceD1), fixtureACLBody(t))
			codes <- rec.Code
		}(i)
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Fatalf("concurrent put: %d", c)
		}
	}
	if v := count(t, "SELECT version FROM context_source_acls WHERE source_id = $1", sourceD1); v != n {
		t.Fatalf("version = %d, want %d", v, n)
	}
	if ev := count(t, "SELECT count(*) FROM outbox_events WHERE event_type = 'agp.context.acl.updated' AND idempotency_key LIKE 'acl-race-%'"); ev != n {
		t.Fatalf("events = %d", ev)
	}
}

// TestRunnerRegistersContextFW: the real per-module runner applies governance 0006; both
// tables force RLS with tenant_id NOT NULL; an unbound session sees nothing; retrieval
// records are immutable for the application role.
func TestRunnerRegistersContextFW(t *testing.T) {
	fx := mustFixture(t)
	versions, err := (migrate.Runner{DB: fx.admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version < 6 {
			t.Fatalf("governance version = %d, want >= 6 (0006_contextfw)", v.Version)
		}
	}
	for _, table := range []string{"context_source_acls", "context_retrievals"} {
		var enabled, forced bool
		var nullable string
		if err = fx.admin.QueryRow(`SELECT c.relrowsecurity, c.relforcerowsecurity, a.is_nullable FROM pg_class c
			JOIN information_schema.columns a ON a.table_name = c.relname AND a.column_name = 'tenant_id' WHERE c.relname = $1`, table).Scan(&enabled, &forced, &nullable); err != nil {
			t.Fatal(err)
		}
		if !enabled || !forced || nullable != "NO" {
			t.Fatalf("%s rls=%t forced=%t nullable=%s", table, enabled, forced, nullable)
		}
	}
	db := freshDB(t)
	e := newEnv(t, db, true)
	putFixtureACL(t, e, tenantA, "acl-runner-1")
	body, principal := requestBody(t, "allowed")
	if rec := e.call(t, actorCtx(t, tenantA, principal, "admin", "runner-1"), http.MethodPost, "/v1/context/retrievals", body); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body.String())
	}
	var visible int
	if err = fx.app.QueryRow("SELECT (SELECT count(*) FROM context_source_acls) + (SELECT count(*) FROM context_retrievals)").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unbound session sees %d rows: %v", visible, err)
	}
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, "UPDATE context_retrievals SET reason = 'x'"); err == nil {
		t.Fatal("retrieval record updated")
	}
}

// TestRecordedRetrievalFixtureMatchesService keeps the exec integration fixture honest:
// replaying internal/exec/contextfw/testdata/pii-disallowed-region.json against the live
// service yields the recorded status, decision fields and JSON keys (the exec side
// replays those recorded responses; it cannot import this module).
func TestRecordedRetrievalFixtureMatchesService(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "exec", "contextfw", "testdata", "pii-disallowed-region.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		ACL   map[string]any `json:"acl"`
		Cases []struct {
			Name      string         `json:"name"`
			Request   map[string]any `json:"request"`
			Authorize struct {
				Status int            `json:"status"`
				Body   map[string]any `json:"body"`
			} `json:"authorize"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	db := freshDB(t)
	e := newEnv(t, db, true)
	aclBody := map[string]any{}
	for k, v := range fx.ACL {
		if k != "source_id" {
			aclBody[k] = v
		}
	}
	rec := e.call(t, actorCtx(t, tenantA, admin, "admin", "fixture-acl"), http.MethodPut, aclPath(fx.ACL["source_id"].(string)), aclBody)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	for _, c := range fx.Cases {
		rec := e.call(t, actorCtx(t, tenantA, c.Request["principal"].(string), "admin", "fixture-"+c.Name), http.MethodPost, "/v1/context/retrievals", c.Request)
		if rec.Code != c.Authorize.Status {
			t.Fatalf("%s: status %d, recorded %d: %s", c.Name, rec.Code, c.Authorize.Status, rec.Body.String())
		}
		var got map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if keys(got) != keys(c.Authorize.Body) {
			t.Fatalf("%s: keys %s, recorded %s", c.Name, keys(got), keys(c.Authorize.Body))
		}
		for _, field := range []string{"decision", "source_id", "purpose", "max_classification", "policy_digest", "code", "message",
			"injection_threshold", "on_injection"} {
			if mustJSON(got[field]) != mustJSON(c.Authorize.Body[field]) {
				t.Fatalf("%s: %s = %v, recorded %v", c.Name, field, got[field], c.Authorize.Body[field])
			}
		}
		for _, field := range []string{"classification", "destination", "allow_regions", "details"} {
			if mustJSON(got[field]) != mustJSON(c.Authorize.Body[field]) {
				t.Fatalf("%s: %s = %v, recorded %v", c.Name, field, got[field], c.Authorize.Body[field])
			}
		}
	}
}

func keys(m map[string]any) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// assertAtomic proves the resource row, audit row and outbox event share one
// transaction, one event per key, and a redacted payload bound to its envelope.
func assertAtomic(t *testing.T, tenant, id, action, key string) {
	t.Helper()
	fx := mustFixture(t)
	var rowXmin, auditXmin, outboxXmin, payload string
	err := fx.admin.QueryRow(`SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text
		FROM context_retrievals r
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = $3
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = $2 AND a.xmin = o.xmin
		WHERE r.id = $1`, id, action, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload)
	if err != nil {
		t.Fatalf("%s atomicity lookup: %v", action, err)
	}
	if rowXmin != auditXmin || rowXmin != outboxXmin || count(t, "SELECT count(*) FROM outbox_events WHERE idempotency_key = $1", key) != 1 {
		t.Fatalf("transaction split row=%s audit=%s outbox=%s", rowXmin, auditXmin, outboxXmin)
	}
	for _, leak := range []string{tenant, sourceD1, agentA1, "q1.json"} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload not redacted: %s", payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") {
		t.Fatalf("audit payload not bound: %s", payload)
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

// startFixture builds the schema with the real embedded per-module runner, then connects
// as the non-superuser, non-BYPASSRLS application role.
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
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{Image: postgresImage, ExposedPorts: []string{"5432/tcp"}, Env: map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "contextfw"}, WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second)}, Started: true})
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
	adminDB, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "postgres", password, "contextfw"))
	if err != nil {
		return fx, err
	}
	fx.admin = adminDB
	deadline := time.Now().Add(20 * time.Second)
	for {
		err = adminDB.PingContext(ctx)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fx, err
	}
	if err = (migrate.Runner{DB: adminDB, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		return fx, err
	}
	if _, err = adminDB.Exec("ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword)); err != nil {
		return fx, err
	}
	if _, err = adminDB.Exec("GRANT CONNECT ON DATABASE contextfw TO tenancy_app"); err != nil {
		return fx, err
	}
	app, err := sql.Open("postgres", postgresDSN(host, mapped.Port(), "tenancy_app", appPassword, "contextfw"))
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
