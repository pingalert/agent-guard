//go:build integration

package contextfw

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// IFC control plane against Postgres 18.6 with the real embedded
// migration runner (0009_taint_ifc) and the non-BYPASSRLS application role. Reuses the
// hook fixture in http_integration_test.go (same package, same build tag).

type ifcEnv struct{ handler http.Handler }

func newIFCEnv(t *testing.T, packOn bool) *ifcEnv {
	t.Helper()
	db := freshIFCDB(t)
	svc := NewService(db, WithPack(func(context.Context) bool { return packOn }))
	return &ifcEnv{handler: NewIFCHandler(svc)}
}

func (e *ifcEnv) call(ctx context.Context, method, path string, body any) (int, string) {
	raw, _ := json.Marshal(body)
	if s, ok := body.(string); ok {
		raw = []byte(s)
	}
	rec := ifcCall(e.handler, ctx, method, path, string(raw))
	return rec.Code, rec.Body.String()
}

func freshIFCDB(t *testing.T) *sql.DB {
	t.Helper()
	fx := mustFixture(t)
	for _, stmt := range []string{"TRUNCATE taint_destinations", "ALTER TABLE taint_flow_decisions DISABLE TRIGGER taint_flow_decisions_guard",
		"DELETE FROM taint_flow_decisions", "ALTER TABLE taint_flow_decisions ENABLE TRIGGER taint_flow_decisions_guard"} {
		if _, err := fx.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return fx.app
}

func register(t *testing.T, e *ifcEnv, tenant, key, kind, id, visibility string) RegisteredDestination {
	t.Helper()
	code, body := e.call(actorCtx(t, tenant, admin, "admin", key), http.MethodPut, "/v1/context/destinations",
		map[string]string{"kind": kind, "id": id, "visibility": visibility})
	if code != http.StatusOK {
		t.Fatalf("register %s: %d %s", id, code, body)
	}
	var d RegisteredDestination
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func flowBody(kind, id, region string, classification, labels []string) map[string]any {
	return map[string]any{"destination": map[string]any{"kind": kind, "id": id, "region": region}, "classification": classification, "taint": labels}
}

func denyReason(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Code    string   `json:"code"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Code != "ERROR_CODE_V1_PERMISSION_DENIED" || len(e.Details) != 1 {
		t.Fatalf("deny body %s", body)
	}
	return e.Details[0]
}

// assertFlowAtomic: the decision row, its audit row and its outbox event share one
// transaction, one event per key, and the payload is redacted and bound.
func assertFlowAtomic(t *testing.T, tenant, key, wantEvent string) string {
	t.Helper()
	fx := mustFixture(t)
	var rowXmin, auditXmin, outboxXmin, payload, eventType, decision string
	err := fx.admin.QueryRow(`SELECT r.xmin::text, a.xmin::text, o.xmin::text, a.payload_redacted::text, o.event_type, r.decision
		FROM taint_flow_decisions r
		JOIN outbox_events o ON o.tenant_id = r.tenant_id AND o.idempotency_key = r.idempotency_key
		JOIN audit_events a ON a.tenant_id = r.tenant_id AND a.action = 'agp.context.flow.decide' AND a.xmin = o.xmin
		WHERE r.tenant_id = $1 AND r.idempotency_key = $2`, tenant, key).Scan(&rowXmin, &auditXmin, &outboxXmin, &payload, &eventType, &decision)
	if err != nil {
		t.Fatalf("atomicity lookup %s: %v", key, err)
	}
	if rowXmin != auditXmin || rowXmin != outboxXmin || eventType != wantEvent || count(t, "SELECT count(*) FROM outbox_events WHERE idempotency_key = $1", key) != 1 {
		t.Fatalf("transaction split row=%s audit=%s outbox=%s event=%s", rowXmin, auditXmin, outboxXmin, eventType)
	}
	for _, leak := range []string{tenant, admin, "public-llm/gpt-x", "tenant-llm/local", "FIXTURE-SECRET"} {
		if strings.Contains(payload, leak) {
			t.Fatalf("audit payload not redacted (%s): %s", leak, payload)
		}
	}
	if !strings.Contains(payload, "envelope_sha256") || !strings.Contains(payload, "request_sha256") || !strings.Contains(payload, "destination_ref") {
		t.Fatalf("audit payload not bound: %s", payload)
	}
	return decision
}

// TestIFCFlowDecisionRecordsAuditAndOutbox: SECRET to a registered public model is a
// recorded 403 secret_to_public; pii to public is pii_to_public; confidential to public
// and SECRET to private are 201 allows; an unregistered destination and a visibility
// hint that disagrees with the registry are recorded denies. Every decision row commits
// with its audit row and event in one transaction.
func TestIFCFlowDecisionRecordsAuditAndOutbox(t *testing.T) {
	e := newIFCEnv(t, true)
	pub := register(t, e, tenantA, "ifc-reg-pub", "model", "public-llm/gpt-x", "public")
	register(t, e, tenantA, "ifc-reg-priv", "model", "tenant-llm/local", "private")
	if pub.Version != 1 || pub.Visibility != "public" {
		t.Fatalf("registered %+v", pub)
	}
	cases := []struct {
		key, id, region, visibility string
		classification, labels      []string
		status                      int
		reason                      string
	}{
		{"ifc-flow-sec-public", "public-llm/gpt-x", "us-east-1", "", []string{"public", "secret"}, []string{"pii", "retrieved"}, 403, "secret_to_public"},
		{"ifc-flow-pii-public", "public-llm/gpt-x", "us-east-1", "", []string{"internal"}, []string{"PII"}, 403, "pii_to_public"},
		{"ifc-flow-conf-public", "public-llm/gpt-x", "us-east-1", "", []string{"confidential"}, []string{"retrieved"}, 201, ""},
		{"ifc-flow-sec-private", "tenant-llm/local", "eu-west-1", "private", []string{"secret"}, []string{"pii"}, 201, ""},
		{"ifc-flow-unregistered", "never-registered", "us-east-1", "", []string{"public"}, []string{}, 403, "destination_unknown"},
		{"ifc-flow-hint-mismatch", "public-llm/gpt-x", "us-east-1", "private", []string{"public"}, []string{}, 403, "visibility_mismatch"},
	}
	for _, c := range cases {
		body := flowBody("model", c.id, c.region, c.classification, c.labels)
		if c.visibility != "" {
			body["destination"].(map[string]any)["visibility"] = c.visibility
		}
		code, resp := e.call(actorCtx(t, tenantA, admin, "admin", c.key), http.MethodPost, "/v1/context/flow-decisions", body)
		if code != c.status {
			t.Fatalf("%s: %d %s", c.key, code, resp)
		}
		wantEvent := "agp.context.flow.allowed"
		if c.status == 403 {
			wantEvent = "agp.context.flow.denied"
			if got := denyReason(t, resp); got != c.reason {
				t.Fatalf("%s: reason %s want %s", c.key, got, c.reason)
			}
		} else {
			var d FlowDecision
			if err := json.Unmarshal([]byte(resp), &d); err != nil || d.Decision != "allow" || d.Reason != "" || d.DestinationVersion != 1 {
				t.Fatalf("%s: %s", c.key, resp)
			}
		}
		if got := assertFlowAtomic(t, tenantA, c.key, wantEvent); (got == "deny") != (c.status == 403) {
			t.Fatalf("%s recorded %s", c.key, got)
		}
	}
	var level, labels string
	if err := mustFixture(t).admin.QueryRow(`SELECT level, array_to_string(labels, ',') FROM taint_flow_decisions WHERE idempotency_key = 'ifc-flow-sec-public'`).Scan(&level, &labels); err != nil || level != "secret" || labels != "pii,retrieved" {
		t.Fatalf("recorded taint %s %s %v", level, labels, err)
	}
	// Flow decisions are immutable evidence, even for the owner role.
	if _, err := mustFixture(t).admin.Exec(`UPDATE taint_flow_decisions SET decision = 'allow', reason = '' WHERE idempotency_key = 'ifc-flow-sec-public'`); err == nil {
		t.Fatal("flow decision was updated")
	}
	// Re-registering bumps the version (compare-and-set) and the next decision uses it.
	if d := register(t, e, tenantA, "ifc-reg-pub-2", "model", "public-llm/gpt-x", "private"); d.Version != 2 || d.Visibility != "private" {
		t.Fatalf("re-register %+v", d)
	}
	code, resp := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-flow-after-reregister"), http.MethodPost, "/v1/context/flow-decisions",
		flowBody("model", "public-llm/gpt-x", "us-east-1", []string{"secret"}, []string{}))
	if code != 201 || !strings.Contains(resp, `"destination_version":2`) {
		t.Fatalf("after re-register: %d %s", code, resp)
	}
}

// TestIFCCrossTenantIdempotencyAndPackOff: a destination registered in tenant A is
// unknown to tenant B, byte-identical to one never registered; a true replay returns the
// original decision (201 or the same 403) and the same key with a different body is 409;
// pack off is the same 404 as an unknown path and writes nothing.
func TestIFCCrossTenantIdempotencyAndPackOff(t *testing.T) {
	e := newIFCEnv(t, true)
	register(t, e, tenantA, "ifc-xt-reg", "model", "public-llm/gpt-x", "private")
	ctxB := func(key string) context.Context { return actorCtx(t, tenantB, admin, "admin", key) }
	foreignCode, foreign := e.call(ctxB("ifc-xt-1"), http.MethodPost, "/v1/context/flow-decisions", flowBody("model", "public-llm/gpt-x", "us-east-1", []string{"public"}, []string{}))
	missingCode, missing := e.call(ctxB("ifc-xt-2"), http.MethodPost, "/v1/context/flow-decisions", flowBody("model", "never-registered", "us-east-1", []string{"public"}, []string{}))
	if foreignCode != 403 || foreign != missing || missingCode != 403 || denyReason(t, foreign) != "destination_unknown" {
		t.Fatalf("cross-tenant %d %s vs %d %s", foreignCode, foreign, missingCode, missing)
	}
	if count(t, "SELECT count(*) FROM taint_destinations WHERE tenant_id = $1", tenantB) != 0 {
		t.Fatal("tenant B sees a destination")
	}

	body := flowBody("model", "public-llm/gpt-x", "us-east-1", []string{"secret"}, []string{"pii"})
	c1, r1 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-idem-allow"), http.MethodPost, "/v1/context/flow-decisions", body)
	c2, r2 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-idem-allow"), http.MethodPost, "/v1/context/flow-decisions", body)
	if c1 != 201 || c2 != 201 || r1 != r2 {
		t.Fatalf("replay allow: %d %d\n%s\n%s", c1, c2, r1, r2)
	}
	changed := flowBody("model", "public-llm/gpt-x", "us-east-1", []string{"public"}, []string{"pii"})
	if code, _ := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-idem-allow"), http.MethodPost, "/v1/context/flow-decisions", changed); code != 409 {
		t.Fatalf("different body same key: %d", code)
	}
	register(t, e, tenantA, "ifc-xt-reg-2", "model", "public-llm/gpt-x", "public")
	d1, b1 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-idem-deny"), http.MethodPost, "/v1/context/flow-decisions", body)
	d2, b2 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-idem-deny"), http.MethodPost, "/v1/context/flow-decisions", body)
	if d1 != 403 || d2 != 403 || b1 != b2 || denyReason(t, b1) != "secret_to_public" {
		t.Fatalf("replay deny: %d %d %s %s", d1, d2, b1, b2)
	}
	if count(t, "SELECT count(*) FROM taint_flow_decisions WHERE idempotency_key IN ('ifc-idem-allow','ifc-idem-deny')") != 2 {
		t.Fatal("replay wrote a second decision")
	}
	// Destination registration replay and conflict.
	dest := map[string]string{"kind": "tool", "id": "search", "visibility": "public"}
	p1, q1 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-reg-idem"), http.MethodPut, "/v1/context/destinations", dest)
	p2, q2 := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-reg-idem"), http.MethodPut, "/v1/context/destinations", dest)
	if p1 != 200 || p2 != 200 || q1 != q2 {
		t.Fatalf("register replay: %d %d %s %s", p1, p2, q1, q2)
	}
	dest["visibility"] = "private"
	if code, _ := e.call(actorCtx(t, tenantA, admin, "admin", "ifc-reg-idem"), http.MethodPut, "/v1/context/destinations", dest); code != 409 {
		t.Fatalf("register different body same key: %d", code)
	}

	// Pack off: the same 404 as an unknown path, nothing written.
	off := &ifcEnv{handler: NewIFCHandler(NewService(mustFixture(t).app, WithPack(func(context.Context) bool { return false })))}
	decisions, events := count(t, "SELECT count(*) FROM taint_flow_decisions"), count(t, "SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.context.%'")
	_, unknown := off.call(actorCtx(t, tenantA, admin, "admin", "ifc-off-0"), http.MethodGet, "/v1/context/nope", nil)
	for i, r := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/v1/context/flow-decisions", body},
		{http.MethodPost, "/v1/context/flow-decisions?x=1", `{"bad":`},
		{http.MethodPut, "/v1/context/destinations", dest},
	} {
		code, resp := off.call(actorCtx(t, tenantA, admin, "admin", fmt.Sprintf("ifc-off-%d", i+1)), r.method, r.path, r.body)
		if code != 404 || resp != unknown {
			t.Fatalf("pack off %s %s: %d %s", r.method, r.path, code, resp)
		}
	}
	if count(t, "SELECT count(*) FROM taint_flow_decisions") != decisions || count(t, "SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.context.%'") != events {
		t.Fatal("pack off wrote")
	}
}

// TestIFCConcurrentRegistrationsSerialize: concurrent re-registrations of one destination
// (distinct keys) serialize on the advisory lock plus version compare-and-set: versions
// are exactly 1..N with no lost update.
func TestIFCConcurrentRegistrationsSerialize(t *testing.T) {
	e := newIFCEnv(t, true)
	const n = 8
	var wg sync.WaitGroup
	versions := make([]int, n)
	errs := make([]string, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			vis := []string{"public", "private"}[i%2]
			code, body := e.call(actorCtx(t, tenantA, admin, "admin", fmt.Sprintf("ifc-race-%d", i)), http.MethodPut, "/v1/context/destinations",
				map[string]string{"kind": "model", "id": "raced", "visibility": vis})
			var d RegisteredDestination
			if code != 200 || json.Unmarshal([]byte(body), &d) != nil {
				errs[i] = fmt.Sprintf("%d %s", code, body)
				return
			}
			versions[i] = d.Version
		}(i)
	}
	close(start)
	wg.Wait()
	for _, e := range errs {
		if e != "" {
			t.Fatal(e)
		}
	}
	slices.Sort(versions)
	for i, v := range versions {
		if v != i+1 {
			t.Fatalf("versions %v", versions)
		}
	}
	if count(t, "SELECT version FROM taint_destinations WHERE destination_id = 'raced'") != n {
		t.Fatal("final version lost an update")
	}
}

// TestIFCSchemaForcesRLS: both 0009 tables exist with RLS enabled and forced, and the
// application role cannot read another tenant's rows.
func TestIFCSchemaForcesRLS(t *testing.T) {
	e := newIFCEnv(t, true)
	register(t, e, tenantA, "ifc-rls-reg", "model", "rls-model", "public")
	if n := count(t, `SELECT count(*) FROM pg_class WHERE relname IN ('taint_destinations','taint_flow_decisions') AND relrowsecurity AND relforcerowsecurity`); n != 2 {
		t.Fatalf("forced RLS on %d tables", n)
	}
	var visible int
	err := mustFixture(t).app.QueryRow(`SELECT count(*) FROM taint_destinations`).Scan(&visible)
	if err != nil || visible != 0 {
		t.Fatalf("unbound app role saw %d rows (%v)", visible, err)
	}
}

// TestRecordedFlowFixtureMatchesService: every recorded flow decision in the exec
// fixture (internal/exec/contextfw/testdata/secret-public-model.json) is what the live
// service answers for the same registry and request: same status, same deny reason, same
// allow decision fields.
func TestRecordedFlowFixtureMatchesService(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "exec", "contextfw", "testdata", "secret-public-model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		TenantID     string `json:"tenant_id"`
		Destinations []struct {
			Kind, ID, Visibility string
		} `json:"destinations"`
		Cases []struct {
			Name        string          `json:"name"`
			FlowRequest json.RawMessage `json:"flow_request"`
			Flow        *struct {
				Status int             `json:"status"`
				Body   json.RawMessage `json:"body"`
			} `json:"flow"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	e := newIFCEnv(t, true)
	for i, d := range fx.Destinations {
		register(t, e, fx.TenantID, fmt.Sprintf("ifc-fx-reg-%d", i), d.Kind, d.ID, d.Visibility)
	}
	checked := 0
	for _, c := range fx.Cases {
		if c.Flow == nil {
			continue
		}
		code, body := e.call(actorCtx(t, fx.TenantID, admin, "admin", fmt.Sprintf("ifc-fx-case-%d", checked)), http.MethodPost, "/v1/context/flow-decisions", string(c.FlowRequest))
		if code != c.Flow.Status {
			t.Fatalf("%s: live %d %s, recorded %d", c.Name, code, body, c.Flow.Status)
		}
		if code == 403 {
			if denyReason(t, body) != denyReason(t, string(c.Flow.Body)) {
				t.Fatalf("%s: live %s recorded %s", c.Name, body, c.Flow.Body)
			}
		} else {
			var live, rec map[string]any
			_ = json.Unmarshal([]byte(body), &live)
			_ = json.Unmarshal(c.Flow.Body, &rec)
			for _, k := range []string{"decision", "destination", "visibility", "level", "classification", "taint", "destination_version"} {
				if fmt.Sprint(live[k]) != fmt.Sprint(rec[k]) {
					t.Fatalf("%s: %s live %v recorded %v", c.Name, k, live[k], rec[k])
				}
			}
		}
		checked++
	}
	if checked != 4 {
		t.Fatalf("checked %d recorded flow decisions", checked)
	}
}
