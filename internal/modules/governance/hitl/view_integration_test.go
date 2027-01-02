//go:build integration

package hitl

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// The held-call view against Postgres 18.6 with the real migrations, as tenancy_app (RLS) and as
// the migration owner (RLS bypassed). Only Postgres runs: the view needs no Temporal, Valkey or
// gateway, so a test here starts in well under a minute. Fixtures are inserted as the owner.

const (
	viewTenantA   = "0199c295-0000-7000-8000-0000000a0001"
	viewTenantB   = "0199c295-0000-7000-8000-0000000b0001"
	viewAgentA    = "0199c295-0000-7000-8000-0000000a00a1"
	viewAgentB    = "0199c295-0000-7000-8000-0000000b00b1"
	viewSponsorA  = "0199c295-0000-7000-8000-0000000a005a"
	viewSponsorB  = "0199c295-0000-7000-8000-0000000b005b"
	viewPerson    = "0199c295-0000-7000-8000-0000000a00f7"
	viewApprover  = "0199c295-0000-7000-8000-0000000a00b0"
	viewCoFirst   = "0199c295-0000-7000-8000-0000000a00c1"
	viewCoSecond  = "0199c295-0000-7000-8000-0000000a00c2"
	viewRunA      = "0199c295-0000-7000-8000-0000000ae501"
	viewRunB      = "0199c295-0000-7000-8000-0000000be501"
	viewRunGone   = "0199c295-0000-7000-8000-0000000ae5ff"
	viewDBTimeout = 3 * time.Minute
)

type viewDB struct {
	admin, app *sql.DB
	// appDSN connects as tenancy_app (TestViewListAtLimit counts the queries of its own pool).
	appDSN string
}

// startViewDB starts one Postgres container for the calling test, migrates it and connects as
// the owner and as tenancy_app; t.Cleanup removes it.
func startViewDB(t *testing.T) viewDB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), viewDBTimeout)
	defer cancel()
	password, appPassword := testHex(18), testHex(18)
	pg, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: postgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "hitlview"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if pg != nil {
		t.Cleanup(func() { _ = pg.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	addr, err := hostPort(ctx, pg, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	var db viewDB
	if db.admin, err = sql.Open("postgres", postgresDSN(addr, "postgres", password, "hitlview")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.admin.Close() })
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = db.admin.PingContext(ctx); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: db.admin, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE hitlview TO tenancy_app"} {
		if _, err = db.admin.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	db.appDSN = postgresDSN(addr, "tenancy_app", appPassword, "hitlview")
	if db.app, err = sql.Open("postgres", db.appDSN); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.app.Close() })
	db.seed(t)
	return db
}

// seed gives each tenant one agent (its sponsor), one version and one running run.
func (db viewDB) seed(t *testing.T) {
	t.Helper()
	for _, a := range []struct{ tenant, agent, name, sponsor, run string }{
		{viewTenantA, viewAgentA, "view-agent-a", viewSponsorA, viewRunA},
		{viewTenantB, viewAgentB, "view-agent-b", viewSponsorB, viewRunB},
	} {
		version := newID(t)
		for _, stmt := range []struct {
			query string
			args  []any
		}{
			{`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible,
				created_at, updated_at, idempotency_key) VALUES ($1,$2,$3,'hosted','hosted','enforce','required',$4,true,now(),now(),$5)`,
				[]any{a.agent, a.tenant, a.name, a.sponsor, "view-agent-" + a.agent}},
			{`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
				VALUES ($1,$2,$3,1,$4,$4,now(),$5)`, []any{version, a.tenant, a.agent, "sha256:" + strings.Repeat("c", 64), "view-version-" + a.agent}},
			{`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
				VALUES ($1,$2,$3,'refund','staging','running',now(),$4)`, []any{a.run, a.tenant, version, "view-run-" + a.run}},
		} {
			if _, err := db.admin.Exec(stmt.query, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// viewService is the HITL service over conn with no Temporal (writes start no wait), the
// consequence source high (nil: none) and then extra.
func viewService(conn *sql.DB, high func(context.Context, string, string, int) (bool, error), extra ...Option) *Service {
	opts := []Option{WithPack(func(context.Context) bool { return true }), WithObjects(&nopObjects{}), WithWorkflows(quietWorkflows{}),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))), WithKillGuard(itKillGuard(conn))}
	if high != nil {
		opts = append(opts, WithConsequence(high))
	}
	return NewService(conn, append(opts, extra...)...)
}

// viewGateway is the Tool Gateway's two-approver lookup for approved request v of tenant A, after
// the token is issued as the resume issues it.
func viewGateway(t *testing.T, db viewDB, v ApprovalRequest) string {
	t.Helper()
	if _, err := db.admin.Exec(`UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $2 WHERE id = $1`, v.ID, newID(t)); err != nil {
		t.Fatal(err)
	}
	digest := CallDigest(viewTenantA, v.AgentRunID, v.Capability, v.ToolVersion, v.ArgsSHA256)
	return NewMakerCheckerLookup(db.app).Decision(context.Background(), viewTenantA, digest, v.AgentRunID, v.Capability, v.ToolVersion, v.ArgsSHA256, time.Now())
}

// insertView inserts, as the owner, a pending high-consequence (tool version 1) request of tenant on
// run filed by requester, and returns its id.
func insertView(t *testing.T, db viewDB, tenant, run, requester string) string {
	t.Helper()
	id := newID(t)
	if _, err := db.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,'payments.refund.execute',1,'refund',$4,'staging',$5,$6,40,$7,now(),now() + interval '1 hour',$8,$6)`,
		id, tenant, run, newID(t), "tenants/"+tenant+"/hitl/approvals/"+id+"/invocation.json", strings.Repeat("b", 64), requester,
		"view-insert-"+id); err != nil {
		t.Fatal(err)
	}
	return id
}

// ownerCoApproval records, as the owner, approver's co-approval of request id in tenant for digest.
func ownerCoApproval(t *testing.T, db viewDB, tenant, id, approver, digest string) {
	t.Helper()
	if _, err := db.admin.Exec(`INSERT INTO hitl_approval_co_approvals (tenant_id, approval_id, approver_principal_id, call_digest, decided_at, idempotency_key)
		VALUES ($1,$2,$3,$4,now(),$5)`, tenant, id, approver, digest, "view-co-"+newID(t)); err != nil {
		t.Fatal(err)
	}
}

// viewDigest is the call digest of request id as stored.
func viewDigest(t *testing.T, db viewDB, id string) string {
	t.Helper()
	var tenant, run, capability, args string
	var version int
	if err := db.admin.QueryRow(`SELECT tenant_id::text, agent_run_id::text, capability, tool_version, args_sha256 FROM hitl_approval_requests WHERE id = $1`,
		id).Scan(&tenant, &run, &capability, &version, &args); err != nil {
		t.Fatal(err)
	}
	return CallDigest(tenant, run, capability, version, args)
}

// versionOneIsHigh: tool version 1 is high-consequence, every other version ordinary.
func versionOneIsHigh(_ context.Context, _, _ string, toolVersion int) (bool, error) {
	return toolVersion == 1, nil
}

// viewCreate is a person's create body for run in tenant, with its own arguments and key.
func viewCreate(t *testing.T, tenant, run, refund string, toolVersion int) map[string]any {
	t.Helper()
	body := createFor(t, "PRINCIPAL_TYPE_V1_USER")
	inv := body["invocation"].(map[string]any)
	env := inv["envelope"].(map[string]any)
	env["tenant_id"], env["idempotency_key"] = tenant, "view-"+refund
	env["principal"] = map[string]any{"id": viewPerson, "type": "PRINCIPAL_TYPE_V1_USER"}
	env["labels"] = map[string]any{"team": "support", "agent_run_id": run}
	inv["tool_version"], inv["arguments"] = toolVersion, map[string]any{"refund_id": refund, "amount_minor": 4200}
	return body
}

// rawView decodes a view as raw JSON values, so null and absent stay apart.
func rawView(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var v map[string]json.RawMessage
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v
}

func wantAgent(t *testing.T, where string, v ApprovalRequest, id, name string) {
	t.Helper()
	if id == "" {
		if v.AgentID != nil || v.AgentName != nil {
			t.Fatalf("%s: agent %v %v, want null", where, v.AgentID, v.AgentName)
		}
		return
	}
	if v.AgentID == nil || *v.AgentID != id || v.AgentName == nil || *v.AgentName != name {
		t.Fatalf("%s: agent %v %v, want %s %s", where, v.AgentID, v.AgentName, id, name)
	}
}

// TestViewAgentIsTenantScoped: the view names the agent of the request's run in the request's
// tenant, on create, its replay, get and list. Another tenant's agent never appears: a run id of
// tenant A is refused at create in tenant B, and a tenant B row naming it (as rows filed before the
// run check could) or a run with no row has no agent, read as tenancy_app and also as the owner, for
// whom RLS does not apply (the read's own tenant predicate holds there). Tenant B never sees tenant
// A's co-approvers; the owner read is tied to the request's tenant; an agent reading its own request
// gets no co-approver ids; and the agent is named by its current name, also once soft-deleted.
func TestViewAgentIsTenantScoped(t *testing.T) {
	db := startViewDB(t)
	h := NewHandler(viewService(db.app, versionOneIsHigh))
	createA := viewCreate(t, viewTenantA, viewRunA, "rf_view_a", 1)
	created := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-a"), http.MethodPost, "/v1/approvals", createA)
	wantStatus(t, created, http.StatusCreated, "")
	a := decodeRequest(t, created)
	wantAgent(t, "create in A", a, viewAgentA, "view-agent-a")
	replayed := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-a"), http.MethodPost, "/v1/approvals", createA)
	wantStatus(t, replayed, http.StatusCreated, "")
	again := decodeRequest(t, replayed)
	wantAgent(t, "create replay in A", again, viewAgentA, "view-agent-a")
	if again.ID != a.ID || again.CoApproverPrincipalIDs == nil || len(again.CoApproverPrincipalIDs) != 0 || again.CoApprovalsNeeded != 1 {
		t.Fatalf("create replay in A: id %s co-approvers %v needed %d, want %s, [] and 1", again.ID, again.CoApproverPrincipalIDs, again.CoApprovalsNeeded, a.ID)
	}

	got := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+a.ID, nil)
	wantStatus(t, got, http.StatusOK, "")
	wantAgent(t, "get in A", decodeRequest(t, got), viewAgentA, "view-agent-a")
	list := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals", nil)
	wantStatus(t, list, http.StatusOK, "")
	var items struct {
		Items []ApprovalRequest `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &items); err != nil || len(items.Items) != 1 {
		t.Fatalf("list in A: %v %s", err, list.Body.String())
	}
	wantAgent(t, "list in A", items.Items[0], viewAgentA, "view-agent-a")

	// Tenant B cannot file against tenant A's run.
	refused := serve(t, h, actorCtx(t, viewTenantB, viewPerson, "operator", "view-create-b-on-a"), http.MethodPost, "/v1/approvals",
		viewCreate(t, viewTenantB, viewRunA, "rf_view_b_on_a", 1))
	wantStatus(t, refused, http.StatusPreconditionFailed, "")

	// A tenant B row naming tenant A's run, filed by tenant B's own agent (so that the row has an owner, in tenant B),
	// and one naming a run that has no row anywhere.
	cross, gone := newID(t), newID(t)
	for _, r := range []struct{ id, run, requester string }{{cross, viewRunA, viewAgentB}, {gone, viewRunGone, viewPerson}} {
		if _, err := db.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
			environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
			VALUES ($1,$2,$3,'payments.refund.execute',1,'refund',$4,'staging',$5,$6,40,$7,now(),now() + interval '1 hour',$8,$6)`,
			r.id, viewTenantB, r.run, newID(t), "tenants/"+viewTenantB+"/hitl/approvals/"+r.id+"/invocation.json", strings.Repeat("b", 64), r.requester,
			"view-insert-"+r.id); err != nil {
			t.Fatal(err)
		}
	}
	for _, conn := range []struct {
		name string
		svc  *Service
	}{{"tenancy_app", viewService(db.app, versionOneIsHigh)}, {"owner", viewService(db.admin, versionOneIsHigh)}} {
		for _, id := range []string{cross, gone} {
			v, err := conn.svc.Get(actorCtx(t, viewTenantB, viewApprover, "operator", ""), id)
			if err != nil {
				t.Fatalf("%s: get in B: %v", conn.name, err)
			}
			wantAgent(t, conn.name+": tenant B row on another tenant's or a missing run", v, "", "")
		}
	}
	// RLS: tenancy_app in tenant B lists only tenant B's rows, none with an agent. (The owner bypasses
	// RLS on the request rows themselves, so the list is checked as tenancy_app only.)
	listed, err := viewService(db.app, versionOneIsHigh).List(actorCtx(t, viewTenantB, viewApprover, "operator", ""), "")
	if err != nil || len(listed) != 2 {
		t.Fatalf("list in B: %d rows, %v, want the two tenant B rows", len(listed), err)
	}
	for _, v := range listed {
		if v.ID == a.ID || v.TenantID != viewTenantB {
			t.Fatal("tenant B lists tenant A's request")
		}
		wantAgent(t, "list in B", v, "", "")
	}
	raw := rawView(t, serve(t, h, actorCtx(t, viewTenantB, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+cross, nil).Body.Bytes())
	if string(raw["agent_id"]) != "null" || string(raw["agent_name"]) != "null" {
		t.Fatalf("tenant B row on tenant A's run: agent_id %s agent_name %s, want null", raw["agent_id"], raw["agent_name"])
	}

	// Tenant A's request is co-approved; tenant B neither reads it nor sees its co-approver.
	co := serve(t, h, actorCtx(t, viewTenantA, viewCoFirst, "admin", "view-co-a"), http.MethodPost, "/v1/approvals/"+a.ID+"/co-approve", nil)
	wantStatus(t, co, http.StatusOK, "")
	if v := decodeRequest(t, co); !slices.Equal(v.CoApproverPrincipalIDs, []string{viewCoFirst}) || v.CoApprovalsNeeded != 0 {
		t.Fatalf("co-approve in A: co-approvers %v needed %d, want [%s] and 0", v.CoApproverPrincipalIDs, v.CoApprovalsNeeded, viewCoFirst)
	}
	wantStatus(t, serve(t, h, actorCtx(t, viewTenantB, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+a.ID, nil), http.StatusNotFound, "")
	listB := serve(t, h, actorCtx(t, viewTenantB, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals", nil)
	wantStatus(t, listB, http.StatusOK, "")
	if strings.Contains(listB.Body.String(), viewCoFirst) {
		t.Fatal("tenant B's list holds tenant A's co-approver id")
	}
	for _, v := range decodeList(t, listB) {
		if v.CoApproverPrincipalIDs == nil || len(v.CoApproverPrincipalIDs) != 0 {
			t.Fatalf("tenant B row %s: co-approvers %v, want []", v.ID, v.CoApproverPrincipalIDs)
		}
	}

	// The owner read is tied to the request's tenant: tenant A's sponsor co-approves the tenant B row
	// on tenant A's run, whose requester is tenant B's own agent. Tenant A's agent owns nothing in tenant B, so the
	// co-approval qualifies, also read as the owner (RLS does not apply there).
	ownerCoApproval(t, db, viewTenantB, cross, viewSponsorA, viewDigest(t, db, cross))
	for _, conn := range []struct {
		name string
		svc  *Service
	}{{"tenancy_app", viewService(db.app, versionOneIsHigh)}, {"owner", viewService(db.admin, versionOneIsHigh)}} {
		v, err := conn.svc.Get(actorCtx(t, viewTenantB, viewApprover, "operator", ""), cross)
		if err != nil || !slices.Equal(v.CoApproverPrincipalIDs, []string{viewSponsorA}) || v.CoApprovalsNeeded != 0 {
			t.Fatalf("%s: owner read across tenants: co-approvers %v needed %d (%v), want [%s] and 0", conn.name, v.CoApproverPrincipalIDs,
				v.CoApprovalsNeeded, err, viewSponsorA)
		}
	}

	// An agent reading its own request sees no co-approver ids and keeps the other facts.
	own := insertView(t, db, viewTenantA, viewRunA, viewAgentA)
	ownerCoApproval(t, db, viewTenantA, own, viewCoFirst, viewDigest(t, db, own))
	mine := serve(t, h, filerCtx(t, viewTenantA, viewAgentA, "agent", ""), http.MethodGet, "/v1/approvals/"+own, nil)
	wantStatus(t, mine, http.StatusOK, "")
	agentRaw := rawView(t, mine.Body.Bytes())
	if string(agentRaw["co_approver_principal_ids"]) != "[]" || string(agentRaw["high_consequence"]) != "true" || string(agentRaw["co_approvals_needed"]) != "0" {
		t.Fatalf("agent caller: co_approver_principal_ids %s high_consequence %s co_approvals_needed %s, want [], true and 0",
			agentRaw["co_approver_principal_ids"], agentRaw["high_consequence"], agentRaw["co_approvals_needed"])
	}

	// The agent's current name, also once it is soft-deleted (attribution).
	if _, err := db.admin.Exec(`UPDATE agents SET name = 'view-agent-a-renamed', deleted_at = now() WHERE id = $1`, viewAgentA); err != nil {
		t.Fatal(err)
	}
	renamed := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+a.ID, nil)
	wantStatus(t, renamed, http.StatusOK, "")
	wantAgent(t, "get after rename and soft delete", decodeRequest(t, renamed), viewAgentA, "view-agent-a-renamed")
}

func decodeList(t *testing.T, rec *httptest.ResponseRecorder) []ApprovalRequest {
	t.Helper()
	var out struct {
		Items []ApprovalRequest `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return out.Items
}

// TestCoApproveAnswersTheView: every answer carrying the view has its facts, and what the view says
// is what the Tool Gateway's lookup then decides. A high-consequence call needs one co-approval;
// the co-approve answer lists the co-approver and needs none; after the approval (whose answer is
// the view too) the gateway lookup is approved. An approved request is judged by its recorded
// decider: approved with none or by a co-approver, the view still needs one and the lookup is
// absent; an owner's decision is refused; by a fresh decider after one qualifying co-approval it needs none and the
// lookup is approved. A co-approval for another call digest is not counted, and a co-approver who
// has since become the agent's sponsor no longer counts, in the view and at the gateway. An
// ordinary call needs none, a deny answers the view, and with no consequence source
// high_consequence is null.
func TestCoApproveAnswersTheView(t *testing.T) {
	db := startViewDB(t)
	h := NewHandler(viewService(db.app, versionOneIsHigh))
	create := func(h http.Handler, refund string, toolVersion int) ApprovalRequest {
		t.Helper()
		rec := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-"+refund), http.MethodPost, "/v1/approvals",
			viewCreate(t, viewTenantA, viewRunA, refund, toolVersion))
		wantStatus(t, rec, http.StatusCreated, "")
		return decodeRequest(t, rec)
	}
	post := func(id, action, principal, key string) ApprovalRequest {
		t.Helper()
		rec := serve(t, h, actorCtx(t, viewTenantA, principal, "admin", key), http.MethodPost, "/v1/approvals/"+id+"/"+action, nil)
		wantStatus(t, rec, http.StatusOK, "")
		return decodeRequest(t, rec)
	}
	gateway := func(v ApprovalRequest) string {
		t.Helper()
		return viewGateway(t, db, v)
	}
	wantFacts := func(where string, v ApprovalRequest, high *bool, co []string, needed int) {
		t.Helper()
		wantAgent(t, where, v, viewAgentA, "view-agent-a")
		if (high == nil) != (v.HighConsequence == nil) || (high != nil && *high != *v.HighConsequence) {
			t.Fatalf("%s: high_consequence %v, want %v", where, v.HighConsequence, high)
		}
		if !slices.Equal(v.CoApproverPrincipalIDs, co) || v.CoApprovalsNeeded != needed {
			t.Fatalf("%s: co-approvers %v needed %d, want %v and %d", where, v.CoApproverPrincipalIDs, v.CoApprovalsNeeded, co, needed)
		}
	}
	high, low := true, false

	two := create(h, "rf_view_two", 1)
	wantFacts("create, high", two, &high, []string{}, 1)
	co := post(two.ID, "co-approve", viewCoFirst, "view-co-first")
	wantFacts("co-approve answer", co, &high, []string{viewCoFirst}, 0)
	second := post(two.ID, "co-approve", viewCoSecond, "view-co-second")
	wantFacts("second co-approve answer, oldest first", second, &high, []string{viewCoFirst, viewCoSecond}, 0)
	replayed := post(two.ID, "co-approve", viewCoSecond, "view-co-second")
	wantFacts("co-approve replay answer", replayed, &high, []string{viewCoFirst, viewCoSecond}, 0)
	approved := post(two.ID, "approve", viewApprover, "view-approve-two")
	if approved.State != StateApproved {
		t.Fatalf("approve answer state %s", approved.State)
	}
	wantFacts("approve answer", approved, &high, []string{viewCoFirst, viewCoSecond}, 0)
	wantFacts("approve replay answer", post(two.ID, "approve", viewApprover, "view-approve-two"), &high, []string{viewCoFirst, viewCoSecond}, 0)
	if got := gateway(approved); got != MakerCheckerApproved {
		t.Fatalf("the view needed 0 co-approvals, the gateway lookup says %q", got)
	}

	one := create(h, "rf_view_one", 1)
	alone := post(one.ID, "approve", viewApprover, "view-approve-one")
	wantFacts("approve answer, no co-approval", alone, &high, []string{}, 1)
	if got := gateway(alone); got != MakerCheckerAbsent {
		t.Fatalf("the view needed 1 co-approval, the gateway lookup says %q", got)
	}

	// Approved by its own co-approver: one qualifying approver in all.
	self := create(h, "rf_view_self", 1)
	wantFacts("co-approve answer, before approving it too", post(self.ID, "co-approve", viewCoFirst, "view-co-self"), &high, []string{viewCoFirst}, 0)
	bySelf := post(self.ID, "approve", viewCoFirst, "view-approve-self")
	wantFacts("approve answer, approved by a co-approver", bySelf, &high, []string{viewCoFirst}, 1)
	if got := gateway(bySelf); got != MakerCheckerAbsent {
		t.Fatalf("approved by a co-approver: the view needs 1, the gateway lookup says %q", got)
	}

	// The agent's sponsor (an owner) does not decide it: refused, still pending, and a fresh decider then does.
	byOwner := create(h, "rf_view_owner", 1)
	post(byOwner.ID, "co-approve", viewCoFirst, "view-co-owner")
	refused := serve(t, h, actorCtx(t, viewTenantA, viewSponsorA, "admin", "view-approve-owner"), http.MethodPost, "/v1/approvals/"+byOwner.ID+"/approve", nil)
	wantStatus(t, refused, http.StatusForbidden, "")
	if !strings.Contains(refused.Body.String(), "reason="+ReasonApproverIsSponsor) {
		t.Fatalf("approve by an owner: %s, want reason=%s", refused.Body.String(), ReasonApproverIsSponsor)
	}
	afterOwner := post(byOwner.ID, "approve", viewApprover, "view-approve-after-owner")
	wantFacts("approve answer after an owner was refused", afterOwner, &high, []string{viewCoFirst}, 0)
	if got := gateway(afterOwner); got != MakerCheckerApproved {
		t.Fatalf("approved after an owner was refused: the view needs 0, the gateway lookup says %q", got)
	}

	// Approved by a fresh decider after one qualifying co-approval.
	fresh := create(h, "rf_view_fresh", 1)
	post(fresh.ID, "co-approve", viewCoFirst, "view-co-fresh")
	freshApproved := post(fresh.ID, "approve", viewApprover, "view-approve-fresh")
	wantFacts("approve answer, a fresh decider after one co-approval", freshApproved, &high, []string{viewCoFirst}, 0)
	if got := gateway(freshApproved); got != MakerCheckerApproved {
		t.Fatalf("a fresh decider after one co-approval: the view needs 0, the gateway lookup says %q", got)
	}

	// A co-approval recorded for another call digest (the trigger does not check the digest) is not
	// this call's.
	other := create(h, "rf_view_digest", 1)
	ownerCoApproval(t, db, viewTenantA, other.ID, viewCoSecond, strings.Repeat("e", 64))
	digestGet := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+other.ID, nil)
	wantStatus(t, digestGet, http.StatusOK, "")
	wantFacts("get, co-approval for another call digest", decodeRequest(t, digestGet), &high, []string{}, 1)
	if got := gateway(post(other.ID, "approve", viewApprover, "view-approve-digest")); got != MakerCheckerAbsent {
		t.Fatalf("a co-approval for another call digest: the view needs 1, the gateway lookup says %q", got)
	}

	resp := create(h, "rf_view_resp", 1)
	post(resp.ID, "co-approve", viewCoFirst, "view-co-resp")
	if _, err := db.admin.Exec(`UPDATE agents SET sponsor_principal_id = $2 WHERE id = $1`, viewAgentA, viewCoFirst); err != nil {
		t.Fatal(err)
	}
	got := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+resp.ID, nil)
	wantStatus(t, got, http.StatusOK, "")
	wantFacts("get, co-approver now the sponsor", decodeRequest(t, got), &high, []string{viewCoFirst}, 1)
	afterSponsor := post(resp.ID, "approve", viewApprover, "view-approve-resp")
	if got := gateway(afterSponsor); got != MakerCheckerAbsent {
		t.Fatalf("a co-approver who became the sponsor: the view needs 1, the gateway lookup says %q", got)
	}
	if _, err := db.admin.Exec(`UPDATE agents SET sponsor_principal_id = $2 WHERE id = $1`, viewAgentA, viewSponsorA); err != nil {
		t.Fatal(err)
	}

	ordinary := create(h, "rf_view_ordinary", 2)
	wantFacts("create, ordinary", ordinary, &low, []string{}, 0)
	denied := post(ordinary.ID, "deny", viewApprover, "view-deny-ordinary")
	if denied.State != StateDenied {
		t.Fatalf("deny answer state %s", denied.State)
	}
	wantFacts("deny answer", denied, &low, []string{}, 0)

	bare := NewHandler(viewService(db.app, nil))
	rec := serve(t, bare, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-bare"), http.MethodPost, "/v1/approvals",
		viewCreate(t, viewTenantA, viewRunA, "rf_view_bare", 1))
	wantStatus(t, rec, http.StatusCreated, "")
	raw := rawView(t, rec.Body.Bytes())
	if string(raw["high_consequence"]) != "null" || string(raw["co_approvals_needed"]) != "0" || string(raw["co_approver_principal_ids"]) != "[]" {
		t.Fatalf("no consequence source: high_consequence %s co_approvals_needed %s co_approver_principal_ids %s, want null, 0 and []",
			raw["high_consequence"], raw["co_approvals_needed"], raw["co_approver_principal_ids"])
	}
}

// TestViewFollowsFlagChange: high_consequence and co_approvals_needed are as of each answer, not
// frozen when the call was held. A request held while its tool version was ordinary needs no
// co-approval; once the flag is set the next answer needs one, and an approval with none is then
// absent at the gateway lookup (the resume is refused, and the call must be filed again).
func TestViewFollowsFlagChange(t *testing.T) {
	db := startViewDB(t)
	var flagged atomic.Bool
	h := NewHandler(viewService(db.app, func(context.Context, string, string, int) (bool, error) { return flagged.Load(), nil }))
	rec := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-flag"), http.MethodPost, "/v1/approvals",
		viewCreate(t, viewTenantA, viewRunA, "rf_view_flag", 1))
	wantStatus(t, rec, http.StatusCreated, "")
	held := decodeRequest(t, rec)
	if held.HighConsequence == nil || *held.HighConsequence || held.CoApprovalsNeeded != 0 {
		t.Fatalf("held while ordinary: high_consequence %v needed %d, want false and 0", held.HighConsequence, held.CoApprovalsNeeded)
	}
	flagged.Store(true)
	got := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+held.ID, nil)
	wantStatus(t, got, http.StatusOK, "")
	if v := decodeRequest(t, got); v.HighConsequence == nil || !*v.HighConsequence || v.CoApprovalsNeeded != 1 {
		t.Fatalf("after the flag is set: high_consequence %v needed %d, want true and 1", v.HighConsequence, v.CoApprovalsNeeded)
	}
	approved := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "admin", "view-approve-flag"), http.MethodPost, "/v1/approvals/"+held.ID+"/approve", nil)
	wantStatus(t, approved, http.StatusOK, "")
	v := decodeRequest(t, approved)
	if v.CoApprovalsNeeded != 1 {
		t.Fatalf("approve answer after the flag is set: needed %d, want 1", v.CoApprovalsNeeded)
	}
	if got := viewGateway(t, db, v); got != MakerCheckerAbsent {
		t.Fatalf("after the flag is set: the view needs 1, the gateway lookup says %q", got)
	}
}

// TestViewReadFailureCommitsNothing: when a view read fails, every answer carrying the view is 503
// and nothing of it commits (no request, decision, co-approval, audit row or outbox row). The
// failure is logged as hitl.view_read_failed with its step and no ids. Once the read works again, a
// retry with the same key runs as a first attempt.
func TestViewReadFailureCommitsNothing(t *testing.T) {
	db := startViewDB(t)
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewTextHandler(lockedWriter{w: &logs, mu: &mu}, nil))
	h := NewHandler(viewService(db.app, versionOneIsHigh, WithLogger(logger)))
	rec := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "operator", "view-create-held"), http.MethodPost, "/v1/approvals",
		viewCreate(t, viewTenantA, viewRunA, "rf_view_held", 1))
	wantStatus(t, rec, http.StatusCreated, "")
	held := decodeRequest(t, rec)
	counts := func() string {
		t.Helper()
		var out string
		if err := db.admin.QueryRow(`SELECT format('%s requests, %s pending, %s co-approvals, %s audit rows, %s outbox rows',
			(SELECT count(*) FROM hitl_approval_requests), (SELECT count(*) FROM hitl_approval_requests WHERE state = 'pending'),
			(SELECT count(*) FROM hitl_approval_co_approvals), (SELECT count(*) FROM audit_events), (SELECT count(*) FROM outbox_events))`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := counts()
	if _, err := db.admin.Exec(`REVOKE SELECT ON hitl_approval_co_approvals FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	// The guard of the approver records reads these three columns; the view also reads two others, so it is the view
	// that fails.
	if _, err := db.admin.Exec(`GRANT SELECT (tenant_id, approval_id, approver_principal_id) ON hitl_approval_co_approvals TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	calls := []struct {
		name, method, path, principal, key string
		body                               any
	}{
		{"create", http.MethodPost, "/v1/approvals", viewPerson, "view-create-failed", viewCreate(t, viewTenantA, viewRunA, "rf_view_failed", 1)},
		{"get", http.MethodGet, "/v1/approvals/" + held.ID, viewApprover, "", nil},
		{"list", http.MethodGet, "/v1/approvals", viewApprover, "", nil},
		{"approve", http.MethodPost, "/v1/approvals/" + held.ID + "/approve", viewApprover, "view-approve-failed", nil},
		{"co-approve", http.MethodPost, "/v1/approvals/" + held.ID + "/co-approve", viewCoFirst, "view-co-failed", nil},
	}
	for _, c := range calls {
		wantStatus(t, serve(t, h, actorCtx(t, viewTenantA, c.principal, "admin", c.key), c.method, c.path, c.body), http.StatusServiceUnavailable, "")
	}
	if after := counts(); after != before {
		t.Fatalf("a failed view read committed: before %s, after %s", before, after)
	}
	mu.Lock()
	var failed []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "hitl.view_read_failed") {
			failed = append(failed, line)
		}
	}
	mu.Unlock()
	uuid := regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	if len(failed) != len(calls) {
		t.Fatalf("hitl.view_read_failed logged %d times, want %d: %q", len(failed), len(calls), failed)
	}
	for _, line := range failed {
		if !strings.Contains(line, "step=co_approvers") || uuid.MatchString(line) {
			t.Fatalf("hitl.view_read_failed line %q: want step=co_approvers and no ids", line)
		}
	}

	if _, err := db.admin.Exec(`GRANT SELECT ON hitl_approval_co_approvals TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	retried := serve(t, h, actorCtx(t, viewTenantA, viewPerson, "admin", "view-create-failed"), http.MethodPost, "/v1/approvals", calls[0].body)
	wantStatus(t, retried, http.StatusCreated, "")
	wantAgent(t, "create retried after the read works again", decodeRequest(t, retried), viewAgentA, "view-agent-a")
	co := serve(t, h, actorCtx(t, viewTenantA, viewCoFirst, "admin", "view-co-failed"), http.MethodPost, "/v1/approvals/"+held.ID+"/co-approve", nil)
	wantStatus(t, co, http.StatusOK, "")
	approved := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "admin", "view-approve-failed"), http.MethodPost, "/v1/approvals/"+held.ID+"/approve", nil)
	wantStatus(t, approved, http.StatusOK, "")
	if v := decodeRequest(t, approved); v.State != StateApproved || v.CoApprovalsNeeded != 0 {
		t.Fatalf("approve retried after the read works again: state %s needed %d, want approved and 0", v.State, v.CoApprovalsNeeded)
	}
}

// lockedWriter serialises writes to a shared log buffer.
type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// TestViewListAtLimit: a full inbox page (200 rows over three tool versions) asks the consequence
// source once per tool version and issues the same number of queries as a two-row page: the view's
// reads are batched, whatever the number of rows.
func TestViewListAtLimit(t *testing.T) {
	db := startViewDB(t)
	if _, err := db.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, requester_principal_id, created_at, expires_at, idempotency_key, request_sha256)
		SELECT g.id, $1::uuid, $2::uuid, 'payments.refund.execute', 1 + g.n % 3, 'refund', gen_random_uuid(), 'staging',
			'tenants/' || $4::text || '/hitl/approvals/' || g.id::text || '/invocation.json', lpad(to_hex(g.n), 64, '0'), 40, $3::uuid,
			now() - interval '1 hour' + g.n * interval '1 second', now() + interval '1 hour', 'view-bulk-' || g.n, lpad(to_hex(g.n), 64, '0')
		FROM (SELECT n, gen_random_uuid() AS id FROM generate_series(1, 200) AS n) g`, viewTenantA, viewRunA, viewPerson, viewTenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := db.admin.Exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id,
		environment, args_ref, args_sha256, risk_score, state, requester_principal_id, created_at, expires_at, decided_at, idempotency_key, request_sha256)
		SELECT g.id, $1::uuid, $2::uuid, 'payments.refund.execute', g.n, 'refund', gen_random_uuid(), 'staging',
			'tenants/' || $4::text || '/hitl/approvals/' || g.id::text || '/invocation.json', lpad(to_hex(1000 + g.n), 64, '0'), 40, 'expired', $3::uuid,
			now() - interval '10 minutes', now() - interval '5 minutes', now() - interval '5 minutes', 'view-expired-' || g.n, lpad(to_hex(1000 + g.n), 64, '0')
		FROM (SELECT n, gen_random_uuid() AS id FROM generate_series(1, 2) AS n) g`, viewTenantA, viewRunA, viewPerson, viewTenantA); err != nil {
		t.Fatal(err)
	}
	base, err := pq.NewConnector(db.appDSN)
	if err != nil {
		t.Fatal(err)
	}
	var queries, asked atomic.Int64
	conn := sql.OpenDB(countingConnector{base: base, n: &queries})
	t.Cleanup(func() { _ = conn.Close() })
	svc := viewService(conn, func(_ context.Context, _, _ string, toolVersion int) (bool, error) {
		asked.Add(1)
		return toolVersion == 1, nil
	})
	page := func(state string) ([]ApprovalRequest, int64, int64) {
		t.Helper()
		queries.Store(0)
		asked.Store(0)
		items, err := svc.List(actorCtx(t, viewTenantA, viewApprover, "operator", ""), state)
		if err != nil {
			t.Fatalf("list %q: %v", state, err)
		}
		return items, queries.Load(), asked.Load()
	}
	full, fullQueries, fullAsked := page("")
	if len(full) != listLimit {
		t.Fatalf("full page: %d rows, want %d", len(full), listLimit)
	}
	if fullAsked != 3 {
		t.Fatalf("full page: consequence source asked %d times, want 3 (once per tool version)", fullAsked)
	}
	for _, v := range full {
		wantAgent(t, "full page", v, viewAgentA, "view-agent-a")
		if want := v.ToolVersion == 1; v.HighConsequence == nil || *v.HighConsequence != want || v.CoApprovalsNeeded != map[bool]int{true: 1, false: 0}[want] {
			t.Fatalf("full page row of tool version %d: high_consequence %v needed %d", v.ToolVersion, v.HighConsequence, v.CoApprovalsNeeded)
		}
	}
	small, smallQueries, smallAsked := page(StateExpired)
	if len(small) != 2 || smallAsked != 2 {
		t.Fatalf("expired page: %d rows, consequence source asked %d times, want 2 and 2", len(small), smallAsked)
	}
	if fullQueries != smallQueries || fullQueries == 0 {
		t.Fatalf("the list issued %d queries for %d rows and %d for %d rows, want the same fixed number", fullQueries, len(full), smallQueries, len(small))
	}
}

// countingConnector counts the queries and statements its connections run.
type countingConnector struct {
	base driver.Connector
	n    *atomic.Int64
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return countingConn{Conn: conn, n: c.n}, nil
}

func (c countingConnector) Driver() driver.Driver { return c.base.Driver() }

type countingConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countingConn) Prepare(query string) (driver.Stmt, error) {
	c.n.Add(1)
	return c.Conn.Prepare(query)
}

func (c countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.n.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c countingConn) CheckNamedValue(nv *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}
