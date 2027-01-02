//go:build integration

package agent

// sponsorless agents against real Postgres (governance 0035 applied by the embedded runner),
// as the application role tenancy_app under FORCE RLS. Every test owns fresh tenants, so the shared fixture's
// other tests never see its rows.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

const spEnv = "ci"

// spClock is a settable test clock.
type spClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *spClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *spClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func spService(t *testing.T, opts ...Option) *Service {
	t.Helper()
	return NewService(mustFixture(t).app, append([]Option{WithPack(func(context.Context) bool { return true })}, opts...)...)
}

func spCtx(t *testing.T, tenant, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID, IdempotencyKey: key, Environment: "local"})
}

func spInput(name, sponsor string) AgentInput {
	return AgentInput{Name: name, Origin: AttachmentHosted, AttachmentMode: AttachmentHosted, ControlMode: ControlEnforce,
		ObservationTraces: TracesRequired, SponsorPrincipalID: types.PrincipalID(sponsor)}
}

func spUpdate(name, sponsor string) AgentUpdate {
	return AgentUpdate{Name: name, AttachmentMode: AttachmentHosted, ControlMode: ControlEnforce, ObservationTraces: TracesRequired,
		SponsorPrincipalID: types.PrincipalID(sponsor)}
}

// spCreate registers an agent of sponsor in tenant through the service (as admin).
func spCreate(t *testing.T, svc *Service, tenant, sponsor string) Agent {
	t.Helper()
	a, err := svc.Create(spCtx(t, tenant, "admin", "create-"+mustID(t)), spInput("agent-"+mustID(t)[30:], sponsor))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// spUser inserts a SCIM user of tenant (as the owner); inactive users carry a deactivated_at.
func spUser(t *testing.T, tenant string, active bool) (string, time.Time) {
	t.Helper()
	id := mustID(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	var deactivated any
	if !active {
		deactivated = at
	}
	if _, err := mustFixture(t).admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active, deactivated_at)
		VALUES ($1, $2, $3, 'user', $4, $5, $6)`, id, tenant, "ext-"+id, "u-"+id[30:]+"@example.invalid", active, deactivated); err != nil {
		t.Fatal(err)
	}
	return id, at
}

// spCascade records a pending deprovision cascade row of tenant for an inactive SCIM user (as the owner).
func spCascade(t *testing.T, tenant, scim string, at time.Time, login string) string {
	t.Helper()
	id := mustID(t)
	var l any
	if login != "" {
		l = login
	}
	if _, err := mustFixture(t).admin.Exec(`INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at,
		login_principal_id, sessions_revoked, created_at) VALUES ($1, $2, $3, $4, $5, 0, now())`, id, tenant, scim, at, l); err != nil {
		t.Fatal(err)
	}
	return id
}

type spRow struct {
	state                                 string
	version                               int
	grace, suspendedAt, killed, attempted sql.NullTime
	cascade, killCascade, sponsor         sql.NullString
}

// String renders the row with UTC times, so two reads of an unchanged row compare equal.
func (r spRow) String() string {
	at := func(v sql.NullTime) string {
		if !v.Valid {
			return "null"
		}
		return v.Time.UTC().Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("state=%s version=%d grace=%s suspended=%s killed=%s attempted=%s cascade=%v kill=%v sponsor=%v", r.state, r.version,
		at(r.grace), at(r.suspendedAt), at(r.killed), at(r.attempted), r.cascade, r.killCascade, r.sponsor)
}

func spRead(t *testing.T, id string) spRow {
	t.Helper()
	var r spRow
	if err := mustFixture(t).admin.QueryRow(`SELECT state, version, sponsor_grace_until, suspended_at, sponsor_killed_at,
		sponsor_kill_attempted_at, suspension_cascade_id::text, sponsor_kill_cascade_id::text, sponsor_principal_id::text FROM agents WHERE id = $1`, id).
		Scan(&r.state, &r.version, &r.grace, &r.suspendedAt, &r.killed, &r.attempted, &r.cascade, &r.killCascade, &r.sponsor); err != nil {
		t.Fatal(err)
	}
	return r
}

// spApp runs one statement as tenancy_app in a transaction bound to tenant.
func spApp(t *testing.T, tenant, query string, args ...any) (int64, error) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := mustFixture(t).app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}

func spCode(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	return ""
}

func spCount(t *testing.T, query string, args ...any) int {
	t.Helper()
	return countRows(t, mustFixture(t).admin, query, args...)
}

func spSuspend(t *testing.T, svc *Service, tenant, cascade string, sponsors ...string) SuspendPage {
	t.Helper()
	p, err := svc.SuspendSponsoredPage(context.Background(), tenant, sponsors, cascade, spEnv, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func spGrace(t *testing.T, r spRow) time.Duration {
	t.Helper()
	if !r.grace.Valid || !r.suspendedAt.Valid {
		t.Fatalf("row %+v has no suspension", r)
	}
	return r.grace.Time.Sub(r.suspendedAt.Time)
}

// TestSuspendSponsoredAgents (F1, F3): the live agents sponsored by the login or the SCIM id are suspended with
// their audit row and event; another sponsor's agent, a deleted agent and tenant B's agent of the same sponsor
// stay as they were; pages end when short.
func TestSuspendSponsoredAgents(t *testing.T) {
	tenant, other := mustID(t), mustID(t)
	login, scim, bystanderSponsor := mustID(t), mustID(t), mustID(t)
	clock := &spClock{now: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)}
	svc := spService(t, WithClock(clock.Now))
	byLogin, byScim, byOther := spCreate(t, svc, tenant, login), spCreate(t, svc, tenant, scim), spCreate(t, svc, tenant, bystanderSponsor)
	deleted := spCreate(t, svc, tenant, login)
	if err := svc.Delete(spCtx(t, tenant, "admin", "delete-"+mustID(t)), deleted.ID, deleted.Version); err != nil {
		t.Fatal(err)
	}
	foreign := spCreate(t, svc, other, login)
	cascade := mustID(t)
	page := spSuspend(t, svc, tenant, cascade, scim, login)
	if page.Suspended != 2 || !page.Done || page.Last != slices.Max([]string{string(byLogin.ID), string(byScim.ID)}) {
		t.Fatalf("page %+v", page)
	}
	for _, a := range []Agent{byLogin, byScim} {
		r := spRead(t, string(a.ID))
		if r.state != StateSuspendedPendingSponsor || r.cascade.String != cascade || r.version != a.Version+1 || spGrace(t, r) != 168*time.Hour ||
			!r.suspendedAt.Time.Equal(clock.Now()) || r.killCascade.Valid {
			t.Fatalf("agent %s not suspended: %+v", a.ID, r)
		}
		if n := spCount(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2 AND event_type = 'agp.agent.suspended'
			AND aggregate_id = $3`, tenant, SuspensionKey(cascade, string(a.ID)), string(a.ID)); n != 1 {
			t.Fatalf("suspension events of %s: %d", a.ID, n)
		}
	}
	var payload string
	if err := mustFixture(t).admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.suspend'
		AND actor = 'service:deprovision-cascade' ORDER BY sequence LIMIT 1`, tenant).Scan(&payload); err != nil {
		t.Fatalf("suspension audit row: %v", err)
	}
	for _, want := range []string{`"reason":"sponsor_deprovisioned"`, `"grace_period_hours":"168"`, `"state":"suspended_pending_sponsor"`, `"sponsor_grace_until"`} {
		if !strings.Contains(strings.ReplaceAll(payload, " ", ""), want) {
			t.Fatalf("audit payload %s lacks %s", payload, want)
		}
	}
	if strings.Contains(payload, cascade) || strings.Contains(payload, login) || strings.Contains(payload, scim) {
		t.Fatalf("audit payload carries an id: %s", payload)
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.suspend'`, tenant); n != 2 {
		t.Fatalf("suspension audit rows %d", n)
	}
	for _, a := range []Agent{byOther, deleted, foreign} {
		if r := spRead(t, string(a.ID)); r.state != StateActive || r.cascade.Valid || r.grace.Valid {
			t.Fatalf("agent %s was touched: %+v", a.ID, r)
		}
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.suspend'`, other); n != 0 {
		t.Fatalf("tenant B suspension rows %d", n)
	}

	// Paging: with a page of 2 and exactly two matching agents, the first page is full (not done) and the
	// second empty and done.
	saved := cascadePageSize
	cascadePageSize = 2
	defer func() { cascadePageSize = saved }()
	paged, sponsor := mustID(t), mustID(t)
	p1, p2 := spCreate(t, svc, paged, sponsor), spCreate(t, svc, paged, sponsor)
	pagedCascade := mustID(t)
	first, err := svc.SuspendSponsoredPage(context.Background(), paged, []string{sponsor}, pagedCascade, spEnv, "")
	if err != nil || first.Done || first.Suspended != 2 || first.Last != slices.Max([]string{string(p1.ID), string(p2.ID)}) {
		t.Fatalf("first page %+v %v", first, err)
	}
	second, err := svc.SuspendSponsoredPage(context.Background(), paged, []string{sponsor}, pagedCascade, spEnv, first.Last)
	if err != nil || !second.Done || second.Suspended != 0 || second.Last != "" {
		t.Fatalf("second page %+v %v", second, err)
	}
	got, err := svc.CascadeSuspensions(context.Background(), paged, pagedCascade)
	if want := []string{min(string(p1.ID), string(p2.ID)), slices.Max([]string{string(p1.ID), string(p2.ID)})}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("CascadeSuspensions %v %v, want %v", got, err, want)
	}
}

// TestSuspendGraceFromPolicy (F4): the grace is the tenant's policy (24 hours), 168 hours without one, and
// another tenant's policy never applies.
func TestSuspendGraceFromPolicy(t *testing.T) {
	withPolicy, without, other := mustID(t), mustID(t), mustID(t)
	clock := &spClock{now: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC)}
	svc := spService(t, WithClock(clock.Now))
	for _, tenant := range []string{withPolicy, other} {
		if _, err := svc.SetSponsorPolicy(spCtx(t, tenant, "admin", "policy-"+mustID(t)), SponsorPolicyInput{GraceHours: intPtr(24)}); err != nil {
			t.Fatal(err)
		}
	}
	for tenant, hours := range map[string]time.Duration{withPolicy: 24, without: 168} {
		sponsor := mustID(t)
		a := spCreate(t, svc, tenant, sponsor)
		spSuspend(t, svc, tenant, mustID(t), sponsor)
		r := spRead(t, string(a.ID))
		if spGrace(t, r) != hours*time.Hour || !r.grace.Time.Equal(clock.Now().Add(hours*time.Hour)) {
			t.Fatalf("tenant grace %v, want %d hours", spGrace(t, r), hours)
		}
	}
}

// TestSuspendSponsoredIdempotent (F5): a re-run of the same cascade (also concurrent) writes nothing more and keeps
// the grace; an agent re-sponsored since is not suspended again.
func TestSuspendSponsoredIdempotent(t *testing.T) {
	tenant, sponsor, fresh := mustID(t), mustID(t), mustID(t)
	clock := &spClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	svc := spService(t, WithClock(clock.Now))
	a, b := spCreate(t, svc, tenant, sponsor), spCreate(t, svc, tenant, sponsor)
	cascade := mustID(t)
	spSuspend(t, svc, tenant, cascade, sponsor)
	before, rowA := writesOf(t, tenant), spRead(t, string(a.ID))
	clock.Set(clock.Now().Add(3 * time.Hour))
	var wg sync.WaitGroup
	errs := make([]error, 2)
	pages := make([]SuspendPage, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pages[i], errs[i] = svc.SuspendSponsoredPage(context.Background(), tenant, []string{sponsor}, cascade, spEnv, "")
		}()
	}
	wg.Wait()
	for i := range 2 {
		if errs[i] != nil || pages[i].Suspended != 2 || !pages[i].Done {
			t.Fatalf("re-run %d: %+v %v", i, pages[i], errs[i])
		}
	}
	if after := writesOf(t, tenant); after != before {
		t.Fatalf("a re-run wrote %d rows", after-before)
	}
	if r := spRead(t, string(a.ID)); r.String() != rowA.String() {
		t.Fatalf("a re-run changed the row: %+v -> %+v", rowA, r)
	}
	// Re-sponsor b (admin), then re-run: b stays active.
	current := spRead(t, string(b.ID))
	if _, err := svc.Update(spCtx(t, tenant, "admin", "resp-"+mustID(t)), b.ID, current.version, spUpdate("b", fresh)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SuspendSponsoredPage(context.Background(), tenant, []string{sponsor, fresh}, cascade, spEnv, ""); err != nil {
		t.Fatal(err)
	}
	if r := spRead(t, string(b.ID)); r.state != StateActive || r.grace.Valid {
		t.Fatalf("a re-run re-suspended the re-sponsored agent: %+v", r)
	}
}

// writesOf counts the tenant's audit rows and outbox events.
func writesOf(t *testing.T, tenant string) int {
	t.Helper()
	return spCount(t, `SELECT (SELECT count(*) FROM audit_events WHERE tenant_id = $1)::int + (SELECT count(*) FROM outbox_events WHERE tenant_id = $1)::int`, tenant)
}

// TestStartRunRefusesSuspended (F6): a suspended agent's run start is 412 "agent is suspended pending a sponsor"
// over HTTP with no run, audit row or event; after an admin re-sponsor the run starts.
func TestStartRunRefusesSuspended(t *testing.T) {
	tenant := mustID(t)
	handler := runHandler(mustFixture(t).app)
	seeded := seedAgent(t, handler, tenant, "suspended-runner")
	cascade := mustID(t)
	spSuspend(t, spService(t), tenant, cascade, principal)
	body := `{"agent_version_id":"` + seeded.version + `","purpose":"evaluate","environment":"local"}`
	refused := call(t, handler, http.MethodPost, "/v1/agents/"+seeded.agent+"/runs", tenant, "operator", "run-suspended", "", bytes.NewBufferString(body))
	assertError(t, refused, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "agent is suspended pending a sponsor")
	if n := spCount(t, `SELECT count(*) FROM agent_runs WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("%d runs written", n)
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.start'`, tenant); n != 0 {
		t.Fatalf("%d run audit rows", n)
	}
	if n := spCount(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'run-suspended'`, tenant); n != 0 {
		t.Fatalf("%d run events", n)
	}
	r := spRead(t, seeded.agent)
	patch := call(t, handler, http.MethodPatch, "/v1/agents/"+seeded.agent, tenant, "admin", "resp-run", fmt.Sprint(r.version),
		bytes.NewBufferString(`{"name":"suspended-runner","attachment_mode":"attached","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"`+mustID(t)+`"}`))
	if patch.Code != 200 {
		t.Fatalf("re-sponsor %d %s", patch.Code, patch.Body.String())
	}
	started := call(t, handler, http.MethodPost, "/v1/agents/"+seeded.agent+"/runs", tenant, "operator", "run-after", "", bytes.NewBufferString(body))
	if started.Code != 201 {
		t.Fatalf("run after re-sponsor %d %s", started.Code, started.Body.String())
	}
}

// TestResponsorAdminOnly (F8, F9): only an admin updates a suspended agent, or one whose sponsor has departed
// before the agents step ran; the admin re-sponsor reinstates the agent, and its audit row and event say so.
func TestResponsorAdminOnly(t *testing.T) {
	fx := mustFixture(t)
	handler := runHandler(fx.app)
	svc := spService(t)
	patch := func(tenant, role, key, id string, version int, sponsor string) *httptest.ResponseRecorder {
		return call(t, handler, http.MethodPatch, "/v1/agents/"+id, tenant, role, key, fmt.Sprint(version),
			bytes.NewBufferString(`{"name":"resp","attachment_mode":"hosted","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"`+sponsor+`"}`))
	}
	t.Run("suspended", func(t *testing.T) {
		tenant, login := mustID(t), mustID(t)
		a := spCreate(t, svc, tenant, login)
		cascade := mustID(t)
		spSuspend(t, svc, tenant, cascade, login)
		before := spRead(t, string(a.ID))
		active, _ := spUser(t, tenant, true)
		departed, _ := spUser(t, tenant, false)
		for _, role := range []string{"operator", "agent-owner"} {
			assertError(t, patch(tenant, role, "np-"+role, string(a.ID), before.version, active), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
			// A departed sponsor in the body is still 403, never 412: a non-admin learns nothing.
			assertError(t, patch(tenant, role, "npd-"+role, string(a.ID), before.version, departed), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		}
		if r := spRead(t, string(a.ID)); r.String() != before.String() {
			t.Fatalf("a refused PATCH changed the row: %+v -> %+v", before, r)
		}
		ok := patch(tenant, "admin", "admin-resp", string(a.ID), before.version, active)
		got := decodeOK[map[string]any](t, ok, 200)
		if got["state"] != StateActive || got["sponsor_grace_until"] != nil || got["sponsor_principal_id"] != active {
			t.Fatalf("re-sponsored body %v", got)
		}
		r := spRead(t, string(a.ID))
		if r.state != StateActive || r.grace.Valid || r.cascade.String != cascade || !r.suspendedAt.Valid || r.version != before.version+1 {
			t.Fatalf("re-sponsored row %+v", r)
		}
		var payload string
		if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.update'`, tenant).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		var event string
		if err := fx.admin.QueryRow(`SELECT payload::text FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'admin-resp'`, tenant).Scan(&event); err != nil {
			t.Fatal(err)
		}
		for _, doc := range []string{payload, event} {
			compact := strings.ReplaceAll(doc, " ", "")
			for _, want := range []string{`"reinstated":"true"`, `"previous_state":"suspended_pending_sponsor"`, `"state":"active"`} {
				if !strings.Contains(compact, want) {
					t.Fatalf("%s lacks %s", doc, want)
				}
			}
		}
		// A departed sponsor named by the admin is 412.
		assertError(t, patch(tenant, "admin", "admin-departed", string(a.ID), r.version, departed), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "sponsor is a deprovisioned user")
	})
	t.Run("departed_before_step", func(t *testing.T) {
		tenant := mustID(t)
		scim, _ := spUser(t, tenant, true)
		a := spCreate(t, svc, tenant, scim)
		if _, err := fx.admin.Exec(`UPDATE principals SET active = false, deactivated_at = now() WHERE id = $1`, scim); err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := fx.admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, scim).Scan(&at); err != nil {
			t.Fatal(err)
		}
		cascade := spCascade(t, tenant, scim, at, "")
		active, _ := spUser(t, tenant, true)
		before := spRead(t, string(a.ID))
		if before.state != StateActive {
			t.Fatalf("agent %+v", before)
		}
		for _, role := range []string{"operator", "agent-owner"} {
			assertError(t, patch(tenant, role, "dep-"+role, string(a.ID), before.version, active), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		}
		if r := spRead(t, string(a.ID)); r.String() != before.String() {
			t.Fatalf("a refused PATCH changed the row: %+v -> %+v", before, r)
		}
		if ok := patch(tenant, "admin", "dep-admin", string(a.ID), before.version, active); ok.Code != 200 {
			t.Fatalf("admin PATCH %d %s", ok.Code, ok.Body.String())
		}
		var payload string
		if err := fx.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.update'`, tenant).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if compact := strings.ReplaceAll(payload, " ", ""); !strings.Contains(compact, `"previous_sponsor_departed":"true"`) || strings.Contains(compact, `"reinstated"`) {
			t.Fatalf("re-sponsor audit payload %s", payload)
		}
		if p := spSuspend(t, svc, tenant, cascade, scim); p.Suspended != 0 {
			t.Fatalf("the agents step selected the re-sponsored agent: %+v", p)
		}
		if r := spRead(t, string(a.ID)); r.state != StateActive || r.sponsor.String != active {
			t.Fatalf("row %+v", r)
		}
	})
}

// TestClaimSkipsResponsored (F9): an agent re-sponsored after its grace ended is not claimed.
func TestClaimSkipsResponsored(t *testing.T) {
	tenant, sponsor := mustID(t), mustID(t)
	clock := &spClock{now: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	svc := spService(t, WithClock(clock.Now))
	a := spCreate(t, svc, tenant, sponsor)
	spSuspend(t, svc, tenant, mustID(t), sponsor)
	clock.Set(clock.Now().Add(200 * time.Hour))
	r := spRead(t, string(a.ID))
	if _, err := svc.Update(spCtx(t, tenant, "admin", "resp-"+mustID(t)), a.ID, r.version, spUpdate("resp", mustID(t))); err != nil {
		t.Fatal(err)
	}
	kills, err := svc.ClaimSponsorKills(context.Background(), tenant)
	if err != nil || len(kills) != 0 {
		t.Fatalf("claims %v %v", kills, err)
	}
	if r := spRead(t, string(a.ID)); r.killCascade.Valid || r.state != StateActive {
		t.Fatalf("re-sponsored agent claimed: %+v", r)
	}
}

// TestSponsorDepartedRefused (F10): a departed user, by SCIM id or by any covered login id of a cascade, is refused as a
// sponsor on create and update with 412 "sponsor is a deprovisioned user" and nothing is written; an active or
// unknown sponsor passes; tenant B's departed users never refuse a sponsor in tenant A.
func TestSponsorDepartedRefused(t *testing.T) {
	tenant, other := mustID(t), mustID(t)
	handler := runHandler(mustFixture(t).app)
	departedScim, _ := spUser(t, tenant, false)
	cascadeScim, at := spUser(t, tenant, false)
	login := mustID(t)
	spCascade(t, tenant, cascadeScim, at, login)
	severalScim, severalAt := spUser(t, tenant, false)
	first, second, unclear := mustID(t), mustID(t), mustID(t)
	if _, err := mustFixture(t).admin.Exec(`INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, login_principal_id,
		sessions_revoked, created_at, login_principal_ids, unclear_login_ids) VALUES ($1, $2, $3, $4, $5::uuid, 0, now(), ARRAY[$5, $6]::uuid[], ARRAY[$7]::uuid[])`,
		mustID(t), tenant, severalScim, severalAt, first, second, unclear); err != nil {
		t.Fatal(err)
	}
	foreignScim, foreignAt := spUser(t, other, false)
	foreignLogin := mustID(t)
	spCascade(t, other, foreignScim, foreignAt, foreignLogin)
	active, _ := spUser(t, tenant, true)
	body := func(name, sponsor string) *bytes.Buffer {
		return bytes.NewBufferString(`{"name":"` + name + `","origin":"hosted","attachment_mode":"hosted","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"` + sponsor + `"}`)
	}
	for name, sponsor := range map[string]string{"scim": departedScim, "login": login, "first": first, "second": second} {
		rec := call(t, handler, http.MethodPost, "/v1/agents", tenant, "admin", "dep-create-"+name, "", body("dep-"+name, sponsor))
		assertError(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "sponsor is a deprovisioned user")
	}
	if n := spCount(t, `SELECT count(*) FROM agents WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("%d agents written", n)
	}
	if n := writesOf(t, tenant); n != 0 {
		t.Fatalf("%d audit rows or events written", n)
	}
	var kept Agent
	for name, sponsor := range map[string]string{"active": active, "unknown": mustID(t), "foreign scim": foreignScim, "foreign login": foreignLogin, "unclear login": unclear} {
		rec := call(t, handler, http.MethodPost, "/v1/agents", tenant, "admin", "ok-create-"+strings.ReplaceAll(name, " ", "-"), "", body("ok", sponsor))
		kept = decodeOK[Agent](t, rec, 201)
		if kept.State != StateActive {
			t.Fatalf("%s: %+v", name, kept)
		}
	}
	before := spRead(t, string(kept.ID))
	for name, sponsor := range map[string]string{"scim": departedScim, "login": login} {
		rec := call(t, handler, http.MethodPatch, "/v1/agents/"+string(kept.ID), tenant, "admin", "dep-update-"+name, fmt.Sprint(before.version),
			bytes.NewBufferString(`{"name":"x","attachment_mode":"hosted","control_mode":"enforce","observation_traces":"required","sponsor_principal_id":"`+sponsor+`"}`))
		assertError(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "sponsor is a deprovisioned user")
	}
	if r := spRead(t, string(kept.ID)); r.String() != before.String() {
		t.Fatalf("a refused update changed the row: %+v -> %+v", before, r)
	}
}

// TestClaimSponsorKillsAfterGrace (F11, F12): an agent one minute short of its grace is not claimed; at the
// grace's exact end it is claimed and listed; claims take the oldest grace first, at most the batch; tenant B's
// agents are never claimed or listed by A.
func TestClaimSponsorKillsAfterGrace(t *testing.T) {
	tenant, other := mustID(t), mustID(t)
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	clock := &spClock{now: start}
	svc := spService(t, WithClock(clock.Now), WithSponsorKillBatch(2))
	var agents []Agent
	var cascades []string
	for i := range 4 {
		clock.Set(start.Add(time.Duration(i) * time.Hour))
		sponsor := mustID(t)
		agents = append(agents, spCreate(t, svc, tenant, sponsor))
		cascades = append(cascades, mustID(t))
		spSuspend(t, svc, tenant, cascades[i], sponsor)
	}
	clock.Set(start)
	foreignSponsor := mustID(t)
	foreign := spCreate(t, svc, other, foreignSponsor)
	foreignCascade := mustID(t)
	spSuspend(t, svc, other, foreignCascade, foreignSponsor)

	clock.Set(start.Add(168*time.Hour - time.Minute))
	if kills, err := svc.ClaimSponsorKills(context.Background(), tenant); err != nil || len(kills) != 0 {
		t.Fatalf("claimed one minute short: %v %v", kills, err)
	}
	if r := spRead(t, string(agents[0].ID)); r.killCascade.Valid {
		t.Fatalf("claimed early: %+v", r)
	}
	clock.Set(start.Add(168 * time.Hour))
	kills, err := svc.ClaimSponsorKills(context.Background(), tenant)
	if err != nil || len(kills) != 1 || kills[0] != (SponsorKill{AgentID: string(agents[0].ID), CascadeID: cascades[0]}) {
		t.Fatalf("claim at the grace's end: %v %v", kills, err)
	}
	r := spRead(t, string(agents[0].ID))
	if r.killCascade.String != cascades[0] || r.killed.Valid || r.attempted.Valid || r.state != StateSuspendedPendingSponsor {
		t.Fatalf("claimed row %+v", r)
	}
	// Three more past their grace: the two oldest graces are claimed (the batch), the third is not; the list
	// holds at most the batch.
	clock.Set(start.Add(200 * time.Hour))
	kills, err = svc.ClaimSponsorKills(context.Background(), tenant)
	if err != nil || len(kills) != 2 {
		t.Fatalf("second claim %v %v", kills, err)
	}
	for i := 1; i <= 2; i++ {
		if r := spRead(t, string(agents[i].ID)); r.killCascade.String != cascades[i] {
			t.Fatalf("grace %d was not claimed: %+v", i, r)
		}
	}
	if r := spRead(t, string(agents[3].ID)); r.killCascade.Valid {
		t.Fatalf("more than the batch was claimed: %+v", r)
	}
	for _, k := range kills {
		if k.AgentID == string(foreign.ID) {
			t.Fatal("tenant B's kill listed")
		}
	}
	if r := spRead(t, string(foreign.ID)); r.killCascade.Valid {
		t.Fatalf("tenant B's agent claimed by A: %+v", r)
	}
	// B claims its own; A's list never shows it.
	bKills, err := svc.ClaimSponsorKills(context.Background(), other)
	if err != nil || len(bKills) != 1 || bKills[0].AgentID != string(foreign.ID) {
		t.Fatalf("B's claim %v %v", bKills, err)
	}
	kills, err = svc.ClaimSponsorKills(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range kills {
		if k.AgentID == string(foreign.ID) {
			t.Fatal("B's claimed kill is in A's pending list")
		}
	}
}

// TestSponsorshipGuard (F13): as tenancy_app, a claimed kill is not replaced before it is engaged, a suspended
// agent's grace is not moved, a suspension is not rewritten, a kill is claimed for the latest suspension only and
// recorded once; each refusal is 23514 and leaves the row unchanged.
func TestSponsorshipGuard(t *testing.T) {
	tenant, sponsor := mustID(t), mustID(t)
	clock := &spClock{now: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)}
	svc := spService(t, WithClock(clock.Now))
	refused := func(name, id, query string, args ...any) {
		t.Helper()
		before := spRead(t, id)
		if _, err := spApp(t, tenant, query, args...); spCode(err) != "23514" {
			t.Fatalf("%s: %v (%s), want 23514", name, err, spCode(err))
		}
		if after := spRead(t, id); after.String() != before.String() {
			t.Fatalf("%s changed the row: %+v -> %+v", name, before, after)
		}
	}
	// Suspended by X, claimed (kill X pending), re-sponsored, suspended again by Y.
	a := spCreate(t, svc, tenant, sponsor)
	x := mustID(t)
	spSuspend(t, svc, tenant, x, sponsor)
	clock.Set(clock.Now().Add(169 * time.Hour))
	if kills, err := svc.ClaimSponsorKills(context.Background(), tenant); err != nil || len(kills) != 1 {
		t.Fatalf("claim %v %v", kills, err)
	}
	second := mustID(t)
	r := spRead(t, string(a.ID))
	if _, err := svc.Update(spCtx(t, tenant, "admin", "resp-"+mustID(t)), a.ID, r.version, spUpdate("a", second)); err != nil {
		t.Fatal(err)
	}
	y := mustID(t)
	spSuspend(t, svc, tenant, y, second)
	if r := spRead(t, string(a.ID)); r.cascade.String != y || r.killCascade.String != x || r.state != StateSuspendedPendingSponsor {
		t.Fatalf("re-suspended row %+v", r)
	}
	refused("claim replaced before engaged", string(a.ID), `UPDATE agents SET sponsor_kill_cascade_id = $2 WHERE id = $1`, a.ID, y)
	refused("grace moved", string(a.ID), `UPDATE agents SET sponsor_grace_until = sponsor_grace_until + interval '1 day' WHERE id = $1`, a.ID)
	refused("suspension rewritten", string(a.ID), `UPDATE agents SET suspension_cascade_id = $2 WHERE id = $1`, a.ID, mustID(t))
	// A kill claimed for a cascade that is not the latest suspension.
	b := spCreate(t, svc, tenant, mustID(t))
	refused("kill of another cascade", string(b.ID), `UPDATE agents SET sponsor_kill_cascade_id = $2 WHERE id = $1`, b.ID, mustID(t))
	// An engaged kill is recorded once.
	if err := svc.MarkSponsorKilled(context.Background(), tenant, string(a.ID), x); err != nil {
		t.Fatal(err)
	}
	refused("kill recorded twice", string(a.ID), `UPDATE agents SET sponsor_killed_at = now() WHERE id = $1`, a.ID)
}

// TestAgentSponsorshipColumns (F23): the CHECKs refuse a suspended agent without a grace, and existing agents
// default to active.
func TestAgentSponsorshipColumns(t *testing.T) {
	tenant := mustID(t)
	svc := spService(t)
	a := spCreate(t, svc, tenant, mustID(t))
	if r := spRead(t, string(a.ID)); r.state != StateActive || r.grace.Valid || r.cascade.Valid || r.suspendedAt.Valid || r.killCascade.Valid {
		t.Fatalf("new agent %+v", r)
	}
	before := spRead(t, string(a.ID))
	for name, query := range map[string]string{
		"suspended without grace": `UPDATE agents SET state = 'suspended_pending_sponsor' WHERE id = $1`,
		"unknown state":           `UPDATE agents SET state = 'paused' WHERE id = $1`,
		"grace while active":      `UPDATE agents SET sponsor_grace_until = now() WHERE id = $1`,
		"killed without claim":    `UPDATE agents SET sponsor_killed_at = now() WHERE id = $1`,
	} {
		if _, err := spApp(t, tenant, query, a.ID); spCode(err) != "23514" {
			t.Fatalf("%s: %v (%s), want 23514", name, err, spCode(err))
		}
	}
	if r := spRead(t, string(a.ID)); r.String() != before.String() {
		t.Fatalf("a refused update changed the row: %+v -> %+v", before, r)
	}
}

// TestSponsorPolicyHTTP (F21): GET is the default until an admin PUT; operator and agent-owner PUT are 403, a role
// without agent.manage GET is 403, a PUT of 0 is 400; the PUT is audited.
func TestSponsorPolicyHTTP(t *testing.T) {
	tenant := mustID(t)
	handler := runHandler(mustFixture(t).app)
	get := call(t, handler, http.MethodGet, "/v1/agent-sponsor-policy", tenant, "agent-owner", "", "", nil)
	if got := decodeOK[map[string]any](t, get, 200); got["grace_period_hours"] != float64(168) || got["source"] != "default" || len(got) != 2 {
		t.Fatalf("default policy %v", got)
	}
	for _, role := range []string{"operator", "agent-owner"} {
		rec := call(t, handler, http.MethodPut, "/v1/agent-sponsor-policy", tenant, role, "put-"+role, "", bytes.NewBufferString(`{"grace_period_hours":24}`))
		assertError(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	}
	assertError(t, call(t, handler, http.MethodGet, "/v1/agent-sponsor-policy", tenant, "reviewer", "", "", nil), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	for name, body := range map[string]string{"zero": `{"grace_period_hours":0}`, "too long": `{"grace_period_hours":721}`, "missing": `{}`, "unknown": `{"grace_period_hours":24,"x":1}`} {
		rec := call(t, handler, http.MethodPut, "/v1/agent-sponsor-policy", tenant, "admin", "bad-"+strings.ReplaceAll(name, " ", "-"), "", bytes.NewBufferString(body))
		assertError(t, rec, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	if n := spCount(t, `SELECT count(*) FROM agent_sponsor_policies WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("a refused PUT wrote %d rows", n)
	}
	put := call(t, handler, http.MethodPut, "/v1/agent-sponsor-policy", tenant, "admin", "put-admin", "", bytes.NewBufferString(`{"grace_period_hours":24}`))
	if got := decodeOK[map[string]any](t, put, 200); got["grace_period_hours"] != float64(24) || got["source"] != "tenant" || got["version"] != float64(1) || got["updated_at"] == nil {
		t.Fatalf("stored policy %v", got)
	}
	if got := decodeOK[map[string]any](t, call(t, handler, http.MethodGet, "/v1/agent-sponsor-policy", tenant, "operator", "", "", nil), 200); got["grace_period_hours"] != float64(24) || got["source"] != "tenant" {
		t.Fatalf("read back %v", got)
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.sponsor_policy.update'`, tenant); n != 1 {
		t.Fatalf("%d policy audit rows", n)
	}
	if n := spCount(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 'put-admin' AND event_type = 'agp.agent.sponsor-policy.updated'`, tenant); n != 1 {
		t.Fatalf("%d policy events", n)
	}
	off := NewHandler(NewService(mustFixture(t).app, WithPack(func(context.Context) bool { return false })))
	assertError(t, call(t, off, http.MethodGet, "/v1/agent-sponsor-policy", tenant, "admin", "", "", nil), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

// TestSponsorPolicyTenancy (F22): bound to B, A's policy is invisible, an insert naming A is refused and an UPDATE
// of A's row touches nothing.
func TestSponsorPolicyTenancy(t *testing.T) {
	tenant, other := mustID(t), mustID(t)
	svc := spService(t)
	if _, err := svc.SetSponsorPolicy(spCtx(t, tenant, "admin", "pol-"+mustID(t)), SponsorPolicyInput{GraceHours: intPtr(24)}); err != nil {
		t.Fatal(err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := mustFixture(t).app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_sponsor_policies`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("bound to B, %d policies visible (%v)", visible, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE agent_sponsor_policies SET grace_period_hours = 1 WHERE tenant_id = $1`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 0 {
		t.Fatalf("bound to B, an UPDATE of A's policy touched %d rows", n)
	}
	_ = tx.Rollback()
	if _, err := spApp(t, other, `INSERT INTO agent_sponsor_policies (tenant_id, grace_period_hours, version, updated_at) VALUES ($1, 1, 1, now())`, tenant); err == nil {
		t.Fatal("bound to B, an insert naming A was accepted")
	}
	got, err := svc.SponsorPolicy(spCtx(t, other, "admin", ""))
	if err != nil || got.GraceHours != 168 || got.Source != "default" {
		t.Fatalf("B reads %+v %v", got, err)
	}
	got, err = svc.SponsorPolicy(spCtx(t, tenant, "admin", ""))
	if err != nil || got.GraceHours != 24 {
		t.Fatalf("A reads %+v %v", got, err)
	}
}

// TestSponsorKillManualRepair (F32): the documented repair UPDATE of a stuck claim, run as tenancy_app under
// SET LOCAL app.tenant_id, is accepted; then the pending list and the operator query return nothing.
func TestSponsorKillManualRepair(t *testing.T) {
	tenant, sponsor := mustID(t), mustID(t)
	clock := &spClock{now: time.Now().UTC().Add(-300 * time.Hour)}
	svc := spService(t, WithClock(clock.Now))
	a := spCreate(t, svc, tenant, sponsor)
	spSuspend(t, svc, tenant, mustID(t), sponsor)
	clock.Set(time.Now().UTC())
	if kills, err := svc.ClaimSponsorKills(context.Background(), tenant); err != nil || len(kills) != 1 {
		t.Fatalf("claim %v %v", kills, err)
	}
	app := mustFixture(t).app
	// listed runs the operator query of spec Observability as tenancy_app under SET LOCAL app.tenant_id.
	listed := func(query string) int {
		t.Helper()
		tx, err := app.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`SET LOCAL app.tenant_id = '` + tenant + `'`); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			n++
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := listed(`SELECT id FROM agents WHERE sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL`); n != 1 {
		t.Fatalf("the stuck claim is not visible (%d)", n)
	}
	repair := `UPDATE agents SET sponsor_killed_at = now() WHERE id = '` + string(a.ID) + `' AND sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL`
	tx, err := app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`SET LOCAL app.tenant_id = '` + tenant + `'`); err != nil {
		t.Fatal(err)
	}
	res, err := tx.Exec(repair)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("repair refused: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("repair touched %d rows", n)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	operatorQuery := `SELECT id, state, sponsor_grace_until, sponsor_kill_attempted_at FROM agents WHERE (sponsor_kill_cascade_id IS NOT NULL AND sponsor_killed_at IS NULL)
		OR (state = 'suspended_pending_sponsor' AND deleted_at IS NULL AND sponsor_grace_until < now() - interval '1 hour' AND sponsor_kill_cascade_id IS DISTINCT FROM suspension_cascade_id)`
	if n := listed(operatorQuery); n != 0 {
		t.Fatalf("the operator query still lists %d agents", n)
	}
	if kills, err := svc.ClaimSponsorKills(context.Background(), tenant); err != nil || len(kills) != 0 {
		t.Fatalf("pending after repair %v %v", kills, err)
	}
}

// TestSuspendKeyPreoccupied (F33): an outbox event of another type under an agent's suspension key (an agent.manage
// holder chooses its Idempotency-Key) fails the page; the agent stays active and no suspension is audited.
func TestSuspendKeyPreoccupied(t *testing.T) {
	tenant, sponsor := mustID(t), mustID(t)
	svc := spService(t)
	a := spCreate(t, svc, tenant, sponsor)
	cascade := mustID(t)
	if _, err := svc.Create(spCtx(t, tenant, "admin", SuspensionKey(cascade, string(a.ID))), spInput("squatter", mustID(t))); err != nil {
		t.Fatalf("pre-occupying create: %v", err)
	}
	if _, err := svc.SuspendSponsoredPage(context.Background(), tenant, []string{sponsor}, cascade, spEnv, ""); err == nil {
		t.Fatal("a pre-occupied suspension key was accepted")
	}
	if r := spRead(t, string(a.ID)); r.state != StateActive || r.cascade.Valid {
		t.Fatalf("agent %+v", r)
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.suspend'`, tenant); n != 0 {
		t.Fatalf("%d suspension audit rows", n)
	}
}

// TestSponsorPolicyConcurrentAndReplay (F38): two concurrent first PUTs under different keys both succeed and end
// at version 2; a replayed key returns the stored policy and writes no second audit row.
func TestSponsorPolicyConcurrentAndReplay(t *testing.T) {
	tenant := mustID(t)
	svc := spService(t)
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, 2)
	for i, hours := range []int{24, 48} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = svc.SetSponsorPolicy(spCtx(t, tenant, "admin", fmt.Sprintf("first-%d", i)), SponsorPolicyInput{GraceHours: intPtr(hours)})
		}()
	}
	close(start)
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("concurrent first PUTs: %v", errs)
	}
	stored, err := svc.SponsorPolicy(spCtx(t, tenant, "admin", ""))
	if err != nil || stored.Version != 2 || stored.Source != "tenant" {
		t.Fatalf("after two PUTs %+v %v", stored, err)
	}
	audits := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.sponsor_policy.update'`, tenant)
	if audits != 2 {
		t.Fatalf("%d audit rows", audits)
	}
	replay, err := svc.SetSponsorPolicy(spCtx(t, tenant, "admin", "first-0"), SponsorPolicyInput{GraceHours: intPtr(24)})
	if err != nil || replay.Version != 2 || replay.GraceHours != stored.GraceHours {
		t.Fatalf("replay %+v %v, want the stored %+v", replay, err, stored)
	}
	if n := spCount(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.sponsor_policy.update'`, tenant); n != audits {
		t.Fatalf("the replay wrote an audit row (%d)", n)
	}
	if again, _ := svc.SponsorPolicy(spCtx(t, tenant, "admin", "")); again.Version != 2 {
		t.Fatalf("the replay wrote: %+v", again)
	}
}
