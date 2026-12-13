//go:build integration

package hitl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// itKillGuard is the kill guard control-api and the worker compose: kill.PostgresChecker over
// db, the tenant's live kill_records under RLS. kill.NewGuard refuses only a nil checker, so a nil guard
// here (every create 503, every resume failed) cannot happen silently: the tests that file approvals
// would fail.
func itKillGuard(db *sql.DB) *kill.Guard {
	g, err := kill.NewGuard(kill.PostgresChecker{DB: db})
	if err != nil {
		return nil
	}
	return g
}

// insertKill inserts a live kill_records row (agent_id NULL) as the migration superuser and deletes it
// in t.Cleanup: the stack is shared by the package's tests.
func (s *stack) insertKill(t *testing.T, tenant, scope, scopeID string) string {
	t.Helper()
	id := newID(t)
	if _, err := s.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key, request_sha256)
		VALUES ($1,$2,$3,$4,'hitl kill test',$5,$6,$7,$8)`, id, tenant, scope, scopeID, s.fx.Approver, time.Now().Add(-time.Minute).UTC(),
		"hitl-kill-"+id, strings.Repeat("a", 64)); err != nil {
		t.Fatalf("insert %s kill: %v", scope, err)
	}
	t.Cleanup(func() { _, _ = s.admin.Exec(`DELETE FROM kill_records WHERE id = $1`, id) })
	return id
}

// erringChecker is a kill checker that can never decide (kill_records unreadable).
type erringChecker struct{}

func (erringChecker) Check(context.Context, kill.Subject) (kill.Decision, error) {
	return kill.Decision{}, kill.ErrUnavailable
}

// requestStates reads a request's state, resume state and token state as the superuser.
func (s *stack) requestStates(t testing.TB, id string) string {
	t.Helper()
	var state, resume, token string
	if err := s.admin.QueryRow(`SELECT state, resume_state, token_state FROM hitl_approval_requests WHERE id = $1`, id).Scan(&state, &resume, &token); err != nil {
		t.Fatal(err)
	}
	return state + "/" + resume + "/" + token
}

// killEvent is one approval event's type, its data's reason and kill_id_sha256 (with whether each is
// present), its key and its audit row's actor (joined on the trace).
type killEvent struct {
	eventType, reason, digest, key, actor string
	hasReason, hasDigest                  bool
}

// eventsOf reads the request's events of type eventType, oldest first.
func (s *stack) eventsOf(t testing.TB, tenant, id, eventType string) []killEvent {
	t.Helper()
	rows, err := s.admin.Query(`SELECT o.event_type, o.payload->'data'->>'reason', o.payload->'data'->>'kill_id_sha256', o.idempotency_key,
			coalesce((SELECT a.actor FROM audit_events a WHERE a.tenant_id = o.tenant_id AND a.trace_id = split_part(o.payload->>'traceparent', '-', 2)
				AND a.action LIKE 'agp.approval.%' ORDER BY a.sequence DESC LIMIT 1), '')
		FROM outbox_events o WHERE o.tenant_id = $1 AND o.aggregate_id = $2 AND o.event_type = $3 ORDER BY o.id`, tenant, id, eventType)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []killEvent
	for rows.Next() {
		var e killEvent
		var reason, digest sql.NullString
		if err = rows.Scan(&e.eventType, &reason, &digest, &e.key, &e.actor); err != nil {
			t.Fatal(err)
		}
		e.reason, e.hasReason, e.digest, e.hasDigest = reason.String, reason.Valid, digest.String, digest.Valid
		out = append(out, e)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// objectCount is how many objects the stack's object store holds.
func (s *stack) objectCount() int {
	s.objects.mu.Lock()
	defer s.objects.mu.Unlock()
	return len(s.objects.objects)
}

// TestKillGuardsHITLCreateAndResume: over the real kill reader, another tenant's kill
// refuses nothing; an agent kill on the requester refuses its next filing (403, nothing stored) and its
// approved request's resume (failed with the kill's reason and digest, no token, no gateway call); a
// resume whose kill check cannot decide, or that has no guard, fails with reason kill_unavailable and
// mints nothing.
func TestKillGuardsHITLCreateAndResume(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	gateway := &refusingGateway{}
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway))...)
	h := NewHandler(svc)
	file := func(refund string, amount int) (string, *http.Response, string) {
		t.Helper()
		run := newID(t)
		rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "kill-create-"+run), http.MethodPost, "/v1/approvals", s.createBody(t, refund, amount, run))
		return run, rec.Result(), rec.Body.String()
	}

	// 1. A tenant kill in the other tenant: three approvals are filed and approved.
	s.insertKill(t, fx.OtherTenantID, "tenant", fx.OtherTenantID)
	approved := make([]string, 0, 3)
	for i, refund := range []string{"rf_kg01", "rf_kg02", "rf_kg03"} {
		run, res, body := file(refund, 11+i)
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("step 1: filing %d = %d %s", i+1, res.StatusCode, body)
		}
		var created ApprovalRequest
		if err := json.Unmarshal([]byte(body), &created); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "kill-approve-"+run), http.MethodPost, "/v1/approvals/"+created.ID+"/approve", nil), 200, "")
		approved = append(approved, created.ID)
	}
	a1, a2, a3 := approved[0], approved[1], approved[2]

	// 2. An agent kill on the requester: the next filing is 403 with empty details and nothing stored.
	agentKill := s.insertKill(t, fx.TenantID, "agent", fx.Requester)
	objects := s.objectCount()
	run, res, body := file("rf_kg04", 14)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, `"code":"ERROR_CODE_V1_PERMISSION_DENIED"`) {
		t.Fatalf("step 2: killed filing = %d %s, want 403 PERMISSION_DENIED", res.StatusCode, body)
	}
	var refusal struct {
		Details []string `json:"details"`
	}
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || len(refusal.Details) != 0 {
		t.Fatalf("step 2: refusal details %v (%v), want empty: %s", refusal.Details, err, body)
	}
	var rows int
	if err := s.admin.QueryRow(`SELECT count(*) FROM hitl_approval_requests WHERE agent_run_id = $1`, run).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("step 2: %d approval rows name the killed filing's run (%v), want 0", rows, err)
	}
	if got := s.objectCount(); got != objects {
		t.Fatalf("step 2: the killed filing stored %d objects", got-objects)
	}

	// 3. A1's resume is refused by the agent kill: failed, no token, no gateway call, the kill's reason
	// and digest on agp.approval.resumed.
	keys := s.valkeyKeys(t)
	outcome, err := WorkflowActivities{Service: svc}.ResumeApproval(context.Background(), fx.TenantID, a1)
	if err != nil || outcome != ResumeFailed {
		t.Fatalf("step 3: resume of A1 = %q %v, want failed and nil", outcome, err)
	}
	if gateway.calls != 0 {
		t.Fatalf("step 3: the gateway was called %d times for a killed call", gateway.calls)
	}
	if got := s.requestStates(t, a1); got != "approved/failed/none" {
		t.Fatalf("step 3: A1 = %s, want approved/failed/none", got)
	}
	if got := s.valkeyKeys(t); got != keys {
		t.Fatalf("step 3: Valkey holds %d keys after the refused resume, want %d", got, keys)
	}
	if got := strings.Join(s.events(t, fx.TenantID, a1), ","); !strings.HasSuffix(got, ",agp.approval.resumed") {
		t.Fatalf("step 3: A1's events %s, want agp.approval.resumed last", got)
	}
	resumed := s.eventsOf(t, fx.TenantID, a1, EventResumed)
	if len(resumed) != 1 || resumed[0].reason != kill.ReasonKillSwitch || resumed[0].digest != kill.IDDigest(agentKill) {
		t.Fatalf("step 3: A1's resumed events %+v, want one with reason kill_switch and the agent kill's digest", resumed)
	}

	// 4. A resume whose kill check cannot decide, and one with no guard: failed with reason
	// kill_unavailable and no digest, nothing minted, no gateway call.
	for name, c := range map[string]struct {
		id    string
		guard *kill.Guard
	}{
		"undecided": {a2, func() *kill.Guard {
			g, err := kill.NewGuard(erringChecker{})
			if err != nil {
				t.Fatal(err)
			}
			return g
		}()},
		"no guard": {a3, nil},
	} {
		other := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithGateway(gateway), WithKillGuard(c.guard))...)
		outcome, err := WorkflowActivities{Service: other}.ResumeApproval(context.Background(), fx.TenantID, c.id)
		if err != nil || outcome != ResumeFailed {
			t.Fatalf("step 4 (%s): resume = %q %v, want failed and nil", name, outcome, err)
		}
		if got := s.requestStates(t, c.id); got != "approved/failed/none" {
			t.Fatalf("step 4 (%s): request = %s, want approved/failed/none", name, got)
		}
		resumed := s.eventsOf(t, fx.TenantID, c.id, EventResumed)
		if len(resumed) != 1 || resumed[0].reason != ReasonKillUnavailable || resumed[0].hasDigest {
			t.Fatalf("step 4 (%s): resumed events %+v, want one with reason kill_unavailable and no kill_id_sha256", name, resumed)
		}
	}
	if gateway.calls != 0 {
		t.Fatalf("step 4: the gateway was called %d times", gateway.calls)
	}
	if got := s.valkeyKeys(t); got != keys {
		t.Fatalf("step 4: Valkey holds %d keys, want %d", got, keys)
	}
}

// TestSettleKilledPage: the containment's approval step over Postgres. With no kill, and
// under kills that do not cover this test's requests (the chain's agent, another version, capability,
// purpose or tenant), nothing is settled; a version kill expires the pending request and fails the
// waiting resume of its run, leaves the in-flight one, writes under fresh keys a squatter could not
// take first, as the containment's service actor, with the kill's reason and digest, and repeats
// nothing; a request that cannot be settled is reported kill_failed without blocking the requests after
// it; a request another transaction holds locked is skipped, never waited on.
func TestSettleKilledPage(t *testing.T) {
	s := mustStack(t)
	fx := s.fx
	svc := NewService(s.app, append(append([]Option{}, s.options...), WithWorkflows(quietWorkflows{}), WithCascadePageSize(1))...)
	h := NewHandler(svc)
	bound, err := tenancy.WithTenant(context.Background(), fx.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	file := func(name, refund string, amount int, run string) string {
		t.Helper()
		time.Sleep(2 * time.Millisecond) // request ids of distinct milliseconds keep the filing order
		rec := serve(t, h, filerCtx(t, fx.TenantID, fx.Requester, "agent-owner", "kill-settle-"+refund), http.MethodPost, "/v1/approvals", s.createBody(t, refund, amount, run))
		wantStatus(t, rec, 201, "")
		id := decodeRequest(t, rec).ID
		names[id] = name
		return id
	}
	approve := func(id string) {
		t.Helper()
		wantStatus(t, serve(t, h, actorCtx(t, fx.TenantID, fx.Approver, "admin", "kill-settle-approve-"+id), http.MethodPost, "/v1/approvals/"+id+"/approve", nil), 200, "")
	}
	versionOf := func(run string) string {
		t.Helper()
		var v string
		if err := s.admin.QueryRow(`SELECT agent_version_id::text FROM agent_runs WHERE id = $1`, run).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// settle runs SettleKilledPage from the first page until Done (at most 200 pages) under the tenant's
	// live kills, and returns this test's settlements as name|kill|result and the first error.
	settle := func(ctx context.Context, killNames map[string]string) ([]string, error) {
		t.Helper()
		kills, err := kill.LiveKills(ctx, s.app, time.Now())
		if err != nil {
			t.Fatalf("live kills: %v", err)
		}
		ours := []string{}
		after := ""
		for pages := 0; ; pages++ {
			if pages == 200 {
				t.Fatalf("settle did not finish within 200 pages (cursor %q)", after)
			}
			page, err := svc.SettleKilledPage(ctx, fx.TenantID, kills, time.Now(), after)
			if err != nil {
				return ours, err
			}
			for _, st := range page.Settled {
				if name, ok := names[st.ApprovalID]; ok {
					ours = append(ours, name+"|"+killNames[st.KillID]+"|"+st.Result)
				}
			}
			if page.Done {
				return ours, nil
			}
			after = page.Last
		}
	}
	states := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for id, name := range names {
			out[name] = s.requestStates(t, id)
		}
		return out
	}
	eventCount := func() int {
		t.Helper()
		n := 0
		for id := range names {
			n += len(s.events(t, fx.TenantID, id))
		}
		return n
	}
	wantOurs := func(step string, got []string, err error, want ...string) {
		t.Helper()
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: settlements %v (%v), want %v", step, got, err, want)
		}
	}

	r1, r2, r3 := newID(t), newID(t), newID(t)
	p1 := file("P1", "rf_ks01", 21, r1)
	ap := file("AP", "rf_ks02", 22, r1)
	inFlight := file("IF", "rf_ks03", 23, r1)
	p2 := file("P2", "rf_ks04", 24, r2)
	file("P3", "rf_ks05", 25, r2)
	p4 := file("P4", "rf_ks06", 26, r3)
	file("P5", "rf_ks07", 27, r3)
	approve(ap)
	approve(inFlight)
	if _, err = s.admin.Exec(`UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $2 WHERE id = $1`, inFlight, newID(t)); err != nil {
		t.Fatal(err)
	}
	initial := map[string]string{"P1": "pending/waiting/none", "AP": "approved/waiting/none", "IF": "approved/waiting/issued",
		"P2": "pending/waiting/none", "P3": "pending/waiting/none", "P4": "pending/waiting/none", "P5": "pending/waiting/none"}
	if got := states(); !maps.Equal(got, initial) {
		t.Fatalf("filed rows %v, want %v", got, initial)
	}

	// 1. No kill in the tenant: nothing of this test is settled.
	got, err := settle(bound, nil)
	wantOurs("step 1", got, err)
	if got := states(); !maps.Equal(got, initial) {
		t.Fatalf("step 1: rows %v, want unchanged", got)
	}

	// 2. Kills that do not cover these requests, each alone: the agent every filing's chain names (the
	// containment judges no chain), another version, capability, purpose and tenant.
	for _, k := range []struct{ tenant, scope, scopeID string }{
		{fx.TenantID, "agent", fx.Approver},
		{fx.TenantID, "agent_version", newID(t)},
		{fx.TenantID, "tool", "other.capability"},
		{fx.TenantID, "purpose", "other-purpose"},
		{fx.OtherTenantID, "tenant", fx.OtherTenantID},
	} {
		id := s.insertKill(t, k.tenant, k.scope, k.scopeID)
		got, err := settle(bound, nil)
		wantOurs("step 2 ("+k.scope+")", got, err)
		if rows := states(); !maps.Equal(rows, initial) {
			t.Fatalf("step 2 (%s): rows %v, want unchanged", k.scope, rows)
		}
		if _, err = s.admin.Exec(`DELETE FROM kill_records WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}

	// 3. A version kill K1 on R1's version, after a squatter took P1's nonce-less key: P1 expires and AP's
	// resume fails, under fresh keys of the kill and row, as the containment's actor, with the kill's
	// reason and digest; IF and the others are unchanged.
	k1 := s.insertKill(t, fx.TenantID, "agent_version", versionOf(r1))
	squatter := newID(t)
	if err = s.inTenant(fx.TenantID, func(ctx context.Context, tx *sql.Tx) error {
		scope, _ := tenancy.FromContext(ctx)
		actor := Actor{PrincipalID: squatter, Role: "admin", RequestID: itRequestID, TraceID: itTrace, SpanID: itSpan,
			IdempotencyKey: kill.ContainmentPrefix(k1, p1), Environment: "staging"}
		return svc.emit(ctx, tx, scope, actor, time.Now().UTC().Truncate(time.Microsecond), "other.module.mutate", squatter, squatter,
			"other.module.mutated", map[string]string{"state": "squatted"})
	}); err != nil {
		t.Fatalf("step 3: pre-occupy P1's nonce-less key: %v", err)
	}
	killNames := map[string]string{k1: "K1"}
	got, err = settle(bound, killNames)
	wantOurs("step 3", got, err, "P1|K1|"+SettleCancelled, "AP|K1|"+SettleResumeCancelled)
	after3 := withStates(initial, map[string]string{"P1": "expired/waiting/none", "AP": "approved/failed/none"})
	if rows := states(); !maps.Equal(rows, after3) {
		t.Fatalf("step 3: rows %v, want %v", rows, after3)
	}
	for _, c := range []struct {
		id, eventType, sequence string
	}{
		{p1, EventExpired, "agp.approval.requested,agp.approval.expired"},
		{ap, EventResumed, "agp.approval.requested,agp.approval.approved,agp.approval.resumed"},
	} {
		if got := strings.Join(s.events(t, fx.TenantID, c.id), ","); got != c.sequence {
			t.Fatalf("step 3: %s events %s, want %s", names[c.id], got, c.sequence)
		}
		events := s.eventsOf(t, fx.TenantID, c.id, c.eventType)
		prefix := kill.ContainmentPrefix(k1, c.id)
		if len(events) != 1 {
			t.Fatalf("step 3: %s has %d %s events, want 1", names[c.id], len(events), c.eventType)
		}
		e := events[0]
		if e.reason != kill.ReasonKillSwitch || e.digest != kill.IDDigest(k1) || !strings.HasPrefix(e.key, prefix+":") || e.key == prefix ||
			e.actor != "service:kill-containment" {
			t.Fatalf("step 3: %s's %s = %+v, want reason kill_switch, K1's digest, a key under %s: and actor service:kill-containment",
				names[c.id], c.eventType, e, prefix)
		}
	}

	// 4. Settling again settles nothing and writes nothing.
	events := eventCount()
	got, err = settle(bound, killNames)
	wantOurs("step 4", got, err)
	if n := eventCount(); n != events {
		t.Fatalf("step 4: %d events, want %d", n, events)
	}
	if rows := states(); !maps.Equal(rows, after3) {
		t.Fatalf("step 4: rows %v, want %v", rows, after3)
	}

	// 5. P2's event insert fails (a temporary trigger): P2 is kill_failed and stays pending, P3 after it
	// is still expired; once the trigger is gone, P2 is expired.
	fn := "kill_settle_fail_" + strings.ReplaceAll(newID(t), "-", "")
	dropTrigger := func() {
		_, _ = s.admin.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON outbox_events`)
		_, _ = s.admin.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	}
	t.Cleanup(dropTrigger)
	if _, err = s.admin.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'settlement refused'; END; $$`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.admin.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON outbox_events FOR EACH ROW WHEN (NEW.aggregate_id = '%s') EXECUTE FUNCTION %s()`, fn, p2, fn)); err != nil {
		t.Fatal(err)
	}
	k2 := s.insertKill(t, fx.TenantID, "agent_version", versionOf(r2))
	killNames[k2] = "K2"
	got, err = settle(bound, killNames)
	wantOurs("step 5", got, err, "P2|K2|"+SettleKillFailed, "P3|K2|"+SettleCancelled)
	after5 := withStates(after3, map[string]string{"P3": "expired/waiting/none"})
	if rows := states(); !maps.Equal(rows, after5) {
		t.Fatalf("step 5: rows %v, want %v", rows, after5)
	}
	dropTrigger()
	got, err = settle(bound, killNames)
	wantOurs("step 5 (trigger dropped)", got, err, "P2|K2|"+SettleCancelled)
	after5 = withStates(after5, map[string]string{"P2": "expired/waiting/none"})
	if rows := states(); !maps.Equal(rows, after5) {
		t.Fatalf("step 5 (trigger dropped): rows %v, want %v", rows, after5)
	}

	// 6. Another transaction holds P4 locked: under an agent kill on the requester P5 is expired within
	// a 5 s deadline and P4 is skipped (still pending, IF still in flight); once the lock is gone, P4 is
	// expired.
	holder, err := s.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	var locked string
	if err = holder.QueryRow(`SELECT id::text FROM hitl_approval_requests WHERE id = $1 FOR UPDATE`, p4).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	k3 := s.insertKill(t, fx.TenantID, "agent", fx.Requester)
	killNames[k3] = "K3"
	deadline, cancel := context.WithTimeout(bound, 5*time.Second)
	got, err = settle(deadline, killNames)
	cancel()
	wantOurs("step 6", got, err, "P5|K3|"+SettleCancelled)
	after6 := withStates(after5, map[string]string{"P5": "expired/waiting/none"})
	if rows := states(); !maps.Equal(rows, after6) {
		t.Fatalf("step 6: rows %v, want %v (P4 pending, IF in flight)", rows, after6)
	}
	if err = holder.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		t.Fatal(err)
	}
	got, err = settle(bound, killNames)
	wantOurs("step 6 (lock released)", got, err, "P4|K3|"+SettleCancelled)
	after6 = withStates(after6, map[string]string{"P4": "expired/waiting/none"})
	if rows := states(); !maps.Equal(rows, after6) {
		t.Fatalf("step 6 (lock released): rows %v, want %v", rows, after6)
	}
}

// withStates is base with the changes applied.
func withStates(base, changes map[string]string) map[string]string {
	out := maps.Clone(base)
	maps.Copy(out, changes)
	return out
}
