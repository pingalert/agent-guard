//go:build integration

package kill

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow (integration
// requirement: "kill one agent, gateway denies within TTL, workers may be down, authorized
// recovery restores only that scope"). Extends the real fabric harness from
// integration_test.go (: startPostgres/startValkey/newFabric, real Postgres +
// Valkey, no AGP worker anywhere in the process) with this change's recovery routes. Proves
// the whole lifecycle end to end: engage denies the named agent under the test TTL; a
// second, unrelated tool-scope kill keeps denying its own subject throughout; acknowledge
// is required before re-enable (unacknowledged is 400); a wrong scope confirmation fails
// closed (400); re-enable restores allow for exactly the confirmed agent -- and only that
// agent, never the unrelated bystander tool kill; a replay with the same confirmation is
// idempotent (200); a differing one against the same already-re-enabled kill is 409; and
// the recovery UPDATE, its audit row and its outbox event commit atomically and never leak
// tenant/scope identifiers into the audit payload.
func requestFor(t *testing.T, ctx context.Context, method, path, body string) *http.Request {
	t.Helper()
	return httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
}

func doRequest(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeView(t *testing.T, w *httptest.ResponseRecorder) KillRecoveryViewV1 {
	t.Helper()
	var v KillRecoveryViewV1
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode KillRecoveryViewV1: %v: %s", err, w.Body.String())
	}
	return v
}

func TestKillRecoveryDrillEngageDenyAcknowledgeReenableAllow(t *testing.T) {
	fx := loadDrill(t)
	ttl := time.Duration(fx.TTLSeconds) * time.Second
	resetHTTP()
	t.Cleanup(resetHTTP)

	f := newFabric(t, ttl)
	if err := RegisterRecoveryRoutes(f.service); err != nil {
		t.Fatal(err)
	}
	f.handler = NewHandler(f.service) // rebuild: pick up the routes just registered

	f.seedTenant(t, fx.TenantID)
	f.startHeartbeat(t) // workers may be down: this is the only process on the deny path
	ctx := context.Background()
	gw := f.gatewayPoller(t, f.dir)
	waitFor(t, 10*time.Second, "bootstrap snapshot", func() bool { _, err := gw.Snapshot(ctx, fx.TenantID); return err == nil })

	operator := operatorCtx(t, fx.TenantID, fx.Operator.PrincipalID, "operator", fx.Operator.IdempotencyKey+"-drill-agent")
	agentBody := `{"scope":"agent","scope_id":"` + fx.Run.AgentID + `","reason":"drill: kill one agent"}`
	w := engage(t, f.handler, operator, agentBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("engage agent kill status = %d: %s", w.Code, w.Body.String())
	}
	var agentKill KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &agentKill); err != nil {
		t.Fatal(err)
	}

	// A second, unrelated kill (tool scope, a tool the agent subject below never calls)
	// that must never be touched by recovering the first: proves re-enable "restores ONLY
	// that scope."
	unrelatedTool := fx.Run.Tools[1]
	toolOperator := operatorCtx(t, fx.TenantID, fx.Operator.PrincipalID, "operator", fx.Operator.IdempotencyKey+"-drill-tool")
	toolBody := `{"scope":"tool","scope_id":"` + unrelatedTool + `","reason":"drill: unrelated bystander kill"}`
	wTool := engage(t, f.handler, toolOperator, toolBody)
	if wTool.Code != http.StatusCreated {
		t.Fatalf("engage tool kill status = %d: %s", wTool.Code, wTool.Body.String())
	}

	agentSubject := Subject{TenantID: fx.TenantID, AgentID: fx.Run.AgentID, AgentVersionID: fx.Run.AgentVersionID, Purpose: fx.Run.Purpose, Tool: fx.Run.Tools[0]}
	toolSubject := Subject{TenantID: fx.TenantID, AgentID: fx.Bystander.AgentID, AgentVersionID: fx.Bystander.AgentVersionID, Purpose: fx.Bystander.Purpose, Tool: unrelatedTool}

	waitFor(t, time.Duration(fx.DeadlineSeconds)*time.Second, "agent kill to deny", func() bool {
		d, err := gw.Check(ctx, agentSubject)
		return err == nil && d.Denied && d.Scope == ScopeAgent
	})
	waitFor(t, time.Duration(fx.DeadlineSeconds)*time.Second, "tool kill to deny", func() bool {
		d, err := gw.Check(ctx, toolSubject)
		return err == nil && d.Denied && d.Scope == ScopeTool
	})

	// Unacknowledged re-enable is 400 (never silently un-kills).
	reenableBody := `{"scope":"agent","scope_id":"` + fx.Run.AgentID + `"}`
	wEarly := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", reenableBody))
	if wEarly.Code != http.StatusBadRequest {
		t.Fatalf("unacknowledged reenable status = %d: %s", wEarly.Code, wEarly.Body.String())
	}

	// Acknowledge; idempotent replay never conflicts.
	wAck := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/ack", "{}"))
	if wAck.Code != http.StatusOK {
		t.Fatalf("ack status = %d: %s", wAck.Code, wAck.Body.String())
	}
	acked := decodeView(t, wAck)
	if acked.AckAt == nil || acked.MTTKMs == nil {
		t.Fatalf("ack view missing ack_at/mttk_ms: %+v", acked)
	}
	// audit_event_id must name a real audit_events row, never a
	// synthesized "ack:<id>" string.
	if acked.AuditEventID == "" {
		t.Fatalf("ack view missing audit_event_id: %+v", acked)
	}
	var ackAuditExists bool
	if err := f.pg.admin.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_events WHERE id = $1 AND action = 'kill.ack')`, acked.AuditEventID).Scan(&ackAuditExists); err != nil {
		t.Fatal(err)
	}
	if !ackAuditExists {
		t.Fatalf("acked.AuditEventID %q does not name a real kill.ack audit_events row", acked.AuditEventID)
	}
	wAckReplay := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/ack", "{}"))
	if wAckReplay.Code != http.StatusOK {
		t.Fatalf("ack replay status = %d: %s", wAckReplay.Code, wAckReplay.Body.String())
	}

	// A wrong scope confirmation fails closed (400), even though the id is correct.
	wrongScope := `{"scope":"tool","scope_id":"` + fx.Run.Tools[0] + `"}`
	wWrong := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", wrongScope))
	if wWrong.Code != http.StatusBadRequest {
		t.Fatalf("wrong-scope reenable status = %d: %s", wWrong.Code, wWrong.Body.String())
	}
	// The bystander tool kill must still be denied -- the mismatched attempt above touched nothing.
	if d, err := gw.Check(ctx, toolSubject); err != nil || !d.Denied {
		t.Fatalf("tool kill decision after a rejected mismatched reenable attempt = %+v %v", d, err)
	}

	// Correct confirmation re-enables exactly the agent scope.
	confirmed := `{"scope":"agent","scope_id":"` + fx.Run.AgentID + `","evidence":"root cause fixed"}`
	wReenable := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", confirmed))
	if wReenable.Code != http.StatusOK {
		t.Fatalf("reenable status = %d: %s", wReenable.Code, wReenable.Body.String())
	}
	reenabled := decodeView(t, wReenable)
	if reenabled.ReenabledAt == nil {
		t.Fatalf("reenable view missing reenabled_at: %+v", reenabled)
	}
	// audit_event_id now names the NEW kill.reenable row (the "most recent recovery audit
	// event" -- overwritten from ack's, not appended to it), and GET reports the same value.
	if reenabled.AuditEventID == "" || reenabled.AuditEventID == acked.AuditEventID {
		t.Fatalf("reenable view audit_event_id = %q (ack's was %q); want a new, real id", reenabled.AuditEventID, acked.AuditEventID)
	}
	var reenableAuditExists bool
	if err := f.pg.admin.QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_events WHERE id = $1 AND action = 'kill.reenable')`, reenabled.AuditEventID).Scan(&reenableAuditExists); err != nil {
		t.Fatal(err)
	}
	if !reenableAuditExists {
		t.Fatalf("reenabled.AuditEventID %q does not name a real kill.reenable audit_events row", reenabled.AuditEventID)
	}
	wView := doRequest(f.handler, requestFor(t, operator, http.MethodGet, "/v1/kill/"+agentKill.ID, ""))
	if wView.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", wView.Code, wView.Body.String())
	}
	viewed := decodeView(t, wView)
	if viewed.AuditEventID != reenabled.AuditEventID || viewed.Status != "reenabled" {
		t.Fatalf("GET view = %+v, want audit_event_id %q and status reenabled", viewed, reenabled.AuditEventID)
	}

	waitFor(t, time.Duration(fx.DeadlineSeconds)*time.Second, "agent subject to be allowed again", func() bool {
		d, err := gw.Check(ctx, agentSubject)
		return err == nil && !d.Denied
	})
	// Restores ONLY that scope: the unrelated bystander tool kill is still denying.
	if d, err := gw.Check(ctx, toolSubject); err != nil || !d.Denied {
		t.Fatalf("bystander tool kill decision after agent reenable = %+v %v", d, err)
	}

	// Idempotent replay of the exact same confirmation: 200, unchanged.
	wReplay := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", confirmed))
	if wReplay.Code != http.StatusOK {
		t.Fatalf("reenable replay status = %d: %s", wReplay.Code, wReplay.Body.String())
	}
	// A differing confirmation against the same already-reenabled kill: 409.
	differing := `{"scope":"agent","scope_id":"` + fx.Run.AgentID + `","evidence":"a different note"}`
	wConflict := doRequest(f.handler, requestFor(t, operator, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", differing))
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("differing reenable status = %d: %s", wConflict.Code, wConflict.Body.String())
	}

	// The recovery UPDATE, its audit row and its outbox event committed atomically, and the
	// audit payload leaks no raw scope/tenant/principal identifiers.
	var acks, reenables, ackEvents, reenableEvents int
	var payload string
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND ack_at IS NOT NULL AND reenabled_at IS NOT NULL`, agentKill.ID).Scan(&acks); err != nil {
		t.Fatal(err)
	}
	if acks != 1 {
		t.Fatalf("kill_records ack+reenable rows = %d", acks)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.ack' AND outcome = 'success'`).Scan(&reenables); err != nil {
		t.Fatal(err)
	}
	if reenables != 1 {
		t.Fatalf("kill.ack audit rows = %d", reenables)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*), coalesce(max(payload_redacted::text),'') FROM audit_events WHERE action = 'kill.reenable' AND outcome = 'success'`).Scan(&ackEvents, &payload); err != nil {
		t.Fatal(err)
	}
	if ackEvents != 1 {
		t.Fatalf("kill.reenable audit rows = %d", ackEvents)
	}
	for _, leak := range []string{fx.Run.AgentID, fx.TenantID, fx.Operator.PrincipalID} {
		if strings.Contains(payload, leak) {
			t.Fatalf("kill.reenable audit payload leaks %q: %s", leak, payload)
		}
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.reenabled' AND aggregate_id = $1`, agentKill.ID).Scan(&reenableEvents); err != nil {
		t.Fatal(err)
	}
	if reenableEvents != 1 {
		t.Fatalf("platform.kill.reenabled outbox events = %d", reenableEvents)
	}

	// Cross-tenant GET/ack/reenable are a byte-identical 404:
	// tenant B, scoped by real RLS (not an application-level id check), cannot see tenant
	// A's kill at all -- indistinguishable from a wholly unknown id.
	tenantB := "01999999-0000-7000-8000-000000000009"
	f.seedTenant(t, tenantB)
	operatorB := operatorCtx(t, tenantB, fx.Operator.PrincipalID, "operator", fx.Operator.IdempotencyKey+"-tenant-b")
	unknownID := "01999999-0000-7000-8000-0000000000ff"

	wUnknown := doRequest(f.handler, requestFor(t, operatorB, http.MethodGet, "/v1/kill/"+unknownID, ""))
	if wUnknown.Code != http.StatusNotFound {
		t.Fatalf("GET unknown id status = %d: %s", wUnknown.Code, wUnknown.Body.String())
	}
	for name, req := range map[string]*http.Request{
		"get_cross_tenant":      requestFor(t, operatorB, http.MethodGet, "/v1/kill/"+agentKill.ID, ""),
		"ack_cross_tenant":      requestFor(t, operatorB, http.MethodPost, "/v1/kill/"+agentKill.ID+"/ack", "{}"),
		"reenable_cross_tenant": requestFor(t, operatorB, http.MethodPost, "/v1/kill/"+agentKill.ID+"/reenable", confirmed),
	} {
		w := doRequest(f.handler, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d: %s", name, w.Code, w.Body.String())
		}
		if w.Body.String() != wUnknown.Body.String() {
			t.Fatalf("%s: cross-tenant 404 differs from unknown-id 404:\n%s\n%s", name, w.Body.String(), wUnknown.Body.String())
		}
	}
}

// raceBarrier returns a clock function that blocks every caller until exactly n callers
// have reached it, then releases all of them at once (each still sees `at`). This is the
// deterministic, sleep-free synchronization point the race tests below use: Acknowledge
// and Reenable each call s.now() exactly once, right after their own findByID and right
// before their CAS-guarded UPDATE, so blocking there guarantees every concurrent caller
// has already read the same stale, pre-race row before any of them attempts to write it --
// exactly the interleaving the SQL "... IS NULL" guards in recovery.go exist to defend
// against.
func raceBarrier(n int, at time.Time) func() time.Time {
	var mu sync.Mutex
	count := 0
	release := make(chan struct{})
	return func() time.Time {
		mu.Lock()
		count++
		reached := count
		mu.Unlock()
		if reached >= n {
			close(release)
		} else {
			<-release
		}
		return at
	}
}

// TestKillRecoveryAckRace: two operators acknowledge the
// same engaged kill genuinely concurrently. The SQL CAS guard (recovery.go: "... AND
// ack_at IS NULL") must let exactly one of them write; the loser must re-read and return
// the winner's ack_at unchanged, never overwrite it. Exactly one audit row and one outbox
// event are written; both callers get 200 (acknowledge carries no body to conflict over).
// Removing the guard (verified manually, not committed) makes both callers' UPDATE
// succeed, doubling the audit/outbox rows and overwriting ack_at with whichever commits
// last -- this test fails immediately on the row-count assertions below.
func TestKillRecoveryAckRace(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	// Two distinct operators (distinct idempotency keys): concurrent callers of the same
	// logical request would share a key, which the outbox's own UNIQUE(tenant_id,
	// idempotency_key) constraint (migration 0004) would then also reject on its own --
	// that is a real, separate safety net, but it would mask whether THIS test's SQL CAS
	// guard is the one actually doing the work. Distinct keys isolate the guard.
	operator1 := operatorCtx(t, tenantA, operatorID, "operator", "ack-race-key-1")
	operator2 := operatorCtx(t, tenantA, operatorID, "operator", "ack-race-key-2")
	w := engage(t, f.handler, operator1, `{"scope":"agent","scope_id":"`+agentA+`","reason":"ack race drill"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
	}
	var rec KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	at := time.Now().UTC()
	raceSvc := NewService(f.pg.app, f.publisher, WithClock(raceBarrier(2, at)), WithLogger(quiet()))
	operators := [2]context.Context{operator1, operator2}

	var wg sync.WaitGroup
	views := make([]KillRecoveryViewV1, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			views[i], errs[i] = raceSvc.Acknowledge(operators[i], rec.ID)
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: unexpected error %v", i, err)
		}
	}
	if views[0].AckAt == nil || views[1].AckAt == nil || !views[0].AckAt.Equal(*views[1].AckAt) {
		t.Fatalf("both callers must see the same ack_at: %+v %+v", views[0], views[1])
	}

	var acked int
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND ack_at IS NOT NULL`, rec.ID).Scan(&acked); err != nil {
		t.Fatal(err)
	}
	if acked != 1 {
		t.Fatalf("acked rows = %d, want 1 (double-write would still be 1 row but with a later ack_at than the first caller saw)", acked)
	}
	var audits, events int
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.ack' AND outcome = 'success'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("kill.ack audit rows = %d, want exactly 1 (the CAS guard prevents a second write)", audits)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.acknowledged' AND aggregate_id = $1`, rec.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("platform.kill.acknowledged outbox events = %d, want exactly 1", events)
	}
}

// TestKillRecoveryReenableRaceSameConfirmation: two
// concurrent re-enables with the IDENTICAL confirmation. Exactly one performs the write
// (created=true); the loser re-reads the winner's row, finds the same
// digest, and replays (200, created=false) rather than blindly trusting a stale decision.
// Both callers see the same reenabled_at. Exactly one audit row and one outbox event.
func TestKillRecoveryReenableRaceSameConfirmation(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	// Two distinct operators (distinct idempotency keys), same reasoning as
	// TestKillRecoveryAckRace: this isolates the SQL CAS guard from the outbox's own,
	// separate UNIQUE(tenant_id, idempotency_key) safety net.
	operator1 := operatorCtx(t, tenantA, operatorID, "operator", "reenable-race-same-key-1")
	operator2 := operatorCtx(t, tenantA, operatorID, "operator", "reenable-race-same-key-2")
	w := engage(t, f.handler, operator1, `{"scope":"agent","scope_id":"`+agentA+`","reason":"reenable race drill"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
	}
	var rec KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(f.pg.app, f.publisher, WithLogger(quiet())).Acknowledge(operator1, rec.ID); err != nil {
		t.Fatal(err)
	}

	at := time.Now().UTC()
	raceSvc := NewService(f.pg.app, f.publisher, WithClock(raceBarrier(2, at)), WithLogger(quiet()))
	in := ReenableInput{Scope: ptr("agent"), ScopeID: ptr(agentA)}
	operators := [2]context.Context{operator1, operator2}

	var wg sync.WaitGroup
	views := make([]KillRecoveryViewV1, 2)
	createds := make([]bool, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			views[i], createds[i], errs[i] = raceSvc.Reenable(operators[i], rec.ID, in)
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: unexpected error on identical confirmation %v", i, err)
		}
	}
	if createds[0] == createds[1] {
		t.Fatalf("exactly one caller must have performed the write: created = %v %v", createds[0], createds[1])
	}
	if views[0].ReenabledAt == nil || views[1].ReenabledAt == nil || !views[0].ReenabledAt.Equal(*views[1].ReenabledAt) {
		t.Fatalf("both callers must see the same reenabled_at: %+v %+v", views[0], views[1])
	}

	var reenabled, audits, events int
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND reenabled_at IS NOT NULL`, rec.ID).Scan(&reenabled); err != nil {
		t.Fatal(err)
	}
	if reenabled != 1 {
		t.Fatalf("reenabled rows = %d, want 1", reenabled)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.reenable' AND outcome = 'success'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("kill.reenable audit rows = %d, want exactly 1", audits)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.reenabled' AND aggregate_id = $1`, rec.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("platform.kill.reenabled outbox events = %d, want exactly 1", events)
	}
}

// TestKillRecoveryReenableRaceDifferentConfirmation: two
// concurrent re-enables with DIFFERENT confirmations (different evidence). Exactly one
// must win (200, created=true); the other must get 409 -- this is the important-1 fix
// itself: before the fix, the loser blindly returned the winner's 200 view without ever
// comparing digests.
func TestKillRecoveryReenableRaceDifferentConfirmation(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	// Two distinct operators (distinct idempotency keys), same reasoning as
	// TestKillRecoveryAckRace: without this, the outbox's own, separate
	// UNIQUE(tenant_id, idempotency_key) constraint would also produce "one wins, one
	// conflicts" on a shared key regardless of this change's SQL CAS guard, masking whether
	// the guard itself is doing anything. (Verified: with a shared key, this test still
	// passed even after the CAS guard was deliberately removed -- the fix below is what
	// makes it a clean, guard-specific test.)
	operator1 := operatorCtx(t, tenantA, operatorID, "operator", "reenable-race-diff-key-1")
	operator2 := operatorCtx(t, tenantA, operatorID, "operator", "reenable-race-diff-key-2")
	w := engage(t, f.handler, operator1, `{"scope":"agent","scope_id":"`+agentA+`","reason":"reenable race drill diff"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
	}
	var rec KillRecord
	if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(f.pg.app, f.publisher, WithLogger(quiet())).Acknowledge(operator1, rec.ID); err != nil {
		t.Fatal(err)
	}

	at := time.Now().UTC()
	raceSvc := NewService(f.pg.app, f.publisher, WithClock(raceBarrier(2, at)), WithLogger(quiet()))
	operators := [2]context.Context{operator1, operator2}
	inputs := [2]ReenableInput{
		{Scope: ptr("agent"), ScopeID: ptr(agentA), Evidence: ptr("winner note")},
		{Scope: ptr("agent"), ScopeID: ptr(agentA), Evidence: ptr("loser different note")},
	}

	var wg sync.WaitGroup
	createds := make([]bool, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, createds[i], errs[i] = raceSvc.Reenable(operators[i], rec.ID, inputs[i])
		}(i)
	}
	wg.Wait()

	wins, conflicts := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			wins++
			if !createds[i] {
				t.Fatalf("caller %d: won with no error but created=false", i)
			}
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("caller %d: unexpected error %v, want nil or ErrConflict", i, err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("wins=%d conflicts=%d, want exactly one winner (200) and one conflict (409)", wins, conflicts)
	}

	var reenabled, audits, events int
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND reenabled_at IS NOT NULL`, rec.ID).Scan(&reenabled); err != nil {
		t.Fatal(err)
	}
	if reenabled != 1 {
		t.Fatalf("reenabled rows = %d, want 1 (the CAS guard prevents a second write)", reenabled)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'kill.reenable' AND outcome = 'success'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("kill.reenable audit rows = %d, want exactly 1", audits)
	}
	if err := f.pg.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = 'platform.kill.reenabled' AND aggregate_id = $1`, rec.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("platform.kill.reenabled outbox events = %d, want exactly 1", events)
	}
}

func ptr(s string) *string { return &s }

// TestKillRecoveryExpiredIsTerminal: an engaged kill whose
// expires_at has passed is terminal -- neither acknowledge nor re-enable succeeds (412),
// and View reports status "expired". An already-acknowledged kill that later expires
// still replays acknowledge (its own earlier success is preserved) but still refuses
// re-enable. Uses a second Service bound to the same db/publisher with a fixed clock set
// past the kill's expiry, instead of a real sleep.
func TestKillRecoveryExpiredIsTerminal(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	engagedAt := time.Now().UTC()
	later := NewService(f.pg.app, f.publisher, WithClock(func() time.Time { return engagedAt.Add(10 * time.Second) }), WithLogger(quiet()))

	t.Run("never_acknowledged_expired_kill_refuses_ack_and_reenable", func(t *testing.T) {
		operator := operatorCtx(t, tenantA, operatorID, "operator", "expired-unacked-key")
		expiresAt := engagedAt.Add(time.Second).Format(time.RFC3339Nano)
		w := engage(t, f.handler, operator, `{"scope":"agent","scope_id":"`+agentA+`","reason":"expiring soon","expires_at":"`+expiresAt+`"}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
		}
		var rec KillRecord
		if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}

		view, err := later.View(operator, rec.ID)
		if err != nil || view.Status != "expired" {
			t.Fatalf("View = %+v, %v, want status=expired", view, err)
		}

		if _, err := later.Acknowledge(operator, rec.ID); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("Acknowledge on expired kill = %v, want ErrPrecondition", err)
		}
		in := ReenableInput{Scope: ptr("agent"), ScopeID: ptr(agentA)}
		if _, _, err := later.Reenable(operator, rec.ID, in); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("Reenable on expired, unacknowledged kill = %v, want ErrPrecondition", err)
		}

		var acked int
		if err := f.pg.admin.QueryRow(`SELECT count(*) FROM kill_records WHERE id = $1 AND ack_at IS NOT NULL`, rec.ID).Scan(&acked); err != nil {
			t.Fatal(err)
		}
		if acked != 0 {
			t.Fatalf("expired kill got acknowledged despite ErrPrecondition: acked rows = %d", acked)
		}
	})

	t.Run("acknowledged_before_expiry_still_replays_ack_but_refuses_reenable", func(t *testing.T) {
		operator := operatorCtx(t, tenantA, operatorID, "operator", "expired-acked-key")
		expiresAt := engagedAt.Add(time.Second).Format(time.RFC3339Nano)
		w := engage(t, f.handler, operator, `{"scope":"agent","scope_id":"`+agentB+`","reason":"expiring soon acked first","expires_at":"`+expiresAt+`"}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("engage status = %d: %s", w.Code, w.Body.String())
		}
		var rec KillRecord
		if err := json.Unmarshal(w.Body.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		// Acknowledge while still fresh (the fabric's default, real-time clock).
		acked, err := NewService(f.pg.app, f.publisher, WithLogger(quiet())).Acknowledge(operator, rec.ID)
		if err != nil {
			t.Fatal(err)
		}

		// Now look at it well after expiry: status flips to expired, but the earlier ack
		// is preserved and still replays (200), while re-enable is refused.
		view, err := later.View(operator, rec.ID)
		if err != nil || view.Status != "expired" || view.AckAt == nil || !view.AckAt.Equal(*acked.AckAt) {
			t.Fatalf("View = %+v, %v, want status=expired with the original ack_at preserved", view, err)
		}
		replay, err := later.Acknowledge(operator, rec.ID)
		if err != nil || replay.AckAt == nil || !replay.AckAt.Equal(*acked.AckAt) {
			t.Fatalf("Acknowledge replay on an already-acked, now-expired kill = %+v, %v, want the original ack_at unchanged", replay, err)
		}
		in := ReenableInput{Scope: ptr("agent"), ScopeID: ptr(agentB)}
		if _, _, err := later.Reenable(operator, rec.ID, in); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("Reenable on an acknowledged-then-expired kill = %v, want ErrPrecondition", err)
		}
	})
}
