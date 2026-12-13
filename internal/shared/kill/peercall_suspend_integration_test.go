//go:build integration

package kill

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

// an agent kill, or an owned agent_version kill, suspends the agent's active,
// unexpired outbound PeerCalls in the engage transaction, and only the re-enable of the last live
// kill naming the agent restores them.

// seedPeer inserts (as the migration superuser) a valid PeerCall of tenant, created now and
// expiring in an hour, resting on a fresh delegation id.
func seedPeer(t *testing.T, f *fabric, tenant, id, caller, callee, state string) {
	t.Helper()
	seedPeerWindow(t, f, tenant, id, caller, callee, state, "0", "1 hour")
}

// seedPeerWindow is seedPeer with created_at = now() - ago and expires_at = now() + ahead
// (Postgres intervals).
func seedPeerWindow(t *testing.T, f *fabric, tenant, id, caller, callee, state, ago, ahead string) {
	t.Helper()
	if _, err := f.pg.admin.Exec(`INSERT INTO a2a_peer_calls (id, tenant_id, caller_agent_id, callee_agent_id, root_principal_id,
		capability, environment, trust_tier, chain_depth, state, created_at, expires_at, revoked_at, idempotency_key, source_kind, source_id)
		VALUES ($1, $2, $3, $4, $5, 'github.pr.merge', 'prod-saas', 'prod-write', 2, $6, now() - $7::interval, now() + $8::interval,
		CASE WHEN $6 = 'revoked' THEN now() END, $9, 'delegation', $10)`,
		id, tenant, caller, callee, operatorID, state, ago, ahead, "seed-peer-"+id, mustID(t)); err != nil {
		t.Fatal(err)
	}
}

// peerState reads a PeerCall's state and suspended_at as the migration superuser.
func peerState(t *testing.T, f *fabric, id string) (string, *time.Time) {
	t.Helper()
	var state string
	var since sql.NullTime
	if err := f.pg.admin.QueryRow(`SELECT state, suspended_at FROM a2a_peer_calls WHERE id = $1`, id).Scan(&state, &since); err != nil {
		t.Fatal(err)
	}
	if !since.Valid {
		return state, nil
	}
	at := since.Time.UTC()
	return state, &at
}

func wantPeer(t *testing.T, f *fabric, step, id, state string) *time.Time {
	t.Helper()
	got, since := peerState(t, f, id)
	if got != state || (state == "suspended") != (since != nil) {
		t.Fatalf("%s: PeerCall %s state = %q suspended_at = %v, want %q", step, id, got, since, state)
	}
	return since
}

// auditField is the given field of the newest audit row of action in tenant; present is false when
// the row lacks the field.
func auditField(t *testing.T, f *fabric, tenant, action, field string) (string, bool) {
	t.Helper()
	var value sql.NullString
	err := f.pg.admin.QueryRow(`SELECT payload_redacted->>$3 FROM audit_events WHERE tenant_id = $1 AND action = $2
		ORDER BY sequence DESC LIMIT 1`, tenant, action, field).Scan(&value)
	if err != nil {
		t.Fatal(err)
	}
	return value.String, value.Valid
}

// eventField is the given data field of the outbox event of eventType for the kill.
func eventField(t *testing.T, f *fabric, eventType, killID, field string) (string, bool) {
	t.Helper()
	var value sql.NullString
	if err := f.pg.admin.QueryRow(`SELECT payload->'data'->>$3 FROM outbox_events WHERE event_type = $1 AND aggregate_id = $2`,
		eventType, killID, field).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value.String, value.Valid
}

func tenantCount(t *testing.T, f *fabric, query, tenant string) int {
	t.Helper()
	var n int
	if err := f.pg.admin.QueryRow(query, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func decodeKill(t *testing.T, step string, raw []byte) KillRecord {
	t.Helper()
	var r KillRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("%s: body %s: %v", step, raw, err)
	}
	return r
}

func agentKillBody(agent string) string {
	return `{"scope":"agent","scope_id":"` + agent + `","reason":"runaway"}`
}

// TestKillEngageSuspendsPeerCalls (F1, F2, F3, F5): an agent kill on A suspends A's active, unexpired
// outbound PeerCalls at the kill's created_at and counts them in the audit row and the event; PeerCalls
// to A, other agents' PeerCalls, a revoked one, an expired one and another tenant's (same agent id) are
// untouched. A replay changes nothing; tool, purpose and tenant kills touch nothing and carry no count;
// an owned version kill suspends its agent's PeerCalls.
func TestKillEngageSuspendsPeerCalls(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	a, b, c, vc1 := mustID(t), mustID(t), mustID(t), mustID(t)
	seedAgentVersions(t, f, tenantA, c, vc1)
	pAB, pAC, pBA, pCB, pRev, pOld, pX := mustID(t), mustID(t), mustID(t), mustID(t), mustID(t), mustID(t), mustID(t)
	seedPeer(t, f, tenantA, pAB, a, b, "active")
	seedPeer(t, f, tenantA, pAC, a, c, "active")
	seedPeer(t, f, tenantA, pBA, b, a, "active")
	seedPeer(t, f, tenantA, pCB, c, b, "active")
	seedPeer(t, f, tenantA, pRev, a, c, "revoked")
	seedPeerWindow(t, f, tenantA, pOld, a, b, "active", "2 hours", "-1 hour")
	seedPeer(t, f, tenantB, pX, a, b, "active")

	// 1. The agent kill on A.
	ctx := operatorCtx(t, tenantA, operatorID, "operator", "suspend-agent-a")
	w := engage(t, f.handler, ctx, agentKillBody(a))
	if w.Code != http.StatusCreated {
		t.Fatalf("engage = %d: %s", w.Code, w.Body.String())
	}
	kill := decodeKill(t, "engage", w.Body.Bytes())
	for _, id := range []string{pAB, pAC} {
		if since := wantPeer(t, f, "engage", id, "suspended"); !since.Equal(kill.CreatedAt) {
			t.Fatalf("engage: suspended_at = %v, want the kill's created_at %v", since, kill.CreatedAt)
		}
	}
	for _, id := range []string{pBA, pCB, pOld, pX} {
		wantPeer(t, f, "engage bystander", id, "active")
	}
	wantPeer(t, f, "engage revoked", pRev, "revoked")
	if got, ok := auditField(t, f, tenantA, "kill.engage", "peer_calls_suspended"); !ok || got != "2" {
		t.Fatalf("kill.engage audit peer_calls_suspended = %q %v, want \"2\"", got, ok)
	}
	if got, ok := eventField(t, f, "platform.kill.engaged", kill.ID, "peer_calls_suspended"); !ok || got != "2" {
		t.Fatalf("platform.kill.engaged peer_calls_suspended = %q %v, want \"2\"", got, ok)
	}
	_, sinceAB := peerState(t, f, pAB)

	// 2. A replay changes nothing.
	if w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "suspend-agent-a"), agentKillBody(a)); w.Code != http.StatusOK {
		t.Fatalf("replay = %d: %s", w.Code, w.Body.String())
	}
	if since := wantPeer(t, f, "replay", pAB, "suspended"); !since.Equal(*sinceAB) {
		t.Fatalf("replay moved suspended_at: %v -> %v", sinceAB, since)
	}

	// 3. Kills that name no agent touch nothing and carry no count.
	for key, body := range map[string]string{
		"tool-kill":    `{"scope":"tool","scope_id":"github.pr.merge","reason":"bad merges"}`,
		"purpose-kill": `{"scope":"purpose","scope_id":"support.triage","reason":"bad triage"}`,
		"tenant-kill":  `{"scope":"tenant","scope_id":"` + tenantA + `","reason":"stop all"}`,
	} {
		w := engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", key), body)
		if w.Code != http.StatusCreated {
			t.Fatalf("%s = %d: %s", key, w.Code, w.Body.String())
		}
		other := decodeKill(t, key, w.Body.Bytes())
		if _, ok := auditField(t, f, tenantA, "kill.engage", "peer_calls_suspended"); ok {
			t.Fatalf("%s: audit payload carries peer_calls_suspended", key)
		}
		if _, ok := eventField(t, f, "platform.kill.engaged", other.ID, "peer_calls_suspended"); ok {
			t.Fatalf("%s: event carries peer_calls_suspended", key)
		}
		wantPeer(t, f, key, pBA, "active")
		wantPeer(t, f, key, pCB, "active")
	}

	// 4. An owned agent_version kill suspends the version's agent's PeerCalls.
	w = engage(t, f.handler, operatorCtx(t, tenantA, operatorID, "operator", "version-kill"),
		`{"scope":"agent_version","scope_id":"`+vc1+`","reason":"bad release"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("version kill = %d: %s", w.Code, w.Body.String())
	}
	version := decodeKill(t, "version kill", w.Body.Bytes())
	wantPeer(t, f, "version kill", pCB, "suspended")
	wantPeer(t, f, "version kill", pBA, "active")
	if got, ok := auditField(t, f, tenantA, "kill.engage", "peer_calls_suspended"); !ok || got != "1" {
		t.Fatalf("version kill audit peer_calls_suspended = %q %v, want \"1\"", got, ok)
	}
	if got, ok := eventField(t, f, "platform.kill.engaged", version.ID, "peer_calls_suspended"); !ok || got != "1" {
		t.Fatalf("version kill event peer_calls_suspended = %q %v, want \"1\"", got, ok)
	}

	// 5. tenantB's PeerCall with the same caller id is untouched (RLS).
	wantPeer(t, f, "tenantB", pX, "active")
}

// TestKillEngageFailsWithoutSuspension (F2, F4): when the suspension cannot be written, an agent kill is
// 503 with nothing recorded, audited or published and the log line kill.peer_call_suspend_failed; a kill
// that names no agent never touches the table; once the grant is back the same key engages and
// suspends.
func TestKillEngageFailsWithoutSuspension(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	var buf bytes.Buffer
	h := NewHandler(NewService(f.pg.app, f.publisher, WithLogger(slog.New(slog.NewTextHandler(&buf, nil)))))
	a, b, pAB := mustID(t), mustID(t), mustID(t)
	seedPeer(t, f, tenantA, pAB, a, b, "active")
	if _, err := f.pg.admin.Exec(`REVOKE UPDATE (state) ON a2a_peer_calls FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	counts := func() [3]int {
		return [3]int{
			tenantCount(t, f, `SELECT count(*) FROM kill_records WHERE tenant_id = $1`, tenantA),
			tenantCount(t, f, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenantA),
			tenantCount(t, f, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, tenantA),
		}
	}
	before := counts()

	// 1. The agent kill fails closed.
	w := engage(t, h, operatorCtx(t, tenantA, operatorID, "operator", "agent-kill-a"), agentKillBody(a))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_UNAVAILABLE") {
		t.Fatalf("agent kill without suspension = %d: %s", w.Code, w.Body.String())
	}
	if after := counts(); after != before {
		t.Fatalf("kill, audit, outbox rows = %v, want %v", after, before)
	}
	wantPeer(t, f, "failed engage", pAB, "active")
	if !strings.Contains(buf.String(), "kill.peer_call_suspend_failed") {
		t.Fatalf("log lacks kill.peer_call_suspend_failed: %s", buf.String())
	}

	// 2. A tool kill never touches the table.
	if w := engage(t, h, operatorCtx(t, tenantA, operatorID, "operator", "tool-kill"),
		`{"scope":"tool","scope_id":"github.pr.merge","reason":"bad merges"}`); w.Code != http.StatusCreated {
		t.Fatalf("tool kill = %d: %s", w.Code, w.Body.String())
	}

	// 3. With the grant back, the same key engages and suspends.
	if _, err := f.pg.admin.Exec(`GRANT UPDATE (state) ON a2a_peer_calls TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if w := engage(t, h, operatorCtx(t, tenantA, operatorID, "operator", "agent-kill-a"), agentKillBody(a)); w.Code != http.StatusCreated {
		t.Fatalf("agent kill after grant = %d: %s", w.Code, w.Body.String())
	}
	wantPeer(t, f, "engage after grant", pAB, "suspended")
}

// recoveryAt drives the kill service at explicit times on the real database.
type recoveryAt struct {
	t     *testing.T
	f     *fabric
	start time.Time
}

func (r recoveryAt) svc(d time.Duration) *Service {
	return NewService(r.f.pg.app, r.f.publisher, WithClock(func() time.Time { return r.start.Add(d) }), WithLogger(quiet()))
}

func (r recoveryAt) engage(d time.Duration, tenant, key, scope, scopeID string, expires *time.Time) KillRecord {
	r.t.Helper()
	in := EngageInput{Scope: ptr(scope), ScopeID: ptr(scopeID), Reason: ptr("runaway")}
	if expires != nil {
		in.ExpiresAt = ptr(expires.UTC().Format(time.RFC3339Nano))
	}
	record, created, err := r.svc(d).Engage(operatorCtx(r.t, tenant, operatorID, "operator", key), in)
	if err != nil || !created {
		r.t.Fatalf("engage %s: created=%v err=%v", key, created, err)
	}
	return record
}

func (r recoveryAt) ack(d time.Duration, tenant, key, id string) error {
	r.t.Helper()
	_, err := r.svc(d).Acknowledge(operatorCtx(r.t, tenant, operatorID, "operator", key), id)
	return err
}

func (r recoveryAt) reenable(d time.Duration, tenant, key string, k KillRecord) error {
	r.t.Helper()
	_, _, err := r.svc(d).Reenable(operatorCtx(r.t, tenant, operatorID, "operator", key), k.ID,
		ReenableInput{Scope: ptr(string(k.Scope)), ScopeID: ptr(k.ScopeID)})
	return err
}

func (r recoveryAt) mustAck(d time.Duration, tenant, key, id string) {
	r.t.Helper()
	if err := r.ack(d, tenant, key, id); err != nil {
		r.t.Fatalf("acknowledge %s: %v", key, err)
	}
}

func (r recoveryAt) mustReenable(d time.Duration, tenant, key string, k KillRecord) {
	r.t.Helper()
	if err := r.reenable(d, tenant, key, k); err != nil {
		r.t.Fatalf("re-enable %s: %v", key, err)
	}
}

// restored is the kill's re-enable count: its kill.reenable audit row (kill_records.recovery_audit_event_id)
// and its platform.kill.reenabled event must carry the same peer_calls_restored.
func restored(t *testing.T, f *fabric, killID string) string {
	t.Helper()
	var audited sql.NullString
	if err := f.pg.admin.QueryRow(`SELECT a.payload_redacted->>'peer_calls_restored' FROM audit_events a
		JOIN kill_records k ON a.id = k.recovery_audit_event_id WHERE k.id = $1 AND a.action = 'kill.reenable'`, killID).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	event, ok := eventField(t, f, "platform.kill.reenabled", killID, "peer_calls_restored")
	if !audited.Valid || !ok || audited.String != event {
		t.Fatalf("kill %s peer_calls_restored: audit %v, event %q %v", killID, audited, event, ok)
	}
	return event
}

// appRevokeSQL is the A2A revoke's effect on a suspended or active row, run as tenancy_app.
const appRevokeSQL = `UPDATE a2a_peer_calls SET state = 'revoked', revoked_at = now(), suspended_at = NULL WHERE id = $1`

func appTx(t *testing.T, f *fabric, tenant string) *sql.Tx {
	t.Helper()
	tx, err := f.pg.app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	return tx
}

func waitLockWait(t *testing.T, f *fabric, pattern string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := f.pg.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1`, pattern).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no backend waited on a lock for %s", pattern)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestKillReenableRestoresPeerCalls (F5-F9, F13): the re-enable restores A's suspended PeerCalls only
// when no other live kill names A (a second agent kill, an owned version kill); an unrelated live tool
// kill and an expired kill do not hold; a revoked row stays revoked, including one revoked while the
// restore waits on it; the restore path stays in its tenant, and another tenant's live kill on the
// same agent id neither holds it nor is lifted by it.
func TestKillReenableRestoresPeerCalls(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	f.seedTenant(t, tenantB)
	r := recoveryAt{t: t, f: f, start: time.Now().UTC()}
	a, b, c := mustID(t), mustID(t), mustID(t)
	pAB, pAC, pX := mustID(t), mustID(t), mustID(t)

	// 0. tenantB: the same agent id, killed and never re-enabled.
	seedPeer(t, f, tenantB, pX, a, b, "active")
	r.engage(0, tenantB, "kb", "agent", a, nil)
	sinceX := wantPeer(t, f, "tenantB kill", pX, "suspended")

	// 1. K1 on A and a live tool kill T.
	seedPeer(t, f, tenantA, pAB, a, b, "active")
	seedPeer(t, f, tenantA, pAC, a, c, "active")
	k1 := r.engage(0, tenantA, "k1", "agent", a, nil)
	r.engage(0, tenantA, "tool-t", "tool", "github.pr.merge", nil)
	r.mustAck(0, tenantA, "k1-ack", k1.ID)
	wantPeer(t, f, "K1 acknowledged", pAB, "suspended")
	wantPeer(t, f, "K1 acknowledged", pAC, "suspended")

	// 2. K2 on A suspends nothing new.
	k2 := r.engage(0, tenantA, "k2", "agent", a, nil)
	if got, ok := eventField(t, f, "platform.kill.engaged", k2.ID, "peer_calls_suspended"); !ok || got != "0" {
		t.Fatalf("K2 peer_calls_suspended = %q %v, want \"0\"", got, ok)
	}
	r.mustAck(0, tenantA, "k2-ack", k2.ID)

	// 3. pAC is revoked while suspended.
	tx := appTx(t, f, tenantA)
	if _, err := tx.Exec(appRevokeSQL, pAC); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// 4. Re-enabling K1 restores nothing while K2 is live.
	r.mustReenable(10*time.Second, tenantA, "k1-reenable", k1)
	wantPeer(t, f, "K1 re-enabled", pAB, "suspended")
	if got := restored(t, f, k1.ID); got != "0" {
		t.Fatalf("K1 peer_calls_restored = %q, want \"0\"", got)
	}

	// 5. Re-enabling K2 restores pAB; pAC stays revoked; tenantB is untouched.
	r.mustReenable(20*time.Second, tenantA, "k2-reenable", k2)
	wantPeer(t, f, "K2 re-enabled", pAB, "active")
	wantPeer(t, f, "K2 re-enabled", pAC, "revoked")
	if got := restored(t, f, k2.ID); got != "1" {
		t.Fatalf("K2 peer_calls_restored = %q, want \"1\"", got)
	}
	if since := wantPeer(t, f, "tenantB after tenantA restore", pX, "suspended"); !since.Equal(*sinceX) {
		t.Fatalf("tenantB suspended_at moved: %v -> %v", sinceX, since)
	}

	// 6. An expired kill cannot be re-enabled and holds nothing; a later kill's re-enable restores.
	expires := r.start.Add(2 * time.Minute)
	k3 := r.engage(time.Minute, tenantA, "k3", "agent", a, &expires)
	wantPeer(t, f, "K3 engaged", pAB, "suspended")
	if err := r.ack(3*time.Minute, tenantA, "k3-ack", k3.ID); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("acknowledge expired K3 = %v, want ErrPrecondition", err)
	}
	if err := r.reenable(3*time.Minute, tenantA, "k3-reenable", k3); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("re-enable expired K3 = %v, want ErrPrecondition", err)
	}
	wantPeer(t, f, "K3 expired", pAB, "suspended")
	k4 := r.engage(4*time.Minute, tenantA, "k4", "agent", a, nil)
	r.mustAck(4*time.Minute, tenantA, "k4-ack", k4.ID)
	r.mustReenable(4*time.Minute+time.Second, tenantA, "k4-reenable", k4)
	wantPeer(t, f, "K4 re-enabled", pAB, "active")
	if got := restored(t, f, k4.ID); got != "1" {
		t.Fatalf("K4 peer_calls_restored = %q, want \"1\"", got)
	}

	// 7. A live owned version kill holds the suspension.
	va1 := mustID(t)
	seedAgentVersions(t, f, tenantA, a, va1)
	v := r.engage(5*time.Minute, tenantA, "v", "agent_version", va1, nil)
	k5 := r.engage(5*time.Minute, tenantA, "k5", "agent", a, nil)
	r.mustAck(5*time.Minute, tenantA, "v-ack", v.ID)
	r.mustAck(5*time.Minute, tenantA, "k5-ack", k5.ID)
	wantPeer(t, f, "V and K5 engaged", pAB, "suspended")
	r.mustReenable(5*time.Minute+time.Second, tenantA, "k5-reenable", k5)
	wantPeer(t, f, "K5 re-enabled", pAB, "suspended")
	if got := restored(t, f, k5.ID); got != "0" {
		t.Fatalf("K5 peer_calls_restored = %q, want \"0\"", got)
	}
	r.mustReenable(5*time.Minute+2*time.Second, tenantA, "v-reenable", v)
	wantPeer(t, f, "V re-enabled", pAB, "active")
	if got := restored(t, f, v.ID); got != "1" {
		t.Fatalf("V peer_calls_restored = %q, want \"1\"", got)
	}

	// 8. A revoke that commits while the restore waits on the row wins.
	k6 := r.engage(6*time.Minute, tenantA, "k6", "agent", a, nil)
	r.mustAck(6*time.Minute, tenantA, "k6-ack", k6.ID)
	wantPeer(t, f, "K6 engaged", pAB, "suspended")
	revoke := appTx(t, f, tenantA)
	if _, err := revoke.Exec(appRevokeSQL, pAB); err != nil {
		_ = revoke.Rollback()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.reenable(6*time.Minute+time.Second, tenantA, "k6-reenable", k6) }()
	waitLockWait(t, f, `UPDATE a2a_peer_calls SET state = 'active'%`)
	if err := revoke.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("re-enable K6 = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("re-enable K6 did not return after the revoke committed")
	}
	wantPeer(t, f, "K6 re-enabled after revoke", pAB, "revoked")
	if got := restored(t, f, k6.ID); got != "0" {
		t.Fatalf("K6 peer_calls_restored = %q, want \"0\"", got)
	}
}

// TestKillReenableTakesTenantLock (F10): the re-enable waits for the tenant's kill lock (the one engage
// takes) before it restores anything.
func TestKillReenableTakesTenantLock(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	r := recoveryAt{t: t, f: f, start: time.Now().UTC()}
	a, b, pAB := mustID(t), mustID(t), mustID(t)
	seedPeer(t, f, tenantA, pAB, a, b, "active")
	k := r.engage(0, tenantA, "lock-k", "agent", a, nil)
	r.mustAck(0, tenantA, "lock-k-ack", k.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := f.pg.admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, tenantA+":kill"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := r.svc(time.Second).Reenable(operatorCtx(t, tenantA, operatorID, "operator", "lock-k-reenable"), k.ID,
			ReenableInput{Scope: ptr("agent"), ScopeID: ptr(a)})
		done <- err
	}()
	waitLockWait(t, f, `SELECT pg_advisory_xact_lock%`)
	select {
	case err := <-done:
		t.Fatalf("re-enable returned while the tenant kill lock was held: %v", err)
	default:
	}
	wantPeer(t, f, "lock held", pAB, "suspended")
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, tenantA+":kill"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("re-enable after unlock = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("re-enable did not return after the lock was released")
	}
	wantPeer(t, f, "lock released", pAB, "active")
}

// TestKillReenableFailsWithoutRestore (F14): when the restore cannot be written, the re-enable is
// ErrUnavailable and nothing of it commits (reenabled_at, audit, event), the PeerCall stays suspended
// and the log line kill.peer_call_restore_failed is written; with the grant back the same re-enable
// restores.
func TestKillReenableFailsWithoutRestore(t *testing.T) {
	f := newFabric(t, 2*time.Second)
	f.seedTenant(t, tenantA)
	var buf bytes.Buffer
	svc := NewService(f.pg.app, f.publisher, WithLogger(slog.New(slog.NewTextHandler(&buf, nil))))
	a, b, pAB := mustID(t), mustID(t), mustID(t)
	seedPeer(t, f, tenantA, pAB, a, b, "active")
	k, _, err := svc.Engage(operatorCtx(t, tenantA, operatorID, "operator", "restore-k"),
		EngageInput{Scope: ptr("agent"), ScopeID: ptr(a), Reason: ptr("runaway")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Acknowledge(operatorCtx(t, tenantA, operatorID, "operator", "restore-k-ack"), k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pg.admin.Exec(`REVOKE UPDATE (state) ON a2a_peer_calls FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	audits := func() int {
		return tenantCount(t, f, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'kill.reenable'`, tenantA)
	}
	events := func() int {
		return tenantCount(t, f, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'platform.kill.reenabled'`, tenantA)
	}
	auditsBefore, eventsBefore := audits(), events()
	in := ReenableInput{Scope: ptr("agent"), ScopeID: ptr(a)}
	reenableCtx := operatorCtx(t, tenantA, operatorID, "operator", "restore-k-reenable")

	// 1. The restore fails, so the re-enable fails.
	if _, _, err = svc.Reenable(reenableCtx, k.ID, in); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("re-enable without restore = %v, want ErrUnavailable", err)
	}
	var reenabled sql.NullTime
	if err = f.pg.admin.QueryRow(`SELECT reenabled_at FROM kill_records WHERE id = $1`, k.ID).Scan(&reenabled); err != nil {
		t.Fatal(err)
	}
	if reenabled.Valid {
		t.Fatalf("reenabled_at = %v after a failed restore", reenabled.Time)
	}
	if audits() != auditsBefore || events() != eventsBefore {
		t.Fatalf("kill.reenable audits %d -> %d, events %d -> %d", auditsBefore, audits(), eventsBefore, events())
	}
	wantPeer(t, f, "failed restore", pAB, "suspended")
	if !strings.Contains(buf.String(), "kill.peer_call_restore_failed") {
		t.Fatalf("log lacks kill.peer_call_restore_failed: %s", buf.String())
	}

	// 2. With the grant back the same re-enable restores.
	if _, err = f.pg.admin.Exec(`GRANT UPDATE (state) ON a2a_peer_calls TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = svc.Reenable(reenableCtx, k.ID, in); err != nil {
		t.Fatalf("re-enable after grant = %v", err)
	}
	wantPeer(t, f, "restore after grant", pAB, "active")
	if got := restored(t, f, k.ID); got != "1" {
		t.Fatalf("peer_calls_restored = %q, want \"1\"", got)
	}
}
