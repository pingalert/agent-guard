//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

// integration against PostgreSQL 18.6: the decision row and its audit row are one commit
// under the tenant's audit chain lock; that lock is measured (toolgw_audit_lock_seconds) and its
// refusals counted; a write that cannot take a lock within its lock timeout, loses a deadlock or
// cannot insert its audit row writes nothing and the call answers 503; a completion row waits
// longer and, past its bound, is lost, logged and counted while the call keeps its result.

type lockGateway struct {
	gw       *Gateway
	registry *prometheus.Registry
	logs     *bytes.Buffer
}

// newLockGateway serves tenant's principal over fx with the two lock bounds (zero is the default).
func newLockGateway(t *testing.T, fx *pgFixture, tenant, principal string, lockTimeout, completionTimeout time.Duration) lockGateway {
	t.Helper()
	reg, logs := prometheus.NewRegistry(), &bytes.Buffer{}
	gw, err := New(Options{
		Authenticator: fakeAuth{trusted: trustedUser(tenant, principal, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)}, Capabilities: PostgresCapabilities{DB: fx.app},
		Policy: platformPolicy(t), Recorder: PostgresRecorder{DB: fx.app, LockTimeout: lockTimeout, CompletionLockTimeout: completionTimeout},
		PackEnabled: func(context.Context) bool { return true }, Registerer: reg,
		Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return lockGateway{gw: gw, registry: reg, logs: logs}
}

func lockDryRead(key string) map[string]any {
	return invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, true)
}

func lockLiveRead(key string) map[string]any {
	return invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, false)
}

func lockDeny(key string) map[string]any {
	return invocation(envelopeFor(tenantA, "github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW", key), 1, map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}, false)
}

// lockHolder is a transaction of its own holding one advisory lock.
type lockHolder struct {
	ctx      context.Context
	tx       *sql.Tx
	released bool
}

// holdAdvisoryLock takes pg_advisory_xact_lock(hashtextextended(key, 0)) in a transaction bound to
// tenant. The chain lock's key is the tenant id; a gateway idempotency key's is
// tenant+":toolgw:"+key.
func holdAdvisoryLock(t *testing.T, db *sql.DB, tenant, key string) *lockHolder {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", key); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	h := &lockHolder{ctx: ctx, tx: tx}
	t.Cleanup(h.release)
	return h
}

func (h *lockHolder) release() {
	if !h.released {
		h.released = true
		_ = h.tx.Rollback()
	}
}

// holdChainLock takes tenant's audit chain lock in a transaction of its own and returns its release.
func holdChainLock(t *testing.T, db *sql.DB, tenant string) func() {
	t.Helper()
	return holdAdvisoryLock(t, db, tenant, tenant).release
}

// postWithin posts body on its own goroutine and gives up after limit, releasing the holder so
// the call can finish: a call that outlives the lock timeout this far waited without a bound.
func postWithin(t *testing.T, gw http.Handler, body map[string]any, limit time.Duration, release func()) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(t, gw, body) }()
	select {
	case rec := <-done:
		return rec
	case <-time.After(limit):
		release()
		<-done
		t.Fatalf("the call waited %v on the audit chain lock; the lock timeout did not bound it", limit)
		return nil
	}
}

// waitForLockWaiter returns once a session waits on an advisory lock.
func waitForLockWaiter(t *testing.T, admin *sql.DB) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if countOf(t, admin, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`) > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no session waited on the audit chain lock")
}

// verifyChain walks tenant's audit chain in sequence order and checks every link and hash.
func verifyChain(t *testing.T, db *sql.DB, tenant string) int {
	t.Helper()
	rows, err := db.Query(`SELECT id::text, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle, payload_redacted::text,
		previous_hash, event_hash FROM audit_events WHERE tenant_id = $1 ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	previous, n := strings.Repeat("0", 64), 0
	for rows.Next() {
		e := audit.Event{TenantID: tenant}
		var payload string
		if err = rows.Scan(&e.ID, &e.OccurredAt, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.RequestID, &e.TraceID, &e.PolicyBundle, &payload,
			&e.PreviousHash, &e.EventHash); err != nil {
			t.Fatal(err)
		}
		e.Payload = json.RawMessage(payload)
		if e.PreviousHash != previous || audit.HashEvent(e, previous) != e.EventHash {
			t.Fatalf("audit chain broken at row %d", n+1)
		}
		previous, n = e.EventHash, n+1
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

// rowCounts reads tenant's audit rows, decision rows and agp.tool.invoked outbox events.
func rowCounts(t *testing.T, fx *pgFixture, tenant string) (audits, decisions, invoked int) {
	t.Helper()
	return countOf(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenant),
		countOf(t, fx.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`, tenant),
		countOf(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'agp.tool.invoked'`, tenant)
}

// assertNoLeak fails when a 503 body names its cause.
func assertNoLeak(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, word := range []string{"55P03", "40P01", "lock", "timeout", "deadlock", "audit_events", "permission"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(word)) {
			t.Fatalf("the 503 body names its cause (%q): %s", word, rec.Body.String())
		}
	}
}

// TestAuditLockWaitIsMeasured: a call whose audit row waits on the tenant's chain lock observes that
// wait, then one hold, and is written once the lock is free. The bound is long (10 s): it is not
// under test here.
func TestAuditLockWaitIsMeasured(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	lg := newLockGateway(t, fx, tenantA, principalA, 10*time.Second, 0)

	release := holdChainLock(t, fx.app, tenantA)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(t, lg.gw, lockDryRead("ar016c-wait")) }()
	waitForLockWaiter(t, fx.admin)
	time.Sleep(300 * time.Millisecond)
	release()
	if rec := <-done; rec.Code != http.StatusOK {
		t.Fatalf("the call after the lock was freed = %d %s", rec.Code, rec.Body.String())
	}
	counts, sums := lockSamples(t, lg.registry)
	if counts["wait/invoke"] != 1 || counts["hold/invoke"] != 1 || len(counts) != 2 {
		t.Fatalf("samples = %v, want one invoke wait and one invoke hold", counts)
	}
	if sums["wait/invoke"] < 0.3 || sums["wait/invoke"] >= 5 {
		t.Fatalf("wait = %vs, want at least the 0.3 s the lock was held and under 5 s", sums["wait/invoke"])
	}
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 1 || decisions != 1 {
		t.Fatalf("%d audit rows, %d decision rows, want 1 and 1", audits, decisions)
	}
}

// TestAuditLockTimeoutFailsClosed: while another transaction holds the tenant's chain lock, a deny,
// a live allow and a dry-run allow each give up at the lock timeout: 503 with a body that names no
// cause, nothing written, nothing executed, a wait, a refusal and no hold observed. Once the lock
// is free the same calls are answered as usual (the live call's key was never reserved).
func TestAuditLockTimeoutFailsClosed(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	lg := newLockGateway(t, fx, tenantA, principalA, 200*time.Millisecond, 0)

	release := holdChainLock(t, fx.app, tenantA)
	for _, body := range []map[string]any{lockDeny("ar016c-to-deny"), lockLiveRead("ar016c-to-live"), lockDryRead("ar016c-to-dry")} {
		rec := postWithin(t, lg.gw, body, 10*time.Second, release)
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		assertNoLeak(t, rec)
	}
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 0 || decisions != 0 {
		t.Fatalf("under a held lock: %d audit rows, %d decision rows, want none", audits, decisions)
	}
	if executor.calls.Load() != 0 || listener.hits.Load() != 0 {
		t.Fatalf("an unrecorded allow executed: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}
	samples, sums := lockSamples(t, lg.registry)
	if samples["wait/invoke"] != 3 || samples["hold/invoke"] != 0 {
		t.Fatalf("samples = %v, want three invoke waits and no hold", samples)
	}
	// Three waits of the configured 200 ms; the 2 s default would give about 6 s.
	if sums["wait/invoke"] >= 3 {
		t.Fatalf("waits sum to %vs: the configured lock timeout did not reach the database", sums["wait/invoke"])
	}
	if n := refusals(t, lg.registry, lockWriteInvoke); n != 3 {
		t.Fatalf("refusals = %v, want 3", n)
	}
	if got := strings.Count(lg.logs.String(), `"toolgw.decision_record_failed"`); got != 3 {
		t.Fatalf("decision_record_failed logged %d times, want 3", got)
	}

	release()
	if rec := post(t, lg.gw, lockLiveRead("ar016c-to-live")); rec.Code != http.StatusOK {
		t.Fatalf("the live call once the lock is free = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, post(t, lg.gw, lockDeny("ar016c-to-deny")), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	// allowed + execute + denied.
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 3 || decisions != 2 || executor.calls.Load() != 1 {
		t.Fatalf("after the lock: %d audit rows, %d decision rows, %d executions, want 3, 2 and 1", audits, decisions, executor.calls.Load())
	}
	if n := verifyChain(t, fx.admin, tenantA); n != 3 {
		t.Fatalf("chain length = %d, want 3", n)
	}
}

// TestKeyLockTimeoutFailsClosed: while another transaction holds a live call's idempotency-key
// lock, the call gives up at the lock timeout before it asks for the chain lock: 503, nothing
// written or executed, no chain-lock wait and no refusal counted. Once the key lock is free the
// same call executes.
func TestKeyLockTimeoutFailsClosed(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	lg := newLockGateway(t, fx, tenantA, principalA, 200*time.Millisecond, 0)

	holder := holdAdvisoryLock(t, fx.app, tenantA, tenantA+":toolgw:ar016c-key")
	rec := postWithin(t, lg.gw, lockLiveRead("ar016c-key"), 10*time.Second, holder.release)
	assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	assertNoLeak(t, rec)
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 0 || decisions != 0 || executor.calls.Load() != 0 {
		t.Fatalf("under a held key lock: %d audit rows, %d decision rows, %d executions, want none", audits, decisions, executor.calls.Load())
	}
	if samples, _ := lockSamples(t, lg.registry); len(samples) != 0 {
		t.Fatalf("samples = %v, want none (the chain lock was never requested)", samples)
	}
	if n := refusals(t, lg.registry, lockWriteInvoke); n != 0 {
		t.Fatalf("refusals = %v, want 0 (a key-lock refusal is not a chain-lock refusal)", n)
	}
	holder.release()
	if rec := post(t, lg.gw, lockLiveRead("ar016c-key")); rec.Code != http.StatusOK || executor.calls.Load() != 1 {
		t.Fatalf("the call once the key lock is free = %d (%d executions): %s", rec.Code, executor.calls.Load(), rec.Body.String())
	}
}

// TestDeadlockFailsClosed: a live call holds its key lock and waits on the chain lock held by
// another transaction, which then asks for the call's key lock. Postgres breaks the cycle
// (deadlock_timeout, 1 s in the test container, fires before the 5 s lock timeout) by aborting the
// call, which waited first: 503, nothing written or executed, one wait, no hold, one refusal.
func TestDeadlockFailsClosed(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	lg := newLockGateway(t, fx, tenantA, principalA, 5*time.Second, 0)

	holder := holdAdvisoryLock(t, fx.app, tenantA, tenantA)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(t, lg.gw, lockLiveRead("ar016c-deadlock")) }()
	waitForLockWaiter(t, fx.admin)
	holderDone := make(chan error, 1)
	go func() {
		_, err := holder.tx.ExecContext(holder.ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantA+":toolgw:ar016c-deadlock")
		holderDone <- err
	}()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-done:
	case <-time.After(15 * time.Second):
		holder.release()
		t.Fatal("no deadlock was detected within 15 s")
	}
	if err := <-holderDone; err != nil {
		t.Fatalf("the holder lost the deadlock instead of the call: %v", err)
	}
	holder.release()
	assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	assertNoLeak(t, rec)
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 0 || decisions != 0 || executor.calls.Load() != 0 {
		t.Fatalf("after the deadlock: %d audit rows, %d decision rows, %d executions, want none", audits, decisions, executor.calls.Load())
	}
	samples, _ := lockSamples(t, lg.registry)
	if samples["wait/invoke"] != 1 || samples["hold/invoke"] != 0 {
		t.Fatalf("samples = %v, want one invoke wait and no hold", samples)
	}
	if n := refusals(t, lg.registry, lockWriteInvoke); n != 1 {
		t.Fatalf("refusals = %v, want 1", n)
	}
}

// TestOtherTenantIsNotHeldByTheChainLock: tenant A's chain lock does not delay tenant B's call.
func TestOtherTenantIsNotHeldByTheChainLock(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantB, fixture.Tools)
	installTestHooks(t)
	lg := newLockGateway(t, fx, tenantB, principalB, 200*time.Millisecond, 0)

	release := holdChainLock(t, fx.app, tenantA)
	env := envelopeFor(tenantB, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "ar016c-tenant-b")
	env["principal"] = map[string]any{"id": principalB, "type": "PRINCIPAL_TYPE_V1_USER"}
	rec := postWithin(t, lg.gw, invocation(env, 1, readArgs, true), 10*time.Second, release)
	release()
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B's call under tenant A's lock = %d %s", rec.Code, rec.Body.String())
	}
	samples, sums := lockSamples(t, lg.registry)
	if samples["wait/invoke"] != 1 || sums["wait/invoke"] >= 0.2 {
		t.Fatalf("tenant B waited %vs (%v samples), want one wait under 0.2 s", sums["wait/invoke"], samples["wait/invoke"])
	}
}

// TestAuditInsertFailureFailsTheDecisionClosed: when the audit row cannot be inserted the decision
// row is not written either and the call is 503, for a deny, a live allow and a dry-run allow;
// nothing executes and the live key stays unreserved.
func TestAuditInsertFailureFailsTheDecisionClosed(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	lg := newLockGateway(t, fx, tenantA, principalA, 0, 0)
	if _, err := fx.admin.Exec(`REVOKE INSERT ON audit_events FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			if _, err := fx.admin.Exec(`GRANT INSERT ON audit_events TO tenancy_app`); err != nil {
				t.Fatal(err)
			}
			restored = true
		}
	}
	t.Cleanup(restore)
	for _, body := range []map[string]any{lockDeny("ar016c-ins-deny"), lockLiveRead("ar016c-ins-live"), lockDryRead("ar016c-ins-dry")} {
		rec := post(t, lg.gw, body)
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		assertNoLeak(t, rec)
	}
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 0 || decisions != 0 {
		t.Fatalf("with the audit table unwritable: %d audit rows, %d decision rows, want none", audits, decisions)
	}
	if executor.calls.Load() != 0 || listener.hits.Load() != 0 {
		t.Fatalf("an unaudited allow executed: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}
	restore()
	if rec := post(t, lg.gw, lockLiveRead("ar016c-ins-live")); rec.Code != http.StatusOK {
		t.Fatalf("the live call once the table is writable = %d %s", rec.Code, rec.Body.String())
	}
	if audits, decisions, _ := rowCounts(t, fx, tenantA); audits != 2 || decisions != 1 || executor.calls.Load() != 1 {
		t.Fatalf("after recovery: %d audit rows, %d decision rows, %d executions, want 2, 1 and 1", audits, decisions, executor.calls.Load())
	}
}

// TestAuditLockUnderConcurrency: sixteen concurrent calls of one tenant (twelve allows, four
// denies) are serialised by its chain lock: each observes one wait and one hold, every audit row
// has its decision row from the same transaction, and the chain is intact. The bound is long
// (30 s): it is not under test here, and a loaded gate must not turn waits into 503s.
func TestAuditLockUnderConcurrency(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	lg := newLockGateway(t, fx, tenantA, principalA, 30*time.Second, 0)

	const allows, denies = 12, 4
	codes := make(chan int, allows+denies)
	start := make(chan struct{})
	for i := 0; i < allows+denies; i++ {
		body := lockDryRead(fmt.Sprintf("ar016c-conc-%d", i))
		if i >= allows {
			body = lockDeny(fmt.Sprintf("ar016c-conc-%d", i))
		}
		go func() {
			<-start
			codes <- post(t, lg.gw, body).Code
		}()
	}
	close(start)
	got := map[int]int{}
	for i := 0; i < allows+denies; i++ {
		got[<-codes]++
	}
	if got[http.StatusOK] != allows || got[http.StatusForbidden] != denies {
		t.Fatalf("statuses = %v, want %d 200 and %d 403", got, allows, denies)
	}
	samples, sums := lockSamples(t, lg.registry)
	if samples["wait/invoke"] != allows+denies || samples["hold/invoke"] != allows+denies || len(samples) != 2 {
		t.Fatalf("samples = %v, want %d invoke waits and holds", samples, allows+denies)
	}
	if sums["hold/invoke"] <= 0 {
		t.Fatal("no hold time observed")
	}
	rows := decisionRows(t, fx.admin, tenantA)
	if len(rows) != allows+denies {
		t.Fatalf("%d decision rows, want %d", len(rows), allows+denies)
	}
	for i, row := range rows {
		if !row.SameTx {
			t.Fatalf("decision %d was not written in its audit row's transaction", i+1)
		}
	}
	if n := verifyChain(t, fx.admin, tenantA); n != allows+denies {
		t.Fatalf("chain length = %d, want %d", n, allows+denies)
	}
}

// pausingExecutor runs a live call through the listener and, before it, signals entered and waits
// for proceed, so the test goroutine can take a lock while the call is between its two writes.
func pausingExecutor(t *testing.T, listener *sideEffectListener) (*listenerExecutor, chan struct{}, chan struct{}) {
	t.Helper()
	entered, proceed := make(chan struct{}, 1), make(chan struct{})
	executor := &listenerExecutor{url: listener.server.URL, before: func(Call) {
		entered <- struct{}{}
		<-proceed
	}}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	return executor, entered, proceed
}

// TestCompletionUnderHeldLockStillAnswers: when the completion row cannot take the chain lock within
// its bound, the executed call still returns its result; the pre-execute row and its decision row
// stand; the completion row and its agp.tool.invoked event are lost, logged with the request id and
// counted; the completion write observes a wait, a refusal and no hold.
func TestCompletionUnderHeldLockStillAnswers(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor, entered, proceed := pausingExecutor(t, listener)
	lg := newLockGateway(t, fx, tenantA, principalA, 0, 200*time.Millisecond)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(t, lg.gw, lockLiveRead("ar016c-completion")) }()
	<-entered
	release := holdChainLock(t, fx.app, tenantA)
	close(proceed)
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-done:
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("the completion write was not bounded")
	}
	release()
	if rec.Code != http.StatusOK || executor.calls.Load() != 1 {
		t.Fatalf("executed call = %d (%d executions): %s", rec.Code, executor.calls.Load(), rec.Body.String())
	}
	var resp InvokeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.RequestID == "" {
		t.Fatalf("response %s: %v", rec.Body.String(), err)
	}
	if !strings.Contains(lg.logs.String(), `"toolgw.completion_record_failed"`) || !strings.Contains(lg.logs.String(), `"request_id":"`+resp.RequestID+`"`) {
		t.Fatalf("the lost completion row was not logged with its request id: %s", lg.logs.String())
	}
	if n := completionFailures(t, lg.registry); n != 1 {
		t.Fatalf("completion failures = %v, want 1", n)
	}
	if audits, decisions, invoked := rowCounts(t, fx, tenantA); audits != 1 || decisions != 1 || invoked != 0 {
		t.Fatalf("%d audit rows, %d decision rows, %d invoked events, want the pre-execute pair only", audits, decisions, invoked)
	}
	samples, _ := lockSamples(t, lg.registry)
	want := map[string]uint64{"wait/invoke": 1, "hold/invoke": 1, "wait/execute": 1}
	for key, n := range want {
		if samples[key] != n {
			t.Fatalf("samples = %v, want %v", samples, want)
		}
	}
	if samples["hold/execute"] != 0 || refusals(t, lg.registry, lockWriteExecute) != 1 {
		t.Fatalf("samples = %v, refusals %v: want no execute hold and one execute refusal", samples, refusals(t, lg.registry, lockWriteExecute))
	}
}

// TestCompletionWaitsPastTheInvokeBound: with both bounds at their defaults, a completion row that
// waits 2.5 s on the chain lock (past the 2 s write bound) is still written with its event.
func TestCompletionWaitsPastTheInvokeBound(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)
	listener := newSideEffectListener(t)
	executor, entered, proceed := pausingExecutor(t, listener)
	lg := newLockGateway(t, fx, tenantA, principalA, 0, 0)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- post(t, lg.gw, lockLiveRead("ar016c-completion-wait")) }()
	<-entered
	release := holdChainLock(t, fx.app, tenantA)
	close(proceed)
	waitForLockWaiter(t, fx.admin)
	time.Sleep(2500 * time.Millisecond)
	release()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the call did not finish once the lock was free")
	}
	if rec.Code != http.StatusOK || executor.calls.Load() != 1 {
		t.Fatalf("executed call = %d (%d executions): %s", rec.Code, executor.calls.Load(), rec.Body.String())
	}
	if audits, decisions, invoked := rowCounts(t, fx, tenantA); audits != 2 || decisions != 1 || invoked != 1 {
		t.Fatalf("%d audit rows, %d decision rows, %d invoked events, want 2, 1 and 1", audits, decisions, invoked)
	}
	samples, sums := lockSamples(t, lg.registry)
	if samples["hold/execute"] != 1 || sums["wait/execute"] < 2.5 {
		t.Fatalf("samples = %v sums %v: want one execute hold after a wait of at least 2.5 s", samples, sums)
	}
	if strings.Contains(lg.logs.String(), `"toolgw.completion_record_failed"`) || completionFailures(t, lg.registry) != 0 {
		t.Fatal("a completion row that waited within its bound was reported lost")
	}
}
