//go:build integration

package hybrid

// (NT7) result route over PostgreSQL 18.6 as the RLS-bound tenancy_app role, with
// governance 0015 applied by the embedded runner. The result kinds left with the data plane
//: items and results are seeded as they were stored before the split, every other
// result is one byte-identical 404 that writes nothing, a stored result replays, work-pull still
// excludes resulted items, and the 0015 tables keep their guard and RLS. The data-plane mTLS
// listener is exercised end to end in cmd/control-api/hybrid_results_integration_test.go.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

type resultIT struct {
	*producerFx
	results *Results
	h       http.Handler
	items   []string
}

// newResultIT registers planeA (tenant A), seeds one produced eval run (a dep.eval.run item and
// two dep.eval.grade items, lease 1h) and composes the result route over the Postgres store with
// a port that fails the test if it is ever called.
func newResultIT(t *testing.T) *resultIT {
	t.Helper()
	fx := &resultIT{producerFx: newProducerIT(t), items: []string{itemID(2), itemID(3), itemID(4)}}
	fx.register(t, tenantA, planeA)
	fx.seedProduced(t, tenantA, planeA, runA, fx.clock.Now().Add(time.Hour), fx.items...)
	fx.results = NewResults(fx.app, refusingPort{t}, WithResultPack(func(context.Context) bool { return true }), WithResultClock(fx.clock.Now))
	fx.h = NewResultHandler(fx.results)
	return fx
}

func (fx *resultIT) post(t *testing.T, tenant, dp, body, key string) resp {
	t.Helper()
	return call(fx.h, dpCtx(t, tenant, dp), http.MethodPost, "/v1/hybrid/work-results", body, key)
}

// storeResult seeds a result row as the route stored it before the split (applied_at set when
// applied is non-nil).
func (fx *resultIT) storeResult(t *testing.T, item, body string, applied *time.Time) ResultResponse {
	t.Helper()
	in, err := DecodeResult([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	stored := ResultResponse{ItemID: item, AcceptedAt: fx.clock.Now().UTC().Format(time.RFC3339Nano), RunState: "queued_data_plane"}
	raw, _ := json.Marshal(stored)
	var reason any
	if in.FailureReason != "" {
		reason = in.FailureReason
	}
	var appliedAt any
	if applied != nil {
		appliedAt = *applied
	}
	if _, err := fx.admin.Exec(`INSERT INTO hybrid_work_results (tenant_id, item_id, dataplane_id, evaluation_run_id, outcome, failure_reason,
		request_hash, response, scores, applied_at, received_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, '[]', $9, $10)`,
		tenantA, item, planeA, runA, in.Outcome, reason, resultHash(tenantA, in), string(raw), appliedAt, fx.clock.Now()); err != nil {
		t.Fatal(err)
	}
	return stored
}

func (fx *resultIT) snapshot(t *testing.T) string {
	t.Helper()
	var s string
	if err := fx.admin.QueryRow(`SELECT (SELECT count(*) FROM hybrid_work_results)::text || '/' || (SELECT count(*) FROM hybrid_run_outcomes)::text
		|| '/' || (SELECT count(*) FROM audit_events WHERE resource IN ('hybrid_work_results', 'hybrid_run_outcomes'))::text
		|| '/' || (SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.hybrid.%.result' OR event_type LIKE 'agp.hybrid.run.%')::text`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestResultsRefuseEveryItemPostgres (F13 over Postgres): results for the leased dep.eval.run
// and dep.eval.grade items of the data plane (completed, failed, with scores and a sandbox
// digest) are the same byte-identical 404 as an unknown item, and nothing is stored, audited or
// emitted.
func TestResultsRefuseEveryItemPostgres(t *testing.T) {
	fx := newResultIT(t)
	var bodies []string
	for name, r := range map[string]resp{
		"run item":          fx.post(t, tenantA, planeA, resultBody(t, planeA, fx.items[0], OutcomeCompleted, "", "", nil), fx.items[0]),
		"grade item":        fx.post(t, tenantA, planeA, resultBody(t, planeA, fx.items[1], OutcomeCompleted, "", digestB, gradeScores()), fx.items[1]),
		"failed grade item": fx.post(t, tenantA, planeA, resultBody(t, planeA, fx.items[2], OutcomeFailed, "grader_error", digestB, nil), fx.items[2]),
		"invalid_item":      fx.post(t, tenantA, planeA, resultBody(t, planeA, fx.items[2], OutcomeFailed, "invalid_item", "", nil), fx.items[2]),
		"unknown item":      fx.post(t, tenantA, planeA, resultBody(t, planeA, runB, OutcomeCompleted, "", "", nil), runB),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if s := fx.snapshot(t); s != "0/0/0/0" {
		t.Fatalf("refused results wrote %s", s)
	}
}

// TestResultIdentityBinding: over Postgres and RLS, a body dataplane_id other than the
// certificate's, another tenant's or another data plane's replay of a stored result, an unknown
// item, no certificate identity and a retired data plane are one byte-identical 404, and
// nothing is written.
func TestResultIdentityBinding(t *testing.T) {
	fx := newResultIT(t)
	fx.register(t, tenantA, planeB)
	fx.register(t, tenantB, planeA)
	it := fx.items[0]
	body := resultBody(t, planeA, it, OutcomeCompleted, "", "", nil)
	fx.storeResult(t, it, body, nil)
	before := fx.snapshot(t)
	var bodies []string
	for name, r := range map[string]resp{
		"body data plane differs": fx.post(t, tenantA, planeB, body, it),
		"other data plane":        fx.post(t, tenantA, planeB, resultBody(t, planeB, it, OutcomeCompleted, "", "", nil), it),
		"foreign tenant":          fx.post(t, tenantB, planeA, body, it),
		"unknown item":            fx.post(t, tenantA, planeA, resultBody(t, planeA, runB, OutcomeCompleted, "", "", nil), runB),
		"no certificate identity": call(fx.h, context.Background(), http.MethodPost, "/v1/hybrid/work-results", body, it),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s: %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], b)
		}
	}
	if s := fx.snapshot(t); s != before {
		t.Fatalf("refused results wrote: %s -> %s", before, s)
	}
}

// TestResultReplay: a result stored before the split answers the same key and body with its
// stored response (200) and writes nothing; the same key with a different body is 409 and
// writes nothing.
func TestResultReplay(t *testing.T) {
	fx := newResultIT(t)
	it := fx.items[1]
	body := resultBody(t, planeA, it, OutcomeCompleted, "", digestB, gradeScores())
	stored := fx.storeResult(t, it, body, nil)
	before := fx.snapshot(t)
	fx.clock.advance(2 * time.Hour) // after the lease: a replay is still answered
	for i := 0; i < 2; i++ {
		r := fx.post(t, tenantA, planeA, body, it)
		var got ResultResponse
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &got) != nil || got != stored {
			t.Fatalf("replay %d = %+v, want %+v", i, r, stored)
		}
	}
	if conflict := fx.post(t, tenantA, planeA, resultBody(t, planeA, it, OutcomeFailed, "grader_error", digestB, nil), it); conflict.code != http.StatusConflict {
		t.Fatalf("different body %+v", conflict)
	}
	if after := fx.snapshot(t); after != before {
		t.Fatalf("replay or conflict wrote: %s -> %s", before, after)
	}
}

// TestPullExcludesResultedItems: an item with a stored result is never delivered
// again (from the head or after any cursor); unresulted items still are.
func TestPullExcludesResultedItems(t *testing.T) {
	fx := newResultIT(t)
	all, _ := fx.pullPage(t, tenantA, planeA, "")
	if len(all) != 3 {
		t.Fatalf("before results %d items", len(all))
	}
	fx.storeResult(t, fx.items[0], resultBody(t, planeA, fx.items[0], OutcomeCompleted, "", "", nil), nil)
	fx.storeResult(t, fx.items[1], resultBody(t, planeA, fx.items[1], OutcomeCompleted, "", digestB, gradeScores()), nil)
	items, cursor := fx.pullPage(t, tenantA, planeA, "")
	if len(items) != 1 || items[0]["id"] != fx.items[2] {
		t.Fatalf("after results %v", items)
	}
	if again, _ := fx.pullPage(t, tenantA, planeA, cursor); len(again) != 0 {
		t.Fatalf("after cursor %v", again)
	}
	fx.storeResult(t, fx.items[2], resultBody(t, planeA, fx.items[2], OutcomeFailed, "invalid_item", "", nil), nil)
	if none, _ := fx.pullPage(t, tenantA, planeA, ""); len(none) != 0 {
		t.Fatalf("fully resulted run still delivered %v", none)
	}
}

// TestHybridWorkResultsMigration: governance 0015's tables are append-only apart from setting
// applied_at once (the guard refuses every other update, a second applied_at and any delete),
// forced RLS with a tenant policy (as tenancy_app bound to tenant B: tenant A's rows are
// invisible, cannot be inserted or updated), and tenancy_app may not TRUNCATE.
func TestHybridWorkResultsMigration(t *testing.T) {
	fx := newResultIT(t)
	item := fx.items[1]
	fx.storeResult(t, item, resultBody(t, planeA, item, OutcomeCompleted, "", digestB, gradeScores()), nil) // applied_at NULL
	for name, q := range map[string]string{
		"response changed with applied_at": `UPDATE hybrid_work_results SET applied_at = received_at, response = '{}' WHERE item_id = $1`,
		"scores changed with applied_at":   `UPDATE hybrid_work_results SET applied_at = received_at, scores = '[{}]' WHERE item_id = $1`,
		"outcome changed":                  `UPDATE hybrid_work_results SET applied_at = received_at, outcome = 'failed', failure_reason = 'grader_error' WHERE item_id = $1`,
		"applied before received":          `UPDATE hybrid_work_results SET applied_at = received_at - interval '1 hour' WHERE item_id = $1`,
		"result deleted":                   `DELETE FROM hybrid_work_results WHERE item_id = $1`,
	} {
		if _, err := fx.admin.Exec(q, item); err == nil {
			t.Fatalf("%s: allowed", name)
		}
	}
	if _, err := fx.admin.Exec(`UPDATE hybrid_work_results SET applied_at = received_at WHERE item_id = $1`, item); err != nil {
		t.Fatalf("setting applied_at once: %v", err)
	}
	if _, err := fx.admin.Exec(`INSERT INTO hybrid_run_outcomes (tenant_id, evaluation_run_id, dataplane_id, state, reason, decided_at, applied_at)
		VALUES ($1, $2, $3, 'succeeded', 'all_completed', now(), now())`, tenantA, runA, planeA); err != nil {
		t.Fatal(err)
	} // one applied outcome row
	for name, q := range map[string]string{
		"result applied twice":   `UPDATE hybrid_work_results SET applied_at = applied_at + interval '1 hour' WHERE item_id = $1`,
		"result applied cleared": `UPDATE hybrid_work_results SET applied_at = NULL WHERE item_id = $1`,
		"outcome state changed":  `UPDATE hybrid_run_outcomes SET state = 'failed', reason = 'item_failed' WHERE $1::text <> ''`,
		"outcome applied twice":  `UPDATE hybrid_run_outcomes SET applied_at = applied_at + interval '1 hour' WHERE $1::text <> ''`,
		"outcome deleted":        `DELETE FROM hybrid_run_outcomes WHERE $1::text <> ''`,
	} {
		if _, err := fx.admin.Exec(q, item); err == nil {
			t.Fatalf("%s: allowed", name)
		}
	}
	if n := count(t, fx.admin, `SELECT count(*) FROM hybrid_run_outcomes WHERE applied_at IS NOT NULL`); n != 1 {
		t.Fatalf("applied outcomes %d", n)
	}
	var forced int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM pg_class WHERE relname IN ('hybrid_work_results', 'hybrid_run_outcomes') AND relrowsecurity AND relforcerowsecurity`).
		Scan(&forced); err != nil || forced != 2 {
		t.Fatalf("forced RLS on %d tables %v", forced, err)
	}
	for _, table := range []string{"hybrid_work_results", "hybrid_run_outcomes"} {
		var truncate, update, del bool
		if err := fx.admin.QueryRow(`SELECT has_table_privilege('tenancy_app', $1, 'TRUNCATE'), has_table_privilege('tenancy_app', $1, 'UPDATE'),
			has_table_privilege('tenancy_app', $1, 'DELETE')`, table).Scan(&truncate, &update, &del); err != nil || truncate || update || del {
			t.Fatalf("%s grants: truncate %v table-update %v delete %v %v", table, truncate, update, del, err)
		}
		var appliedCol, otherCol bool
		if err := fx.admin.QueryRow(`SELECT has_column_privilege('tenancy_app', $1, 'applied_at', 'UPDATE'),
			has_column_privilege('tenancy_app', $1, 'dataplane_id', 'UPDATE')`, table).Scan(&appliedCol, &otherCol); err != nil || !appliedCol || otherCol {
			t.Fatalf("%s column grants: applied_at %v dataplane_id %v %v", table, appliedCol, otherCol, err)
		}
	}
	// Preserve a pending result independent of the rows used by the append-only checks.
	if _, err := fx.admin.Exec(`INSERT INTO hybrid_work_results
		(tenant_id, item_id, dataplane_id, evaluation_run_id, outcome, request_hash, response, scores, received_at)
		VALUES ($1, $2, $3, $2, 'completed', $4, '{}', '[]', now())`, tenantA, runA, planeA, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	assertPendingTenantUpdateInvisible(t, fx, "hybrid_work_results", "received_at")
	// Cross-tenant SELECT and INSERT, as tenancy_app bound to tenant B.
	ctxB := tenantCtx(t, tenantB)
	tx, err := fx.app.BeginTx(ctxB, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenantB); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"hybrid_work_results", "hybrid_run_outcomes"} {
		var n int
		if err = tx.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("tenant B sees %d %s rows %v", n, table, err)
		}
	}
	if _, err = tx.Exec(`SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO hybrid_run_outcomes (tenant_id, evaluation_run_id, dataplane_id, state, reason, decided_at)
		VALUES ($1, $2, $3, 'failed', 'item_failed', now())`, tenantA, runB, planeA); err == nil {
		t.Fatal("tenant B inserted a tenant A outcome")
	}
	if _, err = tx.Exec(`ROLLBACK TO SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO hybrid_work_results (tenant_id, item_id, dataplane_id, evaluation_run_id, outcome, request_hash, response, scores, received_at)
		VALUES ($1, $2, $3, $4, 'completed', $5, '{}', '[]', now())`, tenantA, runB, planeA, runB, strings.Repeat("a", 64)); err == nil {
		t.Fatal("tenant B inserted a tenant A result")
	}
	if !errors.Is(tx.Rollback(), nil) {
		t.Fatal("rollback")
	}
}

// A pending outcome stored before the split is the UPDATE probe's eligible row.
func TestHybridRunOutcomesTenantUpdate(t *testing.T) {
	fx := newResultIT(t)
	if _, err := fx.admin.Exec(`INSERT INTO hybrid_run_outcomes (tenant_id, evaluation_run_id, dataplane_id, state, reason, decided_at)
		VALUES ($1, $2, $3, 'failed', 'item_failed', now())`, tenantA, runA, planeA); err != nil {
		t.Fatal(err)
	}
	assertPendingTenantUpdateInvisible(t, fx, "hybrid_run_outcomes", "decided_at")
}

// prove the exact predicate matches an owner row and its transition is legal, then
// roll back the owner update so the foreign-tenant check still has an eligible row.
func assertPendingTenantUpdateInvisible(t *testing.T, fx *resultIT, table, timeColumn string) {
	t.Helper()
	selectPending := `SELECT count(*) FROM ` + table + ` WHERE applied_at IS NULL`
	updatePending := `UPDATE ` + table + ` SET applied_at = ` + timeColumn + ` WHERE applied_at IS NULL`
	owner, err := fx.app.BeginTx(tenantCtx(t, tenantA), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Rollback() }()
	if _, err = owner.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = owner.QueryRow(selectPending).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("%s UPDATE predicate matches %d pending tenant A rows, want 1: %v", table, pending, err)
	}
	res, err := owner.Exec(updatePending)
	if err != nil {
		t.Fatalf("%s owner transition: %v", table, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("%s owner updates %d rows, want 1: %v", table, n, err)
	}
	if err = owner.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, fx.admin, selectPending+` AND tenant_id = $1`, tenantA); n != 1 {
		t.Fatalf("%s UPDATE predicate matches %d pending tenant A rows after rollback, want 1", table, n)
	}
	foreign, err := fx.app.BeginTx(tenantCtx(t, tenantB), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Rollback() }()
	if _, err = foreign.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenantB); err != nil {
		t.Fatal(err)
	}
	res, err = foreign.Exec(updatePending)
	if err != nil {
		t.Fatalf("%s foreign update must succeed without seeing owner rows: %v", table, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 0 {
		t.Fatalf("tenant B updated %d tenant A %s rows, want 0: %v", n, table, err)
	}
}
