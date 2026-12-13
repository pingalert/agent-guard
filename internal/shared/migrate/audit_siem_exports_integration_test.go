//go:build integration

package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
)

// aeRow is one audit_siem_exports insert; empty fields take aeInsert's defaults.
type aeRow struct {
	tenant, kind, endpoint, index, hecRef, signRef, key string
	from, to                                            string // SQL expressions
}

var aeSeq int

// aeInsert inserts one row with defaults (a one-day window ending now(), head 100) and plants progress, a lease, a
// finished state and a far deadline, which the insert trigger must overwrite. It returns the id.
func aeInsert(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, r aeRow) (string, error) {
	aeSeq++
	id := fmt.Sprintf("0199aaaa-0000-7000-8000-%012x", aeSeq)
	ref := func(v, name string) string {
		if v != "" {
			return v
		}
		return "tenants/" + r.tenant + "/siem-export/" + name
	}
	def := func(v, d string) string {
		if v != "" {
			return v
		}
		return d
	}
	_, err := q.ExecContext(ctx, `INSERT INTO audit_siem_exports (id, tenant_id, idempotency_key, request_sha256, requested_by, kind, endpoint,
        hec_index, hec_token_ref, signing_secret_ref, window_from, window_to, head_sequence, state, cursor_sequence, events_exported,
        batches_delivered, truncated, failure_reason, worker_id, lease_epoch, lease_expires_at, created_at, started_at, finished_at, deadline_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, `+def(r.from, "now() - interval '1 day'")+`, `+def(r.to, "now()")+`, 100,
        'succeeded', 7, 7, 2, true, 'deadline_exceeded', '0199aaaa-0000-7000-8000-ffffffffffff', 9, now() + interval '1 hour',
        now() - interval '1 day', now(), now(), now() + interval '30 days')`,
		id, r.tenant, def(r.key, fmt.Sprintf("k-%d", aeSeq)), strings.Repeat("ab", 32), "0199aaaa-0000-7000-8000-eeeeeeeeeeee",
		def(r.kind, "splunk_hec"), def(r.endpoint, "https://splunk.example.com:8088/services/collector/event"), def(r.index, "ent_audit"),
		ref(r.hecRef, "hec"), ref(r.signRef, "hmac"))
	return id, err
}

// TestAuditSIEMExportsMigration (shared 0023): FORCE RLS; the insert trigger sets the state, progress, lease
// and clock columns and caps a tenant at 3 active, unexpired rows under a per-tenant lock; the CHECKs bound the
// endpoint, index, references, window and cursor; the guard keeps finished rows immutable, lets a running row move
// forward only and lowers the deadline once at the first claim; tenancy_app's grants; the claim list and its loud
// failure under a non-bypassing owner.
func TestAuditSIEMExportsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	const (
		tenantA = "0199aaaa-0000-7000-8000-00000000000a"
		tenantB = "0199aaaa-0000-7000-8000-00000000000b"
		tenantC = "0199aaaa-0000-7000-8000-00000000000c"
		tenantD = "0199aaaa-0000-7000-8000-00000000000d"
		worker  = "0199aaaa-0000-7000-8000-0000000000ff"
	)
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused := func(what string, err error, code string) {
		t.Helper()
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || string(pqErr.Code) != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", what, err, code)
		}
	}
	insert := func(r aeRow) (string, error) { return aeInsert(ctx, db, r) }
	exec := func(query string, args ...any) error {
		_, err := db.ExecContext(ctx, query, args...)
		return err
	}

	var forced bool
	ok("relforcerowsecurity", db.QueryRowContext(ctx, "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'audit_siem_exports'").Scan(&forced))
	if !forced {
		t.Fatal("audit_siem_exports is not FORCE ROW LEVEL SECURITY")
	}

	// The admitted row: the trigger's values, whatever the insert named.
	first, err := insert(aeRow{tenant: tenantA})
	ok("admit A's first row", err)
	var (
		state                          string
		cursor, exported, epoch        int64
		batches                        int
		truncated                      bool
		reason, workerID               sql.NullString
		lease, started, finished       sql.NullTime
		deadlineIsBound, createdRecent bool
	)
	ok("read the admitted row", db.QueryRowContext(ctx, `SELECT state, cursor_sequence, events_exported, batches_delivered, truncated,
        failure_reason, worker_id::text, lease_epoch, lease_expires_at, started_at, finished_at, deadline_at = created_at + interval '4 hours',
        created_at > now() - interval '1 minute' AND created_at <= now() FROM audit_siem_exports WHERE id = $1`, first).
		Scan(&state, &cursor, &exported, &batches, &truncated, &reason, &workerID, &epoch, &lease, &started, &finished, &deadlineIsBound, &createdRecent))
	if state != "queued" || cursor != 0 || exported != 0 || batches != 0 || truncated || reason.Valid || workerID.Valid || epoch != 0 ||
		lease.Valid || started.Valid || finished.Valid || !deadlineIsBound || !createdRecent {
		t.Fatalf("admitted row: state %s cursor %d exported %d batches %d truncated %v reason %v worker %v epoch %d lease %v started %v finished %v deadline=created+4h %v created recent %v",
			state, cursor, exported, batches, truncated, reason, workerID, epoch, lease, started, finished, deadlineIsBound, createdRecent)
	}

	// CHECK refusals, one row each, in tenant B.
	for name, r := range map[string]aeRow{
		"kind https":                    {kind: "https"},
		"http endpoint":                 {endpoint: "http://splunk.example.com/services/collector/event"},
		"userinfo endpoint":             {endpoint: "https://u@splunk.example.com/services/collector/event"},
		"query endpoint":                {endpoint: "https://splunk.example.com/services/collector/event?x=1"},
		"raw path":                      {endpoint: "https://splunk.example.com/services/collector/raw"},
		"prefixed path":                 {endpoint: "https://splunk.example.com/hec/x/services/collector/event"},
		"index Main":                    {index: "Main"},
		"HEC reference of tenant A":     {hecRef: "tenants/" + tenantA + "/siem-export/hec"},
		"signing reference of tenant A": {signRef: "tenants/" + tenantA + "/siem-export/hmac"},
		"reference a..b":                {hecRef: "tenants/" + tenantB + "/siem-export/a..b"},
		"signing under event-subs":      {signRef: "tenants/" + tenantB + "/event-subscriptions/hmac"},
		"31-day window":                 {from: "now() - interval '31 days'"},
		"reversed window":               {from: "now()", to: "now() - interval '1 day'"},
		"key with a space":              {key: "a b"},
	} {
		r.tenant = tenantB
		_, err := insert(r)
		refused(name, err, "23514")
	}
	_, err = insert(aeRow{tenant: tenantB, from: "now() - interval '30 days'"})
	ok("a 30-day window", err)

	// The cap: 3 active, unexpired rows per tenant.
	_, err = insert(aeRow{tenant: tenantA})
	ok("A's second row", err)
	third, err := insert(aeRow{tenant: tenantA})
	ok("A's third row", err)
	_, err = insert(aeRow{tenant: tenantA})
	refused("A's fourth active row", err, "54000")
	_, err = insert(aeRow{tenant: tenantD})
	ok("tenant D with A at the cap", err)
	// An expired row no longer holds the cap.
	tx, err := db.BeginTx(ctx, nil)
	ok("begin", err)
	_, err = tx.ExecContext(ctx, "SET LOCAL session_replication_role = replica")
	ok("replica role", err)
	_, err = tx.ExecContext(ctx, "UPDATE audit_siem_exports SET deadline_at = now() - interval '1 second' WHERE id = $1", third)
	ok("expire A's third row", err)
	ok("commit the expiry", tx.Commit())
	_, err = insert(aeRow{tenant: tenantA})
	ok("A's insert beside an expired row", err)
	_, err = insert(aeRow{tenant: tenantA})
	refused("A's next insert at three live rows", err, "54000")

	// The guard on A's first row.
	refused("queued -> succeeded", exec("UPDATE audit_siem_exports SET state = 'succeeded' WHERE id = $1", first), "42501")
	var deadlineNearHour bool
	ok("the claim", db.QueryRowContext(ctx, `UPDATE audit_siem_exports SET state = 'running', started_at = now(), worker_id = $2, lease_epoch = 1,
        lease_expires_at = now() + interval '2 minutes' WHERE id = $1
        RETURNING abs(extract(epoch FROM deadline_at - (now() + interval '1 hour'))) < 60`, first, worker).Scan(&deadlineNearHour))
	if !deadlineNearHour {
		t.Fatal("the first claim did not lower deadline_at to now() + 1 hour")
	}
	var deadlineBefore, deadlineAfter time.Time
	ok("read the deadline", db.QueryRowContext(ctx, "SELECT deadline_at FROM audit_siem_exports WHERE id = $1", first).Scan(&deadlineBefore))
	ok("advance", exec("UPDATE audit_siem_exports SET cursor_sequence = 50, events_exported = 10, batches_delivered = 1 WHERE id = $1", first))
	ok("read the deadline", db.QueryRowContext(ctx, "SELECT deadline_at FROM audit_siem_exports WHERE id = $1", first).Scan(&deadlineAfter))
	if !deadlineAfter.Equal(deadlineBefore) {
		t.Fatalf("advance moved deadline_at from %v to %v", deadlineBefore, deadlineAfter)
	}
	for name, set := range map[string]string{
		"cursor back":      "cursor_sequence = 40",
		"exported back":    "events_exported = 9",
		"batches back":     "batches_delivered = 0",
		"epoch back":       "lease_epoch = 0",
		"endpoint":         "endpoint = 'https://other.example.com/services/collector/event'",
		"hec reference":    "hec_token_ref = 'tenants/" + tenantA + "/siem-export/other'",
		"window_from":      "window_from = window_from - interval '1 second'",
		"head_sequence":    "head_sequence = 99",
		"requested_by":     "requested_by = '0199aaaa-0000-7000-8000-dddddddddddd'",
		"deadline raised":  "deadline_at = deadline_at + interval '1 hour'",
		"deadline lowered": "deadline_at = deadline_at - interval '1 minute'",
		"back to queued":   "state = 'queued', worker_id = NULL, lease_expires_at = NULL",
	} {
		refused(name, exec("UPDATE audit_siem_exports SET "+set+" WHERE id = $1", first), "42501")
	}
	refused("DELETE", exec("DELETE FROM audit_siem_exports WHERE id = $1", first), "42501")
	refused("cursor past the head", exec("UPDATE audit_siem_exports SET cursor_sequence = 101 WHERE id = $1", first), "23514")
	ok("finish", exec(`UPDATE audit_siem_exports SET state = 'failed', failure_reason = 'deadline_exceeded', finished_at = now(),
        worker_id = NULL, lease_expires_at = NULL WHERE id = $1`, first))
	refused("reopen", exec("UPDATE audit_siem_exports SET state = 'running', finished_at = NULL, failure_reason = NULL WHERE id = $1", first), "42501")
	refused("finished cursor", exec("UPDATE audit_siem_exports SET cursor_sequence = 60 WHERE id = $1", first), "42501")
	refused("finished reason", exec("UPDATE audit_siem_exports SET failure_reason = 'secret_unavailable' WHERE id = $1", first), "42501")
	refused("TRUNCATE", exec("TRUNCATE audit_siem_exports"), "42501")

	// tenancy_app's grants.
	for col, want := range map[string]bool{"state": true, "cursor_sequence": true, "lease_epoch": true, "finished_at": true,
		"endpoint": false, "hec_token_ref": false, "head_sequence": false, "deadline_at": false, "requested_by": false, "tenant_id": false} {
		var got bool
		ok("column privilege "+col, db.QueryRowContext(ctx, "SELECT has_column_privilege('tenancy_app', 'audit_siem_exports', $1, 'UPDATE')", col).Scan(&got))
		if got != want {
			t.Fatalf("tenancy_app UPDATE (%s) = %v, want %v", col, got, want)
		}
	}
	var canDelete, canList bool
	ok("delete privilege", db.QueryRowContext(ctx, "SELECT has_table_privilege('tenancy_app', 'audit_siem_exports', 'DELETE')").Scan(&canDelete))
	ok("execute privilege", db.QueryRowContext(ctx, "SELECT has_function_privilege('tenancy_app', 'public.audit_siem_exports_claimable(integer)', 'EXECUTE')").Scan(&canList))
	if canDelete || !canList {
		t.Fatalf("tenancy_app DELETE %v, EXECUTE on the claim list %v", canDelete, canList)
	}

	// The claim list: lapsed and queued rows, never a live lease or a finished row.
	claim := func(id, leaseExpr string) {
		t.Helper()
		ok("claim "+id, exec(`UPDATE audit_siem_exports SET state = 'running', started_at = now(), worker_id = $2, lease_epoch = 1,
            lease_expires_at = `+leaseExpr+` WHERE id = $1`, id, worker))
	}
	live, err := insert(aeRow{tenant: tenantC})
	ok("C live", err)
	claim(live, "now() + interval '1 hour'")
	lapsed, err := insert(aeRow{tenant: tenantC})
	ok("C lapsed", err)
	claim(lapsed, "now() - interval '1 second'")
	queued, err := insert(aeRow{tenant: tenantC})
	ok("C queued", err)
	listed := map[string]string{}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id::text, export_id::text FROM audit_siem_exports_claimable(100)")
	ok("claim list", err)
	for rows.Next() {
		var tenant, id string
		ok("scan the claim list", rows.Scan(&tenant, &id))
		listed[id] = tenant
	}
	ok("claim list rows", rows.Err())
	_ = rows.Close()
	if listed[lapsed] != tenantC || listed[queued] != tenantC {
		t.Fatalf("claim list %v misses C's lapsed or queued row", listed)
	}
	if _, ok := listed[live]; ok {
		t.Fatal("claim list holds a live lease")
	}
	if _, ok := listed[first]; ok {
		t.Fatal("claim list holds a finished row")
	}

	// Under an owner that does not bypass RLS the list fails loudly (row_security = off), never lists nothing.
	func() {
		tx, err := db.BeginTx(ctx, nil)
		ok("begin", err)
		defer func() { _ = tx.Rollback() }()
		for _, stmt := range []string{"CREATE ROLE aex_list_owner NOLOGIN NOBYPASSRLS", "GRANT CREATE ON SCHEMA public TO aex_list_owner",
			"GRANT SELECT ON audit_siem_exports TO aex_list_owner", "ALTER FUNCTION public.audit_siem_exports_claimable(integer) OWNER TO aex_list_owner"} {
			_, err := tx.ExecContext(ctx, stmt)
			ok(stmt, err)
		}
		rows, err := tx.QueryContext(ctx, "SELECT * FROM audit_siem_exports_claimable(10)")
		n := 0
		if err == nil {
			for rows.Next() {
				n++
			}
			err = rows.Err()
			_ = rows.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Fatalf("claim list under a non-bypassing owner: %d rows, err %v", n, err)
		}
	}()

	// The race: B holds two active rows; two concurrent inserts of a third, exactly one commits.
	_, err = insert(aeRow{tenant: tenantB})
	ok("B's second row", err)
	var active int
	ok("count B", db.QueryRowContext(ctx, "SELECT count(*) FROM audit_siem_exports WHERE tenant_id = $1 AND state IN ('queued', 'running') AND deadline_at > now()", tenantB).Scan(&active))
	if active != 2 {
		t.Fatalf("B holds %d active rows, want 2", active)
	}
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := func() error {
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				id := fmt.Sprintf("0199aaaa-0000-7000-8000-%012x", 0xfff000+i)
				if _, err := tx.ExecContext(ctx, `INSERT INTO audit_siem_exports (id, tenant_id, idempotency_key, request_sha256, requested_by, kind,
                    endpoint, hec_index, hec_token_ref, signing_secret_ref, window_from, window_to, head_sequence)
                    VALUES ($1, $2, $3, $4, $5, 'splunk_hec', 'https://splunk.example.com/services/collector/event', 'ent_audit',
                    $6, $7, now() - interval '1 day', now(), 100)`,
					id, tenantB, fmt.Sprintf("race-%d", i), strings.Repeat("cd", 32), "0199aaaa-0000-7000-8000-eeeeeeeeeeee",
					"tenants/"+tenantB+"/siem-export/hec", "tenants/"+tenantB+"/siem-export/hmac"); err != nil {
					return err
				}
				time.Sleep(200 * time.Millisecond)
				return tx.Commit()
			}()
			results[i] = err
		}(i)
	}
	wg.Wait()
	committed, capped := 0, 0
	for _, err := range results {
		var pqErr *pq.Error
		switch {
		case err == nil:
			committed++
		case errors.As(err, &pqErr) && pqErr.Code == "54000":
			capped++
		default:
			t.Fatalf("race insert: %v", err)
		}
	}
	if committed != 1 || capped != 1 {
		t.Fatalf("race: %d committed, %d capped, want 1 and 1", committed, capped)
	}
}
