//go:build integration

package hitl

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

// runbookQuery is the block named name of docs/runbooks/scim-provisioning.md for tenant ("" leaves the tenant unset),
// split into its statements without BEGIN and ROLLBACK: the text an operator and a customer copy is the text that runs.
func runbookQuery(t *testing.T, name, tenant string) []string {
	t.Helper()
	raw, err := os.ReadFile("../../../../docs/runbooks/scim-provisioning.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(raw), "<!-- query: "+name+" -->\n```sql\nBEGIN;\n")
	block, _, closed := strings.Cut(block, "ROLLBACK;\n```")
	if !found || !closed {
		t.Fatalf("the runbook has no query %q", name)
	}
	var out []string
	for _, stmt := range strings.Split(block, ";\n") {
		if stmt = strings.TrimSpace(stmt); stmt != "" && (tenant != "" || !strings.HasPrefix(stmt, "SET LOCAL")) {
			out = append(out, strings.ReplaceAll(stmt, "<tenant>", tenant))
		}
	}
	return out
}

// TestSponsorNeverCountsOnPostgres runs approver_flow_test.go's statements against the real migrations as
// tenancy_app: the sponsor, stored under their directory entry and signed in under another id, is refused at the
// co-approval and at the decision; two others approve and the gateway's lookup accepts; an approval without a record
// does not count; tenant B's directory, which lists the same subject and name, is never used; the record can be neither
// updated nor deleted; two approvals at once record what they gave; and the runbook's queries find what they promise.
func TestSponsorNeverCountsOnPostgres(t *testing.T) {
	db := startViewDB(t)
	h := NewHandler(viewService(db.app, versionOneIsHigh))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.admin.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	sponsor, first, second := signIn{newID(t), "sub-sponsor", "sam@example.test"}, signIn{newID(t), "sub-first", "fay@example.test"},
		signIn{newID(t), "sub-second", "sol@example.test"}
	stranger := signIn{newID(t), "sub-stranger", "sy@example.test"}
	entries := map[string]string{}
	person := func(tenant string, who signIn) string {
		id := newID(t)
		exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active) VALUES ($1,$2,$3,'user',$4,'Person',true)`,
			id, tenant, who.subject, who.name)
		return id
	}
	for _, who := range []signIn{sponsor, first, second} {
		entries[who.id] = person(viewTenantA, who)
		person(viewTenantB, who)
	}
	person(viewTenantB, stranger)
	exec(`UPDATE agents SET sponsor_principal_id = $2 WHERE id = $1`, viewAgentA, entries[sponsor.id])

	post := func(id, action string, who signIn) *httptest.ResponseRecorder {
		t.Helper()
		ctx := actorCtx(t, viewTenantA, who.id, "admin", "sponsor-"+newID(t))
		actor, _ := actorFrom(ctx)
		actor.Subject, actor.UserName = who.subject, who.name
		return serve(t, h, WithActor(ctx, actor), http.MethodPost, "/v1/approvals/"+id+"/"+action, nil)
	}
	refused := func(where string, rec *httptest.ResponseRecorder, reason string) {
		t.Helper()
		wantStatus(t, rec, http.StatusForbidden, "")
		if !strings.Contains(rec.Body.String(), "reason="+reason) {
			t.Fatalf("%s: %s, want reason=%s", where, rec.Body.String(), reason)
		}
	}
	held := insertView(t, db, viewTenantA, viewRunA, viewPerson)
	refused("co-approve by the sponsor", post(held, "co-approve", sponsor), ReasonApproverIsSponsor)
	refused("approve by the sponsor", post(held, "approve", sponsor), ReasonApproverIsSponsor)
	refused("co-approve by a person only tenant B lists", post(held, "co-approve", stranger), ReasonApproverUnknown)
	wantStatus(t, post(held, "co-approve", first), http.StatusOK, "")
	approved := post(held, "approve", second)
	wantStatus(t, approved, http.StatusOK, "")
	v := decodeRequest(t, approved)
	if v.CoApprovalsNeeded != 0 {
		t.Fatalf("co_approvals_needed = %d, want 0", v.CoApprovalsNeeded)
	}
	if got := viewGateway(t, db, v); got != MakerCheckerApproved {
		t.Fatalf("gateway after two others = %q, want approved", got)
	}
	for _, who := range []signIn{first, second} {
		var ids []string
		var matched string
		if err := db.admin.QueryRow(`SELECT directory_ids::text[], matched_by FROM hitl_approval_approvers WHERE tenant_id = $1 AND approval_id = $2
			AND approver_principal_id = $3`, viewTenantA, held, who.id).Scan(pq.Array(&ids), &matched); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ids, []string{entries[who.id]}) || matched != matchedExternalID {
			t.Fatalf("record = %v %s, want [%s] by %s", ids, matched, entries[who.id], matchedExternalID)
		}
	}

	// Approved before the record existed: the sponsor is a person of the directory, so neither approval counts.
	old := insertView(t, db, viewTenantA, viewRunA, viewPerson)
	ownerCoApproval(t, db, viewTenantA, old, first.id, viewDigest(t, db, old))
	exec(`UPDATE hitl_approval_requests SET state = 'approved', decider_principal_id = $2, decided_at = now() WHERE id = $1`, old, second.id)
	rec := serve(t, h, actorCtx(t, viewTenantA, viewApprover, "operator", ""), http.MethodGet, "/v1/approvals/"+old, nil)
	wantStatus(t, rec, http.StatusOK, "")
	before := decodeRequest(t, rec)
	exec(`UPDATE hitl_approval_requests SET resume_state = 'failed', resumed_at = now() WHERE id = $1`, held)
	if got := viewGateway(t, db, before); before.CoApprovalsNeeded != 2 || got != MakerCheckerAbsent {
		t.Fatalf("approved before the record: needed %d gateway %q, want 2 and absent", before.CoApprovalsNeeded, got)
	}

	for _, stmt := range []string{`UPDATE hitl_approval_approvers SET recorded_at = now()`, `DELETE FROM hitl_approval_approvers`} {
		if _, err := db.app.Exec(stmt); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%s as the application role: %v, want permission denied", stmt, err)
		}
		if _, err := db.admin.Exec(stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Fatalf("%s as the owner: %v, want append-only", stmt, err)
		}
	}

	// together runs two writes that both wait for the locked request, and returns their answers.
	together := func(id string, one, two func() *httptest.ResponseRecorder) (int, int) {
		t.Helper()
		holder, err := db.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT 1 FROM hitl_approval_requests WHERE id = $1 FOR UPDATE`, id); err != nil {
			t.Fatal(err)
		}
		first, second := make(chan int, 1), make(chan int, 1)
		go func() { first <- one().Code }()
		go func() { second <- two().Code }()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var waiting int
			if err = db.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%hitl_approval_requests%'`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting >= 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the two writes never waited for the request")
			}
		}
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		return <-first, <-second
	}
	records := func(id string) (n int) {
		t.Helper()
		if err := db.admin.QueryRow(`SELECT count(*) FROM hitl_approval_approvers WHERE approval_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("co-approve against approve", func(t *testing.T) {
		id := insertView(t, db, viewTenantA, viewRunA, viewPerson)
		co, approve := together(id, func() *httptest.ResponseRecorder { return post(id, "co-approve", first) },
			func() *httptest.ResponseRecorder { return post(id, "approve", second) })
		if approve != http.StatusOK || (co != http.StatusOK && co != http.StatusPreconditionFailed) {
			t.Fatalf("co-approve %d, approve %d, want 200 or 412, and 200", co, approve)
		}
		if want := map[int]int{http.StatusOK: 2, http.StatusPreconditionFailed: 1}[co]; records(id) != want {
			t.Fatalf("%d records after co-approve %d and approve 200, want %d", records(id), co, want)
		}
	})
	t.Run("one person co-approves twice", func(t *testing.T) {
		id := insertView(t, db, viewTenantA, viewRunA, viewPerson)
		again := func() *httptest.ResponseRecorder { return post(id, "co-approve", first) }
		one, two := together(id, again, again)
		if min(one, two) != http.StatusOK || max(one, two) != http.StatusConflict || records(id) != 1 {
			t.Fatalf("answers %d and %d with %d records, want 200 and 409 with one", one, two, records(id))
		}
	})

	t.Run("the runbook's query for calls approved before the upgrade", func(t *testing.T) {
		ranAs := func(co, decider signIn, outcome string) string {
			id := insertView(t, db, viewTenantA, viewRunA, viewPerson)
			ownerCoApproval(t, db, viewTenantA, id, co.id, viewDigest(t, db, id))
			exec(`UPDATE hitl_approval_requests SET state = 'approved', decider_principal_id = $2, decided_at = now() WHERE id = $1`, id, decider.id)
			exec(`UPDATE hitl_approval_requests SET token_state = 'issued', token_jti = $2 WHERE id = $1`, id, newID(t))
			exec(`UPDATE hitl_approval_requests SET resume_state = $2, resumed_at = now() WHERE id = $1`, id, outcome)
			return id
		}
		affected, unaffected, lost := ranAs(sponsor, first, "resumed"), ranAs(first, second, "resumed"), ranAs(first, sponsor, "failed")
		neverRan := insertView(t, db, viewTenantA, viewRunA, viewPerson)
		ownerCoApproval(t, db, viewTenantA, neverRan, sponsor.id, viewDigest(t, db, neverRan))
		type found struct{ outcome, sponsor string }
		run := func(conn *sql.DB, tenant string) (control int, calls map[string]found, bySponsor map[string]bool) {
			t.Helper()
			tx, err := conn.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			stmts := runbookQuery(t, "approved-by-sponsor", tenant)
			if len(stmts) != 3 {
				t.Fatalf("%d statements, want the tenant, the control and the list", len(stmts))
			}
			if _, err = tx.Exec(stmts[0]); err != nil {
				t.Fatal(err)
			}
			if err = tx.QueryRow(stmts[1]).Scan(&control); err != nil {
				t.Fatal(err)
			}
			rows, err := tx.Query(stmts[2])
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			calls, bySponsor = map[string]found{}, map[string]bool{}
			for rows.Next() {
				var id, capability, version, outcome, agent, name, action, approver, at string
				if err = rows.Scan(&id, &capability, &version, &outcome, &agent, &name, &action, &approver, &at); err != nil {
					t.Fatal(err)
				}
				calls[id] = found{outcome, name}
				bySponsor[id] = bySponsor[id] || approver == sponsor.id
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
			return control, calls, bySponsor
		}
		for name, conn := range map[string]*sql.DB{"tenancy_app": db.app, "owner": db.admin} {
			control, calls, bySponsor := run(conn, viewTenantA)
			if control == 0 {
				t.Fatalf("%s: the control is 0", name)
			}
			for id, want := range map[string]struct {
				outcome   string
				bySponsor bool
			}{affected: {"resumed", true}, unaffected: {"resumed", false}, lost: {"failed", true}} {
				if got, ok := calls[id]; !ok || got != (found{want.outcome, sponsor.name}) || bySponsor[id] != want.bySponsor {
					t.Fatalf("%s: call %s = %+v (listed %t, by the sponsor %t), want %+v", name, id, got, ok, bySponsor[id], want)
				}
			}
			if _, ok := calls[neverRan]; ok {
				t.Fatalf("%s: a call that never ran is listed", name)
			}
			if _, calls, _ = run(conn, viewTenantB); len(calls) != 0 {
				t.Fatalf("%s: tenant B lists %d calls of tenant A", name, len(calls))
			}
		}
		// Without the tenant the control says so: it fails or counts nothing.
		var control int
		if err := db.app.QueryRow(runbookQuery(t, "approved-by-sponsor", "")[0]).Scan(&control); err == nil && control != 0 {
			t.Fatalf("the control without a tenant = %d, want an error or 0", control)
		}
	})
	t.Run("the runbook's query for approvals matched by name", func(t *testing.T) {
		id := insertView(t, db, viewTenantA, viewRunA, viewPerson)
		wantStatus(t, post(id, "co-approve", signIn{first.id, "another-subject", strings.ToUpper(first.name)}), http.StatusOK, "")
		tx, err := db.app.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		stmts := runbookQuery(t, "matched-by-name", viewTenantA)
		if _, err = tx.Exec(stmts[0]); err != nil {
			t.Fatal(err)
		}
		var approval, capability, step, approver, matched string
		var at time.Time
		if err = tx.QueryRow(stmts[1]).Scan(&approval, &capability, &step, &approver, &matched, &at); err != nil {
			t.Fatal(err)
		}
		if approval != id || step != stepCoApproval || approver != first.id || matched != first.name {
			t.Fatalf("matched by name = %s %s %s %s, want %s %s %s %s", approval, step, approver, matched, id, stepCoApproval, first.id, first.name)
		}
	})
}
