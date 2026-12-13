//go:build integration

package kill

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// integration (PostgreSQL 18.6 under forced RLS as tenancy_app, the fabric harness of
// integration_test.go): GET /v1/kill returns exactly what GET /v1/kill/{id} returns for each
// of the tenant's kills, newest first, across page boundaries that fall inside a run of
// equal timestamps; each status filter; tenant isolation, including another tenant's
// cursor; the role and identity checks; bad parameters; the JSON shape; and that the read
// is audited and publishes nothing.

type listPage struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func listPageOf(t *testing.T, h http.Handler, ctx context.Context, query string) listPage {
	t.Helper()
	w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill"+query, nil).WithContext(ctx))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/kill%s = %d: %s", query, w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", w.Header())
	}
	var page listPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v: %s", err, w.Body.String())
	}
	if page.Items == nil {
		t.Fatalf("items is not an array: %s", w.Body.String())
	}
	return page
}

func idsOf(items []map[string]any) []string {
	ids := make([]string, 0, len(items))
	for _, item := range items {
		id, _ := item["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

// allPages follows next_cursor to the end and returns every id in the order served.
func allPages(t *testing.T, h http.Handler, ctx context.Context, query string, limit int) (ids []string, pages int) {
	t.Helper()
	sep := "?"
	if query != "" {
		sep = "&"
	}
	cursor := ""
	for {
		q := query + sep + "limit=" + strconv.Itoa(limit)
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		page := listPageOf(t, h, ctx, q)
		pages++
		if len(page.Items) > limit || (page.NextCursor != nil && len(page.Items) != limit) {
			t.Fatalf("page %d of %s holds %d items with limit %d (next_cursor set: %v)", pages, query, len(page.Items), limit, page.NextCursor != nil)
		}
		ids = append(ids, idsOf(page.Items)...)
		if page.NextCursor == nil {
			return ids, pages
		}
		if cursor = *page.NextCursor; cursor == "" || pages > 100 {
			t.Fatalf("paging of %s does not end (page %d, cursor %q)", query, pages, cursor)
		}
	}
}

func TestKillListAgainstPostgres(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	f := newFabric(t, 2*time.Second)
	for _, tenant := range []string{tenantA, tenantB} {
		f.seedTenant(t, tenant)
	}
	const tenantC = "01999999-0000-7000-8000-000000000003" // holds no kill
	f.seedTenant(t, tenantC)

	base := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return base.Add(time.Duration(seconds) * time.Second) }
	svcAt := func(seconds int) *Service {
		return NewService(f.pg.app, f.publisher, WithClock(func() time.Time { return at(seconds) }), WithLogger(quiet()))
	}
	// Every read below happens at base+100s, whatever the wall clock says.
	lister := svcAt(100)
	if err := RegisterRecoveryRoutes(lister); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(lister)

	type made struct {
		id      string
		created time.Time
		status  string
	}
	var keySeq int
	engageAt := func(tenant string, seconds int, scope Scope, scopeID string, expiresIn int) made {
		t.Helper()
		keySeq++
		in := EngageInput{Scope: ptr(string(scope)), ScopeID: ptr(scopeID), Reason: ptr("list fixture " + strconv.Itoa(keySeq))}
		if expiresIn != 0 {
			in.ExpiresAt = ptr(at(expiresIn).Format(time.RFC3339Nano))
		}
		record, created, err := svcAt(seconds).Engage(operatorCtx(t, tenant, operatorID, "operator", "list-fixture-"+strconv.Itoa(keySeq)), in)
		if err != nil || !created {
			t.Fatalf("engage %s %s at +%ds = created %v, %v", scope, scopeID, seconds, created, err)
		}
		return made{id: record.ID, created: record.CreatedAt, status: "engaged"}
	}
	opA := operatorCtx(t, tenantA, operatorID, "operator", "list-read-a")
	opB := operatorCtx(t, tenantB, operatorID, "operator", "list-read-b")
	// Each recovery step carries its own Idempotency-Key: the outbox refuses a key reused for
	// another kill's event.
	ack := func(m *made, seconds int) {
		t.Helper()
		keySeq++
		if _, err := svcAt(seconds).Acknowledge(operatorCtx(t, tenantA, operatorID, "operator", "list-fixture-"+strconv.Itoa(keySeq)), m.id); err != nil {
			t.Fatalf("acknowledge at +%ds: %v", seconds, err)
		}
		m.status = "acknowledged"
	}

	// Tenant A: eleven kills in every status, five of them engaged in the same microsecond.
	var a []made
	a = append(a, engageAt(tenantA, 0, ScopeAgent, agentA, 0))
	for _, tool := range []string{"tool.a", "tool.b", "tool.c", "tool.d", "tool.e"} {
		a = append(a, engageAt(tenantA, 10, ScopeTool, tool, 0))
	}
	acked := engageAt(tenantA, 20, ScopePurpose, "support.triage", 0)
	ack(&acked, 21)
	a = append(a, acked)
	reenabled := engageAt(tenantA, 30, ScopeAgent, agentB, 0)
	ack(&reenabled, 31)
	if _, created, err := svcAt(32).Reenable(operatorCtx(t, tenantA, operatorID, "operator", "list-fixture-reenable"), reenabled.id, ReenableInput{Scope: ptr("agent"), ScopeID: ptr(agentB)}); err != nil || !created {
		t.Fatalf("reenable = created %v, %v", created, err)
	}
	reenabled.status = "reenabled"
	a = append(a, reenabled)
	expired := engageAt(tenantA, 40, ScopeTool, "tool.expired", 50)
	expired.status = "expired"
	a = append(a, expired)
	ackedThenExpired := engageAt(tenantA, 45, ScopeTool, "tool.acked-expired", 50)
	ack(&ackedThenExpired, 46)
	ackedThenExpired.status = "expired"
	a = append(a, ackedThenExpired)
	a = append(a, engageAt(tenantA, 47, ScopeTool, "tool.expires-later", 3600)) // still engaged at +100s
	expiresNow := engageAt(tenantA, 48, ScopeTool, "tool.expires-now", 100)     // expires_at == the read's instant
	expiresNow.status = "expired"
	a = append(a, expiresNow)

	// Tenant B: three kills, one in the same microsecond as tenant A's five.
	b := []made{engageAt(tenantB, 10, ScopeTool, "tool.a", 0), engageAt(tenantB, 15, ScopeAgent, agentA, 0), engageAt(tenantB, 60, ScopePurpose, "support.triage", 0)}

	// Newest first: created_at descending, then id descending (uuid order is the order of
	// its canonical lowercase text).
	order := func(rows []made, status string) []string {
		sorted := append([]made(nil), rows...)
		sort.Slice(sorted, func(i, j int) bool {
			if !sorted[i].created.Equal(sorted[j].created) {
				return sorted[i].created.After(sorted[j].created)
			}
			return sorted[i].id > sorted[j].id
		})
		var ids []string
		for _, row := range sorted {
			if status == "" || row.status == status {
				ids = append(ids, row.id)
			}
		}
		return ids
	}
	wantA, wantB := order(a, ""), order(b, "")
	if len(wantA) != 12 || len(wantB) != 3 {
		t.Fatalf("fixture holds %d and %d kills", len(wantA), len(wantB))
	}

	t.Run("same_items_as_the_single_read_newest_first", func(t *testing.T) {
		page := listPageOf(t, h, opA, "")
		if !reflect.DeepEqual(idsOf(page.Items), wantA) || page.NextCursor != nil {
			t.Fatalf("list = %v (next %v), want %v", idsOf(page.Items), page.NextCursor, wantA)
		}
		statuses := map[string]string{}
		for _, row := range a {
			statuses[row.id] = row.status
		}
		for _, item := range page.Items {
			id := item["id"].(string)
			w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+id, nil).WithContext(opA))
			var single map[string]any
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &single) != nil {
				t.Fatalf("GET /v1/kill/%s = %d: %s", id, w.Code, w.Body.String())
			}
			if _, ok := single["enforced_at"]; !ok {
				t.Fatalf("GET /v1/kill/%s has no enforced_at: %v", id, single)
			}
			delete(single, "enforced_at") // coverage is per tenant, not per kill: list items carry none
			if !reflect.DeepEqual(item, single) {
				t.Fatalf("list item differs from the single read:\n list   %v\n single %v", item, single)
			}
			if item["status"] != statuses[id] {
				t.Fatalf("kill %s status = %v, want %s", id, item["status"], statuses[id])
			}
		}
	})

	t.Run("json_shape", func(t *testing.T) {
		w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill?limit=3", nil).WithContext(opA))
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || len(envelope) != 2 || envelope["items"] == nil || envelope["next_cursor"] == nil {
			t.Fatalf("envelope = %s (%v)", w.Body.String(), err)
		}
		always := []string{"id", "scope", "scope_id", "reason", "expires_at", "ack_at", "mttk_ms", "status"}
		allowed := map[string]bool{"reenabled_at": true, "audit_event_id": true}
		for _, key := range always {
			allowed[key] = true
		}
		for _, item := range listPageOf(t, h, opA, "").Items {
			for _, key := range always {
				if _, ok := item[key]; !ok {
					t.Fatalf("item lacks %q: %v", key, item)
				}
			}
			for key := range item {
				if !allowed[key] { // in particular no tenant_id and no principal id of any kind
					t.Fatalf("item carries %q, which GET /v1/kill/{id} does not return: %v", key, item)
				}
			}
		}
		// A tenant with no kill: an empty array and a null cursor, never null items.
		empty := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill", nil).WithContext(operatorCtx(t, tenantC, operatorID, "admin", "list-read-c")))
		if empty.Code != http.StatusOK || empty.Body.String() != `{"items":[],"next_cursor":null}`+"\n" {
			t.Fatalf("empty tenant = %d %q", empty.Code, empty.Body.String())
		}
	})

	t.Run("paging_across_equal_timestamps", func(t *testing.T) {
		for limit, wantPages := range map[int]int{1: 12, 2: 6, 3: 4, 4: 3, 5: 3, 7: 2, 11: 2, 12: 1, 13: 1, 200: 1} {
			ids, pages := allPages(t, h, opA, "", limit)
			if !reflect.DeepEqual(ids, wantA) || pages != wantPages {
				t.Fatalf("limit %d: %d pages %v, want %d pages %v", limit, pages, ids, wantPages, wantA)
			}
		}
		// The five kills of one microsecond are the 7th to the 11th of the list: limits 2, 3, 4, 5
		// and 7 each put a page boundary between two of them.
		same := 0
		for _, row := range a {
			if row.created.Equal(at(10)) {
				same++
			}
		}
		if same != 5 {
			t.Fatalf("%d kills share base+10s, want 5", same)
		}
	})

	t.Run("status_filter", func(t *testing.T) {
		seen := map[string]bool{}
		for status, want := range map[string]int{"engaged": 7, "acknowledged": 1, "reenabled": 1, "expired": 3} {
			page := listPageOf(t, h, opA, "?status="+status)
			if !reflect.DeepEqual(idsOf(page.Items), order(a, status)) || len(page.Items) != want {
				t.Fatalf("status=%s = %v, want %v", status, idsOf(page.Items), order(a, status))
			}
			for _, item := range page.Items {
				if item["status"] != status || seen[item["id"].(string)] {
					t.Fatalf("status=%s served %v", status, item)
				}
				seen[item["id"].(string)] = true
			}
		}
		if len(seen) != len(wantA) {
			t.Fatalf("the four statuses cover %d of %d kills", len(seen), len(wantA))
		}
		// A filter pages like the whole list, boundaries inside the equal timestamps included.
		for _, limit := range []int{2, 3} {
			if ids, _ := allPages(t, h, opA, "?status=engaged", limit); !reflect.DeepEqual(ids, order(a, "engaged")) {
				t.Fatalf("status=engaged limit %d = %v, want %v", limit, ids, order(a, "engaged"))
			}
		}
	})

	t.Run("tenant_isolation", func(t *testing.T) {
		if ids, _ := allPages(t, h, opB, "", 2); !reflect.DeepEqual(ids, wantB) {
			t.Fatalf("tenant B list = %v, want %v", ids, wantB)
		}
		inB := map[string]bool{}
		for _, id := range wantB {
			inB[id] = true
		}
		for _, limit := range []int{1, 200} {
			ids, _ := allPages(t, h, opA, "", limit)
			for _, id := range ids {
				if inB[id] {
					t.Fatalf("tenant A's list serves tenant B's kill %s", id)
				}
			}
		}
		// Tenant B's cursor is refused for tenant A; tenant A's own cursor at the same
		// position works.
		cursorB := listPageOf(t, h, opB, "?limit=1").NextCursor
		cursorA := listPageOf(t, h, opA, "?limit=1").NextCursor
		if cursorB == nil || cursorA == nil {
			t.Fatal("first pages carry no cursor")
		}
		assertError(t, doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill?cursor="+*cursorB, nil).WithContext(opA)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		assertError(t, doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill?cursor="+*cursorA, nil).WithContext(opB)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		if rest := listPageOf(t, h, opA, "?cursor="+*cursorA); !reflect.DeepEqual(idsOf(rest.Items), wantA[1:]) {
			t.Fatalf("tenant A after its own cursor = %v, want %v", idsOf(rest.Items), wantA[1:])
		}
		// A hand-made cursor that names tenant B's newest kill, bound to tenant A, is only a
		// position in tenant A's list: it serves tenant A's older kills and nothing of B's.
		forged := encodeListCursor(tenantA, b[2].created, b[2].id)
		for _, id := range idsOf(listPageOf(t, h, opA, "?cursor="+forged).Items) {
			if inB[id] {
				t.Fatalf("a forged cursor served tenant B's kill %s", id)
			}
		}
	})

	t.Run("roles_and_identity", func(t *testing.T) {
		for role, status := range map[string]int{"operator": 200, "admin": 200, "agent-owner": 403, "reviewer": 403, "auditor": 403, "security-lead": 403} {
			ctx := operatorCtx(t, tenantA, operatorID, role, "list-role-"+role)
			list := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill", nil).WithContext(ctx))
			single := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+wantA[0], nil).WithContext(ctx))
			if list.Code != status || single.Code != status {
				t.Fatalf("role %s: list %d, single read %d, want %d for both", role, list.Code, single.Code, status)
			}
		}
		assertError(t, doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill", nil)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
		assertError(t, doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill", nil).WithContext(operatorCtx(t, tenantA, operatorID, "operator", ""))), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	})

	t.Run("bad_parameters", func(t *testing.T) {
		for name, query := range badListQueries {
			w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill"+query, nil).WithContext(opA))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s (%s) = %d: %s", name, query, w.Code, w.Body.String())
			}
		}
	})

	t.Run("the_read_is_audited_and_publishes_nothing", func(t *testing.T) {
		count := func(query string) (n int) {
			t.Helper()
			if err := f.pg.admin.QueryRow(query).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		const reads = `SELECT count(*) FROM audit_events WHERE action = 'audit.read' AND resource = 'kill'`
		const others = `SELECT (SELECT count(*) FROM audit_events WHERE NOT (action = 'audit.read' AND resource = 'kill')) + (SELECT count(*) FROM outbox_events)`
		beforeReads, beforeOthers := count(reads), count(others)
		listPageOf(t, h, opA, "")
		listPageOf(t, h, opA, "?status=expired&limit=1")
		doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+wantA[0], nil).WithContext(opA))
		// one audit.read row per successful read, nothing else; a missing id writes none.
		doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/01999999-0000-7000-8000-0000000000ff", nil).WithContext(opA))
		if got := count(reads) - beforeReads; got != 3 {
			t.Fatalf("reads wrote %d audit.read rows, want 3", got)
		}
		if got := count(others) - beforeOthers; got != 0 {
			t.Fatalf("reads wrote %d other audit or outbox rows", got)
		}
		var payload string
		if err := f.pg.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE action = 'audit.read' AND resource = 'kill' ORDER BY sequence DESC LIMIT 1`).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(payload, wantA[0]) || strings.Contains(payload, "reason") {
			t.Fatalf("the read audit row carries a record: %s", payload)
		}
	})

	t.Run("a_read_that_cannot_be_audited_is_503_and_returns_nothing", func(t *testing.T) {
		// Make the audit.read insert fail while the kill read itself succeeds.
		if _, err := f.pg.admin.Exec(`CREATE FUNCTION fail_kill_read_audit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN IF NEW.action = 'audit.read' THEN RAISE EXCEPTION 'audit refused'; END IF; RETURN NEW; END $$`); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pg.admin.Exec(`CREATE TRIGGER fail_kill_read_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION fail_kill_read_audit()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = f.pg.admin.Exec(`DROP TRIGGER IF EXISTS fail_kill_read_audit ON audit_events`)
			_, _ = f.pg.admin.Exec(`DROP FUNCTION IF EXISTS fail_kill_read_audit()`)
		})
		for _, path := range []string{"/v1/kill", "/v1/kill/" + wantA[0]} {
			w := doRequest(h, httptest.NewRequest(http.MethodGet, path, nil).WithContext(opA))
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), wantA[0]) || strings.Contains(w.Body.String(), "list fixture") {
				t.Fatalf("GET %s with a failing audit = %d %s, want 503 and no record", path, w.Code, w.Body.String())
			}
		}
	})
}
