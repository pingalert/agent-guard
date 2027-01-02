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
		always := []string{"id", "scope", "scope_id", "reason", "expires_at", "ack_at", "mttk_ms", "status", "created_at", "actor_principal_id", "ack_principal_id"}
		allowed := map[string]bool{"reenabled_at": true, "audit_event_id": true, "agent_id": true, "reenable_principal_id": true}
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
				if !allowed[key] { // in particular no tenant_id, idempotency key, digest or evidence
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
		// A read needs no Idempotency-Key and ignores a malformed one: the same page and the
		// same single read as with a key. A write without one is still 400.
		singleOf := func(ctx context.Context, name string) map[string]any {
			t.Helper()
			w := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+wantA[0], nil).WithContext(ctx))
			var view map[string]any
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil {
				t.Fatalf("single read with key %s = %d: %s", name, w.Code, w.Body.String())
			}
			if _, ok := view["enforced_at"]; !ok {
				t.Fatalf("single read with key %s has no enforced_at: %v", name, view)
			}
			delete(view, "enforced_at") // the tenant's coverage, not a field of the kill
			return view
		}
		keyed := singleOf(opA, "list-read-a")
		readKeys := map[string]string{"absent": "", "malformed": "not a key!", "secret_looking": "bearer-token-plain"}
		for name, key := range readKeys {
			ctx := operatorCtx(t, tenantA, operatorID, "operator", key)
			if page := listPageOf(t, h, ctx, ""); !reflect.DeepEqual(idsOf(page.Items), wantA) {
				t.Fatalf("list with key %s = %v, want %v", name, idsOf(page.Items), wantA)
			}
			if view := singleOf(ctx, name); !reflect.DeepEqual(view, keyed) {
				t.Fatalf("single read with key %s differs from the keyed read:\n %v\n %v", name, view, keyed)
			}
			assertError(t, doRequest(h, httptest.NewRequest(http.MethodPost, "/v1/kill/"+wantA[0]+"/ack", strings.NewReader("{}")).WithContext(ctx)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		}
		// Another tenant's kill, without a key, is byte-identical to an unknown id of the caller's own tenant.
		keyless := operatorCtx(t, tenantA, operatorID, "operator", "")
		foreign := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+wantB[0], nil).WithContext(keyless))
		unknown := doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/01999999-0000-7000-8000-0000000000ff", nil).WithContext(keyless))
		assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
		if foreign.Body.String() != unknown.Body.String() {
			t.Fatalf("keyless foreign 404 differs from an unknown id's:\n%s\n%s", foreign.Body.String(), unknown.Body.String())
		}
		// No stored audit.read column, the payload included, holds a key a read was sent.
		for _, key := range []string{"list-read-a", readKeys["malformed"], readKeys["secret_looking"]} {
			var n int
			if err := f.pg.admin.QueryRow(`SELECT count(*) FROM audit_events a WHERE a.action = 'audit.read' AND a.resource = 'kill' AND strpos(row_to_json(a)::text, $1) > 0`, key).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("%d audit.read rows hold the read key %q", n, key)
			}
		}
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

// TestListItemsAreTenantScoped: the who-and-when fields through real Postgres under forced RLS.
// Each tenant's list holds only its own kills, each naming who engaged it and when, the agent of
// a version kill, and who acknowledged and re-enabled it (the ack and re-enable answers name the
// same principals); another tenant's kill is the identical 404 to a read, an acknowledge and a
// re-enable; no answer carries a key, digest or evidence that was sent or stored; the audit.read
// payloads keep their keys.
func TestListItemsAreTenantScoped(t *testing.T) {
	resetHTTP()
	t.Cleanup(resetHTTP)
	f := newFabric(t, 2*time.Second)
	for _, tenant := range []string{tenantA, tenantB} {
		f.seedTenant(t, tenant)
	}
	const (
		engagerA2 = "01999999-0000-7000-8000-0000000000e2"
		engagerB  = "01999999-0000-7000-8000-0000000000e3"
		acker     = "01999999-0000-7000-8000-0000000000e4"
		reenabler = "01999999-0000-7000-8000-0000000000e5"
		evidence  = "placeholder evidence note"
	)
	agentOfA, versionA := mustID(t), mustID(t)
	seedAgentVersions(t, f, tenantA, agentOfA, versionA)
	if err := RegisterRecoveryRoutes(f.service); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(f.service)

	engageAs := func(tenant, principal, role, key string, scope Scope, scopeID string) KillRecord {
		t.Helper()
		record, created, err := f.service.Engage(operatorCtx(t, tenant, principal, role, key),
			EngageInput{Scope: ptr(string(scope)), ScopeID: ptr(scopeID), Reason: ptr("tenancy fixture")})
		if err != nil || !created {
			t.Fatalf("engage %s as %s = created %v, %v", key, principal, created, err)
		}
		return record
	}
	toolA := engageAs(tenantA, operatorID, "operator", "tenancy-engage-a1", ScopeTool, "tool.scoped")
	versionKill := engageAs(tenantA, engagerA2, "admin", "tenancy-engage-a2", ScopeAgentVersion, versionA)
	toolB := engageAs(tenantB, engagerB, "operator", "tenancy-engage-b1", ScopeTool, "tool.scoped")
	if versionKill.AgentID != agentOfA {
		t.Fatalf("version kill recorded agent %q, want %s", versionKill.AgentID, agentOfA)
	}
	// A version kill stored before shared 0021 or whose version had no owner: agent_id NULL. It is
	// an hour older than the others, so it lists last.
	legacy := KillRecord{ID: mustID(t), Scope: ScopeAgentVersion, ScopeID: mustID(t), ActorPrincipalID: operatorID,
		CreatedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)}
	if _, err := f.pg.admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at,
		idempotency_key, request_sha256) VALUES ($1,$2,'agent_version',$3,'tenancy fixture',$4,$5,'tenancy-legacy-a3',$6)`,
		legacy.ID, tenantA, legacy.ScopeID, legacy.ActorPrincipalID, legacy.CreatedAt, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}

	post := func(ctx context.Context, path, body string) *httptest.ResponseRecorder {
		return doRequest(h, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(ctx))
	}
	object := func(what string, w *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var v map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%s = %d: %s", what, w.Code, w.Body.String())
		}
		return v
	}
	reenableBody := `{"scope":"tool","scope_id":"tool.scoped","evidence":"` + evidence + `"}`
	ackAnswer := post(operatorCtx(t, tenantA, acker, "operator", "tenancy-ack-a1"), "/v1/kill/"+toolA.ID+"/ack", "{}")
	if v := object("ack", ackAnswer); v["ack_principal_id"] != acker || v["actor_principal_id"] != operatorID {
		t.Fatalf("ack answer names %v acknowledging, %v engaging; want %s, %s", v["ack_principal_id"], v["actor_principal_id"], acker, operatorID)
	}
	reenableAnswer := post(operatorCtx(t, tenantA, reenabler, "admin", "tenancy-reenable-a1"), "/v1/kill/"+toolA.ID+"/reenable", reenableBody)
	if v := object("reenable", reenableAnswer); v["reenable_principal_id"] != reenabler || v["ack_principal_id"] != acker {
		t.Fatalf("reenable answer names %v re-enabling, %v acknowledging; want %s, %s", v["reenable_principal_id"], v["ack_principal_id"], reenabler, acker)
	}

	t.Run("each_tenant_lists_only_its_own_kills_with_who_and_when", func(t *testing.T) {
		opA := operatorCtx(t, tenantA, operatorID, "operator", "")
		page := listPageOf(t, h, opA, "")
		if got, want := idsOf(page.Items), []string{versionKill.ID, toolA.ID, legacy.ID}; !reflect.DeepEqual(got, want) {
			if !(len(got) == 3 && got[0] == toolA.ID && got[1] == versionKill.ID && got[2] == legacy.ID && toolA.CreatedAt.Equal(versionKill.CreatedAt)) {
				t.Fatalf("tenant A list = %v, want %v", got, want)
			}
		}
		for _, item := range page.Items {
			record, acked, reenabled := versionKill, any(nil), any(nil)
			switch item["id"] {
			case toolA.ID:
				record, acked, reenabled = toolA, acker, reenabler
			case legacy.ID:
				record = legacy
			}
			created, _ := item["created_at"].(string)
			if at, err := time.Parse(time.RFC3339Nano, created); err != nil || !at.Equal(record.CreatedAt) {
				t.Fatalf("item %s: created_at = %v, want %s", record.ID, item["created_at"], record.CreatedAt.Format(time.RFC3339Nano))
			}
			if item["actor_principal_id"] != record.ActorPrincipalID {
				t.Fatalf("item %s: actor_principal_id = %v, want %s", record.ID, item["actor_principal_id"], record.ActorPrincipalID)
			}
			if ack, ok := item["ack_principal_id"]; !ok || ack != acked {
				t.Fatalf("item %s: ack_principal_id = %v (present %v), want %v", record.ID, ack, ok, acked)
			}
			if re, ok := item["reenable_principal_id"]; (reenabled == nil) == ok || (ok && re != reenabled) {
				t.Fatalf("item %s: reenable_principal_id = %v (present %v), want %v", record.ID, re, ok, reenabled)
			}
			// Only the owned version kill names an agent; the legacy one, stored without, names none.
			if agent, ok := item["agent_id"]; (record.ID == versionKill.ID) != ok || (ok && agent != agentOfA) {
				t.Fatalf("item %s: agent_id = %v (present %v)", record.ID, agent, ok)
			}
			single := object("single read", doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+record.ID, nil).WithContext(opA)))
			delete(single, "enforced_at")
			if !reflect.DeepEqual(item, single) {
				t.Fatalf("list item differs from the single read:\n list   %v\n single %v", item, single)
			}
		}
		pageB := listPageOf(t, h, operatorCtx(t, tenantB, engagerB, "operator", ""), "")
		if len(pageB.Items) != 1 || pageB.Items[0]["id"] != toolB.ID || pageB.Items[0]["actor_principal_id"] != engagerB {
			t.Fatalf("tenant B list = %v, want only %s engaged by %s", pageB.Items, toolB.ID, engagerB)
		}
		raw, _ := json.Marshal(pageB)
		for _, foreign := range []string{toolA.ID, versionKill.ID, operatorID, engagerA2, acker, reenabler, agentOfA} {
			if strings.Contains(string(raw), foreign) {
				t.Fatalf("tenant B's list carries tenant A's %s: %s", foreign, raw)
			}
		}
	})

	t.Run("another_tenants_kill_is_404", func(t *testing.T) {
		unknown := "01999999-0000-7000-8000-0000000000ff"
		// One caller per case, so the two answers share a request id and must be byte-identical.
		reader := operatorCtx(t, tenantA, operatorID, "operator", "")
		ackCaller := operatorCtx(t, tenantA, acker, "operator", "tenancy-foreign-ack")
		reenableCaller := operatorCtx(t, tenantA, reenabler, "operator", "tenancy-foreign-reenable")
		cases := map[string]func(id string) *httptest.ResponseRecorder{
			"read": func(id string) *httptest.ResponseRecorder {
				return doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+id, nil).WithContext(reader))
			},
			"ack": func(id string) *httptest.ResponseRecorder {
				return post(ackCaller, "/v1/kill/"+id+"/ack", "{}")
			},
			"reenable": func(id string) *httptest.ResponseRecorder {
				return post(reenableCaller, "/v1/kill/"+id+"/reenable", reenableBody)
			},
		}
		for name, call := range cases {
			foreign, missing := call(toolB.ID), call(unknown)
			assertError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND")
			if foreign.Body.String() != missing.Body.String() {
				t.Fatalf("%s of another tenant's kill differs from an unknown id's:\n%s\n%s", name, foreign.Body.String(), missing.Body.String())
			}
		}
		var acked, reenabled bool
		if err := f.pg.admin.QueryRow(`SELECT ack_at IS NOT NULL, reenabled_at IS NOT NULL FROM kill_records WHERE id = $1`, toolB.ID).Scan(&acked, &reenabled); err != nil || acked || reenabled {
			t.Fatalf("tenant B's kill after tenant A's attempts: acked %v, re-enabled %v (%v)", acked, reenabled, err)
		}
	})

	t.Run("no_answer_carries_a_key_digest_or_evidence", func(t *testing.T) {
		never := map[string]string{"the tenant": tenantA, "the evidence": evidence}
		rows, err := f.pg.admin.Query(`SELECT idempotency_key, request_sha256, coalesce(reenable_request_sha256, '') FROM kill_records WHERE tenant_id = $1`, tenantA)
		if err != nil {
			t.Fatal(err)
		}
		scanned, reenables := 0, 0
		for rows.Next() {
			var key, request, reenable string
			if err := rows.Scan(&key, &request, &reenable); err != nil {
				t.Fatal(err)
			}
			scanned++
			never["key "+key], never["request digest of "+key] = key, request
			if reenable != "" {
				reenables++
				never["re-enable digest of "+key] = reenable
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if scanned != 3 || reenables != 1 {
			t.Fatalf("tenant A holds %d stored kills with %d re-enable digests, want 3 and 1", scanned, reenables)
		}
		never["the ack key"], never["the re-enable key"] = "tenancy-ack-a1", "tenancy-reenable-a1"
		opA := operatorCtx(t, tenantA, operatorID, "operator", "tenancy-read-key")
		never["the read key"] = "tenancy-read-key"
		answers := map[string]string{"ack": ackAnswer.Body.String(), "reenable": reenableAnswer.Body.String(),
			"list": doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill", nil).WithContext(opA)).Body.String(),
			"read": doRequest(h, httptest.NewRequest(http.MethodGet, "/v1/kill/"+toolA.ID, nil).WithContext(opA)).Body.String()}
		for name, body := range answers {
			for what, value := range never {
				if value != "" && strings.Contains(body, value) {
					t.Fatalf("the %s answer carries %s: %s", name, what, body)
				}
			}
		}
	})

	t.Run("audit_read_payloads_keep_their_keys", func(t *testing.T) {
		opA := operatorCtx(t, tenantA, operatorID, "operator", "")
		payloadKeys := func(path string) []string {
			t.Helper()
			if w := doRequest(h, httptest.NewRequest(http.MethodGet, path, nil).WithContext(opA)); w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d", path, w.Code)
			}
			var raw string
			if err := f.pg.admin.QueryRow(`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = 'kill' ORDER BY sequence DESC LIMIT 1`, tenantA).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(raw), &payload); err != nil {
				t.Fatal(err)
			}
			keys := make([]string, 0, len(payload))
			for key := range payload {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			return keys
		}
		if got := payloadKeys("/v1/kill"); !reflect.DeepEqual(got, []string{"items", "more", "status"}) {
			t.Fatalf("list audit.read payload keys = %v", got)
		}
		if got := payloadKeys("/v1/kill/" + toolA.ID); !reflect.DeepEqual(got, []string{"items", "kill_id_sha256"}) {
			t.Fatalf("single read audit.read payload keys = %v", got)
		}
	})
}
