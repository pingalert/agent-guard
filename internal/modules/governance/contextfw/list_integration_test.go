//go:build integration

package contextfw

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The list reads and the If-Match precondition against Postgres 18.6 with the real
// migrations and the non-BYPASSRLS application role (fixture in http_integration_test.go).

type listEnv struct{ acl, ifc http.Handler }

func newListEnv(t *testing.T) *listEnv {
	t.Helper()
	_ = freshDB(t)
	db := freshIFCDB(t)
	svc := NewService(db, WithPack(func(context.Context) bool { return true }))
	return &listEnv{acl: NewHandler(svc), ifc: NewIFCHandler(svc)}
}

func listCall(t *testing.T, h http.Handler, tenant, method, path, body, key string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(actorCtx(t, tenant, admin, "admin", key))
	if len(header) == 2 {
		req.Header.Set(header[0], header[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func intACLBody(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(fixtureACLBody(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func listedIDs(t *testing.T, rec *httptest.ResponseRecorder, field string) ([]string, *string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("list: want 200, got %d %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, item := range page.Items {
		ids = append(ids, fmt.Sprint(item[field]))
	}
	return ids, page.NextCursor
}

// TestContextListsAreTenantScoped: each tenant lists only its own source ACLs and
// destinations, in id order across pages; another tenant's cursor reveals nothing of it.
func TestContextListsAreTenantScoped(t *testing.T) {
	e := newListEnv(t)
	body := intACLBody(t)
	var mine []string
	for i, n := range []int{3, 1, 2} {
		rec := listCall(t, e.acl, tenantA, http.MethodPut, aclPath(sourceN(n)), body, fmt.Sprintf("list-a-%d", i))
		if rec.Code != http.StatusOK {
			t.Fatalf("put A %d: %d %s", n, rec.Code, rec.Body.String())
		}
		mine = append(mine, sourceN(n))
	}
	slices.Sort(mine)
	if rec := listCall(t, e.acl, tenantB, http.MethodPut, aclPath(sourceN(9)), body, "list-b-1"); rec.Code != http.StatusOK {
		t.Fatalf("put B: %d %s", rec.Code, rec.Body.String())
	}
	// tool-z is registered first, so destination_ref order (UUIDv7, a later millisecond for
	// each) differs from destination_id order; tenant B's row sorts after both of A's.
	toolZ := register(t, &ifcEnv{handler: e.ifc}, tenantA, "list-dest-a1", DestinationTool, "tool-z", "private").Ref
	time.Sleep(3 * time.Millisecond)
	modelA := register(t, &ifcEnv{handler: e.ifc}, tenantA, "list-dest-a2", DestinationModel, "model-a", "public").Ref
	time.Sleep(3 * time.Millisecond)
	refB := register(t, &ifcEnv{handler: e.ifc}, tenantB, "list-dest-b", DestinationModel, "model-a", "private").Ref
	audited := count(t, `SELECT count(*) FROM audit_events`)
	first, cursor := listedIDs(t, listCall(t, e.acl, tenantA, http.MethodGet, "/v1/context/sources?limit=2", "", ""), "source_id")
	if cursor == nil {
		t.Fatalf("tenant A page 1: want a cursor, got %v", first)
	}
	rest, end := listedIDs(t, listCall(t, e.acl, tenantA, http.MethodGet, "/v1/context/sources?limit=2&cursor="+*cursor, "", ""), "source_id")
	if got := append(first, rest...); !slices.Equal(got, mine) || end != nil {
		t.Fatalf("tenant A pages: got %v (end %v), want %v", got, end, mine)
	}
	theirs, _ := listedIDs(t, listCall(t, e.acl, tenantB, http.MethodGet, "/v1/context/sources", "", ""), "source_id")
	if !slices.Equal(theirs, []string{sourceN(9)}) {
		t.Fatalf("tenant B sources leaked: %v", theirs)
	}
	if got, _ := listedIDs(t, listCall(t, e.acl, tenantB, http.MethodGet, "/v1/context/sources?cursor="+mine[0], "", ""), "source_id"); slices.ContainsFunc(got, func(id string) bool { return slices.Contains(mine, id) }) {
		t.Fatalf("tenant A's cursor showed tenant B tenant A's sources: %v", got)
	}

	all, _ := listedIDs(t, listCall(t, e.ifc, tenantA, http.MethodGet, "/v1/context/destinations", "", ""), "destination_ref")
	if !slices.Equal(all, []string{toolZ, modelA}) {
		t.Fatalf("tenant A destinations: want destination_ref order %v, got %v", []string{toolZ, modelA}, all)
	}
	var paged []string
	for query, pages := "?limit=1", 0; ; pages++ {
		if pages > 2 {
			t.Fatalf("destination paging did not end: %v", paged)
		}
		ids, next := listedIDs(t, listCall(t, e.ifc, tenantA, http.MethodGet, "/v1/context/destinations"+query, "", ""), "destination_ref")
		paged = append(paged, ids...)
		if next == nil {
			break
		}
		query = "?limit=1&cursor=" + *next
	}
	if !slices.Equal(paged, []string{toolZ, modelA}) {
		t.Fatalf("tenant A destinations paged by 1: want each once in order, got %v", paged)
	}
	if models, _ := listedIDs(t, listCall(t, e.ifc, tenantA, http.MethodGet, "/v1/context/destinations?kind=model", "", ""), "destination_ref"); !slices.Equal(models, []string{modelA}) {
		t.Fatalf("tenant A models: %v", models)
	}
	for _, query := range []string{"", "?cursor=" + toolZ, "?kind=model&cursor=" + toolZ} {
		if b, _ := listedIDs(t, listCall(t, e.ifc, tenantB, http.MethodGet, "/v1/context/destinations"+query, "", ""), "destination_ref"); !slices.Equal(b, []string{refB}) {
			t.Fatalf("tenant B destinations %q leaked or lost: %v", query, b)
		}
	}
	if n := count(t, `SELECT count(*) FROM audit_events`); n != audited {
		t.Fatalf("list reads must add no audit row: %d before, %d after", audited, n)
	}
}

// TestPutACLIfMatchRaceOneWins: two replacements guarded by the same version race; exactly
// one is stored and the other is 412 with nothing written for it.
func TestPutACLIfMatchRaceOneWins(t *testing.T) {
	e := newListEnv(t)
	body := intACLBody(t)
	if rec := listCall(t, e.acl, tenantA, http.MethodPut, aclPath(sourceD1), body, "race-seed"); rec.Code != http.StatusOK {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body.String())
	}
	// Requests are built on the test goroutine; the goroutines only serve them.
	reqs := make([]*http.Request, 2)
	for i := range reqs {
		reqs[i] = httptest.NewRequest(http.MethodPut, aclPath(sourceD1), strings.NewReader(body)).
			WithContext(actorCtx(t, tenantA, admin, "admin", fmt.Sprintf("race-%d", i)))
		reqs[i].Header.Set("If-Match", `"1"`)
	}
	codes := make([]int, len(reqs))
	var wg sync.WaitGroup
	for i, req := range reqs {
		wg.Add(1)
		go func(i int, req *http.Request) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			e.acl.ServeHTTP(rec, req)
			codes[i] = rec.Code
		}(i, req)
	}
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{http.StatusOK, http.StatusPreconditionFailed}) {
		t.Fatalf("same If-Match twice: want one 200 and one 412, got %v", codes)
	}
	if n := count(t, `SELECT version FROM context_source_acls WHERE source_id = $1`, sourceD1); n != 2 {
		t.Fatalf("stored version: want 2, got %d", n)
	}
	if n := count(t, `SELECT count(*) FROM outbox_events WHERE idempotency_key LIKE 'race-%'`); n != 2 {
		t.Fatalf("events: want the seed's and the winner's, got %d", n)
	}
}

// TestPutACLCreateOnlyConcurrent: adds of one new source race under If-None-Match: *; exactly
// one list is stored, at version 1 with one audit row and one event, and every other add is
// 412 acl_exists. The same key sent twice at once is one create with one answer, and another
// tenant's list on the same source is neither seen nor touched.
func TestPutACLCreateOnlyConcurrent(t *testing.T) {
	e := newListEnv(t)
	body := intACLBody(t)
	const adds = 4
	// Every connection is open before the race, so no add commits while another still connects.
	db := mustFixture(t).app
	db.SetMaxIdleConns(adds)
	defer db.SetMaxIdleConns(2)
	conns := make([]*sql.Conn, adds)
	for i := range conns {
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = conn
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	reqs := make([]*http.Request, adds)
	for i := range reqs {
		reqs[i] = httptest.NewRequest(http.MethodPut, aclPath(sourceD1), strings.NewReader(body)).
			WithContext(actorCtx(t, tenantA, admin, "admin", fmt.Sprintf("add-%d", i)))
		reqs[i].Header.Set("If-None-Match", "*")
	}
	audited := count(t, `SELECT count(*) FROM audit_events`)
	recs := make([]*httptest.ResponseRecorder, adds)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, req := range reqs {
		recs[i] = httptest.NewRecorder()
		wg.Add(1)
		go func(rec *httptest.ResponseRecorder, req *http.Request) {
			defer wg.Done()
			<-start
			e.acl.ServeHTTP(rec, req)
		}(recs[i], req)
	}
	close(start)
	wg.Wait()
	created := 0
	for i, rec := range recs {
		if rec.Code == http.StatusOK {
			created++
			continue
		}
		if _, details := errorDetails(t, rec); rec.Code != http.StatusPreconditionFailed || !slices.Equal(details, []string{"acl_exists"}) {
			t.Fatalf("add %d: want 200 or 412 [acl_exists], got %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if created != 1 {
		t.Fatalf("racing adds: want one created, got %d", created)
	}
	if n := count(t, `SELECT version FROM context_source_acls WHERE source_id = $1`, sourceD1); n != 1 {
		t.Fatalf("stored version: want 1, got %d", n)
	}
	if n := count(t, `SELECT count(*) FROM outbox_events WHERE idempotency_key LIKE 'add-%'`); n != 1 {
		t.Fatalf("events: want the winner's only, got %d", n)
	}
	if n := count(t, `SELECT count(*) FROM audit_events`) - audited; n != 1 {
		t.Fatalf("audit rows: want the winner's only, got %d", n)
	}

	foreign := listCall(t, e.acl, tenantB, http.MethodPut, aclPath(sourceD1), body, "tenant-b-add", "If-None-Match", "*")
	if foreign.Code != http.StatusOK {
		t.Fatalf("another tenant's create on the same source: want 200, got %d %s", foreign.Code, foreign.Body.String())
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if n := count(t, `SELECT version FROM context_source_acls WHERE tenant_id = $1 AND source_id = $2`, tenant, sourceD1); n != 1 {
			t.Fatalf("tenant %s: want its own list at version 1, got %d", tenant, n)
		}
	}

	twice := make([]*httptest.ResponseRecorder, 2)
	again := make(chan struct{})
	for i := range twice {
		req := httptest.NewRequest(http.MethodPut, aclPath(missingSr), strings.NewReader(body)).WithContext(actorCtx(t, tenantA, admin, "admin", "twice"))
		req.Header.Set("If-None-Match", "*")
		twice[i] = httptest.NewRecorder()
		wg.Add(1)
		go func(rec *httptest.ResponseRecorder, req *http.Request) {
			defer wg.Done()
			<-again
			e.acl.ServeHTTP(rec, req)
		}(twice[i], req)
	}
	close(again)
	wg.Wait()
	for i, rec := range twice {
		if acl := decodeACL(t, rec); acl.Version != 1 {
			t.Fatalf("the same key twice, answer %d: want version 1, got %d", i, acl.Version)
		}
	}
	if n := count(t, `SELECT count(*) FROM outbox_events WHERE idempotency_key = 'twice'`); n != 1 {
		t.Fatalf("the same key twice: want one event, got %d", n)
	}
}

// TestPutACLMalformedSourceIsNotFound: a malformed source_id is 404 and leaves no list, no
// audit row and no event, under any id.
func TestPutACLMalformedSourceIsNotFound(t *testing.T) {
	e := newListEnv(t)
	audited := count(t, `SELECT count(*) FROM audit_events`)
	for i, header := range [][]string{nil, {"If-None-Match", "*"}, {"If-Match", `"1"`}} {
		rec := listCall(t, e.acl, tenantA, http.MethodPut, aclPath("nope"), intACLBody(t), fmt.Sprintf("nope-%d", i), header...)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("malformed source_id %v: want 404, got %d %s", header, rec.Code, rec.Body.String())
		}
	}
	if n := count(t, `SELECT count(*) FROM context_source_acls`); n != 0 {
		t.Fatalf("a malformed source_id stored %d lists", n)
	}
	if n := count(t, `SELECT count(*) FROM outbox_events WHERE idempotency_key LIKE 'nope-%'`); n != 0 {
		t.Fatalf("a malformed source_id emitted %d events", n)
	}
	if n := count(t, `SELECT count(*) FROM audit_events`) - audited; n != 0 {
		t.Fatalf("a malformed source_id added %d audit rows", n)
	}
}
