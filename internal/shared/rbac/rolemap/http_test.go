package rolemap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// the role-mapping read routes over a Cache on a MemoryStore.

const (
	httpTenantA  = "01900000-0000-7000-8000-0000000076a1"
	httpTenantB  = "01900000-0000-7000-8000-0000000076a2"
	httpTenantC  = "01900000-0000-7000-8000-0000000076a3"
	httpReader   = "01900000-0000-7000-8000-0000000076c1"
	httpChange   = "01900000-0000-7000-8000-0000000076d1"
	httpApprover = "01900000-0000-7000-8000-0000000076d2"
)

func httpCtx(t *testing.T, tenant, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return audit.WithVerifiedIdentity(ctx, role, httpReader)
}

func get(t *testing.T, h http.Handler, ctx context.Context, target string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: Cache-Control %q", target, rec.Header().Get("Cache-Control"))
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

// countingSource fails the test when the store is read.
type countingSource struct{ t *testing.T }

func (c countingSource) Latest(context.Context, string) (Revision, bool, error) {
	c.t.Fatal("the store was read before the caller was authorized")
	return Revision{}, false, nil
}

func (c countingSource) History(context.Context, string, int, int64) ([]Revision, error) {
	c.t.Fatal("the store was read before the caller was authorized")
	return nil, nil
}

// TestRoleMappingRoutesRefuseRoles: no verified identity is 401; every role of rbac.Roles() without directory.read
// or entitlement.manage, an unknown role and an empty role are 403 on both routes, before the query is read and
// before the store; the four reader roles are admitted.
func TestRoleMappingRoutesRefuseRoles(t *testing.T) {
	h := NewHandler(countingSource{t}, "")
	noIdentity, _ := tenancy.WithTenant(context.Background(), httpTenantA)
	for _, target := range []string{"/v1/identity/role-mapping?cursor=bad", "/v1/identity/role-mapping/history?cursor=bad"} {
		if code, _, body := get(t, h, noIdentity, target); code != http.StatusUnauthorized || !strings.Contains(body, "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Fatalf("%s without identity = %d %s", target, code, body)
		}
		if code, _, _ := get(t, h, audit.WithVerifiedIdentity(context.Background(), "admin", httpReader), target); code != http.StatusUnauthorized {
			t.Fatalf("%s without tenant = %d", target, code)
		}
		refused := []string{"superadmin", ""}
		for _, role := range rbac.Roles() {
			if !rbac.Allowed(role, rbac.DirectoryRead) && !rbac.Allowed(role, rbac.EntitlementManage) {
				refused = append(refused, role)
			}
		}
		for _, want := range []string{"reviewer", "adjudicator", "security-lead", "change-approver"} {
			if !slices.Contains(refused, want) {
				t.Fatalf("%s is expected to be refused", want)
			}
		}
		for _, role := range refused {
			code, out, body := get(t, h, httpCtx(t, httpTenantA, role), target)
			if role == "" && code == http.StatusUnauthorized {
				continue // an empty role is no verified identity
			}
			if code != http.StatusForbidden || out["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" || out["message"] != "permission denied" {
				t.Fatalf("%s as %q = %d %s, want 403 ERROR_CODE_V1_PERMISSION_DENIED", target, role, code, body)
			}
		}
	}
	readers := NewHandler(NewCache(NewMemoryStore(""), "", CacheTTL, nil), "")
	for _, role := range []string{"admin", "operator", "agent-owner", "auditor"} {
		for _, target := range []string{"/v1/identity/role-mapping", "/v1/identity/role-mapping/history"} {
			if code, _, body := get(t, readers, httpCtx(t, httpTenantA, role), target); code != http.StatusOK {
				t.Fatalf("%s as %s = %d %s", target, role, code, body)
			}
		}
	}
}

func mustSeed(t *testing.T, store *MemoryStore, tenant string, doc Document) {
	t.Helper()
	if ok, err := store.SeedIfEmpty(context.Background(), tenant, doc); !ok || err != nil {
		t.Fatalf("seed %s: %v %v", tenant, ok, err)
	}
}

// TestRoleMappingRoutesReturnLatestAndHistory: each tenant reads only its own revisions (two tenants with rows,
// one without); the latest carries the change id and actor of a change-request revision and the install's
// bootstrap group; a tenant with no row is revision 0 with nulls.
func TestRoleMappingRoutesReturnLatestAndHistory(t *testing.T) {
	store := NewMemoryStore("platform-bootstrap")
	docA := Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "operator"}}
	docB := Document{Groups: map[string]string{"b-admins": "admin"}, Precedence: []string{"admin"}}
	mustSeed(t, store, httpTenantA, docA)
	mustSeed(t, store, httpTenantB, docB)
	setup, change, approver := httpReader, httpChange, httpApprover
	ctx := context.Background()
	if _, err := store.Append(ctx, httpTenantA, docA, SourceSetup, nil, &setup, 1); err != nil {
		t.Fatal(err)
	}
	next := Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "auditor"}, Precedence: []string{"admin", "auditor"}}
	if _, err := store.Append(ctx, httpTenantA, next, SourceChangeRequest, &change, &approver, 2); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(NewCache(store, "platform-bootstrap", CacheTTL, nil), "platform-bootstrap")
	wantDigest, _ := next.Digest()

	code, out, body := get(t, h, httpCtx(t, httpTenantA, "auditor"), "/v1/identity/role-mapping")
	doc, _ := out["document"].(map[string]any)
	if code != http.StatusOK || out["revision"] != float64(3) || out["source"] != SourceChangeRequest || out["change_id"] != httpChange ||
		out["created_by"] != httpApprover || out["digest"] != wantDigest || out["bootstrap_admin_group"] != "platform-bootstrap" ||
		out["created_at"] == nil || doc == nil || doc["groups"].(map[string]any)["platform-ops"] != "auditor" {
		t.Fatalf("tenant A latest = %d %s", code, body)
	}
	code, out, body = get(t, h, httpCtx(t, httpTenantB, "auditor"), "/v1/identity/role-mapping")
	if code != http.StatusOK || out["revision"] != float64(1) || out["source"] != SourceSeed || out["change_id"] != nil || out["created_by"] != nil ||
		strings.Contains(body, "platform-ops") {
		t.Fatalf("tenant B latest = %d %s", code, body)
	}
	code, out, body = get(t, h, httpCtx(t, httpTenantC, "admin"), "/v1/identity/role-mapping")
	if code != http.StatusOK || out["revision"] != float64(0) || out["document"] != nil || out["source"] != nil || out["digest"] != nil ||
		out["created_at"] != nil || out["bootstrap_admin_group"] != "platform-bootstrap" {
		t.Fatalf("tenant C latest = %d %s", code, body)
	}
	if _, out, body = get(t, NewHandler(NewCache(store, "", CacheTTL, nil), ""), httpCtx(t, httpTenantC, "admin"), "/v1/identity/role-mapping"); out["bootstrap_admin_group"] != nil {
		t.Fatalf("no bootstrap group: %s", body)
	}

	code, out, body = get(t, h, httpCtx(t, httpTenantA, "operator"), "/v1/identity/role-mapping/history")
	items, _ := out["items"].([]any)
	if code != http.StatusOK || len(items) != 3 || out["next_cursor"] != nil {
		t.Fatalf("tenant A history = %d %s", code, body)
	}
	for i, want := range []float64{3, 2, 1} {
		if items[i].(map[string]any)["revision"] != want {
			t.Fatalf("tenant A history order: %s", body)
		}
	}
	if items[2].(map[string]any)["document"].(map[string]any)["precedence"] == nil {
		t.Fatalf("a seed without precedence shows an empty precedence list: %s", body)
	}
	code, out, body = get(t, h, httpCtx(t, httpTenantB, "operator"), "/v1/identity/role-mapping/history")
	if items, _ = out["items"].([]any); code != http.StatusOK || len(items) != 1 || strings.Contains(body, httpChange) {
		t.Fatalf("tenant B history = %d %s", code, body)
	}
	code, out, body = get(t, h, httpCtx(t, httpTenantC, "operator"), "/v1/identity/role-mapping/history")
	if items, _ = out["items"].([]any); code != http.StatusOK || items == nil || len(items) != 0 || out["next_cursor"] != nil {
		t.Fatalf("tenant C history = %d %s", code, body)
	}
}

// TestRoleMappingHistoryPagesByCursor: 50 revisions per page, newest first, next_cursor the last revision of a full
// page and null on the last; exactly 100 revisions end on page two; a bad cursor or an unknown or repeated parameter
// is 400 without repeating it.
func TestRoleMappingHistoryPagesByCursor(t *testing.T) {
	store := NewMemoryStore("")
	doc := Document{Groups: map[string]string{"platform-admins": "admin"}}
	mustSeed(t, store, httpTenantA, doc)
	mustSeed(t, store, httpTenantB, doc)
	actor := httpReader
	for tenant, total := range map[string]int{httpTenantA: 120, httpTenantB: 100} {
		for rev := 1; rev < total; rev++ {
			if _, err := store.Append(context.Background(), tenant, doc, SourceSetup, nil, &actor, int64(rev)); err != nil {
				t.Fatal(err)
			}
		}
	}
	h := NewHandler(NewCache(store, "", CacheTTL, nil), "")
	page := func(tenant, cursor string) ([]float64, any) {
		t.Helper()
		target := "/v1/identity/role-mapping/history"
		if cursor != "" {
			target += "?cursor=" + cursor
		}
		code, out, body := get(t, h, httpCtx(t, tenant, "auditor"), target)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", target, code, body)
		}
		var revs []float64
		for _, item := range out["items"].([]any) {
			revs = append(revs, item.(map[string]any)["revision"].(float64))
		}
		return revs, out["next_cursor"]
	}
	span := func(from, to int) []float64 {
		var out []float64
		for r := from; r >= to; r-- {
			out = append(out, float64(r))
		}
		return out
	}
	for _, c := range []struct {
		tenant, cursor string
		want           []float64
		next           any
	}{
		{httpTenantA, "", span(120, 71), "71"},
		{httpTenantA, "71", span(70, 21), "21"},
		{httpTenantA, "21", span(20, 1), nil},
		{httpTenantB, "", span(100, 51), "51"},
		{httpTenantB, "51", span(50, 1), nil},
		{httpTenantB, "2", span(1, 1), nil},
		{httpTenantB, "1", nil, nil},
		{httpTenantB, "9223372036854775807", span(100, 51), "51"},
	} {
		got, next := page(c.tenant, c.cursor)
		if !slices.Equal(got, c.want) || next != c.next {
			t.Fatalf("cursor %q: %v next %v, want %d items %v..., next %v", c.cursor, got, next, len(c.want), c.want[:min(1, len(c.want))], c.next)
		}
	}
	for _, query := range []string{"cursor=0", "cursor=-1", "cursor=01", "cursor=abc", "cursor=1.5", "cursor=9223372036854775808", "cursor=+5",
		"cursor=%205", "cursor=5&cursor=6", "limit=5", "cursor=5&before=4"} {
		code, out, body := get(t, h, httpCtx(t, httpTenantA, "auditor"), "/v1/identity/role-mapping/history?"+query)
		if code != http.StatusBadRequest || out["code"] != "ERROR_CODE_V1_INVALID_ARGUMENT" || out["message"] != "invalid request" || len(out) != 3 {
			t.Fatalf("%s = %d %s, want 400", query, code, body)
		}
		delete(out, "request_id") // a UUIDv7 may hold any hex run
		rest, _ := json.Marshal(out)
		for _, echo := range []string{"abc", "9223372036854775808", "limit", "before"} {
			if strings.Contains(string(rest), echo) {
				t.Fatalf("%s: the error repeats the input: %s", query, body)
			}
		}
	}
	if code, _, _ := get(t, h, httpCtx(t, httpTenantA, "auditor"), "/v1/identity/role-mapping?cursor=5"); code != http.StatusBadRequest {
		t.Fatalf("a parameter on the latest route = %d, want 400", code)
	}
	if got, _ := page(httpTenantA, ""); len(got) != HistoryPage || HistoryPage != 50 {
		t.Fatalf("page size %d", len(got))
	}
	if _, next := page(httpTenantA, ""); next != strconv.Itoa(71) {
		t.Fatalf("next %v", next)
	}
}

// TestRoleMappingRoutesStoreDown503: a store that cannot answer is 503 on both routes, logged once per request as
// role_mapping.unavailable with the route and nothing else.
func TestRoleMappingRoutesStoreDown503(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	store := NewMemoryStore("")
	mustSeed(t, store, httpTenantA, Document{Groups: map[string]string{"platform-admins": "admin"}})
	store.Fail = errors.New("store down")
	h := NewHandler(NewCache(store, "", CacheTTL, nil), "")
	for _, route := range []string{"/v1/identity/role-mapping", "/v1/identity/role-mapping/history"} {
		logs.Reset()
		code, _, body := get(t, h, httpCtx(t, httpTenantA, "admin"), route)
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "ERROR_CODE_V1_UNAVAILABLE") || strings.Contains(body, "store down") {
			t.Fatalf("%s with the store down = %d %s", route, code, body)
		}
		var line map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &line); err != nil || line["msg"] != "role_mapping.unavailable" || line["path"] != route || len(line) != 4 {
			t.Fatalf("%s log %q (%v)", route, logs.String(), err)
		}
	}
	if code, _, _ := get(t, h, httpCtx(t, httpTenantA, "admin"), "/v1/identity/role-mapping/absent"); code != http.StatusNotFound {
		t.Fatalf("unknown path = %d", code)
	}
}
