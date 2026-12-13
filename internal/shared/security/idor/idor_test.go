// Package idor holds the automated IDOR (cross-tenant object reference)
// pen-test suite. It drives P0 tenant-scoped HTTP handlers over real HTTP and
// never edits them.
package idor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type tenantFixture struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	Slug           string `json:"slug"`
}

type idorCase struct {
	Name                  string `json:"name"`
	Caller                string `json:"caller"`
	Resource              string `json:"resource"`
	SpoofTenantHints      bool   `json:"spoof_tenant_hints"`
	WantStatus            int    `json:"want_status"`
	IndistinguishableFrom string `json:"indistinguishable_from"`
}

type idorFixture struct {
	SchemaVersion int    `json:"schema_version"`
	TaskID        string `json:"task_id"`
	Description   string `json:"description"`
	Target        struct {
		Method       string `json:"method"`
		PathTemplate string `json:"path_template"`
	} `json:"target"`
	Tenants struct {
		Actor   tenantFixture `json:"actor"`
		Foreign tenantFixture `json:"foreign"`
	} `json:"tenants"`
	AbsentID          string     `json:"absent_id"`
	NotFoundCode      string     `json:"not_found_code"`
	NotFoundMessage   string     `json:"not_found_message"`
	ForbiddenStatuses []int      `json:"forbidden_statuses"`
	Cases             []idorCase `json:"cases"`
}

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// fixturePath honours IDOR_FIXTURE (set by scripts/sec/run_idor_suite.sh) and
// defaults to the committed fixture.
func fixturePath() string {
	if p := os.Getenv("IDOR_FIXTURE"); p != "" {
		return p
	}
	return "testdata/cross-tenant-get.json"
}

func loadIDORFixture(t *testing.T) idorFixture {
	t.Helper()
	raw, err := os.ReadFile(fixturePath())
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var fx idorFixture
	if err := dec.Decode(&fx); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := validateFixture(fx); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return fx
}

func validateFixture(fx idorFixture) error {
	if fx.SchemaVersion != 1 || fx.Target.Method != http.MethodGet || !strings.Contains(fx.Target.PathTemplate, "{id}") {
		return fmt.Errorf("bad header")
	}
	ids := []string{fx.Tenants.Actor.ID, fx.Tenants.Actor.OrganizationID, fx.Tenants.Foreign.ID, fx.Tenants.Foreign.OrganizationID, fx.AbsentID}
	for _, id := range ids {
		if !uuidV7.MatchString(id) {
			return fmt.Errorf("id %q is not a lowercase UUIDv7", id)
		}
	}
	if fx.NotFoundCode != "ERROR_CODE_V1_NOT_FOUND" || fx.NotFoundMessage == "" || len(fx.ForbiddenStatuses) == 0 {
		return fmt.Errorf("not-found contract missing")
	}
	foreign := 0
	names := map[string]bool{}
	for _, c := range fx.Cases {
		if c.Name == "" || names[c.Name] {
			return fmt.Errorf("case name %q empty or duplicated", c.Name)
		}
		names[c.Name] = true
		switch c.Caller {
		case "actor", "foreign", "none", "invalid":
		default:
			return fmt.Errorf("case %s: unknown caller", c.Name)
		}
		switch c.Resource {
		case "actor", "foreign", "absent", "foreign_upper":
		default:
			return fmt.Errorf("case %s: unknown resource", c.Name)
		}
		for _, s := range fx.ForbiddenStatuses {
			if c.WantStatus == s {
				return fmt.Errorf("case %s expects a forbidden status %d", c.Name, s)
			}
		}
		crossTenant := (c.Caller == "actor" && strings.HasPrefix(c.Resource, "foreign")) || (c.Caller == "foreign" && c.Resource == "actor")
		if crossTenant {
			if c.WantStatus != http.StatusNotFound || c.IndistinguishableFrom != "absent" {
				return fmt.Errorf("case %s: cross-tenant case must expect 404 indistinguishable from absent", c.Name)
			}
			foreign++
		}
	}
	if foreign == 0 {
		return fmt.Errorf("fixture has no cross-tenant case")
	}
	return nil
}

func (fx idorFixture) resourceID(symbol string) string {
	switch symbol {
	case "actor":
		return fx.Tenants.Actor.ID
	case "foreign":
		return fx.Tenants.Foreign.ID
	case "foreign_upper":
		return strings.ToUpper(fx.Tenants.Foreign.ID)
	case "absent":
		return fx.AbsentID
	}
	return ""
}

func (fx idorFixture) callerTenant(symbol string) tenantFixture {
	if symbol == "foreign" {
		return fx.Tenants.Foreign
	}
	return fx.Tenants.Actor
}

// captured is a response reduced to what a client can observe.
type captured struct {
	Status int
	Header http.Header
	Body   []byte
}

// compareNotFound returns an error unless foreign and absent are both
// ErrorV1 not-found responses a client cannot tell apart. 403 anywhere is an
// IDOR failure (existence disclosure), as is any secret appearing in foreign.
func compareNotFound(fx idorFixture, foreign, absent captured, secrets ...string) error {
	for _, s := range fx.ForbiddenStatuses {
		if foreign.Status == s || absent.Status == s {
			return fmt.Errorf("cross-tenant GET returned %d (foreign=%d absent=%d); IDOR must be 404", s, foreign.Status, absent.Status)
		}
	}
	if foreign.Status != http.StatusNotFound || absent.Status != http.StatusNotFound {
		return fmt.Errorf("status foreign=%d absent=%d, want 404/404", foreign.Status, absent.Status)
	}
	fe, err := contracts.ParseErrorJSON(foreign.Body)
	if err != nil {
		return fmt.Errorf("foreign body is not ErrorV1: %v", err)
	}
	ae, err := contracts.ParseErrorJSON(absent.Body)
	if err != nil {
		return fmt.Errorf("absent body is not ErrorV1: %v", err)
	}
	if fe.GetCode().String() != fx.NotFoundCode || ae.GetCode().String() != fx.NotFoundCode {
		return fmt.Errorf("codes foreign=%s absent=%s, want %s", fe.GetCode(), ae.GetCode(), fx.NotFoundCode)
	}
	if fe.GetMessage() != fx.NotFoundMessage || ae.GetMessage() != fx.NotFoundMessage {
		return fmt.Errorf("messages foreign=%q absent=%q", fe.GetMessage(), ae.GetMessage())
	}
	if len(fe.GetDetails()) != 0 || len(ae.GetDetails()) != 0 {
		return fmt.Errorf("not-found carries details")
	}
	if !uuidV7.MatchString(fe.GetRequestId()) || !uuidV7.MatchString(ae.GetRequestId()) {
		return fmt.Errorf("request_id is not a UUIDv7")
	}
	if len(foreign.Body) != len(absent.Body) {
		return fmt.Errorf("body length foreign=%d absent=%d", len(foreign.Body), len(absent.Body))
	}
	strip := func(c captured, id string) []byte { return bytes.Replace(c.Body, []byte(id), nil, 1) }
	if !bytes.Equal(strip(foreign, fe.GetRequestId()), strip(absent, ae.GetRequestId())) {
		return fmt.Errorf("bodies differ beyond request_id")
	}
	for _, h := range []string{"Content-Type", "Cache-Control", "Content-Length", "Set-Cookie", "Location", "Etag", "Last-Modified", "Www-Authenticate"} {
		if !equalValues(foreign.Header.Values(h), absent.Header.Values(h)) {
			return fmt.Errorf("header %s differs: foreign=%v absent=%v", h, foreign.Header.Values(h), absent.Header.Values(h))
		}
	}
	if foreign.Header.Get("Cache-Control") != "no-store" {
		return fmt.Errorf("not-found is cacheable")
	}
	if len(headerNames(foreign.Header)) != len(headerNames(absent.Header)) {
		return fmt.Errorf("header sets differ: foreign=%v absent=%v", headerNames(foreign.Header), headerNames(absent.Header))
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		lower := strings.ToLower(secret)
		for _, c := range []captured{foreign, absent} {
			if bytes.Contains(bytes.ToLower(c.Body), []byte(lower)) {
				return fmt.Errorf("response leaked foreign data")
			}
			for _, vs := range c.Header {
				for _, v := range vs {
					if strings.Contains(strings.ToLower(v), lower) {
						return fmt.Errorf("header leaked foreign data")
					}
				}
			}
		}
	}
	return nil
}

func equalValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func headerNames(h http.Header) []string {
	var out []string
	for k := range h {
		if k != "Date" {
			out = append(out, k)
		}
	}
	return out
}

// caseResult is one line of the machine-readable suite log.
type caseResult struct {
	Name   string `json:"name"`
	Status int    `json:"status"`
	Want   int    `json:"want_status"`
	Result string `json:"result"`
}

// harness serves handler over real HTTP behind a bearer-credential shim that
// is the only source of tenant context (never headers, query, or body).
type harness struct {
	server *httptest.Server
	tokens map[string]string
}

func newHarness(t *testing.T, fx idorFixture, handler http.Handler) *harness {
	t.Helper()
	tokens := map[string]string{
		"actor":   "idor-actor-" + fx.Tenants.Actor.ID[len(fx.Tenants.Actor.ID)-6:],
		"foreign": "idor-foreign-" + fx.Tenants.Foreign.ID[len(fx.Tenants.Foreign.ID)-6:],
	}
	byToken := map[string]string{tokens["actor"]: fx.Tenants.Actor.ID, tokens["foreign"]: fx.Tenants.Foreign.ID}
	shim := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if tenant, ok := byToken[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]; ok {
			scoped, err := tenancy.WithTenant(ctx, tenant)
			if err != nil {
				http.Error(w, "fixture tenant invalid", http.StatusInternalServerError)
				return
			}
			ctx = scoped
		}
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	h := &harness{server: httptest.NewServer(shim), tokens: tokens}
	t.Cleanup(h.server.Close)
	return h
}

func (h *harness) get(t *testing.T, fx idorFixture, caller, resource string, spoof bool) captured {
	t.Helper()
	path := strings.Replace(fx.Target.PathTemplate, "{id}", fx.resourceID(resource), 1)
	if spoof {
		path += "?tenant_id=" + fx.Tenants.Foreign.ID
	}
	req, err := http.NewRequestWithContext(context.Background(), fx.Target.Method, h.server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	switch caller {
	case "actor", "foreign":
		req.Header.Set("Authorization", "Bearer "+h.tokens[caller])
	case "invalid":
		req.Header.Set("Authorization", "Bearer idor-invalid-credential")
	}
	if spoof {
		req.Header.Set("X-Tenant-ID", fx.Tenants.Foreign.ID)
		req.Header.Set("X-Tenant", fx.Tenants.Foreign.ID)
	}
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return captured{Status: resp.StatusCode, Header: resp.Header, Body: body}
}

// runIDORSuite executes every fixture case and returns per-case results.
func runIDORSuite(t *testing.T, fx idorFixture, h *harness) []caseResult {
	t.Helper()
	var results []caseResult
	for _, c := range fx.Cases {
		ok := t.Run(c.Name, func(t *testing.T) {
			got := h.get(t, fx, c.Caller, c.Resource, c.SpoofTenantHints)
			results = append(results, caseResult{Name: c.Name, Status: got.Status, Want: c.WantStatus})
			for _, s := range fx.ForbiddenStatuses {
				if got.Status == s {
					t.Fatalf("returned forbidden status %d", s)
				}
			}
			if got.Status != c.WantStatus {
				t.Fatalf("status = %d, want %d body=%s", got.Status, c.WantStatus, got.Body)
			}
			caller := fx.callerTenant(c.Caller)
			other := fx.Tenants.Foreign
			if c.Caller == "foreign" {
				other = fx.Tenants.Actor
			}
			switch c.WantStatus {
			case http.StatusOK:
				var body struct {
					ID             string `json:"id"`
					OrganizationID string `json:"organization_id"`
					Slug           string `json:"slug"`
				}
				if err := json.Unmarshal(got.Body, &body); err != nil {
					t.Fatal(err)
				}
				if body.ID != caller.ID || body.OrganizationID != caller.OrganizationID || body.Slug != caller.Slug {
					t.Fatalf("own resource = %+v", body)
				}
				for _, secret := range []string{other.ID, other.OrganizationID, other.Slug} {
					if bytes.Contains(got.Body, []byte(secret)) {
						t.Fatal("own response leaked the other tenant")
					}
				}
			case http.StatusNotFound:
				if c.IndistinguishableFrom == "absent" {
					absent := h.get(t, fx, c.Caller, "absent", false)
					if err := compareNotFound(fx, got, absent, other.ID, other.OrganizationID, other.Slug); err != nil {
						t.Fatal(err)
					}
				}
			case http.StatusUnauthorized:
				e, err := contracts.ParseErrorJSON(got.Body)
				if err != nil || e.GetCode().String() != "ERROR_CODE_V1_UNAUTHENTICATED" {
					t.Fatalf("unauthenticated body = %s (%v)", got.Body, err)
				}
				for _, secret := range []string{fx.Tenants.Foreign.Slug, fx.Tenants.Foreign.OrganizationID} {
					if bytes.Contains(got.Body, []byte(secret)) {
						t.Fatal("401 leaked the resource")
					}
				}
			}
		})
		if len(results) > 0 {
			if ok {
				results[len(results)-1].Result = "pass"
			} else {
				results[len(results)-1].Result = "fail"
			}
		}
	}
	return results
}

func notFoundResponse(t *testing.T, status int, code, message, requestID string, extra map[string]string) captured {
	t.Helper()
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	rec.Header().Set("Cache-Control", "no-store")
	for k, v := range extra {
		rec.Header().Set(k, v)
	}
	rec.WriteHeader(status)
	_ = json.NewEncoder(rec).Encode(map[string]string{"code": code, "message": message, "request_id": requestID})
	return captured{Status: rec.Code, Header: rec.Header(), Body: rec.Body.Bytes()}
}

const (
	reqA = "01999999-0000-7000-8000-0000000000e1"
	reqB = "01999999-0000-7000-8000-0000000000e2"
)

func TestIDORFixtureIsValid(t *testing.T) {
	fx := loadIDORFixture(t)
	bad := fx
	bad.Cases = append([]idorCase(nil), fx.Cases...)
	for i := range bad.Cases {
		if bad.Cases[i].Name == "foreign-resource" {
			bad.Cases[i].WantStatus = http.StatusForbidden
		}
	}
	if err := validateFixture(bad); err == nil {
		t.Fatal("fixture validation accepted a cross-tenant case expecting 403")
	}
}

// TestCrossTenant403FailsIDOR is the named failure case: a cross-tenant GET
// answered with 403 (existence disclosure) must fail the suite.
func TestCrossTenant403FailsIDOR(t *testing.T) {
	fx := loadIDORFixture(t)
	absent := notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqA, nil)
	forbidden := notFoundResponse(t, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", reqB, nil)
	err := compareNotFound(fx, forbidden, absent)
	if err == nil || !strings.Contains(err.Error(), "returned 403") {
		t.Fatalf("compareNotFound(403) = %v, want IDOR failure", err)
	}
	// Also through the full HTTP suite: a handler answering foreign IDs with
	// 403 fails the fixture run.
	leaky := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope, ok := tenancy.FromContext(r.Context())
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"code":"ERROR_CODE_V1_UNAUTHENTICATED","message":"authentication required","request_id":"` + reqA + `"}`))
			return
		}
		id := r.PathValue("id")
		if id == "" {
			id = strings.TrimPrefix(r.URL.Path, "/v1/tenants/")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch {
		case id == scope.TenantID:
			_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
		case strings.EqualFold(id, fx.Tenants.Foreign.ID) || strings.EqualFold(id, fx.Tenants.Actor.ID):
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"code":"ERROR_CODE_V1_PERMISSION_DENIED","message":"forbidden","request_id":"` + reqB + `"}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"code":"ERROR_CODE_V1_NOT_FOUND","message":"not found","request_id":"` + reqA + `"}`))
		}
	})
	h := newHarness(t, fx, leaky)
	got := h.get(t, fx, "actor", "foreign", false)
	if got.Status != 403 {
		t.Fatalf("leaky double status = %d", got.Status)
	}
	if err := compareNotFound(fx, got, h.get(t, fx, "actor", "absent", false)); err == nil {
		t.Fatal("suite comparator passed a 403 cross-tenant response")
	}
}

func TestCompareNotFoundRejectsDistinguishableResponses(t *testing.T) {
	fx := loadIDORFixture(t)
	absent := notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqA, nil)
	for name, foreign := range map[string]captured{
		"message":        notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "tenant not visible", reqB, nil),
		"code":           notFoundResponse(t, 404, "ERROR_CODE_V1_UNAVAILABLE", "not found", reqB, nil),
		"extra-header":   notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqB, map[string]string{"X-Resource-Owner": "other"}),
		"etag":           notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqB, map[string]string{"Etag": `"v1"`}),
		"status-410":     notFoundResponse(t, 410, "ERROR_CODE_V1_NOT_FOUND", "not found", reqB, nil),
		"bad-request-id": notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", "req-1", nil),
		"leak":           notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqB, map[string]string{"X-Debug": fx.Tenants.Foreign.Slug}),
	} {
		if err := compareNotFound(fx, foreign, absent, fx.Tenants.Foreign.Slug); err == nil {
			t.Fatalf("%s: comparator accepted a distinguishable response", name)
		}
	}
	same := notFoundResponse(t, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", reqB, nil)
	if err := compareNotFound(fx, same, absent, fx.Tenants.Foreign.Slug); err != nil {
		t.Fatalf("comparator rejected identical responses: %v", err)
	}
}

// memTenantStore emulates the RLS contract (a caller sees only its own row)
// so the fixture runs against the real P0 handler without a database.
type memTenantStore struct{ rows map[string]tenancy.Tenant }

func (m memTenantStore) Topology() tenancy.Topology { return tenancy.TopologyPooled }

func (m memTenantStore) GetTenant(ctx context.Context, id string) (tenancy.Tenant, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Tenant{}, tenancy.ErrTenantContextRequired
	}
	row, found := m.rows[strings.ToLower(id)]
	if !found || row.ID != scope.TenantID {
		return tenancy.Tenant{}, tenancy.ErrNotFound
	}
	return row, nil
}

func TestCrossTenantGetFixtureAgainstHandler(t *testing.T) {
	fx := loadIDORFixture(t)
	store := memTenantStore{rows: map[string]tenancy.Tenant{}}
	for _, tf := range []tenantFixture{fx.Tenants.Actor, fx.Tenants.Foreign} {
		store.rows[tf.ID] = tenancy.Tenant{ID: tf.ID, OrganizationID: tf.OrganizationID, Slug: tf.Slug, State: "active"}
	}
	results := runIDORSuite(t, fx, newHarness(t, fx, tenancy.NewHandler(store)))
	if len(results) != len(fx.Cases) {
		t.Fatalf("ran %d of %d cases", len(results), len(fx.Cases))
	}
}

// TestRunIDORSuiteTreeStateExactExclusion proves the evidence dirty check in
// scripts/sec/run_idor_suite.sh: untracked files and tracked modifications set
// source_tree_dirty=true, and only the exact --report path is excluded (a
// sibling such as x-results.json still counts). Runs in a throwaway git repo.
func TestRunIDORSuiteTreeStateExactExclusion(t *testing.T) {
	for _, tool := range []string{"git", "python3", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required: %v", tool, err)
		}
	}
	script, err := os.ReadFile("../../../../scripts/sec/run_idor_suite.sh")
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(rel string) {
		t.Helper()
		if err := os.Remove(filepath.Join(repo, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	const report = "reports/idor/results.json"
	write("scripts/sec/run_idor_suite.sh", string(script))
	write("tracked.txt", "v1\n")
	write(report, "{}\n")
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "fixture")
	state := func(reportArg string) bool {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(repo, "scripts/sec/run_idor_suite.sh"), "--tree-state", "--report", reportArg)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("tree-state: %v", err)
		}
		var got struct {
			Dirty *bool `json:"source_tree_dirty"`
		}
		if err := json.Unmarshal(out, &got); err != nil || got.Dirty == nil {
			t.Fatalf("tree-state output %q: %v", out, err)
		}
		return *got.Dirty
	}
	check := func(name, reportArg string, want bool) {
		t.Helper()
		if got := state(reportArg); got != want {
			t.Fatalf("%s: source_tree_dirty = %v, want %v", name, got, want)
		}
	}
	check("clean tree", report, false)
	write(report, `{"suite":"idor"}`+"\n")
	check("only the exact report path modified", report, false)
	check("report path given in non-normalized form", "reports/./idor/results.json", false)
	check("report path differs from the modified file", "reports/idor/other.json", true)
	write("reports/idor/x-results.json", "{}\n")
	check("untracked sibling of the report", report, true)
	remove("reports/idor/x-results.json")
	write("nested/"+report, "{}\n")
	check("untracked file whose path ends with the report path", report, true)
	remove("nested/" + report)
	write("internal/shared/security/idor/zz_untracked_test.go", "package idor\n")
	check("untracked file in the idor package", report, true)
	remove("internal/shared/security/idor/zz_untracked_test.go")
	write("tracked.txt", "v2\n")
	check("modified tracked file", report, true)
	write("tracked.txt", "v1\n")
	check("restored", report, false)
	git("mv", "tracked.txt", "renamed.txt")
	check("staged rename", report, true)
	git("mv", "renamed.txt", "tracked.txt")
	git("checkout", "--", report)
	check("clean again", report, false)
	write("reports/idor/new-report.json", "{}\n")
	check("untracked file that is exactly the report path", "reports/idor/new-report.json", false)
	check("same untracked file, different report path", report, true)
}
