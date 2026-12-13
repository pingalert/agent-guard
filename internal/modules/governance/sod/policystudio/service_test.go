package policystudio

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	tenantA   = "01900000-0000-7000-8000-0000000000a1"
	tenantB   = "01900000-0000-7000-8000-0000000000b1"
	operator1 = "01900000-0000-7000-8000-0000000000c1"
	operator2 = "01900000-0000-7000-8000-0000000000c2"
	admin1    = "01900000-0000-7000-8000-0000000000c3"
	auditor1  = "01900000-0000-7000-8000-0000000000c4"
	owner1    = "01900000-0000-7000-8000-0000000000c5"
	reviewer1 = "01900000-0000-7000-8000-0000000000c6"
	agent1    = "01900000-0000-7000-8000-0000000000c7"
	requestID = "01900000-0000-7000-8000-0000000000f1"
	traceID   = "0af7651916cd43dd8448eb211c80319c"
	spanID    = "b7ad6b7169203331"

	demoOverlay = `{"capabilities":[
		{"capability":"kb.search","principal_types":["agent","user"],"max_risk":"medium"},
		{"capability":"repo.read_file","principal_types":["agent","user"],"max_risk":"medium"},
		{"capability":"billing.lookup","principal_types":["agent","user"],"max_risk":"medium"}],
		"deny_capabilities":["crm.export"]}`
)

func caseInputJSON(capability, kind, level string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"principal":{"id":%q,"type":%q},"purpose":"support.agent","capability":%q,
		"resource":{"type":"tool","id":"01900000-0000-7000-8000-0000000000e1"},"environment":"local","classification":["internal"],
		"risk":{"level":%q,"score":0}}`, agent1, kind, capability, level))
}

func demoCases() []Case {
	return []Case{
		{Name: "kb.search is allowed for an agent", Input: caseInputJSON("kb.search", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "allow", ExpectedReason: "capability_allowed"},
		{Name: "crm.export is denied", Input: caseInputJSON("crm.export", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "deny", ExpectedReason: "unmatched"},
		{Name: "high risk is denied", Input: caseInputJSON("kb.search", "PRINCIPAL_TYPE_V1_USER", "RISK_LEVEL_V1_HIGH"), ExpectedOutcome: "deny"},
	}
}

type actorSpec struct {
	tenant, role, principal, key string
	kind                         platformv1.PrincipalTypeV1
}

func human(tenant, role, principal string) actorSpec {
	return actorSpec{tenant: tenant, role: role, principal: principal, kind: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}
}

var keySeq int

// as binds the tenant and the caller for both the studio and the maker-checker module, the way
// the control-API bridge does, with a fresh Idempotency-Key unless one is given.
func as(t *testing.T, a actorSpec) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), a.tenant)
	if err != nil {
		t.Fatal(err)
	}
	key := a.key
	if key == "" {
		keySeq++
		key = fmt.Sprintf("it-%d-%d", time.Now().UnixNano(), keySeq)
	}
	ctx = sod.WithActor(ctx, sod.Actor{PrincipalID: a.principal, Role: a.role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: key, Environment: "local"})
	return WithActor(ctx, Actor{PrincipalID: a.principal, Role: a.role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: key, Environment: "local", PrincipalType: a.kind})
}

func call(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func details(out map[string]any) string { return fmt.Sprint(out["details"]) }

func on(context.Context) bool  { return true }
func off(context.Context) bool { return false }

func testVerifier(t *testing.T) (*policyversion.Signer, *policyversion.Verifier) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policyversion.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

// unusedChanges fails the test if a route reaches the maker-checker module.
type unusedChanges struct{ t *testing.T }

func (u unusedChanges) Create(context.Context, sod.CreateInput) (sod.ChangeRequest, error) {
	u.t.Error("the maker-checker module was reached")
	return sod.ChangeRequest{}, sod.ErrUnavailable
}

func (u unusedChanges) Get(context.Context, string) (sod.ChangeRequest, error) {
	u.t.Error("the maker-checker module was reached")
	return sod.ChangeRequest{}, sod.ErrUnavailable
}

// TestPackOffIs404: with the pack off every route, known or not, is the same 404.
func TestPackOffIs404(t *testing.T) {
	for name, svc := range map[string]*Service{"off": NewService(nil, WithPack(off)), "no pack check": NewService(nil)} {
		h := NewHandler(svc)
		for _, pattern := range append(slices.Clone(Routes), "GET /v1/policy/unknown", "POST /v1/policy") {
			method, path, _ := strings.Cut(pattern, " ")
			path = strings.NewReplacer("{id}", "01900000-0000-7000-8000-0000000000d1", "{n}", "1", "{a}", "1", "{b}", "2").Replace(path)
			code, out := call(t, h, as(t, human(tenantA, "admin", admin1)), method, path, `{}`)
			if code != http.StatusNotFound || out["code"] != "ERROR_CODE_V1_NOT_FOUND" || details(out) != "[]" {
				t.Fatalf("%s: %s = %d %v", name, pattern, code, out)
			}
		}
	}
}

// authRoutes are the studio's write requests and read paths for one draft id (the
// authorization tests walk all of them).
func authRoutes() (draft string, writes [][3]string, reads []string) {
	draft = "/v1/policy/drafts/01900000-0000-7000-8000-0000000000d1"
	update := `{"revision":1,"overlay":{"capabilities":[]},"test_cases":[]}`
	writes = [][3]string{{"POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`}, {"PUT", draft, update}, {"DELETE", draft, ""},
		{"POST", draft + "/test", ""}, {"POST", draft + "/testruns", `{"source":"run","run_id":"01900000-0000-7000-8000-0000000000e9"}`}, {"POST", draft + "/propose", ""}, {"POST", draft + "/reopen", ""}, {"POST", "/v1/policy/versions/1/rollback", ""}}
	reads = []string{"/v1/policy/templates", "/v1/policy/templates/tool-access", "/v1/policy/drafts", draft, draft + "/diff", "/v1/policy/versions",
		"/v1/policy/versions/current", "/v1/policy/versions/1", "/v1/policy/versions/1/diff/2"}
	return draft, writes, reads
}

// TestAuthorizationBeforeDatabase: identity, capability, principal type and key are checked
// before anything else (the service has no database here, so reaching it would be 503).
func TestAuthorizationBeforeDatabase(t *testing.T) {
	_, verifier := testVerifier(t)
	svc := NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(unusedChanges{t}), WithVerifier(verifier))
	h := NewHandler(svc)
	draft, writes, reads := authRoutes()

	// No verified caller: 401 on every route.
	bare, _ := tenancy.WithTenant(context.Background(), tenantA)
	for _, w := range writes {
		if code, _ := call(t, h, bare, w[0], w[1], w[2]); code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a caller = %d", w[0], w[1], code)
		}
	}
	for _, path := range reads {
		if code, _ := call(t, h, bare, "GET", path, ""); code != http.StatusUnauthorized {
			t.Fatalf("GET %s without a caller = %d", path, code)
		}
	}
	// A role with neither agent.manage nor audit.read reads nothing and writes nothing.
	for _, role := range []string{"reviewer", "adjudicator", "security-lead"} {
		for _, path := range reads {
			if code, _ := call(t, h, as(t, human(tenantA, role, reviewer1)), "GET", path, ""); code != http.StatusForbidden {
				t.Fatalf("GET %s as %s = %d, want 403", path, role, code)
			}
		}
		for _, w := range writes {
			if code, _ := call(t, h, as(t, human(tenantA, role, reviewer1)), w[0], w[1], w[2]); code != http.StatusForbidden {
				t.Fatalf("%s %s as %s = %d, want 403", w[0], w[1], role, code)
			}
		}
	}
	// An auditor reads (the templates need no database) and writes nothing. Four templates ship:
	// tool-access, tool-history, tool-injection (S3) and tool-steer.
	if code, out := call(t, h, as(t, human(tenantA, "auditor", auditor1)), "GET", "/v1/policy/templates", ""); code != http.StatusOK || len(out["items"].([]any)) != 4 {
		t.Fatalf("auditor reads templates = %d %v", code, out)
	}
	for _, w := range writes {
		if code, _ := call(t, h, as(t, human(tenantA, "auditor", auditor1)), w[0], w[1], w[2]); code != http.StatusForbidden {
			t.Fatalf("%s %s as auditor = %d, want 403", w[0], w[1], code)
		}
	}
	// An agent or a service principal that holds agent.manage does not write policy.
	for _, kind := range []platformv1.PrincipalTypeV1{platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED} {
		for _, w := range writes {
			code, out := call(t, h, as(t, actorSpec{tenant: tenantA, role: "operator", principal: agent1, kind: kind}), w[0], w[1], w[2])
			if code != http.StatusForbidden || details(out) != "["+ReasonHumanOnly+"]" {
				t.Fatalf("%s %s as %v = %d %v", w[0], w[1], kind, code, out)
			}
		}
	}
	// A write needs a usable Idempotency-Key.
	for _, key := range []string{"bad key", "sod-internal", "my-token-1", strings.Repeat("k", 201)} {
		spec := human(tenantA, "operator", operator1)
		spec.key = key
		for _, w := range writes {
			if code, _ := call(t, h, as(t, spec), w[0], w[1], w[2]); code != http.StatusBadRequest {
				t.Fatalf("%s %s with key %q = %d, want 400", w[0], w[1], key, code)
			}
		}
	}
	// agent-owner holds policy.draft and edits drafts, but is not a maker of policy_change.
	for _, path := range []string{draft + "/propose", "/v1/policy/versions/1/rollback"} {
		code, out := call(t, h, as(t, human(tenantA, "agent-owner", owner1)), "POST", path, "")
		if code != http.StatusForbidden || details(out) != "["+ReasonConflictingRoles+"]" {
			t.Fatalf("POST %s as agent-owner = %d %v", path, code, out)
		}
	}
	// With everything authorized the request reaches the (absent) database: 503.
	if code, _ := call(t, h, as(t, human(tenantA, "operator", operator1)), "GET", draft, ""); code != http.StatusServiceUnavailable {
		t.Fatalf("authorized read without a database = %d", code)
	}
}

// TestChangeApproverReadsPolicyWritesNothing: change-approver holds only
// change_request.decide, which the read check accepts so it reads the templates, drafts, diffs
// and versions it is asked to approve (without a database those reach the store: 503, never
// 403); it writes nothing.
func TestChangeApproverReadsPolicyWritesNothing(t *testing.T) {
	_, verifier := testVerifier(t)
	h := NewHandler(NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(unusedChanges{t}), WithVerifier(verifier)))
	_, writes, reads := authRoutes()
	approver := human(tenantA, "change-approver", auditor1)
	if code, out := call(t, h, as(t, approver), "GET", "/v1/policy/templates", ""); code != http.StatusOK || len(out["items"].([]any)) != 4 {
		t.Fatalf("change-approver reads templates = %d %v", code, out)
	}
	for _, path := range reads {
		if code, out := call(t, h, as(t, approver), "GET", path, ""); code == http.StatusForbidden {
			t.Fatalf("GET %s as change-approver = %d %v, want past the read check", path, code, out)
		}
	}
	for _, w := range writes {
		if code, _ := call(t, h, as(t, approver), w[0], w[1], w[2]); code != http.StatusForbidden {
			t.Fatalf("%s %s as change-approver = %d, want 403", w[0], w[1], code)
		}
	}
}

// TestSigningAndChangeRequestsUnconfigured: without the public key, or without the
// maker-checker module, proposing and rolling back are a clear 503 before anything is filed,
// and nothing else in the studio is affected.
func TestSigningAndChangeRequestsUnconfigured(t *testing.T) {
	_, verifier := testVerifier(t)
	draft := "/v1/policy/drafts/01900000-0000-7000-8000-0000000000d1"
	for name, tc := range map[string]struct {
		svc    *Service
		reason string
		routes []string
	}{
		"no signing key":      {NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithChangeRequests(unusedChanges{t})), ReasonSigningUnavailable, []string{draft + "/propose", "/v1/policy/versions/1/rollback"}},
		"no maker-checker":    {NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{}), WithVerifier(verifier)), ReasonChangesUnavailable, []string{draft + "/propose", "/v1/policy/versions/1/rollback", draft + "/reopen"}},
		"neither is reported": {NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{})), ReasonChangesUnavailable, []string{draft + "/propose"}},
	} {
		h := NewHandler(tc.svc)
		for _, path := range tc.routes {
			code, out := call(t, h, as(t, human(tenantA, "operator", operator1)), "POST", path, "")
			if code != http.StatusServiceUnavailable || details(out) != "["+tc.reason+"]" || out["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
				t.Fatalf("%s: POST %s = %d %v", name, path, code, out)
			}
		}
		// The catalogue still answers.
		if code, _ := call(t, h, as(t, human(tenantA, "operator", operator1)), "GET", "/v1/policy/templates/tool-access", ""); code != http.StatusOK {
			t.Fatalf("%s: templates = %d", name, code)
		}
	}
}

// TestNoSandbox: a service composed without the evaluator (as in a process that only
// publishes) refuses to save cases, run tests or roll back, with a clear 503, before the
// database.
func TestNoSandbox(t *testing.T) {
	_, verifier := testVerifier(t)
	h := NewHandler(NewService(nil, WithPack(on), WithChangeRequests(unusedChanges{t}), WithVerifier(verifier)))
	draft := "/v1/policy/drafts/01900000-0000-7000-8000-0000000000d1"
	code, out := call(t, h, as(t, human(tenantA, "operator", operator1)), "PUT", draft, `{"revision":1,"overlay":{"capabilities":[]},"test_cases":[]}`)
	if code != http.StatusServiceUnavailable || details(out) != "["+ReasonNoSandbox+"]" {
		t.Fatalf("update without a sandbox = %d %v", code, out)
	}
	if _, _, _, err := normalizeCases(nil, demoCases()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("normalizeCases without a sandbox: %v", err)
	}
	source := toolAccess(t, demoOverlay)
	if _, err := runTests(context.Background(), nil, source.Template, source.Overlay, source.ContentDigest, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("runTests without a sandbox: %v", err)
	}
}

func TestTemplateRoutes(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{})))
	ctx := as(t, human(tenantA, "agent-owner", owner1))
	code, out := call(t, h, ctx, "GET", "/v1/policy/templates/tool-access", "")
	if code != http.StatusOK {
		t.Fatalf("template = %d %v", code, out)
	}
	tpl, err := policytemplates.Get("tool-access")
	if err != nil {
		t.Fatal(err)
	}
	if out["id"] != "tool-access" || out["digest"] != tpl.Digest || out["source"] != tpl.Source || out["tests"] != tpl.Tests ||
		out["entrypoint"] != "data.templates.tool_access.decision" || out["data_key"] != "overlay" || out["version"] != float64(1) {
		t.Fatalf("template view %v", out)
	}
	schema, _ := out["schema"].(map[string]any)
	if schema["type"] != "object" || fmt.Sprint(out["default_overlay"]) != "map[capabilities:[]]" || fmt.Sprint(out["list_keys"].(map[string]any)["capabilities"]) != "[capability]" {
		t.Fatalf("schema %v default %v keys %v", schema["type"], out["default_overlay"], out["list_keys"])
	}
	if code, out = call(t, h, ctx, "GET", "/v1/policy/templates/no-such", ""); code != http.StatusNotFound {
		t.Fatalf("unknown template = %d %v", code, out)
	}
	// Read-only: there is no route that writes a template.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if code, _ = call(t, h, as(t, human(tenantA, "admin", admin1)), method, "/v1/policy/templates/tool-access", `{}`); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Fatalf("%s template = %d", method, code)
		}
	}
}

func TestStrictRequestBodies(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(on), WithSandbox(policy.TemplateSandbox{})))
	ctx := func() context.Context { return as(t, human(tenantA, "operator", operator1)) }
	draft := "/v1/policy/drafts/01900000-0000-7000-8000-0000000000d1"
	for name, body := range map[string]string{
		"not json": `{`, "unknown field": `{"source":"template","template_id":"tool-access","overlay":{}}`, "trailing data": `{"source":"current"} {}`,
		"unknown source": `{"source":"upload"}`, "template without id": `{"source":"template"}`, "template with a version": `{"source":"template","template_id":"tool-access","version":1}`,
		"current with a template": `{"source":"current","template_id":"tool-access"}`, "version without number": `{"source":"version"}`,
		"version zero": `{"source":"version","version":0}`, "template id not an id": `{"source":"template","template_id":"../x"}`, "an array": `[]`,
	} {
		if code, _ := call(t, h, ctx(), "POST", "/v1/policy/drafts", body); code != http.StatusBadRequest {
			t.Errorf("create with %s = %d, want 400", name, code)
		}
	}
	if code, out := call(t, h, ctx(), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"no-such"}`); code != http.StatusBadRequest || details(out) != "["+ReasonUnknownTemplate+"]" {
		t.Errorf("create from an unknown template = %d %v", code, out)
	}
	for name, body := range map[string]string{
		"no revision": `{"overlay":{"capabilities":[]},"test_cases":[]}`, "no overlay": `{"revision":1,"test_cases":[]}`,
		"unknown field": `{"revision":1,"overlay":{"capabilities":[]},"test_cases":[],"state":"published"}`,
		"too large":     `{"revision":1,"overlay":{"capabilities":[]},"test_cases":[],"pad":"` + strings.Repeat("a", MaxBodyBytes) + `"}`,
	} {
		if code, _ := call(t, h, ctx(), "PUT", draft, body); code != http.StatusBadRequest {
			t.Errorf("update with %s = %d, want 400", name, code)
		}
	}
	for _, path := range []string{draft + "/test", draft + "/propose", draft + "/reopen", "/v1/policy/versions/1/rollback"} {
		if code, _ := call(t, h, ctx(), "POST", path, `{"force":true}`); code != http.StatusBadRequest {
			t.Errorf("POST %s with a body = %d, want 400", path, code)
		}
	}
	for name, body := range map[string]string{
		"no body": ``, "no source": `{"run_id":"01900000-0000-7000-8000-0000000000e9"}`, "cases source": `{"source":"cases","run_id":"01900000-0000-7000-8000-0000000000e9"}`,
		"no run": `{"source":"run"}`, "run not an id": `{"source":"run","run_id":"run-1"}`, "unknown field": `{"source":"run","run_id":"01900000-0000-7000-8000-0000000000e9","limit":5}`,
	} {
		if code, _ := call(t, h, ctx(), "POST", draft+"/testruns", body); code != http.StatusBadRequest {
			t.Errorf("test run with %s = %d, want 400", name, code)
		}
	}
	if code, _ := call(t, h, ctx(), "GET", "/v1/policy/drafts?state=draft&x=1", ""); code != http.StatusBadRequest {
		t.Errorf("list with an unknown query parameter = %d", code)
	}
	if code, _ := call(t, h, ctx(), "GET", "/v1/policy/drafts?state=open", ""); code != http.StatusBadRequest {
		t.Errorf("list with an unknown state = %d", code)
	}
}

func TestNormalizeCases(t *testing.T) {
	cases, raw, digest, err := normalizeCases(policy.TemplateSandbox{}, demoCases())
	if err != nil || len(cases) != 3 || !policyversion.ValidDigest(digest) {
		t.Fatalf("valid cases: %v", err)
	}
	if canonical, err := policyversion.CanonicalJSON(raw); err != nil || string(canonical) != string(raw) || policyversion.SourceDigest(raw) != digest {
		t.Fatal("the stored cases are not canonical, or the digest is not theirs")
	}
	// The digest does not depend on how an input was written.
	reordered := demoCases()
	reordered[0].Input = json.RawMessage(`{"risk": {"score": 0, "level": "RISK_LEVEL_V1_LOW"}, "classification": ["internal"], "environment": "local",
		"resource": {"id": "01900000-0000-7000-8000-0000000000e1", "type": "tool"}, "capability": "kb.search", "purpose": "support.agent",
		"principal": {"type": "PRINCIPAL_TYPE_V1_AGENT", "id": "` + agent1 + `"}}`)
	if _, _, again, err := normalizeCases(policy.TemplateSandbox{}, reordered); err != nil || again != digest {
		t.Fatalf("the same cases written differently: %s vs %s, %v", again, digest, err)
	}
	if _, raw, _, err := normalizeCases(policy.TemplateSandbox{}, nil); err != nil || string(raw) != "[]" {
		t.Fatalf("no cases: %s %v", raw, err)
	}
	many := make([]Case, MaxCases+1)
	for i := range many {
		many[i] = Case{Name: fmt.Sprintf("case %d", i), Input: caseInputJSON("kb.search", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "allow"}
	}
	if _, _, _, err := normalizeCases(policy.TemplateSandbox{}, many[:MaxCases]); err != nil {
		t.Fatalf("%d cases: %v", MaxCases, err)
	}
	for name, tc := range map[string]struct {
		cases   []Case
		pointer string
	}{
		"too many":             {many, "/test_cases"},
		"no name":              {[]Case{{Input: demoCases()[0].Input, ExpectedOutcome: "allow"}}, "/test_cases/0/name"},
		"name with markup":     {[]Case{{Name: "<b>x</b>", Input: demoCases()[0].Input, ExpectedOutcome: "allow"}}, "/test_cases/0/name"},
		"name too long":        {[]Case{{Name: strings.Repeat("n", 81), Input: demoCases()[0].Input, ExpectedOutcome: "allow"}}, "/test_cases/0/name"},
		"duplicate name":       {[]Case{demoCases()[0], demoCases()[0]}, "/test_cases/1/name"},
		"unknown outcome":      {[]Case{{Name: "x", Input: demoCases()[0].Input, ExpectedOutcome: "permit"}}, "/test_cases/0/expected_outcome"},
		"no outcome":           {[]Case{{Name: "x", Input: demoCases()[0].Input}}, "/test_cases/0/expected_outcome"},
		"unknown reason":       {[]Case{{Name: "x", Input: demoCases()[0].Input, ExpectedOutcome: "deny", ExpectedReason: "explicit_deny"}}, "/test_cases/0/expected_reason"},
		"no input":             {[]Case{{Name: "x", ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input not an object":  {[]Case{{Name: "x", Input: json.RawMessage(`[]`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input unknown field":  {[]Case{{Name: "x", Input: json.RawMessage(`{"capability":"kb.search","tenant_id":"t"}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input with autonomy":  {[]Case{{Name: "x", Input: json.RawMessage(`{"capability":"kb.search","autonomy":{"enabled":true}}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input wrong type":     {[]Case{{Name: "x", Input: json.RawMessage(`{"capability":7}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input negative score": {[]Case{{Name: "x", Input: json.RawMessage(`{"risk":{"score":-1}}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input duplicate key":  {[]Case{{Name: "x", Input: json.RawMessage(`{"capability":"a.b","capability":"c.d"}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"input too large":      {[]Case{{Name: "x", Input: json.RawMessage(`{"purpose":"` + strings.Repeat("p", MaxCaseInputBytes) + `"}`), ExpectedOutcome: "allow"}}, "/test_cases/0/input"},
		"second case is wrong": {[]Case{demoCases()[0], {Name: "y", Input: json.RawMessage(`{`), ExpectedOutcome: "allow"}}, "/test_cases/1/input"},
	} {
		_, _, _, err := normalizeCases(policy.TemplateSandbox{}, tc.cases)
		var reason *ReasonError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &reason) || reason.Reason != ReasonCasesInvalid || !slices.Equal(reason.Pointers, []string{tc.pointer}) {
			t.Errorf("%s: %v, want %s at %s", name, err, ReasonCasesInvalid, tc.pointer)
		}
	}
}

func toolAccess(t *testing.T, overlay string) content {
	t.Helper()
	source, err := derive("tool-access", []byte(overlay))
	if err != nil {
		t.Fatal(err)
	}
	return source
}

// replaySigner signs unit fixture decisions with a fixed test seed (not a secret).
func replaySigner(t *testing.T, seed string) *decisionlog.VerdictSigner {
	t.Helper()
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat(seed, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// signedDecision is a decision row of tenantA signed by signer as a v1 verdict (no stage: a row
// signed before verdict v2, which the run replay still verifies while the v1 window is open).
func signedDecision(t *testing.T, signer *decisionlog.VerdictSigner, id, capability, policyOutcome, alternative string) recordedDecision {
	t.Helper()
	text := func(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }
	input, ok := decisionlog.CanonicalInput(caseInputJSON(capability, "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"))
	if !ok {
		t.Fatal("fixture input is not canonical")
	}
	outcome := map[string]string{"allow": "allowed", "deny": "denied", "steer": "steered"}[policyOutcome]
	d := recordedDecision{ID: id, TenantID: tenantA, Outcome: outcome, PolicyBundle: "tool-access-v1@sha256:" + strings.Repeat("0", 64),
		OccurredAt: time.Date(2026, 10, 15, 9, 0, 0, 123456000, time.UTC), Input: text(string(input)), PolicyOutcome: text(policyOutcome), Alternative: text(alternative)}
	// The steer of the unit fixtures' policy to kb.summary names this reason (: a steered
	// row records the reason, and the replay compares it).
	if alternative == "kb.summary" {
		d.AlternativeReason = text("Use the summary.")
	}
	signature, err := signer.Sign(decisionlog.NewVerdictWithAlternative(d.ID, d.TenantID, d.OccurredAt, input, d.PolicyBundle, d.Outcome, policyOutcome,
		decisionlog.Alternative{Tool: alternative, Reason: d.AlternativeReason.String}))
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, d.KeyID = text(signature), text(signer.KeyID())
	return d
}

func verdictKeyOf(s *decisionlog.VerdictSigner) Option {
	return WithVerdictKey(s.KeyID(), s.PublicKey())
}

// TestReplayRun: each verified recorded decision is compared with the draft's answer to its stored
// input; a decision without one, with an unverified signature, or with an input the evaluator
// refuses is not evaluated (and shows no recorded value unless it verified); a steer is the same
// only to the recorded alternative.
func TestReplayRun(t *testing.T) {
	signer, other := replaySigner(t, "5a"), replaySigner(t, "6b")
	svc := NewService(nil, WithSandbox(policy.TemplateSandbox{}), verdictKeyOf(signer))
	tampered := signedDecision(t, signer, "d6", "crm.export", "deny", "")
	tampered.PolicyOutcome.String = "allow"
	unsigned := signedDecision(t, signer, "d7", "kb.search", "allow", "")
	unsigned.Signature, unsigned.KeyID = sql.NullString{}, sql.NullString{}
	invalid := signedDecision(t, signer, "d5", "kb.search", "allow", "")
	invalid.Input.String = `{"capability":7}`
	// Re-sign over the replaced input, so the row verifies and the evaluator refuses it.
	canonical, _ := decisionlog.CanonicalInput([]byte(invalid.Input.String))
	sig, err := signer.Sign(decisionlog.NewVerdict(invalid.ID, invalid.TenantID, invalid.OccurredAt, canonical, invalid.PolicyBundle, invalid.Outcome, "allow", ""))
	if err != nil {
		t.Fatal(err)
	}
	invalid.Signature.String = sig
	decisions := []recordedDecision{
		signedDecision(t, signer, "d1", "kb.search", "allow", ""),
		signedDecision(t, signer, "d2", "crm.export", "deny", ""),
		signedDecision(t, signer, "d3", "repo.read_file", "deny", ""),
		{ID: "d4"},
		invalid, tampered, unsigned,
		signedDecision(t, other, "d8", "kb.search", "allow", ""),
	}
	got, err := svc.replayRun(context.Background(), toolAccess(t, demoOverlay), decisions)
	if err != nil {
		t.Fatal(err)
	}
	if got.Totals != (ReplayTotals{Decisions: 8, Same: 2, Different: 1, NotEvaluated: 5}) || got.TimedOut || len(got.Decisions) != 8 {
		t.Fatalf("replay totals %+v", got)
	}
	want := []struct {
		recorded, outcome, reason string
		same                      bool
	}{{"allow", "allow", "", true}, {"deny", "deny", "", true}, {"deny", "allow", "", false}, {"", "", ReasonInputUnavailable, false},
		{"allow", "", ReasonInputInvalid, false}, {"", "", ReasonSignatureInvalid, false}, {"", "", ReasonUnsigned, false}, {"", "", ReasonUnknownKey, false}}
	for i, w := range want {
		row := got.Decisions[i]
		outcome, recorded := "", ""
		if row.DraftOutcome != nil {
			outcome = *row.DraftOutcome
		}
		if row.RecordedOutcome != nil {
			recorded = *row.RecordedOutcome
		}
		if row.DecisionID != decisions[i].ID || recorded != w.recorded || outcome != w.outcome || row.Reason != w.reason || row.Same != w.same || row.DraftAlternative != nil {
			t.Fatalf("decision %d = %+v", i, row)
		}
	}
	if got.Decisions[0].DraftReason != "capability_allowed" {
		t.Fatalf("draft reason %+v", got.Decisions[0])
	}
	// Without the verdict key nothing signed is evaluated.
	keyless := NewService(nil, WithSandbox(policy.TemplateSandbox{}))
	if got, err = keyless.replayRun(context.Background(), toolAccess(t, demoOverlay), decisions[:1]); err != nil || got.Decisions[0].Reason != ReasonVerdictKeyUnavailable ||
		got.Decisions[0].RecordedOutcome != nil {
		t.Fatalf("replay without the verdict key = %+v %v", got, err)
	}

	steerSource, err := derive("tool-steer", []byte(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"}],`+
		`"steers":[{"capability":"kb.search","tool":"kb.summary","reason":"Use the summary."}]}`))
	if err != nil {
		t.Fatal(err)
	}
	steered := []recordedDecision{signedDecision(t, signer, "s1", "kb.search", "steer", "kb.summary"), signedDecision(t, signer, "s2", "kb.search", "steer", "kb.export")}
	if got, err = svc.replayRun(context.Background(), steerSource, steered); err != nil {
		t.Fatal(err)
	}
	if first := got.Decisions[0]; !first.Same || *first.DraftOutcome != "steer" || first.DraftAlternative == nil || *first.DraftAlternative != "kb.summary" ||
		*first.RecordedAlternative != "kb.summary" {
		t.Fatalf("steer to the recorded alternative = %+v", first)
	}
	if second := got.Decisions[1]; second.Same || *second.DraftOutcome != "deny" || second.DraftReason != "steer_target_not_allowed" {
		t.Fatalf("steer to another alternative = %+v", second)
	}
	// the recorded reason and arguments are compared too. A row recorded without the
	// reason the policy now gives, or with other arguments, is not the same; a row whose reason
	// was changed after signing does not verify.
	noReason := signedDecision(t, signer, "s3", "kb.search", "steer", "kb.summary")
	noReason.AlternativeReason = sql.NullString{}
	reSigned, err := signer.Sign(decisionlog.NewVerdict(noReason.ID, noReason.TenantID, noReason.OccurredAt, []byte(noReason.Input.String), noReason.PolicyBundle, noReason.Outcome, "steer", "kb.summary"))
	if err != nil {
		t.Fatal(err)
	}
	noReason.Signature.String = reSigned
	withArgs := signedDecision(t, signer, "s4", "kb.search", "steer", "kb.summary")
	withArgs.AlternativeArgs = sql.NullString{String: `{"limit":5}`, Valid: true}
	withArgsSig, err := signer.Sign(decisionlog.NewVerdictWithAlternative(withArgs.ID, withArgs.TenantID, withArgs.OccurredAt, []byte(withArgs.Input.String), withArgs.PolicyBundle,
		withArgs.Outcome, "steer", decisionlog.Alternative{Tool: "kb.summary", Args: []byte(withArgs.AlternativeArgs.String), Reason: withArgs.AlternativeReason.String}))
	if err != nil {
		t.Fatal(err)
	}
	withArgs.Signature.String = withArgsSig
	retouched := signedDecision(t, signer, "s5", "kb.search", "steer", "kb.summary")
	retouched.AlternativeReason.String = "Use something else."
	if got, err = svc.replayRun(context.Background(), steerSource, []recordedDecision{noReason, withArgs, retouched}); err != nil {
		t.Fatal(err)
	}
	if g := got.Decisions[0]; g.Same || g.Reason != "" || *g.DraftAlternative != "kb.summary" {
		t.Fatalf("recorded without the reason = %+v", g)
	}
	if g := got.Decisions[1]; g.Same || g.Reason != "" {
		t.Fatalf("recorded with arguments the policy does not name = %+v", g)
	}
	if g := got.Decisions[2]; g.Reason != ReasonSignatureInvalid {
		t.Fatalf("reason changed after signing = %+v", g)
	}
}

// cancellingSandbox answers the second replayed decision the way the evaluator answers a
// cancelled context (a deny evaluator_error, no error) after the replay's context ended.
type cancellingSandbox struct {
	policy.TemplateSandbox
	cancel context.CancelFunc
}

func (c cancellingSandbox) ReplayDecider(digest, query string, modules map[string]string, data map[string]any, timeout time.Duration) (func(context.Context, []byte, string) (string, []string, policy.ReplaySteer, error), error) {
	decide, err := c.TemplateSandbox.ReplayDecider(digest, query, modules, data, timeout)
	calls := 0
	return func(ctx context.Context, raw []byte, steer string) (string, []string, policy.ReplaySteer, error) {
		if calls++; calls == 2 {
			c.cancel()
			return "deny", []string{"evaluator_error"}, policy.ReplaySteer{}, nil
		}
		return decide(ctx, raw, steer)
	}, err
}

// TestReplayRunOutOfTime: a decision answered after the replay's context ended is not_run, as is
// every later one, and the replay is timed out.
func TestReplayRunOutOfTime(t *testing.T) {
	signer := replaySigner(t, "5a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := NewService(nil, WithSandbox(cancellingSandbox{cancel: cancel}), verdictKeyOf(signer))
	decisions := []recordedDecision{signedDecision(t, signer, "d1", "kb.search", "allow", ""), signedDecision(t, signer, "d2", "crm.export", "deny", ""),
		signedDecision(t, signer, "d3", "kb.search", "allow", "")}
	got, err := svc.replayRun(ctx, toolAccess(t, demoOverlay), decisions)
	if err != nil {
		t.Fatal(err)
	}
	if !got.TimedOut || got.Totals != (ReplayTotals{Decisions: 3, Same: 1, NotEvaluated: 2}) || got.Decisions[1].Reason != CaseNotRun ||
		got.Decisions[1].DraftOutcome != nil || got.Decisions[2].Reason != CaseNotRun {
		t.Fatalf("replay out of time = %+v", got)
	}
}

func TestRunTests(t *testing.T) {
	source := toolAccess(t, demoOverlay)
	cases, _, _, err := normalizeCases(policy.TemplateSandbox{}, demoCases())
	if err != nil {
		t.Fatal(err)
	}
	run, err := runTests(context.Background(), policy.TemplateSandbox{}, source.Template, source.Overlay, source.ContentDigest, cases)
	if err != nil {
		t.Fatal(err)
	}
	if !run.Passed || run.TimedOut || run.TemplateFailed != 0 || run.CasesFailed != 0 || len(run.TemplateTests) < 18 || len(run.Cases) != 3 || run.ContentDigest != source.ContentDigest {
		t.Fatalf("run %+v", run)
	}
	for _, r := range run.TemplateTests {
		if r.Outcome != "pass" || !strings.HasPrefix(r.Name, "test_") {
			t.Fatalf("template test %+v", r)
		}
	}
	if got := run.Cases[0]; got.Status != CasePassed || got.Actual.Outcome != "allow" || !slices.Equal(got.Actual.Reasons, []string{"capability_allowed"}) || got.Actual.Obligations == nil {
		t.Fatalf("first case %+v %+v", got, got.Actual)
	}
	if got := run.Cases[2]; got.Status != CasePassed || !slices.Equal(got.Actual.Reasons, []string{"risk_high"}) {
		t.Fatalf("third case %+v %+v", got, got.Actual)
	}

	// A case that expects what the overlay does not do fails, with the actual decision.
	wrong, _, _, err := normalizeCases(policy.TemplateSandbox{}, []Case{
		{Name: "crm.export should be allowed", Input: caseInputJSON("crm.export", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "allow"},
		{Name: "right outcome, wrong reason", Input: caseInputJSON("crm.export", "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW"), ExpectedOutcome: "deny", ExpectedReason: "risk_high"},
		{Name: "the Go pre-check answers", Input: json.RawMessage(`{"capability":"kb.search"}`), ExpectedOutcome: "deny", ExpectedReason: "invalid_input"},
		{Name: "a secret in the input", Input: json.RawMessage(`{"capability":"kb.search","purpose":"p","resource":{"type":"tool"},"environment":"local",
			"classification":["internal"],"labels":{"note":"pass` + `word"}}`), ExpectedOutcome: "deny", ExpectedReason: "secret_in_input"},
	})
	if err != nil {
		t.Fatal(err)
	}
	run, err = runTests(context.Background(), policy.TemplateSandbox{}, source.Template, source.Overlay, source.ContentDigest, wrong)
	if err != nil {
		t.Fatal(err)
	}
	if run.Passed || run.CasesFailed != 2 || run.TemplateFailed != 0 {
		t.Fatalf("run %+v", run)
	}
	want := []string{CaseFailed, CaseFailed, CasePassed, CasePassed}
	for i, c := range run.Cases {
		if c.Status != want[i] || c.Actual == nil || c.Actual.Outcome != "deny" {
			t.Fatalf("case %d %+v %+v, want %s", i, c, c.Actual, want[i])
		}
	}
	if !slices.Equal(run.Cases[0].Actual.Reasons, []string{"unmatched"}) {
		t.Fatalf("actual reasons %v", run.Cases[0].Actual.Reasons)
	}

	// The default overlay (deny everything) passes the template's tests and denies every case.
	empty := toolAccess(t, `{"capabilities":[]}`)
	run, err = runTests(context.Background(), policy.TemplateSandbox{}, empty.Template, empty.Overlay, empty.ContentDigest, cases)
	if err != nil || run.TemplateFailed != 0 || run.CasesFailed != 1 || run.Cases[0].Actual.Outcome != "deny" {
		t.Fatalf("default overlay run %+v %v", run, err)
	}

	// A run whose time is already over evaluates nothing as passed.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	run, err = runTests(ctx, policy.TemplateSandbox{}, source.Template, source.Overlay, source.ContentDigest, cases)
	if err != nil {
		t.Fatal(err)
	}
	if run.Passed || !run.TimedOut || run.CasesFailed != len(cases) {
		t.Fatalf("a cancelled run %+v", run)
	}
	for _, c := range run.Cases {
		if c.Status != CaseNotRun || c.Actual != nil {
			t.Fatalf("a cancelled run evaluated %+v", c)
		}
	}
	for _, r := range run.TemplateTests {
		if r.Outcome == "pass" {
			t.Fatalf("a cancelled run passed %s", r.Name)
		}
	}
}

func TestDiffAndSummary(t *testing.T) {
	keys := toolAccess(t, demoOverlay).Template.ListKeys
	from := toolAccess(t, demoOverlay).Overlay
	to := toolAccess(t, `{"capabilities":[
		{"capability":"kb.search","principal_types":["agent"],"max_risk":"low","environments":["local"]},
		{"capability":"billing.lookup","principal_types":["agent","user"],"max_risk":"medium"},
		{"capability":"crm.export","principal_types":["user"],"max_risk":"low"}],
		"deny_capabilities":["payments.refund.execute"],
		"deny_agent_capabilities":[{"agent_id":"`+agent1+`","capability":"kb.search"}],
		"pre_approvals":[{"agent_id":"`+agent1+`","capability":"billing.lookup","max_per_day":20}]}`).Overlay
	sections, err := diffOverlays(from, to, keys)
	if err != nil {
		t.Fatal(err)
	}
	byProperty := map[string]DiffSection{}
	var order []string
	for _, s := range sections {
		byProperty[s.Property] = s
		order = append(order, s.Property)
	}
	if !slices.Equal(order, []string{"capabilities", "deny_agent_capabilities", "deny_capabilities", "pre_approvals"}) {
		t.Fatalf("sections %v", order)
	}
	caps := byProperty["capabilities"]
	if caps.Kind != DiffKeyed || !slices.Equal(caps.KeyFields, []string{"capability"}) || len(caps.Added) != 1 || len(caps.Removed) != 1 || len(caps.Changed) != 1 {
		t.Fatalf("capabilities %+v", caps)
	}
	if string(caps.Changed[0].Key) != `{"capability":"kb.search"}` || !strings.Contains(string(caps.Changed[0].From), `"max_risk":"medium"`) || !strings.Contains(string(caps.Changed[0].To), `"max_risk":"low"`) ||
		!strings.Contains(string(caps.Added[0]), "crm.export") || !strings.Contains(string(caps.Removed[0]), "repo.read_file") {
		t.Fatalf("capabilities diff %s %s %s", caps.Changed[0].Key, caps.Added[0], caps.Removed[0])
	}
	if d := byProperty["deny_capabilities"]; d.Kind != DiffSet || string(d.Added[0]) != `"payments.refund.execute"` || string(d.Removed[0]) != `"crm.export"` || len(d.Changed) != 0 {
		t.Fatalf("deny_capabilities %+v", d)
	}
	if d := byProperty["pre_approvals"]; d.Kind != DiffKeyed || len(d.Added) != 1 || len(d.Removed) != 0 || !slices.Equal(d.KeyFields, []string{"agent_id", "capability"}) {
		t.Fatalf("pre_approvals %+v", d)
	}
	summary := summarize(sections, false)
	if summary != "capabilities +1 -1 ~1; deny_agent_capabilities +1 -0 ~0; deny_capabilities +1 -1; pre_approvals +1 -0 ~0" {
		t.Fatalf("summary %q", summary)
	}
	// A cap that changes is a change of that item, not an add and a remove.
	capped := toolAccess(t, strings.Replace(string(to), `"max_per_day":20`, `"max_per_day":5`, 1)).Overlay
	sections, _ = diffOverlays(to, capped, keys)
	if len(sections) != 1 || len(sections[0].Changed) != 1 || string(sections[0].Changed[0].Key) != `{"agent_id":"`+agent1+`","capability":"billing.lookup"}` || summarize(sections, false) != "pre_approvals +0 -0 ~1" {
		t.Fatalf("cap change %+v", sections)
	}
	// Identical overlays, the first publish, a template change, and an order-only change.
	if sections, _ = diffOverlays(from, from, keys); len(sections) != 0 || summarize(sections, false) != "no changes" {
		t.Fatalf("identical %+v", sections)
	}
	if sections, _ = diffOverlays([]byte(emptyOverlay), from, keys); summarize(sections, false) != "capabilities +3 -0 ~0; deny_capabilities +1 -0" {
		t.Fatalf("from nothing: %q", summarize(sections, false))
	}
	if got := summarize(nil, true); got != "template changed" {
		t.Fatalf("template change only: %q", got)
	}
	swapped := toolAccess(t, `{"capabilities":[],"deny_capabilities":["b.c","a.b"]}`).Overlay
	sections, _ = diffOverlays(toolAccess(t, `{"capabilities":[],"deny_capabilities":["a.b","b.c"]}`).Overlay, swapped, keys)
	if len(sections) != 1 || sections[0].Kind != DiffValue || summarize(sections, false) != "deny_capabilities changed" {
		t.Fatalf("order-only change %+v", sections)
	}
	// Without key fields (a template the catalogue no longer ships) lists are whole values.
	sections, _ = diffOverlays(from, to, nil)
	for _, s := range sections {
		if s.Property == "capabilities" && s.Kind != DiffValue {
			t.Fatalf("capabilities without key fields: %s", s.Kind)
		}
	}
	// Every summary a diff can produce is one the change request accepts: lower case, counts
	// and section names, no tenant text.
	for _, s := range []string{summary, "no changes", "template changed", "deny_capabilities changed"} {
		if strings.ToLower(s) != s || strings.ContainsAny(s, `"{}[]<>`) || strings.Contains(s, agent1) || len(s) > 500 {
			t.Fatalf("summary %q", s)
		}
	}
	var long []DiffSection
	for i := range 60 {
		long = append(long, DiffSection{Property: fmt.Sprintf("a_long_property_name_%d", i), Kind: DiffValue})
	}
	if got := summarize(long, true); got != "template changed; 60 sections changed" {
		t.Fatalf("long summary %q", got)
	}
}

func TestParseOverlayPayload(t *testing.T) {
	valid := func() map[string]any {
		return map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": strings.Repeat("1a", 32),
			"draft_id": "01900000-0000-7000-8000-0000000000d1", "content_digest": strings.Repeat("2b", 32), "base_version": float64(2), "source_version": float64(0),
			"summary": "capabilities +1 -0 ~0"}
	}
	p, ok := parseOverlayPayload(valid())
	if !ok || p.action != "publish" || p.templateDigest != "sha256:"+strings.Repeat("1a", 32) || p.contentDigest != "sha256:"+strings.Repeat("2b", 32) || p.baseVersion != 2 || p.sourceVersion != 0 {
		t.Fatalf("payload %+v %v", p, ok)
	}
	for name, mutate := range map[string]func(map[string]any){
		"the other target":         func(m map[string]any) { m["target"] = "tool_high_consequence" },
		"no target":                func(m map[string]any) { delete(m, "target") },
		"unknown action":           func(m map[string]any) { m["action"] = "delete" },
		"rollback without source":  func(m map[string]any) { m["action"] = "rollback" },
		"publish with a source":    func(m map[string]any) { m["source_version"] = float64(1) },
		"fractional version":       func(m map[string]any) { m["base_version"] = 1.5 },
		"version as text":          func(m map[string]any) { m["source_version"] = "0" },
		"draft id not a uuid":      func(m map[string]any) { m["draft_id"] = "x" },
		"digest not hex":           func(m map[string]any) { m["content_digest"] = "zz" },
		"template id not an id":    func(m map[string]any) { m["template_id"] = "Tool Access" },
		"template digest prefixed": func(m map[string]any) { m["template_digest"] = "sha256:" + strings.Repeat("1a", 32) },
	} {
		m := valid()
		mutate(m)
		if _, ok := parseOverlayPayload(m); ok {
			t.Errorf("%s was accepted", name)
		}
	}
	rollback := valid()
	rollback["action"], rollback["source_version"] = "rollback", float64(1)
	if p, ok := parseOverlayPayload(rollback); !ok || p.sourceVersion != 1 {
		t.Fatalf("rollback payload %+v %v", p, ok)
	}
}

// TestPublisherRefusesWithoutATransactionOrApproval: the publisher does nothing for a change
// that is not an approved policy_change of the bound tenant, decided by a second person.
func TestPublisherRefusesWithoutATransactionOrApproval(t *testing.T) {
	signer, _ := testVerifier(t)
	p := NewPublisher(WithSigner(signer), WithPublisherPack(on))
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if ok, err := p.PublishOverlay(ctx, nil, sod.ChangeRequest{}, time.Now()); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no transaction: %v %v", ok, err)
	}
	var none *Publisher
	if ok, err := none.PublishOverlay(ctx, nil, sod.ChangeRequest{}, time.Now()); ok || err == nil {
		t.Fatalf("nil publisher: %v %v", ok, err)
	}
}

// signedRow is a version row as the publisher writes it for content, signed with signer.
func signedRow(t *testing.T, signer *policyversion.Signer, version int, source content) versionRow {
	t.Helper()
	row := versionRow{TenantID: tenantA, Version: version, TemplateID: source.Template.ID, TemplateDigest: source.Template.Digest, Overlay: source.Overlay,
		OverlayDigest: source.OverlayDigest, ContentDigest: source.ContentDigest, SigningKeyID: signer.KeyID(), PublishedAt: time.Now().UTC().Truncate(time.Microsecond)}
	var err error
	if row.Signature, err = signer.Sign(row.signed()); err != nil {
		t.Fatal(err)
	}
	return row
}

// TestCompareWithAnUnverifiedCurrentVersion: "no change" and the diff come from one comparison
// of what the current row stores. Against a row that is not usable nothing is "no change",
// whatever its digest columns say, and the summary opens with the sentence the approver reads;
// every summary is one the change request's closed payload accepts.
func TestCompareWithAnUnverifiedCurrentVersion(t *testing.T) {
	signer, verifier := testVerifier(t)
	_, stranger := testVerifier(t)
	good := toolAccess(t, demoOverlay)
	other := toolAccess(t, strings.Replace(demoOverlay, "crm.export", "crm.exporu", 1))
	row := signedRow(t, signer, 5, good)
	accepted := regexp.MustCompile(`^[a-z0-9][a-z0-9 _.,:;+~-]{0,511}$`) // sod's summary field
	against := func(s *Service, latest versionRow, to content) comparison {
		t.Helper()
		c, err := s.compare(latest, true, to.Template.ID, to.Template.Digest, to.Overlay, to.Template.ListKeys)
		if err != nil {
			t.Fatal(err)
		}
		if !accepted.MatchString(c.summary) || c.sections == nil {
			t.Fatalf("summary %q, sections %v", c.summary, c.sections)
		}
		return c
	}
	studio := NewService(nil, WithVerifier(verifier))
	const told = "current version failed verification; compared with its stored content: "

	if c := against(studio, row, good); !c.identical || c.summary != "no changes" || c.status != SignatureVerified {
		t.Fatalf("the verified current content: %+v", c)
	}
	if c := against(studio, row, other); c.identical || c.summary != "deny_capabilities +1 -1" || c.status != SignatureVerified {
		t.Fatalf("a change from a verified version: %+v", c)
	}
	// The overlay was altered and the digest columns and the signature left: the content the
	// columns name is a change, and the altered content is not "no change".
	altered := row
	altered.Overlay = other.Overlay
	if c := against(studio, altered, good); c.identical || c.summary != told+"deny_capabilities +1 -1" || c.status != SignatureInvalid || len(c.sections) != 1 {
		t.Fatalf("the published content against the altered row: %+v", c)
	}
	if c := against(studio, altered, other); c.identical || c.summary != told+"no changes" || len(c.sections) != 0 {
		t.Fatalf("the altered content against the altered row: %+v", c)
	}
	for name, mutate := range map[string]func(*versionRow){
		"the signature":             func(v *versionRow) { v.Signature = "AAAA" + v.Signature[4:] },
		"the content digest column": func(v *versionRow) { v.ContentDigest = policyversion.SourceDigest([]byte("x")) },
		"the overlay digest column": func(v *versionRow) { v.OverlayDigest = policyversion.SourceDigest([]byte("x")) },
		"the template digest":       func(v *versionRow) { v.TemplateDigest = policyversion.SourceDigest([]byte("x")) },
		"the published time":        func(v *versionRow) { v.PublishedAt = v.PublishedAt.Add(time.Microsecond) },
		"the version number":        func(v *versionRow) { v.Version++ },
	} {
		v := row
		mutate(&v)
		if usable(verifier, v) {
			t.Errorf("%s altered: the row is still usable", name)
		}
		if c := against(studio, v, good); c.identical || !strings.HasPrefix(c.summary, SummaryCurrentUnverified) || c.status != SignatureInvalid {
			t.Errorf("%s altered: %+v", name, c)
		}
	}
	// A key this control plane does not hold, and no key at all: cannot verify is not verified.
	for status, s := range map[string]*Service{SignatureUnknownKey: NewService(nil, WithVerifier(stranger)), SignatureNotConfigured: NewService(nil)} {
		if c := against(s, row, good); c.identical || c.summary != told+"no changes" || c.status != status || usable(s.verifier, row) {
			t.Errorf("%s: %+v", status, c)
		}
	}
	// An altered overlay need not be comparable: the change that repairs the tenant is still
	// summarised, by the sentence alone.
	broken := row
	broken.Overlay = []byte(`{"capabilities":[],"limit":1.5}`)
	if c := against(studio, broken, good); c.identical || c.summary != "current version failed verification; its stored content cannot be compared" || len(c.sections) != 0 {
		t.Fatalf("an overlay that cannot be compared: %+v", c)
	}
	// Sixty stored keys of no property of the template are counted together under "other".
	wide := map[string]any{}
	for i := range 60 {
		wide[fmt.Sprintf("a_long_property_name_%d", i)] = i
	}
	raw, _ := json.Marshal(wide)
	if altered.Overlay, _ = policyversion.CanonicalJSON(raw); altered.Overlay == nil {
		t.Fatal("no overlay")
	}
	if c := against(studio, altered, good); c.summary != told+"capabilities +3 -0 ~0; deny_capabilities +1 -0; other +0 -60 ~0" {
		t.Fatalf("a long summary against an unverified version: %q", c.summary)
	}
	// With no version there is nothing to verify.
	if c, err := studio.compare(versionRow{}, false, good.Template.ID, good.Template.Digest, good.Overlay, good.Template.ListKeys); err != nil || c.identical ||
		c.status != "" || c.summary != "capabilities +3 -0 ~0; deny_capabilities +1 -0" {
		t.Fatalf("against the platform default: %+v %v", c, err)
	}
}

// TestPublisherWithPublicKeysVerifiesEveryKey: with the installation's public keys
// the publisher verifies the signature of a row signed with a key it does not hold (one rotated
// out), so a forged signature under that key fails where, without them, the row is held to its
// digests and passes; a row naming a key outside the file fails too.
func TestPublisherWithPublicKeysVerifiesEveryKey(t *testing.T) {
	signer, _ := testVerifier(t)
	older, _ := testVerifier(t)
	stranger, _ := testVerifier(t)
	good := toolAccess(t, demoOverlay)
	keyring, err := policyversion.NewVerifier(older.Public(), signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	withKeys := NewPublisher(WithPublicKeys(keyring), WithSigner(signer), WithPublisherPack(on))
	signerOnly := NewPublisher(WithSigner(signer), WithPublisherPack(on))
	own, rotated, unknown := signedRow(t, signer, 1, good), signedRow(t, older, 1, good), signedRow(t, stranger, 1, good)
	if withKeys.fails(own) || withKeys.fails(rotated) {
		t.Fatal("a version as it was published fails the check with the public keys")
	}
	forged := rotated
	forged.Signature = own.Signature
	if signerOnly.fails(forged) {
		t.Fatal("precondition: without the public keys a forged signature under a rotated key is held to its digests")
	}
	if !withKeys.fails(forged) {
		t.Error("a forged signature under a rotated-out key passes with the public keys")
	}
	if !withKeys.fails(unknown) {
		t.Error("a row signed with a key outside the public keys passes")
	}
	altered := rotated
	altered.Overlay = toolAccess(t, `{"capabilities":[]}`).Overlay
	if !withKeys.fails(altered) {
		t.Error("an altered overlay under a rotated-out key passes")
	}
}

// TestPublisherChecksStoredVersions: the publisher verifies a stored version with the public
// half of its own signing key. A row that names another key (one rotated out) is held to its
// digests; anything else that does not fit fails.
func TestPublisherChecksStoredVersions(t *testing.T) {
	signer, _ := testVerifier(t)
	older, _ := testVerifier(t)
	good := toolAccess(t, demoOverlay)
	p := NewPublisher(WithSigner(signer), WithPublisherPack(on))
	own, rotated := signedRow(t, signer, 1, good), signedRow(t, older, 1, good)
	if p.fails(own) || p.fails(rotated) {
		t.Fatal("a version as it was published fails the publisher's check")
	}
	for name, v := range map[string]versionRow{"own key": own, "another key": rotated} {
		for what, mutate := range map[string]func(*versionRow){
			"overlay":               func(v *versionRow) { v.Overlay = toolAccess(t, `{"capabilities":[]}`).Overlay },
			"overlay digest column": func(v *versionRow) { v.OverlayDigest = policyversion.SourceDigest([]byte("x")) },
			"content digest column": func(v *versionRow) { v.ContentDigest = policyversion.SourceDigest([]byte("x")) },
		} {
			altered := v
			mutate(&altered)
			if !p.fails(altered) {
				t.Errorf("%s, %s altered: passes", name, what)
			}
		}
	}
	forged := own
	forged.Signature = rotated.Signature
	if !p.fails(forged) {
		t.Error("a signature that does not verify with the publisher's own key passes")
	}
	if !NewPublisher(WithPublisherPack(on)).fails(own) || !NewPublisher(WithSigner(nil)).fails(own) {
		t.Error("a publisher without a key passes a version")
	}

	told := map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": strings.Repeat("1a", 32),
		"draft_id": "01900000-0000-7000-8000-0000000000d1", "content_digest": strings.Repeat("2b", 32), "base_version": float64(2), "source_version": float64(0),
		"summary": SummaryCurrentUnverified + summaryStoredDiff + "no changes"}
	if parsed, ok := parseOverlayPayload(told); !ok || !parsed.toldUnverified {
		t.Fatalf("a summary that opens with the sentence: %+v %v", parsed, ok)
	}
	for _, summary := range []any{"no changes", "deny_capabilities +1 -1", "template changed; current version failed verification", nil, 7} {
		told["summary"] = summary
		if parsed, ok := parseOverlayPayload(told); !ok || parsed.toldUnverified {
			t.Errorf("summary %v reads as told: %+v %v", summary, parsed, ok)
		}
	}
}

// TestRunReplayVerifiesTheVerdictVersion: the run replay verifies a recorded decision as
// a v2 verdict over its stage or, signed before v2, as v1; a v2 decision whose stage was changed
// does not verify; with the v1 window closed a v1 decision is verdict_v1_retired.
func TestRunReplayVerifiesTheVerdictVersion(t *testing.T) {
	signer := replaySigner(t, "7c")
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	svc := NewService(nil, WithVerdictKeyring(ring))
	legacy := signedDecision(t, signer, "e1", "kb.search", "allow", "")
	legacy.Stage = "policy"
	input := []byte(legacy.Input.String)
	staged := legacy
	sig, err := signer.Sign(decisionlog.NewVerdict(staged.ID, staged.TenantID, staged.OccurredAt, input, staged.PolicyBundle, staged.Outcome, "allow", "").WithStage("approval"))
	if err != nil {
		t.Fatal(err)
	}
	staged.Signature, staged.Stage = sql.NullString{String: sig, Valid: true}, "approval"
	if got := svc.verified(legacy, input); got != "" {
		t.Fatalf("v1 decision, window open = %q", got)
	}
	if got := svc.verified(staged, input); got != "" {
		t.Fatalf("v2 decision = %q", got)
	}
	rewritten := staged
	rewritten.Stage = "policy"
	if got := svc.verified(rewritten, input); got != ReasonSignatureInvalid {
		t.Fatalf("v2 decision with its stage rewritten = %q", got)
	}
	ring.SetV1NotAfter(legacy.OccurredAt.Add(-time.Second))
	if got := svc.verified(legacy, input); got != ReasonVerdictV1Retired {
		t.Fatalf("v1 decision, window closed = %q", got)
	}
	if got := svc.verified(staged, input); got != "" {
		t.Fatalf("v2 decision, window closed = %q", got)
	}
}
