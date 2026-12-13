package contextfw

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

const (
	ifcTenant    = "01999999-0000-7000-8000-000000000001"
	ifcPrincipal = "01999999-0000-7000-8000-0000000000c9"
	ifcRequest   = "01999999-0000-7000-8000-0000000000b1"
)

// ifcPolicyTable is the IFC decision table shared by the Go policy and the Rego bundle.
var ifcPolicyTable = []struct {
	name   string
	in     FlowInput
	reason string
}{
	{"secret to public model", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"secret"}, Taint: []string{"retrieved"}}, taint.ReasonSecretToPublic},
	{"secret uppercase to public model", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"SECRET"}}, taint.ReasonSecretToPublic},
	{"secret joined with public", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"public", "internal", "secret"}}, taint.ReasonSecretToPublic},
	{"secret to public tool", FlowInput{Kind: "tool", Visibility: "public", Classification: []string{"secret"}}, taint.ReasonSecretToPublic},
	{"secret and pii to public", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"secret"}, Taint: []string{"pii"}}, taint.ReasonSecretToPublic},
	{"pii to public", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"internal"}, Taint: []string{"PII", "retrieved"}}, taint.ReasonPIIToPublic},
	{"confidential to public", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"confidential"}, Taint: []string{"retrieved"}}, ""},
	{"public to public", FlowInput{Kind: "model", Visibility: "public", Classification: []string{"public"}}, ""},
	{"secret pii to private", FlowInput{Kind: "model", Visibility: "private", Classification: []string{"secret"}, Taint: []string{"pii"}}, ""},
	{"secret to private tool", FlowInput{Kind: "tool", Visibility: "private", Classification: []string{"secret"}}, ""},
	{"unregistered destination", FlowInput{Kind: "model", Visibility: "", Classification: []string{"public"}}, taint.ReasonDestinationUnknown},
	{"unknown visibility", FlowInput{Kind: "model", Visibility: "partner", Classification: []string{"public"}}, taint.ReasonVisibilityUnknown},
	{"uppercase visibility", FlowInput{Kind: "model", Visibility: "PUBLIC", Classification: []string{"public"}}, taint.ReasonVisibilityUnknown},
	{"unknown kind", FlowInput{Kind: "agent", Visibility: "private", Classification: []string{"public"}}, taint.ReasonDestinationInvalid},
	{"missing kind", FlowInput{Visibility: "private", Classification: []string{"public"}}, taint.ReasonDestinationInvalid},
	{"unknown classification", FlowInput{Kind: "model", Visibility: "private", Classification: []string{"restricted"}}, taint.ReasonClassificationUnknown},
	{"no classification", FlowInput{Kind: "model", Visibility: "private"}, taint.ReasonClassificationUnknown},
	{"invalid label", FlowInput{Kind: "model", Visibility: "private", Classification: []string{"public"}, Taint: []string{"Bad Label"}}, taint.ReasonTaintInvalid},
	{"credential-like label", FlowInput{Kind: "model", Visibility: "private", Classification: []string{"public"}, Taint: []string{"api-key"}}, taint.ReasonTaintInvalid},
}

// TestIFCPolicyTableDriven: the governance IFC policy (EvaluateFlow) decides every table
// row as expected, the checked-in Rego bundle agrees with it on the table and on a
// generated input grid, and the checked-in Rego tests (DoD: policy tests checked in)
// exist and pass.
func TestIFCPolicyTableDriven(t *testing.T) {
	query := ifcRegoQuery(t)
	for _, c := range ifcPolicyTable {
		if got := EvaluateFlow(c.in); got != c.reason {
			t.Fatalf("%s: go reason %q, want %q", c.name, got, c.reason)
		}
		if got := evalIFCRego(t, query, c.in); got != c.reason {
			t.Fatalf("%s: rego reason %q, want %q", c.name, got, c.reason)
		}
	}
	// Parity grid: every combination of kind, visibility, classification set and label set.
	kinds := []string{"model", "tool", "", "agent"}
	visibilities := []string{"", "public", "private", "PUBLIC", "partner"}
	classSets := [][]string{nil, {"public"}, {"internal"}, {"confidential"}, {"secret"}, {"SECRET"}, {"public", "secret"}, {"restricted"}, {"internal", "restricted"}}
	labelSets := [][]string{nil, {"pii"}, {"PII"}, {"retrieved"}, {"pii", "retrieved"}, {"Bad Label"}, {"api-key"}, {"tool-output", "pii"}}
	n := 0
	for _, k := range kinds {
		for _, v := range visibilities {
			for _, cs := range classSets {
				for _, ls := range labelSets {
					in := FlowInput{Kind: k, Visibility: v, Classification: cs, Taint: ls}
					if g, r := EvaluateFlow(in), evalIFCRego(t, query, in); g != r {
						t.Fatalf("parity %+v: go %q rego %q", in, g, r)
					}
					n++
				}
			}
		}
	}
	if n != len(kinds)*len(visibilities)*len(classSets)*len(labelSets) {
		t.Fatalf("grid size %d", n)
	}
	// DoD: the Rego policy tests are checked in and pass (a missing file fails here).
	testFile := ifcRegoPath(t, "taint_ifc_test.rego")
	results, err := policy.RunRegoTests(context.Background(), ifcRegoPath(t, "taint_ifc.rego"), testFile)
	if err != nil || len(results) < 10 {
		t.Fatalf("rego tests: %v (%d results)", err, len(results))
	}
	for _, r := range results {
		if !r.Pass {
			t.Fatalf("rego test %s failed", r.Name)
		}
	}
}

func ifcRegoPath(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "policies", "governance", name)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("policy file missing (DoD: policy tests checked in): %v", err)
	}
	return path
}

func ifcRegoQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	raw, err := os.ReadFile(ifcRegoPath(t, "taint_ifc.rego"))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := rego.New(rego.Query("data.governance.taint_ifc.decision"), rego.SetRegoVersion(ast.RegoV1),
		rego.Module("taint_ifc.rego", string(raw))).PrepareForEval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func evalIFCRego(t *testing.T, query rego.PreparedEvalQuery, in FlowInput) string {
	t.Helper()
	input := map[string]any{"destination": map[string]any{"kind": in.Kind, "visibility": in.Visibility}}
	if in.Classification != nil {
		input["classification"] = in.Classification
	}
	if in.Taint != nil {
		input["taint"] = in.Taint
	}
	rs, err := query.Eval(context.Background(), rego.EvalInput(input))
	if err != nil || len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("rego eval %+v: %v %v", in, rs, err)
	}
	decision, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		t.Fatalf("rego decision %v", rs[0].Expressions[0].Value)
	}
	reason, _ := decision["reason"].(string)
	if allow, _ := decision["allow"].(bool); allow != (reason == "") {
		t.Fatalf("rego decision inconsistent: %v", decision)
	}
	return reason
}

func ifcCtx(t *testing.T, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), ifcTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: ifcPrincipal, Role: role, RequestID: ifcRequest, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "staging"})
}

func ifcCall(h http.Handler, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body))).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const (
	validFlowBody = `{"destination":{"kind":"model","id":"openai/gpt-x","region":"us-east-1"},"classification":["secret"],"taint":["pii"]}`
	validDestBody = `{"kind":"model","id":"openai/gpt-x","visibility":"public"}`
)

// TestIFCHandlerFailsClosedBeforeStore: every check that runs before the database is
// reached. Pack off is the same 404 as an unknown path (even for malformed bodies and
// unknown query parameters); no identity is 401; a role without the capability is 403;
// missing, null, unknown or malformed fields are 400; and with no database a valid
// request is 503, never an allow.
func TestIFCHandlerFailsClosedBeforeStore(t *testing.T) {
	off := NewIFCHandler(NewService(nil, WithPack(func(context.Context) bool { return false })))
	on := NewIFCHandler(NewService(nil, WithPack(func(context.Context) bool { return true })))
	ctx := ifcCtx(t, "admin", "ifc-unit-1")
	unknown := ifcCall(off, ctx, http.MethodGet, "/v1/context/nope", "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", unknown.Code)
	}
	for _, r := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/context/flow-decisions", validFlowBody},
		{http.MethodPost, "/v1/context/flow-decisions", `{"nope":`},
		{http.MethodPost, "/v1/context/flow-decisions?x=1", validFlowBody},
		{http.MethodPut, "/v1/context/destinations", validDestBody},
		{http.MethodPut, "/v1/context/destinations", `[]`},
	} {
		rec := ifcCall(off, ctx, r.method, r.path, r.body)
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("pack off %s %s: %d %s", r.method, r.path, rec.Code, rec.Body.String())
		}
	}
	if rec := ifcCall(on, context.Background(), http.MethodPost, "/v1/context/flow-decisions", validFlowBody); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no identity: %d", rec.Code)
	}
	if rec := ifcCall(on, ifcCtx(t, "auditor", "ifc-unit-2"), http.MethodPost, "/v1/context/flow-decisions", validFlowBody); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor: %d", rec.Code)
	}
	if rec := ifcCall(on, ifcCtx(t, "admin", ""), http.MethodPost, "/v1/context/flow-decisions", validFlowBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key: %d", rec.Code)
	}
	for name, body := range map[string]string{
		"empty":               `{}`,
		"null destination":    `{"destination":null,"classification":["secret"],"taint":[]}`,
		"missing taint":       `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":["secret"]}`,
		"null classification": `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":null,"taint":[]}`,
		"empty class":         `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":[],"taint":[]}`,
		"unknown class":       `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":["restricted"],"taint":[]}`,
		"bad label":           `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":["public"],"taint":["Bad Label"]}`,
		"missing region":      `{"destination":{"kind":"model","id":"m"},"classification":["public"],"taint":[]}`,
		"bad kind":            `{"destination":{"kind":"agent","id":"m","region":"us-east-1"},"classification":["public"],"taint":[]}`,
		"bad id":              `{"destination":{"kind":"model","id":"../x","region":"us-east-1"},"classification":["public"],"taint":[]}`,
		"bad visibility hint": `{"destination":{"kind":"model","id":"m","region":"us-east-1","visibility":"partner"},"classification":["public"],"taint":[]}`,
		"null visibility":     `{"destination":{"kind":"model","id":"m","region":"us-east-1","visibility":null},"classification":["public"],"taint":[]}`,
		"unknown field":       `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":["public"],"taint":[],"tenant_id":"x"}`,
		"trailing data":       validFlowBody + `{}`,
		"number":              `{"destination":{"kind":"model","id":"m","region":"us-east-1"},"classification":[3],"taint":[]}`,
	} {
		if rec := ifcCall(on, ctx, http.MethodPost, "/v1/context/flow-decisions", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("flow %s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	for name, body := range map[string]string{
		"empty":            `{}`,
		"null visibility":  `{"kind":"model","id":"m","visibility":null}`,
		"bad visibility":   `{"kind":"model","id":"m","visibility":"Public"}`,
		"missing id":       `{"kind":"tool","visibility":"private"}`,
		"bad kind":         `{"kind":"agent","id":"m","visibility":"private"}`,
		"unknown field":    `{"kind":"model","id":"m","visibility":"private","region":"x"}`,
		"credential in id": `{"kind":"model","id":"token-abc","visibility":"private"}`,
	} {
		if rec := ifcCall(on, ctx, http.MethodPut, "/v1/context/destinations", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("destination %s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec := ifcCall(on, ctx, http.MethodPost, "/v1/context/flow-decisions?x=1", validFlowBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("query parameter: %d", rec.Code)
	}
	// No database: fail closed as 503, never an allow.
	for _, r := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/context/flow-decisions", validFlowBody},
		{http.MethodPut, "/v1/context/destinations", validDestBody},
	} {
		rec := ifcCall(on, ctx, r.method, r.path, r.body)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s no db: %d", r.path, rec.Code)
		}
		var e map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e["code"] != "ERROR_CODE_V1_UNAVAILABLE" || e["request_id"] != ifcRequest {
			t.Fatalf("ErrorV1 body %s", rec.Body.String())
		}
	}
	if rec := ifcCall(on, ctx, http.MethodGet, "/v1/context/flow-decisions", ""); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET flow-decisions: %d", rec.Code)
	}
}
