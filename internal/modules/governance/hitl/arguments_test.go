package hitl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// Unit tests of GET /v1/approvals/{id}/arguments: integrity, the withhold
// gate and the shared secretscan redaction pipeline, over an in-memory object store and a
// fixed row. The Postgres-backed route is in arguments_integration_test.go.

// unitArgObjects is an in-memory object store keyed by the tenant-prefixed key. label is the
// Classification it reports on Get (the S3 store reports the label Put recorded).
type unitArgObjects struct {
	body  []byte
	label string
	err   error
	owner string
}

func (u *unitArgObjects) Put(object.ObjectRef, []byte) error { return errors.New("read only") }
func (u *unitArgObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	if u.err != nil {
		return object.ObjectRef{}, nil, u.err
	}
	owner := tenantID
	if u.owner != "" {
		owner = u.owner
	}
	return object.ObjectRef{TenantID: owner, Key: key, Classification: u.label}, append([]byte(nil), u.body...), nil
}

const unitApprovalID = "01999999-0000-7000-8000-00000000a001"

// argEnvelope is validCreate's envelope with the given classification and labels.
func argEnvelope(t *testing.T, classification []any, labels map[string]any) map[string]any {
	t.Helper()
	env := validCreate(t)["invocation"].(map[string]any)["envelope"].(map[string]any)
	if classification != nil {
		env["classification"] = classification
	}
	for k, v := range labels {
		env["labels"].(map[string]any)[k] = v
	}
	return env
}

// argFixture returns the stored invocation and the row it was created for.
func argFixture(t *testing.T, env map[string]any, arguments string) ([]byte, row) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"envelope": env, "tool_version": 1, "arguments": json.RawMessage(arguments)})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := ArgumentsDigest(json.RawMessage(arguments))
	if err != nil {
		t.Fatalf("fixture arguments: %v", err)
	}
	ref, _ := object.TenantKey(unitTenant, "hitl/approvals/"+unitApprovalID+"/invocation.json")
	r := row{ApprovalRequest: ApprovalRequest{
		ID: unitApprovalID, TenantID: unitTenant, Kind: KindToolInvoke, AgentRunID: "01999999-0000-7000-8000-00000000e501",
		Capability: "payments.refund.execute", ToolVersion: 1, Resource: Resource{Type: "refund", ID: "01999999-0000-7000-8000-00000000d501"},
		Environment: "staging", ArgsRef: ref, ArgsSHA256: digest, State: StatePending, RequesterPrincipalID: unitRequester,
	}}
	return raw, r
}

func argService(store *unitArgObjects) *Service {
	return NewService(nil, WithObjects(store))
}

func mustArguments(t *testing.T, store *unitArgObjects, r row) ApprovalArgumentsV1 {
	t.Helper()
	view, err := argService(store).argumentsFor(t.Context(), r)
	if err != nil {
		t.Fatalf("arguments: %v", err)
	}
	if view.SchemaVersion != ArgumentsSchema || view.ApprovalID != r.ID || view.ArgsSHA256 != r.ArgsSHA256 || view.Redaction.RulesVersion != "secret-scan.v1" {
		t.Fatalf("view envelope fields = %+v", view)
	}
	return view
}

func encodedView(t *testing.T, view ApprovalArgumentsV1) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(view); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// secretSentinels is one value per secret-scan.v1 rule. Each must be fully replaced.
var secretSentinels = map[string]string{
	"private_key_block":     "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEsentinelPRIVATEKEYbody\n-----END RSA PRIVATE KEY-----",
	"aws_access_key_id":     "AK" + "IASENTINEL00000001",
	"aws_secret_access_key": "aws_secret_" + "access_key=SENTINELabcdefghijklmnopqrstuvwxyz0123456789",
	"github_token":          "gh" + "p_SENTINELabcdefghijklmnopqrstuv",
	"github_pat":            "github_" + "pat_SENTINEL_abcdefghijklmnopqrst",
	"slack_token":           "xo" + "xb-SENTINEL-1234567890",
	"stripe_key":            "sk_" + "live_SENTINELabcdefgh",
	"provider_api_key":      "sk" + "-SENTINELabcdefghijklmnopq",
	"google_api_key":        "AI" + "zaSENTINEL0123456789abcdefghijklmnopq",
	"jwt":                   "ey" + "JSENTINELhdr.eyJSENTINELpay.SENTINELsig",
	"bearer_token":          "Bear" + "er SENTINELabcdefghijklmnop",
	"basic_auth_header":     "Bas" + "ic SENTINELdXNlcjpwYXNz",
	"url_credentials":       "https://svc:" + "SENTINELpw@db.example.com/x",
	"credential_assignment": "refresh_" + "token=SENTINELvalue99",
}

func TestArgumentsRedactsSecretRules(t *testing.T) {
	values := map[string]string{}
	// Neutral keys: every replacement here comes from a scanner rule, not the key rule.
	i := 0
	for _, v := range secretSentinels {
		i++
		values[fmt.Sprintf("f%02d", i)] = "note " + v
	}
	args, _ := json.Marshal(values)
	raw, r := argFixture(t, argEnvelope(t, nil, nil), string(args))
	view := mustArguments(t, &unitArgObjects{body: raw}, r)
	if view.State != ArgsRedacted || view.WithheldReason != nil || view.Arguments == nil {
		t.Fatalf("state = %+v", view)
	}
	if view.Redaction.RedactedCount != len(secretSentinels) {
		t.Fatalf("redacted_count = %d, want %d", view.Redaction.RedactedCount, len(secretSentinels))
	}
	body := encodedView(t, view)
	if strings.Contains(body, "SENTINEL") {
		t.Fatalf("a sentinel survived: %s", body)
	}
	var got map[string]string
	if err := json.Unmarshal(view.Arguments, &got); err != nil || len(got) != len(values) {
		t.Fatalf("arguments = %s %v", view.Arguments, err)
	}
	for k, v := range got {
		if !strings.Contains(v, "[REDACTED]") {
			t.Fatalf("%s = %q not redacted", k, v)
		}
	}
	// Nothing outside the documented fields leaves the server.
	for _, forbidden := range []string{"envelope", "dry_run", "tenants/", "hitl/approvals", "token"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response carries %q: %s", forbidden, body)
		}
	}
}

func TestArgumentsRedactsCredentialKeys(t *testing.T) {
	raw, r := argFixture(t, argEnvelope(t, nil, nil),
		`{"password":"hunter2pw","api_key":"plainkey","Authorization":"opaque","client_secret":"cs","refund_id":"rf_1001","amount_minor":4200}`)
	view := mustArguments(t, &unitArgObjects{body: raw}, r)
	if view.State != ArgsRedacted || view.Redaction.RedactedCount != 4 {
		t.Fatalf("view = %+v", view)
	}
	var got map[string]any
	if err := json.Unmarshal(view.Arguments, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"password", "api_key", "Authorization", "client_secret"} {
		if got[k] != "[REDACTED]" {
			t.Fatalf("%s = %v", k, got[k])
		}
	}
	if got["refund_id"] != "rf_1001" || got["amount_minor"] != float64(4200) {
		t.Fatalf("plain arguments changed: %v", got)
	}
	if body := encodedView(t, view); strings.Contains(body, "hunter2pw") || strings.Contains(body, "plainkey") || strings.Contains(body, "opaque") {
		t.Fatalf("credential value leaked: %s", body)
	}
}

func TestArgumentsWithholdsClassified(t *testing.T) {
	cases := []struct {
		name, label string
		class       []any
		labels      map[string]any
		reason      string
	}{
		{name: "object_confidential", label: "confidential", reason: WithheldClassification},
		{name: "object_secret", label: "secret", reason: WithheldClassification},
		{name: "envelope_SECRET", class: []any{"internal", "SECRET"}, reason: WithheldClassification},
		{name: "envelope_confidential_object_unreported", class: []any{"confidential"}, reason: WithheldClassification},
		{name: "unknown_label", class: []any{"restricted"}, reason: WithheldUnknown},
		{name: "unknown_object_label", label: "top-secret", reason: WithheldUnknown},
		// an object label the store does report is checked like any envelope value, so
		// a reported non-canonical label such as "restricted" withholds even over a public envelope.
		{name: "restricted_object_label", label: "restricted", class: []any{"public"}, reason: WithheldUnknown},
		{name: "pii_label", class: []any{"internal"}, labels: map[string]any{"taint": "pii"}, reason: WithheldPII},
		{name: "unparseable_taint", class: []any{"internal"}, labels: map[string]any{"taint": "PII!!"}, reason: WithheldPII},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, r := argFixture(t, argEnvelope(t, tc.class, tc.labels), `{"refund_id":"rf_1001","note":"PLAINSENTINEL"}`)
			view := mustArguments(t, &unitArgObjects{body: raw, label: tc.label}, r)
			if view.State != ArgsWithheld || view.WithheldReason == nil || *view.WithheldReason != tc.reason || view.Arguments != nil || view.Redaction.RedactedCount != 0 {
				t.Fatalf("view = %+v", view)
			}
			body := encodedView(t, view)
			if strings.Contains(body, "PLAINSENTINEL") || strings.Contains(body, "rf_1001") || !strings.Contains(body, `"arguments":null`) {
				t.Fatalf("withheld view carries values: %s", body)
			}
		})
	}
	// Public and internal labels (object or envelope) are served redacted.
	for _, label := range []string{"", "internal", "public", "INTERNAL"} {
		raw, r := argFixture(t, argEnvelope(t, []any{"public"}, nil), `{"refund_id":"rf_1001"}`)
		if view := mustArguments(t, &unitArgObjects{body: raw, label: label}, r); view.State != ArgsRedacted {
			t.Fatalf("label %q = %+v", label, view)
		}
	}
}

func TestArgumentsWithholdsUnsafeOutput(t *testing.T) {
	withheld := func(t *testing.T, args string) {
		t.Helper()
		raw, r := argFixture(t, argEnvelope(t, nil, nil), args)
		view := mustArguments(t, &unitArgObjects{body: raw}, r)
		if view.State != ArgsWithheld || view.WithheldReason == nil || *view.WithheldReason != WithheldUnsafe || view.Arguments != nil {
			t.Fatalf("view = %+v", view)
		}
	}
	t.Run("over_1MiB", func(t *testing.T) {
		withheld(t, `{"blob":"`+strings.Repeat("a", 1<<20)+`"}`)
	})
	t.Run("residual_after_key_redaction", func(t *testing.T) {
		// Neither "pwd" (not a credential-named key) nor "hunter22" matches alone; the
		// re-serialized pair "pwd":"hunter22" matches credential_assignment, so the residual
		// scan withholds it.
		withheld(t, `{"pwd":"hunter22"}`)
	})
	// Depth over 64 and non-JSON never reach the redaction stage through the route: the
	// arguments digest (same 64 limit) fails first, so the route answers 412 with no content
	// (asserted in TestArgumentsIntegrityFails412). The redaction stage itself withholds them.
	t.Run("depth_65_redaction_stage", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
		if _, _, err := redactArguments(json.RawMessage(deep)); !errors.Is(err, errWithheldUnsafe) {
			t.Fatalf("depth 65 = %v", err)
		}
	})
	t.Run("non_json_redaction_stage", func(t *testing.T) {
		for _, bad := range []string{`not json`, `{"a":1} {"b":2}`, ``} {
			if _, _, err := redactArguments(json.RawMessage(bad)); !errors.Is(err, errWithheldUnsafe) {
				t.Fatalf("%q = %v", bad, err)
			}
		}
	})
}

func TestArgumentsIntegrityFails412(t *testing.T) {
	base := `{"refund_id":"rf_1001","amount_minor":4200}`
	cases := map[string]func(t *testing.T) ([]byte, row){
		"digest_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.ArgsSHA256 = strings.Repeat("0", 64)
			return raw, r
		},
		"tool_version_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.ToolVersion = 2
			return raw, r
		},
		"tool_version_missing": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			return bytes.Replace(raw, []byte(`"tool_version":1`), []byte(`"tool_version":null`), 1), r
		},
		"envelope_tenant_mismatch": func(t *testing.T) ([]byte, row) {
			env := argEnvelope(t, nil, nil)
			env["tenant_id"] = unitOther
			return argFixture(t, env, base)
		},
		"envelope_principal_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.RequesterPrincipalID = unitApprover
			return raw, r
		},
		"envelope_capability_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.Capability = "github.pr.merge"
			return raw, r
		},
		"envelope_environment_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.Environment = "local"
			return raw, r
		},
		"envelope_resource_mismatch": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			r.Resource.ID = "01999999-0000-7000-8000-00000000d502"
			return raw, r
		},
		"envelope_unparseable": func(t *testing.T) ([]byte, row) {
			env := argEnvelope(t, nil, nil)
			delete(env, "capability")
			return argFixture(t, env, base)
		},
		"undecodable_object": func(t *testing.T) ([]byte, row) {
			_, r := argFixture(t, argEnvelope(t, nil, nil), base)
			return []byte(`{"envelope":`), r
		},
		"unknown_field": func(t *testing.T) ([]byte, row) {
			raw, r := argFixture(t, argEnvelope(t, nil, nil), base)
			return append(raw[:len(raw)-1], []byte(`,"extra":1}`)...), r
		},
		"depth_65": func(t *testing.T) ([]byte, row) {
			_, r := argFixture(t, argEnvelope(t, nil, nil), base)
			raw, _ := json.Marshal(map[string]any{"envelope": argEnvelope(t, nil, nil), "tool_version": 1,
				"arguments": json.RawMessage(`{"a":` + strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 65))})
			return raw, r
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			raw, r := build(t)
			view, err := argService(&unitArgObjects{body: raw}).argumentsFor(t.Context(), r)
			if !errors.Is(err, errArgumentsIntegrity) || !errors.Is(err, ErrPrecondition) || view.State != "" || view.Arguments != nil {
				t.Fatalf("view = %+v err = %v", view, err)
			}
			if status, code := StatusOf(err); status != http.StatusPreconditionFailed || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
				t.Fatalf("status = %d %s", status, code)
			}
		})
	}
}

func TestArgumentsObjectUnavailableUnit(t *testing.T) {
	raw, r := argFixture(t, argEnvelope(t, nil, nil), `{"refund_id":"rf_1001"}`)
	for name, store := range map[string]*unitArgObjects{
		"read_error":      {err: errors.New("store down")},
		"not_found":       {err: object.ErrNotFound},
		"tenant_mismatch": {body: raw, owner: unitOther},
	} {
		if _, err := argService(store).argumentsFor(t.Context(), r); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	if _, err := NewService(nil).argumentsFor(t.Context(), r); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no object store = %v", err)
	}
}

// TestArgumentsQueryRejected: any query parameter is 400, after pack, identity and RBAC and
// before the database is reached (the service has no database here).
func TestArgumentsQueryRejected(t *testing.T) {
	h, _, _ := unitHandler(true)
	path := "/v1/approvals/" + unitApprovalID + "/arguments"
	for _, q := range []string{"?x=1", "?state=pending", "?a", "?=", "?&", "?%zz"} {
		rec := unitServe(t, h, unitCtx(t, unitTenant, unitApprover, "admin", ""), http.MethodGet, path+q, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ERROR_CODE_V1_INVALID_ARGUMENT") || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s = %d %s", q, rec.Code, rec.Body.String())
		}
	}
	// Order: identity and RBAC are checked before the query.
	if rec := unitServe(t, h, unitCtx(t, unitTenant, unitApprover, "auditor", ""), http.MethodGet, path+"?x=1", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor with query = %d", rec.Code)
	}
	if rec := unitServe(t, h, t.Context(), http.MethodGet, path+"?x=1", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous with query = %d", rec.Code)
	}
	off, _, _ := unitHandler(false)
	if rec := unitServe(t, off, unitCtx(t, unitTenant, unitApprover, "admin", ""), http.MethodGet, path+"?x=1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("pack off with query = %d", rec.Code)
	}
	// Without a query, the service reaches the (absent) database: 503, never content.
	if rec := unitServe(t, h, unitCtx(t, unitTenant, unitApprover, "admin", ""), http.MethodGet, path, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no database = %d %s", rec.Code, rec.Body.String())
	}
}

// TestArgumentsIntegrityMessage: the 412 names arguments_integrity_failed and nothing else.
func TestArgumentsIntegrityMessage(t *testing.T) {
	rec := unitServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeArgumentsError(w, r, errArgumentsIntegrity)
	}), unitCtx(t, unitTenant, unitApprover, "admin", ""), http.MethodGet, "/", "")
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusPreconditionFailed || body["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || body["message"] != "arguments_integrity_failed" || body["request_id"] != unitRequestID {
		t.Fatalf("412 = %d %s", rec.Code, rec.Body.String())
	}
}
