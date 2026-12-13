//go:build integration

package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"gopkg.in/yaml.v3"
)

// GET /v1/approvals/{id}/arguments and the create identity-shape guard
// against the real hitl stack of http_integration_test.go: Postgres with the governance
// migrations and the non-BYPASSRLS app role, Temporal, Valkey and the in-memory P0 object
// store double.

// createWith creates an approval whose invocation is the fixture's with arguments args and
// the envelope edited by edit, and returns it.
func (s *stack) createWith(t *testing.T, args any, edit func(env map[string]any)) ApprovalRequest {
	t.Helper()
	run := newID(t)
	var body map[string]any
	if err := json.Unmarshal(s.createBody(t, "rf_"+testHex(4), 1, run), &body); err != nil {
		t.Fatal(err)
	}
	inv := body["invocation"].(map[string]any)
	inv["arguments"] = args
	if edit != nil {
		edit(inv["envelope"].(map[string]any))
	}
	// The agent files it (filerCtx). An edited envelope may score above the fixture's 85, so
	// the filing reports the maximum: never understated, and the stored score is the recompute.
	body["risk_score"] = 100
	rec := serve(t, s.handler, filerCtx(t, s.fx.TenantID, s.fx.Requester, "agent-owner", "args-"+run), http.MethodPost, "/v1/approvals", body)
	wantStatus(t, rec, http.StatusCreated, "")
	return decodeRequest(t, rec)
}

func argsPath(id string) string { return "/v1/approvals/" + id + "/arguments" }

func (s *stack) getArguments(t *testing.T, h http.Handler, tenant, role, id string) *httptest.ResponseRecorder {
	t.Helper()
	return serve(t, h, actorCtx(t, tenant, s.fx.Approver, role, ""), http.MethodGet, argsPath(id), nil)
}

func decodeArguments(t *testing.T, raw []byte) ApprovalArgumentsV1 {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var v ApprovalArgumentsV1
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(keys))
	for k := range keys {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "approval_id,args_sha256,arguments,redaction,schema_version,state,withheld_reason" {
		t.Fatalf("fields = %v", got)
	}
	var live map[string]any
	_ = json.Unmarshal(raw, &live)
	schema := specSchema(t, "/v1/approvals/{id}/arguments", "get")
	specKeys(t, "ApprovalArgumentsV1", schema, live)
	specKeys(t, "redaction", schema["properties"].(map[string]any)["redaction"].(map[string]any), live["redaction"].(map[string]any))
	return v
}

// specSchema returns the 200 application/json schema of method path in the published
// api/openapi/platform-v1.yaml (aliases resolved by the YAML decoder).
func specSchema(t *testing.T, path, method string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(), "api", "openapi", "platform-v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	get := func(m any, key string) any {
		mm, ok := m.(map[string]any)
		if !ok {
			t.Fatalf("spec: %s is not a mapping", key)
		}
		return mm[key]
	}
	op := get(get(get(doc, "paths"), path), method)
	return get(get(get(get(get(op, "responses"), "200"), "content"), "application/json"), "schema").(map[string]any)
}

// specKeys asserts that the live JSON object's keys are exactly the schema's required list.
func specKeys(t *testing.T, name string, schema map[string]any, live map[string]any) {
	t.Helper()
	var want []string
	for _, k := range schema["required"].([]any) {
		want = append(want, k.(string))
	}
	got := make([]string, 0, len(live))
	for k := range live {
		got = append(got, k)
	}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s: live fields %v, documented required %v", name, got, want)
	}
}

// writeCounts is the number of approval rows, audit rows and outbox events: a read changes none.
func (s *stack) writeCounts(t *testing.T) [3]int {
	t.Helper()
	var c [3]int
	for i, q := range []string{`SELECT count(*) FROM hitl_approval_requests`, `SELECT count(*) FROM audit_events`, `SELECT count(*) FROM outbox_events`} {
		if err := s.admin.QueryRow(q).Scan(&c[i]); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestArgumentsViewRedactedEndToEnd(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_e2e", "amount_minor": 4200, "api_key": "PLAINKEY-E2E",
		"note": "use gh" + "p_E2EabcdefghijklmnopqrstuvwxyzAB please"}, nil)
	before := s.writeCounts(t)
	rec := s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID)
	wantStatus(t, rec, http.StatusOK, "")
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", rec.Header())
	}
	view := decodeArguments(t, rec.Body.Bytes())
	if view.SchemaVersion != "approval-arguments.v1" || view.ApprovalID != created.ID || view.ArgsSHA256 != created.ArgsSHA256 ||
		view.State != "redacted" || view.WithheldReason != nil || view.Redaction.RulesVersion != "secret-scan.v1" || view.Redaction.RedactedCount != 2 {
		t.Fatalf("view = %+v", view)
	}
	var args map[string]any
	if err := json.Unmarshal(view.Arguments, &args); err != nil {
		t.Fatal(err)
	}
	if args["refund_id"] != "rf_e2e" || args["amount_minor"] != float64(4200) || args["api_key"] != "[REDACTED]" || args["note"] != "use [REDACTED] please" {
		t.Fatalf("arguments = %v", args)
	}
	// operator and agent-owner hold agent.manage too; any approval state is viewable.
	for _, role := range []string{"operator", "agent-owner"} {
		wantStatus(t, s.getArguments(t, s.handler, s.fx.TenantID, role, created.ID), http.StatusOK, "")
	}
	deny := serve(t, s.handler, actorCtx(t, s.fx.TenantID, s.fx.Approver, "admin", "args-deny-"+created.ID), http.MethodPost, "/v1/approvals/"+created.ID+"/deny", []byte("{}"))
	wantStatus(t, deny, http.StatusOK, "")
	before = s.writeCounts(t)
	if got := decodeArguments(t, s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID).Body.Bytes()); got.State != "redacted" {
		t.Fatalf("denied approval view = %+v", got)
	}
	if after := s.writeCounts(t); after != before {
		t.Fatalf("a read wrote: %v -> %v", before, after)
	}
}

// TestArgumentsViewNeverReturnsSecretSentinels: one sentinel per secret-scan.v1 rule and one
// under a credential-named key never appear in the response bytes, the service log or any span.
func TestArgumentsViewNeverReturnsSecretSentinels(t *testing.T) {
	s := mustStack(t)
	args := map[string]any{"client_secret": "SENTINELcredkey"}
	i := 0
	for _, v := range secretSentinels {
		i++
		args[fmt.Sprintf("f%02d", i)] = "value " + v
	}
	created := s.createWith(t, args, nil)

	var logs bytes.Buffer
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() { otel.SetTracerProvider(previous) })
	h := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithLogger(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))...))

	rec := s.getArguments(t, h, s.fx.TenantID, "admin", created.ID)
	wantStatus(t, rec, http.StatusOK, "")
	view := decodeArguments(t, rec.Body.Bytes())
	if view.State != "redacted" || view.Redaction.RedactedCount != len(secretSentinels)+1 {
		t.Fatalf("view = %+v", view)
	}
	_ = provider.ForceFlush(context.Background())
	var spans strings.Builder
	found := false
	for _, span := range recorder.Ended() {
		if span.Name() == "hitl.arguments.get" {
			found = true
		}
		fmt.Fprintf(&spans, "%s %v %v\n", span.Name(), span.Attributes(), span.Events())
	}
	if !found {
		t.Fatal("no hitl.arguments.get span")
	}
	for name, surface := range map[string]string{"response": rec.Body.String(), "log": logs.String(), "spans": spans.String()} {
		if strings.Contains(surface, "SENTINEL") {
			t.Fatalf("a sentinel reached the %s: %s", name, surface)
		}
	}
	for _, forbidden := range []string{s.fx.TenantID, "tenants/", "invocation.json", created.Capability} {
		if strings.Contains(spans.String(), forbidden) {
			t.Fatalf("span carries %q: %s", forbidden, spans.String())
		}
	}
}

func TestArgumentsCrossTenant404ByteIdentical(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_x"}, nil)
	unknown := s.getArguments(t, s.handler, s.fx.TenantID, "admin", itMissing)
	wantStatus(t, unknown, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	strip := regexp.MustCompile(`"request_id":"[^"]*"`)
	want := strip.ReplaceAllString(unknown.Body.String(), "")
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"foreign":       s.getArguments(t, s.handler, s.fx.OtherTenantID, "admin", created.ID),
		"non_canonical": s.getArguments(t, s.handler, s.fx.TenantID, "admin", strings.ToUpper(created.ID)),
		"malformed":     s.getArguments(t, s.handler, s.fx.TenantID, "admin", "not-a-uuid"),
	} {
		if rec.Code != http.StatusNotFound || strip.ReplaceAllString(rec.Body.String(), "") != want || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s = %d %s, want %s", name, rec.Code, rec.Body.String(), unknown.Body.String())
		}
	}
	if strings.Contains(unknown.Body.String(), created.ID) {
		t.Fatal("404 echoes the id")
	}
}

func TestArgumentsPackOff404(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_off"}, nil)
	off := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithPack(func(context.Context) bool { return false }))...))
	unknownPath := serve(t, off, actorCtx(t, s.fx.TenantID, s.fx.Approver, "admin", ""), http.MethodGet, "/v1/nothing-here", nil)
	for _, path := range []string{argsPath(created.ID), argsPath(itMissing), argsPath(created.ID) + "?x=1"} {
		rec := serve(t, off, actorCtx(t, s.fx.TenantID, s.fx.Approver, "admin", ""), http.MethodGet, path, nil)
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknownPath.Body.String() {
			t.Fatalf("pack off %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	// Unauthenticated too: the pack is checked first.
	if rec := serve(t, off, context.Background(), http.MethodGet, argsPath(created.ID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("pack off anonymous = %d", rec.Code)
	}
}

func TestArgumentsUnauthenticated401Forbidden403(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_auth"}, nil)
	wantStatus(t, serve(t, s.handler, context.Background(), http.MethodGet, argsPath(created.ID), nil), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
	for _, role := range []string{"auditor", "reviewer", "adjudicator"} {
		rec := s.getArguments(t, s.handler, s.fx.TenantID, role, created.ID)
		wantStatus(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		if strings.Contains(rec.Body.String(), "rf_auth") {
			t.Fatal("403 carries content")
		}
	}
}

func TestArgumentsQueryParam400(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_q"}, nil)
	for _, q := range []string{"?x=1", "?state=pending", "?cursor=0", "?a"} {
		rec := serve(t, s.handler, actorCtx(t, s.fx.TenantID, s.fx.Approver, "admin", ""), http.MethodGet, argsPath(created.ID)+q, nil)
		wantStatus(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
}

func TestArgumentsIntegrityFailure412(t *testing.T) {
	s := mustStack(t)
	tamper := func(t *testing.T, edit func(inv map[string]any)) {
		t.Helper()
		created := s.createWith(t, map[string]any{"refund_id": "rf_int", "amount_minor": 1}, nil)
		s.objects.mu.Lock()
		raw := s.objects.objects[created.ArgsRef]
		var inv map[string]any
		_ = json.Unmarshal(raw, &inv)
		edit(inv)
		s.objects.objects[created.ArgsRef], _ = json.Marshal(inv)
		s.objects.mu.Unlock()
		rec := s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body["message"] != "arguments_integrity_failed" || strings.Contains(rec.Body.String(), "rf_int") || strings.Contains(rec.Body.String(), "arguments\":{") {
			t.Fatalf("412 body = %s", rec.Body.String())
		}
	}
	t.Run("digest", func(t *testing.T) {
		tamper(t, func(inv map[string]any) {
			inv["arguments"] = map[string]any{"refund_id": "rf_int", "amount_minor": 999999}
		})
	})
	t.Run("tool_version", func(t *testing.T) { tamper(t, func(inv map[string]any) { inv["tool_version"] = 7 }) })
	t.Run("envelope_tenant", func(t *testing.T) {
		tamper(t, func(inv map[string]any) { inv["envelope"].(map[string]any)["tenant_id"] = s.fx.OtherTenantID })
	})
	t.Run("envelope_capability", func(t *testing.T) {
		tamper(t, func(inv map[string]any) { inv["envelope"].(map[string]any)["capability"] = "github.pr.merge" })
	})
	t.Run("undecodable", func(t *testing.T) {
		created := s.createWith(t, map[string]any{"refund_id": "rf_int"}, nil)
		s.objects.mu.Lock()
		s.objects.objects[created.ArgsRef] = []byte(`{"envelope":`)
		s.objects.mu.Unlock()
		wantStatus(t, s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION")
	})
}

// foreignObjects returns every object as owned by another tenant.
type foreignObjects struct {
	inner *memObjects
	owner string
}

func (f foreignObjects) Put(ref object.ObjectRef, body []byte) error { return f.inner.Put(ref, body) }
func (f foreignObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	ref, body, err := f.inner.Get(tenantID, key)
	ref.TenantID = f.owner
	return ref, body, err
}

// labeledObjects reports a classification on every object, as a store that records the label
// hitl writes at create would (the P0 store reports none).
type labeledObjects struct {
	inner *memObjects
	label string
}

func (l labeledObjects) Put(ref object.ObjectRef, body []byte) error { return l.inner.Put(ref, body) }
func (l labeledObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	ref, body, err := l.inner.Get(tenantID, key)
	ref.Classification = l.label
	return ref, body, err
}

// TestArgumentsWithheldForReportedObjectLabel: an empty object label is unreported and
// contributes nothing; a reported one is checked like any envelope value, so "restricted" (not a
// canonical level) withholds as classification_unknown and "confidential" as
// classification_withheld, while a reported "internal" still serves the redacted arguments.
func TestArgumentsWithheldForReportedObjectLabel(t *testing.T) {
	s := mustStack(t)
	created := s.createWith(t, map[string]any{"refund_id": "rf_label", "note": "LABELSENTINEL"}, func(env map[string]any) { env["classification"] = []any{"public"} })
	for label, want := range map[string]string{"restricted": "classification_unknown", "confidential": "classification_withheld", "internal": "", "": ""} {
		h := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithObjects(labeledObjects{inner: s.objects, label: label}))...))
		rec := s.getArguments(t, h, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusOK, "")
		view := decodeArguments(t, rec.Body.Bytes())
		if want == "" {
			if view.State != "redacted" || !strings.Contains(rec.Body.String(), "LABELSENTINEL") {
				t.Fatalf("label %q view = %s", label, rec.Body.String())
			}
			continue
		}
		if view.State != "withheld" || view.WithheldReason == nil || *view.WithheldReason != want || string(view.Arguments) != "null" ||
			strings.Contains(rec.Body.String(), "LABELSENTINEL") {
			t.Fatalf("label %q view = %s", label, rec.Body.String())
		}
	}
}

func TestArgumentsObjectUnavailable503(t *testing.T) {
	s := mustStack(t)
	t.Run("read_error", func(t *testing.T) {
		created := s.createWith(t, map[string]any{"refund_id": "rf_gone"}, nil)
		s.objects.mu.Lock()
		delete(s.objects.objects, created.ArgsRef)
		s.objects.mu.Unlock()
		rec := s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if strings.Contains(rec.Body.String(), "rf_gone") || strings.Contains(rec.Body.String(), "tenants/") {
			t.Fatalf("503 body = %s", rec.Body.String())
		}
	})
	t.Run("tenant_mismatch", func(t *testing.T) {
		created := s.createWith(t, map[string]any{"refund_id": "rf_foreign"}, nil)
		h := NewHandler(NewService(s.app, append(append([]Option{}, s.options...), WithObjects(foreignObjects{inner: s.objects, owner: s.fx.OtherTenantID}))...))
		rec := s.getArguments(t, h, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if strings.Contains(rec.Body.String(), "rf_foreign") {
			t.Fatalf("503 body = %s", rec.Body.String())
		}
	})
}

func TestArgumentsWithheldForConfidential(t *testing.T) {
	s := mustStack(t)
	for _, class := range [][]any{{"confidential"}, {"internal", "secret"}} {
		created := s.createWith(t, map[string]any{"refund_id": "rf_conf", "note": "CONFSENTINEL"}, func(env map[string]any) { env["classification"] = class })
		rec := s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusOK, "")
		view := decodeArguments(t, rec.Body.Bytes())
		if view.State != "withheld" || view.WithheldReason == nil || *view.WithheldReason != "classification_withheld" || string(view.Arguments) != "null" ||
			strings.Contains(rec.Body.String(), "CONFSENTINEL") || strings.Contains(rec.Body.String(), "rf_conf") || view.ArgsSHA256 != created.ArgsSHA256 {
			t.Fatalf("%v view = %s", class, rec.Body.String())
		}
	}
	created := s.createWith(t, map[string]any{"refund_id": "rf_unknown"}, func(env map[string]any) { env["classification"] = []any{"restricted"} })
	if view := decodeArguments(t, s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID).Body.Bytes()); view.WithheldReason == nil || *view.WithheldReason != "classification_unknown" {
		t.Fatalf("unknown label view = %+v", view)
	}
}

func TestArgumentsWithheldForPIILabel(t *testing.T) {
	s := mustStack(t)
	for value, reason := range map[string]string{"pii": "pii_withheld", "retrieved,pii": "pii_withheld", "PII!!": "pii_withheld"} {
		created := s.createWith(t, map[string]any{"refund_id": "rf_pii", "email": "PIISENTINEL@example.com"}, func(env map[string]any) {
			env["labels"].(map[string]any)["taint"] = value
		})
		rec := s.getArguments(t, s.handler, s.fx.TenantID, "admin", created.ID)
		wantStatus(t, rec, http.StatusOK, "")
		view := decodeArguments(t, rec.Body.Bytes())
		if view.State != "withheld" || view.WithheldReason == nil || *view.WithheldReason != reason || string(view.Arguments) != "null" || strings.Contains(rec.Body.String(), "PIISENTINEL") {
			t.Fatalf("taint %q view = %s", value, rec.Body.String())
		}
	}
}

// TestCreateSecretShapedIdentity400NoWrite: a secret-shaped capability or resource type is
// 400 at create with no row, object, audit record or event, and the value is not echoed.
func TestCreateSecretShapedIdentity400NoWrite(t *testing.T) {
	s := mustStack(t)
	for _, tc := range []struct{ field, value string }{
		{"capability", "payments.api_key_live_abc123"}, {"capability", "vault.token.issue"},
		{"resource_type", "password-hunter2"}, {"capability", "payments.sk_" + "live_abcdefghijklmn"},
	} {
		before := s.writeCounts(t)
		s.objects.mu.Lock()
		objects := len(s.objects.objects)
		s.objects.mu.Unlock()
		run := newID(t)
		var body map[string]any
		_ = json.Unmarshal(s.createBody(t, "rf_guard", 1, run), &body)
		env := body["invocation"].(map[string]any)["envelope"].(map[string]any)
		if tc.field == "capability" {
			env["capability"] = tc.value
		} else {
			env["resource"].(map[string]any)["type"] = tc.value
		}
		rec := serve(t, s.handler, filerCtx(t, s.fx.TenantID, s.fx.Requester, "agent-owner", "guard-"+run), http.MethodPost, "/v1/approvals", body)
		wantStatus(t, rec, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		if strings.Contains(rec.Body.String(), tc.value) || strings.Contains(rec.Body.String(), "hunter2") {
			t.Fatalf("400 echoes the value: %s", rec.Body.String())
		}
		s.objects.mu.Lock()
		afterObjects := len(s.objects.objects)
		s.objects.mu.Unlock()
		if after := s.writeCounts(t); after != before || afterObjects != objects {
			t.Fatalf("%s wrote: %v -> %v, objects %d -> %d", tc.value, before, after, objects, afterObjects)
		}
	}
	// The fixture's own capability still creates.
	s.createWith(t, map[string]any{"refund_id": "rf_ok"}, nil)
}
