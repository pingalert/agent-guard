package hitl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/secretscan"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Unit tests that need no database: every check that must deny before the database or
// any side effect is reached (pack, identity, RBAC, idempotency key, presence-checked
// decoding, requester binding), the ErrorV1 mapping, the event payload vocabulary and the
// Tool Gateway client. The database, Temporal and Valkey paths are in
// http_integration_test.go.

const (
	unitTenant    = "01999999-0000-7000-8000-000000000001"
	unitOther     = "01999999-0000-7000-8000-000000000002"
	unitRequester = "01999999-0000-7000-8000-0000000000f7"
	unitApprover  = "01999999-0000-7000-8000-0000000000b0"
	unitRequestID = "01999999-0000-7000-8000-0000000000b9"
)

type nopWorkflows struct{ starts, signals int }

func (n *nopWorkflows) StartApproval(context.Context, string, string, time.Duration) error {
	n.starts++
	return nil
}
func (n *nopWorkflows) SignalApproval(context.Context, string, string, string) error {
	n.signals++
	return nil
}

type nopObjects struct{ puts int }

func (n *nopObjects) Put(object.ObjectRef, []byte) error { n.puts++; return nil }
func (n *nopObjects) Get(string, string) (object.ObjectRef, []byte, error) {
	return object.ObjectRef{}, nil, object.ErrNotFound
}

func unitCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: unitRequestID, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "staging"})
}

func unitServe(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, reader).WithContext(ctx))
	return rec
}

// validCreate is a create body filed by a person (unitCtx): the envelope's principal is the
// caller, typed USER, as create requires of every requester. agentCreate is an agent's.
func validCreate(t *testing.T) map[string]any {
	t.Helper()
	return createFor(t, "PRINCIPAL_TYPE_V1_USER")
}

// agentCreate is validCreate filed by the agent unitRequester (agentCtx).
func agentCreate(t *testing.T) map[string]any {
	t.Helper()
	return createFor(t, "PRINCIPAL_TYPE_V1_AGENT")
}

func createFor(t *testing.T, principalType string) map[string]any {
	t.Helper()
	return map[string]any{
		"invocation": map[string]any{
			"envelope": map[string]any{
				"version": "1", "action_id": "01999999-0000-7000-8000-00000000c501", "tenant_id": unitTenant,
				"principal":        map[string]any{"id": unitRequester, "type": principalType},
				"delegation_chain": []any{map[string]any{"id": unitApprover, "type": "PRINCIPAL_TYPE_V1_USER"}},
				"purpose":          "support.refund", "capability": "payments.refund.execute",
				"resource":    map[string]any{"type": "refund", "id": "01999999-0000-7000-8000-00000000d501"},
				"environment": "staging", "classification": []any{"internal"},
				"labels":          map[string]any{"team": "support", "agent_run_id": "01999999-0000-7000-8000-00000000e501"},
				"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0},
				"policy":          map[string]any{"bundle_id": "platform-authz", "version": "platform-authz-v1", "digest": "sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6"},
				"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
				"occurred_at":     "2026-09-30T12:00:00Z",
				"idempotency_key": "refund-rf-1001",
			},
			"tool_version": 1,
			"arguments":    map[string]any{"refund_id": "rf_1001", "amount_minor": 4200},
		},
		"risk_score":     85,
		"risk_breakdown": []any{map[string]any{"factor": "base_risk", "points": 12}},
	}
}

func encode(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func unitHandler(on bool) (http.Handler, *nopWorkflows, *nopObjects) {
	workflows, objects := &nopWorkflows{}, &nopObjects{}
	svc := NewService(nil, WithPack(func(context.Context) bool { return on }), WithWorkflows(workflows), WithObjects(objects))
	return NewHandler(svc), workflows, objects
}

// TestPackOffIs404: with agp.identity or exec.temporal off, every approval path is the
// same 404 as an unknown path, before identity is even checked.
func TestPackOffIs404(t *testing.T) {
	h, workflows, objects := unitHandler(false)
	ctx := unitCtx(t, unitTenant, unitApprover, "admin", "k-1")
	want := unitServe(t, h, ctx, http.MethodGet, "/v1/unknown", "")
	for _, probe := range [][2]string{{"GET", "/v1/approvals"}, {"POST", "/v1/approvals"}, {"GET", "/v1/approvals/" + unitRequestID},
		{"POST", "/v1/approvals/" + unitRequestID + "/approve"}, {"POST", "/v1/approvals/" + unitRequestID + "/deny"}} {
		for _, c := range []context.Context{ctx, context.Background()} {
			got := unitServe(t, h, c, probe[0], probe[1], encode(t, validCreate(t)))
			if got.Code != 404 || !strings.Contains(got.Body.String(), "ERROR_CODE_V1_NOT_FOUND") || got.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%v: %d %s", probe, got.Code, got.Body.String())
			}
		}
	}
	if want.Code != 404 || workflows.starts+objects.puts != 0 {
		t.Fatal("pack off reached a side effect")
	}
}

// TestCreateDeniesBeforeSideEffects: identity, RBAC, key and presence-checked decoding
// all fail before the ObjectStore, the database or Temporal is touched. A body that passes
// every check reaches the database (nil here, so 503) — proving the checks are not
// bypassed by construction.
func TestCreateDeniesBeforeSideEffects(t *testing.T) {
	h, workflows, objects := unitHandler(true)
	good := encode(t, validCreate(t))
	mutate := func(fn func(map[string]any)) string {
		body := validCreate(t)
		fn(body)
		return encode(t, body)
	}
	inv := func(body map[string]any) map[string]any { return body["invocation"].(map[string]any) }
	env := func(body map[string]any) map[string]any { return inv(body)["envelope"].(map[string]any) }
	requester := unitCtx(t, unitTenant, unitRequester, "agent-owner", "req-create-1")
	cases := []struct {
		name   string
		ctx    context.Context
		body   string
		status int
	}{
		{"no tenant", context.Background(), good, 401},
		{"no actor", func() context.Context { c, _ := tenancy.WithTenant(context.Background(), unitTenant); return c }(), good, 401},
		{"role without agent.manage", unitCtx(t, unitTenant, unitRequester, "reviewer", "req-1"), good, 403},
		{"key names a credential", unitCtx(t, unitTenant, unitRequester, "agent-owner", "my-token-1"), good, 400},
		{"key in the reserved hitl- space", unitCtx(t, unitTenant, unitRequester, "agent-owner", "hitl-issue:x"), good, 400},
		{"missing invocation", requester, mutate(func(b map[string]any) { delete(b, "invocation") }), 400},
		{"null risk_score", requester, mutate(func(b map[string]any) { b["risk_score"] = nil }), 400},
		{"missing risk_breakdown", requester, mutate(func(b map[string]any) { delete(b, "risk_breakdown") }), 400},
		{"maker-checker change field", requester, mutate(func(b map[string]any) { b["change_request"] = map[string]any{"checker": unitApprover} }), 400},
		{"kind field", requester, mutate(func(b map[string]any) { b["kind"] = "change_request" }), 400},
		{"unknown invocation field", requester, mutate(func(b map[string]any) { inv(b)["approved"] = true }), 400},
		{"trailing data", requester, good + "{}", 400},
		{"not json", requester, "{", 400},
		{"dry run", requester, mutate(func(b map[string]any) { inv(b)["dry_run"] = true }), 400},
		{"tool version 0", requester, mutate(func(b map[string]any) { inv(b)["tool_version"] = 0 }), 400},
		{"arguments not an object", requester, mutate(func(b map[string]any) { inv(b)["arguments"] = []any{1} }), 400},
		{"null arguments", requester, mutate(func(b map[string]any) { inv(b)["arguments"] = nil }), 400},
		{"duplicate argument key", requester, strings.Replace(good, `"amount_minor":4200`, `"amount_minor":4200,"amount_minor":1`, 1), 400},
		{"envelope of another tenant", requester, mutate(func(b map[string]any) { env(b)["tenant_id"] = unitOther }), 400},
		{"envelope invalid", requester, mutate(func(b map[string]any) { delete(env(b), "trace") }), 400},
		{"no agent run", requester, mutate(func(b map[string]any) { env(b)["labels"] = map[string]any{"team": "support"} }), 400},
		{"malformed agent run", requester, mutate(func(b map[string]any) { env(b)["labels"] = map[string]any{"agent_run_id": "run-1"} }), 400},
		{"airgap environment", requester, mutate(func(b map[string]any) { env(b)["environment"] = "airgap" }), 400},
		{"risk score above 100", requester, mutate(func(b map[string]any) { b["risk_score"] = 101 }), 400},
		{"negative risk score", requester, mutate(func(b map[string]any) { b["risk_score"] = -1 }), 400},
		{"fractional risk score", requester, mutate(func(b map[string]any) { b["risk_score"] = 85.5 }), 400},
		{"bad factor name", requester, mutate(func(b map[string]any) {
			b["risk_breakdown"] = []any{map[string]any{"factor": "Base Risk", "points": 1}}
		}), 400},
		{"too many factors", requester, mutate(func(b map[string]any) {
			var many []any
			for i := 0; i < maxBreakdownFactors+1; i++ {
				many = append(many, map[string]any{"factor": "f", "points": 1})
			}
			b["risk_breakdown"] = many
		}), 400},
		{"someone else's refused call", unitCtx(t, unitTenant, unitApprover, "admin", "req-2"), good, 403},
		// review F1: a person cannot file an AGENT-typed (or SERVICE-typed) envelope for
		// their own id, whatever role they hold.
		{"own id typed as an agent", requester, encode(t, agentCreate(t)), 403},
		{"own id typed as an agent, admin", unitCtx(t, unitTenant, unitRequester, "admin", "req-3"), encode(t, agentCreate(t)), 403},
		{"own id typed as a service", requester, encode(t, createFor(t, "PRINCIPAL_TYPE_V1_SERVICE")), 403},
		{"valid body reaches the database", requester, good, 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := unitServe(t, h, tc.ctx, http.MethodPost, "/v1/approvals", tc.body)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["request_id"] == "" || body["details"] == nil {
				t.Fatalf("not an ErrorV1: %s", rec.Body.String())
			}
		})
	}
	if workflows.starts != 0 || objects.puts != 0 {
		t.Fatalf("a refused create started %d workflows and stored %d objects", workflows.starts, objects.puts)
	}
}

// TestDecisionAndListInputs: approve/deny accept only an empty body, {} or a {"reason": text}; the inbox
// accepts only an optional known state filter.
func TestDecisionAndListInputs(t *testing.T) {
	h, workflows, _ := unitHandler(true)
	ctx := unitCtx(t, unitTenant, unitApprover, "admin", "req-3")
	for _, body := range []string{`{"note":"x"}`, `{"reason":5}`, `{"reason":"a","reason2":"b"}`, `[]`, `null`, `"x"`, `{"reason":"` + strings.Repeat("y", MaxDecisionReason+1) + `"}`} {
		for _, action := range []string{"approve", "deny"} {
			if rec := unitServe(t, h, ctx, http.MethodPost, "/v1/approvals/"+unitRequestID+"/"+action, body); rec.Code != 400 {
				t.Fatalf("%s with %s: %d", action, body, rec.Code)
			}
		}
	}
	for _, query := range []string{"?state=bogus", "?state=", "?x=1", "?state=pending&state=denied", "?state=pending&x=1"} {
		if rec := unitServe(t, h, ctx, http.MethodGet, "/v1/approvals"+query, ""); rec.Code != 400 {
			t.Fatalf("list %s: %d", query, rec.Code)
		}
	}
	if rec := unitServe(t, h, unitCtx(t, unitTenant, unitApprover, "auditor", "req-4"), http.MethodPost, "/v1/approvals/"+unitRequestID+"/approve", ""); rec.Code != 403 {
		t.Fatalf("auditor approve: %d", rec.Code)
	}
	if workflows.signals != 0 {
		t.Fatal("a refused decision signalled the workflow")
	}
}

func TestStatusOfMapsErrors(t *testing.T) {
	for err, want := range map[error]int{ErrInvalid: 400, ErrUnauthenticated: 401, ErrForbidden: 403, ErrNotFound: 404, ErrConflict: 409,
		ErrPrecondition: 412, ErrUnavailable: 503, errors.New("pq: boom"): 503} {
		if got, _ := StatusOf(err); got != want {
			t.Fatalf("StatusOf(%v) = %d, want %d", err, got, want)
		}
	}
}

// payloadKeyGuard mirrors the P0 audit_crypto.payload_safe key rules (migrations/0003).
var payloadKeyGuard = regexp.MustCompile(`(?i)(bearer\s|gh[pousr]_|github_pat_|sk[_-](live[_-])?|AKIA[0-9A-Z]{16}|-----BEGIN|authorization|cookie|secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|tenant[_-]?id)`)

// TestEventPayloadsAreAuditSafe: every key and fixed value this package writes into
// audit and event payloads passes the P0 guards (no UUIDs, no credential-like keys such
// as token_* or risk_*), so no transition can 503 on the audit trigger.
func TestEventPayloadsAreAuditSafe(t *testing.T) {
	r := ApprovalRequest{State: StateApproved, Capability: "payments.refund.execute", ToolVersion: 1, Environment: "staging",
		Resource: Resource{Type: "refund"}, ArgsSHA256: strings.Repeat("a", 64), ExpiresAt: time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC),
		TokenState: TokenConsumed, ResumeState: ResumeResumed}
	data := requestData(r)
	for key, value := range map[string]string{"request_sha256": strings.Repeat("b", 64), "reported_score": "85", "recomputed_score": "79", "reason": denyReason,
		"outcome": ResumeFailed, "gateway_status": "403", "envelope_sha256": strings.Repeat("c", 64)} {
		data[key] = value
	}
	generic := map[string]any{}
	for key, value := range data {
		if payloadKeyGuard.MatchString(key) {
			t.Fatalf("payload key %q is rejected by the P0 guard", key)
		}
		generic[key] = value
	}
	if err := audit.ScanSecrets(generic); err != nil {
		t.Fatalf("payload fails the audit scanner: %v", err)
	}
	for _, name := range []string{EventRequested, EventApproved, EventPolicyDenied, EventExpired, EventIssued, EventResumed,
		"agp.approval.request", "agp.approval.approve", "agp.approval.deny", "agp.approval.expire", "agp.approval.issue", "agp.approval.resume"} {
		if payloadKeyGuard.MatchString(name) || strings.Contains(name, "_") {
			t.Fatalf("event/action name %q trips the guards", name)
		}
	}
	if EventPolicyDenied != "policy.denied" {
		t.Fatal("the deny event is policy.denied")
	}
}

// TestHTTPGatewayClient: the resume client posts the invocation to the fixed invoke URL
// with the token only in TokenHeader and the workload credentials; configuration that
// could be redirected (user info, query, fragment, other paths, no credentials) is refused.
func TestHTTPGatewayClient(t *testing.T) {
	var gotToken, gotAuth, gotBody, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotToken, gotAuth, gotBody, gotPath = r.Header.Get(TokenHeader), r.Header.Get("Authorization"), string(raw), r.URL.Path
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	auth := func(r *http.Request) error { r.Header.Set("Authorization", "workload-proof"); return nil }
	for _, bad := range []string{"ftp://h/v1/tool-gateway/invoke", "http://user:pw@h/v1/tool-gateway/invoke", server.URL + "/v1/tool-gateway/invoke?x=1",
		server.URL + "/v1/tool-gateway/invoke#f", server.URL + "/v1/other", "/v1/tool-gateway/invoke"} {
		if _, err := NewHTTPGateway(bad, nil, auth); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := NewHTTPGateway(server.URL+"/v1/tool-gateway/invoke", nil, nil); err == nil {
		t.Fatal("accepted a gateway client without credentials")
	}
	gw, err := NewHTTPGateway(server.URL+"/v1/tool-gateway/invoke", nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	status, err := gw.Invoke(context.Background(), unitTenant, []byte(`{"x":1}`), "hitl1.a.b")
	if err != nil || status != 403 || gotToken != "hitl1.a.b" || gotAuth != "workload-proof" || gotBody != `{"x":1}` || gotPath != "/v1/tool-gateway/invoke" {
		t.Fatalf("status=%d err=%v token=%q auth=%q body=%q path=%q", status, err, gotToken, gotAuth, gotBody, gotPath)
	}
	if TokenHeader != "X-Ent-Hitl-Capability-Token" {
		t.Fatalf("header drifted from internal/exec/toolgw ApprovalTokenHeader: %q", TokenHeader)
	}
}

// TestWorkflowActivitiesFailClosed: activities refuse a malformed tenant and, without
// their dependencies, never mint or resume.
func TestWorkflowActivitiesFailClosed(t *testing.T) {
	acts := WorkflowActivities{Service: NewService(nil)}
	if _, err := acts.ApprovalState(context.Background(), "not-a-tenant", unitRequestID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("state with bad tenant: %v", err)
	}
	if _, err := acts.ExpireApproval(context.Background(), unitTenant, unitRequestID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expire without a database: %v", err)
	}
	if out, err := acts.ResumeApproval(context.Background(), unitTenant, unitRequestID); !errors.Is(err, ErrUnavailable) || out != "" {
		t.Fatalf("resume without tokens/gateway: %q %v", out, err)
	}
}

// TestWorkflowKeysAreFreshAndUnguessable (F28): every workflow transition key is
// hitl-<op>: plus 128 fresh random bits, never a value computable from the approval id,
// and it passes the outbox and Tool Gateway key guards.
func TestWorkflowKeysAreFreshAndUnguessable(t *testing.T) {
	seen := map[string]bool{}
	for _, op := range []string{"state", "expire", "issue", "resume", "call", "call"} {
		key, err := workflowKey(op)
		if err != nil {
			t.Fatal(err)
		}
		nonce, ok := strings.CutPrefix(key, "hitl-"+op+":")
		if !ok || len(nonce) != 32 || strings.Trim(nonce, "0123456789abcdef") != "" {
			t.Fatalf("key %q: want hitl-%s:<32 hex>", key, op)
		}
		if seen[key] || !safeKey.MatchString(key) || keyLeak.MatchString(key) {
			t.Fatalf("key %q reused or rejected by the key guards", key)
		}
		seen[key] = true
	}
}

// TestRequestHashBindsPrincipal: the stored request hash a caller key is
// checked against covers the principal, the operation and the body, so the same key from
// another principal never matches (409) while the owner's true replay does.
func TestRequestHashBindsPrincipal(t *testing.T) {
	const a, b, id = "01999999-0000-7000-8000-0000000000b0", "01999999-0000-7000-8000-0000000000b1", "01999999-0000-7000-8000-00000000aaaa"
	base := requestHash(DecisionApprove, a, id)
	if len(base) != 64 || base != requestHash(DecisionApprove, a, id) || base != requestHash(DecisionApprove, strings.ToUpper(a), id) {
		t.Fatalf("hash not stable for one principal: %s", base)
	}
	for name, other := range map[string]string{
		"principal": requestHash(DecisionApprove, b, id),
		"operation": requestHash(DecisionDeny, a, id),
		"body":      requestHash(DecisionApprove, a, b),
		"empty":     requestHash(DecisionApprove, "", id),
	} {
		if other == base {
			t.Fatalf("%s change kept the hash", name)
		}
	}
}

// TestTwoApproverDecision: a high-consequence call needs at least
// two distinct approvers, neither the requester nor the agent owner; duplicates and empty IDs
// never count, and the call digest binds tenant, run, capability, version and arguments.
func TestTwoApproverDecision(t *testing.T) {
	const (
		requester = "01900000-0000-7000-8000-00000000b001"
		owner     = "01900000-0000-7000-8000-00000000b002"
		alice     = "01900000-0000-7000-8000-00000000b003"
		bob       = "01900000-0000-7000-8000-00000000b004"
	)
	t.Run("excluded_principals", func(t *testing.T) {
		for _, c := range []struct {
			approvers []string
			want      int
		}{
			{[]string{alice, bob}, 2},
			{[]string{alice, requester}, 1},
			{[]string{alice, owner}, 1},
			{[]string{requester, owner}, 0},
			{[]string{alice, strings.ToUpper(alice)}, 1},
			{[]string{alice, ""}, 1},
			{[]string{strings.ToUpper(requester), bob}, 1},
		} {
			if got := qualifyingApprovers(requester, []string{owner}, c.approvers); got != c.want {
				t.Fatalf("%v: %d qualifying, want %d", c.approvers, got, c.want)
			}
		}
		if MinMakerCheckerApprovers != 2 {
			t.Fatalf("MinMakerCheckerApprovers = %d", MinMakerCheckerApprovers)
		}
	})
	t.Run("call_digest_binds_every_field", func(t *testing.T) {
		const tenant, run = "01900000-0000-7000-8000-00000000b0a1", "01900000-0000-7000-8000-00000000b0a2"
		base := CallDigest(tenant, run, "refunds.issue", 1, strings.Repeat("a", 64))
		for _, other := range []string{
			CallDigest("01900000-0000-7000-8000-00000000b0a3", run, "refunds.issue", 1, strings.Repeat("a", 64)),
			CallDigest(tenant, "01900000-0000-7000-8000-00000000b0a3", "refunds.issue", 1, strings.Repeat("a", 64)),
			CallDigest(tenant, run, "refunds.void", 1, strings.Repeat("a", 64)),
			CallDigest(tenant, run, "refunds.issue", 2, strings.Repeat("a", 64)),
			CallDigest(tenant, run, "refunds.issue", 1, strings.Repeat("b", 64)),
		} {
			if other == base {
				t.Fatal("call digest ignores a bound field")
			}
		}
		if CallDigest(strings.ToUpper(tenant), strings.ToUpper(run), "refunds.issue", 1, strings.Repeat("a", 64)) != base || len(base) != 64 {
			t.Fatal("call digest is not canonical")
		}
	})
	t.Run("lookup_fails_closed_without_database", func(t *testing.T) {
		const tenant, run = "01900000-0000-7000-8000-00000000b0a1", "01900000-0000-7000-8000-00000000b0a2"
		d := CallDigest(tenant, run, "refunds.issue", 1, strings.Repeat("a", 64))
		var nilLookup *MakerCheckerLookup
		for _, got := range []string{
			nilLookup.Decision(context.Background(), tenant, d, run, "refunds.issue", 1, strings.Repeat("a", 64), time.Now()),
			NewMakerCheckerLookup(nil).Decision(context.Background(), tenant, d, run, "refunds.issue", 1, strings.Repeat("a", 64), time.Now()),
			// A digest that does not match the call it claims is absent before any read.
			(&MakerCheckerLookup{}).Decision(context.Background(), tenant, strings.Repeat("0", 64), run, "refunds.issue", 1, strings.Repeat("a", 64), time.Now()),
		} {
			if got != MakerCheckerAbsent {
				t.Fatalf("decision %q, want absent", got)
			}
		}
	})
}

func TestValidDecisionReason(t *testing.T) {
	for reason, want := range map[string]bool{
		"": true, "Refund exceeds the limit.": true, "café — ok": true, strings.Repeat("y", MaxDecisionReason): true,
		strings.Repeat("y", MaxDecisionReason+1): false, "a\nb": false, "a\x00b": false, "bad\xffutf8": false,
	} {
		if got := validDecisionReason(reason); got != want {
			t.Fatalf("%q: %v", reason, got)
		}
	}
}

// The free-text decision reason enters the audit payload and the outbox event only after the
// credential redaction the approval arguments use.
func TestRedactedReason(t *testing.T) {
	const key = "password=hunter2hunter2"
	got := redactedReason("Refund exceeds the limit; ticket said " + key + " ok")
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "Refund exceeds the limit") || !strings.Contains(got, secretscan.Redacted) {
		t.Fatalf("not redacted: %q", got)
	}
	if plain := "Refund exceeds the limit."; redactedReason(plain) != plain {
		t.Fatalf("plain text changed: %q", redactedReason(plain))
	}
}
