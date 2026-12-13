package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/webhook"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// The mock tools server against the webhook executor's own signing code: requests are
// signed with webhook.SignRequest, and the last test drives the real webhook.Executor
// behind a real toolgw.Gateway, so a change of the HMAC contract on either side fails here.
// Keys are generated per test.

const (
	testTenant    = "01999999-0000-7000-8000-000000000d01"
	testPrincipal = "01999999-0000-7000-8000-000000000d02"
	testAction    = "01999999-0000-7000-8000-000000000d03"
	testResource  = "01999999-0000-7000-8000-000000000d04"
)

func fakeKey(t testing.TB) []byte {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return []byte("FAKE-TEST-ONLY-" + hex.EncodeToString(buf))
}

func nonce(t testing.TB) string {
	t.Helper()
	n, err := webhook.NewNonce(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// callbackBody is the document the webhook executor sends (webhook.callbackBody).
func callbackBody(t testing.TB, capability string, arguments any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"version": "1", "tenant_id": testTenant, "action_id": testAction, "request_id": "01999999-0000-7000-8000-000000000d05",
		"idempotency_key": "demo-tools-test", "capability": capability, "tool_version": 1, "environment": "local",
		"arguments":  arguments,
		"credential": map[string]any{"type": "stub", "value": "stub-credential-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signed builds a callback request signed by the webhook package with key at ts.
func signed(t testing.TB, key []byte, ts time.Time, body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if err := webhook.SignRequest(req.Header, key, ts, nonce(t), body); err != nil {
		t.Fatal(err)
	}
	return req
}

func do(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decode(t testing.TB, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, rec.Body.String())
	}
	return out
}

// TestHeaderContractMatchesTheExecutor pins this server's copy of the header names and
// limits to the webhook package's.
func TestHeaderContractMatchesTheExecutor(t *testing.T) {
	if headerTimestamp != webhook.HeaderTimestamp || headerNonce != webhook.HeaderNonce || headerSignature != webhook.HeaderSignature {
		t.Fatal("signing header names differ from the webhook executor's")
	}
	if minKeyBytes != webhook.MinKeyBytes || replayWindow != webhook.DefaultReplayWindow {
		t.Fatal("key length or replay window differs from the webhook executor's")
	}
}

// TestSignatureVerification: a callback signed as the executor signs it is answered; a
// missing, malformed, stale, replayed, tampered or wrongly keyed one is 401 with no output.
func TestSignatureVerification(t *testing.T) {
	key := fakeKey(t)
	now := time.Now().Truncate(time.Second) // the timestamp header has whole seconds
	handler := newHandler(key, func() time.Time { return now })
	body := callbackBody(t, "kb.search", map[string]any{"query": "reset password"})

	good := signed(t, key, now, body)
	rec := do(handler, good)
	if rec.Code != http.StatusOK {
		t.Fatalf("correctly signed callback = %d %s, want 200", rec.Code, rec.Body.String())
	}
	// The edges of the five-minute window are accepted.
	for _, ts := range []time.Time{now.Add(-replayWindow), now.Add(replayWindow)} {
		if rec = do(handler, signed(t, key, ts, body)); rec.Code != http.StatusOK {
			t.Fatalf("callback signed at the window edge = %d", rec.Code)
		}
	}

	mutate := func(fn func(r *http.Request)) *http.Request {
		req := signed(t, key, now, body)
		fn(req)
		return req
	}
	withBody := func(req *http.Request, replacement []byte) *http.Request {
		out := httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(replacement))
		out.Header = req.Header.Clone()
		return out
	}
	tampered := bytes.Replace(body, []byte("reset password"), []byte("reset passw0rd"), 1)
	otherCapability := callbackBody(t, "billing.lookup", map[string]any{"customer_id": "cus_1"})
	replay := signed(t, key, now, body)
	if rec = do(handler, replay); rec.Code != http.StatusOK {
		t.Fatalf("first use of the replay fixture = %d", rec.Code)
	}

	cases := map[string]*http.Request{
		"unsigned":          httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(body)),
		"wrong_key":         signed(t, fakeKey(t), now, body),
		"key_prefix_only":   signed(t, key[:minKeyBytes], now, body),
		"tampered_body":     withBody(signed(t, key, now, body), tampered),
		"swapped_body":      withBody(signed(t, key, now, body), otherCapability),
		"empty_body":        withBody(signed(t, key, now, body), nil),
		"missing_timestamp": mutate(func(r *http.Request) { r.Header.Del(headerTimestamp) }),
		"missing_nonce":     mutate(func(r *http.Request) { r.Header.Del(headerNonce) }),
		"missing_signature": mutate(func(r *http.Request) { r.Header.Del(headerSignature) }),
		"empty_signature":   mutate(func(r *http.Request) { r.Header.Set(headerSignature, "") }),
		"changed_timestamp": mutate(func(r *http.Request) { r.Header.Set(headerTimestamp, "1") }),
		"changed_nonce":     mutate(func(r *http.Request) { r.Header.Set(headerNonce, strings.Repeat("0", 32)) }),
		"signature_no_version": mutate(func(r *http.Request) {
			r.Header.Set(headerSignature, strings.TrimPrefix(r.Header.Get(headerSignature), "v1="))
		}),
		"signature_v2": mutate(func(r *http.Request) {
			r.Header.Set(headerSignature, "v2="+strings.TrimPrefix(r.Header.Get(headerSignature), "v1="))
		}),
		"signature_uppercase": mutate(func(r *http.Request) {
			r.Header.Set(headerSignature, "v1="+strings.ToUpper(strings.TrimPrefix(r.Header.Get(headerSignature), "v1=")))
		}),
		"signature_zero":       mutate(func(r *http.Request) { r.Header.Set(headerSignature, "v1="+strings.Repeat("0", 64)) }),
		"signature_truncated":  mutate(func(r *http.Request) { r.Header.Set(headerSignature, r.Header.Get(headerSignature)[:40]) }),
		"duplicated_signature": mutate(func(r *http.Request) { r.Header.Add(headerSignature, r.Header.Get(headerSignature)) }),
		"duplicated_timestamp": mutate(func(r *http.Request) { r.Header.Add(headerTimestamp, r.Header.Get(headerTimestamp)) }),
		"nonce_uppercase":      mutate(func(r *http.Request) { r.Header.Set(headerNonce, strings.ToUpper(r.Header.Get(headerNonce))) }),
		"stale":                signed(t, key, now.Add(-replayWindow-time.Second), body),
		"future":               signed(t, key, now.Add(replayWindow+time.Second), body),
		"replayed":             withBody(replay, body),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			rec := do(handler, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d %s, want 401", rec.Code, rec.Body.String())
			}
			out := decode(t, rec)
			if out["code"] != "ERROR_CODE_V1_UNAUTHENTICATED" || strings.Contains(rec.Body.String(), "results") {
				t.Fatalf("a refused callback produced output: %s", rec.Body.String())
			}
		})
	}

	// A refused request does not burn a nonce: the same nonce signed correctly afterwards works.
	n := nonce(t)
	forged := httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(body))
	if err := webhook.SignRequest(forged.Header, fakeKey(t), now, n, body); err != nil {
		t.Fatal(err)
	}
	if rec = do(handler, forged); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged = %d", rec.Code)
	}
	legit := httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(body))
	if err := webhook.SignRequest(legit.Header, key, now, n, body); err != nil {
		t.Fatal(err)
	}
	if rec = do(handler, legit); rec.Code != http.StatusOK {
		t.Fatalf("legitimate use of a nonce a forger tried first = %d", rec.Code)
	}
}

// TestCapabilityOutputs: each capability's deterministic output, exactly.
func TestCapabilityOutputs(t *testing.T) {
	key := fakeKey(t)
	handler := newHandler(key, time.Now)
	call := func(capability string, arguments any) *httptest.ResponseRecorder {
		return do(handler, signed(t, key, time.Now(), callbackBody(t, capability, arguments)))
	}
	exact := func(t *testing.T, rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("content type = %q", ct)
		}
		var got, expected any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(want), &expected); err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(expected)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Fatalf("output\n got %s\nwant %s", gotJSON, wantJSON)
		}
	}

	t.Run("kb.search", func(t *testing.T) {
		rec := call("kb.search", map[string]any{"query": "  Reset   my Password! "})
		exact(t, rec, `{"results":[
			{"title":"Overview: Reset my Password!","snippet":"What \"Reset my Password!\" covers and when it applies. Demo knowledge base article 1 of 3.","url":"https://kb.example.com/articles/reset-my-password-overview"},
			{"title":"How to: Reset my Password!","snippet":"Step-by-step instructions for \"Reset my Password!\". Demo knowledge base article 2 of 3.","url":"https://kb.example.com/articles/reset-my-password-how-to"},
			{"title":"Troubleshooting: Reset my Password!","snippet":"Common problems with \"Reset my Password!\" and how to resolve them. Demo knowledge base article 3 of 3.","url":"https://kb.example.com/articles/reset-my-password-troubleshooting"}
		]}`)
		// The same query gives the same output; a query with no usable slug still answers.
		if again := call("kb.search", map[string]any{"query": "  Reset   my Password! "}); again.Body.String() != rec.Body.String() {
			t.Fatal("kb.search is not deterministic")
		}
		var out struct {
			Results []searchResult `json:"results"`
		}
		if err := json.Unmarshal(call("kb.search", map[string]any{"query": "???"}).Body.Bytes(), &out); err != nil || len(out.Results) != 3 ||
			out.Results[0].URL != "https://kb.example.com/articles/article-overview" {
			t.Fatalf("symbol-only query: %+v %v", out, err)
		}
	})

	t.Run("repo.read_file", func(t *testing.T) {
		exact(t, call("repo.read_file", map[string]any{"path": "README.md"}),
			`{"path":"README.md","content":"# Demo service\n\nA small service used by the agent-guard local demo.\n"}`)
		exact(t, call("repo.read_file", map[string]any{"path": "src/app.py"}),
			`{"path":"src/app.py","content":"def handler(event):\n    return {\"status\": \"ok\", \"echo\": event}\n"}`)
		// A path outside the fixed set, including one that looks like a real file here, is
		// a placeholder: nothing is read from disk.
		exact(t, call("repo.read_file", map[string]any{"path": "internal/unknown.go"}),
			`{"path":"internal/unknown.go","content":"# internal/unknown.go\n\nDemo placeholder content for this path.\n"}`)
		for _, path := range []string{"main.go", "/etc/passwd", "../../go.mod"} {
			exact(t, call("repo.read_file", map[string]any{"path": path}),
				`{"path":`+mustJSON(t, path)+`,"content":`+mustJSON(t, "# "+path+"\n\nDemo placeholder content for this path.\n")+`}`)
		}
	})

	t.Run("billing.lookup", func(t *testing.T) {
		rec := call("billing.lookup", map[string]any{"customer_id": "cus_acme_001"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		out := decode(t, rec)
		if len(out) != 4 || out["customer_id"] != "cus_acme_001" {
			t.Fatalf("output = %v", out)
		}
		plan, _ := out["plan"].(string)
		balance, isNumber := out["balance_micros"].(float64)
		invoice, _ := out["last_invoice"].(string)
		knownPlan := false
		for _, p := range billingPlans {
			knownPlan = knownPlan || p == plan
		}
		if !knownPlan || !isNumber || balance < 0 || balance >= 500_000_000 || int64(balance)%10_000 != 0 ||
			len(invoice) != len("INV-2026-0000") || !strings.HasPrefix(invoice, "INV-2026-") {
			t.Fatalf("output = %v", out)
		}
		// Derived from the customer id alone: the same id gives the same account, the seeded
		// tool's argument name (account) is accepted, and another id gives another account.
		if again := call("billing.lookup", map[string]any{"customer_id": "cus_acme_001"}); again.Body.String() != rec.Body.String() {
			t.Fatal("billing.lookup is not deterministic")
		}
		if byAccount := call("billing.lookup", map[string]any{"account": "cus_acme_001"}); byAccount.Body.String() != rec.Body.String() {
			t.Fatal("the account argument gives a different answer from customer_id")
		}
		distinct := map[string]bool{rec.Body.String(): true}
		for _, id := range []string{"cus_acme_002", "cus_globex_001", "cus_initech_007"} {
			other := call("billing.lookup", map[string]any{"customer_id": id})
			if decode(t, other)["customer_id"] != id {
				t.Fatalf("customer id not echoed for %s", id)
			}
			distinct[strings.Replace(other.Body.String(), id, "", 1)] = true
		}
		if len(distinct) < 3 {
			t.Fatal("different customers share one made-up account")
		}
	})

	t.Run("unknown_capability_404", func(t *testing.T) {
		for _, capability := range []string{"crm.export", "payments.refund.execute", "repo.post_review_comment", "kb.search.v2", "KB.SEARCH", ""} {
			rec := call(capability, map[string]any{"query": "x"})
			if rec.Code != http.StatusNotFound || decode(t, rec)["code"] != "ERROR_CODE_V1_NOT_FOUND" {
				t.Fatalf("capability %q = %d %s, want 404", capability, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("invalid_arguments_400", func(t *testing.T) {
		for name, tc := range map[string]struct {
			capability string
			arguments  any
		}{
			"kb_no_query":      {"kb.search", map[string]any{}},
			"kb_blank_query":   {"kb.search", map[string]any{"query": "   "}},
			"kb_number_query":  {"kb.search", map[string]any{"query": 7}},
			"kb_long_query":    {"kb.search", map[string]any{"query": strings.Repeat("q", maxArgumentLen+1)}},
			"repo_no_path":     {"repo.read_file", map[string]any{"file": "README.md"}},
			"billing_no_id":    {"billing.lookup", map[string]any{"customer": "cus_1"}},
			"arguments_string": {"kb.search", "query"},
			"arguments_null":   {"kb.search", nil},
		} {
			if rec := call(tc.capability, tc.arguments); rec.Code != http.StatusBadRequest {
				t.Fatalf("%s = %d %s, want 400", name, rec.Code, rec.Body.String())
			}
		}
		// A signed body that is not a JSON document.
		if rec := do(handler, signed(t, key, time.Now(), []byte("not json"))); rec.Code != http.StatusBadRequest {
			t.Fatalf("non-JSON signed body = %d, want 400", rec.Code)
		}
	})
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestRoutes: only GET /healthz and POST /v1/execute exist; an oversized body is refused
// before verification.
func TestRoutes(t *testing.T) {
	key := fakeKey(t)
	handler := newHandler(key, time.Now)
	if rec := do(handler, httptest.NewRequest(http.MethodGet, "/healthz", nil)); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("GET /healthz = %d %q", rec.Code, rec.Body.String())
	}
	body := callbackBody(t, "kb.search", map[string]any{"query": "x"})
	for name, req := range map[string]*http.Request{
		"post_healthz":  httptest.NewRequest(http.MethodPost, "/healthz", nil),
		"get_execute":   httptest.NewRequest(http.MethodGet, "/v1/execute", nil),
		"put_execute":   httptest.NewRequest(http.MethodPut, "/v1/execute", bytes.NewReader(body)),
		"root":          httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)),
		"other_path":    httptest.NewRequest(http.MethodPost, "/v1/execute/kb.search", bytes.NewReader(body)),
		"metrics":       httptest.NewRequest(http.MethodGet, "/metrics", nil),
		"gateway_route": httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(body)),
	} {
		if rec := do(handler, req); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s = %d, want 404 or 405", name, rec.Code)
		}
	}
	huge := bytes.Repeat([]byte("a"), maxBodyBytes+1)
	if rec := do(handler, signed(t, key, time.Now(), huge)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", rec.Code)
	}
}

// TestLoadConfig: the address default, and a signing key file that must exist and hold at
// least 32 bytes; errors name the variable and never the key.
func TestLoadConfig(t *testing.T) {
	key := fakeKey(t)
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	addr, got, err := loadConfig(env(map[string]string{envSigningKeyFile: write("key", append(append([]byte("  "), key...), '\n'))}))
	if err != nil || addr != "0.0.0.0:8444" || !bytes.Equal(got, key) {
		t.Fatalf("default config: addr=%q err=%v key trimmed=%v", addr, err, bytes.Equal(got, key))
	}
	if addr, _, err = loadConfig(env(map[string]string{envAddr: "127.0.0.1:9444", envSigningKeyFile: write("key2", key)})); err != nil || addr != "127.0.0.1:9444" {
		t.Fatalf("explicit address: %q %v", addr, err)
	}
	short := []byte("short-signing-key")
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"key_file_unset":   {map[string]string{}, envSigningKeyFile},
		"key_file_missing": {map[string]string{envSigningKeyFile: filepath.Join(dir, "absent")}, envSigningKeyFile},
		"key_file_dir":     {map[string]string{envSigningKeyFile: dir}, envSigningKeyFile},
		"key_too_short":    {map[string]string{envSigningKeyFile: write("short", short)}, envSigningKeyFile},
		"key_31_bytes":     {map[string]string{envSigningKeyFile: write("k31", append(bytes.Repeat([]byte("k"), 31), '\n'))}, envSigningKeyFile},
		"key_empty":        {map[string]string{envSigningKeyFile: write("empty", nil)}, envSigningKeyFile},
		"addr_no_port":     {map[string]string{envAddr: "demo-tools", envSigningKeyFile: write("key3", key)}, envAddr},
	} {
		_, got, err := loadConfig(env(tc.env))
		if err == nil || got != nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want one naming %s", name, err, tc.want)
		}
		if strings.Contains(err.Error(), string(short)) || strings.Contains(err.Error(), string(key)) {
			t.Fatalf("%s: the error carries key bytes: %v", name, err)
		}
	}
}

// ---- end to end: gateway -> real webhook executor (plain HTTP, local) -> this server --------

const allowAllPolicy = `package platform.authz

import rego.v1

decision := {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}
`

type fakeAuth struct{}

func (fakeAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	return &policy.TrustedContext{TenantID: testTenant, PrincipalID: testPrincipal,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}, nil
}

// seededSchemas are the argument schemas of the demo's seeded tools
// (deploy/local/demo/seed/story.json).
var seededSchemas = map[string]string{
	"kb.search":      `{"type":"object","required":["query"],"properties":{"query":{"type":"string"}},"additionalProperties":false}`,
	"repo.read_file": `{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":false}`,
	"billing.lookup": `{"type":"object","required":["account"],"properties":{"account":{"type":"string"}},"additionalProperties":false}`,
	"crm.export":     `{"type":"object","required":["segment"],"properties":{"segment":{"type":"string"}},"additionalProperties":false}`,
}

type fakeCaps struct{}

func (fakeCaps) Lookup(ctx context.Context, name string, version int) (toolgw.Capability, error) {
	schema, known := seededSchemas[name]
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != testTenant || version != 1 || !known {
		return toolgw.Capability{}, toolgw.ErrCapabilityNotFound
	}
	return toolgw.Capability{Name: name, ToolVersion: 1, JSONSchema: json.RawMessage(schema), BaseRisk: "low", Reversibility: "reversible", Environments: []string{"local"}}, nil
}

type memRecorder struct {
	mu       sync.Mutex
	executed int
}

func (r *memRecorder) Record(context.Context, toolgw.AuditRecord) error { return nil }

func (r *memRecorder) RecordExecuted(context.Context, toolgw.AuditRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.executed++
	return nil
}

type memSecrets map[string][]byte

func (s memSecrets) Get(_ context.Context, name string) ([]byte, error) {
	v, ok := s[name]
	if !ok {
		return nil, errors.New("secret not found")
	}
	return append([]byte(nil), v...), nil
}

type allowLimiter struct{}

func (allowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

func invoke(t *testing.T, gw http.Handler, capability, key string, arguments any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"envelope": map[string]any{
			"version": "1", "action_id": testAction, "tenant_id": testTenant,
			"principal":        map[string]any{"id": testPrincipal, "type": "PRINCIPAL_TYPE_V1_USER"},
			"delegation_chain": []any{},
			"purpose":          "support.agent", "capability": capability,
			"resource":        map[string]any{"type": "ticket", "id": testResource},
			"environment":     "local",
			"classification":  []any{"internal"},
			"labels":          map[string]any{},
			"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 1},
			"policy":          map[string]any{"bundle_id": "demo", "version": "demo", "digest": "sha256:" + strings.Repeat("d", 64)},
			"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
			"occurred_at":     "2026-10-11T12:00:00Z",
			"idempotency_key": key,
		},
		"tool_version": 1, "arguments": arguments, "dry_run": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw)))
	return rec
}

// TestBehindTheRealWebhookExecutor: a Tool Gateway with the real webhook executor in its
// local plain-HTTP mode calls this server for each demo capability. The executor's own
// signature verifies here (the key read from a file as the gateway's secret provider trims
// it), the output comes back through the gateway's sanitizer with nothing redacted, an
// unknown capability and a wrong key fail closed, and nothing from a request is logged.
func TestBehindTheRealWebhookExecutor(t *testing.T) {
	key := fakeKey(t)
	keyFile := filepath.Join(t.TempDir(), "signing-key")
	if err := os.WriteFile(keyFile, append(append([]byte{}, key...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, loaded, err := loadConfig(func(k string) string {
		if k == envSigningKeyFile {
			return keyFile
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	previous := logWriter(&logs)
	t.Cleanup(previous)

	var hits atomic.Int64
	handler := newHandler(loaded, time.Now)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	host := server.Listener.Addr().String()

	secrets := memSecrets{}
	for capability := range seededSchemas {
		secrets[webhook.URLSecretName(testTenant, capability)] = []byte(server.URL + "/v1/execute")
		secrets[webhook.SigningKeySecretName(testTenant, capability)] = key
	}
	exec, err := webhook.New(webhook.Config{
		AllowedHosts: []string{host}, AllowPlainHTTP: true, Environment: "local", AllowLoopback: true,
		Timeout: 5 * time.Second,
		Retry:   webhook.RetryPolicy{MaxAttempts: 1, BaseBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxElapsed: 10 * time.Second},
		Breaker: webhook.BreakerConfig{FailureThreshold: 50, Cooldown: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = toolgw.RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	if err = toolgw.RegisterLimiter(allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolgw.RegisterExecutor(toolgw.InprocStub{}) })
	recorder := &memRecorder{}
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{}, Capabilities: fakeCaps{}, Policy: policy.New("demo", map[string]string{"authz.rego": allowAllPolicy}),
		Recorder: recorder, PackEnabled: func(context.Context) bool { return true }, Secrets: secrets,
	})
	if err != nil {
		t.Fatal(err)
	}

	direct := func(capability string, arguments any) any {
		var out any
		rec := do(handler, signed(t, key, time.Now(), callbackBody(t, capability, arguments)))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("direct %s = %d %v", capability, rec.Code, err)
		}
		return out
	}
	for capability, arguments := range map[string]map[string]any{
		"kb.search":      {"query": "refund policy for annual plans"},
		"repo.read_file": {"path": "src/billing.py"},
		"billing.lookup": {"account": "cus_acme_001"},
	} {
		rec := invoke(t, gw, capability, "demo-tools-e2e-"+capability, arguments)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s through the gateway = %d %s, want 200", capability, rec.Code, rec.Body.String())
		}
		var response struct {
			Decision   string `json:"decision"`
			Output     any    `json:"output"`
			Redactions int    `json:"redactions"`
		}
		if err = json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(direct(capability, arguments))
		got, _ := json.Marshal(response.Output)
		if response.Decision != "allow" || response.Redactions != 0 || !bytes.Equal(got, want) {
			t.Fatalf("%s: decision=%q redactions=%d\n got %s\nwant %s", capability, response.Decision, response.Redactions, got, want)
		}
	}
	if recorder.executed != 3 || hits.Load() != 3 {
		t.Fatalf("executed=%d callbacks=%d, want 3 and 3", recorder.executed, hits.Load())
	}

	// A registered tool this server does not implement: 404 here, the call fails closed.
	if rec := invoke(t, gw, "crm.export", "demo-tools-e2e-unknown", map[string]any{"segment": "all"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unknown capability through the gateway = %d %s, want 503", rec.Code, rec.Body.String())
	}
	// The gateway signing with another key: refused here (401), the call fails closed.
	secrets[webhook.SigningKeySecretName(testTenant, "kb.search")] = fakeKey(t)
	if rec := invoke(t, gw, "kb.search", "demo-tools-e2e-wrong-key", map[string]any{"query": "x"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("wrongly signed callback through the gateway = %d %s, want 503", rec.Code, rec.Body.String())
	}
	if recorder.executed != 3 || hits.Load() != 5 {
		t.Fatalf("after the refusals: executed=%d callbacks=%d, want 3 and 5", recorder.executed, hits.Load())
	}
	for _, fragment := range []string{"refund policy", "cus_acme_001", "src/billing.py", string(key)} {
		if strings.Contains(logs.String(), fragment) {
			t.Fatalf("request content or the key was logged: %q", logs.String())
		}
	}
}

// logWriter points the standard logger at w (this command logs through it, and so do the
// gateway and the executor through slog's default handler) and returns a function that
// restores it.
func logWriter(w io.Writer) func() {
	previous := log.Writer()
	log.SetOutput(w)
	return func() { log.SetOutput(previous) }
}
