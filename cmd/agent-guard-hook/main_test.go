package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

const (
	testToken = "eyJhbGciOiJFUzI1NiJ9.fake-test-svid.signature"
	// testControlToken is the agent's credential for the control-api audience.
	testControlToken = "eyJhbGciOiJFUzI1NiJ9.fake-control-svid.signature"
	testTenant       = "01999999-0000-7000-8000-000000000001"
	testAgent        = "01999999-0000-7000-8000-0000000000aa"
	testVersion      = "01999999-0000-7000-8000-0000000000b2"
	testRun          = "01999999-0000-7000-8000-0000000000b3"
	testUser         = "01999999-0000-7000-8000-0000000000c9"
	testReqID        = "01999999-0000-7000-8000-0000000000f1"
)

// fakeGateway answers POST /v1/tool-gateway/invoke with one fixed verdict and keeps what it got.
type fakeGateway struct {
	*httptest.Server
	mu       sync.Mutex
	verdict  string
	requests []map[string]json.RawMessage
	auth     []string
}

func newFakeGateway(t *testing.T, verdict string) *fakeGateway {
	t.Helper()
	g := &fakeGateway{verdict: verdict}
	g.Server = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.Close)
	return g
}

func (g *fakeGateway) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != invokePath {
		http.NotFound(w, r)
		return
	}
	var body map[string]json.RawMessage
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &body)
	g.mu.Lock()
	g.requests = append(g.requests, body)
	g.auth = append(g.auth, r.Header.Get("Authorization"))
	g.mu.Unlock()
	errorV1 := func(status int, code, message string, details ...string) {
		if details == nil {
			details = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": message, "request_id": testReqID, "details": details})
	}
	switch g.verdict {
	case decisionAllow, "200-not-dry", "200-other-action", "200-text", "200-empty", "200-null", "201":
		var env struct {
			ActionID string `json:"action_id"`
		}
		_ = json.Unmarshal(body["envelope"], &env)
		ok := map[string]any{"request_id": testReqID, "action_id": env.ActionID, "capability": "coding.shell", "tool_version": 1,
			"decision": "allow", "dry_run": true, "output": map[string]any{}, "redactions": 0}
		status, contentType := http.StatusOK, "application/json"
		switch g.verdict {
		case "200-not-dry":
			ok["dry_run"] = false // the shape of an executed call
		case "200-other-action":
			ok["action_id"] = testReqID
		case "200-text":
			contentType = "text/plain"
		case "201":
			status = http.StatusCreated
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		switch g.verdict {
		case "200-empty":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "200-null":
			_, _ = w.Write([]byte(`null`))
		default:
			_ = json.NewEncoder(w).Encode(ok)
		}
	case decisionDeny:
		errorV1(http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	case decisionSteer:
		errorV1(http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "steered",
			"reason=steer", "tool=coding.shell", "steer_reason=use the dry-run cleaner", `args_json={"command":"make clean -n"}`)
	case decisionApproval:
		errorV1(http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition",
			"reason=hitl_required", "risk_score=72", `risk_breakdown=[{"factor":"base_risk","points":72}]`)
	case "step_up":
		errorV1(http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition", "reason=step_up_required")
	case "unauthenticated":
		errorV1(http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
	case "unavailable":
		errorV1(http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	case "redirect":
		http.Redirect(w, r, "https://elsewhere.example/v1/tool-gateway/invoke", http.StatusTemporaryRedirect)
	case "garbage":
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html>forbidden</html>"))
	case "slow":
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (g *fakeGateway) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.requests)
}

func testEnv(t *testing.T, gatewayURL string, extra ...string) func(string) string {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "svid")
	if err := os.WriteFile(tokenFile, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"AGENT_GUARD_GATEWAY_URL": gatewayURL, "AGENT_GUARD_AGENT_TOKEN_FILE": tokenFile, "AGENT_GUARD_TENANT_ID": testTenant,
		"AGENT_GUARD_AGENT_ID": testAgent, "AGENT_GUARD_AGENT_VERSION_ID": testVersion, "AGENT_GUARD_RUN_ID": testRun, "AGENT_GUARD_ENVIRONMENT": "dev",
		"AGENT_GUARD_CONSOLE_URL": "https://console.example",
	}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return func(k string) string { return env[k] }
}

type outcome struct {
	code           int
	stdout, stderr string
}

func runHook(t *testing.T, adapterName, event string, getenv func(string) string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run([]string{adapterName}, strings.NewReader(event), &stdout, &stderr, getenv, newHTTPClient())
	o := outcome{code, stdout.String(), stderr.String()}
	if strings.Contains(o.stdout+o.stderr, testToken) || strings.Contains(o.stdout+o.stderr, "fake-test-svid") ||
		strings.Contains(o.stdout+o.stderr, testControlToken) || strings.Contains(o.stdout+o.stderr, "fake-control-svid") {
		t.Fatalf("the credential was printed: %+v", o)
	}
	return o
}

var shellEvents = map[string]string{
	"claude-code": `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"make clean","description":"clean"}}`,
	"cursor":      `{"conversation_id":"c1","generation_id":"g1","hook_event_name":"beforeShellExecution","command":"make clean","cwd":"/w","workspace_roots":["/w"]}`,
	"generic":     `{"kind":"shell","target":"make clean"}`,
}

// TestEveryVerdictOnEveryAdapter: the four gateway verdicts, answered in each adapter's contract.
func TestEveryVerdictOnEveryAdapter(t *testing.T) {
	for _, name := range []string{"claude-code", "cursor", "generic"} {
		for _, want := range []string{decisionAllow, decisionDeny, decisionSteer, decisionApproval} {
			t.Run(name+"/"+want, func(t *testing.T) {
				gw := newFakeGateway(t, want)
				o := runHook(t, name, shellEvents[name], testEnv(t, gw.URL))
				if gw.calls() != 1 {
					t.Fatalf("gateway calls = %d, want 1", gw.calls())
				}
				checkRequest(t, gw, "coding.shell", map[string]any{"command": "make clean"}, name)
				checkAnswer(t, name, want, o)
			})
		}
	}
}

func checkRequest(t *testing.T, gw *fakeGateway, capability string, args map[string]any, hook string) {
	t.Helper()
	gw.mu.Lock()
	defer gw.mu.Unlock()
	body, auth := gw.requests[len(gw.requests)-1], gw.auth[len(gw.auth)-1]
	if auth != "Bearer "+testToken {
		t.Fatalf("Authorization header not the bearer credential")
	}
	if string(body["dry_run"]) != "true" || string(body["tool_version"]) != "1" {
		t.Fatalf("dry_run/tool_version = %s/%s", body["dry_run"], body["tool_version"])
	}
	env, err := contracts.ParseActionEnvelopeJSON(body["envelope"])
	if err != nil {
		t.Fatalf("envelope does not pass the P0 parser: %v", err)
	}
	if env.GetCapability() != capability || env.GetTenantId() != testTenant || env.GetPrincipal().GetId() != testAgent ||
		env.GetLabels()["agent_run_id"] != testRun || env.GetLabels()["agent_version_id"] != testVersion ||
		env.GetLabels()["hook"] != hook || env.GetEnvironment() != "dev" || env.GetIdempotencyKey() != env.GetActionId() {
		t.Fatalf("envelope = %v", env)
	}
	var got map[string]any
	if err = json.Unmarshal(body["arguments"], &got); err != nil {
		t.Fatal(err)
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(args)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("arguments = %s, want %s", gotJSON, wantJSON)
	}
}

func checkAnswer(t *testing.T, name, want string, o outcome) {
	t.Helper()
	mustContain := map[string][]string{
		decisionDeny:     {"Blocked: denied by policy", testReqID},
		decisionSteer:    {"steers this action", "use the dry-run cleaner", "Use coding.shell", `{"command":"make clean -n"}`},
		decisionApproval: {"a person must approve this action", "No approval has been filed", "https://console.example/approvals/inbox", testReqID},
	}[want]
	switch name {
	case "claude-code":
		if want == decisionAllow {
			if o.code != 0 || o.stdout != "" || o.stderr != "" {
				t.Fatalf("allow = %+v, want exit 0 and no output", o)
			}
			return
		}
		if o.code != 2 || o.stdout != "" {
			t.Fatalf("%s = %+v, want exit 2", want, o)
		}
		for _, s := range mustContain {
			if !strings.Contains(o.stderr, s) {
				t.Fatalf("stderr %q lacks %q", o.stderr, s)
			}
		}
	case "cursor":
		var out map[string]string
		if o.code != 0 || json.Unmarshal([]byte(o.stdout), &out) != nil {
			t.Fatalf("%s = %+v, want exit 0 and a JSON answer", want, o)
		}
		if want == decisionAllow {
			if out["permission"] != "allow" || len(out) != 1 {
				t.Fatalf("allow = %v", out)
			}
			return
		}
		if out["permission"] != "deny" || out["agentMessage"] != out["userMessage"] {
			t.Fatalf("%s = %v", want, out)
		}
		for _, s := range mustContain {
			if !strings.Contains(out["agentMessage"], s) {
				t.Fatalf("agentMessage %q lacks %q", out["agentMessage"], s)
			}
		}
	case "generic":
		var out struct {
			Decision    string       `json:"decision"`
			Reason      string       `json:"reason"`
			Alternative *alternative `json:"alternative"`
			ApprovalURL string       `json:"approval_url"`
			RequestID   string       `json:"request_id"`
		}
		if err := json.Unmarshal([]byte(o.stdout), &out); err != nil || out.Decision != want {
			t.Fatalf("%s = %+v", want, o)
		}
		if wantCode := map[bool]int{true: 0, false: 1}[want == decisionAllow]; o.code != wantCode {
			t.Fatalf("exit = %d, want %d", o.code, wantCode)
		}
		switch want {
		case decisionDeny:
			if out.Reason != "denied by policy" || out.RequestID != testReqID {
				t.Fatalf("deny = %+v", out)
			}
		case decisionSteer:
			if out.Alternative == nil || out.Alternative.Tool != "coding.shell" || out.Alternative.Kind != kindShell ||
				string(out.Alternative.Args) != `{"command":"make clean -n"}` || out.Reason != "use the dry-run cleaner" {
				t.Fatalf("steer = %+v", out)
			}
		case decisionApproval:
			if out.ApprovalURL != "https://console.example/approvals/inbox" || out.RequestID != testReqID {
				t.Fatalf("approval = %+v", out)
			}
		}
	}
}

// TestUnreachableGatewayFailsClosed: transport failure, 5xx, a redirect and a body that is not
// ErrorV1 all block, in every adapter.
func TestUnreachableGatewayFailsClosed(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	cases := map[string]string{"closed": closedURL}
	for _, mode := range []string{"unavailable", "redirect", "slow"} {
		cases[mode] = newFakeGateway(t, mode).URL
	}
	for mode, url := range cases {
		for _, name := range []string{"claude-code", "cursor", "generic"} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				o := runHook(t, name, shellEvents[name], testEnv(t, url, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "1"))
				assertBlocked(t, name, o, "fail closed")
			})
		}
	}
}

func assertBlocked(t *testing.T, name string, o outcome, reason string) {
	t.Helper()
	switch name {
	case "claude-code":
		if o.code != 2 || !strings.Contains(o.stderr, reason) {
			t.Fatalf("claude-code = %+v, want exit 2 naming %q", o, reason)
		}
	case "cursor":
		if o.code != 0 || !strings.Contains(o.stdout, `"permission":"deny"`) || !strings.Contains(o.stdout, reason) {
			t.Fatalf("cursor = %+v, want a deny naming %q", o, reason)
		}
	case "generic":
		if o.code != 1 || !strings.Contains(o.stdout, `"decision":"deny"`) || !strings.Contains(o.stdout, reason) {
			t.Fatalf("generic = %+v, want exit 1 naming %q", o, reason)
		}
	}
}

// TestFailOpenFlag: AGENT_GUARD_HOOK_FAIL_OPEN=1 lets an action through when the gateway is unreachable,
// says so on stderr, and does not turn a policy deny into an allow.
func TestFailOpenFlag(t *testing.T) {
	gw := newFakeGateway(t, "unavailable")
	for _, name := range []string{"claude-code", "cursor", "generic"} {
		t.Run(name, func(t *testing.T) {
			o := runHook(t, name, shellEvents[name], testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
			if !strings.Contains(o.stderr, "WARNING") || !strings.Contains(o.stderr, "AGENT_GUARD_HOOK_FAIL_OPEN=1") {
				t.Fatalf("fail-open not logged: %+v", o)
			}
			switch name {
			case "claude-code":
				if o.code != 0 || !strings.Contains(o.stdout, `"systemMessage"`) || !strings.Contains(o.stdout, "AGENT_GUARD_HOOK_FAIL_OPEN=1") {
					t.Fatalf("claude-code = %+v, want exit 0 and a systemMessage", o)
				}
			case "cursor":
				if o.code != 0 || !strings.Contains(o.stdout, `"permission":"allow"`) || !strings.Contains(o.stdout, `"userMessage"`) {
					t.Fatalf("cursor = %+v", o)
				}
			case "generic":
				if o.code != 0 || !strings.Contains(o.stdout, `"decision":"allow"`) || !strings.Contains(o.stdout, "fail-open") {
					t.Fatalf("generic = %+v", o)
				}
			}
		})
	}
	deny := newFakeGateway(t, decisionDeny)
	o := runHook(t, "generic", shellEvents["generic"], testEnv(t, deny.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
	if o.code != 1 || !strings.Contains(o.stdout, `"decision":"deny"`) {
		t.Fatalf("a policy deny under fail-open = %+v", o)
	}
	// Only "1" opens.
	o = runHook(t, "generic", shellEvents["generic"], testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "true"))
	assertBlocked(t, "generic", o, "fail closed")
}

// TestMalformedStdinBlocks: a malformed event is a block in every adapter, never sent to the
// gateway, and fail-open does not apply.
func TestMalformedStdinBlocks(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	bad := map[string][]string{
		"claude-code": {``, `not json`, `[]`, `{"hook_event_name":"PreToolUse"}`, `{"tool_name":"Bash","tool_input":{}}`,
			`{"tool_name":"Edit","tool_input":{"old_string":"a"}}`, `{"tool_name":"WebFetch","tool_input":{"url":7}}`},
		"cursor": {``, `not json`, `{"command":"ls"}`, `{"hook_event_name":"beforeShellExecution"}`,
			`{"hook_event_name":"beforeMCPExecution","tool_input":"{}"}`},
		"generic": {``, `not json`, `{"kind":"delete","target":"x"}`, `{"kind":"shell"}`, `{"kind":"shell","target":"ls","extra":1}`,
			`{"kind":"shell","target":"ls"} {"kind":"shell","target":"ls"}`, `{"kind":"shell","target":"ls","args":[]}`},
	}
	for name, events := range bad {
		for _, ev := range events {
			t.Run(name+"/"+ev, func(t *testing.T) {
				o := runHook(t, name, ev, testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
				assertBlocked(t, name, o, "could not read the hook event")
			})
		}
	}
	if gw.calls() != 0 {
		t.Fatalf("a malformed event reached the gateway %d times", gw.calls())
	}
}

// TestClaudeCodeToolMapping: which Claude Code tools are asked about, and as what.
func TestClaudeCodeToolMapping(t *testing.T) {
	cases := []struct {
		event, capability string
		args              map[string]any
	}{
		{`{"tool_name":"Edit","tool_input":{"file_path":"/w/main.go","old_string":"a","new_string":"b"}}`, "coding.edit", map[string]any{"path": "/w/main.go"}},
		{`{"tool_name":"Write","tool_input":{"file_path":"/w/x.txt","content":"hi"}}`, "coding.edit", map[string]any{"path": "/w/x.txt"}},
		{`{"tool_name":"MultiEdit","tool_input":{"file_path":"/w/y.go","edits":[]}}`, "coding.edit", map[string]any{"path": "/w/y.go"}},
		{`{"tool_name":"NotebookEdit","tool_input":{"notebook_path":"/w/n.ipynb"}}`, "coding.edit", map[string]any{"path": "/w/n.ipynb"}},
		{`{"tool_name":"WebFetch","tool_input":{"url":"https://example.com/a","prompt":"p"}}`, "coding.fetch", map[string]any{"url": "https://example.com/a"}},
		{`{"tool_name":"mcp__github__create_issue","tool_input":{"title":"t"}}`, "coding.exec",
			map[string]any{"tool": "mcp__github__create_issue", "args": map[string]any{"title": "t"}}},
		// Any tool outside the read-only list is asked about as exec, known or not.
		{`{"tool_name":"WebSearch","tool_input":{"query":"q"}}`, "coding.exec", map[string]any{"tool": "WebSearch", "args": map[string]any{"query": "q"}}},
		{`{"tool_name":"Task","tool_input":{"prompt":"p"}}`, "coding.exec", map[string]any{"tool": "Task", "args": map[string]any{"prompt": "p"}}},
		{`{"tool_name":"SomeFutureTool","tool_input":{}}`, "coding.exec", map[string]any{"tool": "SomeFutureTool"}},
	}
	for _, c := range cases {
		gw := newFakeGateway(t, decisionAllow)
		if o := runHook(t, "claude-code", c.event, testEnv(t, gw.URL)); o.code != 0 {
			t.Fatalf("%s = %+v", c.event, o)
		}
		checkRequest(t, gw, c.capability, c.args, "claude-code")
	}
	// The read-only tools, and other hook events, are not asked about.
	gw := newFakeGateway(t, decisionDeny)
	for _, ev := range []string{`{"tool_name":"Read","tool_input":{"file_path":"/w/a"}}`, `{"tool_name":"Grep","tool_input":{"pattern":"x"}}`,
		`{"tool_name":"Glob","tool_input":{"pattern":"*"}}`, `{"tool_name":"LS","tool_input":{"path":"/w"}}`,
		`{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`} {
		if o := runHook(t, "claude-code", ev, testEnv(t, gw.URL)); o.code != 0 {
			t.Fatalf("%s = %+v", ev, o)
		}
	}
	if gw.calls() != 0 {
		t.Fatalf("ungoverned events reached the gateway")
	}
}

// TestCursorMCPAndOtherEvents: beforeMCPExecution is exec with the parsed tool input; events
// this hook does not decide are answered without asking the gateway.
func TestCursorMCPAndOtherEvents(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	ev := `{"hook_event_name":"beforeMCPExecution","tool_name":"create_issue","tool_input":"{\"title\":\"t\"}","url":"https://mcp.example"}`
	if o := runHook(t, "cursor", ev, testEnv(t, gw.URL)); o.code != 0 || !strings.Contains(o.stdout, `"allow"`) {
		t.Fatalf("mcp = %+v", o)
	}
	checkRequest(t, gw, "coding.exec", map[string]any{"tool": "create_issue", "args": map[string]any{"title": "t"}}, "cursor")
	deny := newFakeGateway(t, decisionDeny)
	o := runHook(t, "cursor", `{"hook_event_name":"beforeReadFile","file_path":"/w/a","content":"x"}`, testEnv(t, deny.URL))
	if o.code != 0 || strings.TrimSpace(o.stdout) != `{"permission":"allow"}` {
		t.Fatalf("beforeReadFile = %+v", o)
	}
	o = runHook(t, "cursor", `{"hook_event_name":"afterFileEdit","file_path":"/w/a","edits":[]}`, testEnv(t, deny.URL))
	if o.code != 0 || o.stdout != "" {
		t.Fatalf("afterFileEdit = %+v", o)
	}
	if deny.calls() != 0 {
		t.Fatalf("ungoverned events reached the gateway")
	}
}

// TestOtherRefusalsAndConfig: refusals of the caller are blocks with their reason (not
// fail-open), and missing settings block without a request.
func TestOtherRefusalsAndConfig(t *testing.T) {
	for mode, reason := range map[string]string{"step_up": "held: step_up_required", "unauthenticated": "rejected the agent's credential"} {
		gw := newFakeGateway(t, mode)
		o := runHook(t, "generic", shellEvents["generic"], testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
		assertBlocked(t, "generic", o, reason)
	}
	gw := newFakeGateway(t, decisionAllow)
	for _, unset := range []string{"AGENT_GUARD_GATEWAY_URL", "AGENT_GUARD_AGENT_TOKEN_FILE", "AGENT_GUARD_TENANT_ID", "AGENT_GUARD_RUN_ID", "AGENT_GUARD_AGENT_ID", "AGENT_GUARD_ENVIRONMENT"} {
		o := runHook(t, "claude-code", shellEvents["claude-code"], testEnv(t, gw.URL, unset, "", "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
		assertBlocked(t, "claude-code", o, unset)
	}
	for _, bad := range [][]string{{"AGENT_GUARD_GATEWAY_URL", "http://gateway.example:8443"}, {"AGENT_GUARD_GATEWAY_URL", "https://u:p@gw.example"},
		{"AGENT_GUARD_RUN_ID", "run-1"}, {"AGENT_GUARD_AGENT_TOKEN_FILE", "/nonexistent/svid"}, {"AGENT_GUARD_TOOL_VERSION", "0"}, {"AGENT_GUARD_CAPABILITY_PREFIX", "Coding"}} {
		o := runHook(t, "generic", shellEvents["generic"], testEnv(t, gw.URL, bad[0], bad[1]))
		assertBlocked(t, "generic", o, bad[0])
	}
	if gw.calls() != 0 {
		t.Fatalf("a misconfigured hook reached the gateway")
	}
	// The gateway URL may name the invoke path; the delegation chain carries AGENT_GUARD_DELEGATED_BY.
	o := runHook(t, "generic", shellEvents["generic"], testEnv(t, gw.URL+invokePath, "AGENT_GUARD_DELEGATED_BY", testUser))
	if o.code != 0 {
		t.Fatalf("invoke-path URL = %+v", o)
	}
	env, _ := contracts.ParseActionEnvelopeJSON(gw.requests[0]["envelope"])
	if len(env.GetDelegationChain()) != 1 || env.GetDelegationChain()[0].GetId() != testUser {
		t.Fatalf("delegation chain = %v", env.GetDelegationChain())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"vim"}, {"generic", "extra"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, strings.NewReader("{}"), &stdout, &stderr, func(string) string { return "" }, newHTTPClient()); code != 2 ||
			!strings.Contains(stderr.String(), "usage") {
			t.Fatalf("%v = %d %q", args, code, stderr.String())
		}
	}
}

// TestContractConstants keeps agent-guard-hook's copy of the gateway contract equal to the gateway's.
func TestContractConstants(t *testing.T) {
	if toolgw.RoutePattern != "POST "+invokePath || toolgw.DetailReason != detailReason || toolgw.DetailReasonSteer != detailReasonSteer ||
		toolgw.DetailTool != detailTool || toolgw.DetailSteerReason != detailSteerReason || toolgw.DetailArgsJSON != detailArgsJSON {
		t.Fatal("agent-guard-hook's gateway contract constants drifted from internal/exec/toolgw")
	}
}

// TestAnswersThatAreNotADryRunAllowBlock: a 4xx whose body is not ErrorV1, and a 2xx that is not
// the gateway's dry-run allow of this action, are blocks that AGENT_GUARD_HOOK_FAIL_OPEN does not lift.
func TestAnswersThatAreNotADryRunAllowBlock(t *testing.T) {
	cases := map[string]string{
		"garbage": "not the tool gateway's ErrorV1", "200-not-dry": "not a dry-run allow", "200-other-action": "not a dry-run allow",
		"200-text": "not a dry-run allow", "200-empty": "not a dry-run allow", "200-null": "not a dry-run allow", "201": "not a dry-run allow",
	}
	for mode, reason := range cases {
		gw := newFakeGateway(t, mode)
		for _, name := range []string{"claude-code", "cursor", "generic"} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				o := runHook(t, name, shellEvents[name], testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
				assertBlocked(t, name, o, reason)
				if strings.Contains(o.stderr, "WARNING") {
					t.Fatalf("fail-open applied to an answer: %+v", o)
				}
			})
		}
	}
}

type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("boom") }

// TestPanicIsABlock: a panic is answered in each adapter's block form.
func TestPanicIsABlock(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	for _, name := range []string{"claude-code", "cursor", "generic"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{name}, strings.NewReader(shellEvents[name]), &stdout, &stderr, testEnv(t, gw.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"),
			&http.Client{Transport: panicTransport{}})
		assertBlocked(t, name, outcome{code, stdout.String(), stderr.String()}, "agent-guard-hook failed")
	}
}

// TestTokenFileMustBePrivateAndRegular: a group- or other-readable file and a non-regular file are
// refused before any request.
func TestTokenFileMustBePrivateAndRegular(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	open := filepath.Join(t.TempDir(), "svid")
	if err := os.WriteFile(open, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{open, t.TempDir()} {
		o := runHook(t, "generic", shellEvents["generic"], testEnv(t, gw.URL, "AGENT_GUARD_AGENT_TOKEN_FILE", path))
		assertBlocked(t, "generic", o, "AGENT_GUARD_AGENT_TOKEN_FILE must be a regular file with mode 0600")
	}
	if gw.calls() != 0 {
		t.Fatalf("a refused token file reached the gateway")
	}
}

type transcriptSegment struct {
	Origin string `json:"origin"`
	Text   string `json:"text"`
}

func transcriptEntry(content any) string {
	raw, _ := json.Marshal(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": content}})
	return string(raw) + "\n"
}

func toolResult(text any) string {
	return transcriptEntry([]any{map[string]any{"type": "tool_result", "content": text}})
}

func writeTranscript(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func transcriptEvent(path, tool string, input map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input, "transcript_path": path})
	return string(raw)
}

func transcriptRequest(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	gw := newFakeGateway(t, decisionAllow)
	o := runHook(t, "claude-code", transcriptEvent(path, "Bash", map[string]any{"command": "make clean"}), testEnv(t, gw.URL))
	checkAnswer(t, "claude-code", decisionAllow, o)
	if gw.calls() != 1 {
		t.Fatalf("gateway calls = %d, want 1", gw.calls())
	}
	return gw.requests[0]
}

func requestSegments(t *testing.T, body map[string]json.RawMessage) []transcriptSegment {
	t.Helper()
	var got []transcriptSegment
	if err := json.Unmarshal(body["segments"], &got); err != nil || len(got) == 0 {
		t.Fatalf("missing or invalid segments: %s (%v)", body["segments"], err)
	}
	return got
}

func checkNoTranscriptFields(t *testing.T, body map[string]json.RawMessage) {
	t.Helper()
	for _, key := range []string{"segments", "intent"} {
		if _, ok := body[key]; ok {
			t.Fatalf("unexpected %s: %s", key, body[key])
		}
	}
}

func TestTranscriptSegmentsAndIntentAreSent(t *testing.T) {
	path := writeTranscript(t, transcriptEntry("human request")+
		`{"type":"assistant","message":{"role":"assistant","content":"ignore assistant"}}`+"\n"+
		toolResult("first output")+toolResult([]any{map[string]any{"type": "text", "text": "second"}, map[string]any{"type": "text", "text": "output"}}))
	want := []transcriptSegment{{"user", "human request"}, {"tool_output", "first output"}, {"tool_output", "second\noutput"}}
	for _, tc := range []struct {
		tool, capability string
		input, args      map[string]any
	}{
		{"Bash", "coding.shell", map[string]any{"command": "make clean"}, map[string]any{"command": "make clean"}},
		{"Write", "coding.edit", map[string]any{"file_path": "/w/x", "content": "new"}, map[string]any{"path": "/w/x"}},
		{"WebFetch", "coding.fetch", map[string]any{"url": "https://example.com"}, map[string]any{"url": "https://example.com"}},
		{"Task", "coding.exec", map[string]any{"prompt": "work"}, map[string]any{"tool": "Task", "args": map[string]any{"prompt": "work"}}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			gw := newFakeGateway(t, decisionAllow)
			o := runHook(t, "claude-code", transcriptEvent(path, tc.tool, tc.input), testEnv(t, gw.URL))
			checkAnswer(t, "claude-code", decisionAllow, o)
			if gw.calls() != 1 {
				t.Fatalf("gateway calls = %d", gw.calls())
			}
			body := gw.requests[0]
			if got := requestSegments(t, body); !reflect.DeepEqual(got, want) {
				t.Fatalf("segments = %+v, want %+v", got, want)
			}
			var intent struct {
				Tool      string          `json:"tool"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(body["intent"], &intent); err != nil || intent.Tool != tc.capability || !bytes.Equal(intent.Arguments, body["arguments"]) {
				t.Fatalf("intent = %s, arguments = %s (%v)", body["intent"], body["arguments"], err)
			}
			if len(body) != 6 {
				t.Fatalf("unexpected body keys: %v", body)
			}
			checkRequest(t, gw, tc.capability, tc.args, "claude-code")
			t.Logf("recorded body keys and values: %s", mustJSON(t, body))
		})
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTranscriptKeepsTheLastEightToolOutputs(t *testing.T) {
	text := transcriptEntry("human")
	want := []transcriptSegment{{"user", "human"}}
	for i := 1; i <= 12; i++ {
		text += toolResult(strconv.Itoa(i))
		if i >= 5 {
			want = append(want, transcriptSegment{"tool_output", strconv.Itoa(i)})
		}
	}
	text += toolResult(" \n\t")
	if got := requestSegments(t, transcriptRequest(t, writeTranscript(t, text))); !reflect.DeepEqual(got, want) {
		t.Fatalf("segments = %+v, want %+v", got, want)
	}
}

func TestTranscriptSegmentIsBounded(t *testing.T) {
	text := strings.Repeat("語", (40<<10)/3+1)
	got := requestSegments(t, transcriptRequest(t, writeTranscript(t, toolResult(text))))
	if len(got) != 1 || got[0].Origin != "tool_output" || len(got[0].Text) > 16384 || len(got[0].Text) < 16382 || !utf8.ValidString(got[0].Text) || !strings.HasPrefix(text, got[0].Text) {
		t.Fatalf("segment count = %d, first text bytes = %d, valid = %v", len(got), len(got[0].Text), utf8.ValidString(got[0].Text))
	}
}

func TestTranscriptSkipsMetaAssistantAndOtherEntries(t *testing.T) {
	text := transcriptEntry("old human") + transcriptEntry([]any{
		map[string]any{"type": "text", "text": "real"}, map[string]any{"type": "image", "text": "ignore"}, map[string]any{"type": "text", "text": "human"},
	}) + transcriptEntry(" \t") +
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"meta"}}` + "\n" +
		`{"type":"assistant","message":{"role":"user","content":"assistant"}}` + "\n" +
		`{"type":"attachment","message":{"role":"user","content":"attachment"}}` + "\n" +
		`{"type":"queue-operation","message":{"role":"user","content":"queued"}}` + "\n" +
		`{"type":"user","message":{"role":"assistant","content":"wrong role"}}` + "\n[]\nnull\ngarbage\n"
	got := requestSegments(t, transcriptRequest(t, writeTranscript(t, text)))
	if want := []transcriptSegment{{"user", "real\nhuman"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("segments = %+v, want %+v", got, want)
	}
}

func TestUnreadableTranscriptSendsNoSegments(t *testing.T) {
	dir := t.TempDir()
	paths := map[string]string{"missing": filepath.Join(dir, "missing"), "relative": "transcript.jsonl", "directory": dir,
		"garbage": writeTranscript(t, "garbage\n[]\nnull\n{}\n"), "empty": "", "nul": "/x\x00y"}
	if runtime.GOOS != "windows" {
		fifo := filepath.Join(dir, "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		paths["fifo"] = fifo
		// A symlink to a file in another directory is refused: the read is confined to the transcript's own directory.
		elsewhere := writeTranscript(t, transcriptEntry("secret human")+toolResult("secret output"))
		link := filepath.Join(dir, "link.jsonl")
		if err := os.Symlink(elsewhere, link); err != nil {
			t.Fatal(err)
		}
		paths["symlink elsewhere"] = link
	}
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			gw := newFakeGateway(t, decisionAllow)
			env := testEnv(t, gw.URL)
			done := make(chan outcome, 1)
			go func() {
				var stdout, stderr bytes.Buffer
				code := run([]string{"claude-code"}, strings.NewReader(transcriptEvent(path, "Bash", map[string]any{"command": "make clean"})), &stdout, &stderr, env, newHTTPClient())
				done <- outcome{code, stdout.String(), stderr.String()}
			}()
			select {
			case o := <-done:
				checkAnswer(t, "claude-code", decisionAllow, o)
			case <-time.After(2 * time.Second):
				t.Fatal("non-regular transcript blocked the hook")
			}
			if gw.calls() != 1 {
				t.Fatalf("gateway calls = %d, want 1", gw.calls())
			}
			checkNoTranscriptFields(t, gw.requests[0])
		})
	}
}

func TestTranscriptReadsOnlyTheTail(t *testing.T) {
	for _, inside := range []bool{false, true} {
		t.Run(strconv.FormatBool(inside), func(t *testing.T) {
			// One oversized line crosses the 2 MiB boundary; it must not be parsed.
			text := transcriptEntry("early human") + toolResult(strings.Repeat("x", (2<<20)+100))
			if inside {
				text += transcriptEntry("recent human")
			}
			text += toolResult("complete tail")
			got := requestSegments(t, transcriptRequest(t, writeTranscript(t, text)))
			want := []transcriptSegment{{"tool_output", "complete tail"}}
			if inside {
				want = append([]transcriptSegment{{"user", "recent human"}}, want...)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("tail segments count = %d, want %+v", len(got), want)
			}
		})
	}
}

func TestOtherAdaptersAndNoPathSendNoSegments(t *testing.T) {
	for _, tc := range []struct{ adapter, event string }{
		{"claude-code", shellEvents["claude-code"]}, {"cursor", shellEvents["cursor"]}, {"generic", shellEvents["generic"]},
		{"cursor", `{"hook_event_name":"beforeMCPExecution","tool_name":"work","tool_input":{}}`},
	} {
		t.Run(tc.adapter+tc.event, func(t *testing.T) {
			gw := newFakeGateway(t, decisionAllow)
			o := runHook(t, tc.adapter, tc.event, testEnv(t, gw.URL))
			checkAnswer(t, tc.adapter, decisionAllow, o)
			if gw.calls() != 1 {
				t.Fatalf("gateway calls = %d", gw.calls())
			}
			checkNoTranscriptFields(t, gw.requests[0])
		})
	}
}

func TestTranscriptTextIsNeverPrinted(t *testing.T) {
	marker := "private-transcript-marker-" + t.Name()
	path := writeTranscript(t, transcriptEntry(marker)+toolResult(marker))
	for _, mode := range []string{decisionAllow, decisionDeny, "closed"} {
		t.Run(mode, func(t *testing.T) {
			gw := newFakeGateway(t, mode)
			if mode == "closed" {
				gw.Close()
			}
			// runHook captures its writers; also capture process stdout/stderr to catch direct logging.
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			oldOut, oldErr := os.Stdout, os.Stderr
			defer func() { os.Stdout, os.Stderr = oldOut, oldErr; _ = w.Close() }()
			os.Stdout, os.Stderr = w, w
			o := runHook(t, "claude-code", transcriptEvent(path, "Bash", map[string]any{"command": "make clean"}), testEnv(t, gw.URL))
			os.Stdout, os.Stderr = oldOut, oldErr
			_ = w.Close()
			printed, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(o.stdout+o.stderr+string(printed), marker) {
				t.Fatal("transcript text was printed")
			}
			if mode == "closed" {
				assertBlocked(t, "claude-code", o, "fail closed")
			} else {
				checkAnswer(t, "claude-code", mode, o)
			}
		})
	}
}

func TestRunIdLabelUnchangedWithSegments(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	path := writeTranscript(t, transcriptEntry("human"))
	o := runHook(t, "claude-code", transcriptEvent(path, "Bash", map[string]any{"command": "make clean"}), testEnv(t, gw.URL))
	checkAnswer(t, "claude-code", decisionAllow, o)
	if gw.calls() != 1 {
		t.Fatalf("gateway calls = %d", gw.calls())
	}
	requestSegments(t, gw.requests[0])
	env, err := contracts.ParseActionEnvelopeJSON(gw.requests[0]["envelope"])
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"agent_run_id": testRun, "agent_version_id": testVersion, "hook": "claude-code"}
	if !reflect.DeepEqual(env.GetLabels(), want) {
		t.Fatalf("labels = %v, want %v", env.GetLabels(), want)
	}
	checkRequest(t, gw, "coding.shell", map[string]any{"command": "make clean"}, "claude-code")
}
