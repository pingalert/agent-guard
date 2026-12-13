package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

// review F5: a refused agent bearer is visible. It is counted in the counter of refused
// plain-HTTP bearers under credential="agent" and logged as one fixed WARN line; neither
// carries anything of the request.

const refusedBearers = "control_api_service_plaintext_refused_total"

// captureDefaultLog replaces the default logger with a JSON one for the test and returns its
// buffer (tests of this package do not run in parallel).
func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// refusedLines returns the control-api.bearer_refused lines of buf, decoded.
func refusedLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry["msg"] == agentBearerRefusedLog {
			out = append(out, entry)
		}
	}
	return out
}

// TestRefusedAgentBearerIsCountedAndLogged: every agent bearer the verifier does not accept
// is one 401, one count under credential="agent" and one WARN line whose only fields are the
// time, the level, the message and credential=agent. A served agent, a session and a mock
// identity add nothing. The service refusal keeps its own label and stays without a log line.
func TestRefusedAgentBearerIsCountedAndLogged(t *testing.T) {
	k := newAgentKeys(t)
	logs := captureDefaultLog(t)
	comp, d := agentComposition(t, k, func(d *deps) { d.cfg.local = true })
	count := func(d *deps, credential string) float64 {
		return metricValue(t, d.metrics, refusedBearers, "credential", credential)
	}
	path := "/v1/approvals/" + agentA
	good := k.mint(t, "control-api", tenantA, agentA, 5*time.Minute)

	refused := map[string]*http.Request{}
	tokens := rejectedAgentTokens(t, k)
	for name, token := range tokens {
		refused[name] = bearerRequest("GET", path, "", token)
	}
	// A valid token that is not the request's only identity, and malformed headers.
	withMock := bearerRequest("GET", path, "", good)
	withMock.Header.Set(localTenantHeader, tenantA)
	withMock.Header.Set(localPrincipalHeader, principalA)
	withMock.Header.Set(localRoleHeader, "admin")
	refused["valid_with_mock_headers"] = withMock
	withSession := bearerRequest("GET", path, "", good)
	withSession.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionA})
	refused["valid_with_session"] = withSession
	basic := httptest.NewRequest("GET", path, nil)
	basic.Header.Set("Authorization", "Basic "+good)
	refused["basic_scheme"] = basic
	twice := httptest.NewRequest("GET", path, nil)
	twice.Header.Add("Authorization", "Bearer "+good)
	twice.Header.Add("Authorization", "Bearer "+good)
	refused["two_headers"] = twice

	names := make([]string, 0, len(refused))
	for name := range refused {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		if w := do(comp.handler, refused[name]); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401", name, w.Code, w.Body.String())
		}
		if got := count(d, bearerRefusedAgent); got != float64(i+1) {
			t.Fatalf("%s: credential=agent count = %v, want %d", name, got, i+1)
		}
		if lines := refusedLines(t, logs); len(lines) != i+1 {
			t.Fatalf("%s: %d refusal lines, want %d", name, len(lines), i+1)
		}
	}
	if len(names) < 25 {
		t.Fatalf("only %d refused credentials tried", len(names))
	}
	// The line: WARN, credential=agent, and no other field.
	for _, line := range refusedLines(t, logs) {
		keys := make([]string, 0, len(line))
		for key := range line {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "credential,level,msg,time" || line["level"] != "WARN" || line["credential"] != bearerRefusedAgent {
			t.Fatalf("refusal line = %v", line)
		}
	}
	// Nothing of any request is in the log: no token, claim, identity, header or route.
	text := logs.String()
	leaks := []string{"eyJ", "Bearer", "Basic", good, tenantA, tenantB, agentA, principalA, sessionA, path, "/v1/approvals", "spiffe://", agentTD,
		agentIssuerName, "control-api\"", "tool-gw", "opaque-static-key"}
	for _, token := range tokens {
		if len(token) > 8 {
			leaks = append(leaks, token)
			for _, segment := range strings.Split(token, ".") {
				if len(segment) > 16 {
					leaks = append(leaks, segment)
				}
			}
		}
	}
	for i, leak := range leaks {
		if strings.Contains(text, leak) {
			t.Fatalf("the log carries request data (entry %d of the leak list)", i)
		}
	}
	if count(d, bearerRefusedService) != 0 {
		t.Fatal("an agent refusal was counted as a service refusal")
	}

	// Served or not a bearer at all: nothing is counted or logged.
	before, lines := count(d, bearerRefusedAgent), len(refusedLines(t, logs))
	if w := do(comp.handler, bearerRequest("GET", path, "", good)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("valid token = %d %s", w.Code, w.Body.String())
	}
	// Authenticated and then refused by the route guard (403): not a refused credential.
	if w := do(comp.handler, bearerRequest("GET", "/v1/approvals", "", good)); w.Code != http.StatusForbidden {
		t.Fatalf("valid token on a refused route = %d", w.Code)
	}
	mock := httptest.NewRequest("GET", "/v1/approvals", nil)
	mock.Header.Set(localTenantHeader, tenantA)
	mock.Header.Set(localPrincipalHeader, principalA)
	mock.Header.Set(localRoleHeader, "admin")
	if w := do(comp.handler, mock); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("mock admin = %d", w.Code)
	}
	if w := do(comp.handler, httptest.NewRequest("GET", "/v1/approvals", nil)); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d", w.Code)
	}
	if w := do(comp.handler, sessionRequest("GET", "/v1/approvals", "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("session = %d", w.Code)
	}
	if count(d, bearerRefusedAgent) != before || len(refusedLines(t, logs)) != lines || count(d, bearerRefusedService) != 0 {
		t.Fatalf("an admitted or bearer-less request was recorded: agent %v (was %v), lines %d (was %d)",
			count(d, bearerRefusedAgent), before, len(refusedLines(t, logs)), lines)
	}

	// Both verifiers set (a configuration that cannot boot): every bearer is refused on the
	// agent path, valid ones included.
	both, bothDeps := agentComposition(t, k, func(d *deps) {
		d.services = &serviceVerifier{bundles: &lazyBundles{}, issuer: agentIssuerName, allow: map[string]serviceGrant{}}
	})
	lines = len(refusedLines(t, logs))
	if w := do(both.handler, bearerRequest("GET", path, "", good)); w.Code != http.StatusUnauthorized ||
		count(bothDeps, bearerRefusedAgent) != 1 || len(refusedLines(t, logs)) != lines+1 {
		t.Fatalf("both verifiers: %d, agent count %v, lines %d", w.Code, count(bothDeps, bearerRefusedAgent), len(refusedLines(t, logs))-lines)
	}

	// Unchanged: with the bearer path off (outside local and ci) the refusal is the service
	// one, counted under credential="service", and it writes no line.
	off, offDeps := agentComposition(t, k, func(d *deps) { d.cfg.plaintextBearer = false })
	lines = len(refusedLines(t, logs))
	if w := do(off.handler, bearerRequest("GET", path, "", good)); w.Code != http.StatusUnauthorized {
		t.Fatalf("bearer path off = %d", w.Code)
	}
	if count(offDeps, bearerRefusedService) != 1 || count(offDeps, bearerRefusedAgent) != 0 || len(refusedLines(t, logs)) != lines {
		t.Fatalf("bearer path off: service %v agent %v lines %d", count(offDeps, bearerRefusedService), count(offDeps, bearerRefusedAgent), len(refusedLines(t, logs))-lines)
	}
	// And without an agent verifier a bearer in local is the service verifier's business:
	// not the agent path.
	none, noneDeps := agentComposition(t, k, func(d *deps) { d.agents = nil })
	if w := do(none.handler, bearerRequest("GET", path, "", good)); w.Code != http.StatusUnauthorized || count(noneDeps, bearerRefusedAgent) != 0 ||
		len(refusedLines(t, logs)) != lines {
		t.Fatalf("no agent verifier: %d, agent count %v", w.Code, count(noneDeps, bearerRefusedAgent))
	}
}
