package identity_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a log destination the handler and the test share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// take returns the JSON log records written since the last call and clears them.
func (b *syncBuffer) take(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	b.buf.Reset()
	return out
}

func (b *syncBuffer) raw() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestCallbackIdPErrorParam: a callback that carries the IdP's error parameter for a pending OIDC
// sign-in consumes the state, never calls the token endpoint (even with a valid code), creates no
// session, answers 401 and logs exactly one Warn line identity.oidc.callback_error whose code is
// the IdP's code when it is a standard one, else "other". The line never holds
// error_description, state or the code; a callback without a pending state logs nothing.
func TestCallbackIdPErrorParam(t *testing.T) {
	logs := &syncBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	h := newHarness(t, 15*time.Minute, 8*time.Hour)
	const description = "placeholder-description-text"

	callback := func(method string, q url.Values) *http.Response {
		t.Helper()
		var req *http.Request
		var err error
		if method == http.MethodPost {
			req, err = http.NewRequest(method, h.app.URL+"/auth/callback", strings.NewReader(q.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			req, err = http.NewRequest(method, h.app.URL+"/auth/callback?"+q.Encode(), nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	for _, tc := range []struct{ method, sent, logged string }{
		{http.MethodGet, "invalid_scope", "invalid_scope"},
		{http.MethodGet, "consent_required", "consent_required"},
		{http.MethodGet, "access_denied", "access_denied"},
		{http.MethodPost, "interaction_required", "interaction_required"},
		{http.MethodGet, "placeholder-unknown-error", "other"},
		{http.MethodGet, "Invalid_Scope", "other"},
	} {
		code, state, _ := h.callbackFromLogin(t, "")
		logs.take(t)
		tokens, puts := h.mode.hits(), h.puts()
		resp := callback(tc.method, url.Values{"error": {tc.sent}, "error_description": {description}, "state": {state}, "code": {code}})
		if resp.StatusCode == http.StatusFound {
			resp.Body.Close()
			t.Fatalf("%s: the callback signed in despite the IdP error", tc.sent)
		}
		assertUnauthenticated(t, resp)
		if h.mode.hits() != tokens {
			t.Fatalf("%s: the token endpoint was called after an IdP error", tc.sent)
		}
		assertNoSessionPuts(t, puts, h.puts())
		text := logs.raw()
		for _, secret := range []string{description, state, code} {
			if strings.Contains(text, secret) {
				t.Fatalf("%s: the log holds request input %q: %s", tc.sent, secret, text)
			}
		}
		if tc.logged == "other" && strings.Contains(text, tc.sent) {
			t.Fatalf("%s: the log holds the non-standard code as sent: %s", tc.sent, text)
		}
		var lines []map[string]any
		for _, rec := range logs.take(t) {
			if rec["msg"] == "identity.oidc.callback_error" {
				lines = append(lines, rec)
			}
		}
		if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["code"] != tc.logged {
			t.Fatalf("%s: callback_error lines = %v, want one WARN with code %q", tc.sent, lines, tc.logged)
		}
		keys := make([]string, 0, len(lines[0]))
		for key := range lines[0] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "code,level,msg,time" {
			t.Fatalf("%s: callback_error record keys = %v, want exactly code, level, msg, time", tc.sent, keys)
		}
		// The state is consumed: the same code and state no longer sign in.
		replay := callback(http.MethodGet, url.Values{"state": {state}, "code": {code}})
		assertUnauthenticated(t, replay)
		assertNoSessionPuts(t, puts, h.puts())
	}

	// No pending state: 401 and no log line.
	logs.take(t)
	assertUnauthenticated(t, callback(http.MethodGet, url.Values{"error": {"invalid_scope"}, "state": {"placeholder-unknown-state"}}))
	for _, rec := range logs.take(t) {
		if rec["msg"] == "identity.oidc.callback_error" {
			t.Fatalf("an error without a pending state was logged: %v", rec)
		}
	}
}
