package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// agent-guard-hook starts, keeps, replaces and ends the agent's own attached run on
// control-api. A fake control-api records every request; the fake gateway (main_test.go) records
// the run each call names.

type controlRequest struct {
	method, path, auth, key, body string
	gatewayCalls                  int // the gateway's call count when the request arrived
}

type fakeControl struct {
	*httptest.Server
	t  *testing.T
	gw *fakeGateway

	mu          sync.Mutex
	requests    []controlRequest
	runs        []string
	lease       time.Duration // lease_until = started_at + lease; 0 omits it
	tenant      string
	status      int    // the start's status (0: 201)
	contentType string // the start's content type ("": application/json)
	body        string // the start's raw body ("": a run)
	pad         bool   // 2 MiB of spaces after the run
	answer      func(run map[string]any)
	startDelay  time.Duration
	endDelay    time.Duration
	startSeen   chan struct{}
}

func newFakeControl(t *testing.T, gw *fakeGateway) *fakeControl {
	t.Helper()
	fc := &fakeControl{t: t, gw: gw, tenant: testTenant, lease: 30 * time.Minute, startSeen: make(chan struct{}, 64)}
	fc.Server = httptest.NewServer(http.HandlerFunc(fc.serve))
	t.Cleanup(fc.Close)
	return fc
}

var (
	startPath = regexp.MustCompile(`^/v1/agents/([^/]+)/runs$`)
	endPath   = regexp.MustCompile(`^/v1/agents/([^/]+)/runs/([^/]+)/end$`)
)

func (fc *fakeControl) set(fn func(fc *fakeControl)) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fn(fc)
}

func (fc *fakeControl) wait(r *http.Request, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-r.Context().Done():
	case <-time.After(d):
	}
}

func (fc *fakeControl) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	calls := 0
	if fc.gw != nil {
		calls = fc.gw.calls()
	}
	fc.mu.Lock()
	fc.requests = append(fc.requests, controlRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key"), string(raw), calls})
	status, contentType, body, pad, answer, lease, tenant := fc.status, fc.contentType, fc.body, fc.pad, fc.answer, fc.lease, fc.tenant
	startDelay, endDelay := fc.startDelay, fc.endDelay
	fc.mu.Unlock()
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if endPath.MatchString(r.URL.Path) {
		fc.wait(r, endDelay)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"succeeded"}`))
		return
	}
	if !startPath.MatchString(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	fc.startSeen <- struct{}{}
	fc.wait(r, startDelay)
	var in struct {
		AgentVersionID string `json:"agent_version_id"`
	}
	_ = json.Unmarshal(raw, &in)
	id, err := types.NewUUIDv7()
	if err != nil {
		fc.t.Error(err)
		return
	}
	now := time.Now().UTC()
	run := map[string]any{"id": id, "tenant_id": tenant, "agent_version_id": in.AgentVersionID, "purpose": "coding.agent", "environment": "local",
		"state": "running", "started_at": now.Format(time.RFC3339Nano), "ended_at": nil, "attached": true}
	if lease > 0 {
		run["lease_until"] = now.Add(lease).Format(time.RFC3339Nano)
	}
	if answer != nil {
		answer(run)
	}
	out, _ := json.Marshal(run)
	if body != "" {
		out = []byte(body)
	}
	if pad {
		out = append(out, bytes.Repeat([]byte(" "), 2<<20)...)
	}
	if status == 0 {
		status = http.StatusCreated
	}
	if contentType == "" {
		contentType = "application/json"
	}
	if status == http.StatusCreated || status == http.StatusOK {
		fc.mu.Lock()
		fc.runs = append(fc.runs, id)
		fc.mu.Unlock()
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

func (fc *fakeControl) all() []controlRequest {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]controlRequest(nil), fc.requests...)
}

func (fc *fakeControl) of(pattern *regexp.Regexp) []controlRequest {
	var out []controlRequest
	for _, r := range fc.all() {
		if pattern.MatchString(r.path) {
			out = append(out, r)
		}
	}
	return out
}

func (fc *fakeControl) starts() int { return len(fc.of(startPath)) }

func (fc *fakeControl) started() []string {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]string(nil), fc.runs...)
}

// endsOf is the runs the end requests named.
func (fc *fakeControl) ends() []string {
	var out []string
	for _, r := range fc.of(endPath) {
		out = append(out, endPath.FindStringSubmatch(r.path)[2])
	}
	return out
}

// ownRunEnv is testEnv without AGENT_GUARD_RUN_ID: the hook starts its own runs on controlURL.
func ownRunEnv(t *testing.T, gatewayURL, controlURL string, extra ...string) func(string) string {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "control-svid")
	if err := os.WriteFile(tokenFile, []byte(testControlToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"AGENT_GUARD_RUN_ID", "", "AGENT_GUARD_CONTROL_API_URL", controlURL, "AGENT_GUARD_CONTROL_API_TOKEN_FILE", tokenFile,
		"AGENT_GUARD_STATE_DIR", filepath.Join(t.TempDir(), "state"), "AGENT_GUARD_ENVIRONMENT", "local"}
	return testEnv(t, gatewayURL, append(base, extra...)...)
}

// setClock sets the clock the run state is kept by, for the rest of the test.
func setClock(t *testing.T, at time.Time) {
	t.Helper()
	previous := clock
	clock = func() time.Time { return at }
	t.Cleanup(func() { clock = previous })
}

// runOwn is runHook that also fails when the output names the fake control-api (F37).
func runOwn(t *testing.T, fc *fakeControl, adapter, event string, getenv func(string) string) outcome {
	t.Helper()
	o := runHook(t, adapter, event, getenv)
	if hostPort := strings.TrimPrefix(fc.URL, "http://"); strings.Contains(o.stdout+o.stderr, hostPort) {
		t.Fatalf("the output names control-api %s: %+v", hostPort, o)
	}
	return o
}

// slowGateway serves gw's answers after d, or once the client gave up.
func slowGateway(t *testing.T, gw *fakeGateway, d time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(d):
		}
		gw.serve(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func ccEvent(session string) string {
	raw, _ := json.Marshal(map[string]any{"session_id": session, "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]any{"command": "make clean"}})
	return string(raw)
}

func sessionEndEvent(session string) string {
	return `{"session_id":"` + session + `","hook_event_name":"SessionEnd","reason":"other"}`
}

// namedRuns is the agent_run_id of every gateway call, in order.
func namedRuns(t *testing.T, gw *fakeGateway) []string {
	t.Helper()
	gw.mu.Lock()
	defer gw.mu.Unlock()
	var out []string
	for _, body := range gw.requests {
		env, err := contracts.ParseActionEnvelopeJSON(body["envelope"])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, env.GetLabels()["agent_run_id"])
	}
	return out
}

func lastNamed(t *testing.T, gw *fakeGateway) string {
	t.Helper()
	runs := namedRuns(t, gw)
	if len(runs) == 0 {
		t.Fatal("no gateway call")
	}
	return runs[len(runs)-1]
}

func mustAllow(t *testing.T, o outcome) {
	t.Helper()
	if o.code != 0 || o.stdout != "" || o.stderr != "" {
		t.Fatalf("claude-code = %+v, want an allow", o)
	}
}

func stateFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	return out
}

func identityName(t *testing.T, getenv func(string) string, adapter, session string) string {
	t.Helper()
	c, err := loadConfig(getenv)
	if err != nil {
		t.Fatal(err)
	}
	return stateName(c.runIdentity(adapter, session))
}

// TestHookStartsItsOwnRun (F13, F14).
func TestHookStartsItsOwnRun(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), ownRunEnv(t, gw.URL, fc.URL)))
	reqs := fc.all()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/agents/"+testAgent+"/runs" || reqs[0].auth != "Bearer "+testControlToken ||
		!regexp.MustCompile(`^agent-guard-hook\.run\.[0-9a-f-]{36}$`).MatchString(reqs[0].key) {
		t.Fatalf("start requests = %+v", reqs)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(reqs[0].body), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"agent_version_id": testVersion, "purpose": "coding.agent", "environment": "local", "attached": true}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("start body = %v, want %v", body, want)
	}
	if gw.calls() != 1 || gw.auth[0] != "Bearer "+testToken || lastNamed(t, gw) != fc.started()[0] {
		t.Fatalf("gateway call names %v, started %v", namedRuns(t, gw), fc.started())
	}
}

// TestRunStateIsReusedAndKeyed (F15).
func TestRunStateIsReusedAndKeyed(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL)
	for _, s := range []string{"s1", "s1", "s2", "s1"} {
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent(s), env))
	}
	started := fc.started()
	if len(started) != 2 {
		t.Fatalf("starts = %d, want 2", len(started))
	}
	if got, want := namedRuns(t, gw), []string{started[0], started[0], started[1], started[0]}; !reflect.DeepEqual(got, want) {
		t.Fatalf("named runs = %v, want %v", got, want)
	}
	other := "01999999-0000-7000-8000-0000000000b4"
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), func(k string) string {
		if k == "AGENT_GUARD_AGENT_VERSION_ID" {
			return other
		}
		return env(k)
	}))
	if fc.starts() != 3 || lastNamed(t, gw) != fc.started()[2] {
		t.Fatalf("another version reused a run: starts = %d", fc.starts())
	}
}

// TestRunStateFilesArePrivate (F17).
func TestRunStateFilesArePrivate(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL)
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	dir := env("AGENT_GUARD_STATE_DIR")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("state directory = %v (%v)", info.Mode(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".json") {
		t.Fatalf("state directory holds %v", entries)
	}
	path := filepath.Join(dir, entries[0].Name())
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode = %v (%v)", file.Mode(), err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(testToken)) || bytes.Contains(raw, []byte(testControlToken)) || !bytes.Contains(raw, []byte(fc.started()[0])) {
		t.Fatalf("state file = %s (%v)", raw, err)
	}
}

// TestStateDirectoryMustBePrivate (F17).
func TestStateDirectoryMustBePrivate(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"open": open, "symlink": link, "regular file": regular, "relative": "state"} {
		for _, failOpen := range []string{"", "1"} {
			o := runOwn(t, fc, "generic", shellEvents["generic"], ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_STATE_DIR", dir, "AGENT_GUARD_HOOK_FAIL_OPEN", failOpen))
			assertBlocked(t, "generic", o, "AGENT_GUARD_STATE_DIR")
			if fc.starts() != 0 || gw.calls() != 0 {
				t.Fatalf("%s (fail-open %q): starts %d, gateway calls %d", name, failOpen, fc.starts(), gw.calls())
			}
		}
	}
	none := ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_STATE_DIR", "")
	assertBlocked(t, "generic", runOwn(t, fc, "generic", shellEvents["generic"], none), "AGENT_GUARD_STATE_DIR")
	home := t.TempDir()
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_STATE_DIR", "", "HOME", home)))
	if files := stateFiles(t, filepath.Join(home, ".local", "state", "agent-guard-hook")); len(files) != 1 {
		t.Fatalf("state under HOME = %v", files)
	}
}

// writeRaw writes a state file by hand.
func writeRaw(t *testing.T, path string, st any, mode os.FileMode) {
	t.Helper()
	raw, ok := st.([]byte)
	if !ok {
		var err error
		if raw, err = json.Marshal(st); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestForeignOrCorruptStateIsReplaced (F16).
func TestForeignOrCorruptStateIsReplaced(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	now := time.Now().UTC()
	valid := func(env func(string) string, version string) runState {
		c, err := loadConfig(env)
		if err != nil {
			t.Fatal(err)
		}
		c.agentVersionID = version
		st := c.runIdentity("claude-code", "s1")
		st.RunID, st.BegunAt, st.RotateAt, st.LeaseEnd = "01999999-0000-7000-8000-0000000000d1", now, now.Add(25*time.Minute), now.Add(30*time.Minute)
		return st
	}
	cases := map[string]func(dir, name string, env func(string) string){
		"another version": func(dir, name string, env func(string) string) {
			writeRaw(t, filepath.Join(dir, name), valid(env, "01999999-0000-7000-8000-0000000000b4"), 0o600)
		},
		"truncated": func(dir, name string, env func(string) string) {
			raw, _ := json.Marshal(valid(env, testVersion))
			writeRaw(t, filepath.Join(dir, name), raw[:len(raw)/2], 0o600)
		},
		"unknown field": func(dir, name string, env func(string) string) {
			raw, _ := json.Marshal(valid(env, testVersion))
			writeRaw(t, filepath.Join(dir, name), append(raw[:len(raw)-1], []byte(`,"extra":1}`)...), 0o600)
		},
		"run id": func(dir, name string, env func(string) string) {
			st := valid(env, testVersion)
			st.RunID = "run-1"
			writeRaw(t, filepath.Join(dir, name), st, 0o600)
		},
		"mode 0644": func(dir, name string, env func(string) string) {
			writeRaw(t, filepath.Join(dir, name), valid(env, testVersion), 0o644)
		},
		"symlink": func(dir, name string, env func(string) string) {
			writeRaw(t, filepath.Join(dir, "other.json"), valid(env, testVersion), 0o600)
			if err := os.Symlink("other.json", filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			fc := newFakeControl(t, gw)
			env := ownRunEnv(t, gw.URL, fc.URL)
			dir := env("AGENT_GUARD_STATE_DIR")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := identityName(t, env, "claude-code", "s1")
			plant(dir, file, env)
			mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
			if fc.starts() != 1 || lastNamed(t, gw) != fc.started()[0] {
				t.Fatalf("starts = %d: the state was used", fc.starts())
			}
			info, err := os.Lstat(filepath.Join(dir, file))
			raw, _ := os.ReadFile(filepath.Join(dir, file))
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !bytes.Contains(raw, []byte(fc.started()[0])) {
				t.Fatalf("state not replaced: %v %s (%v)", info.Mode(), raw, err)
			}
		})
	}
	t.Run("valid", func(t *testing.T) {
		fc := newFakeControl(t, gw)
		env := ownRunEnv(t, gw.URL, fc.URL)
		dir := env("AGENT_GUARD_STATE_DIR")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		st := valid(env, testVersion)
		writeRaw(t, filepath.Join(dir, identityName(t, env, "claude-code", "s1")), st, 0o600)
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		if fc.starts() != 0 || lastNamed(t, gw) != st.RunID {
			t.Fatalf("a valid private state was not reused: starts %d", fc.starts())
		}
	})
}

// TestRunRotatesBeforeTheLease (F18).
func TestRunRotatesBeforeTheLease(t *testing.T) {
	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	t.Run("lease 30m", func(t *testing.T) {
		gw := newFakeGateway(t, decisionAllow)
		fc := newFakeControl(t, gw)
		env := ownRunEnv(t, gw.URL, fc.URL)
		setClock(t, T)
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		r1 := fc.started()[0]
		setClock(t, T.Add(24*time.Minute+59*time.Second))
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		if fc.starts() != 1 || lastNamed(t, gw) != r1 {
			t.Fatalf("rotated before five sixths of the lease: starts %d", fc.starts())
		}
		setClock(t, T.Add(25*time.Minute))
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		if fc.starts() != 2 || lastNamed(t, gw) != fc.started()[1] {
			t.Fatalf("not rotated at five sixths of the lease: starts %d", fc.starts())
		}
		ends := fc.of(endPath)
		if len(ends) != 1 || fc.ends()[0] != r1 || ends[0].body != `{"state":"succeeded"}` || !strings.HasPrefix(ends[0].key, "agent-guard-hook.end.") ||
			ends[0].auth != "Bearer "+testControlToken {
			t.Fatalf("end requests = %+v", ends)
		}
		// the superseded run is ended after the gateway call that names its successor.
		if ends[0].gatewayCalls != 3 {
			t.Fatalf("the end of R1 arrived after %d gateway calls, want 3", ends[0].gatewayCalls)
		}
		setClock(t, T.Add(-time.Minute))
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		if fc.starts() != 3 || lastNamed(t, gw) != fc.started()[2] {
			t.Fatalf("a clock set back did not rotate: starts %d", fc.starts())
		}
	})
	for _, tc := range []struct {
		name           string
		lease          time.Duration
		before, rotate time.Duration
	}{
		{"no lease_until", 0, 24*time.Minute + 59*time.Second, 25 * time.Minute},
		{"lease 6m", 6 * time.Minute, 4*time.Minute + 59*time.Second, 5 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := newFakeGateway(t, decisionAllow)
			fc := newFakeControl(t, gw)
			fc.set(func(fc *fakeControl) { fc.lease = tc.lease })
			env := ownRunEnv(t, gw.URL, fc.URL)
			setClock(t, T)
			mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
			setClock(t, T.Add(tc.before))
			mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
			if fc.starts() != 1 {
				t.Fatalf("rotated at %s", tc.before)
			}
			setClock(t, T.Add(tc.rotate))
			mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
			if fc.starts() != 2 {
				t.Fatalf("not rotated at %s", tc.rotate)
			}
		})
	}
}

const runTaintDown = `{"code":"ERROR_CODE_V1_UNAVAILABLE","message":"unavailable","request_id":"01999999-0000-7000-8000-0000000000f2","details":[]}`

// TestRotationFallsBackToTheValidRun (F35).
func TestRotationFallsBackToTheValidRun(t *testing.T) {
	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL)
	setClock(t, T)
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	r1 := fc.started()[0]
	file := filepath.Join(env("AGENT_GUARD_STATE_DIR"), identityName(t, env, "claude-code", "s1"))

	fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusServiceUnavailable, runTaintDown })
	setClock(t, T.Add(26*time.Minute))
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	if lastNamed(t, gw) != r1 || len(fc.ends()) != 0 {
		t.Fatalf("control-api down in the last sixth: named %s, ends %v", lastNamed(t, gw), fc.ends())
	}
	if raw, err := os.ReadFile(file); err != nil || !bytes.Contains(raw, []byte(r1)) {
		t.Fatalf("the state no longer names R1: %s (%v)", raw, err)
	}

	calls := gw.calls()
	setClock(t, T.Add(31*time.Minute))
	o := runOwn(t, fc, "claude-code", ccEvent("s1"), env)
	assertBlocked(t, "claude-code", o, "control-api could not be reached to start the agent's run")
	if gw.calls() != calls {
		t.Fatal("the gateway was asked with a run past its lease")
	}

	fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusForbidden, `{}` })
	setClock(t, T.Add(26*time.Minute))
	assertBlocked(t, "claude-code", runOwn(t, fc, "claude-code", ccEvent("s1"), env), "control-api refused to start the agent's run (HTTP 403)")
	if gw.calls() != calls {
		t.Fatal("a refused start fell back to the previous run")
	}
}

// TestRunStartAnswersThatBlock (F19, F36, F37, F38).
func TestRunStartAnswersThatBlock(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	type answer struct {
		set    func(fc *fakeControl)
		reason string
	}
	refused := func(status int) answer {
		return answer{func(fc *fakeControl) {
			fc.status, fc.body = status, `{"code":"ERROR_CODE_V1_PERMISSION_DENIED","message":"forbidden","request_id":"01999999-0000-7000-8000-0000000000f2"}`
		}, "control-api refused to start the agent's run (HTTP " + strconv.Itoa(status) + ")"}
	}
	notRun := "control-api's answer is not a started attached run of this agent version"
	field := func(key string, value any) answer {
		return answer{func(fc *fakeControl) { fc.answer = func(run map[string]any) { run[key] = value } }, notRun}
	}
	cases := map[string]answer{
		"400": refused(400), "401": refused(401), "403": refused(403), "404": refused(404), "409": refused(409), "412": refused(412),
		"200 with a run":  {func(fc *fakeControl) { fc.status = http.StatusOK }, "control-api refused to start the agent's run (HTTP 200)"},
		"not attached":    field("attached", false),
		"another version": field("agent_version_id", "01999999-0000-7000-8000-0000000000b4"),
		"succeeded":       field("state", "succeeded"),
		"run id":          field("id", "run-1"),
		"another tenant":  field("tenant_id", "01999999-0000-7000-8000-000000000002"),
		"text/plain":      {func(fc *fakeControl) { fc.contentType = "text/plain" }, notRun},
		"not json":        {func(fc *fakeControl) { fc.body = "<html>created</html>" }, notRun},
		"padded":          {func(fc *fakeControl) { fc.pad = true }, notRun},
		"lease at start": {func(fc *fakeControl) {
			fc.answer = func(run map[string]any) { run["lease_until"] = run["started_at"] }
		}, "control-api's answer has a run lease out of range"},
		"lease before start": {func(fc *fakeControl) {
			fc.answer = func(run map[string]any) {
				run["started_at"], run["lease_until"] = "2026-11-29T12:00:00Z", "2026-11-29T11:00:00Z"
			}
		}, "control-api's answer has a run lease out of range"},
		"lease 25h": {func(fc *fakeControl) {
			fc.answer = func(run map[string]any) {
				run["started_at"], run["lease_until"] = "2026-11-29T12:00:00Z", "2026-11-30T13:00:00Z"
			}
		}, "control-api's answer has a run lease out of range"},
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			fc := newFakeControl(t, gw)
			a.set(fc)
			calls := gw.calls()
			env := ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1")
			o := runOwn(t, fc, "claude-code", ccEvent("s1"), env)
			assertBlocked(t, "claude-code", o, a.reason)
			if fc.starts() != 1 || gw.calls() != calls || strings.Contains(o.stderr, "WARNING") {
				t.Fatalf("starts %d, gateway calls %d -> %d: %+v", fc.starts(), calls, gw.calls(), o)
			}
			if files := stateFiles(t, env("AGENT_GUARD_STATE_DIR")); len(files) != 0 {
				t.Fatalf("state written for a refused start: %v", files)
			}
		})
	}
}

// TestRunStartUnreachable (F20, F32, F37).
func TestRunStartUnreachable(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	cases := map[string]func(fc *fakeControl){
		"500":            func(fc *fakeControl) { fc.status, fc.body = 500, `{}` },
		"503":            func(fc *fakeControl) { fc.status, fc.body = 503, `{}` },
		"503 run taint":  func(fc *fakeControl) { fc.status, fc.body = 503, runTaintDown },
		"302":            func(fc *fakeControl) { fc.status, fc.body = http.StatusFound, `{}` },
		"closed control": nil,
	}
	for name, set := range cases {
		for _, failOpen := range []bool{false, true} {
			t.Run(name+"/"+strconv.FormatBool(failOpen), func(t *testing.T) {
				fc := newFakeControl(t, gw)
				url := fc.URL
				if set == nil {
					url = closedURL
				} else {
					fc.set(set)
				}
				extra := []string{}
				if failOpen {
					extra = []string{"AGENT_GUARD_HOOK_FAIL_OPEN", "1"}
				}
				calls := gw.calls()
				o := runOwn(t, fc, "claude-code", ccEvent("s1"), ownRunEnv(t, gw.URL, url, extra...))
				if strings.Contains(o.stdout+o.stderr, strings.TrimPrefix(closedURL, "http://")) {
					t.Fatalf("the output names control-api: %+v", o)
				}
				if failOpen {
					if o.code != 0 || !strings.Contains(o.stdout, "control-api could not be reached to start the agent's run") ||
						!strings.Contains(o.stderr, "WARNING: control-api could not be reached") {
						t.Fatalf("fail-open = %+v", o)
					}
				} else {
					assertBlocked(t, "claude-code", o, "Blocked: control-api could not be reached to start the agent's run")
				}
				if gw.calls() != calls {
					t.Fatal("the gateway was asked without a run")
				}
			})
		}
	}
}

// TestSessionEndEndsTheRun (F21, F31).
func TestSessionEndEndsTheRun(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL)
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	r1, calls := fc.started()[0], gw.calls()
	o := runOwn(t, fc, "claude-code", sessionEndEvent("s1"), env)
	if o.code != 0 || o.stdout != "" || o.stderr != "" {
		t.Fatalf("SessionEnd = %+v", o)
	}
	if ends := fc.ends(); len(ends) != 1 || ends[0] != r1 || gw.calls() != calls {
		t.Fatalf("ends %v, gateway calls %d -> %d", ends, calls, gw.calls())
	}
	if files := stateFiles(t, env("AGENT_GUARD_STATE_DIR")); len(files) != 0 {
		t.Fatalf("SessionEnd left %v", files)
	}
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	if fc.starts() != 2 || lastNamed(t, gw) != fc.started()[1] {
		t.Fatalf("the next s1 event did not start a new run: starts %d", fc.starts())
	}

	// No state, no configuration, AGENT_GUARD_RUN_ID mode: nothing is sent.
	quiet := newFakeControl(t, gw)
	for name, getenv := range map[string]func(string) string{
		"no state": ownRunEnv(t, gw.URL, quiet.URL), "no configuration": func(string) string { return "" },
		"AGENT_GUARD_RUN_ID": testEnv(t, gw.URL, "AGENT_GUARD_STATE_DIR", filepath.Join(t.TempDir(), "state")),
	} {
		if o := runOwn(t, quiet, "claude-code", sessionEndEvent("s1"), getenv); o.code != 0 || o.stdout != "" || o.stderr != "" || len(quiet.all()) != 0 {
			t.Fatalf("%s: %+v, requests %v", name, o, quiet.all())
		}
	}

	// F31: a SessionEnd while a PreToolUse of the session is starting its run waits for it, then ends that run.
	race := newFakeControl(t, gw)
	race.set(func(fc *fakeControl) { fc.startDelay = 300 * time.Millisecond })
	raceEnv := ownRunEnv(t, gw.URL, race.URL)
	done := make(chan outcome, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		code := run([]string{"claude-code"}, strings.NewReader(ccEvent("s1")), &stdout, &stderr, raceEnv, newHTTPClient())
		done <- outcome{code, stdout.String(), stderr.String()}
	}()
	select { // the start request is recorded, so the PreToolUse holds the session's lock
	case <-race.startSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("the PreToolUse never started its run")
	}
	o = runOwn(t, race, "claude-code", sessionEndEvent("s1"), raceEnv)
	if o.code != 0 {
		t.Fatalf("SessionEnd = %+v", o)
	}
	mustAllow(t, <-done)
	if ends, started := race.ends(), race.started(); len(started) != 1 || len(ends) != 1 || ends[0] != started[0] {
		t.Fatalf("race: started %v, ended %v", started, ends)
	}
	if files := stateFiles(t, raceEnv("AGENT_GUARD_STATE_DIR")); len(files) != 0 {
		t.Fatalf("race left %v", files)
	}
}

// TestExplicitRunIdStartsNothing (F22).
func TestExplicitRunIdStartsNothing(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	stateDir := filepath.Join(t.TempDir(), "state")
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), testEnv(t, gw.URL, "AGENT_GUARD_STATE_DIR", stateDir)))
	if len(fc.all()) != 0 || lastNamed(t, gw) != testRun {
		t.Fatalf("AGENT_GUARD_RUN_ID mode: requests %v, named %s", fc.all(), lastNamed(t, gw))
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("AGENT_GUARD_RUN_ID mode created the state directory (%v)", err)
	}
	tokenFile := filepath.Join(t.TempDir(), "control-svid")
	if err := os.WriteFile(tokenFile, []byte(testControlToken), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := gw.calls()
	for _, tc := range []struct {
		env    func(string) string
		reason string
	}{
		{testEnv(t, gw.URL, "AGENT_GUARD_CONTROL_API_URL", fc.URL), "AGENT_GUARD_RUN_ID and AGENT_GUARD_CONTROL_API_URL are exclusive"},
		{testEnv(t, gw.URL, "AGENT_GUARD_CONTROL_API_TOKEN_FILE", tokenFile), "AGENT_GUARD_RUN_ID and AGENT_GUARD_CONTROL_API_URL are exclusive"},
		{testEnv(t, gw.URL, "AGENT_GUARD_RUN_ID", ""), "AGENT_GUARD_RUN_ID"},
		{ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_CONTROL_API_TOKEN_FILE", ""), "AGENT_GUARD_CONTROL_API_TOKEN_FILE"},
		{ownRunEnv(t, gw.URL, "http://control.example"), "AGENT_GUARD_CONTROL_API_URL"},
	} {
		assertBlocked(t, "claude-code", runOwn(t, fc, "claude-code", ccEvent("s1"), tc.env), tc.reason)
	}
	if len(fc.all()) != 0 || gw.calls() != calls {
		t.Fatal("a misconfigured hook sent a request")
	}
}

// TestParallelHooksStartOneRun (F23).
func TestParallelHooksStartOneRun(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	fc.set(func(fc *fakeControl) { fc.startDelay = 300 * time.Millisecond })
	env := ownRunEnv(t, gw.URL, fc.URL)
	var wg sync.WaitGroup
	results := make([]outcome, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var stdout, stderr bytes.Buffer
			code := run([]string{"claude-code"}, strings.NewReader(ccEvent("s1")), &stdout, &stderr, env, newHTTPClient())
			results[i] = outcome{code, stdout.String(), stderr.String()}
		}(i)
	}
	wg.Wait()
	for _, o := range results {
		mustAllow(t, o)
	}
	if fc.starts() != 1 {
		t.Fatalf("8 parallel hooks started %d runs", fc.starts())
	}
	for _, named := range namedRuns(t, gw) {
		if named != fc.started()[0] {
			t.Fatalf("named runs = %v", namedRuns(t, gw))
		}
	}
}

// TestStaleLockIsBroken (F24, F28).
func TestStaleLockIsBroken(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	lockFile := func(env func(string) string, age time.Duration) {
		t.Helper()
		dir := env("AGENT_GUARD_STATE_DIR")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, identityName(t, env, "claude-code", "s1")+".lock")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	// A lock left by a hook that died two minutes ago is broken at once.
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "5")
	lockFile(env, 2*time.Minute)
	began := time.Now()
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	if took := time.Since(began); took > 2*time.Second || fc.starts() != 1 {
		t.Fatalf("stale lock: answered after %s with %d starts", took, fc.starts())
	}
	// a live lock is waited for at most half of the time left; then the hook goes on
	// without it and starts its run (at worst one extra run).
	fresh := newFakeControl(t, gw)
	env = ownRunEnv(t, gw.URL, fresh.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "2")
	lockFile(env, 0)
	began = time.Now()
	mustAllow(t, runOwn(t, fresh, "claude-code", ccEvent("s1"), env))
	if took := time.Since(began); took >= 2*time.Second || fresh.starts() != 1 {
		t.Fatalf("live lock: answered after %s with %d starts", took, fresh.starts())
	}
}

// hookTimeoutSeconds is the hook budget the load-sensitive timeout test runs under: 4 x the measured
// cost of one no-delay event, in whole seconds, from 1 to 8. A quiet machine gets 1, today's budget.
func hookTimeoutSeconds(baseline time.Duration) int {
	n := int((4*baseline + time.Second - 1) / time.Second)
	return max(1, min(8, n))
}

// TestHookTimeoutSeconds: the calibration follows the baseline and stays in its bounds.
func TestHookTimeoutSeconds(t *testing.T) {
	for _, c := range []struct {
		baseline time.Duration
		want     int
	}{
		{0, 1}, {100 * time.Millisecond, 1}, {250 * time.Millisecond, 1}, {251 * time.Millisecond, 2},
		{600 * time.Millisecond, 3}, {2 * time.Second, 8}, {time.Hour, 8},
	} {
		if got := hookTimeoutSeconds(c.baseline); got != c.want {
			t.Errorf("hookTimeoutSeconds(%s) = %d, want %d", c.baseline, got, c.want)
		}
	}
}

// hookBaseline is the longest of three no-delay allow events, each on a fresh gateway and control.
func hookBaseline(t *testing.T) time.Duration {
	t.Helper()
	var longest time.Duration
	for range 3 {
		gw := newFakeGateway(t, decisionAllow)
		fc := newFakeControl(t, gw)
		env := ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "10")
		began := time.Now()
		mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
		longest = max(longest, time.Since(began))
	}
	return longest
}

// TestHookAnswersWithinItsTimeout (F28).: the hook's budget, the delays and the bound are
// in units of one budget (budget), which follows the measured cost of one event, so a loaded
// machine gets a longer budget in the same ratios. The hook's deadline is still its own.
func TestHookAnswersWithinItsTimeout(t *testing.T) {
	baseline := hookBaseline(t)
	secs := hookTimeoutSeconds(baseline)
	budget := time.Duration(secs) * time.Second
	unit := func(f float64) time.Duration { return time.Duration(f * float64(budget)) }
	bound := unit(1.5)
	t.Logf("baseline %s, hook budget %s, bound %s", baseline, budget, bound)
	timeout := strconv.Itoa(secs)

	slow := newFakeGateway(t, decisionAllow)
	gateway := slowGateway(t, slow, unit(0.7))
	fc := newFakeControl(t, slow)
	fc.set(func(fc *fakeControl) { fc.startDelay = unit(0.7) })
	began := time.Now()
	o := runOwn(t, fc, "claude-code", ccEvent("s1"), ownRunEnv(t, gateway.URL, fc.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", timeout))
	if took := time.Since(began); took >= bound || o.code != 2 {
		t.Fatalf("slow start and gateway: %+v after %s, want a block within %s", o, took, bound)
	}

	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	gw := newFakeGateway(t, decisionAllow)
	rot := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, rot.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", timeout)
	setClock(t, T)
	mustAllow(t, runOwn(t, rot, "claude-code", ccEvent("s1"), env))
	r1 := rot.started()[0]
	rot.set(func(fc *fakeControl) { fc.startDelay, fc.endDelay = unit(0.6), unit(2) })
	setClock(t, T.Add(25*time.Minute))
	began = time.Now()
	o = runOwn(t, rot, "claude-code", ccEvent("s1"), env)
	if took := time.Since(began); took >= bound {
		t.Fatalf("rotation answered after %s, want within %s", took, bound)
	}
	mustAllow(t, o)
	if lastNamed(t, gw) != rot.started()[1] || len(rot.ends()) != 1 || rot.ends()[0] != r1 {
		t.Fatalf("rotation named %s, ended %v", lastNamed(t, gw), rot.ends())
	}
}

// TestUnwritableStateEndsTheStartedRun (F30).
func TestUnwritableStateEndsTheStartedRun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a 0500 directory, so the state cannot be made unwritable")
	}
	gw := newFakeGateway(t, decisionAllow)
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1", "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "2")
	mustAllow(t, runOwn(t, fc, "claude-code", ccEvent("s1"), env))
	dir := env("AGENT_GUARD_STATE_DIR")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	calls := gw.calls()
	began := time.Now()
	o := runOwn(t, fc, "claude-code", ccEvent("s2"), env)
	if took := time.Since(began); took >= time.Second {
		t.Fatalf("unwritable state answered after %s", took)
	}
	assertBlocked(t, "claude-code", o, "AGENT_GUARD_STATE_DIR")
	started := fc.started()
	ends := fc.of(endPath)
	if len(started) != 2 || len(ends) != 1 || fc.ends()[0] != started[1] || ends[0].body != `{"state":"cancelled"}` || gw.calls() != calls {
		t.Fatalf("started %v, ends %+v, gateway calls %d -> %d", started, ends, calls, gw.calls())
	}
}

// TestSessionsOfEachAdapter (F15, F25).
func TestSessionsOfEachAdapter(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	cursorEvent := func(c string) string {
		return `{"conversation_id":"` + c + `","hook_event_name":"beforeShellExecution","command":"make clean"}`
	}
	genericEvent := func(s string) string {
		if s == "" {
			return `{"kind":"shell","target":"make clean"}`
		}
		return `{"kind":"shell","target":"make clean","session":"` + s + `"}`
	}
	for _, tc := range []struct {
		adapter string
		events  []string
		starts  int
	}{
		{"cursor", []string{cursorEvent("c1"), cursorEvent("c1"), cursorEvent("c2")}, 2},
		{"generic", []string{genericEvent("g1"), genericEvent("g1"), genericEvent("g2")}, 2},
		{"generic", []string{genericEvent(""), genericEvent("")}, 1},
	} {
		fc := newFakeControl(t, gw)
		env := ownRunEnv(t, gw.URL, fc.URL)
		for _, ev := range tc.events {
			if o := runOwn(t, fc, tc.adapter, ev, env); o.code != 0 {
				t.Fatalf("%s %s = %+v", tc.adapter, ev, o)
			}
		}
		if fc.starts() != tc.starts {
			t.Fatalf("%s %v: starts %d, want %d", tc.adapter, tc.events, fc.starts(), tc.starts)
		}
	}
	fc := newFakeControl(t, gw)
	env := ownRunEnv(t, gw.URL, fc.URL)
	for _, session := range []string{strings.Repeat("s", 257), "s1\nx"} {
		assertBlocked(t, "claude-code", runOwn(t, fc, "claude-code", ccEvent(session), env), "session id is not usable")
	}
	if fc.starts() != 0 {
		t.Fatalf("an unusable session id started %d runs", fc.starts())
	}
}

// the relay mode (AGENT_GUARD_RUN_RELAY=1). fakeRelay is the Tool Gateway with its run
// relay: /v1/tool-gateway/invoke is the fake gateway's, /v1/tool-gateway/runs and /runs/end answer
// with fakeControl's answers (the relay names the agent from the SVID: here testAgent). It records
// what reaches the relay routes.
type fakeRelay struct {
	*httptest.Server
	fc *fakeControl

	mu       sync.Mutex
	requests []controlRequest
}

func newFakeRelay(t *testing.T, gw *fakeGateway) *fakeRelay {
	t.Helper()
	fr := &fakeRelay{fc: newFakeControl(t, gw)}
	fr.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == invokePath {
			gw.serve(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		fr.mu.Lock()
		fr.requests = append(fr.requests, controlRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key"), string(raw), gw.calls()})
		fr.mu.Unlock()
		upstream := r.Clone(r.Context())
		upstream.Body = io.NopCloser(bytes.NewReader(raw))
		switch r.URL.Path {
		case relayStartPath:
			upstream.URL.Path = "/v1/agents/" + testAgent + "/runs"
		case relayEndPath:
			var in struct {
				RunID string `json:"run_id"`
			}
			_ = json.Unmarshal(raw, &in)
			upstream.URL.Path = "/v1/agents/" + testAgent + "/runs/" + in.RunID + "/end"
		default:
			http.NotFound(w, r)
			return
		}
		fr.fc.serve(w, upstream)
	}))
	t.Cleanup(fr.Close)
	return fr
}

func (fr *fakeRelay) all() []controlRequest {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return append([]controlRequest(nil), fr.requests...)
}

func (fr *fakeRelay) of(path string) []controlRequest {
	var out []controlRequest
	for _, r := range fr.all() {
		if r.path == path {
			out = append(out, r)
		}
	}
	return out
}

// relayEnv is testEnv in relay mode: AGENT_GUARD_RUN_RELAY=1, no control-api variables, a private state dir.
func relayEnv(t *testing.T, relayURL string, extra ...string) func(string) string {
	t.Helper()
	base := []string{"AGENT_GUARD_RUN_ID", "", "AGENT_GUARD_RUN_RELAY", "1", "AGENT_GUARD_STATE_DIR", filepath.Join(t.TempDir(), "state"), "AGENT_GUARD_ENVIRONMENT", "local"}
	return testEnv(t, relayURL, append(base, extra...)...)
}

// runViaRelay is runHook that also fails when the output names the fake relay's host:port.
func runViaRelay(t *testing.T, fr *fakeRelay, adapter, event string, getenv func(string) string) outcome {
	t.Helper()
	o := runHook(t, adapter, event, getenv)
	if hostPort := strings.TrimPrefix(fr.URL, "http://"); strings.Contains(o.stdout+o.stderr, hostPort) {
		t.Fatalf("the output names the relay %s: %+v", hostPort, o)
	}
	return o
}

// relayStartErr is startRun's error in relay mode against fr.
func relayStartErr(t *testing.T, fr *fakeRelay) error {
	t.Helper()
	c, err := loadConfig(relayEnv(t, fr.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	_, err = startRun(ctx, newHTTPClient(), c, c.runIdentity("claude-code", "s1"))
	return err
}

// TestHookStartsItsRunThroughTheRelay (F22, F23, F27).
func TestHookStartsItsRunThroughTheRelay(t *testing.T) {
	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	gw := newFakeGateway(t, decisionAllow)
	fr := newFakeRelay(t, gw)
	env := relayEnv(t, fr.URL)
	setClock(t, T)
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	starts := fr.of(relayStartPath)
	if len(fr.all()) != 1 || len(starts) != 1 || starts[0].method != http.MethodPost || starts[0].auth != "Bearer "+testToken ||
		!regexp.MustCompile(`^agent-guard-hook\.run\.[0-9a-f-]{36}$`).MatchString(starts[0].key) {
		t.Fatalf("relay requests = %+v", fr.all())
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(starts[0].body), &body); err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"agent_version_id": testVersion, "purpose": "coding.agent", "environment": "local"}; !reflect.DeepEqual(body, want) {
		t.Fatalf("relay start body = %v, want %v", body, want)
	}
	r1 := fr.fc.started()[0]
	if gw.calls() != 1 || gw.auth[0] != "Bearer "+testToken || lastNamed(t, gw) != r1 {
		t.Fatalf("invoke names %v, started %v", namedRuns(t, gw), fr.fc.started())
	}
	// A second event reuses the run.
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	if len(fr.of(relayStartPath)) != 1 || lastNamed(t, gw) != r1 {
		t.Fatalf("the second event started %d runs, named %s", len(fr.of(relayStartPath)), lastNamed(t, gw))
	}
	// Rotation at T+26m: R2 started, R1 ended through the relay.
	setClock(t, T.Add(26*time.Minute))
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	if len(fr.fc.started()) != 2 || lastNamed(t, gw) != fr.fc.started()[1] {
		t.Fatalf("not rotated: started %v, named %s", fr.fc.started(), lastNamed(t, gw))
	}
	r2 := fr.fc.started()[1]
	ends := fr.of(relayEndPath)
	if len(ends) != 1 || ends[0].body != `{"run_id":"`+r1+`","state":"succeeded"}` || ends[0].auth != "Bearer "+testToken ||
		!strings.HasPrefix(ends[0].key, "agent-guard-hook.end.") {
		t.Fatalf("relay ends = %+v", ends)
	}
	// SessionEnd ends R2 the same way and removes the state.
	mustAllow(t, runViaRelay(t, fr, "claude-code", sessionEndEvent("s1"), env))
	ends = fr.of(relayEndPath)
	if len(ends) != 2 || ends[1].body != `{"run_id":"`+r2+`","state":"succeeded"}` || ends[1].auth != "Bearer "+testToken {
		t.Fatalf("SessionEnd relay ends = %+v", ends)
	}
	if files := stateFiles(t, env("AGENT_GUARD_STATE_DIR")); len(files) != 0 {
		t.Fatalf("state left after SessionEnd: %v", files)
	}
	// Only the relay's routes and the invoke route were called: no control-api.
	for _, r := range fr.all() {
		if r.path != relayStartPath && r.path != relayEndPath {
			t.Fatalf("relay got %s", r.path)
		}
	}
	// A direct-mode configuration with the same identity keys another state file.
	direct := ownRunEnv(t, fr.URL, fr.URL)
	if identityName(t, env, "claude-code", "s1") == identityName(t, direct, "claude-code", "s1") {
		t.Fatal("relay and direct modes share a state file")
	}
}

// TestRelayModeIsExclusive (F24, F41).
func TestRelayModeIsExclusive(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fr := newFakeRelay(t, gw)
	controlToken := filepath.Join(t.TempDir(), "control-svid")
	if err := os.WriteFile(controlToken, []byte(testControlToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string][]string{
		"with AGENT_GUARD_RUN_ID":                 {"AGENT_GUARD_RUN_ID", testRun},
		"with AGENT_GUARD_CONTROL_API_URL":        {"AGENT_GUARD_CONTROL_API_URL", fr.URL},
		"with AGENT_GUARD_CONTROL_API_TOKEN_FILE": {"AGENT_GUARD_CONTROL_API_TOKEN_FILE", controlToken},
	} {
		t.Run(name, func(t *testing.T) {
			assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL, extra...)), "AGENT_GUARD_RUN_RELAY is exclusive")
		})
	}
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL, "AGENT_GUARD_RUN_RELAY", "true")), "must be 1 or unset")
	o := runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL, "AGENT_GUARD_HOOK_FAIL_OPEN", "1"))
	assertBlocked(t, "claude-code", o, "AGENT_GUARD_RUN_RELAY=1 is never fail-open")
	if len(fr.all()) != 0 || gw.calls() != 0 {
		t.Fatalf("a refused configuration reached the relay: %+v, gateway calls %d", fr.all(), gw.calls())
	}
	// None of the three modes is the "is required" block.
	for name, env := range map[string]func(string) string{
		"AGENT_GUARD_RUN_ID": testEnv(t, fr.URL),
		"direct":             ownRunEnv(t, fr.URL, fr.URL),
		"relay":              relayEnv(t, fr.URL),
	} {
		if _, err := loadConfig(env); err != nil {
			t.Fatalf("%s mode: %v", name, err)
		}
	}
}

// TestRelayStartUnreachable (F25, F40).
func TestRelayStartUnreachable(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	unreachable := "control-api could not be reached to start the agent's run through the Tool Gateway's run relay, so the action is blocked (fail closed)"
	fr := newFakeRelay(t, gw)
	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusServiceUnavailable, runTaintDown })
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL)), unreachable)
	o := runHook(t, "claude-code", ccEvent("s1"), relayEnv(t, closedURL))
	assertBlocked(t, "claude-code", o, unreachable)
	if strings.Contains(o.stdout+o.stderr, strings.TrimPrefix(closedURL, "http://")) {
		t.Fatalf("the output names the relay: %+v", o)
	}
	fr.fc.set(func(fc *fakeControl) {
		fc.status, fc.body = http.StatusNotFound, `{"code":"ERROR_CODE_V1_NOT_FOUND","message":"not found","request_id":"01999999-0000-7000-8000-0000000000f2","details":[]}`
	})
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL)),
		"the Tool Gateway's run relay refused to start the agent's run (HTTP 404)")
	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusBadGateway, runTaintDown })
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL)),
		"the Tool Gateway's run relay could not pass on control-api's answer (HTTP 502)")
	err := relayStartErr(t, fr)
	var re *runError
	if !errors.As(err, &re) || errors.Is(err, errRunUnreachable) {
		t.Fatalf("a relay 502 = %v, want a *runError that is not errRunUnreachable", err)
	}
	if gw.calls() != 0 {
		t.Fatal("the gateway was asked without a run")
	}
}

// TestRelayRotationFallsBack (F26, F40).
func TestRelayRotationFallsBack(t *testing.T) {
	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	gw := newFakeGateway(t, decisionAllow)
	fr := newFakeRelay(t, gw)
	env := relayEnv(t, fr.URL)
	setClock(t, T)
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	r1 := fr.fc.started()[0]

	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusServiceUnavailable, runTaintDown })
	setClock(t, T.Add(26*time.Minute))
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	if lastNamed(t, gw) != r1 || len(fr.of(relayEndPath)) != 0 {
		t.Fatalf("relay down in the last sixth: named %s, ends %v", lastNamed(t, gw), fr.of(relayEndPath))
	}
	calls := gw.calls()
	setClock(t, T.Add(31*time.Minute))
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), env),
		"control-api could not be reached to start the agent's run through the Tool Gateway's run relay")
	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusForbidden, `{}` })
	setClock(t, T.Add(26*time.Minute))
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), env),
		"the Tool Gateway's run relay refused to start the agent's run (HTTP 403)")
	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusBadGateway, runTaintDown })
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), env),
		"the Tool Gateway's run relay could not pass on control-api's answer (HTTP 502)")
	if gw.calls() != calls {
		t.Fatal("a blocked rotation asked the gateway")
	}
}

// TestRelayRateLimitedAtRotation (F42).
func TestRelayRateLimitedAtRotation(t *testing.T) {
	T := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	limited := "the Tool Gateway's run relay refused to start the agent's run: over its per-minute limit (HTTP 429)"
	limitedBody := `{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED","message":"rate limited","request_id":"01999999-0000-7000-8000-0000000000f2","details":[]}`
	gw := newFakeGateway(t, decisionAllow)

	fresh := newFakeRelay(t, gw)
	fresh.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusTooManyRequests, limitedBody })
	assertBlocked(t, "claude-code", runViaRelay(t, fresh, "claude-code", ccEvent("s1"), relayEnv(t, fresh.URL)), limited)
	err := relayStartErr(t, fresh)
	var re *runError
	if !errors.Is(err, errRelayLimited) || !errors.As(err, &re) || errors.Is(err, errRunUnreachable) {
		t.Fatalf("a relay 429 = %v, want errRelayLimited", err)
	}

	fr := newFakeRelay(t, gw)
	env := relayEnv(t, fr.URL)
	setClock(t, T)
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	r1 := fr.fc.started()[0]
	fr.fc.set(func(fc *fakeControl) { fc.status, fc.body = http.StatusTooManyRequests, limitedBody })
	setClock(t, T.Add(26*time.Minute))
	mustAllow(t, runViaRelay(t, fr, "claude-code", ccEvent("s1"), env))
	if lastNamed(t, gw) != r1 {
		t.Fatalf("a 429 at rotation named %s, want R1", lastNamed(t, gw))
	}
	setClock(t, T.Add(31*time.Minute))
	assertBlocked(t, "claude-code", runViaRelay(t, fr, "claude-code", ccEvent("s1"), env), limited)
}

// TestRelayHookAnswersWithinItsTimeout (F27).
func TestRelayHookAnswersWithinItsTimeout(t *testing.T) {
	gw := newFakeGateway(t, decisionAllow)
	fr := newFakeRelay(t, gw)
	fr.fc.set(func(fc *fakeControl) { fc.startDelay = 3 * time.Second })
	began := time.Now()
	o := runViaRelay(t, fr, "claude-code", ccEvent("s1"), relayEnv(t, fr.URL, "AGENT_GUARD_HOOK_TIMEOUT_SECONDS", "1"))
	if took := time.Since(began); took >= 1500*time.Millisecond {
		t.Fatalf("a held relay start answered after %s, want under 1.5 s", took)
	}
	if o.code != 2 && !(o.code == 0 && strings.Contains(o.stderr, "AGENT_GUARD_HOOK_FAIL_OPEN")) {
		t.Fatalf("held relay start = %+v, want a block or a fail-open allow", o)
	}
}
