package main

// The agent's own attached run. The Tool Gateway denies a call that
// names a run whose run taint was never started (run_taint_lost), so agent-guard-hook names a run it started
// itself: POST /v1/agents/{id}/runs on control-api, attached, with the agent's own credential for
// the control-api audience (AGENT_GUARD_CONTROL_API_TOKEN_FILE). agent-guard-hook is one process per hook event, so
// the run id is kept between events in a private state file, one per control-api URL, tenant,
// agent, version, environment, purpose, adapter and hook session (Claude Code session_id, Cursor
// conversation_id, the generic request's session). A run is used until five sixths of its lease
// (lease_until - started_at, as control-api reports it; 30 minutes when it reports none) have
// passed on this machine's clock; then a new run is started and the old one ended. Claude Code's
// SessionEnd ends the session's run. With AGENT_GUARD_RUN_ID set, agent-guard-hook names that run (one the operator
// started and manages) and starts and ends nothing. One hook event runs under one deadline of
// AGENT_GUARD_HOOK_TIMEOUT_SECONDS (decide), so agent-guard-hook answers within it plus local file work.
//
// with AGENT_GUARD_RUN_RELAY=1 (hosted topologies, where the agent holds no control-api
// credential) the same cycle runs through the Tool Gateway's run relay at AGENT_GUARD_GATEWAY_URL's origin,
// with the agent's gateway token (AGENT_GUARD_AGENT_TOKEN_FILE): POST /v1/tool-gateway/runs with the closed
// body {agent_version_id, purpose, environment} (the relay names the agent from the SVID and forces
// attached) and POST /v1/tool-gateway/runs/end with {run_id, state}. The state file is keyed by the
// relay's origin, never shared with the direct mode. A relay 502 is a refusal (no fallback), a relay
// 429 is a refusal that the rotation fallback still covers, and AGENT_GUARD_HOOK_FAIL_OPEN=1 is refused
// with the relay.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	runsPathFormat  = "/v1/agents/%s/runs"
	endPathFormat   = "/v1/agents/%s/runs/%s/end"
	relayStartPath  = "/v1/tool-gateway/runs"     // the Tool Gateway's run relay (AGENT_GUARD_RUN_RELAY=1)
	relayEndPath    = "/v1/tool-gateway/runs/end" //
	stateVersion    = 1
	maxStateBytes   = 4 << 10
	maxSessionBytes = 256
	// fallbackLease is the lease taken when control-api reports none (its run taint is off): the
	// local compose lease.
	fallbackLease = 30 * time.Minute
	maxLease      = 24 * time.Hour
	// staleLock: a lock older than this was left by a hook that died. A live hook holds the lock at
	// most AGENT_GUARD_HOOK_TIMEOUT_SECONDS (decide's deadline), which loadConfig bounds at 60 s.
	staleLock = 60 * time.Second
	lockPoll  = 25 * time.Millisecond
)

// clock is the wall clock the run state is kept by; tests replace it.
var clock = time.Now

// errRunUnreachable marks a run start control-api did not answer (transport error, time-out, 1xx,
// 3xx or 5xx). AGENT_GUARD_HOOK_FAIL_OPEN applies to it as to an unreachable gateway.
var errRunUnreachable = errors.New("control-api could not be reached to start the agent's run")

// errRelayUnreachable is errRunUnreachable through the Tool Gateway's run relay: the relay
// or control-api behind it did not answer. It is errRunUnreachable for the rotation fallback.
var errRelayUnreachable = fmt.Errorf("%w through the Tool Gateway's run relay", errRunUnreachable)

// errRelayLimited is the run relay's 429: a refusal, so never fail-open, but at
// rotation the previous run is still named while its lease holds, as when control-api is
// unreachable.
var errRelayLimited = &runError{"the Tool Gateway's run relay refused to start the agent's run: over its per-minute limit (HTTP 429)"}

// runError is control-api's refusal of the run start, or an answer that is not a started attached
// run, or an unusable session id: always a block, whatever AGENT_GUARD_HOOK_FAIL_OPEN says.
type runError struct{ msg string }

func (e *runError) Error() string { return e.msg }

// runState is one state file: the identity it is kept for, the run, and when to replace it.
type runState struct {
	Version        int       `json:"v"`
	ControlAPI     string    `json:"control_api"`
	TenantID       string    `json:"tenant_id"`
	AgentID        string    `json:"agent_id"`
	AgentVersionID string    `json:"agent_version_id"`
	Environment    string    `json:"environment"`
	Purpose        string    `json:"purpose"`
	Adapter        string    `json:"adapter"`
	Session        string    `json:"session"`
	RunID          string    `json:"run_id"`
	BegunAt        time.Time `json:"begun_at"`
	RotateAt       time.Time `json:"rotate_at"`
	// LeaseEnd is begun_at plus the lease: until then the run is still named when control-api cannot
	// be reached to replace it.
	LeaseEnd time.Time `json:"lease_end"`
}

// runOrigin is where the runs are started: control-api's URL, or the relay's gateway origin,
// so the two modes never share a state file.
func (c config) runOrigin() string {
	if c.relayBase != "" {
		return "relay:" + c.relayBase
	}
	return c.controlAPIURL
}

// runIdentity is the identity part of the state of this configuration, adapter and session.
func (c config) runIdentity(adapter, session string) runState {
	return runState{Version: stateVersion, ControlAPI: c.runOrigin(), TenantID: c.tenantID, AgentID: c.agentID,
		AgentVersionID: c.agentVersionID, Environment: c.environment, Purpose: c.purpose, Adapter: adapter, Session: session}
}

// stateName is the state file of an identity: a digest, so no part of a hook event reaches a path.
func stateName(id runState) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"agent-guard-hook/run/v1", id.ControlAPI, id.TenantID, id.AgentID, id.AgentVersionID,
		id.Environment, id.Purpose, id.Adapter, id.Session}, "\x00")))
	return hex.EncodeToString(sum[:]) + ".json"
}

// validSession: at most 256 bytes of printable characters ("" is the one session of an adapter
// whose events carry none).
func validSession(session string) bool {
	if len(session) > maxSessionBytes {
		return false
	}
	for _, r := range session {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// stateDirectory is AGENT_GUARD_STATE_DIR, else $XDG_STATE_HOME/agent-guard-hook, else $HOME/.local/state/agent-guard-hook.
func stateDirectory(getenv func(string) string) (string, error) {
	dir := getenv("AGENT_GUARD_STATE_DIR")
	switch {
	case dir != "":
	case getenv("XDG_STATE_HOME") != "":
		dir = filepath.Join(getenv("XDG_STATE_HOME"), "agent-guard-hook")
	case getenv("HOME") != "":
		dir = filepath.Join(getenv("HOME"), ".local", "state", "agent-guard-hook")
	default:
		return "", &configError{"AGENT_GUARD_STATE_DIR is required when neither XDG_STATE_HOME nor HOME is set"}
	}
	if !filepath.IsAbs(dir) {
		return "", &configError{"AGENT_GUARD_STATE_DIR (or XDG_STATE_HOME, HOME) must be an absolute path"}
	}
	return filepath.Clean(dir), nil
}

// openStateDir creates the directory (0700) and refuses one that is a link or that anyone but its
// owner may enter.
func openStateDir(dir string) (*os.Root, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) cannot be created"}
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) must be a directory with mode 0700 or stricter, not a link"}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) cannot be opened"}
	}
	return root, nil
}

// readState returns the state of want when its file is a private regular file whose identity is
// want's and whose run id is a UUIDv7; anything else is no state (it is replaced).
func readState(root *os.Root, name string, want runState) (runState, bool) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxStateBytes {
		return runState{}, false
	}
	raw, err := root.ReadFile(name)
	if err != nil || len(raw) > maxStateBytes {
		return runState{}, false
	}
	var st runState
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&st) != nil {
		return runState{}, false
	}
	got := st
	got.RunID, got.BegunAt, got.RotateAt, got.LeaseEnd = "", time.Time{}, time.Time{}, time.Time{}
	if got != want || !types.Valid(st.RunID) || !st.RotateAt.After(st.BegunAt) {
		return runState{}, false
	}
	return st, true
}

// writeState replaces the state file through a fresh private file and a rename.
func writeState(root *os.Root, name string, st runState) error {
	raw, err := json.Marshal(st)
	suffix, idErr := types.NewUUIDv7()
	if err != nil || idErr != nil {
		return &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) cannot be written"}
	}
	tmp := name + "." + suffix + ".tmp"
	if err = root.WriteFile(tmp, raw, 0o600); err != nil {
		_ = root.Remove(tmp)
		return &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) cannot be written"}
	}
	if err = root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return &configError{"the agent-guard-hook state directory (AGENT_GUARD_STATE_DIR) cannot be written"}
	}
	return nil
}

// lockState takes the state's lock file, waiting for another hook of the session for at most half
// of the time left before deadline (decide's one deadline); a lock older
// than staleLock is broken. It never blocks the hook: past half of the time left it goes on
// without the lock (at worst a second run is started), so a lock left by a hook killed while
// it held it never spends the whole deadline, and a lock file that cannot be made at all (an
// unwritable directory, which writeState then reports) is not waited for. Two hooks racing to
// break one stale lock cost at most one extra run. The returned func releases the lock.
func lockState(root *os.Root, name string, deadline time.Time) func() {
	waitUntil := time.Now().Add(time.Until(deadline) / 2) // half of the time left, then go on without the lock
	for {
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = root.Remove(name) }
		}
		if !errors.Is(err, os.ErrExist) {
			return func() {} // the lock cannot be made: waiting would only spend the deadline (F30)
		}
		if info, statErr := root.Lstat(name); statErr == nil && time.Since(info.ModTime()) > staleLock {
			if root.Remove(name) == nil {
				continue // left by a hook that died
			}
		}
		if !time.Now().Before(waitUntil) {
			return func() {}
		}
		time.Sleep(lockPoll)
	}
}

// rotationDue: the run is past its rotation time, or this machine's clock went back before it began.
func rotationDue(st runState) bool {
	now := clock()
	return !now.Before(st.RotateAt) || now.Before(st.BegunAt)
}

// decide resolves the run the call names (ensureRun) and asks the gateway with it, all under one
// deadline of AGENT_GUARD_HOOK_TIMEOUT_SECONDS: the lock wait, the start and the ask share it,
// and the superseded run is ended after the ask, only with the time left (none left: it is left
// running). agent-guard-hook so answers within its time-out plus local file work, and a vendor's hook
// time-out above AGENT_GUARD_HOOK_TIMEOUT_SECONDS never kills it mid-call.
func decide(ctx context.Context, client *http.Client, c config, adapter string, a action) (verdict, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout) // one deadline for the lock, the start and the ask
	defer cancel()
	runID, superseded, err := ensureRun(ctx, client, c, adapter, a.Session)
	if err != nil {
		return verdict{}, err
	}
	c.runID = runID
	v, err := ask(ctx, client, c, adapter, a)
	if superseded != "" && ctx.Err() == nil {
		endRun(ctx, client, c, superseded, "succeeded") // the superseded run, after the ask, only within the deadline
	}
	return v, err
}

// ensureRun returns the run id to name, and the run it supersedes (decide ends that one after the
// ask): AGENT_GUARD_RUN_ID, else the session's current run, started when there is none or it is due for
// rotation. Every step runs under ctx's deadline (decide's).
func ensureRun(ctx context.Context, client *http.Client, c config, adapter, session string) (runID, superseded string, err error) {
	if c.runID != "" {
		return c.runID, "", nil // AGENT_GUARD_RUN_ID: a run the operator started and manages
	}
	if !validSession(session) {
		return "", "", &runError{"the hook event's session id is not usable (at most 256 printable characters)"}
	}
	root, err := openStateDir(c.stateDir)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	want := c.runIdentity(adapter, session)
	name := stateName(want)
	if current, ok := readState(root, name, want); ok && !rotationDue(current) {
		return current.RunID, "", nil
	}
	deadline, _ := ctx.Deadline()
	unlock := lockState(root, name+".lock", deadline)
	defer unlock()
	previous, havePrevious := readState(root, name, want)
	if havePrevious && !rotationDue(previous) {
		return previous.RunID, "", nil // another hook of the session started it while this one waited
	}
	next, err := startRun(ctx, client, c, want)
	if err != nil {
		now := clock()
		eligible := errors.Is(err, errRunUnreachable) || errors.Is(err, errRelayLimited) // the relay's 429 too
		if havePrevious && eligible && !now.Before(previous.BegunAt) && now.Before(previous.LeaseEnd) {
			return previous.RunID, "", nil // control-api unreachable (or the relay over its limit) while the previous run's lease still holds
		}
		return "", "", err
	}
	if err = writeState(root, name, next); err != nil {
		endRun(ctx, client, c, next.RunID, "cancelled") // the state cannot be kept: no run is left running for it (F30)
		return "", "", err
	}
	if havePrevious {
		superseded = previous.RunID
	}
	return next.RunID, superseded, nil
}

// runToken is the credential the runs are started with: the agent's gateway token through the relay
//, its control-api token otherwise.
func runToken(c config) (string, error) {
	if c.relayBase != "" {
		return readToken(c.tokenFile)
	}
	return readTokenFile(c.controlTokenFile, "AGENT_GUARD_CONTROL_API_TOKEN_FILE")
}

// startRun starts one attached run of the agent version and returns its state.
func startRun(ctx context.Context, client *http.Client, c config, want runState) (runState, error) {
	token, err := runToken(c)
	if err != nil {
		return runState{}, err
	}
	unreachable, refused := errRunUnreachable, "control-api refused to start the agent's run"
	target := c.controlAPIURL + fmt.Sprintf(runsPathFormat, c.agentID)
	fields := map[string]any{"agent_version_id": c.agentVersionID, "purpose": c.purpose, "environment": c.environment, "attached": true}
	if c.relayBase != "" {
		// the relay names the agent from the SVID and forces attached; its body is closed.
		unreachable, refused, target = errRelayUnreachable, "the Tool Gateway's run relay refused to start the agent's run", c.relayBase+relayStartPath
		delete(fields, "attached")
	}
	key, err := types.NewUUIDv7()
	if err != nil {
		return runState{}, fmt.Errorf("%w: idempotency key", unreachable)
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return runState{}, fmt.Errorf("%w: request", unreachable)
	}
	begun := clock()
	status, contentType, raw, readable, err := postControl(ctx, client, c, target, token, "agent-guard-hook.run."+key, body, unreachable)
	if err != nil {
		return runState{}, err
	}
	if c.relayBase != "" && status == http.StatusBadGateway {
		// the relay's 502 is an answer (control-api refused the relay, or answered with a run the
		// relay may not pass on), never unreachable: a block, with no fail-open and no fallback.
		return runState{}, &runError{"the Tool Gateway's run relay could not pass on control-api's answer (HTTP 502)"}
	}
	if status < 200 || status >= 300 && status < 400 || status >= 500 {
		return runState{}, fmt.Errorf("%w: status %d", unreachable, status)
	}
	if c.relayBase != "" && status == http.StatusTooManyRequests {
		return runState{}, errRelayLimited // a refusal, which fallback still covers at rotation
	}
	if status != http.StatusCreated {
		return runState{}, &runError{refused + " (HTTP " + strconv.Itoa(status) + ")"}
	}
	if !readable {
		// a 201 whose body is over the limit or unreadable is an answer, not an unreachable platform.
		return runState{}, &runError{"control-api's answer is not a started attached run of this agent version"}
	}
	var run struct {
		ID             string     `json:"id"`
		TenantID       string     `json:"tenant_id"`
		AgentVersionID string     `json:"agent_version_id"`
		State          string     `json:"state"`
		Attached       bool       `json:"attached"`
		StartedAt      time.Time  `json:"started_at"`
		LeaseUntil     *time.Time `json:"lease_until"`
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	if !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") || json.Unmarshal(raw, &run) != nil || !types.Valid(run.ID) ||
		run.TenantID != c.tenantID || run.AgentVersionID != c.agentVersionID || run.State != "running" || !run.Attached || run.StartedAt.IsZero() {
		return runState{}, &runError{"control-api's answer is not a started attached run of this agent version"}
	}
	lease := fallbackLease
	if run.LeaseUntil != nil {
		if lease = run.LeaseUntil.Sub(run.StartedAt); lease <= 0 || lease > maxLease {
			return runState{}, &runError{"control-api's answer has a run lease out of range"}
		}
	}
	next := want
	next.RunID, next.BegunAt, next.RotateAt, next.LeaseEnd = run.ID, begun, begun.Add(lease-lease/6), begun.Add(lease)
	return next, nil
}

// endRun ends one of the agent's runs in state (succeeded, or cancelled for a run whose state could
// not be kept), best effort: its answer never changes a verdict.
func endRun(ctx context.Context, client *http.Client, c config, runID, state string) {
	token, tokenErr := runToken(c)
	key, keyErr := types.NewUUIDv7()
	target, fields := c.controlAPIURL+fmt.Sprintf(endPathFormat, c.agentID, runID), map[string]string{"state": state}
	if c.relayBase != "" {
		target, fields = c.relayBase+relayEndPath, map[string]string{"run_id": runID, "state": state} //
	}
	body, bodyErr := json.Marshal(fields)
	if tokenErr != nil || keyErr != nil || bodyErr != nil {
		return
	}
	_, _, _, _, _ = postControl(ctx, client, c, target, token, "agent-guard-hook.end."+key, body, errRunUnreachable)
}

// endSession is Claude Code's SessionEnd: the session's run is ended and its state removed, so a
// later event of the same session id starts a new run. It takes the session's lock (under the
// hook's one deadline), so it never runs between a PreToolUse's start and its state write.
// Nothing here is ever a block.
func endSession(client *http.Client, getenv func(string) string, adapter, session string) {
	c, err := loadConfig(getenv)
	if err != nil || c.runID != "" || !validSession(session) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout) // the hook's one deadline (F28)
	defer cancel()
	root, err := openStateDir(c.stateDir)
	if err != nil {
		return
	}
	defer root.Close()
	want := c.runIdentity(adapter, session)
	name := stateName(want)
	deadline, _ := ctx.Deadline()
	release := lockState(root, name+".lock", deadline) // not while a hook of the session is starting its run (F31)
	defer release()
	current, ok := readState(root, name, want)
	_ = root.Remove(name) // the session is over: a later event of it starts a new run
	if ok {
		endRun(ctx, client, c, current.RunID, "succeeded")
	}
}

// postControl sends one POST to target (control-api, or the Tool Gateway's run relay) with
// token; any failure to get an answer wraps unreachable. An answer whose body is over maxResponseBytes
// or cannot be read is returned with its status and readable false: the status decides, never
// fail-open (F38).
func postControl(ctx context.Context, client *http.Client, c config, target, token, key string, body []byte, unreachable error) (status int, contentType string, raw []byte, readable bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, false, fmt.Errorf("%w: request", unreachable)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", key)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, false, fmt.Errorf("%w: transport", unreachable) // the error text may carry the URL; it is not repeated
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	readable = err == nil && len(raw) <= maxResponseBytes
	return resp.StatusCode, resp.Header.Get("Content-Type"), raw, readable, nil
}
