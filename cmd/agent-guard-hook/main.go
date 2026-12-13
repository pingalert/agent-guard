// Command agent-guard-hook asks the Tool Gateway whether a coding agent may take an action, from inside
// the agent's own pre-action hook. One binary, one adapter per agent:
//
//	agent-guard-hook claude-code   Claude Code PreToolUse command hook (exit 0 proceed, exit 2 block, reason on stderr)
//	agent-guard-hook cursor        Cursor hooks file, version 1 (beforeShellExecution, beforeMCPExecution; JSON permission on stdout)
//	agent-guard-hook generic       {"kind","target","args"} in, {"decision",...} out; exit 0 allow, 1 otherwise
//
// The hook event is read from stdin and mapped to one of four capabilities
// (<AGENT_GUARD_CAPABILITY_PREFIX>.shell|edit|fetch|exec) with the command, path, URL or tool name as its
// arguments. agent-guard-hook sends it to POST /v1/tool-gateway/invoke as a dry run: the gateway applies
// the tenant's policy, risk gate and holds and writes its audit and decision rows, and runs
// nothing. The agent runs the action itself when the answer is allow.
//
// Verdicts: 200 allow; 403 deny; 412 reason=steer a block naming the alternative; 412
// reason=hitl_required a block with the approvals link; any other refusal of the caller (400,
// 401, 404, 409, 429, other 412 holds) a block with its reason. A gateway that cannot be reached
// (transport error, time-out, 5xx, a redirect or a body that is not the contract) is a block
// unless AGENT_GUARD_HOOK_FAIL_OPEN=1, which lets the action proceed and logs that it did on stderr (and,
// for Claude Code and Cursor, in the answer shown to the user). A 200 that is not the gateway's
// dry-run allow of this action, every 4xx, a malformed event, a missing or malformed setting and
// a panic are always a block.
//
// Environment (docs/operator/coding-agent-hooks.md):
//
//	AGENT_GUARD_GATEWAY_URL           https://host[:port] of the Tool Gateway (http for a loopback host only)
//	AGENT_GUARD_AGENT_TOKEN_FILE      file holding the agent's bearer credential for the gateway audience
//	AGENT_GUARD_TENANT_ID, AGENT_GUARD_AGENT_ID, AGENT_GUARD_AGENT_VERSION_ID   UUIDv7 identities
//	AGENT_GUARD_CONTROL_API_URL       https://host[:port] of control-api, where the hook starts the agent's own
//	                         attached run (http for a loopback host only)
//	AGENT_GUARD_CONTROL_API_TOKEN_FILE  file holding the agent's bearer credential for the control-api audience
//	AGENT_GUARD_STATE_DIR             optional: the run state (default $XDG_STATE_HOME/agent-guard-hook, else
//	                         $HOME/.local/state/agent-guard-hook)
//	AGENT_GUARD_RUN_ID                optional: a UUIDv7 run the operator started and manages; exclusive with
//	                         AGENT_GUARD_CONTROL_API_URL and AGENT_GUARD_CONTROL_API_TOKEN_FILE (then nothing is started)
//	AGENT_GUARD_RUN_RELAY             optional: 1 starts and ends the agent's own run through the Tool Gateway's
//	                         run relay at AGENT_GUARD_GATEWAY_URL with AGENT_GUARD_AGENT_TOKEN_FILE (hosted topologies,
//	                        ); exclusive with AGENT_GUARD_RUN_ID and AGENT_GUARD_CONTROL_API_URL; refused with
//	                         AGENT_GUARD_HOOK_FAIL_OPEN=1
//	AGENT_GUARD_ENVIRONMENT           the call's environment (as the tool versions name it)
//	AGENT_GUARD_DELEGATED_BY          optional: the user the agent acts for (delegation chain)
//	AGENT_GUARD_PURPOSE, AGENT_GUARD_CAPABILITY_PREFIX, AGENT_GUARD_TOOL_VERSION, AGENT_GUARD_POLICY_BUNDLE_ID, AGENT_GUARD_POLICY_VERSION,
//	AGENT_GUARD_POLICY_DIGEST, AGENT_GUARD_CONSOLE_URL, AGENT_GUARD_HOOK_TIMEOUT_SECONDS, AGENT_GUARD_HOOK_FAIL_OPEN   optional
//
// The SDKs read no environment variables (their constructors take every value as an argument);
// the AGENT_GUARD_* names exist only here. docs/operator/coding-agent-hooks.md maps each to the SDK argument.
// The Claude Code and Cursor message shapes follow the vendors' hook documentation as of the
// report. The envelope's policy reference (AGENT_GUARD_POLICY_*) defaults to agent-guard-hook, 1 and unpinned and is
// informational only.
//
// The agent's run (runs.go): without AGENT_GUARD_RUN_ID the hook starts an attached run of the
// agent on control-api, keeps its id in a private state file per session, starts a fresh one
// before the run's lease ends, and ends the session's run on Claude Code's SessionEnd. One hook
// event runs under one deadline of AGENT_GUARD_HOOK_TIMEOUT_SECONDS. A run start control-api does not answer
// is a block unless AGENT_GUARD_HOOK_FAIL_OPEN=1, as for the gateway; a refused start is always a block.
//
// The credentials are never printed or logged.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
)

const maxEventBytes = 16 << 20

const usage = "usage: agent-guard-hook claude-code|cursor|generic < event.json"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv, newHTTPClient()))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, client *http.Client) (code int) {
	if len(args) != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	name := args[0]
	ad := newAdapter(name)
	if ad == nil {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	// A panic is answered as a block in the adapter's own form: Cursor and the generic contract
	// would read a bare crash (exit 2, nothing on stdout) as something other than a block.
	defer func() {
		if recover() != nil {
			code = ad.respond(blocked("agent-guard-hook failed"), stdout, stderr)
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(stdin, maxEventBytes+1))
	if err != nil || len(raw) > maxEventBytes {
		return ad.respond(blocked("agent-guard-hook could not read the hook event"), stdout, stderr)
	}
	act, governed, err := ad.parse(raw)
	if err != nil {
		return ad.respond(blocked("agent-guard-hook could not read the hook event: "+err.Error()), stdout, stderr)
	}
	if !governed {
		if act.End {
			endSession(client, getenv, name, act.Session) // best effort, never a block
		}
		return ad.respond(verdict{Decision: decisionAllow}, stdout, stderr)
	}
	cfg, err := loadConfig(getenv)
	if err != nil {
		return ad.respond(blocked("agent-guard-hook is not configured: "+err.Error()), stdout, stderr)
	}
	v, err := decide(context.Background(), client, cfg, name, act)
	var ce *configError
	var re *runError
	switch {
	case errors.As(err, &ce):
		v = blocked("agent-guard-hook is not configured: " + ce.Error())
	case errors.As(err, &re):
		v = blocked(re.Error())
	case err != nil:
		cause := errUnreachable
		switch {
		case errors.Is(err, errRelayUnreachable):
			cause = errRelayUnreachable //
		case errors.Is(err, errRunUnreachable):
			cause = errRunUnreachable
		}
		if cfg.failOpen {
			warning := fmt.Sprintf("agent-guard-hook: WARNING: %s; AGENT_GUARD_HOOK_FAIL_OPEN=1 lets this %s action proceed unchecked", cause, act.Kind)
			fmt.Fprintln(stderr, warning)
			v = verdict{Decision: decisionAllow, Reason: "fail-open: " + cause.Error(), Warning: warning}
		} else {
			v = blocked(cause.Error() + ", so the action is blocked (fail closed)")
		}
	}
	return ad.respond(v, stdout, stderr)
}

func blocked(reason string) verdict { return verdict{Decision: decisionDeny, Reason: reason} }
