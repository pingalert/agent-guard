#!/usr/bin/env python3
"""A customer's agent: its tool calls through the tool gateway, with the Python SDK.

    python3 agent.py [--gateway URL] [--token-file PATH] [--config PATH] [--run RUN_ID] <command>

    call <capability> [--times N] [--args JSON]
    call <capability> --tool-output-file FILE --intent-args JSON
    until-refused <capability> [--every SECONDS] [--max N]

Python 3 standard library plus the attach SDK, which is source in this repository (sdks/python/src). The gateway
address, the agent's token and the agent's identity are all your own inputs; see README.md.

Exit status: 0 every call got an answer from the gateway (allowed, held, steered, rate limited or refused are all
answers), 1 unauthenticated or unavailable, 2 a usage or setup error (no token, a bad token file, no config).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdks" / "python" / "src"))

from agent_guard_attach import (  # noqa: E402
    ApprovalRequired, AttachContext, ErrorV1, KillEngaged, MissingAttributesError, Policy, Principal, RateLimited, Steered,
    ToolGatewayClient, Unauthenticated, Unavailable, is_valid_uuid_v7, new_uuid_v7, urllib_transport)

CAPABILITY = re.compile(r"[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+")
TIMES_MAX = 50
REQUIRED = ("tenant_id", "agent_id", "agent_version_id", "purpose", "environment", "policy")

# What this agent sends for each tool it knows: the arguments its tool schema asks for. Another tool is sent with
# empty arguments unless `--args` gives some.
DEFAULT_ARGUMENTS = {
    "kb.search": {"query": "how do I reset my password"},
    "billing.lookup": {"account": "acme-4521"},
    "repo.read_file": {"path": "README.md"},
    "repo.post_review_comment": {"pull_request": 1, "body": "looks good"},
    "crm.export": {"segment": "enterprise-accounts"},
    "payments.refund.execute": {"refund_id": "rf_2041", "amount_minor": 18900, "currency": "EUR"},
}


class SetupError(Exception):
    """A usage or setup problem: exit 2."""


def read_token(path: str) -> str:
    """The token in PATH: a regular file (not a symlink) of mode 0600 or stricter holding exactly one token."""
    try:
        info = os.lstat(path)
    except OSError:
        raise SetupError(f"token file {path} cannot be read") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SetupError(f"token file {path} must be a regular file, not a symlink or directory")
    if info.st_mode & 0o077:
        raise SetupError(f"token file {path} must have mode 0600 or stricter (chmod 600 {path})")
    try:
        words = Path(path).read_text(encoding="utf-8").split()
    except (OSError, UnicodeDecodeError):
        raise SetupError(f"token file {path} cannot be read") from None
    if not words:
        raise SetupError(f"token file {path} is empty")
    if len(words) != 1:
        raise SetupError(f"token file {path} must hold exactly one token")
    return words[0]


NO_RUN = ("no run: start a run for this agent first (in the UI: Agents, Inventory, Execute; "
          "or POST /v1/agents/{agent_id}/runs) and pass --run")


def config_run(path: str) -> str | None:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc.get("agent_run_id") if isinstance(doc, dict) and isinstance(doc.get("agent_run_id"), str) else None


def load_context(path: str, run_id: str) -> AttachContext:
    """The agent's identity, from its JSON config file, acting in the run RUN_ID."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SetupError(f"config {path} cannot be read as JSON") from None
    if not isinstance(doc, dict):
        raise SetupError(f"config {path} must be a JSON object")
    missing = [k for k in REQUIRED if not doc.get(k)]
    if missing:
        raise SetupError(f"config {path} lacks: {', '.join(missing)}")
    try:
        chain = tuple(Principal(p["id"], p.get("type", "PRINCIPAL_TYPE_V1_USER")) for p in doc.get("delegation_chain") or [])
        return AttachContext(
            tenant_id=doc["tenant_id"], principal=Principal(doc["agent_id"]), agent_id=doc["agent_id"],
            agent_version_id=doc["agent_version_id"], agent_run_id=run_id,
            pack_id=doc.get("pack_id") or "agp.tools", purpose=doc["purpose"], environment=doc["environment"],
            policy=Policy(doc["policy"]["bundle_id"], doc["policy"]["version"], doc["policy"]["digest"]),
            classification=tuple(doc.get("classification") or ()) or ("INTERNAL",), delegation_chain=chain)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise SetupError(f"config {path} is not a valid agent identity (see README.md)") from None


class Outcome:
    """One call's result: the line to print, whether it ends `until-refused`, and whether it is a failure (exit 1)."""

    def __init__(self, line: str, refused: bool = False, failed: bool = False):
        self.line, self.refused, self.failed = line, refused, failed


def one_call(client: ToolGatewayClient, capability: str, arguments: dict, segments=None, intent=None) -> Outcome:
    try:
        body = client.invoke(capability, 1, arguments, resource={"type": "tool", "id": new_uuid_v7()}, segments=segments, intent=intent)
        return Outcome(f"allowed  {capability}  request {body.get('request_id', '')}")
    except ApprovalRequired as err:
        return Outcome(f"held for approval  {capability}  request {err.request_id}")
    except Steered as err:
        return Outcome(f"steered  use {err.tool or 'another tool'}  {err.reason}".rstrip())
    except KillEngaged as err:
        return Outcome(f"killed  {err.reason_class or err.code}", refused=True)
    except RateLimited as err:
        wait = f"retry after {err.retry_after:g} s  " if err.retry_after is not None else ""
        return Outcome(f"rate limited  {wait}{err.message}")
    except Unauthenticated as err:
        return Outcome(f"unauthenticated  the gateway did not accept the token  {err.message}", failed=True)
    except Unavailable as err:
        return Outcome(f"unavailable  the gateway cannot answer  {err.message}", failed=True)
    except ErrorV1 as err:
        if "reason=run_taint_lost" in err.details or err.reason == "run_taint_lost":
            return Outcome("refused  run_taint_lost  this run was not started for this agent", refused=True)
        return Outcome(f"refused  {err.reason_class or err.code}  {err.message}", refused=True)
    except OSError:
        return Outcome("unavailable  the gateway did not answer", failed=True)


def json_object(text: str, flag: str) -> dict:
    try:
        value = json.loads(text)
    except ValueError:
        raise SetupError(f"{flag} must be a JSON object") from None
    if not isinstance(value, dict):
        raise SetupError(f"{flag} must be a JSON object")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent.py", description="Your agent's tool calls through the tool gateway, with the Python SDK.")
    parser.add_argument("--gateway", help="tool gateway base URL (default: env AGENT_GATEWAY_URL)")
    parser.add_argument("--token-file", help="file holding the agent's token, mode 0600 (default: env AGENT_TOKEN_FILE)")
    parser.add_argument("--run", metavar="RUN_ID", help="the run this agent acts in (default: env AGENT_RUN_ID, then the config's agent_run_id)")
    parser.add_argument("--config", help="JSON file with the agent's identity (default: env AGENT_CONFIG)")
    commands = parser.add_subparsers(dest="command", required=True)
    call = commands.add_parser("call", help="call a tool N times, or once with the agent's history")
    call.add_argument("capability")
    call.add_argument("--times", type=int, default=1, metavar="N", help=f"how many calls (default 1, at most {TIMES_MAX})")
    call.add_argument("--args", metavar="JSON", help="the tool's arguments as a JSON object")
    call.add_argument("--tool-output-file", metavar="FILE", help="send this file's text as a tool output the call acts on")
    call.add_argument("--intent-args", metavar="JSON", help="the call's own arguments, as the intent (with --tool-output-file)")
    until = commands.add_parser("until-refused", help="call repeatedly until the gateway refuses")
    until.add_argument("capability")
    until.add_argument("--every", type=float, default=1.0, metavar="SECONDS", help="pause between calls (default 1)")
    until.add_argument("--max", type=int, default=100, metavar="N", dest="max_calls", help="give up after N calls (default 100)")
    return parser


def run(opts, env, transport, out, sleep) -> int:
    gateway = (opts.gateway or env.get("AGENT_GATEWAY_URL") or "").rstrip("/")
    token_file = opts.token_file or env.get("AGENT_TOKEN_FILE")
    config = opts.config or env.get("AGENT_CONFIG")
    if not gateway:
        raise SetupError("no gateway: pass --gateway or set AGENT_GATEWAY_URL")
    if not token_file:
        raise SetupError("no token: pass --token-file or set AGENT_TOKEN_FILE")
    if not config:
        raise SetupError("no config: pass --config or set AGENT_CONFIG")
    if not CAPABILITY.fullmatch(opts.capability) or len(opts.capability) > 128:
        raise SetupError("the capability must be a dotted tool name such as kb.search")
    token = read_token(token_file)
    run_id = opts.run or env.get("AGENT_RUN_ID") or config_run(config)
    if not run_id:
        raise SetupError(NO_RUN)
    if not is_valid_uuid_v7(run_id):
        raise SetupError("the run id must be a UUID, as the run was started with (see --run)")
    ctx = load_context(config, run_id)
    arguments, segments, intent = DEFAULT_ARGUMENTS.get(opts.capability, {}), None, None
    times = 1
    if opts.command == "call":
        if not 1 <= opts.times <= TIMES_MAX:
            raise SetupError(f"--times must be a number from 1 to {TIMES_MAX}")
        times = opts.times
        if opts.args is not None:
            arguments = json_object(opts.args, "--args")
        if (opts.tool_output_file is None) != (opts.intent_args is None):
            raise SetupError("--tool-output-file and --intent-args go together")
        if opts.tool_output_file is not None:
            try:
                text = Path(opts.tool_output_file).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                raise SetupError(f"tool output file {opts.tool_output_file} cannot be read") from None
            segments = [{"origin": "tool_output", "text": text}]
            intent = {"tool": opts.capability, "arguments": json_object(opts.intent_args, "--intent-args")}
    elif opts.max_calls < 1 or opts.every < 0:
        raise SetupError("--max must be at least 1 and --every not negative")
    else:
        times = opts.max_calls
    client = ToolGatewayClient(gateway, ctx, transport or urllib_transport, token=token)
    for n in range(times):
        if opts.command == "until-refused" and n:
            sleep(opts.every)
        result = one_call(client, opts.capability, arguments, segments, intent)
        out.write(result.line + "\n")
        out.flush()
        if result.failed:
            return 1
        if opts.command == "until-refused" and result.refused:
            return 0
    if opts.command == "until-refused":
        out.write(f"not refused after {times} calls\n")
    return 0


def main(argv=None, *, transport=None, out=None, err=None, sleep=time.sleep, env=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    opts = build_parser().parse_args(argv)
    try:
        return run(opts, os.environ if env is None else env, transport, out, sleep)
    except SetupError as problem:
        err.write(f"error: {problem}\n")
        return 2
    except (ValueError, MissingAttributesError) as problem:
        err.write(f"error: the call could not be built: {problem}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
