"""The agent's configuration, read once from the environment. Nothing here is a credential: the
agent's two tokens (one per audience: the Tool Gateway's and control-api's) are files other
containers keep fresh, and this module only holds their paths."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agent_guard_attach import is_valid_uuid_v7

# The prompt object the summariser asks the model gateway to complete. The demo seeder writes it
# (deploy/local/demo/seed/story.json "agent_prompts"); a host test keeps the two equal.
PROMPT_REF = "demo/agent/support-copilot-summary.txt"
MODEL = "mock-echo"
# The longest loop pause that still lets fifteen calls finish inside the driver's wait.
MAX_LOOP_SECONDS = 10.0
# How long a run waits for a person to decide a held call before the agent stops waiting, in
# seconds (DEMO_AGENT_APPROVAL_WAIT_SECONDS). An approval itself expires after 24 hours.
APPROVAL_WAIT_SECONDS, MAX_APPROVAL_WAIT_SECONDS = 1800, 86400
# The id scripts/local_compose.py hands Compose for a service it does not start (a well-formed UUIDv7,
# so only this check tells it from a real id): an agent given it was started without recorded ids.
PLACEHOLDER_ID = "00000000-0000-7000-8000-000000000000"

_URL = re.compile(r"http://[a-z0-9]([a-z0-9.-]*[a-z0-9])?:[0-9]{1,5}")
_ADDR = re.compile(r"((?:[0-9]{1,3}\.){3}[0-9]{1,3}):([0-9]{1,5})")


class ConfigError(Exception):
    """One line that names the variable at fault and never repeats its value."""


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    tool_gateway_url: str
    control_api_url: str
    token_file: str
    # The agent's token for audience control-api: it files and reads its own approvals with it.
    control_token_file: str
    policy_file: str
    tenant_id: str
    agent_id: str
    version_ids: tuple
    grantor_id: str
    loop_seconds: float = 4.0
    approval_wait_seconds: int = APPROVAL_WAIT_SECONDS
    approval_poll_seconds: float = 2.0
    model: str = MODEL
    prompt_ref: str = PROMPT_REF


def _need(environ, name):
    value = environ.get(name, "")
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def _uuid(environ, name):
    value = _need(environ, name)
    if not is_valid_uuid_v7(value):
        raise ConfigError(f"{name} must be a lowercase UUIDv7")
    if value == PLACEHOLDER_ID:
        raise ConfigError(f"{name} is the all-zero placeholder id: the agent ids are not recorded (run deploy/local/demo/up.sh)")
    return value


def _url(environ, name):
    value = _need(environ, name)
    if _URL.fullmatch(value) is None:
        raise ConfigError(f"{name} must be http://host:port with no path and no user")
    return value


def _path(environ, name):
    value = _need(environ, name)
    if not value.startswith("/") or ".." in value.split("/"):
        raise ConfigError(f"{name} must be an absolute path")
    return value


def load(environ) -> Config:
    """Raises ConfigError on the first setting that is missing or malformed."""
    if environ.get("DEMO_AGENT_ENVIRONMENT", "") != "local":
        # The agent speaks to control-api with the local mock identity headers and serves an
        # unauthenticated control endpoint: it must never start anywhere else.
        raise ConfigError("DEMO_AGENT_ENVIRONMENT must be exactly local: this agent is a local demo")
    addr = _ADDR.fullmatch(_need(environ, "DEMO_AGENT_ADDR"))
    if addr is None or not 0 < int(addr[2]) < 65536:
        raise ConfigError("DEMO_AGENT_ADDR must be an IPv4 address and a port")
    versions = tuple(part for part in _need(environ, "DEMO_AGENT_VERSION_IDS").split(","))
    if PLACEHOLDER_ID in versions:
        raise ConfigError("DEMO_AGENT_VERSION_IDS is the all-zero placeholder id: the agent ids are not recorded (run deploy/local/demo/up.sh)")
    if not versions or len(versions) > 8 or len(set(versions)) != len(versions) or not all(is_valid_uuid_v7(v) for v in versions):
        raise ConfigError("DEMO_AGENT_VERSION_IDS must be one to eight distinct UUIDv7 values separated by commas")
    loop_seconds = 4.0
    if environ.get("DEMO_AGENT_LOOP_SECONDS", ""):
        try:
            loop_seconds = float(environ["DEMO_AGENT_LOOP_SECONDS"])
        except ValueError:
            loop_seconds = -1.0
        if not 0 <= loop_seconds <= MAX_LOOP_SECONDS:
            raise ConfigError(f"DEMO_AGENT_LOOP_SECONDS must be a number from 0 to {MAX_LOOP_SECONDS:g}")
    approval_wait = APPROVAL_WAIT_SECONDS
    if environ.get("DEMO_AGENT_APPROVAL_WAIT_SECONDS", ""):
        text = environ["DEMO_AGENT_APPROVAL_WAIT_SECONDS"]
        if re.fullmatch(r"[1-9][0-9]{0,4}", text) is None or int(text) > MAX_APPROVAL_WAIT_SECONDS:
            raise ConfigError(f"DEMO_AGENT_APPROVAL_WAIT_SECONDS must be a whole number of seconds from 1 to {MAX_APPROVAL_WAIT_SECONDS}")
        approval_wait = int(text)
    token_file, control_token_file = _path(environ, "DEMO_AGENT_TOKEN_FILE"), _path(environ, "DEMO_AGENT_CONTROL_TOKEN_FILE")
    if token_file == control_token_file:
        # One token has one audience: the same file for both would send the Tool Gateway's token to control-api.
        raise ConfigError("DEMO_AGENT_CONTROL_TOKEN_FILE must not be the file DEMO_AGENT_TOKEN_FILE names")
    return Config(
        host=addr[1], port=int(addr[2]),
        tool_gateway_url=_url(environ, "DEMO_AGENT_TOOL_GATEWAY_URL"),
        control_api_url=_url(environ, "DEMO_AGENT_CONTROL_PLANE_URL"),
        token_file=token_file, control_token_file=control_token_file,
        policy_file=_path(environ, "DEMO_AGENT_POLICY_FILE"),
        tenant_id=_uuid(environ, "DEMO_AGENT_TENANT_ID"),
        agent_id=_uuid(environ, "DEMO_AGENT_ID"),
        version_ids=versions,
        grantor_id=_uuid(environ, "DEMO_AGENT_GRANTOR_ID"),
        loop_seconds=loop_seconds, approval_wait_seconds=approval_wait,
    )
