"""ActionEnvelopeV1 construction (P0 contract, api/openapi/platform-v1.yaml
`components.schemas.ActionEnvelopeV1`; internal/shared/types canonical ID
rule). Standard library only -- no third-party dependency, per
deploy/toolchain.toml (no Python package is pinned there).

IDs are lowercase canonical UUIDv7 strings on the wire
(internal/shared/types.Valid / Parse). This module never accepts or emits a
non-canonical ID: every required identifier is checked before it leaves the
process, so a malformed value fails the caller here instead of the gateway.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

# Every pattern here is used with fullmatch: `$` would accept a trailing
# newline, which the gateway (Go `$` is end of text) does not.
UUID_V7_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)


class InvalidIDError(ValueError):
    """Raised when a value is not a lowercase canonical UUIDv7 string."""


def is_valid_uuid_v7(value: str) -> bool:
    return bool(UUID_V7_RE.fullmatch(value or ""))


def require_uuid_v7(value: str, field_name: str) -> str:
    if not is_valid_uuid_v7(value):
        raise InvalidIDError(f"{field_name} is not a canonical UUIDv7: {value!r}")
    return value


def new_uuid_v7() -> str:
    """Mirrors internal/shared/types.NewUUIDv7: 16 random bytes, top 48 bits
    set to the current Unix time in milliseconds (big-endian), version
    nibble 7, RFC 4122 variant bits."""
    b = bytearray(os.urandom(16))
    ms = int(time.time() * 1000)
    for i in range(5, -1, -1):
        b[i] = ms & 0xFF
        ms >>= 8
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def rfc3339nano_utc(dt: datetime | None = None) -> str:
    dt = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if dt.microsecond else dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_trace_context() -> dict:
    return {"trace_id": os.urandom(16).hex(), "span_id": os.urandom(8).hex()}


PRINCIPAL_TYPES = ("PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE", "PRINCIPAL_TYPE_V1_AGENT")
RISK_LEVELS = ("RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_HIGH")


@dataclass
class Principal:
    id: str
    type: str = "PRINCIPAL_TYPE_V1_AGENT"

    def to_dict(self) -> dict:
        require_uuid_v7(self.id, "principal.id")
        if self.type not in PRINCIPAL_TYPES:
            raise ValueError(f"principal.type is not a known PrincipalTypeV1: {self.type!r}")
        return {"id": self.id, "type": self.type}


@dataclass
class Policy:
    bundle_id: str
    version: str
    digest: str

    def to_dict(self) -> dict:
        for name, val in (("bundle_id", self.bundle_id), ("version", self.version), ("digest", self.digest)):
            if not val:
                raise ValueError(f"policy.{name} is required")
        return {"bundle_id": self.bundle_id, "version": self.version, "digest": self.digest}


@dataclass
class Risk:
    level: str = "RISK_LEVEL_V1_LOW"
    score: int = 0

    def to_dict(self) -> dict:
        if self.level not in RISK_LEVELS:
            raise ValueError(f"risk.level is not a known RiskLevelV1: {self.level!r}")
        if not (0 <= self.score <= 100):
            raise ValueError(f"risk.score must be 0..100: {self.score!r}")
        return {"level": self.level, "score": self.score}


@dataclass
class AttachContext:
    """Caller-supplied identity/purpose context shared by every tool and
    model call an attached agent makes. Every field here also feeds a
    required OTel attribute (see otel.py); leaving one empty is a caller
    error the SDK fails closed on before any network call."""

    tenant_id: str
    principal: Principal
    agent_id: str
    agent_version_id: str
    agent_run_id: str
    pack_id: str
    purpose: str
    environment: str
    policy: Policy
    classification: tuple = ()
    labels: dict = field(default_factory=dict)
    # Default delegation chain (a sequence of Principal) sent when an invoke
    # call gives none. With the gateway's identity pack on, an agent call
    # without a chain is refused (403 delegation_missing).
    delegation_chain: tuple = ()


# The gateway's envelope rules for labels (internal/shared/contracts/
# contracts.go ParseActionEnvelopeJSON): at most 32, key 1..64 bytes, value at
# most 256 printable ASCII characters, and no credential-shaped key or value.
DEFAULT_CLASSIFICATION = ("INTERNAL",)
MAX_LABELS = 32
_SENSITIVE_RE = re.compile(
    r"(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key|bearer\s|-----BEGIN)",
    re.I,
)
_CREDENTIAL_VALUE_RE = re.compile(r"(sk_live_[a-z0-9]{12,}|ghp_[a-z0-9]{16,}|AKIA[0-9A-Z]{16})", re.I)
_PRINTABLE_RE = re.compile(r"[ -~]*")


def build_labels(ctx: AttachContext) -> dict:
    """ctx.labels plus agent_run_id and agent_version_id from the context (the
    gateway reads the kill subject, the observe gate and the HITL call digest
    from these two labels). A supplied label with the same key and a different
    value raises ValueError. The result is checked against the gateway's label
    rules so a bad label fails here, not as a 400."""
    labels = {str(k): v for k, v in ctx.labels.items()}
    for key, value in (("agent_run_id", ctx.agent_run_id), ("agent_version_id", ctx.agent_version_id)):
        if key in labels and labels[key] != value:
            raise ValueError(f"label {key!r} conflicts with the context value")
        labels[key] = value
    if len(labels) > MAX_LABELS:
        raise ValueError(f"too many labels: {len(labels)} (max {MAX_LABELS})")
    for key, value in labels.items():
        if not isinstance(value, str):
            raise ValueError(f"label {key!r} value must be a string")
        if not key or len(key.encode("utf-8")) > 64 or len(value.encode("utf-8")) > 256 or not _PRINTABLE_RE.fullmatch(value):
            raise ValueError(f"label {key!r} has an invalid size or characters")
        if _SENSITIVE_RE.search(key) or _SENSITIVE_RE.search(value) or _CREDENTIAL_VALUE_RE.search(value):
            raise ValueError(f"label {key!r} looks like a credential and would be refused by the gateway")
    return labels


def build_envelope(
    ctx: AttachContext,
    capability: str,
    resource: dict,
    *,
    action_id: str | None = None,
    idempotency_key: str | None = None,
    risk: Risk | None = None,
    occurred_at: str | None = None,
    trace: dict | None = None,
    delegation_chain: tuple | list | None = None,
) -> dict:
    """Builds an ActionEnvelopeV1 dict matching the OpenAPI schema exactly.
    Every required identifier is validated as a canonical UUIDv7 before the
    envelope is returned; a malformed value raises InvalidIDError/ValueError
    instead of being sent to the gateway."""

    require_uuid_v7(ctx.tenant_id, "tenant_id")
    if not capability:
        raise ValueError("capability is required")
    if not ctx.purpose:
        raise ValueError("purpose is required")
    if not ctx.environment:
        raise ValueError("environment is required")
    if not isinstance(resource, dict) or not resource.get("type") or not resource.get("id"):
        raise ValueError("resource.type and resource.id are required")
    require_uuid_v7(resource["id"], "resource.id")

    action_id = action_id or new_uuid_v7()
    require_uuid_v7(action_id, "action_id")
    idempotency_key = idempotency_key or action_id
    if not idempotency_key:
        raise ValueError("idempotency_key is required")
    chain = ctx.delegation_chain if delegation_chain is None else delegation_chain
    for member in chain:
        if not isinstance(member, Principal):
            raise ValueError("delegation_chain members must be Principal instances")
    trace = trace or new_trace_context()
    if not re.fullmatch(r"[0-9a-f]{32}", trace.get("trace_id", "")):
        raise ValueError("trace.trace_id must be 32 lowercase hex characters")
    if not re.fullmatch(r"[0-9a-f]{16}", trace.get("span_id", "")):
        raise ValueError("trace.span_id must be 16 lowercase hex characters")

    return {
        "version": "1",
        "action_id": action_id,
        "tenant_id": ctx.tenant_id,
        "principal": ctx.principal.to_dict(),
        "delegation_chain": [p.to_dict() for p in chain],
        "purpose": ctx.purpose,
        "capability": capability,
        "resource": {"type": resource["type"], "id": resource["id"]},
        "environment": ctx.environment,
        "classification": list(ctx.classification) or list(DEFAULT_CLASSIFICATION),
        "labels": build_labels(ctx),
        "risk": (risk or Risk()).to_dict(),
        "policy": ctx.policy.to_dict(),
        "trace": {"trace_id": trace["trace_id"], "span_id": trace["span_id"]},
        "occurred_at": occurred_at or rfc3339nano_utc(),
        "idempotency_key": idempotency_key,
    }
