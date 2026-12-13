"""Required OTel attribute emission for attached agents.

The exact attribute names are owned by internal/exec/toolgw/observe (P3-M02-
S04-T01), which fails a privileged tool invocation closed when any of them is
missing on a span. This module copies the names verbatim -- never renamed,
never reordered -- and sdks/python/tests/test_recorded_server.py cross-checks
this tuple against that Go source so the two can never silently drift.

Emission never imports the `opentelemetry` package (deploy/toolchain.toml
pins no Python package). Instead `emit` accepts any span-like object that
exposes `set_attribute(name, value)` -- the same duck-typed shape an
`opentelemetry.trace.Span` already has -- so a host application that already
depends on the real OTel SDK can pass its live span straight through with no
import from this package.
"""

from __future__ import annotations

from typing import Protocol

from .envelope import AttachContext

# Verbatim copy of internal/exec/toolgw/observe.RequiredAttributes, in the
# same order. Do not add, remove, rename, or reorder without also updating
# that Go source; the cross-check test fails closed on drift.
REQUIRED_ATTRIBUTES = (
    "platform.tenant.id",
    "platform.principal.id",
    "platform.pack.id",
    "platform.agent.id",
    "platform.agent_version.id",
    "platform.agent_run.id",
    "platform.purpose",
    "platform.capability",
    "platform.environment",
)


class MissingAttributesError(RuntimeError):
    def __init__(self, missing: list[str]):
        self.missing = list(missing)
        super().__init__(f"missing required OTel attributes: {', '.join(self.missing)}")


class SpanLike(Protocol):
    def set_attribute(self, key: str, value: object) -> None: ...


def build_attributes(ctx: AttachContext, capability: str) -> dict[str, str]:
    """Returns only the attributes that are actually present (non-empty);
    a caller that wants the fail-closed guarantee should use `emit`, which
    raises MissingAttributesError when any REQUIRED_ATTRIBUTES key is absent
    from this dict."""
    values = {
        "platform.tenant.id": ctx.tenant_id,
        "platform.principal.id": ctx.principal.id if ctx.principal else "",
        "platform.pack.id": ctx.pack_id,
        "platform.agent.id": ctx.agent_id,
        "platform.agent_version.id": ctx.agent_version_id,
        "platform.agent_run.id": ctx.agent_run_id,
        "platform.purpose": ctx.purpose,
        "platform.capability": capability or "",
        "platform.environment": ctx.environment,
    }
    present = {k: v for k, v in values.items() if v}
    missing = [name for name in REQUIRED_ATTRIBUTES if name not in present]
    if missing:
        raise MissingAttributesError(missing)
    return present


def emit(span: SpanLike | None, ctx: AttachContext, capability: str) -> dict[str, str]:
    """Fail-closed: raises MissingAttributesError before any span is touched
    (and before the caller's HTTP client sends anything) if a required
    attribute is missing. Returns the emitted attribute dict either way, so
    a caller with no span can still inspect what would have been emitted."""
    attrs = build_attributes(ctx, capability)
    if span is not None:
        for key, value in attrs.items():
            span.set_attribute(key, value)
    return attrs
