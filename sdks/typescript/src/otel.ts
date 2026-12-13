// Required OTel attribute emission for attached agents.
//
// The exact attribute names are owned by internal/exec/toolgw/observe
//, which fails a privileged tool invocation closed when any
// of them is missing on a span. This module copies the names verbatim --
// never renamed, never reordered -- and
// sdks/typescript/tests/recorded-server.test.ts cross-checks this list
// against that Go source so the two can never silently drift.
//
// Emission never imports an OpenTelemetry package (deploy/toolchain.toml
// pins no such dependency here). Instead `emit` accepts any span-like object
// that exposes `setAttribute(name, value)` -- the same duck-typed shape an
// `@opentelemetry/api` Span already has -- so a host application that
// already depends on the real OTel SDK can pass its live span straight
// through with no import from this package.

import type { AttachContext } from "./envelope.ts";

// Verbatim copy of internal/exec/toolgw/observe.RequiredAttributes, in the
// same order. Do not add, remove, rename, or reorder without also updating
// that Go source; the cross-check test fails closed on drift.
export const REQUIRED_ATTRIBUTES = [
  "platform.tenant.id",
  "platform.principal.id",
  "platform.pack.id",
  "platform.agent.id",
  "platform.agent_version.id",
  "platform.agent_run.id",
  "platform.purpose",
  "platform.capability",
  "platform.environment",
] as const;

export class MissingAttributesError extends Error {
  missing: string[];
  constructor(missing: string[]) {
    super(`missing required OTel attributes: ${missing.join(", ")}`);
    this.missing = missing;
    this.name = "MissingAttributesError";
  }
}

export interface SpanLike {
  setAttribute(key: string, value: unknown): void;
}

// Returns only the attributes that are actually present (non-empty); throws
// MissingAttributesError if any REQUIRED_ATTRIBUTES key would be absent.
export function buildAttributes(ctx: AttachContext, capability: string): Record<string, string> {
  const values: Record<string, string> = {
    "platform.tenant.id": ctx.tenantId,
    "platform.principal.id": ctx.principal ? ctx.principal.id : "",
    "platform.pack.id": ctx.packId,
    "platform.agent.id": ctx.agentId,
    "platform.agent_version.id": ctx.agentVersionId,
    "platform.agent_run.id": ctx.agentRunId,
    "platform.purpose": ctx.purpose,
    "platform.capability": capability ?? "",
    "platform.environment": ctx.environment,
  };
  const present: Record<string, string> = {};
  for (const [k, v] of Object.entries(values)) {
    if (v) present[k] = v;
  }
  const missing = REQUIRED_ATTRIBUTES.filter((name) => !(name in present));
  if (missing.length > 0) {
    throw new MissingAttributesError(missing);
  }
  return present;
}

// Fail-closed: throws MissingAttributesError before any span is touched (and
// before the caller's HTTP client sends anything) if a required attribute is
// missing. Returns the emitted attribute dict either way.
export function emit(span: SpanLike | undefined, ctx: AttachContext, capability: string): Record<string, string> {
  const attrs = buildAttributes(ctx, capability);
  if (span) {
    for (const [key, value] of Object.entries(attrs)) {
      span.setAttribute(key, value);
    }
  }
  return attrs;
}
