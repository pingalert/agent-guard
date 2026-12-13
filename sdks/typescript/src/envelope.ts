// ActionEnvelopeV1 construction (P0 contract, api/openapi/platform-v1.yaml
// `components.schemas.ActionEnvelopeV1`; internal/shared/types canonical ID
// rule). Only pinned devDependencies are used (deploy/toolchain.toml);
// no runtime dependency is added.
//
// IDs are lowercase canonical UUIDv7 strings on the wire
// (internal/shared/types.Valid / Parse). This module never accepts or emits
// a non-canonical ID: every required identifier is checked before it leaves
// the process.

import { randomBytes } from "node:crypto";

export const UUID_V7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export class InvalidIDError extends Error {}

export function isValidUuidV7(value: string): boolean {
  return UUID_V7_RE.test(value ?? "");
}

export function requireUuidV7(value: string, fieldName: string): string {
  if (!isValidUuidV7(value)) {
    throw new InvalidIDError(`${fieldName} is not a canonical UUIDv7: ${JSON.stringify(value)}`);
  }
  return value;
}

// Mirrors internal/shared/types.NewUUIDv7: 16 random bytes, top 48 bits set
// to the current Unix time in milliseconds (big-endian), version nibble 7,
// RFC 4122 variant bits.
export function newUuidV7(): string {
  const b = randomBytes(16);
  let ms = Date.now();
  for (let i = 5; i >= 0; i--) {
    b[i] = ms & 0xff;
    ms = Math.floor(ms / 256);
  }
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function rfc3339NanoUtc(date: Date = new Date()): string {
  return date.toISOString().replace(/(\.\d{3})\d*Z$/, "$1Z");
}

export function newTraceContext(): { traceId: string; spanId: string } {
  return { traceId: randomBytes(16).toString("hex"), spanId: randomBytes(8).toString("hex") };
}

export const PRINCIPAL_TYPES = ["PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE", "PRINCIPAL_TYPE_V1_AGENT"] as const;
export const RISK_LEVELS = ["RISK_LEVEL_V1_LOW", "RISK_LEVEL_V1_MEDIUM", "RISK_LEVEL_V1_HIGH"] as const;

export interface Principal {
  id: string;
  type: (typeof PRINCIPAL_TYPES)[number];
}

export interface Policy {
  bundleId: string;
  version: string;
  digest: string;
}

export interface Risk {
  level: (typeof RISK_LEVELS)[number];
  score: number;
}

export interface Resource {
  type: string;
  id: string;
}

export interface TraceContext {
  traceId: string;
  spanId: string;
}

// Caller-supplied identity/purpose context shared by every tool and model
// call an attached agent makes. Every field here also feeds a required OTel
// attribute (see otel.ts); leaving one empty is a caller error the SDK fails
// closed on before any network call.
export interface AttachContext {
  tenantId: string;
  principal: Principal;
  agentId: string;
  agentVersionId: string;
  agentRunId: string;
  packId: string;
  purpose: string;
  environment: string;
  policy: Policy;
  classification: string[];
  labels: Record<string, string>;
  // Default delegation chain sent when an invoke call gives none. With the
  // gateway's identity pack on, an agent call without a chain is refused
  // (403 delegation_missing).
  delegationChain?: Principal[];
}

// The gateway's envelope rules for labels (internal/shared/contracts/
// contracts.go ParseActionEnvelopeJSON): at most 32, key 1..64 bytes, value at
// most 256 printable ASCII characters, and no credential-shaped key or value.
export const DEFAULT_CLASSIFICATION = ["INTERNAL"];
export const MAX_LABELS = 32;
const SENSITIVE_RE = /(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key|bearer\s|-----BEGIN)/i;
const CREDENTIAL_VALUE_RE = /(sk_live_[a-z0-9]{12,}|ghp_[a-z0-9]{16,}|AKIA[0-9A-Z]{16})/i;
const PRINTABLE_RE = /^[ -~]*$/;

// ctx.labels plus agent_run_id and agent_version_id from the context (the
// gateway reads the kill subject, the observe gate and the HITL call digest
// from these two labels). A supplied label with the same key and a different
// value throws. The result is checked against the gateway's label rules.
export function buildLabels(ctx: AttachContext): Record<string, string> {
  const labels: Record<string, string> = { ...ctx.labels };
  for (const [key, value] of [["agent_run_id", ctx.agentRunId], ["agent_version_id", ctx.agentVersionId]] as const) {
    if (key in labels && labels[key] !== value) {
      throw new Error(`label ${JSON.stringify(key)} conflicts with the context value`);
    }
    labels[key] = value;
  }
  const entries = Object.entries(labels);
  if (entries.length > MAX_LABELS) throw new Error(`too many labels: ${entries.length} (max ${MAX_LABELS})`);
  for (const [key, value] of entries) {
    if (typeof value !== "string") throw new Error(`label ${JSON.stringify(key)} value must be a string`);
    if (!key || Buffer.byteLength(key) > 64 || Buffer.byteLength(value) > 256 || !PRINTABLE_RE.test(value)) {
      throw new Error(`label ${JSON.stringify(key)} has an invalid size or characters`);
    }
    if (SENSITIVE_RE.test(key) || SENSITIVE_RE.test(value) || CREDENTIAL_VALUE_RE.test(value)) {
      throw new Error(`label ${JSON.stringify(key)} looks like a credential and would be refused by the gateway`);
    }
  }
  return labels;
}

function principalToDict(p: Principal): Record<string, unknown> {
  requireUuidV7(p.id, "principal.id");
  if (!PRINCIPAL_TYPES.includes(p.type)) {
    throw new Error(`principal.type is not a known PrincipalTypeV1: ${JSON.stringify(p.type)}`);
  }
  return { id: p.id, type: p.type };
}

function policyToDict(p: Policy): Record<string, unknown> {
  for (const [name, val] of [["bundle_id", p.bundleId], ["version", p.version], ["digest", p.digest]] as const) {
    if (!val) throw new Error(`policy.${name} is required`);
  }
  return { bundle_id: p.bundleId, version: p.version, digest: p.digest };
}

function riskToDict(r: Risk): Record<string, unknown> {
  if (!RISK_LEVELS.includes(r.level)) {
    throw new Error(`risk.level is not a known RiskLevelV1: ${JSON.stringify(r.level)}`);
  }
  if (!(r.score >= 0 && r.score <= 100)) {
    throw new Error(`risk.score must be 0..100: ${r.score}`);
  }
  return { level: r.level, score: r.score };
}

export interface BuildEnvelopeOptions {
  actionId?: string;
  idempotencyKey?: string;
  risk?: Risk;
  occurredAt?: string;
  trace?: TraceContext;
  delegationChain?: Principal[];
}

// Builds an ActionEnvelopeV1 object matching the OpenAPI schema exactly.
// Every required identifier is validated as a canonical UUIDv7 before the
// envelope is returned; a malformed value throws instead of being sent to
// the gateway.
export function buildEnvelope(ctx: AttachContext, capability: string, resource: Resource, opts: BuildEnvelopeOptions = {}): Record<string, unknown> {
  requireUuidV7(ctx.tenantId, "tenant_id");
  if (!capability) throw new Error("capability is required");
  if (!ctx.purpose) throw new Error("purpose is required");
  if (!ctx.environment) throw new Error("environment is required");
  if (!resource || !resource.type || !resource.id) throw new Error("resource.type and resource.id are required");
  requireUuidV7(resource.id, "resource.id");

  const actionId = opts.actionId ?? newUuidV7();
  requireUuidV7(actionId, "action_id");
  const idempotencyKey = opts.idempotencyKey ?? actionId;
  if (!idempotencyKey) throw new Error("idempotency_key is required");
  const chain = opts.delegationChain ?? ctx.delegationChain ?? [];
  const trace = opts.trace ?? newTraceContext();
  if (!/^[0-9a-f]{32}$/.test(trace.traceId)) throw new Error("trace.trace_id must be 32 lowercase hex characters");
  if (!/^[0-9a-f]{16}$/.test(trace.spanId)) throw new Error("trace.span_id must be 16 lowercase hex characters");

  return {
    version: "1",
    action_id: actionId,
    tenant_id: ctx.tenantId,
    principal: principalToDict(ctx.principal),
    delegation_chain: chain.map(principalToDict),
    purpose: ctx.purpose,
    capability,
    resource: { type: resource.type, id: resource.id },
    environment: ctx.environment,
    classification: ctx.classification.length ? [...ctx.classification] : [...DEFAULT_CLASSIFICATION],
    labels: buildLabels(ctx),
    risk: riskToDict(opts.risk ?? { level: "RISK_LEVEL_V1_LOW", score: 0 }),
    policy: policyToDict(ctx.policy),
    trace: { trace_id: trace.traceId, span_id: trace.spanId },
    occurred_at: opts.occurredAt ?? rfc3339NanoUtc(),
    idempotency_key: idempotencyKey,
  };
}
