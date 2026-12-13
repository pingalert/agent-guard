// Approval arguments client. Public HTTP only: GET /v1/approvals/{id}/arguments
// (internal/modules/governance/hitl, api/openapi/fragments/p4-hitl-approval.yaml) returns the
// stored arguments of one refused call already redacted by the server with the Tool Gateway's
// secret-scan.v1 rules, or withholds them with a reason.
//
// Every field is presence-checked and the key set is exact. arguments must be an object when
// state is "redacted" and null when "withheld"; the reason must be one the server emits; the
// approval id must be the one requested. Anything else is unverifiable (null) and the view
// renders "unavailable, retry", never "no secrets".
//
// Defense in depth: the server is the redaction boundary, but a body that still carries a value
// matching a secret-scan.v1 rule, or a credential-named key whose value is not the server's
// [REDACTED] marker, is treated as unverifiable, so a misbehaving server cannot put a secret
// into props or the DOM. These patterns are a browser-side check only; the one server rule set
// lives in internal/shared/secretscan. Nothing here logs.

import type { ApprovalsTransport } from './approvals';
import { serverTransport } from './transport';

export const ARGUMENTS_SCHEMA = 'approval-arguments.v1';
export const RULES_VERSION = 'secret-scan.v1';
export const REDACTED = '[REDACTED]';
export const WITHHELD_REASONS = ['classification_withheld', 'classification_unknown', 'pii_withheld', 'unsafe_output'] as const;
export type WithheldReason = (typeof WITHHELD_REASONS)[number];

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/** The verified arguments view of one approval. */
export interface ApprovalArgumentsView {
  approvalId: string;
  argsSha256: string;
  state: 'redacted' | 'withheld';
  arguments: { [key: string]: JsonValue } | null;
  withheldReason: WithheldReason | null;
  rulesVersion: typeof RULES_VERSION;
  redactedCount: number;
}

export type ArgumentsResult = { status: 'ok'; view: ApprovalArgumentsView } | { status: 'unavailable' };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const KEYS = ['approval_id', 'args_sha256', 'arguments', 'redaction', 'schema_version', 'state', 'withheld_reason'];

/** Browser-side secret patterns (defense in depth, mirrors secret-scan.v1). */
const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----/,
  /\b(AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/,
  /aws_?secret_?access_?key["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40,}/i,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/,
  /\b[rsp]k_(live|test)_[A-Za-z0-9]{12,}\b/,
  /\bsk-[A-Za-z0-9][A-Za-z0-9_-]{19,}/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /\b(bearer|token)\s+[A-Za-z0-9._~+/-]{16,}=*/i,
  /\bbasic\s+[A-Za-z0-9+/]{12,}={0,2}/i,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@"']+:[^\s/@"']+@/i,
  /\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']?[^\s"',;&}[]{6,}/i,
];
const CREDENTIAL_KEY = /(authorization|cookie|secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|access[_-]?key|session[_-]?key|signing[_-]?key)/i;

function secretText(text: string): boolean {
  return SECRET_PATTERNS.some((pattern) => pattern.test(text));
}

/**
 * True when value (any JSON) holds a secret-shaped key or string, or a credential-named key
 * whose value is not exactly the server's [REDACTED] marker.
 */
export function containsSecret(value: unknown, depth = 0): boolean {
  if (depth > 64) return true;
  if (typeof value === 'string') return secretText(value);
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return false;
  if (Array.isArray(value)) return value.some((item) => containsSecret(item, depth + 1));
  if (typeof value === 'object') {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (secretText(key)) return true;
      if (CREDENTIAL_KEY.test(key)) {
        if (child !== REDACTED) return true;
        continue;
      }
      if (containsSecret(child, depth + 1)) return true;
    }
    return false;
  }
  return true;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const got = Object.keys(value).sort();
  return got.length === keys.length && got.every((key, i) => key === [...keys].sort()[i]);
}

/** Strict mapper for one GET /v1/approvals/{id}/arguments body of approvalId; null if unverifiable. */
export function toApprovalArguments(raw: unknown, approvalId: string): ApprovalArgumentsView | null {
  if (!isPlainObject(raw) || !exactKeys(raw, KEYS)) return null;
  if (raw.schema_version !== ARGUMENTS_SCHEMA || raw.approval_id !== approvalId || typeof raw.approval_id !== 'string' || !UUID.test(raw.approval_id)) return null;
  if (typeof raw.args_sha256 !== 'string' || !SHA256.test(raw.args_sha256)) return null;
  const redaction = raw.redaction;
  if (!isPlainObject(redaction) || !exactKeys(redaction, ['redacted_count', 'rules_version']) || redaction.rules_version !== RULES_VERSION) return null;
  const count = redaction.redacted_count;
  if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) return null;
  if (raw.state === 'redacted') {
    if (raw.withheld_reason !== null || !isPlainObject(raw.arguments) || containsSecret(raw.arguments)) return null;
    return { approvalId, argsSha256: raw.args_sha256, state: 'redacted', arguments: raw.arguments as { [key: string]: JsonValue },
      withheldReason: null, rulesVersion: RULES_VERSION, redactedCount: count };
  }
  if (raw.state === 'withheld') {
    if (raw.arguments !== null || count !== 0 || !(WITHHELD_REASONS as readonly unknown[]).includes(raw.withheld_reason)) return null;
    return { approvalId, argsSha256: raw.args_sha256, state: 'withheld', arguments: null,
      withheldReason: raw.withheld_reason as WithheldReason, rulesVersion: RULES_VERSION, redactedCount: 0 };
  }
  return null;
}

/**
 * The transport for a call made without one: in the browser the same-origin public API; on the
 * server the server transport, otherwise none.
 */
export async function defaultTransport(): Promise<ApprovalsTransport | null> {
  if (typeof window !== 'undefined') return { base: '' };
  const transport = await serverTransport('admin');
  return transport.status === 'ok' ? { base: transport.base, headers: transport.headers } : null;
}

/** GET /v1/approvals/{id}/arguments; any non-200, network failure or unverifiable body is unavailable. */
export async function fetchApprovalArguments(id: string, given?: ApprovalsTransport | null): Promise<ArgumentsResult> {
  const transport = given === undefined ? await defaultTransport() : given;
  if (!transport || typeof id !== 'string' || !UUID.test(id)) return { status: 'unavailable' };
  try {
    const response = await fetch(`${transport.base}/v1/approvals/${id}/arguments`, { method: 'GET', cache: 'no-store', headers: { ...(transport.headers ?? {}) } });
    if (response.status !== 200) return { status: 'unavailable' };
    const view = toApprovalArguments((await response.json()) as unknown, id);
    return view ? { status: 'ok', view } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}
