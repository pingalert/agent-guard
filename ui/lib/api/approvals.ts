// HITL approval inbox client. Public HTTP only.
//
// Reads the public wire shape of GET /v1/approvals and POST /v1/approvals/{id}/approve|deny
// (internal/modules/governance/hitl, api/openapi/fragments/p4-hitl-approval.yaml). HITL is
// not maker-checker: an approval authorizes exactly one refused Tool Gateway call. The
// inbox deliberately shows no arguments or risk breakdown (
// owns that richer view at /approvals/inbox and must not rewrite this file).
//
// Every field is presence-checked; an item that is missing a field, carries an unknown
// state or is internally inconsistent makes the whole list unverifiable (null), and the
// page shows the unavailable state instead of guessing. A decision never waits for the
// resumed call: approve returns state=approved with resume_state=waiting and the Temporal
// workflow resumes the call at the Tool Gateway afterwards.
//
// The approval API is not mounted in cmd/control-api by this change, so against any
// real control-api the route 404s, which is indistinguishable from agp.identity or
// exec.temporal being off (P0 pack contract): fetchApprovals resolves 'not_entitled' and
// /approvals renders notFound(). ui/e2e/approval-approve.spec.ts drives this client
// against the real approval stack served by internal/modules/governance/hitl.

import { apiFetch, serverTransport } from './transport';

export const APPROVAL_STATES = ['pending', 'approved', 'denied', 'expired'] as const;
export type ApprovalState = (typeof APPROVAL_STATES)[number];
export const TOKEN_STATES = ['none', 'issued', 'consumed', 'revoked'] as const;
export type TokenState = (typeof TOKEN_STATES)[number];
export const RESUME_STATES = ['waiting', 'resumed', 'failed'] as const;
export type ResumeState = (typeof RESUME_STATES)[number];
export type Decision = 'approve' | 'deny';

/** The inbox model: never arguments, envelopes, risk breakdown or token material. */
export interface ApprovalRequestV1 {
  id: string;
  agent_run_id: string;
  capability: string;
  tool_version: number;
  environment: string;
  state: ApprovalState;
  requester_principal_id: string;
  decider_principal_id: string | null;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  token_state: TokenState;
  resume_state: ResumeState;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CAPABILITY = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;

function isID(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value);
}

function isTime(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !Number.isNaN(Date.parse(value));
}

function oneOf<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && (values as readonly string[]).includes(value);
}

/** Strictly maps one wire ApprovalRequest; anything unverifiable is null. */
export function toApprovalRequest(raw: unknown): ApprovalRequestV1 | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (!isID(r.id) || !isID(r.agent_run_id) || !isID(r.requester_principal_id)) return null;
  if (typeof r.capability !== 'string' || !CAPABILITY.test(r.capability)) return null;
  if (typeof r.tool_version !== 'number' || !Number.isInteger(r.tool_version) || r.tool_version < 1) return null;
  if (typeof r.environment !== 'string' || r.environment.length === 0) return null;
  if (!oneOf(APPROVAL_STATES, r.state) || !oneOf(TOKEN_STATES, r.token_state) || !oneOf(RESUME_STATES, r.resume_state)) return null;
  if (!isTime(r.created_at) || !isTime(r.expires_at)) return null;
  const decided = r.state === 'approved' || r.state === 'denied';
  if (decided !== isID(r.decider_principal_id) || (!decided && r.decider_principal_id !== null)) return null;
  if ((r.state === 'pending') !== (r.decided_at === null) || (r.decided_at !== null && !isTime(r.decided_at))) return null;
  if (r.decider_principal_id === r.requester_principal_id) return null;
  if (r.token_state !== 'none' && r.state !== 'approved') return null;
  if (r.resume_state !== 'waiting' && r.state !== 'approved') return null;
  return {
    id: r.id, agent_run_id: r.agent_run_id, capability: r.capability, tool_version: r.tool_version, environment: r.environment,
    state: r.state, requester_principal_id: r.requester_principal_id, decider_principal_id: (r.decider_principal_id as string | null),
    created_at: r.created_at, expires_at: r.expires_at, decided_at: (r.decided_at as string | null), token_state: r.token_state,
    resume_state: r.resume_state,
  };
}

/** Maps a GET /v1/approvals body; one unverifiable item makes the list null. */
export function toApprovals(raw: unknown): ApprovalRequestV1[] | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !Array.isArray((raw as { items?: unknown }).items)) return null;
  const items: ApprovalRequestV1[] = [];
  for (const item of (raw as { items: unknown[] }).items) {
    const parsed = toApprovalRequest(item);
    if (!parsed) return null;
    items.push(parsed);
  }
  return items;
}

// --- HTTP ---------------------------------------------------------------------------

/** Where the public approval API lives and the caller credentials to send. */
export interface ApprovalsTransport {
  /** Base URL of the public API, without /v1: '' in the browser (same origin), the control-api origin on the server. */
  base: string;
  headers?: Record<string, string>;
}

export type ApprovalsResult =
  | { status: 'ok'; items: ApprovalRequestV1[] }
  | { status: 'unauthorized' }
  | { status: 'forbidden' }
  | { status: 'not_entitled' }
  | { status: 'unavailable' };

export type DecisionResult =
  | { status: 'ok'; approval: ApprovalRequestV1 }
  | { status: 'unauthorized' }
  | { status: 'forbidden' }
  | { status: 'not_entitled' }
  | { status: 'conflict' }
  | { status: 'run_ended' }
  | { status: 'already_decided' }
  | { status: 'invalid' }
  | { status: 'unavailable' };

/** GET /v1/approvals?state=<state> (pending unless asked; adds the state filter). */
export async function listApprovals(transport: ApprovalsTransport, state: ApprovalState = 'pending'): Promise<ApprovalsResult> {
  try {
    const response = await fetch(`${transport.base}/v1/approvals?state=${state}`, { cache: 'no-store', headers: { ...(transport.headers ?? {}) } });
    if (response.status === 401) return { status: 'unauthorized' };
    // a role without agent.manage is refused (403), which is not an outage.
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_entitled' };
    if (!response.ok) return { status: 'unavailable' };
    const items = toApprovals((await response.json()) as unknown);
    return items ? { status: 'ok', items } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** A fresh idempotency key for one decision click. */
export function newDecisionKey(decision: Decision | 'co-approve', id: string): string {
  const random = typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `ui-${decision}-${id}-${random}`;
}

export const MAX_DECISION_REASON = 500;

/** POST /v1/approvals/{id}/approve|deny with an optional reason (at most 500 characters, recorded on the audit row); never waits for the resume. */
export async function submitDecision(transport: ApprovalsTransport, id: string, decision: Decision, idempotencyKey: string, reason = ''): Promise<DecisionResult> {
  if (!isID(id) || (decision !== 'approve' && decision !== 'deny')) return { status: 'invalid' };
  const text = reason.trim();
  if ([...text].length > MAX_DECISION_REASON) return { status: 'invalid' };
  try {
    const response = await apiFetch(`${transport.base}/v1/approvals/${id}/${decision}`, {
      method: 'POST', cache: 'no-store', body: text ? JSON.stringify({ reason: text }) : '{}',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey, ...(transport.headers ?? {}) },
    });
    switch (response.status) {
      case 200: {
        const approval = toApprovalRequest((await response.json()) as unknown);
        const expected = decision === 'approve' ? 'approved' : 'denied';
        return approval && approval.id === id && approval.state === expected ? { status: 'ok', approval } : { status: 'unavailable' };
      }
      case 400: return { status: 'invalid' };
      case 401: return { status: 'unauthorized' };
      case 403: return { status: 'forbidden' };
      case 404: return { status: 'not_entitled' };
      case 409: return (await runEnded(response)) ? { status: 'run_ended' } : { status: 'conflict' };
      case 412: return { status: 'already_decided' };
      default: return { status: 'unavailable' };
    }
  } catch {
    return { status: 'unavailable' };
  }
}

/** a 409 whose details name reason=run_ended (the run ended; the request expired). */
async function runEnded(response: Response): Promise<boolean> {
  try {
    const body = (await response.json()) as { details?: unknown };
    return Array.isArray(body.details) && body.details.includes('reason=run_ended');
  } catch {
    return false;
  }
}

/**
 * POST /v1/approvals/{id}/co-approve (empty body). Records the caller as an additional
 * approver of a pending high-consequence call; the request stays pending. 403 when the caller is
 * the requester or the agent owner, 412 when it is no longer pending.
 */
export async function submitCoApprove(transport: ApprovalsTransport, id: string, idempotencyKey: string): Promise<DecisionResult> {
  if (!isID(id)) return { status: 'invalid' };
  try {
    const response = await apiFetch(`${transport.base}/v1/approvals/${id}/co-approve`, {
      method: 'POST', cache: 'no-store', body: '{}',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey, ...(transport.headers ?? {}) },
    });
    switch (response.status) {
      case 200: {
        const approval = toApprovalRequest((await response.json()) as unknown);
        return approval && approval.id === id ? { status: 'ok', approval } : { status: 'unavailable' };
      }
      case 400: return { status: 'invalid' };
      case 401: return { status: 'unauthorized' };
      case 403: return { status: 'forbidden' };
      case 404: return { status: 'not_entitled' };
      case 409: return { status: 'conflict' };
      case 412: return { status: 'already_decided' };
      default: return { status: 'unavailable' };
    }
  } catch {
    return { status: 'unavailable' };
  }
}

/** Server-side inbox load for /approvals through the server transport. */
export async function fetchApprovals(state: ApprovalState = 'pending'): Promise<ApprovalsResult> {
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return transport;
  return listApprovals({ base: transport.base, headers: transport.headers }, state);
}
