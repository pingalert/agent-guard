import { type PageState, REASON_MAX } from '../../design';
import {
  type EnforcementPoint, type KillScope, type KillStatus, type KillView, killAck, killEngage, killReenable,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';

export type { KillScope, KillView };

export const KILLS_PATH = '/operate/kills';
export const ENGAGE_PATH = '/operate/kills/new';
export const KILL_CAPABILITY = 'kill.manage';
export const KILL_PAGE = 50;
export const KILL_FILTERS = { status: ['engaged', 'acknowledged', 'reenabled', 'expired'] } as const;
export const KILL_SCOPES = ['agent_version', 'agent', 'tool', 'purpose', 'tenant'] as const;
/** The principal the API names when a recovery was approved through a change request. */
export const RECOVERY_EXECUTOR = '00000000-0000-7000-8000-000000004173';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TOOL = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;
const PURPOSE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$/;
const CURSOR = /^[A-Za-z0-9_-]{1,160}$/;
const CONTROL = /[\u0000-\u001f\u007f]/;

export const isKillId = (id: string): boolean => UUID.test(id);
export const killHref = (id: string): string => `${KILLS_PATH}/${encodeURIComponent(id)}`;
const isScope = (value: string): value is KillScope => (KILL_SCOPES as readonly string[]).includes(value);

/** Whether a target is well formed for its scope: a uuid for an agent, a version or the organisation; a dotted name for a tool or a purpose. */
export function validTarget(scope: KillScope, id: string): boolean {
  switch (scope) {
    case 'agent': case 'agent_version': case 'tenant': return UUID.test(id);
    case 'tool': return id.length <= 128 && TOOL.test(id);
    case 'purpose': return id.length <= 64 && PURPOSE.test(id);
  }
}

export type EngageTarget = { scope?: KillScope; scopeId?: string; agentId?: string; invalid: boolean };

/**
 * The engage page's address: `scope`, then `scope_id` (the target) or, for a version, `agent` while the version is
 * still to be chosen. A repeated or unknown value, a malformed target, or a target the scope does not take is a bad
 * address. The whole organisation takes no target: it is always the session's own.
 */
export function engageTarget(searchParams: URLSearchParams): EngageTarget {
  const bad: EngageTarget = { invalid: true };
  const one = (key: string): string | undefined | null => {
    const values = searchParams.getAll(key).filter(value => value !== '');
    return values.length > 1 ? null : values[0];
  };
  const scope = one('scope');
  const scopeId = one('scope_id');
  const agentId = one('agent');
  if (scope === null || scopeId === null || agentId === null) return bad;
  if (scope === undefined) return scopeId === undefined && agentId === undefined ? { invalid: false } : bad;
  if (!isScope(scope)) return bad;
  if (scope === 'tenant') return scopeId === undefined && agentId === undefined ? { scope, invalid: false } : bad;
  if (agentId !== undefined && (scope !== 'agent_version' || !UUID.test(agentId))) return bad;
  if (scopeId !== undefined && !validTarget(scope, scopeId)) return bad;
  return { scope, ...(scopeId !== undefined ? { scopeId } : {}), ...(agentId !== undefined ? { agentId } : {}), invalid: false };
}

export const EXPIRY_CHOICES = ['none', '15m', '1h', '4h', '24h', '7d'] as const;
export type ExpiryChoice = typeof EXPIRY_CHOICES[number];
export const EXPIRY_TEXT: Readonly<Record<ExpiryChoice, string>> = {
  none: 'Until re-enabled', '15m': '15 minutes', '1h': '1 hour', '4h': '4 hours', '24h': '24 hours', '7d': '7 days',
};
const HOUR = 3_600_000;
const EXPIRY_MS: Readonly<Record<Exclude<ExpiryChoice, 'none'>, number>> = {
  '15m': HOUR / 4, '1h': HOUR, '4h': 4 * HOUR, '24h': 24 * HOUR, '7d': 7 * 24 * HOUR,
};

/** The expiry as a future UTC instant ending in Z, or undefined for a kill that lasts until it is re-enabled. */
export function expiresAt(choice: ExpiryChoice, now: Date): string | undefined {
  return choice === 'none' ? undefined : new Date(now.getTime() + EXPIRY_MS[choice]).toISOString();
}

export type EngageProblem = 'scope' | 'target' | 'reason' | 'confirm';
export type Tenant = Pick<ConsoleSession, 'tenantId' | 'tenantName'>;
export const tenantLabel = (tenant: Tenant): string => tenant.tenantName ?? tenant.tenantId;

/**
 * What stops an engage: no scope; a target that does not fit it; for the whole organisation, its name not typed
 * exactly; and, once the dialog gives one, a reason that is not 1 to 500 characters on one line.
 */
export function engageProblems(input: { scope?: KillScope; scopeId?: string; reason?: string; confirmText: string }, tenant: Tenant): EngageProblem[] {
  if (input.scope === undefined || !isScope(input.scope)) return ['scope'];
  const problems: EngageProblem[] = [];
  if (input.scope === 'tenant') {
    if (input.confirmText !== tenantLabel(tenant)) problems.push('confirm');
  } else if (input.scopeId === undefined || !validTarget(input.scope, input.scopeId)) {
    problems.push('target');
  }
  if (input.reason !== undefined) {
    const reason = input.reason.trim();
    const length = [...reason].length;
    if (length < 1 || length > REASON_MAX || CONTROL.test(reason)) problems.push('reason');
  }
  return problems;
}

export type EngageBody = { scope: KillScope; scope_id: string; reason: string; expires_at?: string };

/** The engage body: the organisation scope always names the session's own tenant. */
export function engageBody(scope: KillScope, scopeId: string, reason: string, expiry: ExpiryChoice, now: Date, tenant: Tenant): EngageBody {
  const until = expiresAt(expiry, now);
  return { scope, scope_id: scope === 'tenant' ? tenant.tenantId : scopeId, reason, ...(until ? { expires_at: until } : {}) };
}

type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type EngageResult = { kind: 'engaged'; id: string } | { kind: 'failed'; outcome: Failure };

/**
 * One intended engage. The API derives the kill's id from the Idempotency-Key, so every attempt sends the caller's
 * key: a retry after no answer, or a second click, gets the recorded kill back (200) instead of a second kill.
 */
export async function engageKill(body: EngageBody, key: string): Promise<EngageResult> {
  const outcome = await mutate(killEngage, {}, body, { idempotencyKey: key });
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const id = outcome.data?.id;
  return typeof id === 'string' && isKillId(id) ? { kind: 'engaged', id } : { kind: 'failed', outcome: { kind: 'retry' } };
}

export type RecoveryResult = { kind: 'ok' } | { kind: 'expired' } | { kind: 'changed' } | { kind: 'failed'; outcome: Failure };

/** Acknowledge: the body is empty. The console reads 409 and 412 as one conflict, and here it can only be expiry. */
export async function acknowledgeKill(id: string, key: string): Promise<RecoveryResult> {
  const outcome = await mutate(killAck, { id }, {}, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'ok' };
  if (outcome.kind === 'conflict') return { kind: 'expired' };
  return { kind: 'failed', outcome };
}

/**
 * Re-enable confirms the scope and target the person saw, so a stale page never re-enables another kill. A refusal
 * of the confirmation (400), another re-enable first (409) or expiry (412) each mean the kill changed: reload.
 */
export async function reenableKill(view: Pick<KillView, 'id' | 'scope' | 'scope_id'>, evidence: string | undefined, key: string): Promise<RecoveryResult> {
  // The API refuses control characters in the note, which is never shown back, so line breaks become spaces.
  const note = evidence?.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  const body = { scope: view.scope, scope_id: view.scope_id, ...(note ? { evidence: note } : {}) };
  const outcome = await mutate(killReenable, { id: view.id }, body, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'ok' };
  if (outcome.kind === 'conflict' || outcome.kind === 'field') return { kind: 'changed' };
  return { kind: 'failed', outcome };
}

export type RecoveryAction = 'acknowledge' | 'reenable';

/** Acknowledge while engaged, re-enable once acknowledged, nothing once re-enabled or expired; each needs kill.manage. */
export function killActions(session: Pick<ConsoleSession, 'capabilities'>, view: { status: string }): RecoveryAction[] {
  if (!session.capabilities.includes(KILL_CAPABILITY)) return [];
  if (view.status === 'engaged') return ['acknowledge'];
  if (view.status === 'acknowledged') return ['reenable'];
  return [];
}

/** A kill's detail is polled while it can still change by itself or by someone else. */
export function liveWhile(view: { status: string }): boolean {
  return view.status === 'engaged' || view.status === 'acknowledged';
}

/** The list's address: the status allow-list and a cursor shaped as the API issues them. */
export function killListPage(searchParams: URLSearchParams): PageState {
  const page = pageQuery(searchParams, KILL_FILTERS);
  const cursorOk = page.cursor === undefined || CURSOR.test(page.cursor);
  return { ...page, invalid: page.invalid || !cursorOk };
}

/** The list read's query: the status, the page size, then the cursor. */
export function killListQuery(page: PageState): Record<string, string> {
  return { ...page.filters, limit: String(KILL_PAGE), ...(page.cursor ? { cursor: page.cursor } : {}) };
}

export type KillList = { rows: KillView[]; nextCursor: string | null };
export type LiveRead<T> = { kind: 'ok'; data: T } | { kind: 'signed_out' } | { kind: 'failed' };

const text = (value: unknown): value is string => typeof value === 'string' && value !== '';
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const count = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;
const STATUSES: readonly string[] = KILL_FILTERS.status;

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function parsePoint(value: unknown): EnforcementPoint | null {
  const point = record(value);
  if (!point || !text(point.point) || typeof point.applies !== 'boolean' || !text(point.status)
    || !(point.last_poll_at === null || time(point.last_poll_at))) return null;
  return { point: point.point, applies: point.applies, status: point.status, last_poll_at: point.last_poll_at };
}

/** A kill as the API sends it, field by field, with only the fields the console shows; anything else is null. */
export function parseKill(value: unknown): KillView | null {
  const kill = record(value);
  if (!kill || !text(kill.id) || typeof kill.scope !== 'string' || !isScope(kill.scope) || !text(kill.scope_id)
    || typeof kill.reason !== 'string' || !(kill.expires_at === null || time(kill.expires_at))
    || !(kill.ack_at === null || time(kill.ack_at)) || !(kill.reenabled_at === undefined || time(kill.reenabled_at))
    || !(kill.mttk_ms === null || count(kill.mttk_ms)) || typeof kill.status !== 'string' || !STATUSES.includes(kill.status)
    || !time(kill.created_at) || !text(kill.actor_principal_id) || !(kill.agent_id === undefined || text(kill.agent_id))
    || !(kill.ack_principal_id === null || text(kill.ack_principal_id))
    || !(kill.reenable_principal_id === undefined || text(kill.reenable_principal_id))) return null;
  let enforced: EnforcementPoint[] | undefined;
  if (kill.enforced_at !== undefined) {
    if (!Array.isArray(kill.enforced_at)) return null;
    const points = kill.enforced_at.map(parsePoint);
    if (points.some(point => point === null)) return null;
    enforced = points as EnforcementPoint[];
  }
  return {
    id: kill.id, scope: kill.scope, scope_id: kill.scope_id, reason: kill.reason, expires_at: kill.expires_at,
    ack_at: kill.ack_at, mttk_ms: kill.mttk_ms, status: kill.status as KillStatus, created_at: kill.created_at,
    actor_principal_id: kill.actor_principal_id, ack_principal_id: kill.ack_principal_id,
    ...(kill.reenabled_at !== undefined ? { reenabled_at: kill.reenabled_at } : {}),
    ...(kill.agent_id !== undefined ? { agent_id: kill.agent_id } : {}),
    ...(kill.reenable_principal_id !== undefined ? { reenable_principal_id: kill.reenable_principal_id } : {}),
    ...(enforced !== undefined ? { enforced_at: enforced } : {}),
  };
}

/** One page of the list; one kill that does not read makes the whole page null. */
export function parseKillPage(body: unknown): KillList | null {
  const value = record(body);
  if (!value || !Array.isArray(value.items) || !(value.next_cursor === null || typeof value.next_cursor === 'string')) return null;
  const rows = value.items.map(parseKill);
  if (rows.some(row => row === null)) return null;
  return { rows: rows as KillView[], nextCursor: value.next_cursor === '' ? null : value.next_cursor };
}

/** Time to acknowledge: seconds under a minute, then minutes and seconds. */
export function mttkText(ms: number | null): string {
  if (ms === null) return 'Not acknowledged';
  const seconds = Math.round(ms / 1000);
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

/** The target in words for the dialog: the agent's name when it is known, else what the kill names. */
export function targetText(view: Pick<KillView, 'scope' | 'scope_id' | 'agent_id'>, agents: Readonly<Record<string, string>>, tenant: string): string {
  if (view.scope === 'tenant') return tenant;
  if (view.scope === 'agent' && Object.hasOwn(agents, view.scope_id)) return agents[view.scope_id];
  if (view.scope === 'agent_version' && view.agent_id !== undefined && Object.hasOwn(agents, view.agent_id)) return `A version of ${agents[view.agent_id]}`;
  return view.scope_id;
}

export const POINT_TEXT: Readonly<Record<string, string>> = {
  toolgw: 'Tool gateway', modelgw: 'Model gateway', contextfw: 'Context firewall', a2a: 'Agent-to-agent calls',
  run_start: 'Run start', runtime: 'Agent runtime', hitl: 'Held calls',
};

export const INTRO_TEXT = 'A kill denies matching agent calls at every enforcement point within seconds, until it is re-enabled or expires.';
export const TENANT_WARNING = 'This stops every agent call in your organisation until the kill is re-enabled or expires.';
export const REENABLE_HELP = 'Re-enabling allows calls in exactly this scope again; every other kill stays in place. The reason you give is kept as the evidence note.';
export const ACKNOWLEDGED_TEXT = 'Kill acknowledged. Re-enable it once the incident is resolved.';
export const REENABLED_TEXT = 'Kill re-enabled. Calls in its scope are allowed again.';
export const EXPIRED_TEXT = 'This kill has expired, so it can no longer be acknowledged or re-enabled. Its latest state is shown.';
export const CHANGED_TEXT = 'This kill changed since you loaded it, so it was not re-enabled. Reload to see its latest state.';
export const ENGAGE_REFUSED_TEXT = 'The kill was not accepted. Check the target, the reason and the expiry, and try again.';
export const TARGET_NOT_FOUND_TEXT = 'The target was not found in your organisation. Choose it again.';
export const ENGAGE_RETRY_TEXT = 'No answer came back, so the kill may already be engaged. Select Engage kill again to send the same request.';
export const ENGAGE_CONFLICT_TEXT = 'This kill request was already used for a different kill, so nothing was engaged. Try again.';
export const AGENTS_OFF_TEXT = 'No agents can be listed here, so this scope cannot be chosen. Choose another target.';
export const ENGAGED_TEXT = 'Kill engaged. Opening it now.';
export const PROBLEM_TEXT: Readonly<Record<EngageProblem, string>> = {
  scope: 'Choose what to kill.',
  target: 'Choose or enter a valid target for this scope.',
  reason: 'Write a reason of 1 to 500 characters on one line.',
  confirm: 'Type the organisation name exactly as shown.',
};
