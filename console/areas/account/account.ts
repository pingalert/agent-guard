import { rbacEffective, sessions } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { request } from '../../lib/api/request';

export type Browser = 'chrome' | 'edge' | 'firefox' | 'safari' | 'other';
export type SessionRow = {
  ref: string; browser: Browser; createdAt: string; lastSeenAt: string; idleExpiresAt: string; absoluteExpiresAt: string;
  current: boolean;
};
export type EffectiveAction = { action: string; decision: 'allow' | 'scoped' };

const REF = /^[0-9a-f]{32}$/;
const BROWSERS: readonly Browser[] = ['chrome', 'edge', 'firefox', 'safari', 'other'];

function time(value: unknown): string | null {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null;
}

function sessionRow(item: unknown): SessionRow | null {
  if (!item || typeof item !== 'object') return null;
  const value = item as Record<string, unknown>;
  const createdAt = time(value.created_at);
  const lastSeenAt = time(value.last_seen_at);
  const idleExpiresAt = time(value.idle_expires_at);
  const absoluteExpiresAt = time(value.absolute_expires_at);
  if (typeof value.ref !== 'string' || !REF.test(value.ref) || typeof value.current !== 'boolean') return null;
  if (!createdAt || !lastSeenAt || !idleExpiresAt || !absoluteExpiresAt) return null;
  const browser = BROWSERS.find(name => name === value.browser) ?? 'other';
  return { ref: value.ref, browser, createdAt, lastSeenAt, idleExpiresAt, absoluteExpiresAt, current: value.current };
}

/** The caller's live sessions, newest first. A body that does not parse is a retry, never a partial list. */
export async function loadSessions(): Promise<ApiOutcome<SessionRow[]>> {
  const outcome = await request(sessions, {});
  if (outcome.kind !== 'ok') return outcome;
  const items: unknown = outcome.data?.items;
  if (!Array.isArray(items)) return { kind: 'retry' };
  const rows: SessionRow[] = [];
  for (const item of items) {
    const parsed = sessionRow(item);
    if (parsed === null) return { kind: 'retry' };
    rows.push(parsed);
  }
  rows.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return { kind: 'ok', data: rows };
}

/**
 * What a principal may do: the caller in its session's role when called without arguments, or another principal
 * in an asserted role. Denied actions are dropped. An empty argument is never sent: the API refuses an empty value.
 */
export async function loadEffective(principal?: string, role?: string): Promise<ApiOutcome<EffectiveAction[]>> {
  const query: Record<string, string> = {};
  if (principal) query.principal = principal;
  if (role) query.role = role;
  const outcome = await request(rbacEffective, {}, Object.keys(query).length > 0 ? { query } : undefined);
  if (outcome.kind !== 'ok') return outcome;
  const actions: unknown = outcome.data?.actions;
  if (!Array.isArray(actions)) return { kind: 'retry' };
  const held: EffectiveAction[] = [];
  for (const entry of actions) {
    if (!entry || typeof entry !== 'object' || typeof entry.action !== 'string' || !entry.action) return { kind: 'retry' };
    if (entry.decision === 'allow' || entry.decision === 'scoped') held.push({ action: entry.action, decision: entry.decision });
  }
  return { kind: 'ok', data: held };
}
