import type { ConfirmTarget, PageState } from '../../design';
import { type CoverageView, type PeerCallView, peerCallRevoke } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import type { ConsoleSession } from '../../lib/session/session';

export const PEER_CALLS_PATH = '/operate/peer-calls';
export const REVOKE_CAPABILITY = 'a2a.grant';
export const PAGE_SIZE = 50;
export const LIST_LIMIT = 500;
export const PEER_CALL_FILTERS = { state: ['active', 'suspended', 'revoked', 'expired'] } as const;
export type ShownState = (typeof PEER_CALL_FILTERS.state)[number];
export type Coverage = { mode: 'enforce' | 'observe' | 'unknown'; percent: number | null };
export type RevokeResult = { kind: 'revoked' } | { kind: 'already_revoked' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };
export type RevokeTarget = { id: string; caller: string; callee: string; capability: string };

export const MODE_TEXT: Readonly<Record<string, string>> = { enforce: 'Enforce', observe: 'Observe', unknown: 'Unknown' };
export const TRUST_TIER_TEXT: Readonly<Record<string, string>> = { untrusted: 'Untrusted', internal: 'Internal', 'prod-write': 'Production write' };
export const SOURCE_TEXT: Readonly<Record<string, string>> = { delegation: 'Delegation', peer_call: 'Peer call' };
export const SUSPENDED_TEXT = 'A kill on the calling agent holds this peer call. Re-enabling the kill restores it; revoking it ends it for good.';
export const LIMIT_TEXT = 'The API lists at most 500 peer calls, oldest first, so newer ones may be missing here.';
export const REVOKE_TITLE = 'Revoke this peer call?';
export const REVOKED_TEXT = 'Revoked. The next call between these agents is refused.';
export const ALREADY_REVOKED_TEXT = 'This peer call was already revoked.';
export const PEER_CALL_HEADING = 'Peer call';
export const ALL_PEER_CALLS_TEXT = 'All peer calls';
/** A revoked call no longer expires: its expiry reads None. */
export const NO_EXPIRY_TEXT = 'None';

const can = (session: ConsoleSession, capability: string) => session.capabilities.includes(capability);

export function peerCallHref(id: string): string {
  return `${PEER_CALLS_PATH}/${encodeURIComponent(id)}`;
}

export function peerCallState(pc: Pick<PeerCallView, 'state' | 'expires_at'>, now: Date): ShownState {
  if (pc.state === 'revoked') return 'revoked';
  return Date.parse(pc.expires_at) <= now.getTime() ? 'expired' : pc.state;
}

export function canRevoke(session: ConsoleSession, pc: Pick<PeerCallView, 'state' | 'expires_at'>, now: Date): boolean {
  const state = peerCallState(pc, now);
  return can(session, REVOKE_CAPABILITY) && (state === 'active' || state === 'suspended');
}

const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;

export function readPeerCall(item: unknown): PeerCallView | null {
  if (!record(item)) return null;
  if (![item.id, item.caller_agent_id, item.callee_agent_id, item.root_principal_id, item.capability, item.environment,
    item.trust_tier, item.source_kind, item.source_id].every(nonEmpty)) return null;
  if (item.state !== 'active' && item.state !== 'suspended' && item.state !== 'revoked') return null;
  if (typeof item.chain_depth !== 'number' || typeof item.created_at !== 'string' || typeof item.expires_at !== 'string'
    || Number.isNaN(Date.parse(item.expires_at))) return null;
  return item as PeerCallView;
}

export function readPeerCalls(items: unknown): PeerCallView[] | null {
  if (!Array.isArray(items)) return null;
  const rows: PeerCallView[] = [];
  for (const item of items) {
    const row = readPeerCall(item);
    if (row === null) return null;
    rows.push(row);
  }
  return rows;
}

export function peerCallPage(rows: readonly PeerCallView[], page: PageState, now: Date): { rows: PeerCallView[]; nextCursor: string | null } | null {
  const newest = [...rows].reverse();
  const start = page.cursor === undefined ? 0 : newest.findIndex(row => row.id === page.cursor) + 1;
  if (start === 0 && page.cursor !== undefined) return null;
  const state = page.filters.state;
  const matching = newest.slice(start).filter(row => state === undefined || peerCallState(row, now) === state);
  const shown = matching.slice(0, PAGE_SIZE);
  return { rows: shown, nextCursor: matching.length > PAGE_SIZE ? shown[shown.length - 1].id : null };
}

export function readCoverage(data: unknown): CoverageView | null {
  if (!record(data) || ![data.total, data.enforce, data.observe, data.unknown].every(Number.isInteger)) return null;
  if (data.enforce_percent !== null && !Number.isInteger(data.enforce_percent)) return null;
  if (!Array.isArray(data.items) || !data.items.every(record)) return null;
  return data as CoverageView;
}

export function coverageOf(coverage: CoverageView | null, id: string): Coverage {
  const item = coverage?.items.find(entry => entry.peer_call_id === id);
  if (item === undefined || (item.mode !== 'enforce' && item.mode !== 'observe')) return { mode: 'unknown', percent: null };
  return { mode: item.mode, percent: Number.isInteger(item.coverage_percent) ? item.coverage_percent : null };
}

export function coverageText(coverage: Coverage): string {
  return coverage.percent === null ? 'Unknown' : `${MODE_TEXT[coverage.mode]} (${coverage.percent}%)`;
}

export function enforcedText(coverage: CoverageView | null): string {
  return coverage !== null && coverage.enforce_percent !== null ? `${coverage.enforce_percent}%` : 'Unknown';
}

export function agentNames(items: unknown): ReadonlyMap<string, string> {
  const names = new Map<string, string>();
  if (Array.isArray(items)) {
    for (const item of items) {
      if (record(item) && nonEmpty(item.id) && nonEmpty(item.name)) names.set(item.id, item.name);
    }
  }
  return names;
}

export function nameOf(names: ReadonlyMap<string, string>, id: string): string {
  return names.get(id) ?? id;
}

export function revokeTarget(target: RevokeTarget): ConfirmTarget {
  return { label: 'Peer call', name: `${target.caller} → ${target.callee}: ${target.capability}`, id: target.id };
}

export async function revokePeerCall(id: string, key: string): Promise<RevokeResult> {
  const outcome = await mutate(peerCallRevoke, { id }, undefined, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'revoked' };
  if (outcome.kind === 'conflict') return { kind: 'already_revoked' };
  return { kind: 'failed', outcome };
}
