import { agents, agentVersions, changeRequests } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { request } from '../../lib/api/request';
import { gateFor } from '../../lib/nav';
import type { ConsoleSession } from '../../lib/session/session';
import { REQUESTS_LISTED, changeRequestRows } from '../govern/change-requests';
import type { RecoveryRequest } from '../govern/ProposeKillRecovery';
import { isDiscovered } from './agents';

type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type KillAgent = { id: string; name: string; discovered: boolean };
export type KillAgents = { kind: 'ok'; agents: KillAgent[] } | { kind: 'off' } | { kind: 'failed'; outcome: Failure };

/** The organisation's agents, read only where the Agents gate opens; a body that does not read is retry. */
export async function loadKillAgents(session: ConsoleSession, packs: readonly string[]): Promise<KillAgents> {
  if (gateFor(session, packs, 'agents').kind !== 'ok') return { kind: 'off' };
  const outcome = await request(agents, {});
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const items: unknown = outcome.data?.items;
  if (!Array.isArray(items)) return { kind: 'failed', outcome: { kind: 'retry' } };
  const list: KillAgent[] = [];
  for (const item of items) {
    if (typeof item?.id !== 'string' || !item.id || typeof item.name !== 'string') return { kind: 'failed', outcome: { kind: 'retry' } };
    list.push({ id: item.id, name: item.name, discovered: isDiscovered(item) });
  }
  return { kind: 'ok', agents: list.sort((a, b) => a.name.localeCompare(b.name, 'en')) };
}

/** Agent names by id, for the target column; empty when the agents could not be read. */
export function agentNames(read: KillAgents): Record<string, string> {
  return read.kind === 'ok' ? Object.fromEntries(read.agents.map(agent => [agent.id, agent.name])) : {};
}

/** The agents a kill can stop: a discovered agent is not mediated, so a kill on it would stop nothing. */
export function killableAgents(read: KillAgents): { value: string; label: string }[] {
  return read.kind === 'ok' ? read.agents.filter(agent => !agent.discovered).map(agent => ({ value: agent.id, label: agent.name })) : [];
}

export type KillVersions = { kind: 'ok'; versions: { id: string; ordinal: number }[] } | { kind: 'failed'; outcome: Failure };

/** One agent's versions, newest first. */
export async function loadKillVersions(agentId: string): Promise<KillVersions> {
  const outcome = await request(agentVersions, { id: agentId });
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const items: unknown = outcome.data?.items;
  if (!Array.isArray(items)) return { kind: 'failed', outcome: { kind: 'retry' } };
  const versions: { id: string; ordinal: number }[] = [];
  for (const item of items) {
    if (typeof item?.id !== 'string' || !item.id || !Number.isInteger(item.ordinal)) return { kind: 'failed', outcome: { kind: 'retry' } };
    versions.push({ id: item.id, ordinal: item.ordinal });
  }
  return { kind: 'ok', versions: versions.sort((a, b) => b.ordinal - a.ordinal) };
}

/**
 * The waiting request to re-enable this kill, if there is one. The API lists at most 200 requests, oldest first and with
 * no next page, so a full list without this kill says nothing about newer ones: that is unknown, not none.
 */
export async function loadRecoveryRequest(session: ConsoleSession, packs: readonly string[], killId: string, now: Date): Promise<RecoveryRequest> {
  if (gateFor(session, packs, 'change-requests').kind !== 'ok') return { kind: 'unknown' };
  const outcome = await request(changeRequests, {}, { query: { state: 'pending', kind: 'kill_recovery' } });
  const rows = outcome.kind === 'ok' ? changeRequestRows(outcome.data?.items) : null;
  if (rows === null) return { kind: 'unknown' };
  const found = rows.find(row => (row.payload as { kill_id?: unknown } | null)?.kill_id === killId && Date.parse(row.expiresAt) > now.getTime());
  if (found) return { kind: 'waiting', id: found.id };
  return rows.length >= REQUESTS_LISTED ? { kind: 'unknown' } : { kind: 'none' };
}
