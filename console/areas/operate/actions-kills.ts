'use server';

import { kill, kills } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { type KillList, type KillView, type LiveRead, isKillId, killListPage, killListQuery, parseKill, parseKillPage } from './kills';

/** The kill list's poll: one passive read of the page the address names, its query checked again here. */
export async function refreshKills(query: string): Promise<LiveRead<KillList>> {
  const page = killListPage(new URLSearchParams(query));
  if (page.invalid) return { kind: 'failed' };
  const outcome = await request(kills, {}, { passive: true, query: killListQuery(page) });
  if (outcome.kind === 'unauthenticated') return { kind: 'signed_out' };
  const list = outcome.kind === 'ok' ? parseKillPage(outcome.data) : null;
  return list === null ? { kind: 'failed' } : { kind: 'ok', data: list };
}

/** A kill's poll: one passive read, so it neither slides the idle timer nor marks the session seen. */
export async function refreshKill(id: string): Promise<LiveRead<KillView>> {
  if (!isKillId(id)) return { kind: 'failed' };
  const outcome = await request(kill, { id }, { passive: true });
  if (outcome.kind === 'unauthenticated') return { kind: 'signed_out' };
  const view = outcome.kind === 'ok' ? parseKill(outcome.data) : null;
  return view === null ? { kind: 'failed' } : { kind: 'ok', data: view };
}
