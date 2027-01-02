'use server';

import { principals } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { request } from '../../lib/api/request';
import type { Counts } from './checklist';

// A 'use server' module exports only async functions.
const COUNT_LIMIT = '200';

function pageCount(outcome: ApiOutcome<{ items: unknown[]; next_cursor: string | null }>): { count: number; more: boolean } | null {
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.items)) return null;
  const cursor: unknown = outcome.data.next_cursor;
  if (cursor !== null && cursor !== undefined && typeof cursor !== 'string') return null;
  return { count: outcome.data.items.length, more: typeof cursor === 'string' && cursor !== '' };
}

/**
 * How many people and groups SCIM has sent so far, read passively (the read neither extends the session nor marks
 * it seen). Null when either read fails: the caller keeps what it showed before.
 */
export async function scimCounts(): Promise<Counts | null> {
  const [users, groups] = await Promise.all(['user', 'group'].map(kind =>
    request(principals, {}, { passive: true, query: { kind, limit: COUNT_LIMIT } })));
  const people = pageCount(users);
  const teams = pageCount(groups);
  if (people === null || teams === null) return null;
  return { users: people.count, usersMore: people.more, groups: teams.count, groupsMore: teams.more };
}
