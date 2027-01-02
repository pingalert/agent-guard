import type { PageState } from '../../design';
import { identityPerson, principals, principalSessions } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { pageQuery } from '../../lib/api/paging';
import { request } from '../../lib/api/request';
import type { SessionRow } from '../account/account';
import { ROLES, type Role, searchParamsOf } from './roles';

export const PEOPLE_FILTERS = { kind: ['user', 'group'] } as const;
export const IDP_NOTE = 'People and groups come from your identity provider. To add someone, add them there: they appear here after the next SCIM sync.';
export const ROLE_NOTE = 'This is the role the current mapping gives these groups. The role a person gets at sign-in comes from the groups claim your identity provider sends, which can differ.';
export type PersonDetail = {
  id: string; name: string; userName: string; groups: { id: string; name: string }[];
  mappedRole: Role | null; basis: 'bootstrap_group' | 'mapping' | 'none';
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const REF = /^[0-9a-f]{32}$/;
const text = (value: unknown) => typeof value === 'string' ? value.trim() : '';
const isId = (value: unknown): value is string => typeof value === 'string' && UUID.test(value);
const BASES = ['bootstrap_group', 'mapping', 'none'] as const;

export function peoplePage(params: Record<string, string | string[] | undefined>): PageState {
  const page = pageQuery(searchParamsOf(params), PEOPLE_FILTERS);
  return page.cursor !== undefined && !UUID.test(page.cursor) ? { ...page, invalid: true } : page;
}

export const PARTIAL_NOTE = 'You can see who this is. Their groups and role need entitlement.manage, and their sessions need session.manage.';

export function personName(row: { name: string; userName?: string }): string {
  return row.name || row.userName || 'No name given';
}

export function personHref(id: string): string {
  return `/setup/people/${id}`;
}

export function isPersonId(id: string): boolean {
  return UUID.test(id);
}

export async function loadPeople(page: PageState): Promise<ApiOutcome<{ rows: { id: string; name: string; userName?: string }[]; nextCursor: string | null }>> {
  const query = { limit: '50', ...(page.cursor ? { cursor: page.cursor } : {}), ...(page.filters.kind ? { kind: page.filters.kind } : {}) };
  const outcome = await request(principals, {}, { query });
  if (outcome.kind !== 'ok') return outcome;
  if (!Array.isArray(outcome.data?.items)) return { kind: 'retry' };
  const nextCursor = outcome.data.next_cursor;
  if (nextCursor !== null && !isId(nextCursor)) return { kind: 'retry' };
  const rows = [];
  for (const item of outcome.data.items) {
    if (!isId(item?.principal_id)) return { kind: 'retry' };
    rows.push({ id: item.principal_id, name: text(item.display_name), ...(text(item.user_name) ? { userName: text(item.user_name) } : {}) });
  }
  return { kind: 'ok', data: { rows, nextCursor } };
}

/** The ID just before this one, or null for the first: the directory lists what comes after a cursor. */
export function idBefore(id: string): string | null {
  const value = BigInt(`0x${id.replaceAll('-', '')}`);
  if (value === BigInt(0)) return null;
  return (value - BigInt(1)).toString(16).padStart(32, '0').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

/** One person as the directory shows them. The directory has no read of one entry, so this asks for the entry after the ID before. */
export async function loadDirectoryPerson(id: string): Promise<ApiOutcome<{ name: string; userName: string }>> {
  const cursor = idBefore(id);
  if (cursor === null) return { kind: 'not_found' };
  const outcome = await request(principals, {}, { query: { limit: '1', cursor } });
  if (outcome.kind !== 'ok') return outcome;
  if (!Array.isArray(outcome.data?.items)) return { kind: 'retry' };
  const item = outcome.data.items[0];
  return item?.principal_id === id ? { kind: 'ok', data: { name: text(item.display_name), userName: text(item.user_name) } } : { kind: 'not_found' };
}

export async function loadPerson(id: string): Promise<ApiOutcome<PersonDetail>> {
  const outcome = await request(identityPerson, { id });
  if (outcome.kind !== 'ok') return outcome;
  const body = outcome.data;
  if (!body || !isId(body.principal_id) || typeof body.display_name !== 'string' || typeof body.user_name !== 'string' || !Array.isArray(body.groups)) return { kind: 'retry' };
  const groups = [];
  for (const group of body.groups) {
    if (!isId(group?.principal_id) || typeof group.display_name !== 'string') return { kind: 'retry' };
    groups.push({ id: group.principal_id, name: text(group.display_name) });
  }
  const role = body.mapped_role === null ? null : ROLES.find(known => known === body.mapped_role);
  const basis = BASES.find(known => known === body.mapped_role_basis);
  if (role === undefined || basis === undefined || (role === null) !== (basis === 'none')) return { kind: 'retry' };
  return { kind: 'ok', data: { id: body.principal_id, name: text(body.display_name), userName: text(body.user_name), groups, mappedRole: role, basis } };
}

const BASIS = new Map<string, string>([
  ['bootstrap_group', 'Member of the bootstrap admin group, which is always admin'],
  ['mapping', 'Given by the role mapping to one of their groups'],
  ['none', 'None of their groups is mapped to a role'],
]);

export function basisText(basis: string): string {
  return BASIS.get(basis) ?? '';
}

const BROWSER: Record<SessionRow['browser'], string> = { chrome: 'Chrome', edge: 'Edge', firefox: 'Firefox', safari: 'Safari', other: 'Other browser' };

export function browserLabel(browser: SessionRow['browser']): string {
  return BROWSER[browser];
}

export async function loadPersonSessions(id: string): Promise<ApiOutcome<SessionRow[]>> {
  const outcome = await request(principalSessions, { id });
  if (outcome.kind !== 'ok') return outcome;
  if (!Array.isArray(outcome.data?.items)) return { kind: 'retry' };
  const rows: SessionRow[] = [];
  for (const item of outcome.data.items) {
    if (typeof item?.ref !== 'string' || !REF.test(item.ref)) return { kind: 'retry' };
    const { created_at: createdAt, last_seen_at: lastSeenAt, idle_expires_at: idleExpiresAt, absolute_expires_at: absoluteExpiresAt } = item;
    if (![createdAt, lastSeenAt, idleExpiresAt, absoluteExpiresAt].every(time => typeof time === 'string' && Number.isFinite(Date.parse(time)))) return { kind: 'retry' };
    const browser = typeof item.browser === 'string' && Object.hasOwn(BROWSER, item.browser) ? item.browser as SessionRow['browser'] : 'other';
    rows.push({ ref: item.ref, browser, createdAt, lastSeenAt, idleExpiresAt, absoluteExpiresAt, current: false });
  }
  rows.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return { kind: 'ok', data: rows };
}
