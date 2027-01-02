import type { PageState } from '../../design/components/DataTable';
import { principals, roleBindings } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { pageQuery } from '../../lib/api/paging';
import { request } from '../../lib/api/request';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const text = (value: unknown) => typeof value === 'string' ? value.trim() : '';
const isId = (value: unknown): value is string => typeof value === 'string' && UUID.test(value);

type People = ApiOutcome<{ items: { principal_id: string; display_name: string; user_name?: string }[]; next_cursor: string | null }>;
type Names = Map<string, { name: string; kind: 'user' | 'group' }>;
type Option = { value: string; label: string };
export type BindingRow = { id: string; subject: { kind: 'principal' | 'group'; id: string }; ownerGroupId: string; createdAt: string };

function addNames(names: Names, outcome: People, kind: 'user' | 'group') {
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.items)) return;
  for (const item of outcome.data.items) {
    const name = text(item?.display_name) || text(item?.user_name);
    if (text(item?.principal_id) && name) names.set(item.principal_id, { name, kind });
  }
}

type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
const failed = (outcome: People): Failed | null =>
  outcome.kind !== 'ok' ? outcome : Array.isArray(outcome.data?.items) ? null : { kind: 'retry' };
const pageMore = (outcome: People): boolean => outcome.kind === 'ok' && typeof outcome.data?.next_cursor === 'string';

export type Directory = { names: Names; signIn: Map<string, string>; people: Failed | null; groups: Failed | null; more: boolean };

/** The first page of people and of groups, with what to tell apart two of the same name and whether a read failed or stopped short. */
export async function loadDirectory(): Promise<Directory> {
  const [users, groups] = await Promise.all([
    request(principals, {}, { query: { limit: '200' } }),
    request(principals, {}, { query: { limit: '200', kind: 'group' } }),
  ]);
  const names: Names = new Map();
  addNames(names, users, 'user');
  addNames(names, groups, 'group');
  const signIn = new Map<string, string>();
  if (users.kind === 'ok' && Array.isArray(users.data?.items)) {
    for (const item of users.data.items) if (text(item?.user_name)) signIn.set(item.principal_id, text(item.user_name));
  }
  return { names, signIn, people: failed(users), groups: failed(groups), more: pageMore(users) || pageMore(groups) };
}

export async function principalNames(): Promise<Map<string, { name: string; kind: 'user' | 'group' }>> {
  return (await loadDirectory()).names;
}

export function nameFor(names: Map<string, { name: string; kind: 'user' | 'group' }>, id: string, kind: 'user' | 'group'): string | null {
  const entry = names.get(id);
  return entry !== undefined && entry.kind === kind ? entry.name : null;
}

function bindingRow(item: { id: string; subject: BindingRow['subject']; scope: { owner_group_id: string }; created_at: string }): BindingRow | null {
  if (!isId(item?.id) || !isId(item.subject?.id) || !isId(item.scope?.owner_group_id) ||
      (item.subject.kind !== 'principal' && item.subject.kind !== 'group') || typeof item.created_at !== 'string') return null;
  return { id: item.id, subject: item.subject, ownerGroupId: item.scope.owner_group_id, createdAt: item.created_at };
}

export async function loadBindings(cursor?: string): Promise<ApiOutcome<{ rows: BindingRow[]; nextCursor: string | null }>> {
  const outcome = await request(roleBindings, {}, { query: { limit: '100', ...(cursor ? { cursor } : {}) } });
  if (outcome.kind !== 'ok') return outcome;
  if (!Array.isArray(outcome.data?.items)) return { kind: 'retry' };
  const { items, next_cursor: nextCursor } = outcome.data;
  if (nextCursor !== null && !isId(nextCursor)) return { kind: 'retry' };
  const rows: BindingRow[] = [];
  for (const item of items) {
    const row = bindingRow(item);
    if (row === null) return { kind: 'retry' };
    rows.push(row);
  }
  return { kind: 'ok', data: { rows, nextCursor } };
}

export function bindingPage(params: Record<string, string | string[] | undefined>): PageState {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) continue;
    for (const part of Array.isArray(value) ? value : [value]) search.append(key, part);
  }
  const page = pageQuery(search, {});
  return page.cursor !== undefined && !UUID.test(page.cursor) ? { ...page, invalid: true } : page;
}

export function rowNames(row: BindingRow, names: Names): { subject: string | null; ownerGroup: string | null } {
  return {
    subject: nameFor(names, row.subject.id, row.subject.kind === 'group' ? 'group' : 'user'),
    ownerGroup: nameFor(names, row.ownerGroupId, 'group'),
  };
}

/** The choices of the binding form. Two of the same kind and name also show the sign-in name, or the end of the ID: IDs made together start alike. */
export function pickerOptions(names: Names, signIn: ReadonlyMap<string, string> = new Map()): { subjects: Option[]; groups: Option[] } {
  const seen = new Map<string, number>();
  const nameKey = (entry: { name: string; kind: string }) => `${entry.kind}:${entry.name}`;
  for (const entry of names.values()) seen.set(nameKey(entry), (seen.get(nameKey(entry)) ?? 0) + 1);
  const people: Option[] = [];
  const teams: Option[] = [];
  const groups: Option[] = [];
  for (const [id, entry] of names) {
    const name = seen.get(nameKey(entry)) === 1 ? entry.name : `${entry.name}, ${signIn.get(id) ?? `ID ending ${id.slice(-8)}`}`;
    if (entry.kind === 'user') {
      people.push({ value: `principal:${id}`, label: `${name} (person)` });
    } else {
      teams.push({ value: `group:${id}`, label: `${name} (group)` });
      groups.push({ value: id, label: name });
    }
  }
  const byLabel = (a: Option, b: Option) => a.label.localeCompare(b.label, 'en');
  return { subjects: [...people.sort(byLabel), ...teams.sort(byLabel)], groups: groups.sort(byLabel) };
}
