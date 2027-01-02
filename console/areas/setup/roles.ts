import { createChangeRequest, saveSetupRoleMapping } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import type { ConsoleSession } from '../../lib/session/session';

export const ROLES = ['admin', 'operator', 'reviewer', 'adjudicator', 'agent-owner', 'auditor', 'security-lead', 'change-approver'] as const;
export type Role = typeof ROLES[number];
export type MappingDocument = { groups: Record<string, Role>; precedence: Role[] };
export type SaveMode = 'setup' | 'change_request';

/** The API's bounds on a document and on the change payload that carries it. */
export const MAX_GROUPS = 200;
export const MAX_GROUP_NAME_BYTES = 256;
export const MAX_CHANGE_PAYLOAD_BYTES = 16384;
/** The packs that serve change requests: without both, nobody can propose a mapping change. */
export const PROPOSE_PACKS = ['agp.identity', 'exec.temporal'] as const;

export type MappingProblem = 'no_admin' | 'no_checker' | 'bootstrap_group' | 'too_many' | 'empty_group' | 'group_too_long'
  | 'group_invalid' | 'duplicate_precedence' | 'too_large';

export const PROBLEM_TEXT: Readonly<Record<MappingProblem | 'duplicate_group', string>> = {
  no_admin: 'Map at least one group to admin.',
  no_checker: 'Map at least one group to change-approver, or no later change could be approved.',
  bootstrap_group: 'The bootstrap admin group is always admin and cannot be mapped.',
  too_many: `A mapping can hold at most ${MAX_GROUPS} groups.`,
  empty_group: 'A group name cannot be blank.',
  group_too_long: `A group name can be at most ${MAX_GROUP_NAME_BYTES} bytes long.`,
  group_invalid: 'A group name cannot contain control characters.',
  duplicate_precedence: 'Each role can appear in the order only once.',
  too_large: 'The mapping is too large to save. Remove some groups or shorten their names.',
  duplicate_group: 'Each group can appear only once.',
};

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const encoder = new TextEncoder();

function bytes(text: string): number {
  return encoder.encode(text).length;
}

/** The stored payload's length in bytes, as the API counts it: every string quoted, with `"` and `\` escaped. */
function payloadBytes(doc: MappingDocument, revision: number): number {
  const quoted = (text: string) => 2 + bytes(text) + (text.match(/["\\]/g)?.length ?? 0);
  const groups = Object.entries(doc.groups).map(([group, role]) => quoted(group) + 2 + quoted(role));
  const precedence = doc.precedence.map(quoted);
  const join = (sizes: number[]) => sizes.reduce((sum, size) => sum + size, 0) + 2 * Math.max(0, sizes.length - 1);
  return '{"document": {"groups": {'.length + join(groups) + '}, "precedence": ['.length + join(precedence)
    + ']}, "base_revision": '.length + String(revision).length + 1;
}

/**
 * A client pre-check that mirrors the API's rules; the API stays authoritative. The setup save always needs an admin
 * group; a change request needs one only when the install names no bootstrap admin group. Both need a
 * change-approver group, refuse the bootstrap group and bound the payload (`revision` is the one the save writes).
 */
export function mappingProblems(doc: MappingDocument, bootstrapGroup: string | null,
  opts: { mode?: SaveMode; revision?: number } = {}): MappingProblem[] {
  const mode = opts.mode ?? 'setup';
  const found = new Set<MappingProblem>();
  const entries = Object.entries(doc.groups);
  if (entries.length > MAX_GROUPS) found.add('too_many');
  for (const [group] of entries) {
    if (group.trim() === '') found.add('empty_group');
    else if (bytes(group) > MAX_GROUP_NAME_BYTES) found.add('group_too_long');
    else if (CONTROL.test(group)) found.add('group_invalid');
  }
  if (new Set(doc.precedence).size !== doc.precedence.length) found.add('duplicate_precedence');
  if (bootstrapGroup !== null && Object.hasOwn(doc.groups, bootstrapGroup)) found.add('bootstrap_group');
  const roles = new Set(entries.map(([, role]) => role));
  if (!roles.has('admin') && (mode === 'setup' || bootstrapGroup === null)) found.add('no_admin');
  if (!roles.has('change-approver')) found.add('no_checker');
  if (payloadBytes(doc, opts.revision ?? 1) > MAX_CHANGE_PAYLOAD_BYTES) found.add('too_large');
  return [...found];
}

const byGroup = <T extends [string, ...unknown[]]>(a: T, b: T) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);

export function mappingDiff(base: MappingDocument | null, next: MappingDocument): {
  added: [string, Role][]; removed: [string, Role][]; changed: [string, Role, Role][]; precedenceChanged: boolean;
} {
  const before = base?.groups ?? {};
  const added: [string, Role][] = [];
  const removed: [string, Role][] = [];
  const changed: [string, Role, Role][] = [];
  for (const [group, role] of Object.entries(next.groups)) {
    if (!Object.hasOwn(before, group)) added.push([group, role]);
    else if (before[group] !== role) changed.push([group, before[group], role]);
  }
  for (const [group, role] of Object.entries(before)) {
    if (!Object.hasOwn(next.groups, group)) removed.push([group, role]);
  }
  const order = base?.precedence ?? [];
  const precedenceChanged = order.length !== next.precedence.length || order.some((role, i) => role !== next.precedence[i]);
  return { added: added.sort(byGroup), removed: removed.sort(byGroup), changed: changed.sort(byGroup), precedenceChanged };
}

export function diffSummary(diff: ReturnType<typeof mappingDiff>): string {
  const parts = [`${diff.added.length} added`, `${diff.removed.length} removed`, `${diff.changed.length} changed`];
  if (diff.precedenceChanged) parts.push('order changed');
  return parts.join(', ');
}

/** The one-person setup save is for a bootstrap admin while setup is open; everyone else proposes a change. */
export function saveMode(session: ConsoleSession, setup: { open: boolean } | null): SaveMode {
  return session.bootstrapAdmin && setup !== null && setup.open ? 'setup' : 'change_request';
}

export function canPropose(packs: readonly string[]): boolean {
  return PROPOSE_PACKS.every(pack => packs.includes(pack));
}

export type SaveResult =
  | { kind: 'saved'; revision: number }
  | { kind: 'proposed'; changeId: string }
  | { kind: 'stale' }
  | { kind: 'refused'; reason: string }
  | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

const STALE = ['role_mapping_conflict', 'role_mapping_not_applicable'];

export async function saveMapping(mode: SaveMode, doc: MappingDocument, baseRevision: number): Promise<SaveResult> {
  const document = { groups: doc.groups, precedence: doc.precedence };
  let outcome: ApiOutcome<unknown>;
  if (mode === 'setup') {
    const saved = await mutate(saveSetupRoleMapping, {}, { document, base_revision: baseRevision });
    const revision = saved.kind === 'ok' ? saved.data?.revision : undefined;
    if (typeof revision === 'number') return { kind: 'saved', revision };
    outcome = saved;
  } else {
    // Never retried: a second attempt with a new key would file a second proposal.
    const filed = await mutate(createChangeRequest, {}, { kind: 'role_mapping', payload: { document, base_revision: baseRevision } }, { retry: false });
    const id = filed.kind === 'ok' ? filed.data?.id : undefined;
    if (typeof id === 'string' && id !== '') return { kind: 'proposed', changeId: id };
    outcome = filed;
  }
  if (outcome.kind === 'ok') return { kind: 'failed', outcome: { kind: 'retry' } };
  const reason = 'reason' in outcome ? outcome.reason : undefined;
  if (outcome.kind === 'conflict' && reason !== undefined && STALE.includes(reason)) return { kind: 'stale' };
  if (reason !== undefined && reasonText(reason) !== null) return { kind: 'refused', reason };
  return { kind: 'failed', outcome };
}

export type DraftRow = { group: string; role: Role };
export type EditorStatus = { kind: 'editing' } | { kind: 'busy' } | SaveResult;
export type EditorState = { rows: DraftRow[]; precedence: Role[]; status: EditorStatus };

export function draftFrom(doc: MappingDocument | null): EditorState {
  const rows = Object.entries(doc?.groups ?? {}).sort(byGroup).map(([group, role]) => ({ group, role }));
  return { rows, precedence: [...(doc?.precedence ?? [])], status: { kind: 'editing' } };
}

export function documentOf(state: EditorState): MappingDocument {
  return { groups: Object.fromEntries(state.rows.map(row => [row.group, row.role])), precedence: [...state.precedence] };
}

/** The draft's problems: the document's, plus a group named twice (the document would keep only one of them). */
export function draftProblems(state: EditorState, bootstrapGroup: string | null, mode: SaveMode, revision: number):
  (MappingProblem | 'duplicate_group')[] {
  const problems: (MappingProblem | 'duplicate_group')[] = mappingProblems(documentOf(state), bootstrapGroup, { mode, revision });
  if (new Set(state.rows.map(row => row.group)).size !== state.rows.length) problems.push('duplicate_group');
  return problems;
}

/** A save's answer changes the status only: the draft is never dropped, whatever the answer. */
export function afterSave(state: EditorState, result: SaveResult): EditorState {
  return { ...state, status: result };
}

/** An edit to the draft. After a proposal it makes the draft new again, so the same draft is never proposed twice. */
export function edited(state: EditorState, change: Partial<Pick<EditorState, 'rows' | 'precedence'>>): EditorState {
  return { ...state, ...change, status: state.status.kind === 'proposed' ? { kind: 'editing' } : state.status };
}

/** The refusals after which the page has moved on (the setup save closed): reloading shows the way to propose. */
const RELOAD_REASONS = ['setup_finished', 'setup_superseded'];

/**
 * Whether the editor offers "Reload the latest mapping": after a stale save, a closed setup save or any other
 * conflict. The reload refreshes the page's data and keeps the draft.
 */
export function reloadOffered(status: EditorStatus): boolean {
  if (status.kind === 'stale') return true;
  if (status.kind === 'refused') return RELOAD_REASONS.includes(status.reason);
  return status.kind === 'failed' && status.outcome.kind === 'conflict';
}

/** A history cursor is a positive revision without a leading zero, given at most once. */
export function historyCursor(searchParams: URLSearchParams): { cursor?: string; invalid: boolean } {
  const values = searchParams.getAll('cursor').filter(value => value !== '');
  if (values.length === 0) return { invalid: false };
  if (values.length === 1 && /^[1-9][0-9]{0,18}$/.test(values[0])) return { cursor: values[0], invalid: false };
  return { invalid: true };
}

export function searchParamsOf(record: Record<string, string | string[] | undefined>): URLSearchParams {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(record)) {
    for (const item of Array.isArray(value) ? value : value === undefined ? [] : [value]) params.append(key, item);
  }
  return params;
}

function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value);
}

/** A role_mapping change's payload, or null when it does not read as one (then nothing about it is shown as a mapping). */
export function parseRoleMappingPayload(payload: unknown): { document: MappingDocument; baseRevision: number } | null {
  if (!payload || typeof payload !== 'object') return null;
  const { document, base_revision: baseRevision } = payload as Record<string, unknown>;
  if (typeof baseRevision !== 'number' || !Number.isInteger(baseRevision) || baseRevision < 0) return null;
  if (!document || typeof document !== 'object') return null;
  const { groups, precedence = [] } = document as Record<string, unknown>;
  if (!groups || typeof groups !== 'object' || Array.isArray(groups) || !Array.isArray(precedence)) return null;
  const entries = Object.entries(groups);
  if (!entries.every(([, role]) => isRole(role)) || !precedence.every(isRole)) return null;
  return { document: { groups: Object.fromEntries(entries) as Record<string, Role>, precedence: [...precedence] }, baseRevision };
}

export const SOURCE_TEXT: Readonly<Record<string, string>> = {
  seed: 'Seeded at install', setup: 'Saved during setup', change_request: 'Approved change request',
};

/** A label from a fixed table, or the fallback when the API sends a value the table does not hold as its own. */
export function textOf(table: Readonly<Record<string, string>>, key: unknown, fallback: string): string {
  return typeof key === 'string' && Object.hasOwn(table, key) ? table[key] : fallback;
}

export const STALE_TEXT = 'Someone else changed the role mapping since you loaded it. Your changes are still here: reload the latest mapping, check the differences, then save again.';

export function statusText(status: EditorStatus): string | null {
  switch (status.kind) {
    case 'saved': return `Saved as revision ${status.revision}.`;
    case 'proposed': return 'Change proposed. A change-approver must approve it before it takes effect.';
    case 'stale': return STALE_TEXT;
    case 'refused': return reasonText(status.reason);
    default: return null;
  }
}
