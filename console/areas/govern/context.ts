import type { PageState } from '../../design';
import { type AclView, type DestinationView, contextAclPut, contextDestinationPut } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';

export const CONTEXT_PATH = '/govern/context';
export const CONTEXT_CAPABILITY = 'agent.manage';
export const CONTEXT_VIEWS = { view: ['destinations'] } as const;
export const DESTINATION_FILTERS = { kind: ['model', 'tool'] } as const;
export const CLASSIFICATIONS = ['public', 'internal', 'confidential', 'secret'] as const;
export const INJECTION_ACTIONS = ['deny', 'quarantine', 'label'] as const;
export const VISIBILITIES = ['public', 'private'] as const;

export const CLASSIFICATION_TEXT: Readonly<Record<string, string>> = { public: 'Public', internal: 'Internal', confidential: 'Confidential', secret: 'Secret' };
export const INJECTION_TEXT: Readonly<Record<string, string>> = { deny: 'Deny the retrieval', quarantine: 'Quarantine: deliver it with the injection-suspect label', label: 'Label: deliver it marked as suspect' };
export const KIND_TEXT: Readonly<Record<string, string>> = { model: 'Model', tool: 'Tool' };
export const VISIBILITY_TEXT: Readonly<Record<string, string>> = { public: 'Public: a third-party or public provider', private: 'Private: controlled by your organisation' };
export const QUARANTINE_NOTE = 'No platform policy acts on the injection-suspect label yet, so a quarantined chunk still reaches its destination, as with Label.';
export const REGIONS_HINT = 'Regions that personal data from this source may flow to. Leave empty to allow none.';
export const LIST_HINT = 'One per line, or separated by commas.';
export const ACL_SAVED_TEXT = 'Saved. Retrievals from this source now follow this access list.';
export const ACL_LOST_TEXT = 'No answer came back, so the list may have been added. Save again to send the same request: it cannot add a second list or replace one.';
export const ACL_MOVED_TEXT = 'This access list has changed since you opened it. Your input is kept here. Reload to see the latest version, then make your change again.';
export const SOURCE_ID_HINT = 'Only a source without an access list. To change one, open it from the table above.';
export const DESTINATION_SAVED_TEXT = 'Saved. Flow decisions now treat this destination as registered.';
export const DESTINATION_CHANGED_TEXT = 'Someone else changed this destination while you were saving. Reload, check it, then try again.';
export const NO_SOURCES_TEXT = 'No source has an access list yet';
export const NO_DESTINATIONS_TEXT = 'No destinations registered yet';

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PURPOSE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$/;
const REGION = /^[a-z][a-z0-9-]{1,31}$/;
export const DESTINATION_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
// The API refuses an identifier that looks like a credential.
export const CREDENTIAL_LIKE = /(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)/i;
const MAX_LIST = 64;

export type AclInput = {
  allow_principals: string[]; allow_purposes: string[]; max_classification: string; allow_regions: string[];
  injection_threshold: number; on_injection: string;
};
export type AclProblem = 'principals' | 'purposes' | 'classification' | 'regions' | 'threshold' | 'action';
export type DestinationInput = { kind: string; id: string; visibility: string };
export type DestinationProblem = 'kind' | 'id' | 'visibility';
export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type SaveResult<T> = { kind: 'saved'; data: T } | { kind: 'changed' } | { kind: 'invalid' } | { kind: 'failed'; outcome: Failed };
/** An access list's save: `exists` is an add for a source that already has one; nothing was written. */
export type AclResult = SaveResult<AclView> | { kind: 'exists'; sourceId: string };

export function sourceHref(id: string): string {
  return `${CONTEXT_PATH}/sources/${encodeURIComponent(id)}`;
}

export function isSourceId(value: string): boolean {
  return UUID_V7.test(value);
}

/** The words of a list field: split on commas and white space, empty entries dropped. */
export function listOf(text: string): string[] {
  return text.split(/[\s,]+/).filter(word => word !== '');
}

/** The threshold as a whole number, or NaN when the text is not one to three digits. */
export function thresholdOf(text: string): number {
  return /^[0-9]{1,3}$/.test(text.trim()) ? Number(text.trim()) : Number.NaN;
}

function uniqueWithin(values: readonly string[], min: number, valid: (value: string) => boolean): boolean {
  return values.length >= min && values.length <= MAX_LIST && new Set(values).size === values.length && values.every(valid);
}

/** What the API would refuse in an access list, checked before any request; the API checks again. */
export function aclProblems(input: AclInput): AclProblem[] {
  const problems: AclProblem[] = [];
  if (!uniqueWithin(input.allow_principals, 1, value => UUID_V7.test(value))) problems.push('principals');
  if (!uniqueWithin(input.allow_purposes, 1, value => value.length <= 128 && PURPOSE.test(value))) problems.push('purposes');
  if (!(CLASSIFICATIONS as readonly string[]).includes(input.max_classification)) problems.push('classification');
  if (!uniqueWithin(input.allow_regions, 0, value => REGION.test(value))) problems.push('regions');
  if (!Number.isInteger(input.injection_threshold) || input.injection_threshold < 1 || input.injection_threshold > 100) problems.push('threshold');
  if (!(INJECTION_ACTIONS as readonly string[]).includes(input.on_injection)) problems.push('action');
  return problems;
}

/**
 * Saves an access list. An edit sends If-Match with the version it was filled at, so a newer version answers changed. An
 * add sends If-None-Match, so a source that already has a list answers exists. Neither writes anything then.
 */
export async function saveAcl(sourceId: string, body: AclInput, version: number | null, key: string): Promise<AclResult> {
  if (!isSourceId(sourceId) || aclProblems(body).length > 0) return { kind: 'invalid' };
  const outcome = await mutate(contextAclPut, { source_id: sourceId }, body, { idempotencyKey: key, ...(version === null ? { ifNoneMatch: '*' as const } : { ifMatch: `"${version}"` }) });
  if (outcome.kind === 'ok') {
    const data = readAcl(outcome.data);
    return data === null ? { kind: 'failed', outcome: { kind: 'retry' } } : { kind: 'saved', data };
  }
  if (outcome.kind === 'conflict' && outcome.reason === 'acl_version_conflict') return { kind: 'changed' };
  if (outcome.kind === 'conflict' && outcome.reason === 'acl_exists') return { kind: 'exists', sourceId };
  return { kind: 'failed', outcome };
}

export function destinationProblems(input: DestinationInput): DestinationProblem[] {
  const problems: DestinationProblem[] = [];
  if (!(DESTINATION_FILTERS.kind as readonly string[]).includes(input.kind)) problems.push('kind');
  if (!DESTINATION_ID.test(input.id) || CREDENTIAL_LIKE.test(input.id)) problems.push('id');
  if (!(VISIBILITIES as readonly string[]).includes(input.visibility)) problems.push('visibility');
  return problems;
}

/** Registers a destination or replaces its visibility; a credential-like id is refused before any request. */
export async function registerDestination(body: DestinationInput, key: string): Promise<SaveResult<DestinationView>> {
  if (destinationProblems(body).length > 0) return { kind: 'invalid' };
  const outcome = await mutate(contextDestinationPut, {}, body, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'saved', data: outcome.data };
  if (outcome.kind === 'conflict') return { kind: 'changed' };
  return { kind: 'failed', outcome };
}

/** The fixed text of a write that did not land; server text is never shown. */
export function failedText(outcome: Failed, capability: string): string {
  switch (outcome.kind) {
    case 'forbidden': return `You do not have permission to do this. This needs ${capability}.`;
    case 'unauthenticated': return 'Your session has ended. Sign in again.';
    case 'not_found': return 'Not found. It may have been removed, or the feature turned off.';
    case 'field': return 'The server did not accept these values. Check them and try again.';
    default: return 'It may not have been saved. Reload to check before you try again.';
  }
}

export function aclText(result: AclResult): string {
  switch (result.kind) {
    case 'saved': return ACL_SAVED_TEXT;
    case 'changed': return reasonText('acl_version_conflict') ?? '';
    case 'exists': return reasonText('acl_exists') ?? '';
    case 'invalid': return 'Some values need attention.';
    case 'failed': return failedText(result.outcome, CONTEXT_CAPABILITY);
  }
}

/** Whether this is the list a lost save asked for: the next version, with the same terms. */
export function isLanded(acl: AclView, body: AclInput, version: number): boolean {
  const terms = ({ allow_principals, allow_purposes, max_classification, allow_regions, injection_threshold, on_injection }: AclInput) =>
    JSON.stringify([[...allow_principals].sort(), [...allow_purposes].sort(), max_classification, [...allow_regions].sort(), injection_threshold, on_injection]);
  return acl.version === version + 1 && terms(acl) === terms(body);
}

export function destinationText(result: SaveResult<DestinationView>): string {
  switch (result.kind) {
    case 'saved': return DESTINATION_SAVED_TEXT;
    case 'changed': return DESTINATION_CHANGED_TEXT;
    case 'invalid': return 'Some values need attention.';
    case 'failed': return failedText(result.outcome, CONTEXT_CAPABILITY);
  }
}

/** The context page's address: the sources view by default, or destinations with an optional kind; a kind on the sources view is not valid. */
export function contextPage(page: PageState): PageState & { view: 'sources' | 'destinations' } {
  const view = page.filters.view === 'destinations' ? 'destinations' : 'sources';
  return { ...page, invalid: page.invalid || (view === 'sources' && page.filters.kind !== undefined), view };
}

const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === 'string');

export function readAcl(item: unknown): AclView | null {
  if (!record(item) || typeof item.source_id !== 'string' || item.source_id === '' || !strings(item.allow_principals) || !strings(item.allow_purposes)
    || !strings(item.allow_regions) || typeof item.max_classification !== 'string' || typeof item.on_injection !== 'string'
    || !Number.isInteger(item.injection_threshold) || !Number.isInteger(item.version) || typeof item.updated_at !== 'string') return null;
  return item as AclView;
}

export function readDestination(item: unknown): DestinationView | null {
  if (!record(item) || typeof item.destination_ref !== 'string' || typeof item.id !== 'string' || typeof item.kind !== 'string'
    || typeof item.visibility !== 'string' || !Number.isInteger(item.version) || typeof item.updated_at !== 'string') return null;
  return item as DestinationView;
}

/** Every item must read, or the page is null; next_cursor is a string or null. */
export function readPage<T>(data: unknown, read: (item: unknown) => T | null): { rows: T[]; nextCursor: string | null } | null {
  if (!record(data) || !Array.isArray(data.items) || (data.next_cursor !== null && typeof data.next_cursor !== 'string')) return null;
  const rows: T[] = [];
  for (const item of data.items) {
    const row = read(item);
    if (row === null) return null;
    rows.push(row);
  }
  return { rows, nextCursor: data.next_cursor };
}
