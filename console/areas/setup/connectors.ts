import {
  type ConnectorConfigView, type ConnectorKind, type ConnectorSyncView, createConnector, deleteConnector, syncConnector, updateConnector,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import type { Badge } from '../operate/labels';

export const CONNECTORS_PATH = '/setup/connectors';
export const NEW_CONNECTOR_PATH = '/setup/connectors/new';
export const DISCOVERED_PATH = '/operate/agents?view=discovered';
export const READ_CAPABILITY = 'agent.manage';
export const MANAGE_CAPABILITY = 'entitlement.manage';
export const CONNECTORS_PAGE = 20;
/** What each kind depends on: a pack for the HTTP inventory, a licence feature for the vendors' registries. */
export const INVENTORY_PACK = 'agp.shadow.saas_inventory';
export const VENDOR_FEATURE = 'inventory.cross_vendor';

export const LIST_TEXT = 'A connector reads the agents listed in another system and adds them here as discovered agents. It only reads. Deleted connectors are not listed.';
export const FIXED_TEXT = 'Only the name and whether it is on can be changed. To read another source or use another credential, add another connector and delete this one.';
export const ADD_FIXED_TEXT = 'After you add it, only the name and whether it is on can change.';
export const DELETED_CONNECTOR_TEXT = 'This connector was deleted, so it is never synced again. Its record and the agents it found are kept.';
export const NOT_ACCEPTED_TEXT = 'The API did not accept these values. Check them and try again.';
export const RETRY_TEXT = 'No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.';
/** Beside RETRY_TEXT when adding: a changed form is a new request, so it can add a second connector. */
export const CHECK_LIST_TEXT = 'If you change anything first, check the list: the first one may exist.';
export const GONE_TEXT = 'The connector was not found. It may have been deleted, so nothing was changed.';

export const NO_KIND_TITLE = 'No kind of connector can be added here';
export const NO_INVENTORY_TEXT = `HTTP inventory is not offered: it needs the pack ${INVENTORY_PACK}.`;
export const NO_VENDOR_TEXT = 'The AWS and Google agent registries are not offered: they need a licence with cross-vendor agent inventory.';
export const NAME_HINT = 'How the connector is listed here. At most 128 characters.';
export const NAME_PROBLEM = 'Enter a name of 1 to 128 characters, on one line.';
export const ADDRESS_HINT = 'The public https address of the inventory feed. Everyone who can read connectors sees it, so it must not hold a secret.';
export const REGION_HINT = 'The AWS region of the registry, such as eu-west-1.';
export const PROJECT_HINT = 'The ID of the Google Cloud project, such as my-project-1.';
export const LOCATION_HINT = 'The location of the registry, such as europe-west1 or global.';
export const REGION_PROBLEM = 'That is not an AWS region. Use a form such as eu-west-1.';
export const PROJECT_PROBLEM = 'That is not a project ID. Use 6 to 30 lower-case letters, digits and hyphens, starting with a letter.';
export const LOCATION_PROBLEM = 'That is not a location. Use a form such as europe-west1 or global.';
export const TURN_ON_HINT = 'A connector that is on can be synced here. If your operator runs the scheduled sync, that reads it too.';
export const KIND_REFUSED_TEXT = 'This kind of connector is not available here any more. Reload the page to see the kinds you can add.';
export const LIMIT_TEXT = 'Your organisation already has 50 connectors, the most it can have. Delete one, then try again.';
export const CREATED_TEXT = 'Connector added.';
export const OPERATOR_TEXT = 'Before it can be synced, your operator must store the credential under the name you gave.';
/** What the operator stores under the credential's name. */
export const CREDENTIAL_TEXT: Readonly<Record<ConnectorKind, string>> = {
  http_inventory: 'The credential is the bearer token of the feed.',
  aws_agent_registry: 'The credential is JSON with only these fields: access_key_id and secret_access_key, and session_token for a temporary key. The AWS key must be allowed to list the agent registry.',
  google_agent_registry: 'The credential is the JSON key of a Google service account that can list the agent registry.',
};

export const RENAMED_TEXT = 'Name saved.';
export const SAME_NAME_TEXT = 'Nothing to save: this is already the name.';
export const NAME_MOVED_TEXT = 'Someone else renamed this connector while you were editing. Reload to see the new name; your text here will be lost.';
export const TURNED_ON_TEXT = 'Connector turned on. It can be synced now.';
export const TURNED_OFF_TEXT = 'Connector turned off. It is not synced until someone turns it on again.';
export const DELETE_TITLE = 'Delete this connector? It is never synced again and cannot be restored. The agents it found are kept.';
export const DELETED_TEXT = 'Connector deleted. The agents it found are kept.';

export const SYNC_TEXT = 'A sync reads the source now and adds the agents it finds. The result shows here once and is not kept.';
export const SYNC_OFF_TEXT = 'This connector is off, so it is not synced. An administrator can turn it on.';
export const NO_ANSWER_TEXT = 'The sync did not finish: the source could not be reached, or no answer came back. Some agents may have been added already. You can sync again: an agent that was already found is not added twice.';
const REFUSED_TEXT = 'The sync was refused and the API does not say why.';

/** Why a sync of a connector that exists answers Not found. */
export function goneText(kind: string): string {
  const last = kind === 'http_inventory' ? `the pack ${INVENTORY_PACK} may be off` : 'your licence may no longer include cross-vendor agent inventory';
  return `This connector cannot be synced now. It may be off or deleted, your operator may no longer allow its address, or ${last}.`;
}

/** A refusal with no reason. Google's registry needs a second host, which the API does not name when it is missing. */
export function refusedText(kind: string): string {
  return kind === 'google_agent_registry'
    ? `${REFUSED_TEXT} This registry needs two hosts: ask your operator to allow both agentregistry.googleapis.com:443 and oauth2.googleapis.com:443.`
    : `${REFUSED_TEXT} Ask your operator to check that the address of this connector is still allowed.`;
}

export const CONNECTOR_STATE: Readonly<Record<'on' | 'off' | 'deleted', Badge>> = {
  on: { status: 'allowed', label: 'On' }, off: { status: 'pending', label: 'Off' }, deleted: { status: 'denied', label: 'Deleted' },
};
export function connectorState(row: { enabled: boolean; deleted_at?: string }): Badge {
  return row.deleted_at !== undefined ? CONNECTOR_STATE.deleted : row.enabled ? CONNECTOR_STATE.on : CONNECTOR_STATE.off;
}

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
/** Whether the API takes this as an ID or a cursor. A page checks it before any read. */
export const isId = (value: string): boolean => ID.test(value);
export const connectorHref = (id: string): string => `${CONNECTORS_PATH}/${encodeURIComponent(id)}`;

/** The kinds this organisation can add, by its packs and its licence. */
export function kindsOffered(packs: readonly string[], features: readonly string[]): ConnectorKind[] {
  return [
    ...(packs.includes(INVENTORY_PACK) ? ['http_inventory' as const] : []),
    ...(features.includes(VENDOR_FEATURE) ? ['aws_agent_registry' as const, 'google_agent_registry' as const] : []),
  ];
}

// Settings. The rules are the API's own.

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
const PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const LOCATION = /^[a-z][a-z0-9-]{0,62}$/;
const GOOGLE_ADDRESS = 'https://agentregistry.googleapis.com';

/** The address of an AWS registry follows from its region; null while the region is not one. */
export const awsAddress = (region: string): string | null => (REGION.test(region) ? `https://agent-registry-control.${region}.api.aws` : null);

export type AddressProblem = 'empty' | 'credential' | 'https' | 'characters' | 'too_long';
export const ADDRESS_PROBLEM_TEXT: Readonly<Record<AddressProblem, string>> = {
  empty: 'Enter the address.',
  credential: 'That address may hold a secret, so it was cleared and not sent. An address cannot have a ?, an @, a word such as password, secret or token, or a long code in its path.',
  https: 'The address must start with https://.',
  characters: 'The address cannot have a space, a #, a %, a backslash or a letter with an accent.',
  too_long: 'Use 2,048 characters at most.',
};
const CREDENTIAL_WORD = /password|passwd|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|github_pat_|xox[bpas]-|akia|-----begin/i;
const holdsCode = (text: string): boolean => (text.match(/[A-Za-z0-9]{16,}/g) ?? []).some(run => /\d/.test(run) && /[A-Za-z]/.test(run));

/** Why the API would refuse this address whatever the operator allows, or null. What may be a secret is named first. */
export function addressProblem(value: string): AddressProblem | null {
  if (value === '') return 'empty';
  const secure = value.startsWith('https://');
  // The host is on the operator's list, so a long code counts only in the path.
  const path = secure ? value.slice('https://'.length).replace(/^[^/]*/, '') : value;
  if (/[?@]/.test(value) || CREDENTIAL_WORD.test(value) || holdsCode(path)) return 'credential';
  if (!secure) return 'https';
  if (/[^\x21-\x7e]|[#%\\]/.test(value)) return 'characters';
  return value.length > 2048 ? 'too_long' : null;
}

export function nameProblem(name: string): string | null {
  const length = [...name].length;
  return length >= 1 && length <= 128 && !/[\u0000-\u001f\u007f-\u009f]/.test(name) ? null : NAME_PROBLEM;
}

export type FormLike = { elements: { namedItem(name: string): unknown } };
const control = (form: FormLike, name: string) => form.elements.namedItem(name) as { value?: unknown; checked?: unknown } | null;

/** The trimmed value of a field on submit; empty when there is no such field. */
export function valueOf(form: FormLike, name: string): string {
  const value = control(form, name)?.value;
  return typeof value === 'string' ? value.trim() : '';
}
export const checkedOf = (form: FormLike, name: string): boolean => control(form, name)?.checked === true;

export type Problems = Readonly<Record<string, string>>;
export type Settings = ConnectorConfigView['config'];

/** Reads the settings of one kind on submit. An address that may hold a secret is cleared from its field; any other mistake stays, to be corrected. */
export function readSettings(form: FormLike, kind: ConnectorKind): { config: Settings; problems: Problems } {
  if (kind === 'http_inventory') {
    const endpoint = valueOf(form, 'endpoint');
    const problem = addressProblem(endpoint);
    if (problem === null) return { config: { endpoint }, problems: {} };
    const field = control(form, 'endpoint');
    if (problem === 'credential' && field) field.value = '';
    return { config: { endpoint: '' }, problems: { endpoint: ADDRESS_PROBLEM_TEXT[problem] } };
  }
  if (kind === 'aws_agent_registry') {
    const region = valueOf(form, 'region');
    const endpoint = awsAddress(region);
    return endpoint === null ? { config: { endpoint: '' }, problems: { region: REGION_PROBLEM } } : { config: { endpoint, region }, problems: {} };
  }
  const project = valueOf(form, 'project');
  const location = valueOf(form, 'location');
  return {
    config: { endpoint: GOOGLE_ADDRESS, project, location },
    problems: { ...(PROJECT.test(project) ? {} : { project: PROJECT_PROBLEM }), ...(LOCATION.test(location) ? {} : { location: LOCATION_PROBLEM }) },
  };
}

/** The address a vendor's connector reads, for the form to show; null while it is not known yet. */
export const vendorAddress = (kind: ConnectorKind, region: string): string | null => (kind === 'aws_agent_registry' ? awsAddress(region) : GOOGLE_ADDRESS);

/** What a connector reads, in a few words: the address of a feed, a region, or a project and its location. */
export function sourceText(config: Settings): string {
  if (config.project) return `${config.project}, ${config.location ?? ''}`;
  return config.region ? config.region : config.endpoint;
}

// Reads.

type Fields = Record<string, unknown>;
const record = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const filled = (value: unknown): value is string => typeof value === 'string' && value !== '';
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;
const maybeText = (value: unknown): boolean => value === undefined || typeof value === 'string';

export function readConnector(item: unknown): ConnectorConfigView | null {
  if (!record(item) || ![item.id, item.kind, item.name, item.auth_ref, item.created_by, item.updated_by].every(filled) || typeof item.enabled !== 'boolean'
    || !record(item.config) || !filled(item.config.endpoint) || ![item.config.region, item.config.project, item.config.location].every(maybeText)
    || !time(item.created_at) || !time(item.updated_at) || !(item.deleted_at === undefined || time(item.deleted_at))) return null;
  return item as ConnectorConfigView;
}

/** One page of connectors. One item or a cursor that does not read makes it null, never a shorter list. */
export function readPage(body: unknown): { rows: ConnectorConfigView[]; nextCursor: string | null } | null {
  if (!record(body) || !Array.isArray(body.items)) return null;
  const rows = body.items.map(readConnector);
  const next = body.next_cursor;
  if (rows.some(row => row === null) || !(next === null || (typeof next === 'string' && isId(next)))) return null;
  return { rows: rows as ConnectorConfigView[], nextCursor: next };
}

export type SyncCounts = { observed: number; created: number; existing: number; quarantined: number; reasons: [string, number][] };

export function readSync(body: unknown): SyncCounts | null {
  if (!record(body) || !record(body.quarantine_reasons)) return null;
  const { observed, created, existing, quarantined } = body as ConnectorSyncView;
  const reasons = Object.entries(body.quarantine_reasons);
  if (![observed, created, existing, quarantined, ...reasons.map(([, count]) => count)].every(whole)) return null;
  return { observed, created, existing, quarantined, reasons: reasons as [string, number][] };
}

const counted = (count: number, one: string, many: string): string => `${count} ${count === 1 ? one : many}`;

export function syncedText({ observed, created, existing }: SyncCounts): string {
  return observed === 0 ? 'Sync finished. No agents were found.'
    : `Sync finished. ${counted(observed, 'agent was', 'agents were')} found: ${created} new, ${existing} already known.`;
}
export const quarantinedText = (count: number): string => `${counted(count, 'entry was', 'entries were')} set aside and not added:`;

// Writes. Each takes the caller's key, so a second click after no answer lands on the first one's record.

export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;

/** Whether no answer came back: only then does the next try repeat its key. */
export const unanswered = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'retry';
export const signedOut = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'unauthenticated';

export type ConnectorInput = { kind: ConnectorKind; name: string; enabled: boolean; config: Settings; auth_ref: string };
export type AddResult = { kind: 'added'; id: string; on: boolean } | { kind: 'not_allowed'; address: string } | { kind: 'refused'; fields: string[] } | { kind: 'limit' }
  | { kind: 'failed'; outcome: Failed };

/** The fields a refusal can name that the form shows, with what to say there. The API lists them as places in the body. */
const REFUSED_FIELD_TEXT: Readonly<Record<string, string>> = {
  kind: KIND_REFUSED_TEXT, name: NAME_PROBLEM, 'config.region': REGION_PROBLEM, 'config.project': PROJECT_PROBLEM, 'config.location': LOCATION_PROBLEM,
  'config.endpoint': 'The API did not accept this address. Check the host and the port.',
  auth_ref: 'The API did not accept this name. Enter the name your operator gave this credential.',
};

/** What each refused field says, by the name of its field in the form. */
export function refusedProblems(fields: readonly string[]): Problems {
  return Object.fromEntries(fields.filter(field => Object.hasOwn(REFUSED_FIELD_TEXT, field)).map(field => [field.replace('config.', ''), REFUSED_FIELD_TEXT[field]]));
}

export async function addConnector(input: ConnectorInput, key: string): Promise<AddResult> {
  const outcome = await mutate(createConnector, {}, input, { idempotencyKey: key });
  if (outcome.kind === 'ok') {
    const saved = readConnector(outcome.data);
    return saved === null ? { kind: 'failed', outcome: { kind: 'retry' } } : { kind: 'added', id: saved.id, on: saved.enabled };
  }
  if (outcome.kind === 'field' && outcome.reason === 'endpoint_not_allowed') return { kind: 'not_allowed', address: input.config.endpoint };
  if (outcome.kind === 'field' && Object.keys(outcome.fields).length > 0) return { kind: 'refused', fields: Object.keys(outcome.fields) };
  if (outcome.kind === 'retry' && outcome.rateLimited) return { kind: 'limit' };
  return { kind: 'failed', outcome };
}

/** The operator allows a host with its port, so the text names both, in lower case as the operator's list needs. A private address gets the same refusal. */
export function notAllowedText(address: string): string {
  const host = /^https:\/\/([^/]*)/.exec(address)?.[1]?.toLowerCase() ?? '';
  return `Your operator has not allowed this address. If it is a public one, ask them to add ${host}${/:\d+$/.test(host) ? '' : ':443'}. A private address can never be allowed.`;
}

export type ConnectorChange = { name: string } | { enabled: boolean };
export type ChangeResult = { kind: 'renamed' } | { kind: 'turned_on' } | { kind: 'turned_off' } | { kind: 'same' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

/** Sends the one field that changed, so it never puts back what someone else changed beside it. */
export async function changeConnector(id: string, change: ConnectorChange, key: string): Promise<{ result: ChangeResult; saved: ConnectorConfigView | null }> {
  const outcome = await mutate(updateConnector, { id }, change, { idempotencyKey: key });
  if (outcome.kind === 'not_found') return { result: { kind: 'gone' }, saved: null };
  if (outcome.kind !== 'ok') return { result: { kind: 'failed', outcome }, saved: null };
  const saved = readConnector(outcome.data);
  if (saved === null) return { result: { kind: 'failed', outcome: { kind: 'retry' } }, saved };
  return { result: { kind: 'name' in change ? 'renamed' : saved.enabled ? 'turned_on' : 'turned_off' }, saved };
}

export type DeleteResult = { kind: 'deleted' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

export async function removeConnector(id: string, key: string): Promise<DeleteResult> {
  const outcome = await mutate(deleteConnector, { id }, undefined, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'deleted' };
  return outcome.kind === 'not_found' ? { kind: 'gone' } : { kind: 'failed', outcome };
}

export type SyncResult = { kind: 'synced'; counts: SyncCounts } | { kind: 'refused'; text: string } | { kind: 'no_answer' } | { kind: 'failed'; outcome: Failed };

/** Syncs the connector now. A refusal that names no reason still says what to check. */
export async function syncNow(id: string, kind: string, key: string): Promise<SyncResult> {
  const outcome = await mutate(syncConnector, { id }, undefined, { idempotencyKey: key });
  switch (outcome.kind) {
    case 'ok': {
      const counts = readSync(outcome.data);
      return counts === null ? { kind: 'no_answer' } : { kind: 'synced', counts };
    }
    case 'conflict': return { kind: 'refused', text: reasonText(outcome.reason) ?? refusedText(kind) };
    case 'field': return { kind: 'refused', text: refusedText(kind) };
    case 'not_found': return { kind: 'refused', text: goneText(kind) };
    case 'retry': return { kind: 'no_answer' };
    default: return { kind: 'failed', outcome };
  }
}
