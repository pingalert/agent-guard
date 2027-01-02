import {
  type EventDeliveryView, type EventStreamView, type EventSubscriptionView, type SubscriptionFormat, createEventSubscription, deleteEventSubscription,
  replayDeliveries, resumeEventStream,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';

export const EVENTS_PATH = '/setup/events';
export const NEW_EVENTS_PATH = '/setup/events/new';
export const EXPORTS_PATH = '/setup/events/exports';
export const MANAGE_CAPABILITY = 'entitlement.manage';
export const AUDIT_CAPABILITY = 'audit.read';
/** The licence feature of the audit streams and the SIEM exports. */
export const SIEM_FEATURE = 'siem.sinks';
/** The one event type of an audit stream, which no other subscription can name. */
export const AUDIT_TYPE = 'platform.audit.recorded';
export const MAX_SUBSCRIPTIONS = 20;
export const DELIVERIES_PAGE = 100;

export const LIST_TEXT = 'Each subscription sends events of this organisation to one address. Deleted subscriptions are not listed.';
export const CAP_TEXT = 'Your organisation has 20 active subscriptions, the most it can have. Delete one to make room for another.';
export const NO_EDIT_TEXT = 'A subscription cannot be edited. To change it, delete it and create another.';
export const DELETED_SUBSCRIPTION_TEXT = 'This subscription was deleted, so nothing more is sent to it. Its record is kept.';
export const NOT_ACCEPTED_TEXT = 'The API did not accept these values. Check them and try again.';
export const RETRY_TEXT = 'No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.';
export const GONE_TEXT = 'The subscription was not found. It may have been deleted, so nothing was done.';
export const OPERATOR_TEXT = 'Before anything can be sent, your operator must store the secret under the name you gave and turn webhook delivery on.';

export const TYPES_HINT = 'One on each line, 1 to 32, such as platform.kill.engaged or agp.approval.requested. Only the form of a name is checked: a type that does not exist is accepted and never sends anything.';
export const TYPES_PROBLEM = 'Use 1 to 32 event types, one on each line and none twice. Each starts with agp. or platform. and has two to six more parts of lower-case letters, digits and underscores.';
export const AUDIT_TYPE_PROBLEM = 'platform.audit.recorded is sent only by an audit stream, which is another format.';
export const CREATED_TEXT = 'Subscription created. It covers events from now on.';
export const LIMIT_TEXT = 'Your organisation already has 20 active subscriptions, the most it can have. Delete one, then try again.';

export const NO_DELIVERIES_TEXT = 'Events of the chosen types appear here once your operator has turned webhook delivery on. Events from before the subscription are never sent.';
export const OVERDUE_TEXT = 'If deliveries stay Waiting long after they are due, ask your operator whether webhook delivery is turned on.';
export const STATE_FILTER_TEXT = 'A delivery that changes state while you page through one state can be missing here. Choose All for the full log.';
export const SLOW_STATE_TEXT = 'Reading one state of a long log can take too long. Read the log without the state filter instead.';
export const REPLAY_TITLE = 'Replay from here? Sends this delivery and every later settled one again, up to 500. Those already delivered are sent again too.';
export const REPLAY_NONE_TEXT = 'Nothing was queued: each of these deliveries already has a replay waiting.';

export const DELETE_TITLE = 'Delete this subscription? Nothing more is sent to its address, and it cannot be restored.';
export const DELETED_TEXT = 'Subscription deleted. Nothing more is sent to its address.';

export const RESUME_TITLE = 'Resume this stream? It first sends the batch it stopped at again, then every event since. Nothing is skipped.';
export const RESUMED_TEXT = 'Stream resumed. It continues from where it stopped.';
export const REWIND_TITLE = 'Rewind this stream? It sends this event and every later one again, those already sent included.';
export const REWOUND_TEXT = 'Stream rewound. It sends events again from the one you named.';
export const HALTED_TEXT = 'The stream stopped here and sends nothing until someone resumes it. Fix the cause first: a batch that is refused again stops it again.';
export const STREAM_OVERDUE_TEXT = 'If the next attempt is long overdue, ask your operator whether webhook delivery is turned on.';
export const EVENT_ID_PROBLEM = 'Enter the ID of one audit event: a UUID in lower-case letters and digits.';
export const REWIND_REFUSED_TEXT = 'The stream cannot start from this event, so nothing was changed. Name an audit event of this organisation that was recorded after the stream started and is no later than the first event not yet sent.';

/** What the operator stores under the secret's name: a key that signs each request, or the vendor's credentials. */
export const SECRET_LABEL: Readonly<Record<SubscriptionFormat, string>> = {
  cloudevents: 'Signing secret name', ocsf: 'Signing secret name', sentinel: 'Credential document name', secops: 'Credential document name',
};
const OPEN_ADDRESS_HINT = 'A public https address. Do not use one that holds a secret, such as a chat webhook: administrators and auditors can read it here.';
export const ADDRESS_HINT: Readonly<Record<SubscriptionFormat, string>> = {
  cloudevents: OPEN_ADDRESS_HINT, ocsf: OPEN_ADDRESS_HINT,
  sentinel: 'The logs ingestion address with no path, such as https://name.westeurope-1.ingest.monitor.azure.com.',
  secops: 'The ingestion address with no path, such as https://malachiteingestion-pa.googleapis.com.',
};
/** Where a receiver holds the ID of an audit event, by format. */
export const EVENT_ID_HINT: Readonly<Record<SubscriptionFormat, string>> = {
  cloudevents: '', ocsf: 'The ID of the first event to send again. Your receiver has it as metadata.uid.',
  sentinel: 'The ID of the first event to send again. Microsoft Sentinel has it as EventUid.',
  secops: 'The ID of the first event to send again. Google Security Operations has it as product_log_id.',
};

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const EVENT_TYPE = /^(agp|platform)(\.[a-z][a-z0-9_]{0,62}){2,6}$/;

/** Whether the API takes this as an ID. A page checks it before any read. */
export const isId = (value: string): boolean => ID.test(value);
export const subscriptionHref = (id: string): string => `${EVENTS_PATH}/${encodeURIComponent(id)}`;
export const isStream = (format: string): boolean => format === 'ocsf' || format === 'sentinel' || format === 'secops';
export const isSink = (format: string): boolean => format === 'sentinel' || format === 'secops';
export const answerText = (status: number): string => (status === 0 ? 'None' : `HTTP ${status}`);
export const countText = (value: number): string => value.toLocaleString('en-GB');

// Addresses. The API gives one reason, endpoint_not_allowed, for every address it refuses, so the shape is checked here
// first. Then that reason can only mean the operator's list.

export type AddressKind = 'public' | 'origin' | 'splunk';
export type AddressProblem = 'empty' | 'credential' | 'https' | 'characters' | 'too_long' | 'host' | 'private' | 'origin_path' | 'splunk_path';
export const SPLUNK_PATH = '/services/collector/event';
export const ADDRESS_PROBLEM_TEXT: Readonly<Record<AddressProblem, string>> = {
  empty: 'Enter the address.',
  credential: 'That address may hold a secret, so it was cleared and not sent. An address cannot have a ?, an @, a word such as password, secret or token, or a long code in its path.',
  https: 'The address must start with https://.',
  characters: 'The address cannot have a space, a #, a backslash, a stray % or an accented letter.',
  too_long: 'Use 2,048 characters at most.',
  host: 'The host or the port is not valid. Use a name such as hooks.example.com, with a port from 1 to 65535 if it needs one.',
  private: 'This address is on a private network, and a subscription can only send to a public one.',
  origin_path: 'Leave out the path: end the address after the host, with no / behind it.',
  splunk_path: `The path must be exactly ${SPLUNK_PATH}.`,
};
const CREDENTIAL_WORD = /password|secret|token|authorization|credential|bearer|sk_live_|ghp_|akia/i;
const PRIVATE_NAME = /^(?:localhost|metadata|instance-data|(?:.+\.)?(?:localhost|local|internal|home\.arpa|localdomain))$/;
const PRIVATE_V4 = /^(?:0|10|127|22[4-9]|2[3-5]\d|169\.254|192\.168|192\.0\.[02]|192\.88\.99|198\.1[89]|198\.51\.100|203\.0\.113|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./;
const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// A Splunk collector may have an underscore in its name, which a webhook address may not.
const SPLUNK_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;
// A resolver may read such a label as part of a number.
const HEX_LABEL = /^0x[0-9a-f]*$/;

const holdsCode = (text: string): boolean => (text.match(/[A-Za-z0-9]{16,}/g) ?? []).some(run => /\d/.test(run) && /[A-Za-z]/.test(run));

/** Whether an IPv6 literal is public: inside 2000::/3 and outside the ranges set aside there. */
function publicV6(host: string): boolean {
  // The URL parser writes the address in one way, where an empty second group stands for zero.
  const [first = 0, second = 0] = new URL(`https://${host}`).hostname.slice(1, -1).split(':').map(group => Number.parseInt(group || '0', 16));
  if (first < 0x2000 || first > 0x3fff || first === 0x2002) return false;
  if (first === 0x2001 && (second < 0x200 || second === 0xdb8)) return false;
  return !(first === 0x3fff && second < 0x1000);
}

/** What is wrong with the host and port, or null. */
function authorityProblem(authority: string, kind: AddressKind): AddressProblem | null {
  const match = /^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([1-9]\d{0,4}))?$/.exec(authority.toLowerCase());
  if (match === null || Number(match[2] ?? 443) > 65535) return 'host';
  const host = match[1]!;
  const labels = host.split('.');
  if (labels.some(label => HEX_LABEL.test(label)) || !URL.canParse(`https://${host}`)) return 'host';
  if (host.startsWith('[')) return kind !== 'splunk' && !publicV6(host) ? 'private' : null;
  if (V4.test(host)) return kind !== 'splunk' && PRIVATE_V4.test(host) ? 'private' : null;
  const shape = kind === 'splunk' ? SPLUNK_LABEL : LABEL;
  if (host.length > 253 || !labels.every(label => shape.test(label)) || /^(?:\d+|0x.*)$/.test(labels.at(-1)!)) return 'host';
  return kind !== 'splunk' && PRIVATE_NAME.test(host) ? 'private' : null;
}

/** Why the API would refuse this address whatever its operator allows, or null. What may be a secret is named first. */
export function addressProblem(value: string, kind: AddressKind): AddressProblem | null {
  if (value === '') return 'empty';
  const secure = value.startsWith('https://');
  const rest = secure ? value.slice('https://'.length) : value;
  const slash = rest.indexOf('/');
  const path = slash === -1 ? '' : rest.slice(slash);
  if (/[?@]/.test(value) || CREDENTIAL_WORD.test(value) || holdsCode(secure ? path : value)) return 'credential';
  if (!secure) return 'https';
  if (/[^!-~]|[#\\]|%(?![0-9a-f]{2})/i.test(value)) return 'characters';
  if (value.length > 2048) return 'too_long';
  const wrong = authorityProblem(slash === -1 ? rest : rest.slice(0, slash), kind);
  if (wrong !== null) return wrong;
  if (kind === 'origin' && path !== '') return 'origin_path';
  return kind === 'splunk' && path !== SPLUNK_PATH ? 'splunk_path' : null;
}

export type FormLike = { elements: { namedItem(name: string): unknown } };
const control = (form: FormLike, name: string) => form.elements.namedItem(name) as { value?: unknown } | null;

/** The trimmed value of a field on submit; empty when there is no such field. */
export function valueOf(form: FormLike, name: string): string {
  const value = control(form, name)?.value;
  return typeof value === 'string' ? value.trim() : '';
}

/** Empties a field whose value may be a secret, so no state, message or request can hold it. */
export function clearField(form: FormLike, name: string): void {
  const field = control(form, name);
  if (field) field.value = '';
}

/** Reads an address on submit. One that may hold a secret is cleared from the field; any other mistake stays, to be corrected. */
export function takeAddress(form: FormLike, name: string, kind: AddressKind): { ok: true; value: string } | { ok: false; problem: AddressProblem } {
  const value = valueOf(form, name);
  const problem = addressProblem(value, kind);
  if (problem === null) return { ok: true, value };
  if (problem === 'credential') clearField(form, name);
  return { ok: false, problem };
}

export const linesOf = (text: string): string[] => text.split('\n').map(line => line.trim()).filter(line => line !== '');

/** What is wrong with the event types of a CloudEvents subscription, or null. */
export function typesProblem(types: readonly string[]): string | null {
  if (types.includes(AUDIT_TYPE)) return AUDIT_TYPE_PROBLEM;
  return types.length >= 1 && types.length <= 32 && types.every(type => EVENT_TYPE.test(type)) && new Set(types).size === types.length ? null : TYPES_PROBLEM;
}

// Reads.

type Fields = Record<string, unknown>;
const record = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const filled = (value: unknown): value is string => typeof value === 'string' && value !== '';
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const maybeTime = (value: unknown): boolean => value === undefined || time(value);
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;

export function readSubscription(item: unknown): EventSubscriptionView | null {
  if (!record(item) || !filled(item.id) || !Array.isArray(item.event_types) || !item.event_types.every(filled) || !filled(item.endpoint) || !filled(item.secret_ref)
    || !filled(item.format) || !filled(item.state) || !filled(item.created_by) || !time(item.created_at) || !maybeTime(item.deleted_at)) return null;
  return item as EventSubscriptionView;
}

export function readDelivery(item: unknown): EventDeliveryView | null {
  if (!record(item) || !filled(item.id) || !filled(item.event_type) || !filled(item.state) || !whole(item.attempts) || !whole(item.last_status) || typeof item.reason !== 'string'
    || !(item.replay_of === undefined || filled(item.replay_of)) || !time(item.created_at) || !maybeTime(item.next_attempt_at) || !maybeTime(item.settled_at)) return null;
  return item as EventDeliveryView;
}

export function readStream(item: unknown): EventStreamView | null {
  if (!record(item) || !filled(item.state) || typeof item.reason !== 'string' || !(item.next_event_id === undefined || filled(item.next_event_id))
    || ![item.start_sequence, item.cursor_sequence, item.attempts, item.last_status, item.batches_delivered, item.events_delivered].every(whole)
    || ![item.oldest_pending_at, item.next_attempt_at, item.halted_at].every(maybeTime) || !time(item.updated_at)) return null;
  return item as EventStreamView;
}

/** A list's items, each read whole. One item that does not read makes the list null, never a shorter list. */
export function readAll<T>(items: unknown, read: (item: unknown) => T | null): T[] | null {
  if (!Array.isArray(items)) return null;
  const rows = items.map(read);
  return rows.some(row => row === null) ? null : rows as T[];
}

// Writes. Each takes the caller's key, so a second click after no answer lands on the first one's record.

export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type Problems = Readonly<Record<string, string>>;

/** Whether no answer came back: only then does the next try repeat its key. */
export const unanswered = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'retry';
export const signedOut = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'unauthenticated';

export type SubscriptionInput = { event_types: string[]; endpoint: string; secret_ref: string; format: SubscriptionFormat };
export type CreateResult = { kind: 'created'; id: string } | { kind: 'not_allowed' } | { kind: 'limit' } | { kind: 'failed'; outcome: Failed };

export async function createSubscription(input: SubscriptionInput, key: string): Promise<CreateResult> {
  const outcome = await mutate(createEventSubscription, {}, input, { idempotencyKey: key });
  if (outcome.kind === 'ok') return filled(outcome.data?.id) ? { kind: 'created', id: outcome.data.id } : { kind: 'failed', outcome: { kind: 'retry' } };
  if (outcome.kind === 'field' && outcome.reason === 'endpoint_not_allowed') return { kind: 'not_allowed' };
  if (outcome.kind === 'retry' && outcome.rateLimited) return { kind: 'limit' };
  return { kind: 'failed', outcome };
}

export type DeleteResult = { kind: 'deleted' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

export async function removeSubscription(id: string, key: string): Promise<DeleteResult> {
  const outcome = await mutate(deleteEventSubscription, { id }, undefined, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'deleted' };
  return outcome.kind === 'not_found' ? { kind: 'gone' } : { kind: 'failed', outcome };
}

export type ReplayResult = { kind: 'queued'; count: number } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

/** Queues this delivery and the later settled ones again. The request has no body: its key goes with its query. */
export async function replayFrom(id: string, delivery: string, key: string): Promise<ReplayResult> {
  const outcome = await mutate(replayDeliveries, { id }, undefined, { idempotencyKey: key, query: { from_cursor: delivery } });
  if (outcome.kind === 'ok') return whole(outcome.data?.replayed) ? { kind: 'queued', count: outcome.data.replayed } : { kind: 'failed', outcome: { kind: 'retry' } };
  return outcome.kind === 'not_found' ? { kind: 'gone' } : { kind: 'failed', outcome };
}

export function replayedText(count: number): string {
  if (count === 0) return REPLAY_NONE_TEXT;
  if (count >= 500) return 'Queued 500 deliveries, the most one replay takes. Replay again from a later delivery to send the rest.';
  return `Queued ${count} ${count === 1 ? 'delivery' : 'deliveries'}.`;
}

export type ResumeResult = { kind: 'resumed'; rewound: boolean } | { kind: 'refused' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

/** Resumes the stream where it stopped, or with an event rewinds it to that event. */
export async function resumeFrom(id: string, event: string | null, key: string): Promise<ResumeResult> {
  const outcome = await mutate(resumeEventStream, { id }, undefined, { idempotencyKey: key, ...(event === null ? {} : { query: { from_event: event } }) });
  if (outcome.kind === 'ok') return { kind: 'resumed', rewound: event !== null };
  if (outcome.kind === 'field' && event !== null) return { kind: 'refused' };
  return outcome.kind === 'not_found' ? { kind: 'gone' } : { kind: 'failed', outcome };
}
