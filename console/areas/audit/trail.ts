import type { PageState } from '../../design/components/DataTable';
import type { AgentTrailView, AuditEventView } from '../../lib/api/calls';
import { actorKindText, OTHER_ACTOR_TEXT } from './labels';
import { type Window, WINDOW_PRESETS, textFilters, windowOf } from './query';

export const TRAIL_PATH = '/audit/trail';
export const TRAIL_CAPABILITY = 'audit.read';
export const TRAIL_LIMIT = 50;
export const TRAIL_RULE = { maxDays: 31, defaultHours: 24 } as const;
export const AGENT_TRAIL_RULE = { maxDays: 30, defaultHours: 24, notBeforeDays: 30 } as const;
/** The agent view offers no 30-day preset: a window starting exactly 30 days ago is already too old when the API reads it. */
export const AGENT_PRESETS = WINDOW_PRESETS.filter(([id]) => id !== '30d');
export const PAYLOAD_MAX = 16 * 1024;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The API's own patterns for the events view's exact-value filters, in the order the read sends them. */
export const TRAIL_TEXT_FILTERS: Readonly<Record<string, RegExp>> = {
  action: /^[a-z][a-z0-9_.:-]{0,127}$/,
  outcome: /^[a-z][a-z0-9_]{0,63}$/,
  resource: /^[a-z][a-z0-9_.:/-]{0,127}$/,
  request_id: /^[\x21-\x7e]{1,256}$/,
};
/** The person filter: chosen from the people list, sent as the person's id; the API works out their pseudonymous IDs. */
export const PERSON_FILTER: Readonly<Record<string, RegExp>> = { actor_principal_id: UUID };

export const TRAIL_INTRO = 'Every recorded action in your organisation, newest first. People show as a kind and a pseudonymous ID, never a name.';
export const CHAIN_NOTE = 'Each event carries its own hash and the hash of the event before it. This list does not check the chain; the compliance report does.';
export const AGENT_INTRO = 'One agent\'s events in time order, each with its hash check, and the archive segments that hold them. The window may start up to 30 days ago.';
export const CHOOSE_AGENT_TEXT = 'Choose an agent to read its evidence trail.';
export const ENTER_AGENT_TEXT = 'Enter an agent ID to read its evidence trail.';
export const NO_EVENTS_TEXT = 'No events match these filters in this window.';
export const NO_SEGMENTS_TEXT = 'No archive segment holds these events yet.';
export const TRUNCATED_TEXT = 'More than 1,000 events matched, so only the first 1,000 are shown. Narrow the window to see the rest.';
export const PAYLOAD_CUT_TEXT = 'The payload is longer than 16 KiB, so it is cut here.';
export const THIS_PERSON = 'This person';
export const THIS_AGENT = 'This agent';

/** Which view the address asks for: the events (no `view`, or `view=events`) or one agent's trail; null for anything else. */
export function trailView(params: URLSearchParams): 'events' | 'agent' | null {
  const all = params.getAll('view');
  if (all.length > 1) return null;
  const view = all[0] ?? '';
  if (view === '' || view === 'events') return 'events';
  return view === 'agent' ? 'agent' : null;
}

/** The events view's read: the resolved window and filters (what every link of the list carries), the limit and the cursor. */
export function trailQuery(params: URLSearchParams, now: Date): { query: Record<string, string>; page: PageState; invalid: boolean } {
  const resolved = windowOf(params, now, TRAIL_RULE);
  const chosen = textFilters(params, { ...TRAIL_TEXT_FILTERS, ...PERSON_FILTER });
  const cursors = params.getAll('cursor');
  const cursor = cursors.length === 1 && cursors[0] !== '' ? cursors[0] : undefined;
  const invalid = resolved.invalid || chosen.invalid || cursors.length > 1 || (cursor !== undefined && !UUID.test(cursor));
  const carried = { from: resolved.window.from, to: resolved.window.to, ...chosen.filters };
  const query = { ...carried, limit: String(TRAIL_LIMIT), ...(cursor ? { cursor } : {}) };
  return { query, page: { ...(cursor ? { cursor } : {}), filters: carried, invalid }, invalid };
}

/** One agent's trail: a lowercase UUID and a window of at most 30 days that starts no earlier than 30 days ago. */
export function agentTrailQuery(params: URLSearchParams, now: Date): { agentId: string; window: Window } | { invalid: true } {
  const ids = params.getAll('agent_id');
  const resolved = windowOf(params, now, AGENT_TRAIL_RULE);
  if (ids.length !== 1 || !UUID.test(ids[0]) || resolved.invalid) return { invalid: true };
  return { agentId: ids[0], window: resolved.window };
}

/** The page's own address, as asked for: Refresh reads it again (a default window resolves anew). */
export function trailHref(params: URLSearchParams): string {
  const search = params.toString();
  return search === '' ? TRAIL_PATH : `${TRAIL_PATH}?${search}`;
}

/** An audit actor as a kind and its pseudonymous ID: split at the first colon; with no prefix the kind is Other. */
export function actorOf(actor: string): { kind: string; digest: string | null } {
  const at = actor.indexOf(':');
  if (at < 0) return { kind: OTHER_ACTOR_TEXT, digest: actor === '' ? null : actor };
  const digest = actor.slice(at + 1);
  return { kind: actorKindText(actor.slice(0, at)), digest: digest === '' ? null : digest };
}

/** A redacted payload as two-space JSON text, cut at 16 KiB of characters (never inside a surrogate pair). */
export function payloadText(value: unknown): { text: string; cut: boolean } {
  const text = JSON.stringify(value, null, 2) ?? '';
  if (text.length <= PAYLOAD_MAX) return { text, cut: false };
  const end = /[\uD800-\uDBFF]/.test(text[PAYLOAD_MAX - 1]) ? PAYLOAD_MAX - 1 : PAYLOAD_MAX;
  return { text: text.slice(0, end), cut: true };
}

const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
const texts = (row: Record<string, unknown>, keys: readonly string[]): boolean => keys.every(key => typeof row[key] === 'string');
const EVENT_TEXT = ['id', 'occurred_at', 'actor', 'action', 'resource', 'outcome', 'request_id', 'event_hash'] as const;
const TRAIL_TEXT = ['id', 'occurred_at', 'action', 'resource', 'outcome', 'event_hash'] as const;

/** An events page as the API sends it, or null when its shape is not the one the console reads. */
export function parseEvents(data: unknown): { rows: AuditEventView[]; nextCursor: string | null } | null {
  const body = record(data);
  if (body === null || !Array.isArray(body.items)) return null;
  const next = body.next_cursor ?? null;
  if (next !== null && (typeof next !== 'string' || !UUID.test(next))) return null;
  const valid = body.items.every(item => {
    const row = record(item);
    return row !== null && Number.isSafeInteger(row.sequence) && texts(row, EVENT_TEXT);
  });
  return valid ? { rows: body.items as AuditEventView[], nextCursor: next } : null;
}

/** An agent's trail as the API sends it, or null when its shape is not the one the console reads. */
export function parseAgentTrail(data: unknown): AgentTrailView | null {
  const body = record(data);
  if (body === null || typeof body.truncated !== 'boolean' || !Array.isArray(body.items) || !Array.isArray(body.archive_segments)) return null;
  const items = body.items.every(item => {
    const row = record(item);
    return row !== null && Number.isSafeInteger(row.sequence) && typeof row.hash_verified === 'boolean' && texts(row, TRAIL_TEXT);
  });
  const segments = body.archive_segments.every(item => {
    const row = record(item);
    return row !== null && Number.isSafeInteger(row.segment_index) && texts(row, ['object_key', 'sha256']);
  });
  return items && segments ? body as AgentTrailView : null;
}
