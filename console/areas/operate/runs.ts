import type { PageState } from '../../design';
import {
  type RunTotals, type RunTreeNode, type RunTreeView, type RunView, type TimelineEvent, type TimelineView, endAgentRun, resumeAgentRun,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';
import { type Badge, badgeOf } from './labels';

export const RUNS_BASE = '/operate/runs';
export const RUN_READ_CAPABILITY = 'agent.manage';
export const RUN_FILTERS = { state: ['running', 'succeeded', 'failed', 'cancelled', 'taint_lost'] } as const;
export const RUN_PAGE = 50;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Not the session module's can(): this module is also in the browser bundle, which must not load the server's session reader.
const has = (session: Pick<ConsoleSession, 'capabilities'>, capability: string) => session.capabilities.includes(capability);

export const isRunId = (id: string): boolean => UUID.test(id);

export function runHref(id: string): string {
  return `${RUNS_BASE}/${encodeURIComponent(id)}`;
}

/** The list's address: the state allow-list, an agent_id that is a uuid, and a cursor that is a run id. */
export function runListPage(searchParams: URLSearchParams): PageState {
  const page = pageQuery(searchParams, RUN_FILTERS);
  const agents = searchParams.getAll('agent_id').filter(value => value !== '');
  const agentOk = agents.length === 0 || (agents.length === 1 && UUID.test(agents[0]));
  const cursorOk = page.cursor === undefined || UUID.test(page.cursor);
  const filters = agents.length === 1 && agentOk ? { agent_id: agents[0], ...page.filters } : page.filters;
  const invalid = page.invalid || !agentOk || !cursorOk;
  return { ...(page.cursor !== undefined && !invalid ? { cursor: page.cursor } : {}), filters, invalid };
}

/** The run list's query: the filters, the page size, then the cursor. */
export function runListQuery(page: PageState): Record<string, string> {
  return { ...page.filters, limit: String(RUN_PAGE), ...(page.cursor ? { cursor: page.cursor } : {}) };
}

export const TIMELINE_PAGE = 100;
export const TIMELINE_KINDS = { kind: ['tool', 'model', 'approval', 'kill', 'run'] } as const;
export const KIND_FILTER_TEXT: Readonly<Record<string, string>> = {
  tool: 'Tool calls', model: 'Model calls', approval: 'Approvals', kill: 'Kills', run: 'Run events',
};
const PAGE_NUMBER = /^[1-9][0-9]{0,1}$/;

/**
 * One page of the timeline: `?kind=` keeps the events whose kind starts with that prefix, `?page=` (1-based) picks
 * 100 of them. An unknown kind, a repeated parameter or a page outside 1 to `pages` is a bad address, never rows.
 */
export function timelineView<E extends { kind: string }>(events: E[], searchParams: URLSearchParams):
  { rows: E[]; page: number; pages: number; invalid: boolean } {
  const kinds = searchParams.getAll('kind');
  const numbers = searchParams.getAll('page');
  const kind = kinds.length === 1 ? kinds[0] : '';
  const kindOk = kinds.length <= 1 && (kind === '' || (TIMELINE_KINDS.kind as readonly string[]).includes(kind));
  const shown = kindOk && kind !== '' ? events.filter(event => event.kind.startsWith(`${kind}.`)) : events;
  const pages = Math.max(1, Math.ceil(shown.length / TIMELINE_PAGE));
  const raw = numbers.length === 1 ? numbers[0] : '';
  const pageOk = numbers.length <= 1 && (raw === '' || (PAGE_NUMBER.test(raw) && Number(raw) <= pages));
  if (!kindOk || !pageOk) return { rows: [], page: 1, pages, invalid: true };
  const page = raw === '' ? 1 : Number(raw);
  return { rows: shown.slice((page - 1) * TIMELINE_PAGE, page * TIMELINE_PAGE), page, pages, invalid: false };
}

/** A link to one page of the timeline, keeping the kind filter. */
export function timelineHref(runId: string, kind: string, page: number): string {
  const query = new URLSearchParams(kind ? { kind } : {});
  if (page > 1) query.set('page', String(page));
  const text = query.toString();
  return text ? `${runHref(runId)}?${text}` : runHref(runId);
}

/** The timeline's own parameters from the page's address, for the live view (the poll keeps them). */
export function timelineQuery(searchParams: URLSearchParams): string {
  const query = new URLSearchParams();
  for (const key of ['kind', 'page']) for (const value of searchParams.getAll(key)) query.append(key, value);
  return query.toString();
}

export const EVENT_KIND_TEXT: Readonly<Record<string, string>> = {
  'run.started': 'Run started', 'tool.invoke': 'Tool call', 'tool.execute': 'Tool executed', 'model.complete': 'Model call',
  'approval.requested': 'Approval requested', 'approval.decided': 'Approval decided', 'approval.resumed': 'Held call resumed',
  'kill.engaged': 'Kill engaged', 'kill.reenabled': 'Kill re-enabled', 'run.output': 'Output', 'run.awaiting_input': 'Awaiting input',
  'run.resumed': 'Run resumed', 'run.ended': 'Run ended',
};
export const EVENT_OUTCOME: Readonly<Record<string, Badge>> = {
  allowed: { status: 'allowed', label: 'Allowed' },
  denied: { status: 'denied', label: 'Denied' },
  failed: { status: 'denied', label: 'Failed' },
  flagged: { status: 'held', label: 'Flagged' },
  success: { status: 'allowed', label: 'Succeeded' },
  pending: { status: 'held', label: 'Waiting' },
  approved: { status: 'allowed', label: 'Approved' },
  expired: { status: 'pending', label: 'Expired' },
  resumed: { status: 'allowed', label: 'Resumed' },
  engaged: { status: 'killed', label: 'Engaged' },
  reenabled: { status: 'allowed', label: 'Re-enabled' },
};

export function kindText(kind: string): string {
  return Object.hasOwn(EVENT_KIND_TEXT, kind) ? EVENT_KIND_TEXT[kind] : kind;
}

/** An event's outcome as a badge; an event without an outcome shows its kind. */
export function eventBadge(kind: string, outcome: string | null): Badge {
  return outcome === null ? { status: 'pending', label: kindText(kind) } : badgeOf(EVENT_OUTCOME, outcome);
}

/** Model cost in whole units, to four places. */
export function costText(micros: number): string {
  return (micros / 1_000_000).toFixed(4);
}

export const END_STATES = ['succeeded', 'failed', 'cancelled'] as const;
export type EndState = typeof END_STATES[number];
export const END_TEXT: Readonly<Record<EndState, string>> = { succeeded: 'succeeded', failed: 'failed', cancelled: 'cancelled' };

/**
 * End needs agent.manage: an attached running run ends in any of the three states, a taint-lost run as failed or
 * cancelled. Resume needs kill.engage and a taint-lost run. The API checks each again.
 */
export function runActions(session: Pick<ConsoleSession, 'capabilities'>, run: { state: string; attached: boolean }):
  { end: EndState[]; resume: boolean } {
  let end: EndState[] = [];
  if (has(session, 'agent.manage') && run.state === 'running' && run.attached) end = [...END_STATES];
  if (has(session, 'agent.manage') && run.state === 'taint_lost') end = ['failed', 'cancelled'];
  return { end, resume: has(session, 'kill.engage') && run.state === 'taint_lost' };
}

export const CLASSIFICATIONS = ['public', 'internal', 'confidential', 'secret'] as const;
export const CLASSIFICATION_TEXT: Readonly<Record<string, string>> = {
  public: 'Public', internal: 'Internal', confidential: 'Confidential', secret: 'Secret',
};
export const MAX_LABELS = 16;
const LABEL = /^[a-z][a-z0-9-]{0,31}$/;
// The API refuses a taint label holding one of these words, as the envelope does.
const SENSITIVE_LABEL = /secret|token|password|credential|authorization|api[_-]?key|private[_-]?key/i;
// A label the audit trail would read as a secret's shape; the API refuses the resume for it.
const AUDIT_UNSAFE_LABEL = /(^sk-|akia)[a-z0-9-]{12,}|-----begin/i;

/** The labels typed for a resume: comma-separated, trimmed, empty entries dropped. */
export function resumeLabels(text: string): string[] {
  return text.split(',').map(label => label.trim()).filter(label => label !== '');
}

/** What stops a resume: one to four known classifications; at most 16 labels, each in the taint label grammar. */
export function resumeProblems(classification: readonly string[], labels: string): ('classification' | 'labels')[] {
  const problems: ('classification' | 'labels')[] = [];
  const known = classification.every(level => (CLASSIFICATIONS as readonly string[]).includes(level));
  if (classification.length < 1 || classification.length > 4 || !known) problems.push('classification');
  const list = resumeLabels(labels);
  if (list.length > MAX_LABELS || list.some(label => !LABEL.test(label) || SENSITIVE_LABEL.test(label) || AUDIT_UNSAFE_LABEL.test(label))) problems.push('labels');
  return problems;
}

export type RunWriteResult = { kind: 'ok'; run: RunView } | { kind: 'changed' } | { kind: 'cannot_resume' }
  | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

/** Every attempt of one intended end sends the caller's key (keyKeeper), so a retry never ends the run twice. */
export async function endRun(run: RunView, state: EndState, key: string): Promise<RunWriteResult> {
  const outcome = await mutate(endAgentRun, { id: run.agent_id, run: run.id }, { state }, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'ok', run: outcome.data };
  if (outcome.kind === 'conflict') return { kind: 'changed' };
  return { kind: 'failed', outcome };
}

/**
 * The API answers 409 and 412 without a reason, and the console reads both as a conflict, so a resume that is
 * refused either way reads as one that cannot go ahead: reload, and end the run if it is still taint lost.
 */
export async function resumeRun(run: RunView, classification: string[], labels: string[], key: string): Promise<RunWriteResult> {
  const outcome = await mutate(resumeAgentRun, { id: run.agent_id, run: run.id }, { classification, labels }, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'ok', run: outcome.data };
  if (outcome.kind === 'conflict') return { kind: 'cannot_resume' };
  return { kind: 'failed', outcome };
}

export const ENDED_TEXT = 'The run has ended.';
export const RESUMED_TEXT = 'The run is running again. Its calls stay denied until its taint is armed again, which takes a few moments.';
export const CHANGED_TEXT = 'This run changed since you loaded it, so it was not ended. Its latest state is shown.';
export const CANNOT_RESUME_TEXT = 'This run cannot be resumed. It may have changed since you loaded it, its taint may not be restorable, or its agent may be waiting for a sponsor. If it is still taint lost, end it instead.';
export const REFUSED_TEXT = 'These values were not accepted. Check them and try again.';
export const TRUNCATED_TEXT = 'This run has more than 1000 events. The earliest 1000 are shown; the totals count every event.';
export const TREE_TRUNCATED_TEXT = 'This tree has more than 500 runs. The earliest 500 are shown.';
export const PART_OF_TREE_TEXT = 'This run is part of a larger run tree, which is not shown here.';
export const CLASSIFICATION_PROBLEM = 'Choose one to four classifications.';
export const LABELS_PROBLEM = 'Use at most 16 labels, separated by commas. Each starts with a lower-case letter, has at most 32 lower-case letters, digits or hyphens, and names no secret, token, password, credential, authorization, API key or private key.';

const text = (value: unknown): value is string => typeof value === 'string';
const count = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;
const textOrNull = (value: unknown) => value === null || text(value);
const countOrNull = (value: unknown) => value === null || count(value);

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

/** A run as the run list, the timeline and the writes send it; anything else is null. */
export function parseRun(value: unknown): RunView | null {
  const run = record(value);
  if (!run || !text(run.id) || run.id === '' || !text(run.agent_id) || run.agent_id === '' || !text(run.agent_name)
    || !count(run.agent_version_ordinal) || !text(run.purpose) || !text(run.environment) || !text(run.state)
    || !text(run.started_at) || !textOrNull(run.ended_at) || typeof run.attached !== 'boolean') return null;
  return run as RunView;
}

function parseTotals(value: unknown): RunTotals | null {
  const totals = record(value);
  if (!totals) return null;
  const keys = ['tool_calls', 'allowed', 'denied', 'approvals', 'model_calls', 'cost_micros'] as const;
  return keys.every(key => count(totals[key])) ? totals as RunTotals : null;
}

function parseEvent(value: unknown): TimelineEvent | null {
  const event = record(value);
  if (!event || !text(event.id) || !text(event.at) || !text(event.kind)) return null;
  for (const key of ['outcome', 'reason', 'capability', 'approval_id', 'kill_id', 'request_id']) if (!textOrNull(event[key])) return null;
  return countOrNull(event.risk_score) ? event as TimelineEvent : null;
}

/** The timeline body, read field by field; one event that does not read makes the whole body null. */
export function parseTimeline(body: unknown): TimelineView | null {
  const value = record(body);
  if (!value || !Array.isArray(value.events) || typeof value.truncated !== 'boolean') return null;
  const run = parseRun(value.run);
  const totals = parseTotals(value.totals);
  const events = value.events.map(parseEvent);
  if (!run || !totals || events.some(event => event === null)) return null;
  return { run, events: events as TimelineEvent[], totals, truncated: value.truncated };
}

/** One page of the run list; one run that does not read makes the whole page null. */
export function parseRunPage(body: unknown): { rows: RunView[]; nextCursor: string | null } | null {
  const value = record(body);
  if (!value || !Array.isArray(value.items) || !(value.next_cursor === null || text(value.next_cursor))) return null;
  const rows = value.items.map(parseRun);
  if (rows.some(row => row === null)) return null;
  return { rows: rows as RunView[], nextCursor: value.next_cursor === '' ? null : value.next_cursor };
}

/** The run tree body; a node that does not read makes the whole tree null. */
export function parseTree(body: unknown): RunTreeView | null {
  const value = record(body);
  if (!value || !text(value.root_run_id) || !Array.isArray(value.nodes) || typeof value.truncated !== 'boolean') return null;
  const nodes: RunTreeNode[] = [];
  for (const item of value.nodes) {
    const node = record(item);
    if (!node || !text(node.id) || !text(node.agent_id) || !text(node.agent_name) || !count(node.agent_version_ordinal)
      || !text(node.state) || !textOrNull(node.parent_run_id) || !textOrNull(node.peer_call_state) || !countOrNull(node.depth)
      || !Array.isArray(node.taint_labels) || !node.taint_labels.every(text)) return null;
    nodes.push(node as RunTreeNode);
  }
  return { root_run_id: value.root_run_id, nodes, truncated: value.truncated };
}

/** What the live view's poll gets back: the timeline, a sign-out, or a failed read (kept quiet, then retried). */
export type TimelineRead = { kind: 'ok'; timeline: TimelineView } | { kind: 'signed_out' } | { kind: 'failed' };
