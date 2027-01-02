import { type AuditExportView, startAuditExport } from '../../lib/api/calls';
import { mutate } from '../../lib/api/mutate';
import { utcFromInput } from '../audit/query';
import { type Failed } from './events';
import { secretNameProblem } from './secret-name';

export const EXPORTS_TEXT = 'An export sends the audit events of one time window, once, to a Splunk HTTP Event Collector (HEC). It works with Splunk only.';
export const OFF_TITLE = 'SIEM exports are turned off';
export const OFF_TEXT = 'SIEM exports are turned off. Ask your operator if you need an export.';
export const NEWEST_TEXT = 'The newest 50 exports are listed. An export cannot be cancelled.';
export const TRUNCATED_TEXT = 'Stopped at 100,000 events, the most one export sends. To send them all, export the same time again in shorter windows. Exporting the same time again sends the first 100,000 events again.';
export const HOST_NOT_ALLOWED_TEXT = 'Your operator has not allowed exports to this host. Ask them to add it.';
export const EXPORT_LIMIT_TEXT = 'Three exports are already queued or running, the most at once. Try again when one has finished.';
export const INACTIVE_TEXT = 'This organisation is not active, so no export can start.';
export const START_TITLE = 'Start this export? It cannot be cancelled, and what it sends cannot be called back.';
export const STARTED_TEXT = 'Export started. Refresh the page to see its progress.';
export const EXPORT_ADDRESS_HINT = 'The full address of the collector, such as https://splunk.example.com:8088/services/collector/event.';
export const INDEX_HINT = 'The Splunk index that takes the events.';
export const INDEX_PROBLEM = 'Use 1 to 80 lower-case letters, digits, hyphens and underscores.';
export const INDEX_SECRET_PROBLEM = 'That looks like a secret value, so it was cleared and not sent. Enter the name of the index.';
export const WINDOW_HINT = 'At most 30 days, and no more than 365 days back. Exporting a window again sends its events again.';

export type WindowProblem = 'time' | 'order' | 'too_long' | 'too_old' | 'future';
export const WINDOW_PROBLEM_TEXT: Readonly<Record<WindowProblem, string>> = {
  time: 'Enter a date and a time.',
  order: 'The end must be later than the start.',
  too_long: 'Choose a window of 30 days at most.',
  too_old: 'Choose a start no more than 365 days ago.',
  future: 'The window cannot end in the future.',
};
const DAY = 86_400_000;
// The API allows for clocks that differ by this much.
const SKEW = 300_000;

/** The window as the API takes it, or the field at fault and why. The times are UTC. */
export function exportWindow(from: string, to: string, now: number): { ok: true; from: string; to: string } | { ok: false; field: 'from' | 'to'; problem: WindowProblem } {
  const start = utcFromInput(from);
  const end = utcFromInput(to);
  if (start === null) return { ok: false, field: 'from', problem: 'time' };
  if (end === null) return { ok: false, field: 'to', problem: 'time' };
  const [first, last] = [Date.parse(start), Date.parse(end)];
  if (last <= first) return { ok: false, field: 'to', problem: 'order' };
  if (last - first > 30 * DAY) return { ok: false, field: 'from', problem: 'too_long' };
  if (first < now - 365 * DAY) return { ok: false, field: 'from', problem: 'too_old' };
  return last > now + SKEW ? { ok: false, field: 'to', problem: 'future' } : { ok: true, from: start, to: end };
}

/** A token's value fits the pattern of an index name, and everyone who reads exports would see it: it counts as a secret first. */
export function indexProblem(value: string): 'credential' | 'pattern' | null {
  if (secretNameProblem(value) === 'credential') return 'credential';
  return /^[a-z0-9_-]{1,80}$/.test(value) ? null : 'pattern';
}

export type ExportInput = { kind: 'splunk_hec'; endpoint: string; index: string; hec_token_secret: string; signing_secret: string; from: string; to: string };
export type StartResult = { kind: 'started' } | { kind: 'not_allowed' } | { kind: 'limit' } | { kind: 'inactive' } | { kind: 'off' } | { kind: 'failed'; outcome: Failed };

export async function startExport(input: ExportInput, key: string): Promise<StartResult> {
  const outcome = await mutate(startAuditExport, {}, input, { idempotencyKey: key });
  switch (outcome.kind) {
    case 'ok': return { kind: 'started' };
    case 'conflict': return { kind: 'inactive' };
    case 'not_found': return { kind: 'off' };
    case 'field': return outcome.reason === 'endpoint_not_allowed' ? { kind: 'not_allowed' } : { kind: 'failed', outcome };
    case 'retry': return outcome.rateLimited ? { kind: 'limit' } : { kind: 'failed', outcome };
    default: return { kind: 'failed', outcome };
  }
}

const filled = (value: unknown): boolean => typeof value === 'string' && value !== '';
const time = (value: unknown): boolean => typeof value === 'string' && Number.isFinite(Date.parse(value));

export function readExport(item: unknown): AuditExportView | null {
  if (typeof item !== 'object' || item === null) return null;
  const row = item as Record<string, unknown>;
  if (![row.id, row.state, row.endpoint, row.index, row.hec_token_ref, row.signing_secret_ref].every(filled) || ![row.from, row.to, row.created_at].every(time)
    || typeof row.events_exported !== 'number' || typeof row.truncated !== 'boolean' || !(row.failure_reason === undefined || filled(row.failure_reason))) return null;
  return item as AuditExportView;
}
