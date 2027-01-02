export type Window = { from: string; to: string };
export type WindowRule = { maxDays: number; defaultHours: number; notBeforeDays?: number };

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const LOCAL_INPUT = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(:\d{2})?$/;

/** An instant as the API takes it: UTC, to the second, ending in Z. */
const utcSecond = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

/** One value of a parameter: undefined when absent or empty, null when repeated. */
function single(params: URLSearchParams, key: string): string | null | undefined {
  const all = params.getAll(key);
  if (all.length > 1) return null;
  return all.length === 0 || all[0] === '' ? undefined : all[0];
}

/** A `datetime-local` value read as UTC, or null when it is not one. */
export function utcFromInput(value: string): string | null {
  const match = LOCAL_INPUT.exec(value);
  if (!match) return null;
  const instant = `${match[1]}${match[2] ?? ':00'}Z`;
  const ms = Date.parse(instant);
  return Number.isFinite(ms) && utcSecond(ms) === instant ? instant : null;
}

const FIELDS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/;

/** The date and time as written are real ones: no 30 February, no hour 24, no second 60. */
function realCalendar(text: string): boolean {
  const [year, month, day, hour, minute, second] = (FIELDS.exec(text) ?? []).slice(1).map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day && hour < 24 && minute < 60 && second < 60;
}

/** An end of a window as milliseconds, already cut to the second, so every comparison is made on what is sent. */
function instantOf(value: string): number | null {
  const text = RFC3339.test(value) ? value : utcFromInput(value);
  const ms = text === null ? Number.NaN : Date.parse(text);
  return text !== null && Number.isFinite(ms) && realCalendar(text) ? Math.floor(ms / 1000) * 1000 : null;
}

/** The window of an Audit list: both ends or neither; with neither, the last `defaultHours` hours, resolved once. */
export function windowOf(params: URLSearchParams, now: Date, rule: WindowRule): { window: Window; invalid: boolean } {
  const end = Math.floor(now.getTime() / 1000) * 1000;
  const fallback = { from: utcSecond(end - rule.defaultHours * HOUR_MS), to: utcSecond(end) };
  const from = single(params, 'from');
  const to = single(params, 'to');
  if (from === undefined && to === undefined) return { window: fallback, invalid: false };
  if (from === undefined || from === null || to === undefined || to === null) return { window: fallback, invalid: true };
  const start = instantOf(from);
  const stop = instantOf(to);
  if (start === null || stop === null || start >= stop) return { window: fallback, invalid: true };
  if (stop - start > rule.maxDays * DAY_MS) return { window: fallback, invalid: true };
  if (rule.notBeforeDays !== undefined && start < end - rule.notBeforeDays * DAY_MS) return { window: fallback, invalid: true };
  return { window: { from: utcSecond(start), to: utcSecond(stop) }, invalid: false };
}

/** Exact-value filters: each key at most once, an empty value is absent, and a value must match its pattern. */
export function textFilters(params: URLSearchParams, spec: Readonly<Record<string, RegExp>>): { filters: Record<string, string>; invalid: boolean } {
  const filters: Record<string, string> = {};
  for (const [key, pattern] of Object.entries(spec)) {
    const value = single(params, key);
    if (value === undefined) continue;
    if (value === null || !pattern.test(value)) return { filters: {}, invalid: true };
    filters[key] = value;
  }
  return { filters, invalid: false };
}

export const WINDOW_PRESETS = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']] as const;
const PRESET = /^([1-9]\d{0,2})([hd])$/;

/** A preset such as `24h` or `30d`, ending now. */
export function presetWindow(id: string, now: Date): Window {
  const match = PRESET.exec(id);
  if (!match) throw new Error(`Unknown window preset: ${id}`);
  const end = Math.floor(now.getTime() / 1000) * 1000;
  return { from: utcSecond(end - Number(match[1]) * (match[2] === 'h' ? HOUR_MS : DAY_MS)), to: utcSecond(end) };
}
