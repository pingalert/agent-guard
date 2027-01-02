import type { PageState } from '../../design';
import type { AgentView, DecisionSummary } from '../../lib/api/calls';
import { pageQuery } from '../../lib/api/paging';
import { textFilters, windowOf } from './query';

export const DECISIONS_PATH = '/audit/decisions';
export const DECISION_CAPABILITY = 'audit.read';
export const DECISION_PAGE = 50;
export const TOP_REASONS = 10;
export const DECISION_WINDOW = { maxDays: 31, defaultHours: 24 } as const;
export const SUMMARY_GROUPS = 'outcome,reason';

export const DECISIONS_HEADING = 'Policy decisions';
export const DECISIONS_INTRO = 'The decisions made on agent tool calls in the window, newest first. Times in the filters are UTC.';
export const SUMMARY_TITLE = 'Summary';
export const TOP_REASONS_CAPTION = 'Top reasons';
export const MORE_GROUPS_TEXT = 'More groups not shown. The counts per outcome and the top reasons cover the 200 largest groups; the total counts every matching decision.';
export const NO_DECISIONS_TEXT = 'No decisions in this window';
export const ONLY_AGENT_TEXT = 'Only this agent';

/** The select filters: every outcome the API records and every stage the gateway writes. */
export const DECISION_FILTERS = {
  outcome: ['allowed', 'denied', 'failed', 'flagged', 'steered'],
  stage: ['identity', 'run_token', 'run_taint', 'guardrail', 'capability', 'arguments', 'policy', 'delegation', 'risk', 'approval',
    'pre_approval', 'autonomy', 'peer_call', 'bundle', 'kill', 'observe', 'executor', 'sanitize'],
} as const;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Text the API compares with a column: 1 to 256 characters, none of them a control character. */
const PRINTABLE = /^[^\u0000-\u001f\u007f-\u009f]{1,256}$/u;
const REASON = /^[a-z][a-z0-9_]{0,127}$/;

/** The exact-value filters, set by links in rows and on detail pages or typed into the form. */
export const DECISION_TEXT_FILTERS: Readonly<Record<'capability' | 'reason' | 'agent_id' | 'run_id' | 'policy_bundle', RegExp>> = {
  capability: PRINTABLE, reason: REASON, agent_id: UUID, run_id: UUID, policy_bundle: PRINTABLE,
};

/** The list's address: selects, exact values and the window (at most 31 days, the last 24 hours by default), then the cursor. */
export function decisionQuery(params: URLSearchParams, now: Date): { query: Record<string, string>; page: PageState; invalid: boolean } {
  const listed = pageQuery(params, DECISION_FILTERS);
  const exact = textFilters(params, DECISION_TEXT_FILTERS);
  const resolved = windowOf(params, now, DECISION_WINDOW);
  const invalid = listed.invalid || exact.invalid || resolved.invalid;
  const filters = { ...listed.filters, ...exact.filters, from: resolved.window.from, to: resolved.window.to };
  const page: PageState = { ...(listed.cursor !== undefined && !invalid ? { cursor: listed.cursor } : {}), filters, invalid };
  return { query: { ...filters, limit: String(DECISION_PAGE), ...(page.cursor ? { cursor: page.cursor } : {}) }, page, invalid };
}

/** The summary's query: the list's filters and window, grouped by outcome and reason, with no limit and no cursor. */
export function summaryQuery(page: PageState): Record<string, string> {
  return { group_by: SUMMARY_GROUPS, ...page.filters };
}

export type DecisionTotals = {
  byOutcome: { outcome: string; count: number }[];
  topReasons: { reason: string; count: number; lastAt: string }[];
  total: number;
  truncated: boolean;
};

/** The summary panel from one outcome-and-reason read: the count per outcome, the ten most frequent reasons and the total. */
export function summaryOf(summary: DecisionSummary): DecisionTotals {
  const outcomes = new Map<string, number>();
  const reasons = new Map<string, { count: number; lastAt: string }>();
  for (const group of summary.groups) {
    const { outcome, reason } = group.keys;
    if (typeof outcome === 'string') outcomes.set(outcome, (outcomes.get(outcome) ?? 0) + group.count);
    if (typeof reason !== 'string') continue;
    const seen = reasons.get(reason);
    const lastAt = seen !== undefined && Date.parse(seen.lastAt) > Date.parse(group.last_at) ? seen.lastAt : group.last_at;
    reasons.set(reason, { count: (seen?.count ?? 0) + group.count, lastAt });
  }
  const topReasons = [...reasons].map(([reason, { count, lastAt }]) => ({ reason, count, lastAt }))
    .sort((a, b) => b.count - a.count || (a.reason < b.reason ? -1 : 1))
    .slice(0, TOP_REASONS);
  return {
    byOutcome: DECISION_FILTERS.outcome.map(outcome => ({ outcome, count: outcomes.get(outcome) ?? 0 })),
    topReasons, total: summary.total, truncated: summary.truncated,
  };
}

/** Whether a reason can be a filter: the API refuses any other reason value as a parameter. */
export function filterableReason(reason: string): boolean {
  return REASON.test(reason);
}

export function decisionHref(id: string): string {
  return `${DECISIONS_PATH}/${encodeURIComponent(id)}`;
}

/** The list with these filters, from its first page. */
export function decisionsHref(query: Readonly<Record<string, string>>): string {
  const search = new URLSearchParams(query).toString();
  return search === '' ? DECISIONS_PATH : `${DECISIONS_PATH}?${search}`;
}

/** The list with one more exact filter, keeping the others and the window, from its first page. */
export function filterHref(base: Record<string, string>, key: 'agent_id' | 'run_id' | 'reason' | 'capability', value: string): string {
  return decisionsHref({ ...base, [key]: value });
}

/** The agent select: the roster's agents, plus the agent in the address when the roster does not list it. */
export function agentOptions(items: readonly Pick<AgentView, 'id' | 'name'>[], current: string | undefined): { value: string; label: string }[] {
  const options = items.map(item => ({ value: item.id, label: item.name }));
  return current === undefined || options.some(option => option.value === current) ? options : [...options, { value: current, label: current }];
}
