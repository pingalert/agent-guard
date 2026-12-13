// Typed client and tolerant parsing for the policy advisor. Contract: the advisor
// routes (docs/operator/policy-advisor.md). Absent values are null,
// arrays are never null, times are RFC 3339 UTC. An unknown rule, status or action kind is kept as
// raw text (rendered with a neutral badge); an extra field is ignored. Server pages read through
// govRead; the browser (load more, dismiss, convert, run now) goes through apiFetch, same origin.

import { apiFetch } from './transport';
import { isObj, list, newKey, strings, type GovRead, type Json } from './gov';

export const PROPOSAL_STATUSES = ['open', 'dismissed', 'converted'] as const;
export const PROPOSAL_RULES = ['always_approved', 'clustered_denials', 'unused_permission'] as const;
export const ADVISOR_PAGE_SIZE = 50;
export const DISMISS_REASON_MAX = 500;

export interface ProposalAction {
  /** Raw text; usually capped_pre_approval, overlay_deny, delegation_revoke or delegation_narrow. */
  kind: string;
  convertible: boolean;
  params: Json;
}

export interface ProposalEvidence {
  from: string | null;
  to: string | null;
  calls: number;
  allowed: number;
  denied: number;
  held: number;
  approved: number;
  sample_decision_ids: string[];
  decisions_query: string;
}

export interface Proposal {
  id: string;
  /** Raw text; usually one of PROPOSAL_STATUSES. */
  status: string;
  /** Raw text; usually one of PROPOSAL_RULES. */
  rule: string;
  title: string;
  summary: string;
  capability: string;
  agent_id: string | null;
  agent_name: string | null;
  reason: string | null;
  action: ProposalAction;
  evidence: ProposalEvidence;
  created_at: string | null;
  updated_at: string | null;
  dismissed_by: string | null;
  dismissed_at: string | null;
  dismiss_reason: string | null;
  converted_by: string | null;
  converted_at: string | null;
  draft_id: string | null;
}

export interface ProposalPage { items: Proposal[]; next_cursor: string | null }
export interface AdvisorStatus { enabled: boolean; window_days: number; last_run_at: string | null; open: number }
export interface AdvisorRun { ran_at: string | null; created: number; unchanged: number; open: number }
export interface ConvertResult { proposal: Proposal | null; draft_id: string | null }

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const count = (v: unknown): number => num(v) ?? 0;

export function toProposal(raw: unknown): Proposal | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  const action = isObj(raw.action) ? raw.action : {};
  const evidence = isObj(raw.evidence) ? raw.evidence : {};
  const counts = isObj(evidence.counts) ? evidence.counts : {};
  return {
    id,
    status: str(raw.status) ?? 'unknown',
    rule: str(raw.rule) ?? 'unknown',
    title: str(raw.title) ?? '',
    summary: str(raw.summary) ?? '',
    capability: str(raw.capability) ?? '',
    agent_id: str(raw.agent_id),
    agent_name: str(raw.agent_name),
    reason: str(raw.reason),
    action: { kind: str(action.kind) ?? 'unknown', convertible: action.convertible === true, params: isObj(action.params) ? action.params : {} },
    evidence: {
      from: str(evidence.from), to: str(evidence.to),
      calls: count(counts.calls), allowed: count(counts.allowed), denied: count(counts.denied), held: count(counts.held), approved: count(counts.approved),
      sample_decision_ids: strings(evidence.sample_decision_ids), decisions_query: str(evidence.decisions_query) ?? '',
    },
    created_at: str(raw.created_at), updated_at: str(raw.updated_at),
    dismissed_by: str(raw.dismissed_by), dismissed_at: str(raw.dismissed_at), dismiss_reason: str(raw.dismiss_reason),
    converted_by: str(raw.converted_by), converted_at: str(raw.converted_at), draft_id: str(raw.draft_id),
  };
}

export function toProposalPage(raw: unknown): ProposalPage | null {
  if (!isObj(raw)) return null;
  return { items: list(raw.items).map(toProposal).filter((p): p is Proposal => p !== null), next_cursor: str(raw.next_cursor) };
}

export function toAdvisorStatus(raw: unknown): AdvisorStatus | null {
  if (!isObj(raw)) return null;
  return { enabled: raw.enabled === true, window_days: count(raw.window_days), last_run_at: str(raw.last_run_at), open: count(raw.open) };
}

export function toAdvisorRun(raw: unknown): AdvisorRun | null {
  if (!isObj(raw)) return null;
  return { ran_at: str(raw.ran_at), created: count(raw.created), unchanged: count(raw.unchanged), open: count(raw.open) };
}

export function toConvertResult(raw: unknown): ConvertResult | null {
  if (!isObj(raw)) return null;
  return { proposal: toProposal(raw.proposal), draft_id: str(raw.draft_id) };
}

/** Server: the parsed body of a govRead, or null when it was not ok or not the contract's shape. */
export function parsedBody<T>(read: GovRead, parse: (raw: unknown) => T | null): T | null {
  return read.status === 'ok' ? parse(read.body) : null;
}

// ---- paths ----

export interface AdvisorFilter { status?: string; rule?: string; cursor?: string | null }

export const STATUS_PATH = '/v1/policy/advisor/status';
export const RUN_PATH = '/v1/policy/advisor/run';

/** The list; only set filters are sent (the API defaults the status to open). */
export function proposalsPath(filter: AdvisorFilter): string {
  const q = new URLSearchParams();
  if (filter.status) q.set('status', filter.status);
  if (filter.rule) q.set('rule', filter.rule);
  q.set('limit', String(ADVISOR_PAGE_SIZE));
  if (filter.cursor) q.set('cursor', filter.cursor);
  return `/v1/policy/advisor/proposals?${q.toString()}`;
}

const proposalPath = (id: string): string => `/v1/policy/advisor/proposals/${encodeURIComponent(id)}`;

// ---- browser calls ----

export type BrowserRead<T> = { status: 'ok'; value: T } | { status: 'unauthorized' | 'forbidden' | 'not_found' | 'unavailable' };

async function readJson(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown;
  } catch {
    return null;
  }
}

async function browserGet<T>(path: string, parse: (raw: unknown) => T | null): Promise<BrowserRead<T>> {
  try {
    const response = await apiFetch(path, { method: 'GET', cache: 'no-store' });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_found' };
    if (!response.ok) return { status: 'unavailable' };
    const value = parse(await readJson(response));
    return value ? { status: 'ok', value } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** Browser: one more page of proposals. */
export const fetchProposalsPage = (filter: AdvisorFilter): Promise<BrowserRead<ProposalPage>> => browserGet(proposalsPath(filter), toProposalPage);
/** Browser: one proposal, to refresh a card after a conflict. */
export const fetchProposal = (id: string): Promise<BrowserRead<Proposal>> => browserGet(proposalPath(id), toProposal);

export type AdvisorWrite<T> =
  | { ok: true; value: T }
  | { ok: false; status: number; /** not_open, not_convertible, or another code; '' when none. */ code: string };

/** The fixed reason of a refusal: details[0] of the platform's envelope {"code","message","request_id","details":[]}
 * (for example not_open, not_convertible), else a lower snake case code. */
export function errorCode(body: unknown): string {
  if (!isObj(body)) return '';
  const inner = isObj(body.error) ? body.error : body;
  const first = Array.isArray(inner.details) ? inner.details[0] : undefined;
  for (const candidate of [first, inner.code]) {
    if (typeof candidate === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(candidate)) return candidate;
  }
  return '';
}

async function browserPost<T>(path: string, kind: string, body: unknown, parse: (raw: unknown) => T | null): Promise<AdvisorWrite<T>> {
  try {
    const headers: Record<string, string> = { 'Idempotency-Key': newKey(kind) };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await apiFetch(path, { method: 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const parsed = await readJson(response);
    if (!response.ok) return { ok: false, status: response.status, code: errorCode(parsed) };
    const value = parse(parsed);
    return value ? { ok: true, value } : { ok: false, status: 0, code: 'unexpected_shape' };
  } catch {
    return { ok: false, status: 0, code: '' };
  }
}

/** Browser: dismiss an open proposal with a reason (1 to 500 characters). */
export const dismissProposal = (id: string, reason: string): Promise<AdvisorWrite<Proposal>> =>
  browserPost(`${proposalPath(id)}/dismiss`, 'advisor-dismiss', { reason }, toProposal);
/** Browser: add the proposal's change to the policy draft. Nothing is published. */
export const convertProposal = (id: string): Promise<AdvisorWrite<ConvertResult>> =>
  browserPost(`${proposalPath(id)}/convert`, 'advisor-convert', undefined, toConvertResult);
/** Browser: run the advisor now. */
export const runAdvisor = (): Promise<AdvisorWrite<AdvisorRun>> => browserPost(RUN_PATH, 'advisor-run', undefined, toAdvisorRun);

// ---- display helpers ----

const RULE_LABELS: Readonly<Record<string, string>> = {
  always_approved: 'Always approved', clustered_denials: 'Clustered denials', unused_permission: 'Unused permission',
};
const RULE_TONES: Readonly<Record<string, 'info' | 'warning' | 'accent'>> = {
  always_approved: 'info', clustered_denials: 'warning', unused_permission: 'accent',
};
/** The rule as a badge label and tone; an unknown rule is shown raw with a neutral tone. */
export const ruleBadge = (rule: string): { label: string; tone: 'info' | 'warning' | 'accent' | 'neutral' } =>
  ({ label: RULE_LABELS[rule] ?? rule, tone: RULE_TONES[rule] ?? 'neutral' });

const STATUS_TONES: Readonly<Record<string, 'info' | 'neutral' | 'success'>> = { open: 'info', dismissed: 'neutral', converted: 'success' };
export const proposalStatusTone = (status: string): 'info' | 'neutral' | 'success' => STATUS_TONES[status] ?? 'neutral';

const p = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);

/** The proposed action in plain words; an unknown kind shows the raw kind and its params as JSON. */
export function describeAction(action: ProposalAction, agentName: string | null): string {
  const cap = p(action.params.capability);
  const agent = agentName ?? p(action.params.agent_id);
  switch (action.kind) {
    case 'capped_pre_approval': {
      const max = num(action.params.max_per_day);
      if (cap && agent && max !== null) return `Allow ${agent} to call ${cap} without a hold up to ${max} times a day`;
      break;
    }
    case 'overlay_deny':
      if (cap) return agent ? `Deny ${agent} the capability ${cap}` : `Deny the capability ${cap} for every agent`;
      break;
    case 'delegation_revoke':
      if (cap) return `Revoke the delegation that grants ${cap}${agent ? ` to ${agent}` : ''}`;
      break;
    case 'delegation_narrow':
      if (cap) return `Narrow the delegation that grants ${cap}${agent ? ` to ${agent}` : ''}`;
      break;
  }
  return `${action.kind}: ${JSON.stringify(action.params)}`;
}

const UNITS: ReadonlyArray<[number, string]> = [[86_400_000, 'day'], [3_600_000, 'hour'], [60_000, 'minute']];
/** "3 hours ago"; "just now" under a minute; the raw value when it is not a time. */
export function relativeTime(value: string | null, now: number = Date.now()): string {
  if (!value) return 'never';
  const t = Date.parse(value);
  if (Number.isNaN(t)) return value;
  const ms = now - t;
  if (ms < 60_000) return 'just now';
  for (const [size, unit] of UNITS) {
    if (ms >= size) {
      const n = Math.floor(ms / size);
      return `${n} ${unit}${n === 1 ? '' : 's'} ago`;
    }
  }
  return 'just now';
}

/** The decisions page link for a proposal's evidence: range=7d, from and to dropped. */
export function decisionsHref(query: string): string {
  const q = new URLSearchParams(query);
  q.delete('from');
  q.delete('to');
  q.set('range', '7d');
  return `/governance/policy/decisions?${q.toString()}`;
}
