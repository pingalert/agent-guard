// Typed client and tolerant parsing for the policy decision log
// (GET /v1/policy-decisions and GET /v1/policy-decisions/summary). Contract:
// those two routes (docs/operator/policy-decisions.md). Absent values are null,
// arrays are never null, times are RFC 3339 UTC. Parsing is tolerant: an unknown outcome, stage or
// risk decision is kept as raw text (rendered with a neutral badge), an extra field is ignored and
// a missing optional field is null. Server pages read through govRead; the browser (load more)
// reads through apiFetch, same origin.

import { apiFetch } from './transport';
import { isObj, list, strings, type GovRead } from './gov';

export const OUTCOMES = ['allowed', 'denied', 'failed', 'flagged', 'steered'] as const;
export const STAGES = ['identity', 'capability', 'arguments', 'policy', 'delegation', 'risk', 'pre_approval', 'approval', 'autonomy', 'peer_call', 'bundle', 'kill', 'observe', 'executor', 'sanitize'] as const;

export interface Decision {
  id: string;
  at: string;
  /** Raw text; usually one of OUTCOMES. */
  outcome: string;
  /** Raw text; usually one of STAGES. */
  stage: string;
  reason: string;
  reasons: string[];
  capability: string;
  tool_version: number | null;
  environment: string;
  dry_run: boolean;
  principal_type: string;
  agent_id: string | null;
  agent_name: string | null;
  agent_version_id: string | null;
  agent_run_id: string | null;
  action_id: string | null;
  risk_score: number | null;
  /** Raw text; usually allow, step_up, approve or deny. */
  risk_decision: string | null;
  /** "<version>@sha256:<digest>"; '' when absent. */
  policy_bundle: string;
  delegation_id: string | null;
  approval_id: string | null;
  kill_id: string | null;
  request_id: string;
  trace_id: string | null;
  audit_event_id: string;
  /** the tool the policy steered the call to (outcome steered only); null otherwise. */
  alternative_tool: string | null;
  /** S3: the strongest untrusted message segment of the call, when its injection score (0..100, the
   * scale of the policy's threshold) reaches the row's threshold: any score on a row decided
   * policy_prompt_injection, 70 on any other; null otherwise. */
  injection: DecisionInjection | null;
}

export interface DecisionInjection {
  /** Hundredths (0..100, the overlay threshold's scale; 70..100 unless the row's policy decided
   * prompt_injection at a tenant threshold below 70). Never a fraction. */
  score: number;
  /** tool_output, web or file. */
  origin: string;
  /** The segment's top signal; null when it had none. */
  signal: string | null;
}

/** S3: one action of the history window the policy saw. */
export interface HistoryItem { seq: number; tool: string; outcome: string; taint_labels: string[]; at: string; run_id: string | null }

/** The detail's injection: the list's object plus the method that scored the input. */
export interface DecisionInjectionDetail extends DecisionInjection { method: string | null }

/** GET /v1/policy-decisions/{id}: the list's row plus the stored input's history window and injection. */
export interface DecisionDetail extends Omit<Decision, 'injection'> { injection: DecisionInjectionDetail | null; history: HistoryItem[] }

export interface DecisionPage { items: Decision[]; next_cursor: string | null }

export interface DecisionGroup {
  keys: Record<string, string | null>;
  count: number;
  allowed: number;
  denied: number;
  first_at: string | null;
  last_at: string | null;
  agent_name: string | null;
}

export interface DecisionSummary { from: string | null; to: string | null; group_by: string[]; groups: DecisionGroup[]; total: number; truncated: boolean }

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const count = (v: unknown): number => num(v) ?? 0;

function toInjection(raw: unknown): DecisionInjection | null {
  if (!isObj(raw)) return null;
  const score = num(raw.score);
  const origin = str(raw.origin);
  if (score === null || !origin) return null;
  return { score, origin, signal: str(raw.signal) };
}

export function toDecision(raw: unknown): Decision | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  const at = str(raw.at);
  if (!id || !at) return null;
  const reason = str(raw.reason) ?? '';
  const reasons = strings(raw.reasons);
  return {
    id, at, outcome: str(raw.outcome) ?? 'unknown', stage: str(raw.stage) ?? '', reason, reasons: reasons.length > 0 ? reasons : reason ? [reason] : [],
    capability: str(raw.capability) ?? '', tool_version: num(raw.tool_version), environment: str(raw.environment) ?? '', dry_run: raw.dry_run === true,
    principal_type: str(raw.principal_type) ?? '', agent_id: str(raw.agent_id), agent_name: str(raw.agent_name), agent_version_id: str(raw.agent_version_id),
    agent_run_id: str(raw.agent_run_id), action_id: str(raw.action_id), risk_score: num(raw.risk_score), risk_decision: str(raw.risk_decision),
    policy_bundle: str(raw.policy_bundle) ?? '', delegation_id: str(raw.delegation_id), approval_id: str(raw.approval_id), kill_id: str(raw.kill_id),
    request_id: str(raw.request_id) ?? '', trace_id: str(raw.trace_id), audit_event_id: str(raw.audit_event_id) ?? '',
    alternative_tool: str(raw.alternative_tool), injection: toInjection(raw.injection),
  };
}

function toHistoryItem(raw: unknown): HistoryItem | null {
  if (!isObj(raw)) return null;
  const seq = num(raw.seq);
  const tool = str(raw.tool);
  const at = str(raw.at);
  if (seq === null || !tool || !at) return null;
  return { seq, tool, outcome: str(raw.outcome) ?? 'unknown', taint_labels: strings(raw.taint_labels), at, run_id: str(raw.run_id) };
}

export function toDecisionDetail(raw: unknown): DecisionDetail | null {
  const base = toDecision(raw);
  if (!base || !isObj(raw)) return null;
  const injection = toInjection(raw.injection);
  return {
    ...base,
    injection: injection ? { ...injection, method: isObj(raw.injection) ? str(raw.injection.method) : null } : null,
    history: list(raw.history).map(toHistoryItem).filter((h): h is HistoryItem => h !== null),
  };
}

export const decisionPath = (id: string): string => `/v1/policy-decisions/${encodeURIComponent(id)}`;

export function toDecisionPage(raw: unknown): DecisionPage | null {
  if (!isObj(raw)) return null;
  return { items: list(raw.items).map(toDecision).filter((d): d is Decision => d !== null), next_cursor: str(raw.next_cursor) };
}

function toGroup(raw: unknown): DecisionGroup | null {
  if (!isObj(raw)) return null;
  const keys: Record<string, string | null> = {};
  if (isObj(raw.keys)) for (const [k, v] of Object.entries(raw.keys)) keys[k] = str(v);
  return { keys, count: count(raw.count), allowed: count(raw.allowed), denied: count(raw.denied), first_at: str(raw.first_at), last_at: str(raw.last_at), agent_name: str(raw.agent_name) };
}

export function toDecisionSummary(raw: unknown): DecisionSummary | null {
  if (!isObj(raw)) return null;
  return {
    from: str(raw.from), to: str(raw.to), group_by: strings(raw.group_by),
    groups: list(raw.groups).map(toGroup).filter((g): g is DecisionGroup => g !== null),
    total: count(raw.total), truncated: raw.truncated === true,
  };
}

export interface DecisionFilter {
  from?: string; to?: string; outcome?: string; reason?: string; capability?: string; agent_id?: string; run_id?: string; stage?: string; policy_bundle?: string;
}

export const DECISIONS_PAGE_SIZE = 50;

function filterParams(filter: DecisionFilter): URLSearchParams {
  const q = new URLSearchParams();
  for (const key of ['from', 'to', 'outcome', 'reason', 'capability', 'agent_id', 'run_id', 'stage', 'policy_bundle'] as const) {
    const value = filter[key];
    if (value) q.set(key, value);
  }
  return q;
}

/** The query string for the list: only set filters are sent. */
export function decisionsPath(filter: DecisionFilter & { cursor?: string | null }): string {
  const q = filterParams(filter);
  q.set('limit', String(DECISIONS_PAGE_SIZE));
  if (filter.cursor) q.set('cursor', filter.cursor);
  return `/v1/policy-decisions?${q.toString()}`;
}

/** The summary, grouped by capability and reason, under the same filters. */
export function decisionsSummaryPath(filter: DecisionFilter): string {
  const q = filterParams(filter);
  q.set('group_by', 'capability,reason');
  return `/v1/policy-decisions/summary?${q.toString()}`;
}

export type BrowserRead<T> = { status: 'ok'; value: T } | { status: 'unauthorized' | 'forbidden' | 'not_found' | 'unavailable' };

/** Browser: one more page of decisions. */
export async function fetchDecisionsPage(filter: DecisionFilter & { cursor?: string | null }): Promise<BrowserRead<DecisionPage>> {
  try {
    const response = await apiFetch(decisionsPath(filter), { method: 'GET', cache: 'no-store' });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_found' };
    if (!response.ok) return { status: 'unavailable' };
    const value = toDecisionPage((await response.json()) as unknown);
    return value ? { status: 'ok', value } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** Server: the parsed body of a govRead, or null when it was not ok or not the contract's shape. */
export function parsedBody<T>(read: GovRead, parse: (raw: unknown) => T | null): T | null {
  return read.status === 'ok' ? parse(read.body) : null;
}

// ---- display helpers ----

export type RiskTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';
const RISK_BANDS: Readonly<Record<string, { label: string; tone: RiskTone }>> = {
  allow: { label: 'Low risk', tone: 'success' }, step_up: { label: 'Step-up', tone: 'warning' },
  approve: { label: 'Needs approval', tone: 'warning' }, deny: { label: 'High risk', tone: 'danger' },
};
/** The risk decision as a band label and tone; an unknown value is shown raw with a neutral tone. */
export const riskBand = (decision: string): { label: string; tone: RiskTone } => RISK_BANDS[decision] ?? { label: decision, tone: 'neutral' };

/** Preset ranges for the time filter. */
export const RANGES = [{ key: '1h', label: 'Last hour', ms: 3_600_000 }, { key: '24h', label: 'Last 24 hours', ms: 86_400_000 }, { key: '7d', label: 'Last 7 days', ms: 604_800_000 }] as const;
export type RangeKey = (typeof RANGES)[number]['key'];

// ---- verdict signature (GET /v1/governance/decisions/{id}/verify) ----

export interface DecisionVerification { valid: boolean; key_id: string | null; reason: string; signed_at: string | null; stage_signed: boolean }
export const decisionVerifyPath = (id: string): string => `/v1/governance/decisions/${encodeURIComponent(id)}/verify`;

export function toDecisionVerification(raw: unknown): DecisionVerification | null {
  if (!isObj(raw) || typeof raw.valid !== 'boolean' || typeof raw.reason !== 'string') return null;
  return { valid: raw.valid, key_id: str(raw.key_id), reason: raw.reason, signed_at: str(raw.signed_at), stage_signed: raw.stage_signed === true };
}

/** Browser: verify one stored decision's verdict signature. */
export async function verifyDecision(id: string): Promise<BrowserRead<DecisionVerification>> {
  try {
    const response = await apiFetch(decisionVerifyPath(id), { method: 'GET', cache: 'no-store' });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_found' };
    if (!response.ok) return { status: 'unavailable' };
    const value = toDecisionVerification((await response.json()) as unknown);
    return value ? { status: 'ok', value } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}
