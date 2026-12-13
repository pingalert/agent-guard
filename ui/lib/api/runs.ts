// typed client and tolerant parsing for the agent-run list and timeline
// (GET /v1/agent-runs and GET /v1/agent-runs/{run}/timeline). Contract: absent values are null,
// arrays are never null, times are RFC 3339 UTC. Parsing is tolerant: an unknown kind or outcome
// is kept as its raw text (rendered with a neutral badge), an extra field is ignored and a
// missing optional field is null. Server pages read through govRead; the browser (load more,
// polling) reads through apiFetch, same origin.

import { apiFetch } from './transport';
import { isObj, list, type GovRead } from './gov';

export type RunState = 'running' | 'succeeded' | 'failed' | 'cancelled';
export const RUN_STATES: readonly RunState[] = ['running', 'succeeded', 'failed', 'cancelled'];

export interface Run {
  id: string;
  agent_id: string;
  agent_name: string;
  agent_version_id: string;
  agent_version_ordinal: number | null;
  purpose: string;
  environment: string;
  /** Raw text; usually one of RUN_STATES. */
  state: string;
  started_at: string;
  ended_at: string | null;
  attached: boolean;
}

export interface TimelineEvent {
  id: string;
  at: string;
  /** Raw text; known values are in KIND_LABELS. */
  kind: string;
  /** Raw text; null when the event has no outcome. */
  outcome: string | null;
  reason: string | null;
  capability: string | null;
  tool_version: number | null;
  model: string | null;
  policy_bundle: string | null;
  cost_micros: number | null;
  risk_score: number | null;
  approval_id: string | null;
  kill_id: string | null;
  action_id: string | null;
  request_id: string | null;
  trace_id: string | null;
  audit_event_id: string | null;
}

export interface Totals { tool_calls: number; allowed: number; denied: number; approvals: number; model_calls: number; cost_micros: number }
export interface Timeline { run: Run; events: TimelineEvent[]; totals: Totals; truncated: boolean }
export interface RunPage { items: Run[]; next_cursor: string | null }

const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const count = (v: unknown): number => num(v) ?? 0;

export function toRun(raw: unknown): Run | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  return {
    id, agent_id: str(raw.agent_id) ?? '', agent_name: str(raw.agent_name) ?? '', agent_version_id: str(raw.agent_version_id) ?? '',
    agent_version_ordinal: num(raw.agent_version_ordinal), purpose: str(raw.purpose) ?? '', environment: str(raw.environment) ?? '',
    state: str(raw.state) ?? 'unknown', started_at: str(raw.started_at) ?? '', ended_at: str(raw.ended_at), attached: raw.attached === true,
  };
}

export function toRunPage(raw: unknown): RunPage | null {
  if (!isObj(raw)) return null;
  return { items: list(raw.items).map(toRun).filter((r): r is Run => r !== null), next_cursor: str(raw.next_cursor) };
}

function toEvent(raw: unknown): TimelineEvent | null {
  if (!isObj(raw)) return null;
  const at = str(raw.at);
  const kind = str(raw.kind);
  if (!at || !kind) return null;
  return {
    id: str(raw.id) ?? `${at}-${kind}`, at, kind, outcome: str(raw.outcome), reason: str(raw.reason), capability: str(raw.capability),
    tool_version: num(raw.tool_version), model: str(raw.model), policy_bundle: str(raw.policy_bundle), cost_micros: num(raw.cost_micros),
    risk_score: num(raw.risk_score), approval_id: str(raw.approval_id), kill_id: str(raw.kill_id), action_id: str(raw.action_id),
    request_id: str(raw.request_id), trace_id: str(raw.trace_id), audit_event_id: str(raw.audit_event_id),
  };
}

export function toTimeline(raw: unknown): Timeline | null {
  if (!isObj(raw)) return null;
  const run = toRun(raw.run);
  if (!run) return null;
  const t = isObj(raw.totals) ? raw.totals : {};
  return {
    run,
    events: list(raw.events).map(toEvent).filter((e): e is TimelineEvent => e !== null),
    totals: { tool_calls: count(t.tool_calls), allowed: count(t.allowed), denied: count(t.denied), approvals: count(t.approvals), model_calls: count(t.model_calls), cost_micros: count(t.cost_micros) },
    truncated: raw.truncated === true,
  };
}

export type BrowserRead<T> = { status: 'ok'; value: T } | { status: 'unauthorized' | 'forbidden' | 'not_found' | 'unavailable' };

async function browserRead<T>(path: string, parse: (raw: unknown) => T | null): Promise<BrowserRead<T>> {
  try {
    const response = await apiFetch(path, { method: 'GET', cache: 'no-store' });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_found' };
    if (!response.ok) return { status: 'unavailable' };
    const value = parse((await response.json()) as unknown);
    return value ? { status: 'ok', value } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

export const RUNS_PAGE_SIZE = 25;

/** The query string for the list: only set filters are sent. */
export function runsPath(filter: { agent_id?: string; state?: string; cursor?: string | null }): string {
  const q = new URLSearchParams();
  if (filter.agent_id) q.set('agent_id', filter.agent_id);
  if (filter.state) q.set('state', filter.state);
  q.set('limit', String(RUNS_PAGE_SIZE));
  if (filter.cursor) q.set('cursor', filter.cursor);
  return `/v1/agent-runs?${q.toString()}`;
}

export const timelinePath = (run: string): string => `/v1/agent-runs/${encodeURIComponent(run)}/timeline`;

/** Browser: one more page of runs. */
export const fetchRunsPage = (filter: { agent_id?: string; state?: string; cursor?: string | null }) => browserRead(runsPath(filter), toRunPage);
/** Browser: the timeline again (polling). */
export const fetchTimeline = (run: string) => browserRead(timelinePath(run), toTimeline);

/** Server: the parsed body of a govRead, or null when it was not ok or not the contract's shape. */
export function parsedBody<T>(read: GovRead, parse: (raw: unknown) => T | null): T | null {
  return read.status === 'ok' ? parse(read.body) : null;
}

// ---- display helpers ----

export const KIND_LABELS: Readonly<Record<string, string>> = {
  'run.started': 'Run started', 'tool.invoke': 'Tool call', 'tool.execute': 'Tool executed', 'model.complete': 'Model call',
  'approval.requested': 'Approval requested', 'approval.decided': 'Approval decided', 'approval.resumed': 'Resumed after approval',
  'kill.engaged': 'Kill switch engaged', 'kill.reenabled': 'Kill switch re-enabled', 'run.ended': 'Run ended',
};

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';
const OUTCOME_TONES: Readonly<Record<string, Tone>> = {
  allowed: 'success', success: 'success', denied: 'danger', failed: 'danger', flagged: 'warning', pending: 'warning',
  approved: 'success', expired: 'neutral', resumed: 'success', engaged: 'danger', reenabled: 'neutral', steered: 'info',
};
export const outcomeTone = (outcome: string): Tone => OUTCOME_TONES[outcome] ?? 'neutral';

const REASONS: Readonly<Record<string, string>> = {
  policy_risk_high: 'Denied by policy: risk is high',
  policy_unmatched: 'Denied by policy: not on the allowed list',
  hitl_required: 'Held for human approval',
  delegation_capability: 'Denied: no delegation grants this agent the capability',
  kill_switch: 'Stopped by the kill switch',
  policy_allow: 'Allowed by policy',
  pre_approved: 'Allowed without a hold: within a capped pre-approval',
  policy_version_invalid: "Refused: the tenant's published policy version could not be verified",
  policy_template_unavailable: "Refused: the tenant's policy was approved for a template this gateway does not have",
  policy_version_rewound: "Refused: the tenant's current policy version is older than one already enforced",
  policy_steer: 'Steered by policy to an approved alternative tool',
  policy_steer_target_not_allowed: 'Denied: the policy steered to a tool the agent is not entitled to',
  policy_steer_invalid: 'Denied: the policy answered a steer without a usable alternative',
  policy_prompt_injection: 'Denied: untrusted text in the call looks like a prompt injection',
  policy_instruction_authority_violated: 'Denied: untrusted text changed the tool or arguments the instruction asked for',
  policy_task_misaligned: 'Denied: the tool is not part of the run\'s task and untrusted text is present',
  policy_instruction_source_missing: 'Denied: the call carried no instruction text and the policy requires it',
  policy_injection_model_unavailable: 'Denied: the model that checks untrusted text could not score it and the policy requires a model score',
};
/** The reason in plain words, or null when the code has no wording (show the raw code alone). */
export const reasonWords = (code: string): string | null => REASONS[code] ?? null;

/** Cost from micros (millionths of a dollar, assumed USD): "$0.0123", "$0" for zero. */
export function formatMicros(micros: number): string {
  if (micros === 0) return '$0';
  const dollars = micros / 1_000_000;
  const digits = Math.abs(dollars) >= 1 ? 2 : 6;
  const s = dollars.toFixed(digits).replace(/0+$/, '').replace(/\.$/, '');
  return `$${s}`;
}

/** "1.2 s", "3 min 4 s", "1 h 2 min". */
export function formatSpan(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s - m * 60)} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** "+1.2 s" from the run's start to the event (never negative). */
export function offsetLabel(startedAt: string, at: string): string {
  const d = Date.parse(at) - Date.parse(startedAt);
  return Number.isNaN(d) ? '—' : `+${formatSpan(Math.max(0, d))}`;
}

/** "2026-10-11 12:00:05 UTC". */
export function utcSeconds(value: string | null): string {
  if (!value) return '—';
  const t = new Date(value);
  return Number.isNaN(t.getTime()) ? value : t.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
}

/** Shortens the long hex runs (digests) in a policy bundle value; the full value belongs in a title. */
export function shortBundle(value: string): string {
  return value.replace(/[0-9a-fA-F]{16,}/g, (run) => `${run.slice(0, 8)}…`);
}
