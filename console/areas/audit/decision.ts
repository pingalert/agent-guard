import {
  type PolicyDecisionDetail, type PolicyDraftView, type PolicyVersionView, type ReplayView, type VerdictVerifyView, decisionReplay,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import type { ConsoleSession } from '../../lib/session/session';
import { approvalHref } from '../operate/approvals';
import { killHref } from '../operate/kills';
import type { Badge } from '../operate/labels';
import { runHref } from '../operate/runs';
import { CHAIN_RESULT_TEXT, REPLAY_REASON_TEXT, STAGE_TEXT, fixedText } from './labels';

export type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;

export const DECISIONS_BASE = '/audit/decisions';
export const DECISION_CAPABILITY = 'audit.read';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HOUR_MS = 3_600_000;

export const isDecisionId = (id: string): boolean => UUID.test(id);
export const decisionPath = (id: string): string => `${DECISIONS_BASE}/${encodeURIComponent(id)}`;

/** Fixed copy for an API value, or the value itself (shown as text) when the console has none for it. */
export const textOf = (map: Readonly<Record<string, string>>, value: string): string => fixedText(map, value) ?? value;

export const NONE_TEXT = 'None';
export const NOT_RECORDED_TEXT = 'Not recorded';
export const UNKNOWN_RESULT_TEXT = 'Not recognised';
export const CALLER_TEXT: Readonly<Record<string, string>> = { agent: 'Agent', user: 'Person', service: 'Service' };
export const RISK_DECISION_TEXT: Readonly<Record<string, string>> = {
  allow: 'Allow', step_up: 'Step-up authentication', approve: 'Needs approval', deny: 'Deny',
};
export const ORIGIN_TEXT: Readonly<Record<string, string>> = { tool_output: 'Tool output', web: 'Web content', file: 'File' };
export const METHOD_TEXT: Readonly<Record<string, string>> = { heuristic: 'Heuristic', 'heuristic+model': 'Heuristic and model' };
export const CHAIN_KIND_TEXT: Readonly<Record<string, string>> = {
  root: 'Root', agent: 'Agent', peer_call: 'Peer call', delegation: 'Delegation', source: 'Source',
};
export const CHAIN_FIELD_TEXT: Readonly<Record<string, string>> = {
  caller_agent_id: 'Calling agent', callee_agent_id: 'Called agent', root_principal_id: 'Root person', capability: 'Capability',
  environment: 'Environment', chain_depth: 'Chain depth',
};
export const TIER_TEXT: Readonly<Record<string, string>> = { untrusted: 'Untrusted', internal: 'Internal', 'prod-write': 'Production write' };
export const POLICY_OUTCOME_TEXT: Readonly<Record<string, string>> = {
  allow: 'Allow', deny: 'Deny', require_approval: 'Needs approval', steer: 'Steer',
};

export type InjectionView = { score: string; origin: string; signal: string | null; method: string };
export type ChainRow = {
  position: number; kind: string; id: string | null; result: string; text: string; field?: string; have?: string; need?: string;
};
export type Explain = {
  stage: string; reasons: string[]; history: PolicyDecisionDetail['history']; injection: InjectionView | null; chain: ChainRow[];
};

/** What the policy saw and why it decided, as fixed copy; policy input stays as values for the page to show as text. */
export function explainOf(d: PolicyDecisionDetail): Explain {
  const chain = Array.isArray(d.chain_diagnostics) ? d.chain_diagnostics : [];
  const injection = d.injection;
  return {
    stage: textOf(STAGE_TEXT, d.stage),
    reasons: Array.isArray(d.reasons) ? d.reasons : [],
    history: Array.isArray(d.history) ? d.history : [],
    injection: injection ? {
      score: `${injection.score} out of 100`, origin: textOf(ORIGIN_TEXT, injection.origin), signal: injection.signal ?? null,
      method: injection.method == null ? NOT_RECORDED_TEXT : textOf(METHOD_TEXT, injection.method),
    } : null,
    chain: chain.map(link => ({
      position: link.position, kind: textOf(CHAIN_KIND_TEXT, link.kind), id: link.id ?? null, result: link.result,
      text: fixedText(CHAIN_RESULT_TEXT, link.result) ?? UNKNOWN_RESULT_TEXT,
      ...(link.result === 'mismatch' && link.field !== undefined ? { field: textOf(CHAIN_FIELD_TEXT, link.field) } : {}),
      ...(link.result === 'tier' && link.have_tier !== undefined ? { have: textOf(TIER_TEXT, link.have_tier) } : {}),
      ...(link.result === 'tier' && link.need_tier !== undefined ? { need: textOf(TIER_TEXT, link.need_tier) } : {}),
    })),
  };
}

const utcSecond = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

/** The audit trail filtered by the decision's request, in the two hours around it, so an old decision's event is found. */
export function auditEventHref(requestId: string, at: string): string {
  const ms = Date.parse(at);
  const query = Number.isFinite(ms)
    ? new URLSearchParams({ request_id: requestId, from: utcSecond(ms - HOUR_MS), to: utcSecond(ms + HOUR_MS) })
    : new URLSearchParams({ request_id: requestId });
  return `/audit/trail?${query}`;
}

export type RelatedLink = { label: string; href: string };

/** Links to what the decision names, each only for a role and packs that can open it (the routes' own gates). */
export function relatedLinks(session: Pick<ConsoleSession, 'capabilities'>, packs: readonly string[], d: PolicyDecisionDetail): RelatedLink[] {
  const has = (capability: string): boolean => session.capabilities.includes(capability);
  const on = (...needed: string[]): boolean => needed.every(pack => packs.includes(pack));
  const links: RelatedLink[] = [];
  if (d.agent_id !== null && has('agent.manage') && on('agp.core')) links.push({ label: 'Agent', href: `/operate/agents/${encodeURIComponent(d.agent_id)}` });
  if (d.agent_id !== null && has('audit.read') && on('audit-trail')) {
    links.push({ label: 'Agent evidence trail', href: `/audit/trail?${new URLSearchParams({ view: 'agent', agent_id: d.agent_id })}` });
  }
  if (d.agent_run_id !== null && (has('agent.manage') || has('audit.read')) && on('agp.core')) links.push({ label: 'Run', href: runHref(d.agent_run_id) });
  if (d.approval_id !== null && has('agent.manage') && on('agp.identity', 'exec.temporal')) links.push({ label: 'Approval', href: approvalHref(d.approval_id) });
  if (d.kill_id !== null && has('kill.manage')) links.push({ label: 'Kill', href: killHref(d.kill_id) });
  if (d.request_id !== '' && has('audit.read') && on('audit-trail')) links.push({ label: 'Audit event', href: auditEventHref(d.request_id, d.at) });
  return links;
}

// Verify signature.
export type VerifyResult = { kind: 'result'; view: VerdictVerifyView } | { kind: 'failed'; outcome: Failure };
export const VERIFY_HELP = 'Checking the signature shows whether the recorded decision is the one that was signed. Each check adds an entry to the audit trail.';
export const NOT_CHECKED_TEXT = 'Not checked yet';
export const VERIFY_UNKNOWN_TEXT = 'The signature could not be checked.';
export const STAGE_NOT_SIGNED_TEXT = 'The stage is not covered by this signature.';
export const VERDICT_VERSION_TEXT: Readonly<Record<string, string>> = { 1: 'Version 1', 2: 'Version 2' };

// Replay.
export type ReplayTarget = { kind: 'recorded' } | { kind: 'version'; version: string } | { kind: 'draft'; draftId: string };
export type ReplayResult = { kind: 'result'; view: ReplayView } | { kind: 'unavailable'; reason: string } | { kind: 'gone' } | { kind: 'failed'; outcome: Failure };
export type TargetOption = { value: string; label: string };
export type TargetList = { kind: 'ok'; options: TargetOption[] } | { kind: 'failed'; outcome: Failure };

export const SANDBOX_UNAVAILABLE = 'policy_sandbox_unavailable';
export const RECORDED_POLICY_UNAVAILABLE = 'recorded_policy_unavailable';
export const REPLAY_HELP = 'Replay runs the policy input this decision stored through a policy again and compares the outcomes. It changes nothing, and it adds an entry to the audit trail.';
export const REPLAY_CHOICE_TEXT: Readonly<Record<'recorded' | 'version' | 'draft', string>> = {
  recorded: 'The policy that made this decision', version: 'A published version', draft: 'A draft',
};
export const REPLAY_GONE_TEXT = 'That version or draft no longer exists. Choose another.';
export const REPLAY_REFUSED_TEXT = 'Replay could not run against this policy.';
export const CHOOSE_VERSION_TEXT = 'Choose a published version.';
export const CHOOSE_DRAFT_TEXT = 'Choose a draft.';
export const NO_VERSIONS_TEXT = 'There is no published version to replay against.';
export const NO_DRAFTS_TEXT = 'There is no draft to replay against.';
export const ARGS_NOTE = 'Alternative arguments are compared, never shown.';
export const REPLAY_SAME: Readonly<Record<'same' | 'different' | 'not_replayed', Badge>> = {
  same: { status: 'allowed', label: 'Same' },
  different: { status: 'denied', label: 'Different' },
  not_replayed: { status: 'pending', label: 'Not replayed' },
};

/** The replay body: nothing for the recorded policy, otherwise exactly one target. */
export function replayBody(t: ReplayTarget): Record<string, string> {
  switch (t.kind) {
    case 'recorded': return {};
    case 'version': return { policy_version: t.version };
    case 'draft': return { draft_id: t.draftId };
  }
}

/** One keyed replay. A refusal with a reason is fixed copy; a named target that is gone says so. */
export async function replayDecision(id: string, target: ReplayTarget, key: string): Promise<ReplayResult> {
  if (!isDecisionId(id)) return { kind: 'failed', outcome: { kind: 'not_found' } };
  const outcome = await mutate(decisionReplay, { id }, replayBody(target), { idempotencyKey: key });
  switch (outcome.kind) {
    case 'ok':
      return outcome.data !== null && typeof outcome.data === 'object' && typeof outcome.data.same === 'boolean'
        ? { kind: 'result', view: outcome.data } : { kind: 'failed', outcome: { kind: 'retry' } };
    case 'conflict': return outcome.reason === undefined ? { kind: 'failed', outcome } : { kind: 'unavailable', reason: outcome.reason };
    case 'retry': return outcome.reason === SANDBOX_UNAVAILABLE ? { kind: 'unavailable', reason: SANDBOX_UNAVAILABLE } : { kind: 'failed', outcome };
    case 'not_found': return target.kind === 'recorded' ? { kind: 'failed', outcome } : { kind: 'gone' };
    default: return { kind: 'failed', outcome };
  }
}

/** JSON with every object's keys sorted, so two argument objects compare by content. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export type ReplaySummary = {
  same: Badge; recorded: string | null; replayed: string | null; stageNote: string | null; reasonText: string | null;
  alternative: { recorded: string | null; replayed: string | null; argsSame: boolean };
};

/** A replay's answer as fixed copy. Alternative arguments are compared here and never returned. */
export function replaySummary(v: ReplayView): ReplaySummary {
  const stageChanged = v.recorded_stage !== null && v.stage_replayed !== null && v.recorded_stage !== v.stage_replayed;
  return {
    same: v.replayed === null ? REPLAY_SAME.not_replayed : v.same ? REPLAY_SAME.same : REPLAY_SAME.different,
    recorded: v.recorded === null ? null : textOf(POLICY_OUTCOME_TEXT, v.recorded),
    replayed: v.replayed === null ? null : textOf(POLICY_OUTCOME_TEXT, v.replayed),
    stageNote: stageChanged ? `Recorded step: ${textOf(STAGE_TEXT, v.recorded_stage ?? '')}. Replayed step: ${textOf(STAGE_TEXT, v.stage_replayed ?? '')}.` : null,
    reasonText: fixedText(REPLAY_REASON_TEXT, v.reason),
    alternative: {
      recorded: v.recorded_alternative, replayed: v.replayed_alternative,
      argsSame: canonicalJson(v.recorded_alternative_args) === canonicalJson(v.replayed_alternative_args),
    },
  };
}

export function versionOptions(items: readonly PolicyVersionView[]): TargetOption[] {
  return items.map(item => ({ value: String(item.version), label: `Version ${item.version}${item.current ? ' (current)' : ''}` }));
}

export function draftOptions(items: readonly PolicyDraftView[]): TargetOption[] {
  return items.filter(item => item.state === 'draft')
    .map(item => ({ value: item.id, label: `${item.template_id}, revision ${item.revision}, based on version ${item.base_version}` }));
}
