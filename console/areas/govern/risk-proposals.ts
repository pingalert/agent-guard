import type { PageState } from '../../design';
import { type RiskProposalView, approveRiskProposal, createRiskProposal, rejectRiskProposal } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';

export type { RiskProposalView };

export const RISK_PATH = '/govern/risk-proposals';
export const PROPOSE_PATH = '/govern/risk-proposals/new';
export const RISK_FILTERS = { state: ['pending', 'approved', 'rejected', 'expired'] } as const;
export const RISK_KINDS = ['trust', 'blast'] as const;
export type RiskKind = typeof RISK_KINDS[number];
export const RISK_LIMIT = 50;
export const APPROVE_CAPABILITY = 'riskcontext.approve';
export const REJECT_CAPABILITY = 'riskcontext.reject';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TOOL = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;
const WHOLE = /^(0|[1-9][0-9]{0,8})$/;
// Not the session module's can(): this module is also in the browser bundle, which must not load the server's session reader.
const holds = (session: ConsoleSession, capability: string): boolean => session.capabilities.includes(capability);

export const KIND_TEXT: Readonly<Record<string, string>> = { trust: 'Trust score', blast: 'Blast radius' };
export const RANGE_TEXT: Readonly<Record<RiskKind, string>> = { trust: 'A whole number from 0 to 100.', blast: 'A whole number from 1 to 5.' };
export const PROBLEM_TEXT: Readonly<Record<'subject' | 'version' | 'value', string>> = {
  subject: 'Give the agent ID for a trust score, or the tool name (such as crm.read) for a blast radius.',
  version: 'Give the tool version as a whole number from 1.',
  value: 'Give a trust score from 0 to 100, or a blast radius from 1 to 5.',
};
export const INTRO_TEXT = 'A change to an agent\'s trust score or a tool\'s blast radius takes effect once a second person approves it. Newest first.';
export const SCOPED_NOTE = 'You can reject this only on agents you sponsor or are bound to.';
export const SCOPED_REFUSED_TEXT = 'You can reject proposals only on agents you sponsor or are bound to.';
export const APPROVED_TEXT = 'Approved. The new value is in effect.';
export const REJECTED_TEXT = 'Rejected. The value is unchanged.';
export const CHANGED_TEXT = 'The value changed after this proposal was made, so it cannot be approved. Reload to see the current value; the proposer can propose again.';
export const PROPOSED_TEXT = 'Proposed. Another person must approve it before it takes effect.';
export const NO_SUBJECT_TEXT = 'No such agent or tool version is registered here. Check the ID or the tool name and version.';
export const NO_VALUE_TEXT = 'No approved value yet';
/** Fixed copy for the risk-context refusals; the API's message is never shown. */
export const RISK_REASON_TEXT: Readonly<Record<string, string>> = {
  self_approval: 'You made this proposal. Someone else must approve it.',
  proposal_expired: 'This proposal is more than 7 days old and has expired. It can be proposed again.',
  proposal_not_pending: 'Someone has already decided this proposal. Reload to see its state.',
  human_principal_required: 'Only a person signed in to the console can do this.',
};

/** The list's address: the state filter from its allow-list and the API's cursor. */
export function riskPage(searchParams: URLSearchParams): PageState {
  return pageQuery(searchParams, RISK_FILTERS);
}

export function riskQuery(page: PageState): Record<string, string> {
  return { ...page.filters, ...(page.cursor ? { cursor: page.cursor } : {}), limit: String(RISK_LIMIT) };
}

/**
 * What stops a proposal: a trust score needs an agent uuid and a value from 0 to 100; a blast radius a dotted tool name of
 * at most 128 characters, a whole version from 1 and a value from 1 to 5.
 */
export function riskProblems(input: { kind: RiskKind; value: string; subject: string; version?: string }): ('subject' | 'version' | 'value')[] {
  const problems: ('subject' | 'version' | 'value')[] = [];
  if (input.kind === 'trust') {
    if (!UUID.test(input.subject)) problems.push('subject');
  } else {
    if (input.subject.length > 128 || !TOOL.test(input.subject)) problems.push('subject');
    if (input.version === undefined || !WHOLE.test(input.version) || Number(input.version) < 1) problems.push('version');
  }
  const value = WHOLE.test(input.value) ? Number(input.value) : Number.NaN;
  const [min, max] = input.kind === 'trust' ? [0, 100] : [1, 5];
  if (!(value >= min && value <= max)) problems.push('value');
  return problems;
}

export type RiskSubjectInput = { kind: RiskKind; subject: string; version?: string };

/** The propose page's address: nothing yet, or a kind with its subject (and a version for a blast radius only). Anything else is a bad address. */
export function proposeTarget(searchParams: URLSearchParams): RiskSubjectInput | 'choose' | 'invalid' {
  const one = (key: string): string | undefined | null => {
    const values = searchParams.getAll(key).filter(value => value !== '');
    return values.length > 1 ? null : values[0];
  };
  const kind = one('kind');
  const subject = one('subject');
  const version = one('version');
  if (kind === null || subject === null || version === null) return 'invalid';
  if (kind === undefined && subject === undefined && version === undefined) return 'choose';
  if (kind !== 'trust' && kind !== 'blast') return 'invalid';
  if (subject === undefined || (kind === 'trust' && version !== undefined)) return 'invalid';
  const target: RiskSubjectInput = { kind, subject, ...(version !== undefined ? { version } : {}) };
  return riskProblems({ ...target, value: '' }).some(problem => problem !== 'value') ? 'invalid' : target;
}

export type Effective = readonly { action: string; decision: string }[];
export type RiskMode = { approve: boolean; reject: 'any' | 'scoped' | 'none'; note: string | null };

/**
 * Which decisions a pending, unexpired proposal offers. Approve needs riskcontext.approve and is hidden from the proposer.
 * Reject is tenant-wide with riskcontext.reject; an agent owner holds it scoped (from /v1/rbac/effective), on trust
 * proposals of agents it covers only, so it shows on trust proposals with a note. The API checks the cover.
 */
export function riskMode(session: ConsoleSession, effective: Effective | null,
  proposal: { kind: string; state: string; proposed_by: string; expires_at: string }, now: Date): RiskMode {
  if (proposal.state !== 'pending' || !(Date.parse(proposal.expires_at) > now.getTime())) return { approve: false, reject: 'none', note: null };
  const approve = holds(session, APPROVE_CAPABILITY) && proposal.proposed_by !== session.principalId;
  if (holds(session, REJECT_CAPABILITY)) return { approve, reject: 'any', note: null };
  const scoped = (effective ?? []).some(entry => entry.action === REJECT_CAPABILITY && entry.decision === 'scoped');
  if (scoped && proposal.kind === 'trust') return { approve, reject: 'scoped', note: SCOPED_NOTE };
  return { approve, reject: 'none', note: null };
}

/** A subject as the API keys it, for the current-value lookups of the list. */
export function subjectKey(kind: string, subject: unknown): string | null {
  if (kind === 'trust' && typeof subject === 'string') return `trust:${subject}`;
  if (kind === 'blast' && subject && typeof subject === 'object') {
    const { tool_name: name, tool_version: version } = subject as Record<string, unknown>;
    if (typeof name === 'string' && typeof version === 'number') return `blast:${name}:${version}`;
  }
  return null;
}

/** The subject as text: the agent's name (or id) for a trust score, the tool and its version for a blast radius. */
export function subjectText(proposal: Pick<RiskProposalView, 'kind' | 'subject'>, names: ReadonlyMap<string, string>): string {
  const { subject } = proposal;
  if (typeof subject === 'string') return names.get(subject) ?? subject;
  return `${subject.tool_name} version ${subject.tool_version}`;
}

/** The proposed value, and for a pending proposal the current one beside it. */
export function valueText(proposal: Pick<RiskProposalView, 'value' | 'state'>, current: number | null | undefined): string {
  if (proposal.state !== 'pending' || current === undefined) return String(proposal.value);
  return current === null ? `${proposal.value} (no value yet)` : `${proposal.value} (now ${current})`;
}

const whole = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value);
const text = (value: unknown): value is string => typeof value === 'string' && value !== '';

/** The list page, read field by field: one item that does not read makes the whole page null, never a shorter list. */
export function readRiskPage(data: unknown): { rows: RiskProposalView[]; nextCursor: string | null } | null {
  if (!data || typeof data !== 'object') return null;
  const { items, next_cursor: next } = data as Record<string, unknown>;
  if (!Array.isArray(items) || !(next === null || typeof next === 'string')) return null;
  const rows: RiskProposalView[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') return null;
    const row = item as Record<string, unknown>;
    if (!text(row.id) || subjectKey(String(row.kind), row.subject) === null || !whole(row.value) || !whole(row.base_revision)) return null;
    if (!text(row.state) || !text(row.proposed_by) || !text(row.created_at) || !text(row.expires_at)) return null;
    rows.push(row as RiskProposalView);
  }
  return { rows, nextCursor: next };
}

export type RiskBody = { kind: RiskKind; subject: string | { tool_name: string; tool_version: number }; value: number; base_revision: number };

/** The proposal's body, based on the revision the page read (0 when the subject has no value yet). */
export function riskBody(input: { kind: RiskKind; subject: string; version?: string; value: string }, baseRevision: number): RiskBody {
  const subject = input.kind === 'trust' ? input.subject : { tool_name: input.subject, tool_version: Number(input.version) };
  return { kind: input.kind, subject, value: Number(input.value), base_revision: baseRevision };
}

type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type ProposeResult = { kind: 'proposed'; id: string } | { kind: 'no_subject' } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };
export type DecideResult =
  | { kind: 'approved' } | { kind: 'rejected' } | { kind: 'changed' } | { kind: 'closed'; reason: 'proposal_expired' | 'proposal_not_pending' }
  | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };

function refusal(outcome: Failure): { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure } {
  const reason = 'reason' in outcome ? outcome.reason : undefined;
  return reason !== undefined && Object.hasOwn(RISK_REASON_TEXT, reason) ? { kind: 'refused', reason } : { kind: 'failed', outcome };
}

/** One intended proposal. The API binds the Idempotency-Key to the body, so a retry or a second click returns the first proposal. */
export async function proposeRisk(body: RiskBody, key: string): Promise<ProposeResult> {
  const outcome = await mutate(createRiskProposal, {}, body, { idempotencyKey: key });
  if (outcome.kind === 'ok') {
    const id = outcome.data?.id;
    return typeof id === 'string' && UUID.test(id) ? { kind: 'proposed', id } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  if (outcome.kind === 'not_found') return { kind: 'no_subject' };
  return refusal(outcome);
}

/**
 * Approve or reject, never retried: a second attempt after a lost answer would be refused as no longer pending. A 409 is the
 * value having changed since the proposal (revision_conflict); a 412 is a proposal that expired or was decided first.
 */
export async function decideRisk(id: string, decision: 'approve' | 'reject', key: string): Promise<DecideResult> {
  const outcome = await mutate(decision === 'approve' ? approveRiskProposal : rejectRiskProposal, { id }, {}, { idempotencyKey: key, retry: false });
  if (outcome.kind === 'ok') {
    const state = outcome.data?.state;
    if (decision === 'approve' && state === 'approved') return { kind: 'approved' };
    if (decision === 'reject' && state === 'rejected') return { kind: 'rejected' };
    return { kind: 'failed', outcome: { kind: 'retry' } };
  }
  if (outcome.kind === 'conflict') {
    if (outcome.reason === 'proposal_expired' || outcome.reason === 'proposal_not_pending') return { kind: 'closed', reason: outcome.reason };
    return { kind: 'changed' };
  }
  return refusal(outcome);
}
