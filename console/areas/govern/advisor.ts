import type { PageState } from '../../design';
import { type AdvisorProposalView, convertAdvisorProposal, dismissAdvisorProposal, runAdvisor } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';

export type { AdvisorProposalView };

export const ADVISOR_PATH = '/govern/policies/advisor';
export const POLICIES_PATH = '/govern/policies';
export const ADVISOR_FILTERS = { status: ['open', 'dismissed', 'converted'], rule: ['always_approved', 'clustered_denials', 'unused_permission'] } as const;
export const ADVISOR_LIMIT = 50;
export const ADVISOR_READERS = ['agent.manage', 'audit.read'] as const;
export const DRAFT_CAPABILITY = 'policy.draft';
export const DISMISS_MAX = 500;
const CURSOR = /^[A-Za-z0-9_=-]{1,128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
// Not the session module's can(): this module is also in the browser bundle, which must not load the server's session reader.
const holds = (session: ConsoleSession, capability: string): boolean => session.capabilities.includes(capability);

/** The advisor's three rules, by name and in plain words. */
export const RULE_NAME: Readonly<Record<string, string>> = {
  always_approved: 'Always approved', clustered_denials: 'Repeated denials', unused_permission: 'Unused permission',
};
export const RULE_TEXT: Readonly<Record<string, string>> = {
  always_approved: 'People approved every held call of this capability by this agent in the window, so a capped pre-approval could replace the hold.',
  clustered_denials: 'This agent was denied this capability again and again for one reason that means it is not allowed, so the grant could be revoked or the capability denied outright.',
  unused_permission: 'A delegation grants this agent this capability, and it did not use it in the window, so the delegation could be narrowed.',
};
/** The change a proposal suggests (`action.kind`). */
export const ACTION_TEXT: Readonly<Record<string, string>> = {
  capped_pre_approval: 'Pre-approve this capability up to a daily limit',
  overlay_deny: 'Deny this capability in the policy',
  delegation_revoke: 'Revoke this capability from the delegation',
  delegation_narrow: 'Narrow the delegation',
};
/** Fixed copy for the advisor's refusals; the API's message is never shown. */
export const ADVISOR_REASON_TEXT: Readonly<Record<string, string>> = {
  not_open: 'This proposal is no longer open. Reload to see what happened to it.',
  not_convertible: 'This suggestion changes a delegation, so it cannot be added to a policy draft. Apply it on the Delegations page.',
  proposal_stale: 'What this proposal rests on no longer holds. Run the advisor again.',
  policy_drafts_unavailable: 'Policy drafts are not available, so this proposal cannot be added to one.',
  draft_template_unsupported: 'The policy draft uses a template this suggestion cannot be written into.',
  overlay_invalid: 'The policy draft would not accept this change. Open the draft and check it.',
  current_version_unverified: 'The signature of the current policy version does not verify, so no draft can be based on it.',
  human_principal_required: 'Only a person signed in to the console can do this.',
};
export const INTRO_TEXT = 'The advisor reads what the gateway decided and suggests policy changes with their evidence. A person decides each one.';
export const CONVERTED_TEXT = 'Added to a policy draft. Test the draft and propose it to publish the change.';
export const DISMISSED_TEXT = 'Dismissed. The advisor will not raise this suggestion again.';
export const THROTTLED_TEXT = 'The advisor ran less than a minute ago. Try again in a minute.';
export const DISMISS_PROBLEM_TEXT = `Give a reason of 1 to ${DISMISS_MAX} characters.`;

export const advisorHref = (id: string): string => `${ADVISOR_PATH}/${encodeURIComponent(id)}`;
export const draftHref = (id: string): string => `${POLICIES_PATH}/drafts/${encodeURIComponent(id)}`;
export const isAdvisorId = (id: string): boolean => UUID.test(id);

/** Whether this person may read the advisor: agent.manage or audit.read. A change approver reads policies but not the advisor. */
export function mayReadAdvisor(session: ConsoleSession): boolean {
  return ADVISOR_READERS.some(capability => holds(session, capability));
}

/** Run now, Dismiss and Convert: policy.draft holders only. */
export function mayDraft(session: ConsoleSession): boolean {
  return holds(session, DRAFT_CAPABILITY);
}

/** The list's address: status and rule from their allow-lists, and the API's cursor (at most 128 characters). No status means open. */
export function advisorPage(searchParams: URLSearchParams): PageState {
  const page = pageQuery(searchParams, ADVISOR_FILTERS);
  if (page.cursor !== undefined && !CURSOR.test(page.cursor)) return { filters: page.filters, invalid: true };
  return page;
}

/** The list read's query: the filters, the cursor and the page size. */
export function advisorQuery(page: PageState): Record<string, string> {
  return { ...page.filters, ...(page.cursor ? { cursor: page.cursor } : {}), limit: String(ADVISOR_LIMIT) };
}

const text = (value: unknown): value is string => typeof value === 'string';
const textOrNull = (value: unknown): value is string | null => value === null || typeof value === 'string';
const count = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 0;

/** One proposal read field by field; null when any field the console shows does not read. */
export function readProposal(item: unknown): AdvisorProposalView | null {
  if (!item || typeof item !== 'object') return null;
  const value = item as Record<string, unknown>;
  const { action, evidence } = value;
  if (!text(value.id) || !text(value.status) || !text(value.rule) || !text(value.title) || !text(value.summary) || !text(value.capability)) return null;
  if (!textOrNull(value.agent_id) || !textOrNull(value.agent_name) || !textOrNull(value.reason)) return null;
  if (!text(value.created_at) || !text(value.updated_at) || !textOrNull(value.dismissed_by) || !textOrNull(value.dismissed_at)) return null;
  if (!textOrNull(value.dismiss_reason) || !textOrNull(value.converted_by) || !textOrNull(value.converted_at) || !textOrNull(value.draft_id)) return null;
  if (!action || typeof action !== 'object') return null;
  const { kind, convertible, params } = action as Record<string, unknown>;
  if (!text(kind) || typeof convertible !== 'boolean' || !params || typeof params !== 'object') return null;
  if (!evidence || typeof evidence !== 'object') return null;
  const { from, to, counts, sample_decision_ids: samples, decisions_query: query } = evidence as Record<string, unknown>;
  if (!text(from) || !text(to) || !text(query) || !Array.isArray(samples) || !samples.every(text)) return null;
  if (!counts || typeof counts !== 'object') return null;
  const { calls, allowed, denied, held, approved } = counts as Record<string, unknown>;
  if (!count(calls) || !count(allowed) || !count(denied) || !count(held) || !count(approved)) return null;
  return value as AdvisorProposalView;
}

/** The list page: one item that does not read makes the whole page null, never a shorter list. */
export function readProposalPage(data: unknown): { rows: AdvisorProposalView[]; nextCursor: string | null } | null {
  if (!data || typeof data !== 'object') return null;
  const { items, next_cursor: next } = data as Record<string, unknown>;
  if (!Array.isArray(items) || !textOrNull(next)) return null;
  const rows: AdvisorProposalView[] = [];
  for (const item of items) {
    const row = readProposal(item);
    if (row === null) return null;
    rows.push(row);
  }
  return { rows, nextCursor: next };
}

type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type ConvertResult = { kind: 'converted'; draftId: string } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };
export type DismissResult = { kind: 'dismissed' } | { kind: 'invalid' } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };
export type RunResult = { kind: 'ran'; created: number; unchanged: number; open: number } | { kind: 'throttled' } | { kind: 'failed'; outcome: Failure };

function refusal(outcome: Failure): { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure } {
  const reason = 'reason' in outcome ? outcome.reason : undefined;
  return reason !== undefined && Object.hasOwn(ADVISOR_REASON_TEXT, reason) ? { kind: 'refused', reason } : { kind: 'failed', outcome };
}

/** Why a dismissal reason cannot be sent: 1 to 500 characters after trimming, no control character but a line break or a tab. */
export function dismissProblem(reason: string): 'missing' | 'too_long' | 'control' | null {
  const trimmed = reason.trim();
  if (trimmed === '') return 'missing';
  if ([...trimmed].length > DISMISS_MAX) return 'too_long';
  return CONTROL.test(trimmed) ? 'control' : null;
}

/** Never retried: a second attempt after a lost answer would be refused as not open. */
export async function dismissProposal(id: string, reason: string, key: string): Promise<DismissResult> {
  if (dismissProblem(reason) !== null) return { kind: 'invalid' };
  const outcome = await mutate(dismissAdvisorProposal, { id }, { reason: reason.trim() }, { idempotencyKey: key, retry: false });
  if (outcome.kind === 'ok') return { kind: 'dismissed' };
  return refusal(outcome);
}

/** Adds the proposal's change to the policy draft. Never retried, as dismissal. */
export async function convertProposal(id: string, key: string): Promise<ConvertResult> {
  const outcome = await mutate(convertAdvisorProposal, { id }, {}, { idempotencyKey: key, retry: false });
  if (outcome.kind === 'ok') {
    const draftId = outcome.data?.draft_id;
    return typeof draftId === 'string' && UUID.test(draftId) ? { kind: 'converted', draftId } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  return refusal(outcome);
}

/** Runs the advisor for the tenant now. The API refuses a run within a minute of the last (429). */
export async function runAdvisorNow(key: string): Promise<RunResult> {
  const outcome = await mutate(runAdvisor, {}, {}, { idempotencyKey: key, retry: false });
  if (outcome.kind === 'ok') {
    const { created, unchanged, open } = outcome.data ?? {};
    return count(created) && count(unchanged) && count(open) ? { kind: 'ran', created, unchanged, open } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  if (outcome.kind === 'retry' && outcome.rateLimited === true) return { kind: 'throttled' };
  return { kind: 'failed', outcome };
}

export function ranText(result: { created: number; unchanged: number; open: number }): string {
  return `The advisor ran: ${result.created} new, ${result.unchanged} unchanged, ${result.open} open.`;
}
